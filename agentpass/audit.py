"""Append-only, hash-chained audit log on SQLite with signed checkpoints.

Detects: edited rows (digest), deleted / reordered rows (contiguous ids + prev links), rows swapped in from
another log (per-log genesis), and tail truncation or rewriting, through: signed checkpoints in the DB, the head
held in process memory, a signed head written to a witness file after every append (keep it somewhere the DB's
writers can't reach), the same signed head mirrored into the state DB (a separate file), an optional remote
witness service that refuses to go backwards (agentpass.witness), and heads saved by anyone from GET /audit/head.
Rolling the witness file back to an older valid copy is caught by the mirror and the remote witness.
"""
import base64
import hashlib
import json
import os
import pathlib
import threading
import time
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .store import connect

MAX_ARG_BYTES = 4096


def _digest(prev: str, ts: float, payload: str) -> str:
    return hashlib.sha256(f"{prev}|{ts!r}|{payload}".encode()).hexdigest()


def _head_message(log_id: str, seq: int, digest: str) -> bytes:
    return f"agentpass-audit|{log_id}|{seq}|{digest}".encode()


def compact(value):
    """Keep huge arguments out of the log: store their size and hash instead."""
    text = json.dumps(value, sort_keys=True, default=str)
    if len(text) <= MAX_ARG_BYTES:
        return value
    return {"_truncated": True, "bytes": len(text), "sha256": hashlib.sha256(text.encode()).hexdigest()}


class AuditLog:
    def __init__(self, path: str = ":memory:", signer: Ed25519PrivateKey | None = None, checkpoint_every: int = 100,
                 witness_path: str | None = None, mirror=None, remote=None, mirror_every: int = 10):
        """mirror: a Store (another SQLite file) that keeps the latest signed head too.
        remote: an object with post(head) and get(log_id) -> head | None (see RemoteWitness)."""
        self.mirror, self.remote, self.mirror_every = mirror, remote, max(1, mirror_every)
        self.db = connect(path)
        self.lock = threading.Lock()
        self.signer = signer
        self.witness_path = pathlib.Path(witness_path) if witness_path and signer else None
        self.db.executescript(
            "CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, ts REAL, entry TEXT, prev TEXT, hash TEXT);"
            "CREATE TABLE IF NOT EXISTS audit_meta (k TEXT PRIMARY KEY, v TEXT);"
            "CREATE TABLE IF NOT EXISTS audit_checkpoints (seq INTEGER PRIMARY KEY, hash TEXT, ts REAL, sig TEXT);"
        )
        meta = dict(self.db.execute("SELECT k, v FROM audit_meta").fetchall())
        if "log_id" not in meta:
            meta = {"log_id": uuid.uuid4().hex, "checkpoint_every": str(checkpoint_every),
                    "witness": "1" if self.witness_path else "0"}
            self.db.executemany("INSERT INTO audit_meta VALUES (?, ?)", meta.items())
        self.db.commit()
        self.log_id, self.checkpoint_every = meta["log_id"], int(meta["checkpoint_every"])
        self.genesis = hashlib.sha256(f"agentpass-genesis|{self.log_id}".encode()).hexdigest()
        row = self.db.execute("SELECT id, hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        self._head = (row[0], row[1]) if row else (0, self.genesis)  # trusted at startup, then kept in memory
        if self.witness_path and meta.get("witness") != "1":  # first open with a witness: adopt the current head
            self._write_witness(*self._head)
            self.db.execute("INSERT OR REPLACE INTO audit_meta VALUES ('witness', '1')")
            self.db.commit()

    @property
    def public_key(self) -> Ed25519PublicKey | None:
        return self.signer.public_key() if self.signer else None

    def append(self, entry: dict) -> str:
        with self.lock:
            seq, prev = self._head
            seq += 1
            ts = time.time()
            payload = json.dumps(entry, sort_keys=True, default=str)
            digest = _digest(prev, ts, payload)
            self.db.execute("INSERT INTO audit (id, ts, entry, prev, hash) VALUES (?, ?, ?, ?, ?)",
                            (seq, ts, payload, prev, digest))
            if self.signer and seq % self.checkpoint_every == 0:
                sig = base64.b64encode(self.signer.sign(_head_message(self.log_id, seq, digest))).decode()
                self.db.execute("INSERT INTO audit_checkpoints VALUES (?, ?, ?, ?)", (seq, digest, ts, sig))
            self.db.commit()
            self._head = (seq, digest)
            if self.witness_path:  # after the commit, so a crash leaves the witness behind, never ahead
                self._write_witness(seq, digest)
            if self.mirror is not None or self.remote is not None:
                head = self._signed(seq, digest)
                if self.mirror is not None and seq % self.mirror_every == 0:  # amortized: one write per N rows
                    self.mirror.set_meta(f"audit_head:{self.log_id}", json.dumps(head))
                if self.remote is not None:
                    self.remote.post(head)
            return digest

    def _signed(self, seq: int, digest: str) -> dict:
        sig = base64.b64encode(self.signer.sign(_head_message(self.log_id, seq, digest))).decode() if self.signer else ""
        return {"log_id": self.log_id, "seq": seq, "hash": digest, "sig": sig}

    def _write_witness(self, seq: int, digest: str) -> None:
        sig = base64.b64encode(self.signer.sign(_head_message(self.log_id, seq, digest))).decode()
        tmp = self.witness_path.with_suffix(self.witness_path.suffix + ".tmp")
        tmp.write_text(json.dumps({"log_id": self.log_id, "seq": seq, "hash": digest, "sig": sig}), encoding="utf-8")
        os.replace(tmp, self.witness_path)

    def stored_witness(self) -> dict | None:
        if not self.witness_path or not self.witness_path.exists():
            return None
        try:
            return json.loads(self.witness_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"log_id": "unreadable"}

    def head(self) -> dict:
        """Signed chain head. Witnesses can store it and pass it to verify() later to detect truncation."""
        with self.lock:
            seq, digest = self._head
        head = {"log_id": self.log_id, "seq": seq, "hash": digest, "ts": time.time()}
        if self.signer:
            head["sig"] = base64.b64encode(self.signer.sign(_head_message(self.log_id, seq, digest))).decode()
        return head

    def entries(self, limit: int = 200) -> list[dict]:
        rows = self.db.execute(
            "SELECT id, ts, entry, prev, hash FROM audit ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [{"id": r[0], "ts": r[1], "entry": json.loads(r[2]), "prev": r[3], "hash": r[4]} for r in rows]

    def _sig_ok(self, seq: int, digest: str, sig: str) -> bool:
        try:
            self.public_key.verify(base64.b64decode(sig), _head_message(self.log_id, seq, digest))
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False

    def verify_report(self, witness: dict | None = None) -> dict:
        errors: list[str] = []
        hashes: dict[int, str] = {}
        prev, expected_id = self.genesis, 1
        with self.lock:
            rows = self.db.execute("SELECT id, ts, entry, prev, hash FROM audit ORDER BY id").fetchall()
            checkpoints = self.db.execute("SELECT seq, hash, sig FROM audit_checkpoints ORDER BY seq").fetchall()
            mem_seq, mem_hash = self._head
        for rid, ts, payload, p, digest in rows:
            if rid != expected_id:
                errors.append(f"row id {rid} where {expected_id} was expected (deleted or reordered rows)")
                expected_id = rid
            if p != prev:
                errors.append(f"row {rid}: broken link to previous row")
            if _digest(p, ts, payload) != digest:
                errors.append(f"row {rid}: content does not match its hash")
            hashes[rid] = digest
            prev, expected_id = digest, rid + 1
        n = rows[-1][0] if rows else 0

        def check_head(label, seq, digest):
            if seq > n:
                errors.append(f"{label} at seq {seq} but log ends at {n} (truncated)")
            elif seq and hashes.get(seq) != digest:
                errors.append(f"{label} at seq {seq} does not match row hash")

        if self.signer:
            have = {c[0] for c in checkpoints}
            for seq, digest, sig in checkpoints:
                if not self._sig_ok(seq, digest, sig):
                    errors.append(f"checkpoint {seq}: bad signature")
                check_head("checkpoint", seq, digest)
            missing = [s for s in range(self.checkpoint_every, n + 1, self.checkpoint_every) if s not in have]
            if missing:
                errors.append(f"missing checkpoint(s) at {missing[:5]}")
        check_head("in-memory head", mem_seq, mem_hash)
        witnesses = [("witness head", witness)] if witness is not None else []
        if self.witness_path:
            stored = self.stored_witness()
            if stored is None:
                if n:
                    errors.append("witness file is missing")
            else:
                witnesses.append(("witness file", stored))
        if self.mirror is not None:
            raw = self.mirror.get_meta(f"audit_head:{self.log_id}")
            if raw:
                witnesses.append(("state-DB mirror", json.loads(raw)))
            elif n >= self.mirror_every:
                errors.append("state-DB mirror of the audit head is missing")
        if self.remote is not None:
            try:
                remote_head = self.remote.get(self.log_id)
            except Exception as exc:  # an unreachable witness is reported, not silently skipped
                remote_head = None
                errors.append(f"remote witness unreachable ({type(exc).__name__})")
            if remote_head:
                witnesses.append(("remote witness", remote_head))
        for label, w in witnesses:
            if w.get("log_id") != self.log_id:
                errors.append(f"{label} is from a different log")
            elif self.signer and not self._sig_ok(w.get("seq", -1), w.get("hash", ""), w.get("sig", "")):
                errors.append(f"{label} has a bad signature")
            else:
                check_head(label, int(w.get("seq", 0)), w.get("hash"))
        return {"valid": not errors, "rows": len(rows), "errors": errors[:20]}

    def verify(self, witness: dict | None = None) -> bool:
        return self.verify_report(witness)["valid"]


class RemoteWitness:
    """Client for agentpass.witness. Posts the latest head from a background thread (coalescing, at most once a
    second, so the network never sits in the request path); get() is synchronous and used by verify()."""

    def __init__(self, url: str, client=None, interval: float = 1.0, timeout: float = 3.0):
        import httpx
        self.url, self.interval = url.rstrip("/"), interval
        self.client = client or httpx.Client(timeout=timeout)
        self._latest, self._sent = None, None
        self._cv = threading.Condition()
        self.errors = 0
        threading.Thread(target=self._loop, daemon=True, name="audit-witness").start()

    def post(self, head: dict) -> None:
        with self._cv:
            self._latest = head
            self._cv.notify()

    def flush(self, timeout: float = 5.0) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self._cv:
                if self._latest == self._sent:
                    return
            time.sleep(0.02)

    def _loop(self):
        while True:
            with self._cv:
                while self._latest == self._sent:
                    self._cv.wait()
                head = self._latest
            try:
                r = self.client.post(f"{self.url}/heads", json=head)
                if r.status_code >= 400:
                    self.errors += 1
            except Exception:
                self.errors += 1
            self._sent = head
            time.sleep(self.interval)

    def get(self, log_id: str) -> dict | None:
        r = self.client.get(f"{self.url}/heads/{log_id}")
        return r.json() if r.status_code == 200 else None

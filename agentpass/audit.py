"""Append-only, hash-chained audit log on SQLite with signed checkpoints.

Detects: edited rows (digest), deleted / reordered rows (contiguous ids + prev links), rows swapped in from
another log (per-log genesis), and tail truncation or rewriting, through: signed checkpoints in the DB, the head
held in process memory, a signed head written to a witness file after every append (keep it somewhere the DB's
writers can't reach), and optionally a head saved by an external witness from GET /audit/head.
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
                 witness_path: str | None = None):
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
            return digest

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

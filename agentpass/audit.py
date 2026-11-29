"""Append-only, hash-chained audit log on SQLite. Any edit breaks verify()."""
import hashlib
import json
import sqlite3
import threading
import time

GENESIS = "0" * 64


def _digest(prev: str, ts: float, payload: str) -> str:
    return hashlib.sha256(f"{prev}|{ts!r}|{payload}".encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, ts REAL, entry TEXT, prev TEXT, hash TEXT)"
        )
        self.db.commit()

    def append(self, entry: dict) -> str:
        with self.lock:
            row = self.db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
            prev = row[0] if row else GENESIS
            ts = time.time()
            payload = json.dumps(entry, sort_keys=True, default=str)
            digest = _digest(prev, ts, payload)
            self.db.execute("INSERT INTO audit (ts, entry, prev, hash) VALUES (?, ?, ?, ?)", (ts, payload, prev, digest))
            self.db.commit()
            return digest

    def entries(self, limit: int = 200) -> list[dict]:
        rows = self.db.execute(
            "SELECT id, ts, entry, prev, hash FROM audit ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [{"id": r[0], "ts": r[1], "entry": json.loads(r[2]), "prev": r[3], "hash": r[4]} for r in rows]

    def verify(self) -> bool:
        prev = GENESIS
        for _, ts, payload, p, digest in self.db.execute("SELECT id, ts, entry, prev, hash FROM audit ORDER BY id"):
            if p != prev or _digest(p, ts, payload) != digest:
                return False
            prev = digest
        return True

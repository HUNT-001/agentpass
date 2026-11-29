"""SQLite state store for approvals, wallet ledger and token revocations. Survives restarts."""
import sqlite3
import threading
import time
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS approvals (id TEXT PRIMARY KEY, agent TEXT, principal TEXT, tool TEXT, args TEXT,
    reason TEXT, status TEXT, created REAL, jti TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS ledger (id TEXT PRIMARY KEY, seq INTEGER, agent TEXT, payee TEXT, amount TEXT, memo TEXT,
    date TEXT, ts REAL, balance_after TEXT);
CREATE TABLE IF NOT EXISTS revoked (jti TEXT PRIMARY KEY, ts REAL);
"""


class Store:
    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.lock = threading.RLock()
        with self.lock:
            self.db.executescript(SCHEMA)

    def query(self, sql: str, params=()) -> list[tuple]:
        with self.lock:
            return self.db.execute(sql, params).fetchall()

    def execute(self, sql: str, params=()) -> int:
        with self.lock:
            return self.db.execute(sql, params).rowcount

    @contextmanager
    def tx(self):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield self.db
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.db.execute("COMMIT")

    def get_meta(self, key: str, default: str | None = None) -> str | None:
        rows = self.query("SELECT v FROM meta WHERE k = ?", (key,))
        return rows[0][0] if rows else default

    def set_meta(self, key: str, value: str, db=None) -> None:
        (db or self).execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                             (key, value))


class Revocations:
    def __init__(self, store: Store, clock=None):
        self.store, self.clock = store, clock or time.time

    def revoke(self, jti: str) -> None:
        self.store.execute("INSERT OR IGNORE INTO revoked (jti, ts) VALUES (?, ?)", (jti, self.clock()))

    def is_revoked(self, jti: str) -> bool:
        return bool(self.store.query("SELECT 1 FROM revoked WHERE jti = ?", (jti,)))

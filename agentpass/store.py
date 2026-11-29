"""SQLite state store for approvals, wallet ledger and token revocations. Survives restarts."""
import os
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


def connect(path: str, **kw) -> sqlite3.Connection:
    """Open SQLite with WAL journaling. AGENTPASS_SQLITE_SYNC=full (default: every commit is fsynced) or normal
    (faster; the last commits can be lost on power failure, never on a process crash).
    AGENTPASS_SQLITE_JOURNAL=delete restores SQLite's default rollback journal (slow on most disks)."""
    db = sqlite3.connect(path, check_same_thread=False, **kw)
    if path != ":memory:":
        db.execute(f"PRAGMA journal_mode={os.environ.get('AGENTPASS_SQLITE_JOURNAL', 'wal').upper()}")
        sync = os.environ.get("AGENTPASS_SQLITE_SYNC", "full").upper()
        if sync not in ("FULL", "NORMAL", "EXTRA"):
            raise ValueError("AGENTPASS_SQLITE_SYNC must be full, normal or extra")
        db.execute(f"PRAGMA synchronous={sync}")
    return db


class Store:
    def __init__(self, path: str = ":memory:"):
        self.db = connect(path, isolation_level=None)
        self.lock = threading.RLock()
        with self.lock:
            self.db.executescript(SCHEMA)
            cols = [r[1] for r in self.db.execute("PRAGMA table_info(approvals)")]
            if "mandate" not in cols:
                self.db.execute("ALTER TABLE approvals ADD COLUMN mandate TEXT")
            if "card" not in cols:
                self.db.execute("ALTER TABLE approvals ADD COLUMN card TEXT")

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

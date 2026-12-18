"""Human-in-the-loop approval queue on SQLite, with atomic state transitions.

pending -> executing -> approved | blocked | failed
pending -> rejected
A transition only succeeds from the expected state, so two concurrent approves execute at most once.
"""
import json
import time
import uuid

from .store import Store

FIELDS = ("id", "agent", "principal", "tool", "args", "reason", "status", "created", "jti", "result", "mandate",
          "card")


class AlreadyResolved(Exception):
    pass


class ApprovalQueue:
    def __init__(self, store: Store | None = None, clock=None):
        self.store = store or Store()
        self.clock = clock or time.time

    @staticmethod
    def _row(r) -> dict:
        item = dict(zip(FIELDS, r))
        item["args"] = json.loads(item["args"])
        item["result"] = json.loads(item["result"]) if item["result"] else None
        if item["result"] is None:
            item.pop("result")
        if item.get("mandate") is None:
            item.pop("mandate", None)
        item["card"] = json.loads(item["card"]) if item.get("card") else None
        return item

    def submit(self, claims: dict, tool: str, args: dict, reason: str, card: dict | None = None) -> str:
        aid = uuid.uuid4().hex
        self.store.execute(f"INSERT INTO approvals ({', '.join(FIELDS)}) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, NULL, ?, ?)",
                           (aid, claims["agent"], claims["on_behalf_of"], tool, json.dumps(args, default=str),
                            reason, self.clock(), claims.get("jti"), claims.get("mandate"),
                            json.dumps(card, default=str) if card else None))
        return aid

    def get(self, aid: str) -> dict | None:
        rows = self.store.query(f"SELECT {', '.join(FIELDS)} FROM approvals WHERE id = ?", (aid,))
        return self._row(rows[0]) if rows else None

    def pending(self) -> list[dict]:
        rows = self.store.query(f"SELECT {', '.join(FIELDS)} FROM approvals WHERE status = 'pending' ORDER BY created")
        return [self._row(r) for r in rows]

    def transition(self, aid: str, frm: str, to: str, result=None) -> dict:
        n = self.store.execute("UPDATE approvals SET status = ?, result = COALESCE(?, result) WHERE id = ? AND status = ?",
                               (to, json.dumps(result, default=str) if result is not None else None, aid, frm))
        if n != 1:
            raise AlreadyResolved(f"approval {aid} is not {frm}")
        return self.get(aid)

    def redact(self, aid: str, args: dict, reason: str, card: dict | None) -> None:
        """Once an item is resolved its arguments are never needed again: keep only the scrubbed copy."""
        self.store.execute("UPDATE approvals SET args = ?, reason = ?, card = ? WHERE id = ?",
                           (json.dumps(args, default=str), reason, json.dumps(card, default=str) if card else None, aid))

    def resolve(self, aid: str, approved: bool) -> dict:
        return self.transition(aid, "pending", "approved" if approved else "rejected")

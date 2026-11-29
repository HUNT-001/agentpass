"""Human-in-the-loop approval queue."""
import time
import uuid


class ApprovalQueue:
    def __init__(self):
        self.items: dict[str, dict] = {}

    def submit(self, claims: dict, tool: str, args: dict, reason: str) -> str:
        aid = uuid.uuid4().hex[:8]
        self.items[aid] = {"id": aid, "agent": claims["agent"], "principal": claims["on_behalf_of"], "tool": tool,
                           "args": args, "reason": reason, "status": "pending", "created": time.time()}
        return aid

    def get(self, aid: str) -> dict | None:
        return self.items.get(aid)

    def pending(self) -> list[dict]:
        return [i for i in self.items.values() if i["status"] == "pending"]

    def resolve(self, aid: str, approved: bool) -> dict:
        item = self.items[aid]
        if item["status"] != "pending":
            raise ValueError("already resolved")
        item["status"] = "approved" if approved else "rejected"
        return item

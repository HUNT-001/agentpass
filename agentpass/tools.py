"""Tools the gateway can execute on an agent's behalf. All mocks for now."""
from .wallet import MockWallet


class ToolRegistry:
    def __init__(self, wallet: MockWallet):
        self.wallet = wallet
        self.outbox: list[dict] = []
        self._tools = {
            "calendar.read": self._calendar_read,
            "email.send": self._email_send,
            "wallet.pay": self._wallet_pay,
        }

    def names(self) -> list[str]:
        return list(self._tools)

    def call(self, agent: str, tool: str, args: dict):
        if tool not in self._tools:
            raise KeyError(f"unknown tool '{tool}'")
        return self._tools[tool](agent, **args)

    def _calendar_read(self, agent, day: str = "today"):
        return {"day": day, "events": [{"time": "10:00", "title": "Standup"}, {"time": "15:00", "title": "Dentist"}]}

    def _email_send(self, agent, to: str, subject: str, body: str = ""):
        self.outbox.append({"from_agent": agent, "to": to, "subject": subject, "body": body})
        return {"sent": True, "message_id": len(self.outbox)}

    def _wallet_pay(self, agent, to: str, amount, memo: str = ""):
        return self.wallet.pay(agent, to, float(amount), memo)

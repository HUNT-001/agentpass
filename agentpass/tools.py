"""Tools the gateway can execute on an agent's behalf. Each tool calls a backend (see backends.py): mocks by default,
a real SMTP email backend behind env vars.

Every tool declares an argument schema (see schema.py); calls with unknown, missing or mistyped
arguments are denied before they reach the tool.
"""
from .backends import CalendarBackend, EmailBackend, MockCalendar, MockEmail
from .wallet import MockWallet

EMAIL = r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+"
PAYEE = r"[A-Za-z0-9._@+-]{1,64}"

SCHEMAS = {
    "calendar.read": {"day": {"type": "str", "pattern": r"today|tomorrow|\d{4}-\d{2}-\d{2}"}},
    "email.send": {
        "to": {"type": "str", "required": True, "ascii": True, "max_len": 254, "pattern": EMAIL},
        "subject": {"type": "str", "required": True, "max_len": 200},
        "body": {"type": "str", "max_len": 10000, "multiline": True},
    },
    "wallet.pay": {
        "to": {"type": "str", "required": True, "ascii": True, "max_len": 64, "pattern": PAYEE},
        "amount": {"type": "money", "required": True},
        "memo": {"type": "str", "max_len": 200},
    },
}


class ToolRegistry:
    def __init__(self, wallet: MockWallet, email: EmailBackend | None = None, calendar: CalendarBackend | None = None):
        self.wallet = wallet
        self.email = email or MockEmail()
        self.calendar = calendar or MockCalendar()
        self.outbox: list[dict] = []  # every message actually sent, whichever backend sent it
        self._tools = {
            "calendar.read": self._calendar_read,
            "email.send": self._email_send,
            "wallet.pay": self._wallet_pay,
        }
        self._schemas = dict(SCHEMAS)
        self._untrusted: set[str] = set()  # tools whose output is untrusted external content (see web.py)

    def names(self) -> list[str]:
        return list(self._tools)

    def register(self, name: str, fn, schema: dict, untrusted: bool = False) -> None:
        """Add (or replace) a tool. fn(agent, **args). untrusted: its output is external content (web pages)."""
        self._tools[name], self._schemas[name] = fn, schema
        (self._untrusted.add if untrusted else self._untrusted.discard)(name)

    def untrusted(self, tool) -> bool:
        return tool in self._untrusted

    def schema(self, tool) -> dict | None:
        return self._schemas.get(tool) if isinstance(tool, str) else None

    def call(self, agent: str, tool: str, args: dict):
        if tool not in self._tools:
            raise KeyError(f"unknown tool '{tool}'")
        return self._tools[tool](agent, **args)

    def _calendar_read(self, agent, day: str = "today"):
        return self.calendar.read(agent, day)

    def _email_send(self, agent, to: str, subject: str, body: str = ""):
        return self.email.send(agent, to, subject, body, self.outbox)

    def _wallet_pay(self, agent, to: str, amount, memo: str = ""):
        return self.wallet.pay(agent, to, amount, memo)

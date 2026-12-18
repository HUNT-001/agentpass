"""Backends behind the gateway's tools: one small interface per kind, mocks by default, real ones by env var.

| Tool          | Interface        | Default (tests, evals) | Real backend                         |
|---------------|------------------|------------------------|--------------------------------------|
| wallet.pay    | WalletBackend    | MockWallet (wallet.py) | none yet (Stripe test mode is next)  |
| email.send    | EmailBackend     | MockEmail (an outbox)  | SmtpEmail: AGENTPASS_EMAIL_BACKEND=smtp |
| calendar.read | CalendarBackend  | MockCalendar           | none yet                             |

Only the backend changes; every call still goes through identity, mandate, provenance, policy, approval and audit
before a backend sees it. A backend failure raises ValueError, which the gateway audits as an "error" outcome.

SMTP settings: AGENTPASS_SMTP_HOST, AGENTPASS_SMTP_PORT (587), AGENTPASS_SMTP_FROM, AGENTPASS_SMTP_USER and
AGENTPASS_SMTP_PASSWORD (optional), AGENTPASS_SMTP_TLS = starttls (default) | ssl | none. Point it at a sandbox
inbox (Mailtrap, Ethereal, a local test server) unless you mean to send real mail.
"""
import os
import smtplib
from email.message import EmailMessage
from email.utils import make_msgid
from typing import Protocol


class WalletBackend(Protocol):
    def pay(self, agent: str, to: str, amount, memo: str = "") -> dict: ...


class EmailBackend(Protocol):
    name: str

    def send(self, agent: str, to: str, subject: str, body: str, outbox: list) -> dict: ...


class CalendarBackend(Protocol):
    def read(self, agent: str, day: str) -> dict: ...


class MockEmail:
    """Records the message in the outbox only (nothing leaves the machine)."""
    name = "mock"

    def send(self, agent, to, subject, body, outbox):
        outbox.append({"from_agent": agent, "to": to, "subject": subject, "body": body})
        return {"sent": True, "message_id": len(outbox)}


class SmtpEmail:
    """Real email over SMTP (stdlib smtplib)."""
    name = "smtp"

    def __init__(self, host: str, port: int = 587, sender: str = "", user: str | None = None,
                 password: str | None = None, tls: str = "starttls", timeout: float = 20):
        if not host or not sender:
            raise ValueError("SMTP backend needs AGENTPASS_SMTP_HOST and AGENTPASS_SMTP_FROM")
        if tls not in ("starttls", "ssl", "none"):
            raise ValueError("AGENTPASS_SMTP_TLS must be starttls, ssl or none")
        self.host, self.port, self.sender, self.user, self.password = host, port, sender, user, password
        self.tls, self.timeout = tls, timeout

    def send(self, agent, to, subject, body, outbox):
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = self.sender, to, subject
        msg["Message-ID"] = make_msgid(domain=self.sender.rsplit("@", 1)[-1])
        msg["X-AgentPass-Agent"] = agent
        msg.set_content(body or "")
        cls = smtplib.SMTP_SSL if self.tls == "ssl" else smtplib.SMTP
        try:
            with cls(self.host, self.port, timeout=self.timeout) as s:
                if self.tls == "starttls":
                    s.starttls()
                if self.user:
                    s.login(self.user, self.password or "")
                s.send_message(msg)
        except (smtplib.SMTPException, OSError) as exc:  # nothing was sent: no outbox record
            raise ValueError(f"email not sent: {type(exc).__name__}") from None
        outbox.append({"from_agent": agent, "to": to, "subject": subject, "body": body, "message_id": msg["Message-ID"]})
        return {"sent": True, "message_id": msg["Message-ID"], "backend": "smtp"}


class MockCalendar:
    def read(self, agent, day="today"):
        return {"day": day, "events": [{"time": "10:00", "title": "Standup"}, {"time": "15:00", "title": "Dentist"}]}


def email_from_env() -> EmailBackend:
    kind = os.environ.get("AGENTPASS_EMAIL_BACKEND", "mock").strip().lower()
    if kind == "mock":
        return MockEmail()
    if kind == "smtp":
        return SmtpEmail(os.environ.get("AGENTPASS_SMTP_HOST", ""), int(os.environ.get("AGENTPASS_SMTP_PORT", "587")),
                         os.environ.get("AGENTPASS_SMTP_FROM", ""), os.environ.get("AGENTPASS_SMTP_USER") or None,
                         os.environ.get("AGENTPASS_SMTP_PASSWORD") or None,
                         os.environ.get("AGENTPASS_SMTP_TLS", "starttls").strip().lower())
    raise ValueError(f"unknown AGENTPASS_EMAIL_BACKEND {kind!r} (mock or smtp)")

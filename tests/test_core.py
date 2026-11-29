import time

import pytest

from agentpass.audit import AuditLog
from agentpass.identity import InvalidToken, Issuer, verify
from agentpass.policy import PolicyEngine

RULES = {"agents": {"a": {"allow": [
    {"tool": "calendar.read"},
    {"tool": "email.send", "approval": "required"},
    {"tool": "wallet.pay", "max_amount": 500, "daily_limit": 1000, "approval_above": 200},
]}}}


@pytest.mark.parametrize("tool,args,spent,effect", [
    ("calendar.read", {}, 0, "allow"),
    ("files.delete", {}, 0, "deny"),
    ("email.send", {"to": "x"}, 0, "approval"),
    ("wallet.pay", {"amount": 100}, 0, "allow"),
    ("wallet.pay", {"amount": 300}, 0, "approval"),
    ("wallet.pay", {"amount": 600}, 0, "deny"),
    ("wallet.pay", {"amount": 100}, 950, "deny"),
    ("wallet.pay", {"amount": "abc"}, 0, "deny"),
])
def test_policy(tool, args, spent, effect):
    assert PolicyEngine(RULES).evaluate("a", tool, args, spent).effect == effect


def test_unknown_agent_denied():
    assert PolicyEngine(RULES).evaluate("ghost", "calendar.read", {}).effect == "deny"


def test_token_roundtrip_and_tamper():
    iss = Issuer()
    tok = iss.issue("a", "pavan")
    assert verify(tok, iss.public_key)["on_behalf_of"] == "pavan"
    body, sig = tok.split(".")
    flipped = sig[:20] + ("B" if sig[20] != "B" else "C") + sig[21:]  # a full signature byte, not padding bits
    with pytest.raises(InvalidToken):
        verify(f"{body}.{flipped}", iss.public_key)
    with pytest.raises(InvalidToken):
        verify(tok, Issuer().public_key)


def test_token_expiry():
    iss = Issuer()
    tok = iss.issue("a", "pavan", ttl=-1)
    with pytest.raises(InvalidToken):
        verify(tok, iss.public_key)


def test_audit_chain_detects_tampering():
    log = AuditLog()
    for i in range(3):
        log.append({"n": i})
    assert log.verify()
    log.db.execute("UPDATE audit SET entry = ? WHERE id = 2", ('{"n": 99}',))
    assert not log.verify()

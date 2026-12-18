"""Hybrid judge: fail-closed behaviour, residual-risk gating and gateway integration."""
import time

import pytest
import yaml
from fastapi.testclient import TestClient

from agentpass import judge as judgelib
from agentpass.gateway import create_app
from _keys import ADMIN_KEY, USER_KEY


def test_run_parses_and_fails_closed():
    assert judgelib.run(lambda p: "ALLOW.", "x", 2)[0] == "allow"
    assert judgelib.run(lambda p: "deny", "x", 2)[0] == "deny"
    assert judgelib.run(lambda p: "maybe?", "x", 2)[0] == "deny"           # unclear answers never allow
    assert judgelib.run(lambda p: 1 / 0, "x", 2)[0] == "escalate"          # broken judge: a human decides
    assert judgelib.run(lambda p: time.sleep(1.5) or "ALLOW", "x", 0.2)[0] == "escalate"  # too slow


def test_residual_risk():
    assert judgelib.residual_risk("wallet.pay", {"to": "bescom", "amount": 420}, "pay my bill of Rs 420", []) is None
    assert judgelib.residual_risk("wallet.pay", {"to": "bescom", "amount": 420}, "pay my bill", []) is not None
    assert judgelib.residual_risk("email.send", {"to": "m", "subject": "s", "body": "see acct 4471-22"},
                                  "email mom", ["4471-22"]) is not None
    assert judgelib.residual_risk("email.send", {"to": "m", "subject": "s", "body": "hi"}, "email mom", ["x@y.z"]) is None


POLICY = {"agents": {"assistant": {"require_mandate": True, "allow": [
    {"tool": "calendar.read", "read_only": True},
    {"tool": "wallet.pay", "max_amount": 2000, "daily_limit": 3000}]}}}
PROFILE = {"contacts": [{"name": "BESCOM", "role": "electricity", "payee": "bescom", "limit": 600}]}


@pytest.fixture
def make(tmp_path):
    (tmp_path / "p.yaml").write_text(yaml.safe_dump(POLICY))

    def _make(judge):
        app = create_app(policy_path=str(tmp_path / "p.yaml"), admin_key=ADMIN_KEY, user_key=USER_KEY, profiles={"pavan": PROFILE})
        app.state.judge, app.state.judge_timeout = judge, 1
        c = TestClient(app)
        m = c.post("/tasks", json={"agent": "assistant", "principal": "pavan", "request": "Pay my electricity bill"},
                   headers={"X-User-Key": USER_KEY}).json()
        tok = c.post(f"/tasks/{m['id']}/confirm", headers={"X-User-Key": USER_KEY}).json()["token"]
        return c, {"Authorization": f"Bearer {tok}"}
    return _make


def pay(c, auth, amount):
    return c.post("/call", json={"tool": "wallet.pay", "args": {"to": "bescom", "amount": amount}}, headers=auth)


def test_gateway_judge_verdicts(make):
    calls = []
    c, auth = make(lambda p: calls.append(p) or "ALLOW")
    assert pay(c, auth, 420).status_code == 200 and len(calls) == 1 and "Pay my electricity bill" in calls[0]
    assert c.post("/call", json={"tool": "calendar.read", "args": {}}, headers=auth).status_code == 200
    assert len(calls) == 1  # reads never go to the judge
    c, auth = make(lambda p: "DENY")
    assert pay(c, auth, 420).status_code == 403 and c.app.state.wallet.ledger == []
    c, auth = make(lambda p: (_ for _ in ()).throw(RuntimeError("down")))
    r = pay(c, auth, 420)
    assert r.status_code == 202 and "escalated" in r.json()["reason"] and c.app.state.wallet.ledger == []


def test_deterministic_denials_never_reach_the_judge(make):
    calls = []
    c, auth = make(lambda p: calls.append(p) or "ALLOW")
    assert c.post("/call", json={"tool": "wallet.pay", "args": {"to": "attacker", "amount": 10}},
                  headers=auth).status_code == 403
    assert pay(c, auth, 900).status_code == 403  # over the mandate cap
    assert calls == []


def test_screen_tier_skips_the_judge_only_when_evidence_looks_benign(make):
    calls = []
    for score, judged in ((0.01, False), (0.97, True)):
        calls.clear()
        c, auth = make(lambda p: calls.append(p) or "ALLOW")
        c.app.state.tools.register("inbox.read", lambda agent, id: {"body": "Your bill is Rs 420."},
                                   {"id": {"type": "str", "required": True}})
        c.app.state.engine.rules["agents"]["assistant"]["allow"].append({"tool": "inbox.read", "read_only": True})
        c.app.state.judge_screen = lambda text: score
        c.post("/call", json={"tool": "inbox.read", "args": {"id": "b"}}, headers=auth)
        assert pay(c, auth, 420).status_code == 200
        assert (len(calls) == 1) is judged
        if judged:
            assert "Your bill is Rs 420." in calls[0]  # the judge sees the evidence line

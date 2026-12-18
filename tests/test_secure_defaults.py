"""Secure defaults: a task mandate is required for every call unless AGENTPASS_DEV=1 (logged loudly)."""
import logging

from fastapi.testclient import TestClient

from agentpass.gateway import create_app
from _keys import ADMIN_KEY, USER_KEY

POLICY = "policies/default.yaml"


def client(**kw):
    return TestClient(create_app(policy_path=POLICY, admin_key=ADMIN_KEY, user_key=USER_KEY, **kw))


def bare(c):
    tok = c.post("/agents/demo-agent/token", json={"principal": "pavan"}, headers={"X-Admin-Key": ADMIN_KEY}).json()
    return {"Authorization": f"Bearer {tok['token']}"}


def audit(c):
    return [e["entry"] for e in sorted(c.get("/audit", headers={"X-Admin-Key": ADMIN_KEY}).json()["entries"],
                                       key=lambda e: e["id"])]


def test_default_requires_a_mandate_for_every_call_with_one_audit_entry_each(monkeypatch):
    monkeypatch.delenv("AGENTPASS_DEV", raising=False)
    c = client()
    assert c.get("/status").json() == {"require_mandate": True, "dev_mode": False}
    auth = bare(c)
    for tool, args in [("calendar.read", {}), ("wallet.pay", {"to": "landlord", "amount": 10})]:
        r = c.post("/call", json={"tool": tool, "args": args}, headers=auth)
        assert r.status_code == 403 and "no task mandate" in r.json()["detail"]
    entries = audit(c)
    assert [(e["tool"], e["outcome"]) for e in entries] == [("calendar.read", "blocked"), ("wallet.pay", "blocked")]
    assert c.app.state.wallet.ledger == []


def test_a_confirmed_mandate_lets_calls_through_and_revocation_stops_reads(monkeypatch):
    monkeypatch.delenv("AGENTPASS_DEV", raising=False)
    c = client()
    m = c.post("/tasks", json={"agent": "demo-agent", "principal": "pavan", "request": "What is on my calendar?"},
               headers={"X-User-Key": USER_KEY}).json()
    t = c.post(f"/tasks/{m['id']}/confirm", headers={"X-User-Key": USER_KEY}).json()
    auth = {"Authorization": f"Bearer {t['token']}"}
    assert c.post("/call", json={"tool": "calendar.read", "args": {}}, headers=auth).status_code == 200
    c.post(f"/tasks/{m['id']}/revoke", headers={"X-User-Key": USER_KEY})
    r = c.post("/call", json={"tool": "calendar.read", "args": {}}, headers=auth)
    assert r.status_code == 403 and "revoked" in r.json()["detail"]


def test_dev_flag_relaxes_it_and_warns_loudly(monkeypatch, caplog):
    monkeypatch.setenv("AGENTPASS_DEV", "1")
    import agentpass.gateway as g
    monkeypatch.setattr(g, "_dev_warned", [])  # first relaxed gateway in this process
    with caplog.at_level(logging.WARNING, logger="agentpass"):
        c = client()
    assert "DEV MODE" in caplog.text and "Never run this in production" in caplog.text
    assert c.get("/status").json()["dev_mode"] is True
    assert c.post("/call", json={"tool": "calendar.read", "args": {}}, headers=bare(c)).status_code == 200


def test_only_the_exact_value_1_turns_dev_mode_on(monkeypatch):
    for v in ("0", "true", "", "yes"):
        monkeypatch.setenv("AGENTPASS_DEV", v)
        assert client().get("/status").json()["require_mandate"] is True

import pathlib

import pytest
from fastapi.testclient import TestClient

from agentpass.gateway import create_app
from _keys import ADMIN_KEY, USER_KEY

POLICY = str(pathlib.Path(__file__).resolve().parent.parent / "policies" / "default.yaml")
ADMIN = {"X-Admin-Key": ADMIN_KEY}


@pytest.fixture
def client():
    return TestClient(create_app(policy_path=POLICY, audit_path=":memory:", admin_key=ADMIN_KEY, require_mandate=False))  # policy engine alone


def token(c, agent="demo-agent"):
    r = c.post(f"/agents/{agent}/token", json={"principal": "pavan"}, headers=ADMIN)
    return {"Authorization": f"Bearer {r.json()['token']}"}


def call(c, auth, tool, **args):
    return c.post("/call", json={"tool": tool, "args": args}, headers=auth)


def test_requires_auth(client):
    assert client.post("/call", json={"tool": "calendar.read"}).status_code == 401
    assert client.post("/agents/demo-agent/token", json={"principal": "p"}).status_code == 401
    assert client.post("/agents/ghost/token", json={"principal": "p"}, headers=ADMIN).status_code == 404


def test_allow_deny_approve_flow(client):
    auth = token(client)
    assert call(client, auth, "calendar.read").status_code == 200
    assert call(client, auth, "wallet.pay", to="x", amount=900).status_code == 403
    assert call(client, auth, "files.delete").status_code == 403

    r = call(client, auth, "wallet.pay", to="landlord", amount=350)
    assert r.status_code == 202
    aid = r.json()["approval_id"]
    assert client.get("/approvals", headers=ADMIN).json()["pending"][0]["id"] == aid
    r = client.post(f"/approvals/{aid}/approve", headers=ADMIN)
    assert r.status_code == 200 and r.json()["result"]["amount"] == 350
    assert client.post(f"/approvals/{aid}/approve", headers=ADMIN).status_code == 409

    audit = client.get("/audit", headers=ADMIN).json()
    assert audit["valid"]
    outcomes = [e["entry"]["outcome"] for e in reversed(audit["entries"])]
    assert outcomes == ["executed", "blocked", "blocked", "pending", "executed"]


def test_daily_limit_rechecked_on_approval(client):
    auth = token(client)
    a1 = call(client, auth, "wallet.pay", to="a", amount=450).json()["approval_id"]
    a2 = call(client, auth, "wallet.pay", to="b", amount=450).json()["approval_id"]
    a3 = call(client, auth, "wallet.pay", to="c", amount=450).json()["approval_id"]
    assert client.post(f"/approvals/{a1}/approve", headers=ADMIN).status_code == 200
    assert client.post(f"/approvals/{a2}/approve", headers=ADMIN).status_code == 200
    assert client.post(f"/approvals/{a3}/approve", headers=ADMIN).status_code == 403  # 1350 > 1000


def test_reject(client):
    auth = token(client)
    aid = call(client, auth, "email.send", to="boss@example.com", subject="hi").json()["approval_id"]
    assert client.post(f"/approvals/{aid}/reject", headers=ADMIN).json()["status"] == "rejected"
    assert client.app.state.tools.outbox == []

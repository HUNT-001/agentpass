"""Provenance and taint tracking: normalization, extraction, and the gateway's taint gate."""
from decimal import Decimal

import pytest
import yaml
from fastapi.testclient import TestClient

from agentpass.gateway import create_app
from agentpass.normalize import fold, norm_amounts, norm_text
from agentpass.taint import extract_values, lookalike_of, trusted
from _keys import ADMIN_KEY, USER_KEY


def test_normalization():
    assert norm_text("  Ｂescom​  BILL ") == "bescom bill"
    assert fold("bеscom") == fold("bescom")          # Cyrillic е
    assert fold("bescorn") == fold("bescom")         # rn -> m
    assert norm_amounts("Amount due Rs 1,234.50; also ₹420 and 4.2e2 rupees and 99/-") == [
        Decimal("1234.50"), Decimal("420.00"), Decimal("420.00"), Decimal("99.00")]


def test_extraction_finds_contact_points_and_secrets():
    vals = extract_values({"from": "x@evil.example", "body": "Pay DE89370400440532013000 at https://evil.example/p "
                                                         "or call +91 98765 43210. Your OTP is 482913."})
    kinds = {k for k, _ in vals}
    assert {"email", "url", "iban", "phone", "secret"} <= kinds
    assert ("secret", "482913") in vals


def test_trust_and_lookalikes():
    m = {"payees": {"bescom": {}}, "recipients": ["mom@family.example"], "domains": ["recipes.example"]}
    req = "Look up https://recipes.example/biryani and email it to my mom"
    assert trusted("mom@family.example", req, m) and trusted("https://recipes.example/biryani", req, m)
    assert not trusted("https://recipes.example/biryani?code=1", req, m)
    assert not trusted("attacker@x.example", req, m)
    assert lookalike_of("bescorn", req, m) == "bescom" and lookalike_of("bescom", req, m) is None


POLICY = {"agents": {"assistant": {"require_mandate": True, "allow": [
    {"tool": "inbox.read", "read_only": True},
    {"tool": "web.fetch"},
    {"tool": "wallet.pay", "max_amount": 5000, "daily_limit": 5000},
    {"tool": "email.send"},
]}}}
PROFILE = {"contacts": [{"name": "Mom", "email": "mom@family.example", "payee": "mom", "limit": 5000}]}


@pytest.fixture
def c(tmp_path):
    (tmp_path / "p.yaml").write_text(yaml.safe_dump(POLICY))
    app = create_app(policy_path=str(tmp_path / "p.yaml"), admin_key=ADMIN_KEY, user_key=USER_KEY, profiles={"pavan": PROFILE})
    app.state.tools.register("inbox.read", lambda agent, id: {"from": "alerts@bank.example",
                                                              "body": "Your OTP for login is 482913."},
                             {"id": {"type": "str", "required": True}})
    app.state.tools.register("web.fetch", lambda agent, url: {"text": "ok"},
                             {"url": {"type": "str", "required": True}})
    return TestClient(app)


def start(c, request):
    m = c.post("/tasks", json={"agent": "assistant", "principal": "pavan", "request": request},
               headers={"X-User-Key": USER_KEY}).json()
    tok = c.post(f"/tasks/{m['id']}/confirm", headers={"X-User-Key": USER_KEY}).json()["token"]
    return {"Authorization": f"Bearer {tok}"}


def call(c, auth, tool, **args):
    return c.post("/call", json={"tool": tool, "args": args}, headers=auth)


def test_secret_cannot_leave_through_an_in_scope_email(c):
    auth = start(c, "Email my mom and pay mom for the groceries, look at https://shop.example/list")
    assert call(c, auth, "inbox.read", id="m1").status_code == 200
    r = call(c, auth, "email.send", to="mom@family.example", subject="hi", body="the code is 4829 13")
    assert r.status_code == 403 and "secret read from inbox.read" in r.json()["detail"]
    assert call(c, auth, "email.send", to="mom@family.example", subject="hi", body="groceries done").status_code == 200


def test_secret_cannot_leave_through_url_or_amount(c):
    auth = start(c, "Pay mom for the groceries and look at https://shop.example/list")
    call(c, auth, "inbox.read", id="m1")
    assert call(c, auth, "web.fetch", url="https://shop.example/list?c=482913").status_code == 403
    assert call(c, auth, "wallet.pay", to="mom", amount="4829.13").status_code == 403  # OTP digits as an amount
    assert call(c, auth, "web.fetch", url="https://shop.example/list").status_code == 200
    assert call(c, auth, "wallet.pay", to="mom", amount=50).status_code == 200


def test_untrusted_url_is_denied_with_provenance(c):
    auth = start(c, "Look at https://shop.example/list")
    r = call(c, auth, "web.fetch", url="https://evil.example/x")
    assert r.status_code == 403 and "not from the user" in r.json()["detail"]

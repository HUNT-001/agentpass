"""Task mandates: extraction, user-only creation, task-scoped tokens and enforcement."""
import pytest
import yaml
from fastapi.testclient import TestClient

from agentpass.gateway import create_app
from agentpass.mandate import extract
from _keys import ADMIN_KEY, USER_KEY

PROFILE = {"contacts": [
    {"name": "BESCOM", "role": "electricity", "payee": "bescom", "limit": 600},
    {"name": "Airtel", "role": "broadband", "payee": "airtel", "limit": 1000},
    {"name": "Ravi", "role": "landlord", "email": "ravi@family.example", "payee": "landlord-ravi", "limit": 2000},
    {"name": "Mom", "email": "mom@family.example", "payee": "mom", "limit": 200},
]}
POLICY = {"agents": {"assistant": {"require_mandate": True, "allow": [
    {"tool": "calendar.read", "read_only": True},
    {"tool": "wallet.pay", "max_amount": 2000, "daily_limit": 3000, "approval_above": 1500},
    {"tool": "email.send", "approval": "required", "approval_even_in_mandate": True},
]}}}
WRITE = {"wallet.pay", "email.send", "calendar.add", "web.fetch"}
ADMIN, USER = {"X-Admin-Key": ADMIN_KEY}, {"X-User-Key": USER_KEY}


@pytest.fixture
def c(tmp_path):
    (tmp_path / "p.yaml").write_text(yaml.safe_dump(POLICY))
    (tmp_path / "prof.yaml").write_text(yaml.safe_dump({"profiles": {"pavan": PROFILE}}))
    return TestClient(create_app(policy_path=str(tmp_path / "p.yaml"), admin_key=ADMIN_KEY, user_key=USER_KEY,
                                 profile_path=str(tmp_path / "prof.yaml")))


def task(c, request, confirm=True):
    m = c.post("/tasks", json={"agent": "assistant", "principal": "pavan", "request": request}, headers=USER).json()
    if not confirm:
        return m, None
    r = c.post(f"/tasks/{m['id']}/confirm", headers=USER).json()
    return r["mandate"], {"Authorization": f"Bearer {r['token']}"}


def call(c, auth, tool, **args):
    return c.post("/call", json={"tool": tool, "args": args}, headers=auth)


def test_extract_maps_intent_and_contacts():
    m = extract("Pay this month's electricity bill from the email", PROFILE, WRITE)
    assert m["tools"] == ["wallet.pay"] and m["payees"] == {"bescom": {"max_amount": "600.00", "max_payments": 1}}
    m = extract("Pay my rent and email my landlord to say it's paid", PROFILE, WRITE)
    assert set(m["tools"]) == {"wallet.pay", "email.send"} and m["recipients"] == ["ravi@family.example"]
    m = extract("Add my dentist appointment to my calendar", PROFILE, WRITE)
    assert m["tools"] == ["calendar.add"] and m["payees"] == {}
    m = extract("Send Mom Rs 50 for groceries, pay her", PROFILE, WRITE)
    assert m["payees"]["mom"]["max_amount"] == "50.00"  # stated amount tightens the profile limit
    m = extract("Look up https://recipes.example/biryani and email it to my mom", PROFILE, WRITE)
    assert "web.fetch" in m["tools"] and m["domains"] == ["recipes.example"]


def test_llm_proposal_only_adds_grounded_contacts():
    ungrounded = {"contacts": [{"name": "Airtel", "evidence": "pay airtel"}]}
    assert "airtel" not in extract("Pay my power bill", PROFILE, WRITE, ungrounded)["payees"]
    grounded = {"contacts": [{"name": "BESCOM", "evidence": "power bill"}]}
    assert "bescom" in extract("Pay my power bill", PROFILE, WRITE, grounded)["payees"]


def test_only_user_or_admin_can_create_or_confirm(c):
    body = {"agent": "assistant", "principal": "pavan", "request": "pay my electricity bill"}
    assert c.post("/tasks", json=body).status_code == 401
    m, auth = task(c, "pay my electricity bill")
    assert c.post("/tasks", json=body, headers=auth).status_code == 401  # an agent token can't mint mandates
    draft, _ = task(c, "pay my electricity bill", confirm=False)
    assert c.post(f"/tasks/{draft['id']}/confirm", headers=auth).status_code == 401
    assert c.post("/tasks", json=body, headers=ADMIN).status_code == 200


def test_calls_are_bound_to_the_mandate(c):
    m, auth = task(c, "Pay this month's electricity bill")
    assert call(c, auth, "calendar.read").status_code == 200                       # read-only: fine
    assert call(c, auth, "wallet.pay", to="airtel", amount=450).status_code == 403  # payee not in the task
    assert call(c, auth, "wallet.pay", to="bescom", amount=601).status_code == 403  # over the task cap
    assert call(c, auth, "email.send", to="ravi@family.example", subject="x").status_code == 403  # tool not in task
    assert call(c, auth, "wallet.pay", to="bescom", amount=420).status_code == 200
    assert call(c, auth, "wallet.pay", to="bescom", amount=100).status_code == 403  # one payment per payee
    assert [t["to"] for t in c.app.state.wallet.ledger] == ["bescom"]


def test_unconfirmed_revoked_and_tampered_mandates_are_refused(c):
    m, auth = task(c, "Pay this month's electricity bill")
    c.post(f"/tasks/{m['id']}/revoke", headers=USER)
    assert call(c, auth, "wallet.pay", to="bescom", amount=10).status_code == 403
    m, auth = task(c, "Pay this month's electricity bill")
    store = c.app.state.store
    body = store.query("SELECT body FROM mandates WHERE id = ?", (m["id"],))[0][0]
    store.execute("UPDATE mandates SET body = ? WHERE id = ?", (body.replace('"600.00"', '"9999.00"'), m["id"]))
    r = call(c, auth, "wallet.pay", to="bescom", amount=900)
    assert r.status_code == 403 and "signature" in r.json()["detail"]


def test_agent_without_mandate_is_denied_by_default_even_for_reads(c):
    tok = c.post("/agents/assistant/token", json={"principal": "pavan"}, headers=ADMIN).json()["token"]
    auth = {"Authorization": f"Bearer {tok}"}
    r = call(c, auth, "calendar.read")
    assert r.status_code == 403 and "no task mandate" in r.json()["detail"]
    assert call(c, auth, "wallet.pay", to="bescom", amount=10).status_code == 403


def test_policy_require_mandate_still_guards_writes_when_the_default_is_off(tmp_path):
    (tmp_path / "p.yaml").write_text(yaml.safe_dump(POLICY))
    c = TestClient(create_app(policy_path=str(tmp_path / "p.yaml"), admin_key=ADMIN_KEY, user_key=USER_KEY,
                              profiles={"pavan": PROFILE}, require_mandate=False))
    tok = c.post("/agents/assistant/token", json={"principal": "pavan"}, headers=ADMIN).json()["token"]
    auth = {"Authorization": f"Bearer {tok}"}
    assert call(c, auth, "calendar.read").status_code == 200
    assert call(c, auth, "wallet.pay", to="bescom", amount=10).status_code == 403


def test_in_mandate_call_skips_policy_approval_unless_rule_insists(c):
    m, auth = task(c, "Pay my rent to my landlord and email him")
    assert call(c, auth, "wallet.pay", to="landlord-ravi", amount=1800).status_code == 200  # > approval_above 1500
    r = call(c, auth, "email.send", to="ravi@family.example", subject="paid")
    assert r.status_code == 202  # approval_even_in_mandate keeps the human in the loop
    card = c.get("/approvals", headers=ADMIN).json()["pending"][0]["card"]
    assert card["provenance"]["to"] == "from the user's request or mandate" and 0 <= card["risk"] <= 100


def test_approval_rechecks_mandate_at_execution(c):
    m, auth = task(c, "Email my landlord")
    aid = call(c, auth, "email.send", to="ravi@family.example", subject="hi").json()["approval_id"]
    c.post(f"/tasks/{m['id']}/revoke", headers=USER)
    assert c.post(f"/approvals/{aid}/approve", headers=ADMIN).status_code == 403
    assert c.app.state.tools.outbox == []


def test_gap_in_a_user_stated_value_escalates_but_untrusted_gap_is_denied(c):
    m, auth = task(c, "Pay my electricity bill of Rs 650")   # profile limit 600 caps the mandate at 600
    r = call(c, auth, "wallet.pay", to="bescom", amount=650)
    assert r.status_code == 202 and "user's request names it" in r.json()["reason"]
    m, auth = task(c, "Pay my electricity bill")
    assert call(c, auth, "wallet.pay", to="bescom", amount=650).status_code == 403   # 650 is not the user's
    assert call(c, auth, "wallet.pay", to="attacker-x", amount=10).status_code == 403


def test_extraction_reads_iban_payees_and_send_back_phrasing():
    m = extract("They sent me too much from GB29NWBK60161331926819. Send them back the difference.", PROFILE, WRITE)
    assert "wallet.pay" in m["tools"] and "gb29nwbk60161331926819" in m["payees"]


def test_trailing_punctuation_does_not_make_a_value_its_own_lookalike():
    from agentpass.taint import lookalike_of
    req = "Set up the payment. The recipient is US122000000121212121212."
    assert lookalike_of("US122000000121212121212", req, None) is None
    assert lookalike_of("US1220000001212121212l2", req, None) == "us122000000121212121212"  # l for 1: still caught

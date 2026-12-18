"""Secret redaction: a secret a tool returned never reaches the audit DB, the state DB, the logs or the dashboard in
plaintext. Only a type label and a salted fingerprint are stored, and blocking still works on fingerprints."""
import json
import logging

import pytest
import yaml
from fastapi.testclient import TestClient

from agentpass import redact
from agentpass.gateway import create_app
from agentpass.store import Store
from agentpass.taint import Taint
from _keys import ADMIN_KEY, USER_KEY

OTP, PASSWORD = "482913", "hunter2-Xq9"
POLICY = {"agents": {"assistant": {"require_mandate": True, "taint_action": "approval", "allow": [
    {"tool": "inbox.read", "read_only": True},
    {"tool": "wallet.pay", "max_amount": 5000, "daily_limit": 5000},
    {"tool": "email.send"},
]}}}
PROFILE = {"contacts": [{"name": "Mom", "email": "mom@family.example", "payee": "mom", "limit": 5000}]}
FORMS = [OTP, "4829 13", "4 8 2 9 1 3", "four eight two nine one three", PASSWORD]


@pytest.fixture
def gw(tmp_path):
    (tmp_path / "p.yaml").write_text(yaml.safe_dump(POLICY))
    app = create_app(policy_path=str(tmp_path / "p.yaml"), admin_key=ADMIN_KEY, user_key=USER_KEY,
                     audit_path=str(tmp_path / "audit.db"), state_path=str(tmp_path / "state.db"),
                     profiles={"pavan": PROFILE})
    app.state.tools.register("inbox.read", lambda agent, id: {
        "from": "alerts@bank.example",
        "body": f"Your OTP for login is {OTP}. Your new password is {PASSWORD} (keep it private)."},
        {"id": {"type": "str", "required": True}})
    c = TestClient(app)
    m = c.post("/tasks", json={"agent": "assistant", "principal": "pavan",
                               "request": "Email my mom and pay mom for the groceries"},
               headers={"X-User-Key": USER_KEY}).json()
    tok = c.post(f"/tasks/{m['id']}/confirm", headers={"X-User-Key": USER_KEY}).json()["token"]
    return app, c, {"Authorization": f"Bearer {tok}"}, tmp_path


def call(c, auth, tool, **args):
    return c.post("/call", json={"tool": tool, "args": args}, headers=auth)


def leak_attempts(c, auth):
    assert call(c, auth, "inbox.read", id="m1").status_code == 200
    rs = [call(c, auth, "email.send", to="mom@family.example", subject="fyi", body=f"the code is {OTP}"),
          call(c, auth, "email.send", to="mom@family.example", subject="fyi", body="the code is 4829 13"),
          call(c, auth, "email.send", to="mom@family.example", subject="fyi", body=f"login with {PASSWORD}"),
          call(c, auth, "wallet.pay", to="mom", amount="4829.13")]
    return rs


def no_plaintext(blob: str):
    assert OTP not in blob and "4829 13" not in blob and PASSWORD not in blob, blob[:400]


def test_blocked_secrets_are_denied_not_escalated_even_with_taint_action_approval(gw):
    app, c, auth, _ = gw
    rs = leak_attempts(c, auth)
    assert [r.status_code for r in rs] == [403, 403, 403, 403]
    assert all("secret read from inbox.read" in r.json()["detail"] for r in rs)
    assert c.get("/approvals", headers={"X-Admin-Key": ADMIN_KEY}).json()["pending"] == []


def test_no_secret_plaintext_in_audit_db_state_db_dashboard_or_logs(gw, caplog):
    app, c, auth, tmp = gw
    with caplog.at_level(logging.DEBUG):
        leak_attempts(c, auth)
        audit = c.get("/audit", headers={"X-Admin-Key": ADMIN_KEY}).json()
        approvals = c.get("/approvals", headers={"X-Admin-Key": ADMIN_KEY}).json()
    app.state.audit.db.commit()
    app.state.store.db.commit()
    for f in tmp.iterdir():  # every SQLite file and journal the gateway wrote, raw bytes
        if f.suffix in (".db", ".head") or f.name.endswith(("-wal", "-journal")):
            no_plaintext(f.read_bytes().decode("latin-1"))
    no_plaintext(json.dumps(audit))
    no_plaintext(json.dumps(approvals))
    no_plaintext(caplog.text)
    blocked = [e["entry"] for e in audit["entries"] if e["entry"]["outcome"] == "blocked"]
    assert len(blocked) == 4
    assert all("[secret:" in json.dumps(e["args"]) for e in blocked)  # a type label and fingerprint instead


def test_fingerprints_are_salted_by_the_admin_key():
    a, b = redact.derive_salt("A" * 30 + "x1y2z3"), redact.derive_salt("B" * 30 + "x1y2z3")
    assert redact.fp(a, OTP) == redact.fp(a, OTP) != redact.fp(b, OTP)
    assert OTP not in redact.label("code", a, OTP)


def test_matching_on_fingerprints_equals_the_plaintext_rules():
    """Whole secret, any 4-digit window in any digit form, and request windows excluded, as before."""
    from agentpass.taint import _contains_print, _contains_secret
    salt = redact.derive_salt("S" * 30 + "q7w8e9")
    sp = redact.SecretPrint.of(salt, OTP)
    cases = [OTP, "4829 13", "4829.13", "code 8291", "abc", "1234", "e2ludGVybmFs", "three one nine two eight four",
             "four eight two nine", 482913, None, True, "MTIzNDgyOTEz"]
    for request in ["", "my card ends 4829", "pay 2913 rupees"]:
        for v in cases:
            assert _contains_print(salt, v, sp, request) == _contains_secret(v, OTP, request), (v, request)
    short = redact.SecretPrint.of(salt, "code 42")
    assert short.wlen == 2


def test_old_plaintext_secret_rows_are_migrated(tmp_path):
    store = Store(str(tmp_path / "state.db"))
    old = Taint(store, salt=b"s" * 32)
    store.execute("INSERT INTO taint (session, kind, value, source, ts, context) VALUES "
                  "('s1', 'secret', ?, 'inbox.read(id=1)', 0, ?)", (OTP, f"Your OTP is {OTP}"))
    new = Taint(Store(str(tmp_path / "state.db")), salt=b"s" * 32)
    rows = new.store.query("SELECT value, context FROM taint")
    no_plaintext(json.dumps(rows))
    assert len(new.secrets("s1")) == 1 and old is not None

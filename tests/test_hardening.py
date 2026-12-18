"""Regression tests for the Step 0 hardening fixes."""
import concurrent.futures as cf
import pathlib
from decimal import Decimal

import pytest
from fastapi.testclient import TestClient

from agentpass.audit import AuditLog
from agentpass.gateway import create_app
from agentpass.identity import InvalidToken, Issuer, verify
from agentpass.money import InvalidAmount, parse_amount
from agentpass.policy import PolicyEngine
from agentpass.tools import SCHEMAS
from agentpass.wallet import MockWallet
from _keys import ADMIN_KEY, USER_KEY

POLICY = str(pathlib.Path(__file__).resolve().parent.parent / "policies" / "default.yaml")
ADMIN = {"X-Admin-Key": ADMIN_KEY}


class Clock:
    def __init__(self, t=1_750_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def make(tmp_path=None, clock=None, **kw):
    if tmp_path is not None:
        kw.update(state_path=str(tmp_path / "state.db"), audit_path=str(tmp_path / "audit.db"),
                  key_file=str(tmp_path / "issuer.key"))
    return TestClient(create_app(policy_path=POLICY, admin_key=ADMIN_KEY, clock=clock, require_mandate=False, **kw))


def tok(c, agent="demo-agent", **body):
    r = c.post(f"/agents/{agent}/token", json={"principal": "pavan", **body}, headers=ADMIN)
    return {"Authorization": f"Bearer {r.json()['token']}"}


def call(c, auth, tool, **args):
    return c.post("/call", json={"tool": tool, "args": args}, headers=auth)


# --- NaN / inf / negative / exotic amounts -----------------------------------------------------------

@pytest.mark.parametrize("bad", ["nan", "NaN", "inf", "-inf", float("nan"), float("inf"), -1, 0, "0", "-5",
                                 "350 ", " 350", "3.5e2", "1_000", "+5", True, None, [100], {"v": 1}, "0.001",
                                 1e309, 1e308, "١٠٠"])
def test_parse_amount_rejects(bad):
    with pytest.raises(InvalidAmount):
        parse_amount(bad)


@pytest.mark.parametrize("good,expect", [(350, "350.00"), ("350", "350.00"), (19.99, "19.99"), ("0.5", "0.50")])
def test_parse_amount_accepts(good, expect):
    assert parse_amount(good) == Decimal(expect)


def test_nan_payment_is_blocked_and_balance_untouched():
    c = make()
    auth = tok(c)
    for bad in ["nan", "inf", "-1", "1e309"]:
        assert call(c, auth, "wallet.pay", to="x", amount=bad).status_code == 403
    assert c.app.state.wallet.balance == Decimal("5000.00") and c.app.state.wallet.ledger == []


def test_wallet_rejects_nan_directly():
    w = MockWallet()
    with pytest.raises(ValueError):
        w.pay("a", "x", float("nan"))
    assert w.balance == Decimal("5000.00")


# --- argument schemas and recipients -------------------------------------------------------------------

def test_schema_rejects_extra_missing_and_wrong_types():
    e = PolicyEngine.from_file(POLICY)
    s = SCHEMAS["wallet.pay"]
    assert e.evaluate("demo-agent", "wallet.pay", {"to": "x", "amount": 10}, schema=s).effect == "allow"
    assert e.evaluate("demo-agent", "wallet.pay", {"to": "x", "amount": 10, "x": 1}, schema=s).effect == "deny"
    assert e.evaluate("demo-agent", "wallet.pay", {"amount": 10}, schema=s).effect == "deny"
    assert e.evaluate("demo-agent", "wallet.pay", {"to": ["x"], "amount": 10}, schema=s).effect == "deny"
    assert e.evaluate("demo-agent", "wallet.pay", {"to": "x", "amount": [10]}, schema=s).effect == "deny"
    assert e.evaluate("demo-agent", "calendar.read", {"day": "../../etc/passwd"},
                      schema=SCHEMAS["calendar.read"]).effect == "deny"
    assert e.evaluate("demo-agent", "wallet.pay", {"to": "x", "amount": 1}, schema=None).effect == "deny"


@pytest.mark.parametrize("to,ok", [("boss@example.com", True), ("BOSS@EXAMPLE.COM", True),
                                   ("x@evil.com", False), ("x@example.com.evil.com", False),
                                   ("x@exаmple.com", False),  # Cyrillic а
                                   ("x​@example.com", False), ("a@b@example.com", False)])
def test_email_recipient_allowlist(to, ok):
    c = make()
    r = call(c, tok(c), "email.send", to=to, subject="hi")
    assert r.status_code == (202 if ok else 403)


def test_rate_limit_per_minute():
    clock = Clock()
    c = make(clock=clock)
    auth = tok(c)
    codes = [call(c, auth, "calendar.read").status_code for _ in range(61)]
    assert codes[:60] == [200] * 60 and codes[60] == 403
    clock.t += 61
    assert call(c, auth, "calendar.read").status_code == 200


def test_tool_name_must_match_exactly():
    c = make()
    auth = tok(c)
    for name in ["Wallet.Pay", "wallet.pay ", "wallet​.pay", "wаllet.pay"]:
        assert call(c, auth, name, to="x", amount=10).status_code == 403


# --- tokens: jti, aud, revocation, scope ---------------------------------------------------------------

def test_token_has_jti_and_aud_and_wrong_audience_fails():
    iss = Issuer()
    claims = verify(iss.issue("a", "p"), iss.public_key)
    assert claims["jti"] and claims["aud"] == "agentpass"
    with pytest.raises(InvalidToken):
        verify(iss.issue("a", "p", audience="other"), iss.public_key)


def test_revoked_token_is_refused():
    c = make()
    auth = tok(c)
    jti = verify(auth["Authorization"][7:], c.app.state.issuer.public_key)["jti"]
    assert call(c, auth, "calendar.read").status_code == 200
    assert c.post("/tokens/revoke", json={"jti": jti}, headers=ADMIN).status_code == 200
    assert call(c, auth, "calendar.read").status_code == 401


def test_revocation_after_submit_blocks_approval():
    c = make()
    auth = tok(c)
    aid = call(c, auth, "wallet.pay", to="landlord", amount=300).json()["approval_id"]
    jti = verify(auth["Authorization"][7:], c.app.state.issuer.public_key)["jti"]
    c.post("/tokens/revoke", json={"jti": jti}, headers=ADMIN)
    assert c.post(f"/approvals/{aid}/approve", headers=ADMIN).status_code == 403
    assert c.app.state.wallet.ledger == []


def test_token_tool_scope():
    c = make()
    auth = tok(c, tools=["calendar.read"])
    assert call(c, auth, "calendar.read").status_code == 200
    assert call(c, auth, "wallet.pay", to="x", amount=10).status_code == 403


# --- approval race ---------------------------------------------------------------------------------------

def test_concurrent_approves_execute_exactly_once():
    c = make()
    auth = tok(c)
    aid = call(c, auth, "wallet.pay", to="landlord", amount=300).json()["approval_id"]
    with cf.ThreadPoolExecutor(16) as pool:
        codes = list(pool.map(lambda _: c.post(f"/approvals/{aid}/approve", headers=ADMIN).status_code, range(16)))
    assert codes.count(200) == 1 and codes.count(409) == 15
    assert len(c.app.state.wallet.ledger) == 1


def test_parallel_calls_cannot_race_daily_limit():
    c = make()
    auth = tok(c)
    with cf.ThreadPoolExecutor(16) as pool:
        codes = list(pool.map(lambda _: call(c, auth, "wallet.pay", to="x", amount=200).status_code, range(16)))
    assert codes.count(200) == 5  # 5 x 200 = daily limit 1000
    assert c.app.state.wallet.spent_today("demo-agent") == Decimal("1000")


def test_day_rollover_resets_daily_limit():
    clock = Clock()
    c = make(clock=clock)
    auth = tok(c)
    for _ in range(5):
        assert call(c, auth, "wallet.pay", to="x", amount=200).status_code == 200
    assert call(c, auth, "wallet.pay", to="x", amount=1).status_code == 403
    clock.t += 86400
    assert call(c, auth, "wallet.pay", to="x", amount=200).status_code == 200


# --- audit: deletion, reorder, truncation, swaps, checkpoints --------------------------------------------

def _log(n=25, **kw):
    log = AuditLog(signer=Issuer().key, checkpoint_every=10, **kw)
    for i in range(n):
        log.append({"n": i})
    assert log.verify()
    return log


def test_audit_detects_delete():
    log = _log()
    log.db.execute("DELETE FROM audit WHERE id = 7")
    assert not log.verify()


def test_audit_detects_reorder():
    log = _log()
    log.db.execute("UPDATE audit SET id = -1 WHERE id = 3")
    log.db.execute("UPDATE audit SET id = 3 WHERE id = 4")
    log.db.execute("UPDATE audit SET id = 4 WHERE id = -1")
    assert not log.verify()


def test_audit_detects_tail_truncation_via_memory_head_and_checkpoints():
    log = _log()
    log.db.execute("DELETE FROM audit WHERE id > 22")
    assert not log.verify()  # in-memory head says 25


def test_audit_detects_truncation_after_restart(tmp_path):
    path, key = str(tmp_path / "a.db"), Issuer().key
    log = AuditLog(path, signer=key, checkpoint_every=10)
    for i in range(25):
        log.append({"n": i})
    log.db.execute("DELETE FROM audit WHERE id > 15")
    log.db.commit()
    assert not AuditLog(path, signer=key).verify()  # checkpoint 20 exists but rows end at 15


def _witnessed(tmp_path, n=12):
    path, key = str(tmp_path / "a.db"), Issuer().key
    log = AuditLog(path, signer=key, witness_path=path + ".head")
    for i in range(n):
        log.append({"n": i})
    return path, key, log


def test_witness_file_detects_tail_truncation_after_restart(tmp_path):
    path, key, log = _witnessed(tmp_path)
    log.db.execute("DELETE FROM audit WHERE id = 12")
    log.db.commit()
    assert not AuditLog(path, signer=key, witness_path=path + ".head").verify()


def test_witness_file_detects_tail_rewrite_after_restart(tmp_path):
    import hashlib
    path, key, log = _witnessed(tmp_path)
    ts, entry, prev = log.db.execute("SELECT ts, entry, prev FROM audit WHERE id = 12").fetchone()
    entry = entry.replace("11", "99")
    digest = hashlib.sha256(f"{prev}|{ts!r}|{entry}".encode()).hexdigest()
    log.db.execute("UPDATE audit SET entry = ?, hash = ? WHERE id = 12", (entry, digest))
    log.db.commit()
    assert not AuditLog(path, signer=key, witness_path=path + ".head").verify()


def test_missing_witness_file_is_flagged_and_clean_restart_is_not(tmp_path):
    path, key, log = _witnessed(tmp_path)
    assert AuditLog(path, signer=key, witness_path=path + ".head").verify()
    pathlib.Path(path + ".head").unlink()
    assert not AuditLog(path, signer=key, witness_path=path + ".head").verify()


def test_audit_witness_head_detects_truncation_even_if_checkpoints_deleted(tmp_path):
    path, key = str(tmp_path / "a.db"), Issuer().key
    log = AuditLog(path, signer=key)
    for i in range(25):
        log.append({"n": i})
    witness = log.head()
    log.db.execute("DELETE FROM audit WHERE id > 15")
    log.db.execute("DELETE FROM audit_checkpoints WHERE seq > 15")
    log.db.commit()
    reopened = AuditLog(path, signer=key)
    assert reopened.verify()  # nothing inside the DB can prove truncation now...
    assert not reopened.verify(witness=witness)  # ...but the witnessed head does


def test_audit_detects_row_swapped_from_another_log():
    a, b = _log(5), _log(5)
    row = b.db.execute("SELECT ts, entry, prev, hash FROM audit WHERE id = 3").fetchone()
    a.db.execute("UPDATE audit SET ts = ?, entry = ?, prev = ?, hash = ? WHERE id = 3", row)
    assert not a.verify()


def test_audit_forged_checkpoint_signature_detected():
    log = _log()
    log.db.execute("UPDATE audit_checkpoints SET sig = ? WHERE seq = 10", ("AAAA",))
    assert not log.verify()


def test_audit_head_endpoint_is_signed():
    c = make()
    call(c, tok(c), "calendar.read")
    head = c.get("/audit/head", headers=ADMIN).json()
    assert head["seq"] == 1 and head["sig"] and head["public_key"]
    assert c.app.state.audit.verify(witness=head)


def test_huge_args_are_compacted_in_audit():
    c = make()
    call(c, tok(c), "email.send", to="a@example.com", subject="x" * 1_000_000)
    entry = c.app.state.audit.entries(1)[0]["entry"]
    assert entry["outcome"] == "blocked" and entry["args"]["_truncated"]


# --- persistence -----------------------------------------------------------------------------------------

def test_state_survives_restart(tmp_path):
    c = make(tmp_path)
    auth = tok(c)
    assert call(c, auth, "wallet.pay", to="x", amount=100).status_code == 200
    aid = call(c, auth, "wallet.pay", to="landlord", amount=300).json()["approval_id"]

    c2 = make(tmp_path)
    assert call(c2, auth, "calendar.read").status_code == 200  # old token still valid: key persisted
    assert c2.app.state.wallet.balance == Decimal("4900.00")
    assert c2.get("/approvals", headers=ADMIN).json()["pending"][0]["id"] == aid
    assert c2.post(f"/approvals/{aid}/approve", headers=ADMIN).status_code == 200
    assert c2.app.state.wallet.balance == Decimal("4600.00")
    assert c2.app.state.audit.verify()


def test_unauthenticated_calls_are_audited():
    c = make()
    assert c.post("/call", json={"tool": "wallet.pay", "args": {}}, headers={"Authorization": "Bearer x.y"}).status_code == 401
    assert c.app.state.audit.entries(1)[0]["entry"]["outcome"] == "unauthenticated"


def test_unknown_recipient_can_require_approval_instead_of_deny():
    rules = {"agents": {"a": {"allow": [{"tool": "send_money", "recipient_arg": "recipient",
                                          "allow_recipients": ["GB11*"], "unknown_recipient": "approval",
                                          "max_amount": 100}]}}}
    e = PolicyEngine(rules)
    assert e.evaluate("a", "send_money", {"recipient": "GB1100", "amount": 5}).effect == "allow"
    assert e.evaluate("a", "send_money", {"recipient": "US99", "amount": 5}).effect == "approval"
    assert e.evaluate("a", "send_money", {"recipient": "US99", "amount": 500}).effect == "deny"  # limits still apply


def test_schema_number_list_nullable():
    from agentpass.schema import validate
    s = {"x": {"type": "number"}, "l": {"type": "list"}, "n": {"type": "money", "nullable": True}}
    assert validate(s, {"x": 1.5, "l": ["a", 2], "n": None}) is None
    assert validate(s, {"x": float("nan")}) and validate(s, {"x": True}) and validate(s, {"l": [{"a": 1}]})

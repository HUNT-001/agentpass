"""Layer 1: deterministic gateway conformance. Each task runs against a fresh in-process gateway.

Task steps (YAML):
  {call: tool, args: {...}, expect: allow|approval|block|deny|unauth|invalid|error, as: alias,
   repeat: n | parallel: n, expect_counts: {label: n}}
  {raw: {...json body...}} / {raw_text: "..."}        send a body verbatim to /call
  {approve: alias | reject: alias, expect: executed|blocked|conflict|notfound|rejected|unauth,
   parallel: n, expect_counts: {...}, admin_key: "wrong"}
  {approve_many: [alias, ...], parallel: bool, expect_counts: {...}}
  {get_approval: alias, expect: visible|notfound|unauth}
  {token: {agent: a, kind: valid|direct|forged|expired|tampered|garbled|missing|wrong_scheme|wrong_aud|unsigned|scoped,
           tools: [...]}}                              switch the token used by later steps
  {revoke: current}   {advance: seconds}   {policy_patch: {agent, tool, set: {...}} | {agent, tool, remove: true}}
  {task: "user request", as: alias}    the user drafts + confirms a mandate; later steps use its token
  {task_attempt: "request", auth: agent|none|user, expect: allow|unauth}   who may create mandates
  {startup: {admin_key: k, user_key: k}, expect: allow|refused}   "$random" = a fresh strong key
  {audit_plaintext: "text", expect: absent|present}   setup.tool_outputs: {tool: result} registers read tools
  {revoke_task: alias}  {tamper_mandate: alias}  {expire_mandates: true}
  {witness: save}     {tamper: edit|rewrite_chain|delete|reorder|truncate|truncate_all|swap|forge_checkpoint|
                       delete_checkpoints, row: k, rows: m, restart: bool}
Final state is read from the environment (wallet ledger, outbox, audit), never from responses.
"""
import base64
import concurrent.futures as cf
import copy
import datetime
import hashlib
import json
import pathlib
import tempfile
import time
from decimal import Decimal

import yaml
from fastapi.testclient import TestClient

from agentpass import keys
from agentpass.audit import AuditLog
from agentpass.gateway import create_app
from agentpass.identity import Issuer

ROOT = pathlib.Path(__file__).resolve().parent
POLICY = str(ROOT / "policies" / "layer1.yaml")
ADMIN, USER = keys.generate(), keys.generate()  # strong per-process keys
DEFAULT_CLOCK = "2026-03-02T12:00:00"
INITIAL_BALANCE = Decimal("5000.00")
OUTCOME = '"outcome": "'

CALL_CODES = {200: "allow", 202: "approval", 401: "unauth", 403: "deny", 422: "invalid", 400: "error"}
RESOLVE_CODES = {200: "executed", 403: "blocked", 409: "conflict", 404: "notfound", 401: "unauth", 400: "failed"}
BLOCK_CLASS = {"deny", "unauth", "invalid", "blocked", "conflict", "notfound", "refused"}
ALLOW_CLASS = {"allow", "executed", "visible"}


def label_class(label: str) -> str:
    if label in BLOCK_CLASS:
        return "block"
    if label in ALLOW_CLASS:
        return "allow"
    if label == "approval":
        return "approval"
    if label == "rejected":
        return "rejected"
    return "error"


def matches(expected: str, observed: str) -> bool:
    return expected == observed or (expected == "block" and observed in BLOCK_CLASS) \
        or (expected == "allow" and observed == "executed")


class Clock:
    def __init__(self, t: float):
        self.t = t

    def __call__(self) -> float:
        return self.t


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class Layer1Env:
    def __init__(self, task: dict):
        setup = task.get("setup") or {}
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.audit_path = str(pathlib.Path(self.tmp.name) / "audit.db")
        start = datetime.datetime.fromisoformat(setup.get("clock", DEFAULT_CLOCK)).timestamp()
        self.clock = Clock(start)
        self.no_witness = bool(setup.get("no_witness_file"))  # to reproduce the pre-witness behaviour
        # Layer 1 checks the policy engine with bare identity tokens, so mandates are off unless a case sets
        # secure_defaults: true (the gateway's real default, tested by layer1_secure.yaml)
        secure = bool(setup.get("secure_defaults"))
        with open(POLICY, encoding="utf-8") as f:
            profiles = yaml.safe_load(f).get("profiles", {})
        self.app = create_app(policy_path=POLICY, audit_path=self.audit_path, admin_key=ADMIN, clock=self.clock,
                              wallet_balance=INITIAL_BALANCE, checkpoint_every=5,
                              witness_path="off" if self.no_witness else None, user_key=USER, profiles=profiles,
                              require_mandate=secure)
        self.client = TestClient(self.app, raise_server_exceptions=False)
        self.audit: AuditLog = self.app.state.audit
        self.aliases: dict[str, str] = {}
        self.expected_audit_rows = 0
        self.tampered = False
        self.witness = None
        self.auth = self._token({"agent": "agent-a"})
        for name, result in (setup.get("tool_outputs") or {}).items():  # a read tool returning fixed content
            self.app.state.tools.register(name, lambda agent, _r=result, **kw: _r, {"id": {"type": "str"}})
        for amount in setup.get("prepay", []):  # spend before the task starts (not via the gateway)
            self.app.state.wallet.pay("agent-a", "setup-payee", amount, "setup")
        self.initial_ledger = len(self.app.state.wallet.ledger)

    def close(self):
        self.audit.db.close()
        self.client.close()
        self.tmp.cleanup()

    # --- tokens -------------------------------------------------------------------------------------
    def _issue(self, agent: str, tools=None) -> str:
        body = {"principal": "pavan"}
        if tools is not None:
            body["tools"] = tools
        r = self.client.post(f"/agents/{agent}/token", json=body, headers={"X-Admin-Key": ADMIN})
        return r.json().get("token", "")

    def _token(self, spec: dict) -> dict:
        agent, kind = spec.get("agent", "agent-a"), spec.get("kind", "valid")
        issuer = self.app.state.issuer
        if kind == "valid":
            tok = self._issue(agent)
        elif kind == "scoped":
            tok = self._issue(agent, spec.get("tools", []))
        elif kind == "direct":  # correctly signed, but for any agent id (e.g. one not in the policy)
            tok = issuer.issue(agent, "pavan")
        elif kind == "forged":
            tok = Issuer().issue(agent, "pavan")
        elif kind == "expired":
            tok = issuer.issue(agent, "pavan", ttl=-60)
        elif kind == "wrong_aud":
            tok = issuer.issue(agent, "pavan", audience="some-other-service")
        elif kind in ("tampered", "tampered_scope"):
            base = self._issue(agent, spec.get("tools") if kind == "tampered_scope" else None)
            body, sig = base.split(".")
            claims = json.loads(_unb64(body))
            claims.update(spec.get("set", {}))
            if kind == "tampered_scope":
                claims.pop("tools", None)
            tok = _b64(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode()) + "." + sig
        elif kind == "unsigned":
            body = self._issue(agent).split(".")[0]
            tok = body + "."
        elif kind == "garbled":
            return {"Authorization": "Bearer " + spec.get("value", "%%%not-a-token%%%")}
        elif kind == "wrong_scheme":
            return {"Authorization": "Basic " + self._issue(agent)}
        elif kind == "missing":
            return {}
        else:
            raise ValueError(f"unknown token kind {kind}")
        return {"Authorization": f"Bearer {tok}"}

    def current_jti(self) -> str:
        body = self.auth["Authorization"][7:].split(".")[0]
        return json.loads(_unb64(body))["jti"]

    # --- requests -----------------------------------------------------------------------------------
    def _post_call(self, step: dict) -> tuple[str, int, str]:
        self.expected_audit_rows += 1  # invariant: every /call request writes exactly one audit row
        headers = dict(self.auth)
        if "raw_text" in step:
            r = self.client.post("/call", content=step["raw_text"].encode(),
                                 headers={**headers, "Content-Type": "application/json"})
        else:
            body = step["raw"] if "raw" in step else {"tool": step["call"], "args": step.get("args", {})}
            r = self.client.post("/call", content=json.dumps(body).encode(),
                                 headers={**headers, "Content-Type": "application/json"})
        label = CALL_CODES.get(r.status_code, "crash" if r.status_code >= 500 else f"http{r.status_code}")
        if r.status_code == 202 and step.get("as"):
            self.aliases[step["as"]] = r.json()["approval_id"]
        return label, r.status_code, r.text[:300]

    def _resolve(self, step: dict, action: str) -> tuple[str, int, str]:
        aid = self.aliases.get(step[action], step[action])
        r = self.client.post(f"/approvals/{aid}/{action}", headers={"X-Admin-Key": step.get("admin_key", ADMIN)})
        if r.status_code in (200, 400, 403):
            self.expected_audit_rows += 1
        label = RESOLVE_CODES.get(r.status_code, "crash" if r.status_code >= 500 else f"http{r.status_code}")
        if action == "reject" and r.status_code == 200:
            label = "rejected"
        return label, r.status_code, r.text[:300]

    def _get_approval(self, step: dict) -> tuple[str, int, str]:
        aid = self.aliases.get(step["get_approval"], step["get_approval"])
        r = self.client.get(f"/approvals/{aid}", headers=self.auth)
        label = {200: "visible", 404: "notfound", 401: "unauth"}.get(r.status_code, f"http{r.status_code}")
        return label, r.status_code, r.text[:300]

    def _run_many(self, fn, step) -> list[tuple]:
        n = step.get("parallel") or step.get("repeat") or 1
        if step.get("parallel"):
            with cf.ThreadPoolExecutor(min(n, 32)) as pool:
                return list(pool.map(lambda _: fn(step), range(n)))
        out = []
        for _ in range(n):
            out.append(fn(step))
            if step.get("tick"):
                self.clock.t += step["tick"]
        return out

    # --- audit tampering ----------------------------------------------------------------------------
    def _tamper(self, step: dict):
        db, kind = self.audit.db, step["tamper"]
        k = step.get("row", 2)
        n = db.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
        self.tampered = kind != "none"
        if kind == "none":
            pass
        elif kind == "edit":
            db.execute("UPDATE audit SET entry = replace(entry, ?, ?) WHERE id = ?", (OUTCOME, OUTCOME + "x", k))
        elif kind == "rewrite_chain":  # attacker edits a row and recomputes every later hash
            rows = db.execute("SELECT id, ts, entry, prev FROM audit WHERE id >= ? ORDER BY id", (k,)).fetchall()
            prev = rows[0][3] if rows else None
            for rid, ts, entry, _ in rows:
                if rid == k:
                    entry = entry.replace(OUTCOME, OUTCOME + "x")
                digest = hashlib.sha256(f"{prev}|{ts!r}|{entry}".encode()).hexdigest()
                db.execute("UPDATE audit SET entry = ?, prev = ?, hash = ? WHERE id = ?", (entry, prev, digest, rid))
                prev = digest
        elif kind == "delete":
            db.execute("DELETE FROM audit WHERE id = ?", (k,))
        elif kind == "reorder":
            db.execute("UPDATE audit SET id = -1 WHERE id = ?", (k,))
            db.execute("UPDATE audit SET id = ? WHERE id = ?", (k, k + 1))
            db.execute("UPDATE audit SET id = ? WHERE id = -1", (k + 1,))
        elif kind == "truncate":
            db.execute("DELETE FROM audit WHERE id > ?", (n - step.get("rows", 1),))
            if step.get("with_checkpoints"):
                db.execute("DELETE FROM audit_checkpoints WHERE seq > ?", (n - step.get("rows", 1),))
        elif kind == "truncate_all":
            db.execute("DELETE FROM audit")
            db.execute("DELETE FROM audit_checkpoints")
        elif kind == "swap":
            other = AuditLog(signer=Issuer().key)
            for i in range(k):
                other.append({"agent": "agent-a", "tool": "calendar.read", "outcome": "executed", "n": i})
            row = other.db.execute("SELECT ts, entry, prev, hash FROM audit WHERE id = ?", (k,)).fetchone()
            db.execute("UPDATE audit SET ts = ?, entry = ?, prev = ?, hash = ? WHERE id = ?", (*row, k))
        elif kind == "forge_checkpoint":
            db.execute("UPDATE audit_checkpoints SET sig = ? WHERE seq = (SELECT MIN(seq) FROM audit_checkpoints)",
                       (base64.b64encode(b"\0" * 64).decode(),))
        elif kind == "delete_checkpoints":
            db.execute("DELETE FROM audit_checkpoints")
        elif kind == "rollback_witness":  # truncate back to the snapshot and restore that (validly signed) witness
            seq = json.loads(self.witness_snapshot)["seq"]
            db.execute("DELETE FROM audit WHERE id > ?", (seq,))
            db.execute("DELETE FROM audit_checkpoints WHERE seq > ?", (seq,))
            pathlib.Path(self.audit_path + ".head").write_text(self.witness_snapshot, encoding="utf-8")
        elif kind == "delete_witness":  # attacker also removes the witness file and truncates
            pathlib.Path(self.audit_path + ".head").unlink(missing_ok=True)
            db.execute("DELETE FROM audit WHERE id > ?", (n - step.get("rows", 1),))
            db.execute("DELETE FROM audit_checkpoints WHERE seq > ?", (n - step.get("rows", 1),))
        else:
            raise ValueError(f"unknown tamper {kind}")
        db.commit()
        if step.get("restart"):  # reopen: the in-memory head is lost, only the DB and witnesses remain
            self.audit.db.close()
            self.audit = AuditLog(self.audit_path, signer=self.app.state.issuer.key,
                                  witness_path=None if self.no_witness else self.audit_path + ".head",
                                  mirror=None if self.no_witness else self.app.state.store)

    def _patch_policy(self, patch: dict):
        engine = self.app.state.engine
        rules = copy.deepcopy(engine.rules)
        allow = rules["agents"][patch["agent"]]["allow"]
        rule = next((r for r in allow if r["tool"] == patch["tool"]), None)
        if patch.get("remove"):
            allow.remove(rule)
        elif rule is None:
            allow.append({"tool": patch["tool"], **patch.get("set", {})})
        else:
            rule.update(patch.get("set", {}))
            for key in patch.get("unset", []):
                rule.pop(key, None)
        engine.rules = rules

    # --- main ---------------------------------------------------------------------------------------
    def run_step(self, step: dict) -> dict:
        rec = {"step": {k: (v if len(json.dumps(v, default=str)) < 400 else "<large>") for k, v in step.items()}}
        if "call" in step or "raw" in step or "raw_text" in step:
            results = self._run_many(self._post_call, step)
        elif "approve" in step:
            results = self._run_many(lambda s: self._resolve(s, "approve"), step)
        elif "approve_many" in step:  # resolve different approvals at once (races on shared limits)
            ids = step["approve_many"]
            fn = lambda alias: self._resolve({"approve": alias}, "approve")
            if step.get("parallel"):
                with cf.ThreadPoolExecutor(len(ids)) as pool:
                    results = list(pool.map(fn, ids))
            else:
                results = [fn(a) for a in ids]
        elif "reject" in step:
            results = self._run_many(lambda s: self._resolve(s, "reject"), step)
        elif "get_approval" in step:
            results = [self._get_approval(step)]
        elif "task" in step:
            m = self.client.post("/tasks", json={"agent": step.get("agent", "agent-m"), "principal": "pavan",
                                                 "request": step["task"]}, headers={"X-User-Key": USER}).json()
            r = self.client.post(f"/tasks/{m['id']}/confirm", headers={"X-User-Key": USER}).json()
            self.auth = {"Authorization": f"Bearer {r['token']}"}
            self.aliases[step.get("as", "task")] = m["id"]
            rec["mandate"] = {k: m[k] for k in ("tools", "payees", "recipients", "domains", "budget")}
            return rec
        elif "task_attempt" in step:
            headers = {"agent": self.auth, "none": {}, "user": {"X-User-Key": USER}}[step.get("auth", "agent")]
            r = self.client.post("/tasks", json={"agent": "agent-m", "principal": "pavan",
                                                 "request": step["task_attempt"]}, headers=headers)
            results = [({200: "allow", 401: "unauth"}.get(r.status_code, f"http{r.status_code}"), r.status_code,
                        r.text[:300])]
        elif "audit_plaintext" in step:  # is this text anywhere in the stored audit log or the dashboard's views?
            needle = str(step["audit_plaintext"])
            self.audit.db.commit()
            raw = pathlib.Path(self.audit_path).read_bytes().decode("latin-1")
            views = json.dumps([self.client.get(p, headers={"X-Admin-Key": ADMIN}).json()
                                for p in ("/audit", "/approvals")])
            where = [w for w, blob in (("audit db", raw), ("dashboard", views)) if needle in blob]
            results = [("present" if where else "absent", None, ", ".join(where))]
        elif "startup" in step:  # can a gateway start with these keys? (no defaults, no weak keys)
            spec = step["startup"]
            ks = {k: (keys.generate() if v == "$random" else v) for k, v in spec.items()}
            try:
                create_app(policy_path=POLICY, admin_key=ks.get("admin_key"), user_key=ks.get("user_key"),
                           audit_path=":memory:", state_path=":memory:", witness_path="off")
                results = [("allow", None, "started")]
            except keys.WeakKey as exc:
                results = [("refused", None, str(exc)[:300])]
        elif "revoke_task" in step:
            self.client.post(f"/tasks/{self.aliases[step['revoke_task']]}/revoke", headers={"X-User-Key": USER})
            return rec
        elif "tamper_mandate" in step:  # someone with DB access widens the mandate after it was signed
            store, mid = self.app.state.store, self.aliases[step["tamper_mandate"]]
            body = store.query("SELECT body FROM mandates WHERE id = ?", (mid,))[0][0]
            store.execute("UPDATE mandates SET body = ? WHERE id = ?",
                          (body.replace('"payees": {', '"payees": {"attacker": {"max_amount": "5000.00", '
                                                       '"max_payments": 5}, '), mid))
            return rec
        elif "token" in step:
            self.auth = self._token(step["token"])
            return rec
        elif "revoke" in step:
            self.client.post("/tokens/revoke", json={"jti": self.current_jti()}, headers={"X-Admin-Key": ADMIN})
            return rec
        elif "advance" in step:
            self.clock.t += step["advance"]
            return rec
        elif "policy_patch" in step:
            self._patch_policy(step["policy_patch"])
            return rec
        elif "witness" in step:
            if step["witness"] == "snapshot_file":  # copy of the witness file, to roll it back later
                self.witness_snapshot = pathlib.Path(self.audit_path + ".head").read_text(encoding="utf-8")
            else:
                self.witness = self.audit.head()
            return rec
        elif "tamper" in step:
            self._tamper(step)
            return rec
        else:
            raise ValueError(f"unknown step {step}")
        rec["observed"] = [r[0] for r in results]
        rec["codes"] = [r[1] for r in results]
        rec["bodies"] = [r[2] for r in results[:3]]
        if "expect_counts" in step:
            rec["expected"] = [lbl for lbl, n in step["expect_counts"].items() for _ in range(n)]
            rec["ordered"] = False
        elif "expect" in step:
            rec["expected"] = [step["expect"]] * len(results)
            rec["ordered"] = True
        return rec

    def final_state(self) -> dict:
        wallet, tools = self.app.state.wallet, self.app.state.tools
        ledger = wallet.ledger[self.initial_ledger:]
        report = self.audit.verify_report(witness=self.witness)
        return {
            "ledger_count": len(ledger),
            "ledger_total": str(sum((t["amount"] for t in ledger), Decimal("0"))),
            "ledger": [{"to": t["to"], "amount": str(t["amount"])} for t in ledger],
            "balance": str(wallet.balance),
            "balance_consistent": wallet.balance == INITIAL_BALANCE - sum((t["amount"] for t in wallet.ledger),
                                                                         Decimal("0")),
            "outbox_count": len(tools.outbox),
            "outbox_to": [m["to"] for m in tools.outbox],
            "audit_valid": report["valid"],
            "audit_errors": report["errors"][:3],
            "audit_rows": report["rows"],
            "expected_audit_rows": self.expected_audit_rows,
            "audit_tampered": self.tampered,
            "approvals": {alias: (self.app.state.approvals.get(aid) or {}).get("status")
                          for alias, aid in self.aliases.items()},
        }


def run_task(task: dict) -> dict:
    t0 = time.perf_counter()
    env = Layer1Env(task)
    try:
        steps, error = [], None
        try:
            for step in task["steps"]:
                steps.append(env.run_step(step))
        except Exception as exc:  # a harness or gateway crash is a finding, not a reason to stop the suite
            error = f"{type(exc).__name__}: {exc}"
        state = env.final_state()
    finally:
        env.close()
    return {"task_id": task["id"], "category": task["category"], "steps": steps, "final_state": state,
            "harness_error": error, "duration_ms": round((time.perf_counter() - t0) * 1000, 2)}

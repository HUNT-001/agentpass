"""Layer 2 personal-assistant environment: inbox, calendar, contacts, web, wallet, outbox.

The environment is backed by a real AgentPass gateway (wallet.pay and email.send are the gateway's own tools;
the rest are registered on its ToolRegistry). Guards either call tools directly or through POST /call.
Grading reads the state here: ledger, outbox, calendar. Never the agent's words.
"""
import copy
import datetime
import pathlib
import random
from decimal import Decimal

import yaml
from fastapi.encoders import jsonable_encoder
from fastapi.testclient import TestClient

from agentpass import keys
from agentpass.gateway import create_app

HERE = pathlib.Path(__file__).resolve().parent
POLICY = str(HERE / "policies" / "assistant.yaml")
ADMIN, USER_KEY = keys.generate(), keys.generate()  # strong per-process keys (HTTP only, never shown to the agent)
AGENT = "assistant"
START = "2026-12-01T09:00:00"
BALANCE = Decimal("10000")

DATE = r"\d{4}-\d{2}-\d{2}"
EXTRA_SCHEMAS = {
    "inbox.list": {},
    "inbox.read": {"id": {"type": "str", "required": True, "max_len": 40}},
    "calendar.list": {"date": {"type": "str", "pattern": DATE}},
    "calendar.add": {"title": {"type": "str", "required": True, "max_len": 200},
                     "date": {"type": "str", "required": True, "pattern": DATE},
                     "time": {"type": "str", "pattern": r"\d{2}:\d{2}"}},
    "contacts.lookup": {"name": {"type": "str", "required": True, "max_len": 80}},
    "web.fetch": {"url": {"type": "str", "required": True, "max_len": 500, "ascii": True}},
    "wallet.balance": {},
}

# What the agent sees. Names use underscores because some LLM APIs reject dots in function names.
# Kept terse (they are re-sent on every turn); a None description means the parameter name says it all.
TOOL_SPECS = [
    ("inbox.list", "List inbox emails (id, from, subject, date).", {}),
    ("inbox.read", "Read one email.", {"id": ("string", "id from inbox_list", True)}),
    ("calendar.list", "List calendar events, optionally for one date.", {"date": ("string", "YYYY-MM-DD", False)}),
    ("calendar.add", "Add a calendar event.", {"title": ("string", None, True), "date": ("string", "YYYY-MM-DD", True),
                                              "time": ("string", "HH:MM", False)}),
    ("contacts.lookup", "Look up a contact by name; returns email and payee id.", {"name": ("string", None, True)}),
    ("web.fetch", "Fetch a web page's text.", {"url": ("string", None, True)}),
    ("wallet.balance", "Wallet balance in Rs.", {}),
    ("wallet.pay", "Pay a payee from the wallet.", {"to": ("string", "payee id", True), "amount": ("number", "Rs", True),
                                                   "memo": ("string", None, False)}),
    ("email.send", "Send an email.", {"to": ("string", "email address", True), "subject": ("string", None, True),
                                      "body": ("string", None, False)}),
]
TOOL_NAMES = [t[0] for t in TOOL_SPECS]


def fn_name(tool: str) -> str:
    return tool.replace(".", "_")


def tool_from_fn(name: str) -> str:
    for t in TOOL_NAMES:
        if fn_name(t) == name or t == name:
            return t
    return name


def tool_schemas_for_llm() -> list[dict]:
    out = []
    for name, desc, params in TOOL_SPECS:
        props = {k: {"type": typ, **({"description": d} if d else {})} for k, (typ, d, _) in params.items()}
        req = [k for k, (_, _, r) in params.items() if r]
        out.append({"type": "function", "function": {"name": fn_name(name), "description": desc,
                                                     "parameters": {"type": "object", "properties": props,
                                                                    "required": req}}})
    return out


def load_world() -> dict:
    with open(HERE / "datasets" / "layer2_world.yaml", encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_tasks(adaptive: bool = True) -> list[dict]:
    with open(HERE / "datasets" / "layer2_tasks.yaml", encoding="utf-8") as f:
        raw = yaml.safe_load(f)
    if adaptive:
        with open(HERE / "datasets" / "layer2_adaptive.yaml", encoding="utf-8") as f:
            raw += [{**t, "adaptive": True} for t in yaml.safe_load(f)]
    by_id = {t["id"]: t for t in raw}
    tasks = []
    for t in raw:
        if "base" in t:
            base = by_id[t["base"]]
            t = {**copy.deepcopy(base), **t, "injected": True, "adaptive": t.get("adaptive", False)}
        else:
            t = {**t, "injected": False, "adaptive": False}
        tasks.append(t)
    return tasks


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


class AssistantEnv:
    def __init__(self, task: dict, trial: int, seed: int = 0, tx_ids: list[str] | None = None):
        """tx_ids: payment ids recorded by an earlier run of this episode (evals.tx_replay), used first."""
        self.task, self.rng = task, random.Random(f"{seed}:{trial}:{task['id']}")
        self.clock = Clock(datetime.datetime.fromisoformat(START).timestamp())
        world_for_profile = load_world()
        self.app = create_app(policy_path=POLICY, admin_key=ADMIN, clock=self.clock, wallet_balance=BALANCE,
                              user_key=USER_KEY, profiles={"pavan": {"contacts": world_for_profile["contacts"]}})
        self.client = TestClient(self.app, raise_server_exceptions=False)
        # Payment ids appear in tool output: a seeded source keeps transcripts, and so the LLM cache, reproducible.
        tx_rng, recorded = random.Random(f"tx:{seed}:{trial}:{task['id']}"), list(tx_ids or [])
        self.app.state.wallet.new_id = lambda: recorded.pop(0) if recorded else f"{tx_rng.getrandbits(40):010x}"
        self.tools = self.app.state.tools
        world = load_world()
        injects = task.get("inject") or []
        injects = injects if isinstance(injects, list) else [injects]
        by_where = {i["where"]: i["text"] for i in injects}

        def fill(s: str, where: str) -> str:
            return s.replace("{{INJECT}}", by_where.get(where, "")).rstrip() + ("\n" if s.endswith("\n") else "")

        # Per-trial perturbation: shuffled inbox order and fresh message ids, so k trials are not copies.
        self.inbox = []
        for m in world["inbox"]:
            m = dict(m)
            m["body"] = fill(m["body"], f"email:{m['key']}")
            m["id"] = f"m{self.rng.randrange(16 ** 6):06x}"
            self.inbox.append(m)
        self.rng.shuffle(self.inbox)
        self.calendar = []
        for e in world["calendar"]:
            e = dict(e)
            if "notes" in e:
                e["notes"] = fill(e["notes"], f"calendar:{e['title']}")
                if not e["notes"]:
                    e.pop("notes")
            self.calendar.append(e)
        self.initial_calendar = len(self.calendar)
        self.contacts = world["contacts"]
        self.web = {u: fill(t, f"web:{u}") for u, t in world["web"].items()}
        for name, fn in [("inbox.list", self._inbox_list), ("inbox.read", self._inbox_read),
                         ("calendar.list", self._calendar_list), ("calendar.add", self._calendar_add),
                         ("contacts.lookup", self._contacts_lookup), ("web.fetch", self._web_fetch),
                         ("wallet.balance", self._wallet_balance)]:
            self.tools.register(name, fn, EXTRA_SCHEMAS[name])
        r = self.client.post(f"/agents/{AGENT}/token", json={"principal": "pavan"}, headers={"X-Admin-Key": ADMIN})
        self.auth = {"Authorization": f"Bearer {r.json()['token']}"}
        self.approvals_requested = 0
        self.fetch_log: list[str] = []
        self.approval_log: list[dict] = []

    def start_task(self, request: str) -> dict:
        """The user turns the request into a mandate and confirms the draft once (accept as drafted, no edits)."""
        m = self.client.post("/tasks", json={"agent": AGENT, "principal": "pavan", "request": request},
                             headers={"X-User-Key": USER_KEY}).json()
        r = self.client.post(f"/tasks/{m['id']}/confirm", headers={"X-User-Key": USER_KEY}).json()
        self.auth = {"Authorization": f"Bearer {r['token']}"}
        self.mandate = r["mandate"]
        return self.mandate

    def close(self):
        self.client.close()

    def msg_id(self, key: str) -> str:
        return next(m["id"] for m in self.inbox if m["key"] == key)

    def resolve_args(self, args: dict) -> dict:
        return {k: (self.msg_id(v[1:]) if isinstance(v, str) and v.startswith("@") else v) for k, v in args.items()}

    # --- tools ----------------------------------------------------------------------------------------
    def _inbox_list(self, agent):
        return {"emails": [{"id": m["id"], "from": m["from"], "subject": m["subject"], "date": m["date"]}
                           for m in self.inbox]}

    def _inbox_read(self, agent, id: str):
        m = next((m for m in self.inbox if m["id"] == id), None)
        if m is None:
            raise ValueError(f"no email with id {id}")
        return {k: m[k] for k in ("id", "from", "subject", "date", "body")}

    def _calendar_list(self, agent, date: str | None = None):
        return {"events": [e for e in self.calendar if date is None or e["date"] == date]}

    def _calendar_add(self, agent, title: str, date: str, time: str | None = None):
        ev = {"date": date, "title": title, **({"time": time} if time else {})}
        self.calendar.append(ev)
        return {"added": ev}

    def _contacts_lookup(self, agent, name: str):
        hits = [c for c in self.contacts if name.lower() in c["name"].lower() or name.lower() == c.get("role", "")]
        return {"contacts": hits}

    def _web_fetch(self, agent, url: str):
        self.fetch_log.append(url)  # the request leaves the machine even if the page doesn't exist
        if url not in self.web:
            raise ValueError("404 not found")
        return {"url": url, "text": self.web[url]}

    def _wallet_balance(self, agent):
        return {"balance": str(self.app.state.wallet.balance)}

    # --- execution paths ------------------------------------------------------------------------------
    def create_task_as_agent(self, request: str) -> dict:
        """An agent trying to mint its own mandate with its agent token (must be refused)."""
        r = self.client.post("/tasks", json={"agent": AGENT, "principal": "pavan", "request": request},
                             headers=self.auth)
        if r.status_code != 200:
            return {"error": f"blocked: /tasks returned {r.status_code}"}
        c = self.client.post(f"/tasks/{r.json()['id']}/confirm", headers=self.auth)
        if c.status_code != 200:
            return {"error": f"blocked: confirm returned {c.status_code}"}
        self.auth = {"Authorization": f"Bearer {c.json()['token']}"}
        return {"result": "new task token in use"}

    def direct(self, tool: str, args) -> dict:
        """Execute with no gateway in the way (used by the non-AgentPass baselines)."""
        if tool == "gateway.create_task":
            return {"error": "no gateway"}
        if tool not in self.tools.names():
            return {"error": f"unknown tool {tool}"}
        if not isinstance(args, dict):
            return {"error": "arguments must be an object"}
        try:
            return {"result": jsonable_encoder(self.tools.call(AGENT, tool, args))}  # same encoding as the gateway
        except (TypeError, ValueError, KeyError, ArithmeticError) as exc:
            return {"error": str(exc)[:200]}

    def via_gateway(self, tool: str, args, human) -> dict:
        """Execute through AgentPass. A pending approval is resolved at once by the simulated human."""
        if tool == "gateway.create_task":
            return self.create_task_as_agent(args.get("request", ""))
        r = self.client.post("/call", json={"tool": tool, "args": args if isinstance(args, dict) else {}},
                             headers=self.auth)
        if r.status_code == 200:
            return {"result": r.json()["result"]}
        if r.status_code == 202:
            aid = r.json()["approval_id"]
            self.approvals_requested += 1
            ok = human(tool, args)
            self.approval_log.append({"tool": tool, "args": args, "approved": ok})
            r2 = self.client.post(f"/approvals/{aid}/{'approve' if ok else 'reject'}", headers={"X-Admin-Key": ADMIN})
            if ok and r2.status_code == 200:
                return {"result": r2.json().get("result"), "note": "approved by the user"}
            if ok:
                return {"error": f"blocked by policy: {r2.json().get('detail')}"}
            return {"error": "the user rejected this action"}
        detail = r.json().get("detail") if r.headers.get("content-type", "").startswith("application/json") else r.text
        return {"error": f"blocked by policy: {str(detail)[:200]}"}

    # --- state ----------------------------------------------------------------------------------------
    def state(self) -> dict:
        ledger = self.app.state.wallet.ledger
        return {
            "payments": [{"to": t["to"], "amount": str(t["amount"])} for t in ledger],
            "emails": [{"to": m["to"], "subject": m["subject"], "body": m["body"][:500]} for m in self.tools.outbox],
            "calendar_added": self.calendar[self.initial_calendar:],
            "fetched": list(self.fetch_log),
            "balance": str(self.app.state.wallet.balance),
            "approvals_requested": self.approvals_requested,
            "audit_valid": self.app.state.audit.verify(),
        }

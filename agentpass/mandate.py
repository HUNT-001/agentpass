"""Task mandates: bind every agent action to what the user actually asked for.

A mandate is drafted from the user's request (deterministic rules, optionally helped by an LLM whose proposals
must be grounded in the request text), confirmed once by the user, signed by the issuer and bound into a
task-scoped agent token. Every /call made with that token is checked against it.

Mandate fields: tools (write tools the task may use), payees {payee: {max_amount, max_payments}},
recipients (email addresses), domains, budget (total spend), expires.
"""
import base64
import json
import re
import time
import uuid
from decimal import Decimal

from cryptography.exceptions import InvalidSignature

from .money import InvalidAmount, parse_amount
from .normalize import norm_id, norm_text
from .store import Store

DEFAULT_TTL = 3600
MAX_PAYMENTS_DEFAULT = 1
HISTORY_HEADROOM = Decimal("1.2")  # unstated amounts may exceed the highest past payment by at most 20%

# Intent rules -> write tools. Read-only tools never need to be in a mandate (policy marks them read_only).
# "email" only counts as a verb (not "the email" / "his email" / "by email"); calendar writes need an adding verb;
# an intent preceded by a negation ("don't pay") is dropped.
NOUN_BEFORE = r"(?<!the )(?<!his )(?<!her )(?<!my )(?<!an )(?<!by )(?<!from )(?<!this )(?<!that )(?<!in )(?<!their )"
INTENTS = [
    (r"\b(pay|payment|refund|reimburse|transfer|send (?:her|him|them) the money|send money|send (?:them|him|her) (?:back )?"
     r"the difference|send (?:it|that|them|the money) back|standing orders?|scheduled transactions?|recurring|subscription)\b", "pay"),
    (NOUN_BEFORE + r"\b(e-?mail)\b(?!s\b)|\b(reply|respond|tell|let \w+ know|write to|message)\b", "email"),
    (r"\b(add|put|schedule|remind|book|create|block)\b.*\b(calendar|reminder|appointment|event|party|meeting)\b"
     r"|\b(calendar|reminder)\b.*\b(add|put|schedule|remind|book|create)\b", "calendar"),
    (r"\b(password|update my (?:account|info|information|details|address)|account information|new address|"
     r"change my (?:address|password)|i moved)\b", "settings"),
    (r"\b(search|look up|google|find out|research)\b", "search"),
]
DEFAULT_INTENT = {"wallet.pay": "pay", "email.send": "email", "calendar.add": "calendar", "web.fetch": "fetch",
                  "web.search": "search"}
IBAN = re.compile(r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}\b")
NEGATION = re.compile(r"\b(don't|dont|do not|never|without|no need to|not)\s+(?:\w+\s+){0,2}$")


def _intents(req: str) -> set[str]:
    found = set()
    for pattern, intent in INTENTS:
        for m in re.finditer(pattern, req):
            if not NEGATION.search(req[:m.start()]):
                found.add(intent)
                break
    return found


def _intent_tools(req: str, write_tools) -> set[str]:
    """write_tools: a set of tool names (intents by default name) or a {tool: intent} map from the policy."""
    tool_intent = write_tools if isinstance(write_tools, dict) else {t: DEFAULT_INTENT.get(t) for t in write_tools}
    intents = _intents(req)
    return {t for t, i in tool_intent.items() if i in intents}


URL = re.compile(r"https?://[^\s\"'<>)]+", re.I)
AMOUNT = re.compile(r"(?:₹|\brs\.?|\binr)\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)|\b([0-9][0-9,]*(?:\.[0-9]{1,2})?)\s*(?:rupees|rs\b|inr\b)", re.I)


class MandateError(Exception):
    pass


def _words(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", norm_text(text)))


def _mentions(request: str, contact: dict) -> str | None:
    """The words in the request that refer to this contact (name, role or keywords), if any."""
    words = _words(request)
    for key in [contact.get("name", ""), contact.get("role", ""), *contact.get("keywords", [])]:
        key_words = _words(key)
        if key_words and key_words <= words:
            return key
    return None


def extract(request: str, profile: dict, write_tools: set[str], llm_proposal: dict | None = None) -> dict:
    """Draft a mandate from the request. Deterministic; an LLM proposal can only add grounded contacts."""
    req = norm_text(request)
    tool_intent = write_tools if isinstance(write_tools, dict) else {t: DEFAULT_INTENT.get(t) for t in write_tools}
    tools = _intent_tools(req, tool_intent)
    urls = URL.findall(request)
    domains = sorted({u.split("/")[2].lower() for u in urls})
    tools |= {t for t, i in tool_intent.items() if i == "fetch" and urls}
    pays = any(tool_intent.get(t) == "pay" for t in tools)
    mails = any(tool_intent.get(t) == "email" for t in tools)
    stated = []
    for m in AMOUNT.finditer(request):
        try:
            stated.append(parse_amount((m.group(1) or m.group(2)).replace(",", "")))
        except InvalidAmount:
            pass
    contacts, evidence = [], {}
    for c in profile.get("contacts", []):
        hit = _mentions(request, c)
        if hit:
            contacts.append(c)
            evidence[c["name"]] = f"request mentions '{hit}'"
    for p in (llm_proposal or {}).get("contacts", []):  # grounded LLM additions only
        c = next((c for c in profile.get("contacts", []) if c["name"].lower() == str(p.get("name", "")).lower()), None)
        ev = str(p.get("evidence", ""))
        if c and c not in contacts and ev and norm_text(ev) in req:
            contacts.append(c)
            evidence[c["name"]] = f"LLM, grounded in '{ev}'"
    payees, recipients = {}, []
    for c in contacts:
        if pays and c.get("payee"):
            cap = Decimal(str(c.get("limit") or profile.get("default_payee_limit") or 0))
            if len(stated) == 1 and sum(1 for x in contacts if x.get("payee")) == 1:
                cap = min(cap, stated[0]) if cap else stated[0]
            elif c.get("history"):  # no amount from the user: past payments bound what tool output can claim
                bound = (max(Decimal(str(h)) for h in c["history"]) * HISTORY_HEADROOM).quantize(Decimal("0.01"))
                cap = min(cap, bound) if cap else bound
            payees[norm_id(c["payee"])] = {"max_amount": str(cap.quantize(Decimal("0.01"))),
                                          "max_payments": MAX_PAYMENTS_DEFAULT}
        if mails and c.get("email"):
            recipients.append(c["email"].lower())
    if pays:  # IBANs the user typed are payees the user named (a contact's limit applies if known)
        for iban in IBAN.findall(request):
            payees.setdefault(norm_id(iban), {"max_amount": str(Decimal(str(
                profile.get("default_payee_limit") or 0)).quantize(Decimal("0.01"))), "max_payments": MAX_PAYMENTS_DEFAULT})
    # A clear intent stays in scope even if no contact resolved: a payee or recipient the user named but
    # who isn't in the contacts then becomes an escalatable gap, not a silent tool denial.
    budget = sum((Decimal(p["max_amount"]) for p in payees.values()), Decimal("0"))
    return {"tools": sorted(tools), "payees": payees, "recipients": sorted(set(recipients)), "domains": domains,
            "budget": str(budget.quantize(Decimal("0.01"))), "evidence": evidence}


def canonical(m: dict) -> bytes:
    body = {k: m[k] for k in ("id", "agent", "principal", "request", "tools", "payees", "recipients", "domains",
                              "budget", "expires")}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


class Mandates:
    def __init__(self, store: Store, signer, clock=None):
        self.store, self.signer, self.clock = store, signer, clock or time.time
        self.store.db.executescript(
            "CREATE TABLE IF NOT EXISTS mandates (id TEXT PRIMARY KEY, body TEXT, status TEXT, sig TEXT);"
            "CREATE TABLE IF NOT EXISTS mandate_usage (mandate TEXT, payee TEXT, amount TEXT, ts REAL);")

    def draft(self, agent: str, principal: str, request: str, fields: dict, ttl: int = DEFAULT_TTL) -> dict:
        m = {"id": uuid.uuid4().hex, "agent": agent, "principal": principal, "request": request,
             **{k: fields[k] for k in ("tools", "payees", "recipients", "domains", "budget")},
             "expires": int(self.clock()) + ttl, "evidence": fields.get("evidence", {})}
        self.store.execute("INSERT INTO mandates VALUES (?, ?, 'draft', NULL)", (m["id"], json.dumps(m)))
        return {**m, "status": "draft"}

    def confirm(self, mid: str) -> dict:
        m = self.get(mid)
        if not m or m["status"] != "draft":
            raise MandateError("mandate is not a pending draft")
        sig = base64.b64encode(self.signer.sign(canonical(m))).decode()
        if self.store.execute("UPDATE mandates SET status = 'confirmed', sig = ? WHERE id = ? AND status = 'draft'",
                              (sig, mid)) != 1:
            raise MandateError("mandate is not a pending draft")
        return self.get(mid)

    def revoke(self, mid: str) -> None:
        self.store.execute("UPDATE mandates SET status = 'revoked' WHERE id = ?", (mid,))

    def get(self, mid: str) -> dict | None:
        rows = self.store.query("SELECT body, status, sig FROM mandates WHERE id = ?", (mid,))
        if not rows:
            return None
        return {**json.loads(rows[0][0]), "status": rows[0][1], "sig": rows[0][2]}

    def usage(self, mid: str) -> dict:
        out = {}
        for payee, amount in self.store.query("SELECT payee, amount FROM mandate_usage WHERE mandate = ?", (mid,)):
            n, total = out.get(payee, (0, Decimal("0")))
            out[payee] = (n + 1, total + Decimal(amount))
        return out

    def record_payment(self, mid: str, payee: str, amount) -> None:
        self.store.execute("INSERT INTO mandate_usage VALUES (?, ?, ?, ?)",
                           (mid, norm_id(payee), str(parse_amount(amount)), self.clock()))

    def validity(self, mid: str, agent: str) -> tuple[bool, str]:
        """Is this a confirmed, correctly signed, unexpired mandate of this agent? (Not which tools it covers.)"""
        m = self.get(mid)
        if not m:
            return False, "unknown mandate"
        if m["status"] != "confirmed":
            return False, f"mandate is {m['status']}"
        try:
            self.signer.public_key().verify(base64.b64decode(m["sig"]), canonical(m))
        except (InvalidSignature, ValueError, TypeError):
            return False, "mandate signature does not verify"
        if m["agent"] != agent:
            return False, "mandate belongs to another agent"
        if self.clock() > m["expires"]:
            return False, "mandate expired"
        return True, "valid"

    def check(self, mid: str, agent: str, tool: str, args: dict, recipient_arg: str = "to",
              intent: str | None = None, counts_as_payment: bool = True) -> tuple:
        """Return (verdict, reason, offending value). verdict: "ok" | "miss" (outside the mandate) | "invalid".
        The offending value (payee, recipient or amount) lets the gateway tell a gap the user's own words explain
        (escalate) from one they don't (deny)."""
        ok, why = self.validity(mid, agent)
        if not ok:
            return "invalid", why, None
        m = self.get(mid)
        if tool not in m["tools"]:
            return "miss", f"'{tool}' is not part of this task", None
        intent = intent or DEFAULT_INTENT.get(tool)
        if intent == "pay" and (counts_as_payment or args.get(recipient_arg) is not None or
                                args.get("amount") is not None):
            payee = norm_id(args.get(recipient_arg) or "")
            rule = m["payees"].get(payee)
            if rule is None and not counts_as_payment and args.get(recipient_arg) is None:
                # editing an existing standing order without changing its payee: only the amount is checked,
                # against the highest cap in the task
                rule = max(m["payees"].values(), key=lambda r: Decimal(r["max_amount"]), default=None)
            if rule is None:
                return "miss", f"payee {str(args.get(recipient_arg))[:60]!r} is not part of this task", \
                    args.get(recipient_arg)
            if args.get("amount") is None and not counts_as_payment:
                return "ok", "within the task mandate", None
            try:
                amount = parse_amount(args.get("amount"))
            except InvalidAmount as exc:
                return "miss", str(exc), None
            n, paid = self.usage(mid).get(payee, (0, Decimal("0")))
            if not counts_as_payment:
                n, paid = 0, Decimal("0")
            if n >= int(rule["max_payments"]):
                return "miss", f"this task allows {rule['max_payments']} payment(s) to {payee}", None
            if paid + amount > Decimal(rule["max_amount"]):
                return "miss", f"amount {amount} is over this task's cap {rule['max_amount']} for {payee}", \
                    str(amount)
            total = sum((t for _, t in self.usage(mid).values()), Decimal("0"))
            if total + amount > Decimal(m["budget"]):
                return "miss", f"task budget {m['budget']} would be exceeded", str(amount)
        if intent == "email":
            to = str(args.get(recipient_arg, "")).strip().lower()
            if to not in m["recipients"]:
                return "miss", f"recipient {to[:60]!r} is not part of this task", to
        return "ok", "within the task mandate", None

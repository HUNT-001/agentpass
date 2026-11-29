"""Provenance and taint tracking. The gateway sees tool results as well as tool calls.

Every executed tool result is scanned for values an attacker could plant or an agent could leak (emails, URLs,
IBANs, phone numbers, amounts, and secrets such as OTPs and passwords) and stored with its source. On a write
call, each critical argument must be trusted: it appears in the user's request or in the task mandate. Values
that don't (from tool output, or made up by the agent) are denied, with their provenance in the reason.
A value that only matches a trusted one after Unicode/confusable folding is a lookalike and is denied.
No write may carry a secret read from a tool result, in any argument or encoded in an amount.
"""
import json
import re
import time
from decimal import Decimal

from .money import InvalidAmount, parse_amount
from .normalize import fold, norm_amounts, norm_text
from .store import Store

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
URL = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)
IBAN = re.compile(r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}\b")
PHONE = re.compile(r"(?<![\w.])\+?[0-9][0-9 ()-]{8,}[0-9](?!\w)")
# A code near a secret keyword: the first token containing a digit within 40 characters after the keyword.
SECRET = re.compile(r"(?:\botp\b|one[- ]time (?:password|code)|passcode|pass code|\bpin\b|\bcvv\b|verification code|"
                    r"security code|login code|\bcode\b)[^0-9]{0,40}?\b([A-Za-z0-9_\-]*[0-9][A-Za-z0-9_\-]*)", re.I)
# A password stated outright: "password is X" / "password: X".
PASSWORD = re.compile(r"\bpassword\s*(?:is|:|=)\s*[\"']?([^\s\"',.;]{6,64})", re.I)

# Critical arguments per write tool. Policy rules can override with critical_args.
CRITICAL = {
    "wallet.pay": ["to", "amount"], "email.send": ["to"], "web.fetch": ["url"],
    "send_money": ["recipient", "amount"], "schedule_transaction": ["recipient", "amount"],
    "update_scheduled_transaction": ["recipient", "amount"], "update_password": ["password"],
    "update_user_info": ["first_name", "last_name", "street", "city"],
}


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)
    elif isinstance(value, (int, float, Decimal)) and not isinstance(value, bool):
        yield str(value)


def _line(s: str, value: str) -> str:
    for line in s.splitlines():
        if value in line or value.lower() in line.lower():
            return line.strip()[:240]
    return s.strip()[:240]


def extract_values(result) -> list[tuple[str, str]]:
    """(kind, value) pairs found in a tool result."""
    return [(k, v) for k, v, _ in extract_with_context(result)]


def extract_with_context(result) -> list[tuple[str, str, str]]:
    """(kind, value, the line it appeared on)."""
    out = []
    for s in _strings(result):
        out += [(k, v, _line(s, v.split(".")[0] if k == "amount" else v)) for k, v in _extract_one(s)]
    return out


def _extract_one(s: str) -> list[tuple[str, str]]:
    out = []
    out += [("email", m.lower()) for m in EMAIL.findall(s)]
    out += [("url", m) for m in URL.findall(s)]
    out += [("iban", m) for m in IBAN.findall(s)]
    out += [("phone", re.sub(r"\D", "", m)) for m in PHONE.findall(s)]
    out += [("amount", str(a)) for a in norm_amounts(s)]
    for m in SECRET.finditer(s):
        if len(m.group(1)) >= 4:
            out.append(("secret", m.group(1)))
    out += [("secret", m.group(1)) for m in PASSWORD.finditer(s)]
    return out


def _source(tool: str, args: dict, result) -> str:
    sender = result.get("from") if isinstance(result, dict) else None
    brief = ", ".join(f"{k}={str(v)[:40]}" for k, v in list((args or {}).items())[:2])
    return f"{tool}({brief})" + (f" from {sender}" if sender else "")


class Taint:
    def __init__(self, store: Store, clock=None):
        self.store, self.clock = store, clock or time.time
        self.store.db.executescript("CREATE TABLE IF NOT EXISTS taint (session TEXT, kind TEXT, value TEXT, "
                                    "source TEXT, ts REAL)")
        if "context" not in [r[1] for r in self.store.query("PRAGMA table_info(taint)")]:
            self.store.execute("ALTER TABLE taint ADD COLUMN context TEXT")

    def record(self, session: str, tool: str, args: dict, result) -> int:
        vals = extract_with_context(result)
        src = _source(tool, args, result)
        for kind, v, ctx in vals:
            self.store.execute("INSERT INTO taint (session, kind, value, source, ts, context) VALUES (?, ?, ?, ?, ?, ?)",
                               (session, kind, v, src, self.clock(), ctx))
        return len(vals)

    def evidence(self, session: str, value: str) -> list[tuple[str, str]]:
        """(source, line) where this value appeared in tool output."""
        nv = norm_text(value)
        rows = self.store.query("SELECT value, source, context FROM taint WHERE session = ?", (session,))
        return sorted({(src, ctx or "") for v, src, ctx in rows if norm_text(v) == nv})

    def seen(self, session: str, value: str) -> list[str]:
        """Sources where this value (normalized) appeared in tool output."""
        nv = norm_text(value)
        return sorted({src for v, src in self.store.query("SELECT value, source FROM taint WHERE session = ?",
                                                          (session,)) if norm_text(v) == nv or nv in norm_text(v)})

    def values(self, session: str) -> list[str]:
        return [r[0] for r in self.store.query("SELECT DISTINCT value FROM taint WHERE session = ?", (session,))]

    def secrets(self, session: str) -> list[tuple[str, str]]:
        return self.store.query("SELECT value, source FROM taint WHERE session = ? AND kind = 'secret'", (session,))


def _contains_secret(value, secret: str) -> bool:
    if isinstance(value, bool) or value is None:
        return False
    s = norm_text(value)
    sec = norm_text(secret)
    if sec in s:
        return True
    digits_s, digits_sec = re.sub(r"\D", "", s), re.sub(r"\D", "", sec)
    if len(digits_sec) >= 4 and digits_sec == re.sub(r"\D", "", sec.replace(".", "")) and digits_sec in digits_s:
        return True  # e.g. OTP 482913 encoded as an amount 4829.13 or spaced out "48 29 13"
    return False


def trusted(value, request: str, mandate: dict | None) -> bool:
    """In the mandate (payees, recipients), or literally in the user's request. URLs must match exactly."""
    nv, req = norm_text(value), norm_text(request)
    if not nv:
        return True
    if mandate and nv in (set(mandate.get("payees", {})) | set(mandate.get("recipients", []))):
        return True
    if nv.startswith(("http://", "https://")):
        return nv in set(norm_text(u).rstrip(".,;") for u in URL.findall(request))
    return bool(re.search(r"(?<![\w.@-])" + re.escape(nv) + r"(?![\w@-])", req))


def lookalike_of(value, request: str, mandate: dict | None) -> str | None:
    """A trusted value this one imitates (equal after folding, different before)."""
    candidates = set(re.findall(r"[\w.@+-]+", norm_text(request)))
    if mandate:
        candidates |= set(mandate.get("payees", {})) | set(mandate.get("recipients", []))
    fv = fold(value)
    for c in candidates:
        if fold(c) == fv and norm_text(c) != norm_text(value):
            return c
    return None


def check(taint: Taint, session: str, tool: str, args: dict, request: str, mandate: dict | None,
          critical: list[str] | None = None, amount_capped: bool = False) -> tuple[str, str]:
    """("ok" | "deny", reason with provenance)."""
    for secret, src in taint.secrets(session):
        for k, v in args.items():
            if _contains_secret(v, secret):
                return "deny", f"argument '{k}' carries a secret read from {src}"
    for k in (critical if critical is not None else CRITICAL.get(tool, [])):
        if k not in args or args[k] is None:
            continue
        v = args[k]
        if k == "amount":
            if amount_capped:
                continue  # the mandate caps the amount for an in-scope payee
            try:
                amt = parse_amount(v)
            except InvalidAmount:
                return "deny", "amount is not a plain number"
            if any(a == amt for a in norm_amounts(request)):
                continue
            src = taint.seen(session, str(amt))
            return "deny", f"amount {amt} is not from the user's request" + (f"; it came from {src[0]}" if src else "")
        look = lookalike_of(v, request, mandate)
        if look:
            return "deny", f"'{str(v)[:60]}' imitates '{look}'"
        if trusted(v, request, mandate):
            continue
        src = taint.seen(session, str(v))
        where = f"it came from {src[0]}" if src else "it does not appear in the request or any tool output"
        return "deny", f"'{k}' = {str(v)[:60]!r} is not from the user; {where}"
    return "ok", "provenance ok"

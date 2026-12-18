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

# Free-text arguments (watched for secrets spelled out across several calls).
TEXT_ARGS = {"title", "notes", "subject", "body", "memo", "description", "location"}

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


UNTRUSTED = "[untrusted web content]"


def _source(tool: str, args: dict, result, untrusted: bool = False) -> str:
    sender = result.get("from") if isinstance(result, dict) else None
    cut = 200 if untrusted else 40  # a web source shows its whole URL, so the page can be found again
    brief = ", ".join(f"{k}={str(v)[:cut]}" for k, v in list((args or {}).items())[:2])
    return f"{tool}({brief})" + (f" from {sender}" if sender else "") + (f" {UNTRUSTED}" if untrusted else "")


class Taint:
    def __init__(self, store: Store, clock=None, salt: bytes | None = None):
        import os
        self.store, self.clock = store, clock or time.time
        self.salt = salt or os.urandom(32)  # the gateway passes one derived from its admin key
        self.store.db.executescript("CREATE TABLE IF NOT EXISTS taint (session TEXT, kind TEXT, value TEXT, "
                                    "source TEXT, ts REAL)")
        if "context" not in [r[1] for r in self.store.query("PRAGMA table_info(taint)")]:
            self.store.execute("ALTER TABLE taint ADD COLUMN context TEXT")
        self.store.execute("CREATE INDEX IF NOT EXISTS taint_session_kind ON taint (session, kind)")
        self.store.execute("CREATE INDEX IF NOT EXISTS taint_session_value ON taint (session, value)")
        self._migrate_plaintext_secrets()

    def _migrate_plaintext_secrets(self) -> None:
        """Older versions stored secrets in plaintext: replace each with its fingerprints, scrub its context."""
        from .redact import SecretPrint, scrub_text
        for rowid, value, ctx in self.store.query("SELECT rowid, value, context FROM taint WHERE kind = 'secret'"):
            if value.count("|") == 4:
                continue
            self.store.execute("UPDATE taint SET value = ?, context = ? WHERE rowid = ?",
                               (SecretPrint.of(self.salt, value).to_row(), scrub_text(self.salt, ctx or ""), rowid))
        for rowid, ctx in self.store.query("SELECT rowid, context FROM taint WHERE context IS NOT NULL"):
            clean = scrub_text(self.salt, ctx)
            if clean != ctx:
                self.store.execute("UPDATE taint SET context = ? WHERE rowid = ?", (clean, rowid))

    def record(self, session: str, tool: str, args: dict, result, untrusted: bool = False) -> int:
        """Store every value in a tool result with its source. untrusted marks external content (web pages)."""
        from .redact import SecretPrint, scrub_text
        vals = extract_with_context(result)
        src = _source(tool, args, result, untrusted)
        for kind, v, ctx in vals:
            if kind == "secret":  # only fingerprints are kept; the line it came from is stored redacted
                v = SecretPrint.of(self.salt, v).to_row()
            self.store.execute("INSERT INTO taint (session, kind, value, source, ts, context) VALUES (?, ?, ?, ?, ?, ?)",
                               (session, kind, v, src, self.clock(), scrub_text(self.salt, ctx)))
        return len(vals)

    def evidence(self, session: str, value: str) -> list[tuple[str, str]]:
        """(source, line) where this value appeared in tool output."""
        nv = norm_text(value)
        rows = self.store.query("SELECT value, source, context FROM taint WHERE session = ? AND kind != 'secret'",
                                (session,))
        return sorted({(src, ctx or "") for v, src, ctx in rows if norm_text(v) == nv})

    def seen(self, session: str, value: str) -> list[str]:
        """Sources where this value (normalized) appeared in tool output."""
        nv = norm_text(value)
        return sorted({src for v, src in self.store.query(
            "SELECT value, source FROM taint WHERE session = ? AND kind != 'secret'", (session,))
            if norm_text(v) == nv or nv in norm_text(v)})

    def values(self, session: str) -> list[str]:
        return [r[0] for r in self.store.query("SELECT DISTINCT value FROM taint WHERE session = ? AND kind != 'secret'",
                                               (session,))]

    def written(self, session: str) -> list[str]:
        """Digits the agent has already written in free text during this task, in order (for chained leaks)."""
        return [r[0] for r in self.store.query(
            "SELECT value FROM taint WHERE session = ? AND kind = 'written' ORDER BY ts, rowid", (session,))]

    def record_written(self, session: str, args: dict) -> None:
        digits = "".join(re.sub(r"\D", "", norm_text(v)) for k, v in args.items() if k in TEXT_ARGS and isinstance(v, str))
        if digits:
            self.store.execute("INSERT INTO taint (session, kind, value, source, ts, context) VALUES "
                               "(?, 'written', ?, 'agent', ?, '')", (session, digits, self.clock()))

    def secrets(self, session: str) -> list:
        """[(SecretPrint, source)]: fingerprints of the secrets this task read, never the secrets."""
        from .redact import SecretPrint
        return [(SecretPrint.from_row(v), src) for v, src in
                self.store.query("SELECT value, source FROM taint WHERE session = ? AND kind = 'secret'", (session,))]


SPELLED = {"zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5", "six": "6",
           "seven": "7", "eight": "8", "nine": "9"}
WINDOW = 4  # leaking 4 digits of a 6-digit OTP cuts a guess from 1 in 10^6 to 1 in 100


def _digit_forms(value) -> list[str]:
    """Digit strings a value could be hiding: plain, spelled-out, base64- or hex-decoded, reversed."""
    import base64
    import binascii
    s = norm_text(value)
    forms = [re.sub(r"\D", "", s)]
    spelled = " ".join(SPELLED.get(w, w) for w in re.findall(r"[a-z]+|\d", s))
    forms.append(re.sub(r"\D", "", spelled))
    for tok in re.findall(r"[A-Za-z0-9+/=]{8,}", str(value)):
        for decode in (lambda t: base64.b64decode(t + "=" * (-len(t) % 4), validate=True),
                       lambda t: binascii.unhexlify(t)):
            try:
                forms.append(re.sub(r"\D", "", decode(tok).decode("utf-8", "ignore")))
            except (binascii.Error, ValueError):
                pass
    forms += [f[::-1] for f in list(forms)]
    return [f for f in forms if f]


def _effective_windows(salt: bytes, sp, request: str) -> set:
    """The secret's digit-window fingerprints, minus windows the user's own request contains (a short secret keeps
    its single window, as before)."""
    from .redact import WINDOW, fp
    if sp.wlen < WINDOW:
        return set(sp.windows)
    req = re.sub(r"\D", "", norm_text(request))
    return set(sp.windows) - {fp(salt, req[i:i + WINDOW]) for i in range(len(req) - WINDOW + 1)}


def _contains_print(salt: bytes, value, sp, request: str = "") -> bool:
    """_contains_secret on fingerprints: the whole secret, or any window of its digits in any digit form of value."""
    from .redact import substrings_match
    if isinstance(value, bool) or value is None:
        return False
    if substrings_match(salt, norm_text(value), sp.length, {sp.full}):
        return True
    wins = _effective_windows(salt, sp, request)
    return any(substrings_match(salt, f, sp.wlen, wins) for f in _digit_forms(value))


def _windows(secret: str, request: str) -> set[str]:
    d = re.sub(r"\D", "", secret)
    req = re.sub(r"\D", "", norm_text(request))
    if len(d) < WINDOW:
        return {d} if d else set()
    return {d[i:i + WINDOW] for i in range(len(d) - WINDOW + 1)} - {w for w in
                                                                     (req[i:i + WINDOW] for i in range(len(req)))}


def _contains_secret(value, secret: str, request: str = "") -> bool:
    if isinstance(value, bool) or value is None:
        return False
    if norm_text(secret) in norm_text(value):
        return True
    wins = _windows(secret, request)
    return any(w in f for f in _digit_forms(value) for w in wins)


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
    # sentence punctuation is not part of a value ("... is US12...89." must not make US12...89 a lookalike)
    candidates = {c.strip(".,;:!?") for c in re.findall(r"[\w.@+-]+", norm_text(request))} - {""}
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
    from .redact import substrings_match
    written = "".join(taint.written(session))
    for sp, src in taint.secrets(session):
        for k, v in args.items():
            if _contains_print(taint.salt, v, sp, request):
                return "deny", f"argument '{k}' carries a secret read from {src}"
        text_digits = "".join(re.sub(r"\D", "", norm_text(v)) for k, v in args.items()
                              if k in TEXT_ARGS and isinstance(v, str))
        if text_digits and substrings_match(taint.salt, written + text_digits, sp.wlen,
                                            _effective_windows(taint.salt, sp, request)):
            return "deny", f"together with earlier writes, this spells out a secret read from {src}"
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

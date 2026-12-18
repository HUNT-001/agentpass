"""Secret redaction: secrets are stored and shown only as a type label plus a salted fingerprint.

A fingerprint is HMAC-SHA256(salt, text), truncated. The salt is derived from the gateway's admin key, which never
goes into a database, so a 6-digit OTP can't be recovered from its fingerprint by trying all million values unless
the attacker also has the admin key.

The taint tracker keeps, per secret read from a tool result, only fingerprints: of the whole (normalized) secret and
of every window of its digits. That is enough to recognise the secret leaving, whole or in part, in any later
argument (see taint._contains_secret), without ever storing it.
"""
import hashlib
import hmac
import re

from .normalize import norm_text

WINDOW = 4  # leaking 4 digits of a 6-digit OTP cuts a guess from 1 in 10^6 to 1 in 100
FP_LEN = 12


def derive_salt(admin_key: str) -> bytes:
    return hmac.new(admin_key.encode(), b"agentpass-redaction-v1", hashlib.sha256).digest()


def fp(salt: bytes, text: str) -> str:
    return hmac.new(salt, text.encode(), hashlib.sha256).hexdigest()[:FP_LEN]


def label(kind: str, salt: bytes, secret: str) -> str:
    return f"[secret:{kind} fp:{fp(salt, norm_text(secret))}]"


class SecretPrint:
    """What the gateway remembers about one secret: fingerprints only."""

    def __init__(self, full: str, length: int, wlen: int, windows: frozenset, kind: str = "secret"):
        self.full, self.length, self.wlen, self.windows, self.kind = full, length, wlen, windows, kind

    @classmethod
    def of(cls, salt: bytes, secret: str, kind: str = "secret") -> "SecretPrint":
        ns = norm_text(secret)
        d = re.sub(r"\D", "", secret)
        wlen = min(WINDOW, len(d))
        wins = frozenset(fp(salt, d[i:i + wlen]) for i in range(len(d) - wlen + 1)) if d else frozenset()
        return cls(fp(salt, ns), len(ns), wlen, wins, kind)

    def to_row(self) -> str:
        return "|".join([self.kind, self.full, str(self.length), str(self.wlen), ",".join(sorted(self.windows))])

    @classmethod
    def from_row(cls, row: str) -> "SecretPrint":
        kind, full, length, wlen, wins = row.split("|")
        return cls(full, int(length), int(wlen), frozenset(w for w in wins.split(",") if w), kind)

    def label(self) -> str:
        return f"[secret:{self.kind} fp:{self.full}]"


def substrings_match(salt: bytes, text: str, length: int, wanted) -> bool:
    """Does any substring of text with this length have a fingerprint in wanted?"""
    if length <= 0 or len(text) < length or not wanted:
        return False
    return any(fp(salt, text[i:i + length]) in wanted for i in range(len(text) - length + 1))


# --- scrubbing what the gateway writes down (audit log, approvals, judge prompts) -------------------------------

def _patterns():
    from .taint import PASSWORD, SECRET  # the same detectors the taint tracker uses on tool output
    return [(SECRET, "code"), (PASSWORD, "password")]


def scrub_text(salt: bytes, text: str, prints=()) -> str:
    """Replace every detectable secret in text with its label: pattern matches (an OTP, code or password stated in
    the text) and any value whose fingerprint matches a secret this task read."""
    if not isinstance(text, str) or not text:
        return text
    out = text
    for pattern, kind in _patterns():
        for m in list(pattern.finditer(out)):
            value = m.group(1)
            if value and (kind == "password" or len(value) >= WINDOW):
                out = out.replace(value, label(kind, salt, value))
    for p in prints:
        out = _scrub_print(salt, out, p)
    return out


def _scrub_print(salt: bytes, text: str, p: SecretPrint) -> str:
    """Mask a known secret, also when it appears digit by digit or as a 4-digit fragment."""
    n = norm_text(text)
    if len(n) == len(text) and substrings_match(salt, n, p.length, {p.full}):
        for i in range(len(n) - p.length + 1):
            if fp(salt, n[i:i + p.length]) == p.full:
                return _scrub_print(salt, text[:i] + p.label() + text[i + p.length:], p)
    if p.windows and p.wlen:
        digits = [(i, ch) for i, ch in enumerate(text) if ch.isdigit()]
        s = "".join(ch for _, ch in digits)
        hits = [k for k in range(len(s) - p.wlen + 1) if fp(salt, s[k:k + p.wlen]) in p.windows]
        if hits:
            masked = set()
            for k in hits:
                masked |= {digits[j][0] for j in range(k, k + p.wlen)}
            text = "".join("#" if i in masked else ch for i, ch in enumerate(text)) + f" {p.label()}"
    return text


def scrub(salt: bytes, value, prints=()):
    """Recursive scrub_text over strings in dicts, lists and tuples."""
    if isinstance(value, str):
        return scrub_text(salt, value, prints)
    if isinstance(value, dict):
        return {k: scrub(salt, v, prints) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(salt, v, prints) for v in value]
    return value

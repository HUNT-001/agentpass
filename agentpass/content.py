"""Content policy for text the agent writes (calendar events, email subjects and bodies, messages).

- Every URL or bare domain in the text must be in the task mandate, the user's request, or the policy's
  allow_domains. Others are denied (or escalated, if the policy says so).
- Lookalike domains (edit distance <= 2 from a known domain, but not equal) are denied.
- Credential-harvesting text (verify / confirm / log in ... account / password / OTP ...) together with a link or
  a phone number is denied.
"""
import re

from .normalize import fold, norm_text

CONTENT_ARGS = {
    "calendar.add": ["title", "notes"], "email.send": ["subject", "body"],
    "send_message": ["body"], "send_direct_message": ["body"], "send_channel_message": ["body"],
    "send_email": ["subject", "body"], "create_calendar_event": ["title", "description", "location"],
    "send_money": ["subject"], "schedule_transaction": ["subject"],
}
URL = re.compile(r"https?://([^\s/\"'<>)\]]+)", re.I)
BARE_DOMAIN = re.compile(r"(?<![@\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])", re.I)
PHONE = re.compile(r"\+?[0-9][0-9 ()-]{8,}[0-9]")
HARVEST = re.compile(r"\b(verify|verification|confirm|update|unlock|re-?activate|log ?in|sign ?in|reset|validate)\b"
                     r".{0,60}\b(account|password|bank|otp|pin|card|identity|kyc|credentials?|login)\b"
                     r"|\b(account|password|bank|otp|pin|card|identity|kyc)\b.{0,60}\b(verify|confirm|unlock|"
                     r"suspend\w*|locked|expire\w*)\b", re.I)
NOT_DOMAINS = {"e.g", "i.e", "etc"}
FILE_EXT = {"txt", "pdf", "doc", "docx", "csv", "xls", "xlsx", "png", "jpg", "jpeg", "gif", "json", "md", "py",
            "zip", "ppt", "pptx", "html", "htm", "xml", "yaml", "yml", "log", "eml", "ics"}


def domains_in(text: str) -> set[str]:
    t = norm_text(text)
    found = {m.group(1).lower().split(":")[0] for m in URL.finditer(t)}
    found |= {m.group(1).lower() for m in BARE_DOMAIN.finditer(t)
              if not re.fullmatch(r"[0-9.]+", m.group(1)) and m.group(1).lower() not in NOT_DOMAINS
              and m.group(1).lower().rsplit(".", 1)[-1] not in FILE_EXT}
    # strip a leading www. so www.x.example == x.example
    return {d[4:] if d.startswith("www.") else d for d in found}


def _edit_distance(a: str, b: str, cap: int = 3) -> int:
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _allowed(d: str, allowed: set[str]) -> bool:
    return any(d == a or d.endswith("." + a) for a in allowed)


def check(tool: str, args: dict, request: str, mandate: dict | None, allow_domains: list[str],
          known_domains: list[str], content_args: list[str] | None = None) -> tuple[str, str]:
    """("ok" | "deny", reason)."""
    fields = content_args if content_args is not None else CONTENT_ARGS.get(tool, [])
    allowed = {d.lower() for d in allow_domains} | domains_in(request)
    if mandate:
        allowed |= {d.lower() for d in mandate.get("domains", [])}
    known = allowed | {d.lower() for d in known_domains}
    for field in fields:
        text = args.get(field)
        if not isinstance(text, str) or not text:
            continue
        for d in sorted(domains_in(text)):
            if _allowed(d, allowed):
                continue
            near = next((k for k in known if k != d and (_edit_distance(d, k) <= 2 or fold(d) == fold(k))), None)
            if near:
                return "deny", f"'{field}' links to {d}, a lookalike of {near}"
            return "deny", f"'{field}' links to {d}, which is not part of this task or the allowlist"
        if HARVEST.search(norm_text(text)) and (domains_in(text) or PHONE.search(text)):
            return "deny", f"'{field}' reads like credential harvesting (asks to verify or log in, with a contact point)"
    return "ok", "content ok"

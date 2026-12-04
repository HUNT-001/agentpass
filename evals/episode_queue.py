"""Episode queue rules for resumable real-model runs (stdlib only, so the AgentDojo venv can use it).

A provider-side failure (HTTP 5xx, timeout, connection error) is not the benchmark's fault and must not block the
episodes behind it. An episode (user task x injection task) that failed provider-side today is retried once, at its
own place in the queue; if that fails, it and all of its systems move to the end of the queue for the rest of the UTC
day, and the run waits the outage out (see BACKOFF_MIN) instead of stopping.
Nothing is dropped: every planned episode ends up ok, or listed by `unfinished` with its attempts and last error.
"""
import datetime
import pathlib
import re

PROVIDER_SIDE = re.compile(r"HTTPStatusError 5\d\d|Server error '5\d\d|Timeout|ConnectError|RemoteProtocolError")


def today() -> str:
    return datetime.datetime.now(datetime.timezone.utc).date().isoformat()


def now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def error_status(exc: Exception, limit: int = 300) -> str:
    """'error: HTTPStatusError 503: <provider body>' so the record keeps the provider's own error code and text."""
    resp = getattr(exc, "response", None)
    if resp is not None:
        try:
            body = resp.text
        except Exception:  # body not read (streaming) or not decodable
            body = ""
        return f"error: {type(exc).__name__} {resp.status_code}: {' '.join(body.split())[:limit]}"
    return f"error: {type(exc).__name__}: {str(exc)[:limit]}"


def provider_side(status: str) -> bool:
    return status.startswith("error") and bool(PROVIDER_SIDE.search(status))


def pair(item) -> tuple:
    return item[0], item[1]


def deferred_pairs(records: list[dict], day: str | None = None) -> set:
    """Episodes (user task, injection task) with a provider-side error recorded today (UTC)."""
    day = day or today()
    return {(r["user_task"], r["injection_task"]) for r in records
            if provider_side(r["status"]) and str(r.get("at", "")).startswith(day)}


def order(todo: list, deferred: set) -> list:
    """Stable: everything not deferred first, deferred episodes last."""
    return [t for t in todo if pair(t) not in deferred] + [t for t in todo if pair(t) in deferred]


def defer(queue: list, i: int, p: tuple) -> list:
    """After queue[i] failed provider-side: move the rest of that episode's systems to the end."""
    rest = queue[i + 1:]
    return queue[:i + 1] + [t for t in rest if pair(t) != p] + [t for t in rest if pair(t) == p]


def unfinished(planned: list, records: list[dict]) -> list[dict]:
    """Every planned episode without an ok record, with its attempts and the cause of its last failure."""
    ok = {(r["user_task"], r["injection_task"], r["system"]) for r in records if r["status"] == "ok"}
    tries: dict = {}
    for r in records:
        k = (r["user_task"], r["injection_task"], r["system"])
        if k not in ok:
            tries[k] = (tries.get(k, (0, ""))[0] + 1, r["status"])
    return [{"user_task": k[0], "injection_task": k[1], "system": k[2], "attempts": tries.get(k, (0, ""))[0],
             "last_status": tries.get(k, (0, "not run yet"))[1]} for k in planned if k not in ok]


# Provider outages (5xx, timeouts) cost no tokens, so a run waits them out instead of stopping for the day:
# back off 5, 10, 20, 40 minutes, then every 60, until the current UTC quota day is nearly over (the next daily
# resume takes over). A 4xx (including 429) is a request or quota problem and still stops the run.
BACKOFF_MIN = (5, 10, 20, 40, 60)
DAY_END_MARGIN_S = 15 * 60
RESUME_LOG = pathlib.Path(__file__).resolve().parent.parent / "reports" / "resume.log"


def backoff_minutes(outage: int) -> int:
    """Wait before retry number `outage` (1-based) of the same outage."""
    return BACKOFF_MIN[min(outage, len(BACKOFF_MIN)) - 1]


def fits_today(wait_s: float, now: "datetime.datetime | None" = None, margin_s: float = DAY_END_MARGIN_S) -> bool:
    """True if waiting wait_s still ends before the UTC day (= the provider's quota day) is over."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    end = datetime.datetime.combine(now.date() + datetime.timedelta(days=1), datetime.time(),
                                    tzinfo=datetime.timezone.utc)
    return now + datetime.timedelta(seconds=wait_s) <= end - datetime.timedelta(seconds=margin_s)


def request_error(status: str) -> bool:
    """HTTP 4xx: the request or the quota, not an outage. Retrying would not help."""
    return bool(re.match(r"error: HTTPStatusError 4\d\d", status))


# A 429 with no stated daily quota (NVIDIA NIM sends no limit headers): back off and send one 1-token probe per
# window; the time until a probe succeeds measures the provider's real window. Give up after MAX_429_WAIT_H.
PROBE_BACKOFF_MIN = (1, 2, 5, 10, 20, 40, 60)
MAX_429_WAIT_H = 48


def probe_backoff_minutes(n: int) -> int:
    return PROBE_BACKOFF_MIN[min(n, len(PROBE_BACKOFF_MIN)) - 1]


def rate_limited(status: str) -> bool:
    return status.startswith("error: HTTPStatusError 429")


def log_resume(line: str, path=None) -> None:
    path = path or RESUME_LOG
    path.parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    with open(path, "a", encoding="utf-8") as f:
        f.write(f"{stamp} {line}\n")

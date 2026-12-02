"""Episode queue rules for resumable real-model runs (stdlib only, so the AgentDojo venv can use it).

A provider-side failure (HTTP 5xx, timeout, connection error) is not the benchmark's fault and must not block the
episodes behind it. An episode (user task x injection task) that failed provider-side today is retried once, at its
own place in the queue; if that fails, all of its systems move to the end of the queue for the rest of the UTC day.
Nothing is dropped: every planned episode ends up ok, or listed by `unfinished` with its attempts and last error.
"""
import datetime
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

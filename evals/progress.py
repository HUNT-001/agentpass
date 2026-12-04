"""Progress and ETA for long real-model runs that resume from the cache across days (stdlib only, so the AgentDojo
venv can use it too).

reports/progress.json (gitignored) keeps, per suite: episodes done / planned, measured tokens and LLM calls per
episode, the endpoints in use and the daily limits each provider stated (from its 429 body or rate-limit headers;
EVAL_LLM_TPD / EVAL_LLM_RPD override them). The ETA is remaining episodes / episodes per day, where episodes per day
is the sum over endpoints of min(tokens_per_day / tokens_per_episode, requests_per_day / calls_per_episode). With no
stated limit, the ETA falls back to the episodes this resume finished before the quota stopped it.

Every printout also shows each endpoint's budget left today: the provider's stated daily limit minus what
reports/quota.log recorded since 00:00 UTC (Groq's window is rolling 24 h, so for Groq this is an approximation).

  python -m evals eta
"""
import datetime
import json
import os
import pathlib

PATH = pathlib.Path(__file__).resolve().parent.parent / "reports" / "progress.json"
QUOTA_LOG = PATH.parent / "quota.log"


def quota_today(log: pathlib.Path = QUOTA_LOG, day: str | None = None) -> dict:
    """{(endpoint, run model): {"tokens", "requests", "usd"}} for one UTC day (default today)."""
    day = day or datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    out: dict = {}
    try:
        lines = log.read_text(encoding="utf-8").splitlines()
    except OSError:
        return out
    for line in lines:
        f = line.split("\t")
        if len(f) < 7 or not f[0].startswith(day):
            continue
        u = out.setdefault((f[1], f[2]), {"tokens": 0, "requests": 0, "usd": 0.0})
        u["tokens"] += int(f[4]) + int(f[5])
        u["requests"] += 1
        u["usd"] += float(f[6])
    return out


def model_of(suite: str) -> str:
    """'layer2:<model>' -> model; 'agentdojo:<provider>/<model>[:subset]' -> model."""
    rest = suite.split(":", 1)[1] if ":" in suite else suite
    if suite.startswith("agentdojo:"):
        rest = rest.split("/", 1)[1] if "/" in rest else rest
        rest = rest.removesuffix(":subset")
    return rest


def budget(s: dict, model: str, log: pathlib.Path = QUOTA_LOG) -> str:
    used = quota_today(log)
    parts = []
    for ep in s.get("endpoints") or []:
        u = used.get((ep, model), {"tokens": 0, "requests": 0, "usd": 0.0})
        lim = s.get("limits", {}).get(ep, {})
        bits = []
        if lim.get("tokens_per_day"):
            bits.append(f"{max(0, lim['tokens_per_day'] - u['tokens']):,}/{lim['tokens_per_day']:,} tokens")
        if lim.get("requests_per_day"):
            bits.append(f"{max(0, lim['requests_per_day'] - u['requests']):,}/{lim['requests_per_day']:,} requests")
        if u["usd"]:
            bits.append(f"${u['usd']:.2f} spent")
        parts.append(f"{ep}: " + (", ".join(bits) + " left" if bits else
                                  f"{u['tokens']:,} tokens / {u['requests']} requests used (limit not stated)"))
    return "budget today (UTC): " + "; ".join(parts) if parts else ""


def load(path: pathlib.Path = PATH) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def update(suite: str, path: pathlib.Path = PATH, **fields) -> dict:
    data = load(path)
    old = data.get(suite, {})
    limits = dict(old.get("limits", {}))
    for ep, lim in (fields.pop("limits", None) or {}).items():
        limits[ep] = {**limits.get(ep, {}), **lim}
    data[suite] = {**old, **{k: v for k, v in fields.items() if v is not None}, "limits": limits,
                   "updated": datetime.datetime.now().isoformat(timespec="seconds")}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=1), encoding="utf-8")
    return data[suite]


def _per_day(lim: dict, tpe: float | None, cpe: float | None) -> float | None:
    tpd = int(os.environ.get("EVAL_LLM_TPD", "0") or 0) or lim.get("tokens_per_day")
    rpd = int(os.environ.get("EVAL_LLM_RPD", "0") or 0) or lim.get("requests_per_day")
    caps = ([tpd / tpe] if tpd and tpe else []) + ([rpd / cpe] if rpd and cpe else [])
    return min(caps) if caps else None


def _eta_days(left: int, per_day: float) -> tuple[float, str]:
    days = left / per_day
    return days, (datetime.date.today() + datetime.timedelta(days=days)).isoformat()


def check_deadlines(deadlines: dict, path: pathlib.Path = PATH) -> list[str]:
    """WARNING lines for suites whose ETA date is later than their deadline (ISO dates compare as strings)."""
    data, out = load(path), []
    for suite, deadline in deadlines.items():
        s = data.get(suite)
        if not s:
            out.append(f"WARNING {suite}: no progress recorded, cannot check deadline {deadline}")
            continue
        line = eta(s)
        when = line.rsplit("(", 1)[-1].rstrip(")") if "-> ETA" in line else None
        if when is None and "complete" not in line:
            out.append(f"WARNING {suite}: ETA unknown, cannot check deadline {deadline}")
        elif when and when > deadline:
            out.append(f"WARNING {suite}: ETA {when} is past the deadline {deadline}")
    return out


def eta(s: dict) -> str:
    done, total = s.get("done", 0), s.get("total", 0)
    left = max(0, total - done)
    head = f"{done}/{total} done, {left} left"
    if not left:
        return head + ": complete"
    # prefer the measured fresh cost per newly finished episode (cached prefixes are free) over the full cost
    tpe = s.get("tokens_per_new_episode") or s.get("tokens_per_episode")
    cpe = s.get("calls_per_new_episode") or s.get("calls_per_episode")
    unit = "new episode (fresh)" if s.get("tokens_per_new_episode") else "episode"
    head += (f", ~{tpe:,.0f} tokens and {cpe:.2f} LLM calls per {unit}" if tpe and cpe else "")
    eps = s.get("endpoints") or list(s.get("limits", {}))
    rates = {e: _per_day(s.get("limits", {}).get(e, {}), tpe, cpe) for e in eps}
    known = {e: r for e, r in rates.items() if r}
    if known:
        per_day = sum(known.values())
        basis = ", ".join(f"{e} ~{r:.0f}/day" for e, r in known.items())
        unknown = [e for e in eps if e not in known]
        basis += f" (+ {', '.join(unknown)}: limit not stated yet)" if unknown else ""
    elif s.get("observed_per_day"):  # episodes one full day of quota finished, kept across non-quota stops
        per_day, basis = s["observed_per_day"], f"observed {s['observed_per_day']} episodes on one day's quota"
    elif s.get("stopped_on_quota") and s.get("fresh_this_resume"):
        per_day, basis = s["fresh_this_resume"], f"observed {s['fresh_this_resume']} episodes before today's quota"
    else:
        return head + "; ETA unknown (no daily limit stated yet)"
    days, when = _eta_days(left, per_day)
    return f"{head}; ~{per_day:.0f} episodes/day ({basis}) -> ETA ~{days:.1f} days ({when})"


def print_eta(log=print, path: pathlib.Path = PATH, quota: pathlib.Path = QUOTA_LOG) -> None:
    data = load(path)
    if data:
        log("ETA per suite:")
    for suite, s in sorted(data.items()):
        log(f"  {suite}: {eta(s)}")
        b = budget(s, model_of(suite), quota)
        if b:
            log(f"      {b}")

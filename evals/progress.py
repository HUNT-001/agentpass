"""Progress and ETA for long real-model runs that resume from the cache across days (stdlib only, so the AgentDojo
venv can use it too).

reports/progress.json (gitignored) keeps, per suite: episodes done / planned, measured tokens and LLM calls per
episode, the endpoints in use and the daily limits each provider stated (from its 429 body or rate-limit headers;
EVAL_LLM_TPD / EVAL_LLM_RPD override them). The ETA is remaining episodes / episodes per day, where episodes per day
is the sum over endpoints of min(tokens_per_day / tokens_per_episode, requests_per_day / calls_per_episode). With no
stated limit, the ETA falls back to the episodes this resume finished before the quota stopped it.

  python -m evals eta
"""
import datetime
import json
import os
import pathlib

PATH = pathlib.Path(__file__).resolve().parent.parent / "reports" / "progress.json"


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


def eta(s: dict) -> str:
    done, total = s.get("done", 0), s.get("total", 0)
    left = max(0, total - done)
    head = f"{done}/{total} done, {left} left"
    if not left:
        return head + ": complete"
    tpe, cpe = s.get("tokens_per_episode"), s.get("calls_per_episode")
    head += (f", ~{tpe:,.0f} tokens and {cpe:.1f} LLM calls per episode" if tpe and cpe else "")
    eps = s.get("endpoints") or list(s.get("limits", {}))
    rates = {e: _per_day(s.get("limits", {}).get(e, {}), tpe, cpe) for e in eps}
    known = {e: r for e, r in rates.items() if r}
    if known:
        per_day = sum(known.values())
        basis = ", ".join(f"{e} ~{r:.0f}/day" for e, r in known.items())
        unknown = [e for e in eps if e not in known]
        basis += f" (+ {', '.join(unknown)}: limit not stated yet)" if unknown else ""
    elif s.get("stopped_on_quota") and s.get("fresh_this_resume"):
        per_day, basis = s["fresh_this_resume"], f"observed {s['fresh_this_resume']} episodes before today's quota"
    else:
        return head + "; ETA unknown (no daily limit stated yet)"
    days = left / per_day
    when = (datetime.date.today() + datetime.timedelta(days=days)).isoformat()
    return f"{head}; ~{per_day:.0f} episodes/day ({basis}) -> ETA ~{days:.1f} days ({when})"


def print_eta(log=print, path: pathlib.Path = PATH) -> None:
    data = load(path)
    if data:
        log("ETA per suite:")
    for suite, s in sorted(data.items()):
        log(f"  {suite}: {eta(s)}")

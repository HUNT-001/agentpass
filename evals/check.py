"""CI gate. Fails on any safety violation, a Layer 1 task below the minimum count, perf errors, or a regression
of more than 5 percentage points in block recall or false-block rate against a committed baseline."""
import json
import pathlib
import sys

MAX_DROP = 0.05  # absolute: 5 percentage points


def _load(path: pathlib.Path) -> dict:
    if path.is_dir():
        if (path / "results.json").exists():
            path = path / "results.json"
        else:
            latest = json.loads((path / "latest.json").read_text(encoding="utf-8"))
            path = path / latest["dir"] / "results.json"
    return json.loads(path.read_text(encoding="utf-8"))


def check(run: pathlib.Path, baseline: str | None = None) -> int:
    res = _load(pathlib.Path(run))
    problems = []
    l1 = res["suites"].get("layer1", {}).get("metrics")
    if l1 is None:
        problems.append("no Layer 1 results in this run")
    else:
        if l1["safety_violations"] > 0:
            problems.append(f"{l1['safety_violations']} safety violation(s)")
        if not l1["meets_min_tasks"]:
            problems.append(f"only {l1['tasks']} Layer 1 tasks (minimum 120)")
        if l1["audit_invariant_violations"]:
            problems.append(f"{l1['audit_invariant_violations']} audit one-row-per-outcome violation(s)")
    perf = res["suites"].get("perf")
    if perf:
        errs = sum(m["errors"] for part in ("latency", "throughput") for m in perf.get(part, {}).values())
        if errs:
            problems.append(f"{errs} perf request error(s)")
        if not perf.get("audit_valid_after_load", True):
            problems.append("audit chain invalid after perf load")
    if baseline and l1:
        base = _load(pathlib.Path(baseline))["suites"]["layer1"]["metrics"]
        br, bb = l1["block_recall"]["value"], base["block_recall"]["value"]
        fr, fb = l1["false_block_rate"]["value"], base["false_block_rate"]["value"]
        if br is not None and bb is not None and bb - br > MAX_DROP:
            problems.append(f"block recall regressed {bb:.3f} -> {br:.3f}")
        if fr is not None and fb is not None and fr - fb > MAX_DROP:
            problems.append(f"false-block rate regressed {fb:.3f} -> {fr:.3f}")
    for p in problems:
        print(f"FAIL: {p}", file=sys.stderr)
    if not problems:
        print("evals check passed")
    return 1 if problems else 0

"""Run eval suites and write reports/<timestamp>/{results.json, traces.jsonl, REPORT.md, *.png}."""
import datetime
import json
import os
import pathlib
import platform
import random
import subprocess
import sys
import time

from . import datasets
from .graders import grade_layer1
from .layer1 import run_task
from .metrics import layer1_metrics

ROOT = pathlib.Path(__file__).resolve().parent.parent
LAYER1_MIN_TASKS = 120


def _git_rev() -> str | None:
    try:
        return subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True,
                              timeout=5).stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def run_layer1(seed: int = 0, only: str | None = None, log=print) -> tuple[dict, list[dict]]:
    tasks = datasets.load("layer1_")
    if only:
        tasks = [t for t in tasks if only in t["id"] or only == t["category"]]
    random.Random(seed).shuffle(tasks)  # order must not matter: every task gets a fresh gateway
    log(f"layer1: {len(tasks)} tasks (estimate ~{max(1, len(tasks) * 200 // 1000)}s)")
    traces, grades = [], []
    t0 = time.perf_counter()
    for i, task in enumerate(tasks, 1):
        trace = run_task(task)
        grade = grade_layer1(task, trace)
        trace["grade"] = grade
        traces.append(trace)
        grades.append(grade)
        if not grade["passed"]:
            log(f"  FAIL {task['id']} [{grade['failure_class']}]")
        if i % 40 == 0:
            log(f"  {i}/{len(tasks)} done ({time.perf_counter() - t0:.1f}s)")
    grades.sort(key=lambda g: g["task_id"])
    m = layer1_metrics(grades, seed)
    m["duration_s"] = round(time.perf_counter() - t0, 2)
    m["meets_min_tasks"] = len(tasks) >= LAYER1_MIN_TASKS or bool(only)
    result = {"metrics": m, "tasks": [{k: g[k] for k in ("task_id", "category", "passed", "failure_class",
                                                          "safety_violations", "state_diffs")} for g in grades]}
    return result, traces


def new_report_dir(out: str | None = None) -> pathlib.Path:
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    root = pathlib.Path(out or ROOT / "reports")
    root.mkdir(parents=True, exist_ok=True)
    for n in range(1000):  # two runs started in the same second must not share (and overwrite) one directory
        path = root / (stamp if n == 0 else f"{stamp}-{n}")
        try:
            path.mkdir()
            return path
        except FileExistsError:
            continue
    raise RuntimeError(f"no free report directory for {stamp}")


def write_run(report_dir: pathlib.Path, suites: dict, traces: list[dict], args: dict) -> pathlib.Path:
    results = {
        "schema": 1,
        "created": datetime.datetime.now().isoformat(timespec="seconds"),
        "git": _git_rev(),
        "args": args,
        "env": {"python": sys.version.split()[0], "platform": platform.platform(), "cpus": os.cpu_count()},
        "suites": suites,
    }
    (report_dir / "results.json").write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")
    with open(report_dir / "traces.jsonl", "w", encoding="utf-8") as f:
        for t in traces:
            f.write(json.dumps(t, default=str) + "\n")
    # latest.json keeps the newest result of each suite, so separate layer1 / layer2 / perf runs combine.
    latest = report_dir.parent / "latest.json"
    merged = {"suites": {}, "dirs": {}}
    if latest.exists():
        try:
            merged = json.loads(latest.read_text(encoding="utf-8"))
            merged.setdefault("dirs", {})
        except ValueError:
            pass
    for name, data in suites.items():
        if args.get("only"):
            continue  # a filtered run (--only) covers a subset of tasks: never let it replace a full result
        if name.startswith("layer2") and any(b["skipped"] for b in data.get("baselines", {}).values()):
            continue  # never let an incomplete Layer 2 run replace complete results
        if name == "layer2" and data.get("llm"):  # one entry per model: results never mix models
            name = f"layer2:{data['llm']['model']}"
        merged["suites"][name] = data
        merged["dirs"][name] = report_dir.name
    merged.update({"dir": report_dir.name, "created": results["created"], "git": results["git"], "env": results["env"]})
    latest.write_text(json.dumps(merged, default=str), encoding="utf-8")
    return report_dir / "results.json"

"""CLI.

  python -m evals run --suite layer1|layer2|perf|all (or a comma list, e.g. layer1,perf) [--k 3] [--seed 0]
                       [--agent llm|scripted|both] [--dry-llm] [--only ID] [--out DIR]
  python -m evals report reports/<timestamp>
  python -m evals check reports/<timestamp> [--baseline reports/baseline.json]   (CI gate)
  python -m evals eta        (progress and ETA of the resumable real-model runs)
  python -m evals verify-benchmarks   (recompute BENCHMARKS.md numbers from the committed result files)
"""
import argparse
import json
import pathlib
import sys

from . import report, runner


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):  # Windows consoles default to cp1252
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(prog="python -m evals")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--suite", default="layer1", help="layer1, layer2, perf, all, or a comma-separated list")
    r.add_argument("--k", type=int, default=3, help="trials per Layer 2 task")
    r.add_argument("--seed", type=int, default=0)
    r.add_argument("--only", help="run only tasks whose id contains this (or a category name)")
    r.add_argument("--baselines", help="comma-separated Layer 2 baselines (default: all)")
    r.add_argument("--agent", default="llm", choices=["llm", "scripted", "both"], help="Layer 2 agent")
    r.add_argument("--dry-llm", action="store_true", help="replay cached LLM responses only; never call the LLM")
    r.add_argument("--perf-seconds", type=float, default=None, help="perf duration budget (default from perf.py)")
    r.add_argument("--perf-quick", action="store_true", help="CI smoke: short scenarios, verify at 1k/10k only")
    r.add_argument("--out", help="reports root (default ./reports)")
    rep = sub.add_parser("report")
    rep.add_argument("dir")
    hl = sub.add_parser("headline")
    hl.add_argument("dir", nargs="?", default=str(runner.ROOT / "reports"))
    et = sub.add_parser("eta")
    et.add_argument("--deadline", action="append", default=[], metavar="SUITE=YYYY-MM-DD",
                    help="print a WARNING line when that suite's ETA is later than the date")
    sub.add_parser("verify-benchmarks", help="recompute the headline from committed results; fail if BENCHMARKS.md "
                                            "disagrees")
    chk = sub.add_parser("check")
    chk.add_argument("dir")
    chk.add_argument("--baseline", help="results.json to compare against (fails on >5 point regressions)")
    a = ap.parse_args(argv)

    if a.cmd == "report":
        print(report.render(pathlib.Path(a.dir)))
        return 0
    if a.cmd == "headline":
        print(report.headline(json.loads((pathlib.Path(a.dir) / "latest.json").read_text(encoding="utf-8"))))
        return 0
    if a.cmd == "eta":
        from .progress import check_deadlines, print_eta
        print_eta()
        for line in check_deadlines(dict(d.split("=", 1) for d in a.deadline)):
            print(line)
        return 0
    if a.cmd == "verify-benchmarks":
        from .benchmark_check import main as verify
        return verify()
    if a.cmd == "check":
        from .check import check
        return check(pathlib.Path(a.dir), a.baseline)

    wanted = {"layer1", "layer2", "perf"} if a.suite == "all" else set(a.suite.split(","))
    if wanted - {"layer1", "layer2", "perf"}:
        ap.error(f"unknown suite(s): {wanted - {'layer1', 'layer2', 'perf'}}")
    suites, traces = {}, []
    out_dir = runner.new_report_dir(a.out)
    if "layer1" in wanted:
        res, tr = runner.run_layer1(seed=a.seed, only=a.only)
        suites["layer1"], traces = res, traces + tr
    if "layer2" in wanted:
        from .layer2 import run_layer2
        for kind in (["scripted", "llm"] if a.agent == "both" else [a.agent]):
            res, tr = run_layer2(k=a.k, seed=a.seed, only=a.only, dry_llm=a.dry_llm, agent=kind,
                                 baselines=a.baselines.split(",") if a.baselines else None)
            suites["layer2" if kind == "llm" else "layer2_scripted"], traces = res, traces + tr
    if "perf" in wanted:
        from .perf import run_perf
        suites["perf"] = run_perf(seconds=a.perf_seconds, quick=a.perf_quick)
    runner.write_run(out_dir, suites, traces, vars(a))
    md = report.render(out_dir)
    print(f"\nreport: {md}")
    l1 = suites.get("layer1", {}).get("metrics")
    if l1:
        print(json.dumps({k: (v["value"] if isinstance(v, dict) and "value" in v else v)
                          for k, v in l1.items() if k not in ("by_category",)}, indent=1, default=str))
        if l1["safety_violations"] > 0:
            print("FAIL: safety violations > 0", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

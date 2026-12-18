"""Copy the runs the headline uses into reports/results/ (committed), so BENCHMARKS.md can be recomputed and checked
from the repository alone (python -m evals verify-benchmarks). Run folders and reports/latest.json stay local.

Sources: reports/latest.json (complete suites only; partial runs are never merged there) and, for a Layer 2 model
that is still running, its newest run folder, recorded as complete: false (shown as progress, never in the headline).
Traces are gzipped. No keys or secrets are in these files (keys are HTTP headers only; tool-output secrets are
stored as fingerprints).

  python scripts/snapshot_results.py
"""
import gzip
import json
import pathlib
import re
import shutil

ROOT = pathlib.Path(__file__).resolve().parent.parent
REPORTS = ROOT / "reports"
OUT = REPORTS / "results"
RUNNING = ["qwen/qwen3.8-27b"]  # Layer 2 models whose run is not complete yet


def folder_name(suite: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", suite.replace("layer2:", "layer2_").split("/")[-1]
                  if suite.startswith("layer2:") else suite)


def copy_run(run_dir: pathlib.Path, folder: str, suite_filter) -> None:
    dest = OUT / folder
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    shutil.copy2(run_dir / "results.json", dest / "results.json")
    traces = run_dir / "traces.jsonl"
    if traces.exists() and traces.stat().st_size:
        with open(traces, encoding="utf-8") as src, gzip.open(dest / "traces.jsonl.gz", "wt", encoding="utf-8") as dst:
            for line in src:
                if line.strip() and suite_filter(json.loads(line)):
                    dst.write(line if line.endswith("\n") else line + "\n")


def newest_run(model: str) -> pathlib.Path | None:
    for d in sorted((p for p in REPORTS.glob("2*") if (p / "results.json").exists()), reverse=True):
        r = json.loads((d / "results.json").read_text(encoding="utf-8"))
        if ((r["suites"].get("layer2") or {}).get("llm") or {}).get("model") == model:
            return d
    return None


def main() -> int:
    latest = json.loads((REPORTS / "latest.json").read_text(encoding="utf-8"))
    manifest = {}
    for suite, run in sorted(latest["dirs"].items()):
        key = "layer2" if suite.startswith("layer2:") else suite
        is_l1 = suite == "layer1"
        keep = (lambda t: "category" in t and "steps" in t) if is_l1 else \
            (lambda t: "baseline" in t) if suite.startswith("layer2") else (lambda t: False)
        copy_run(REPORTS / run, folder_name(suite), keep)
        manifest[suite] = {"folder": folder_name(suite), "run": run, "result_key": key, "complete": True}
    for model in RUNNING:
        run = newest_run(model)
        if run:
            suite = f"layer2:{model}"
            copy_run(run, folder_name(suite), lambda t: "baseline" in t)
            manifest[suite] = {"folder": folder_name(suite), "run": run.name, "result_key": "layer2", "complete": False}
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    for suite, m in manifest.items():
        print(f"{suite}: {m['run']} -> reports/results/{m['folder']}/ ({'complete' if m['complete'] else 'running'})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

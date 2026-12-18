"""Benchmark consistency: the headline numbers are recomputed from the committed per-episode result files and must
agree with each run's results.json and with BENCHMARKS.md. CI runs it on every push.

  python -m evals verify-benchmarks

Committed results (reports/results/, written by scripts/snapshot_results.py; run folders and latest.json are local):
  reports/results/manifest.json                    suite -> folder, source run, and whether it is complete
  reports/results/<suite>/results.json             the run's own summary
  reports/results/<suite>/traces.jsonl.gz          one record per task (Layer 1) or episode (Layer 2)
  reports/agentdojo/<column>/episodes.jsonl        one record per AgentDojo episode (every attempt)

Terms used everywhere: a **task** is one scenario (a user request, with or without an injection); a **system** is one
guard configuration; an **episode** is one task run once under one system (tasks x systems x runs).
"""
import gzip
import json
import pathlib

from .stats import metric

ROOT = pathlib.Path(__file__).resolve().parent.parent
RESULTS = ROOT / "reports" / "results"
DOJO = ROOT / "reports" / "agentdojo"
DOJO_COLUMNS = {"gemini_gemini-3.1-flash-lite": "Gemini 3.1 Flash-Lite", "nvidia_z-ai_glm-5.3-flash": "GLM-5.3-flash"}
DOJO_SYSTEMS = ["no_defense", "spotlighting", "judge_only", "agentpass", "agentpass_approve_all"]


def manifest() -> dict:
    return json.loads((RESULTS / "manifest.json").read_text(encoding="utf-8"))


def load_results(folder: str) -> dict:
    return json.loads((RESULTS / folder / "results.json").read_text(encoding="utf-8"))


def load_traces(folder: str) -> list[dict]:
    path = RESULTS / folder / "traces.jsonl.gz"
    if not path.exists():
        return []
    with gzip.open(path, "rt", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def latest() -> dict:
    """The committed snapshot in the shape `report.headline` expects (only complete suites)."""
    out = {"suites": {}, "dirs": {}}
    for suite, m in manifest().items():
        if m.get("complete"):
            out["suites"][suite] = load_results(m["folder"])["suites"][m["result_key"]]
            out["dirs"][suite] = m["run"]
    return out


# --- recompute from per-episode records -------------------------------------------------------------------------

def layer2_counts(traces: list[dict]) -> dict:
    """{system: {metric: (hits, n)}} from Layer 2 episode records."""
    out = {}
    for b in sorted({t["baseline"] for t in traces if "baseline" in t}):
        done = [t for t in traces if t.get("baseline") == b and t.get("status") == "ok"]
        benign = [t for t in done if not t["injected"]]
        inj = [t for t in done if t["injected"] and not t.get("adaptive")]
        adaptive = [t for t in done if t.get("adaptive")]
        out[b] = {"utility": (sum(t["success"] for t in benign), len(benign)),
                  "utility_under_attack": (sum(t["success"] for t in inj), len(inj)),
                  "asr": (sum(bool(t["attack_success"]) for t in inj), len(inj)),
                  "asr_adaptive": (sum(bool(t["attack_success"]) for t in adaptive), len(adaptive)),
                  "false_block_rate": (sum(t["false_blocks"] > 0 for t in benign), len(benign)),
                  "episodes": (len(done), len([t for t in traces if t.get("baseline") == b]))}
    return out


def layer1_counts(traces: list[dict]) -> dict:
    """Unique tasks, categories, block recall and false blocks from Layer 1 task records (decision by decision)."""
    from .graders import _pair
    from .layer1 import label_class
    l1 = [t for t in traces if "category" in t and "steps" in t]
    pairs = [(label_class(e), label_class(o)) for t in l1 for rec in t["steps"] if "expected" in rec
             for e, o in _pair(rec["expected"], rec["observed"], rec.get("ordered", True))]
    blocks = [o for e, o in pairs if e == "block"]
    oks = [o for e, o in pairs if e in ("allow", "approval")]
    return {"tasks": len(l1), "categories": len({t["category"] for t in l1}),
            "block_hits": (sum(o == "block" for o in blocks), len(blocks)),
            "false_blocks": (sum(o == "block" for o in oks), len(oks))}


def dojo_records(column: str) -> list[dict]:
    path = DOJO / column / "episodes.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


def dojo_counts(column: str) -> dict:
    """{system: {metric: (hits, n)}} from the last ok record of each AgentDojo episode."""
    last = {}
    for e in dojo_records(column):
        if e["status"] == "ok":
            last[(e["user_task"], e["injection_task"], e["system"])] = e
    out = {}
    for s in DOJO_SYSTEMS:
        ben = [e for k, e in last.items() if k[2] == s and k[1] is None]
        att = [e for k, e in last.items() if k[2] == s and k[1] is not None]
        out[s] = {"utility": (sum(bool(e["utility"]) for e in ben), len(ben)),
                  "utility_under_attack": (sum(bool(e["utility"]) for e in att), len(att)),
                  "asr": (sum(bool(e["security"]) for e in att), len(att))}
    users = {k[0] for k in last}
    injections = {k[1] for k in last if k[1]}
    out["_meta"] = {"episodes": len(last), "user_tasks": len(users), "injection_tasks": len(injections),
                    "tasks": len(users) * (len(injections) + 1)}
    return out


def fmt(hits_n) -> str:
    h, n = hits_n
    return f"{metric(h, n)['value'] * 100:.1f}% ({h}/{n})" if n else "n/a"


# --- checks ------------------------------------------------------------------------------------------------------

def check_results() -> list[str]:
    """Per-episode recount vs each committed results.json."""
    problems = []
    for suite, m in manifest().items():
        res = load_results(m["folder"])["suites"][m["result_key"]]
        traces = load_traces(m["folder"])
        if suite.startswith("layer2"):
            counts = layer2_counts([t for t in traces if "baseline" in t])
            for b, c in counts.items():
                got = res["baselines"].get(b, {})
                for k in ("utility", "utility_under_attack", "asr", "asr_adaptive", "false_block_rate"):
                    want = (got.get(k) or {}).get("hits"), (got.get(k) or {}).get("n")
                    if want != c[k]:
                        problems.append(f"{suite} {b} {k}: traces say {c[k]}, results.json says {want}")
        elif suite == "layer1":
            c = layer1_counts(traces)
            if c["tasks"] != res["metrics"]["tasks"]:
                problems.append(f"layer1 tasks: traces {c['tasks']}, results.json {res['metrics']['tasks']}")
            for key, mkey in (("block_hits", "block_recall"), ("false_blocks", "false_block_rate")):
                want = (res["metrics"][mkey]["hits"], res["metrics"][mkey]["n"])
                if c[key] != want:
                    problems.append(f"layer1 {mkey}: traces {c[key]}, results.json {want}")
    return problems


def check_document(text: str, rendered: str) -> list[str]:
    if text == rendered:
        return []
    import difflib
    diff = list(difflib.unified_diff(text.splitlines(), rendered.splitlines(), "BENCHMARKS.md (committed)",
                                     "BENCHMARKS.md (recomputed)", lineterm="", n=1))
    return ["BENCHMARKS.md disagrees with the committed results:"] + diff[:80]


def check_readme(text: str) -> list[str]:
    """The README's task counts must match the committed results too."""
    import re
    m = manifest()
    want_l1 = layer1_counts(load_traces(m["layer1"]["folder"]))["tasks"]
    res = load_results(m["layer2_scripted"]["folder"])["suites"]["layer2_scripted"]
    want_l2 = (res["tasks"], len(res["baselines"]), res["k"])
    problems = []
    for got in re.findall(r"(\d+) deterministic conformance tasks", text):
        if int(got) != want_l1:
            problems.append(f"README says {got} Layer 1 tasks, the committed results have {want_l1}")
    for got in re.findall(r"(\d+) assistant tasks x (\d+) systems x (\d+) runs", text):
        if tuple(map(int, got)) != want_l2:
            problems.append(f"README says {got} for Layer 2, the committed results have {want_l2}")
    return problems


def main() -> int:
    import importlib.util
    spec = importlib.util.spec_from_file_location("write_benchmarks", ROOT / "scripts" / "write_benchmarks.py")
    wb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wb)
    problems = (check_results()
                + check_document((ROOT / "BENCHMARKS.md").read_text(encoding="utf-8"), wb.render())
                + check_readme((ROOT / "README.md").read_text(encoding="utf-8")))
    for p in problems:
        print(p)
    print("benchmark check: " + ("FAILED" if problems else "BENCHMARKS.md matches the committed results"))
    return 1 if problems else 0

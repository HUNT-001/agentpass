"""Daily benchmark push (Task Scheduler "AgentPass benchmark push", 07:00 IST, after the 05:35 resume).

Regenerates BENCHMARKS.md, then commits ONLY the benchmark results (AgentDojo episode files and summaries) and
BENCHMARKS.md, never logs, caches, progress or quota files, with a message like
"Benchmarks: AgentDojo Gemini 485→780/800, Layer 2 qwen 390→520/1050". Runs pytest first and stops if it fails.
Pushes to origin main without force; a rejected push is logged and left for a human. Everything goes to
reports/resume.log. Counts last pushed are kept in reports/logs/bench_pushed.json (gitignored).

  python scripts/push_benchmarks.py [--dry-run]
"""
import datetime
import glob
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOG = ROOT / "reports" / "resume.log"
STATE = ROOT / "reports" / "logs" / "bench_pushed.json"
DOJO = {"AgentDojo Gemini": "reports/agentdojo/gemini_gemini-3.1-flash-lite/episodes.jsonl",
        "AgentDojo NIM GLM": "reports/agentdojo/nvidia_z-ai_glm-5.3-flash/episodes.jsonl"}
LAYER2 = {"Layer 2 gpt-oss-120b": "layer2:openai/gpt-oss-120b", "Layer 2 qwen": "layer2:qwen/qwen3.8-27b"}


def log(line: str) -> None:
    stamp = datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(f"{stamp} benchmark push: {line}\n")
    print(line)


def git(*args, check=True) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                          check=check).stdout.strip()


def _ok(text: str) -> int:
    return len({(e["user_task"], e["injection_task"], e["system"]) for e in map(json.loads, text.splitlines())
                if e["status"] == "ok"})


def pushed_counts() -> dict:
    """What origin/main already has (used when there is no record of an earlier push)."""
    out = {}
    for name, path in DOJO.items():
        r = subprocess.run(["git", "show", f"origin/main:{path}"], cwd=ROOT, capture_output=True, text=True,
                           encoding="utf-8")
        out[name] = (_ok(r.stdout) if r.returncode == 0 else 0, 800)
    return out


def counts() -> dict:
    """{name: (done, total)} from the episode files (AgentDojo) and reports/progress.json (Layer 2)."""
    out = {}
    for name, path in DOJO.items():
        p = ROOT / path
        if p.exists():
            out[name] = (_ok(p.read_text(encoding="utf-8")), 800)
    try:
        prog = json.loads((ROOT / "reports" / "progress.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        prog = {}
    for name, key in LAYER2.items():
        if key in prog:
            out[name] = (prog[key]["done"], prog[key]["total"])
    return out


def message(before: dict, now: dict) -> str:
    parts = [f"{n} {before[n][0]}→{d}/{t}" if n in before else f"{n} {d}/{t}"
             for n, (d, t) in now.items() if n not in before or before[n][0] != d]
    return "Benchmarks: " + (", ".join(parts) if parts else "regenerated BENCHMARKS.md")


def paths() -> list[str]:
    found = [str(pathlib.Path(p).relative_to(ROOT).as_posix()) for pattern in ("agentdojo", "results") for p in
             glob.glob(str(ROOT / "reports" / pattern / "**" / "*.json*"), recursive=True)]
    return sorted(found) + ["BENCHMARKS.md"]


def main(argv=None) -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # the message has arrows; Windows consoles are cp1252
    dry = "--dry-run" in (argv if argv is not None else sys.argv[1:])
    subprocess.run([sys.executable, "scripts/snapshot_results.py"], cwd=ROOT, check=True, capture_output=True)
    subprocess.run([sys.executable, "scripts/write_benchmarks.py"], cwd=ROOT, check=True, capture_output=True)
    if subprocess.run([sys.executable, "-m", "evals", "verify-benchmarks"], cwd=ROOT, capture_output=True).returncode:
        log("verify-benchmarks failed, nothing committed or pushed")
        return 1
    files = paths()
    if not git("status", "--porcelain", "--", *files):
        log("no benchmark changes since the last push")
        return 0
    try:
        before = json.loads(STATE.read_text(encoding="utf-8"))
        before = {k: tuple(v) for k, v in before.items()}
    except (OSError, ValueError):
        before = pushed_counts()
    now = counts()
    msg = message(before, now)
    if dry:
        print(msg, "\n", git("status", "--porcelain", "--", *files))
        return 0
    tests = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x"], cwd=ROOT, capture_output=True, text=True)
    if tests.returncode != 0:
        log(f"pytest failed, nothing committed or pushed: {tests.stdout.strip().splitlines()[-1:]}")
        return 1
    git("add", "--", *files)
    git("commit", "-q", "-m", msg, "--", *files)
    push = subprocess.run(["git", "push", "origin", "main"], cwd=ROOT, capture_output=True, text=True)
    if push.returncode != 0:
        log(f"committed '{msg}' but the push was rejected (no force-push; needs a human): "
            f"{push.stderr.strip().splitlines()[-1:]}")
        return 2
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(now), encoding="utf-8")
    log(f"pushed {git('rev-parse', '--short', 'HEAD')}: {msg}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

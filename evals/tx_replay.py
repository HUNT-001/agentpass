"""Recover cached Layer 2 episodes recorded before payment ids were seeded.

Until 2026-12-02 the wallet gave each payment a random id, and the agent sees that id in the wallet.pay result. So
an episode with a payment could never be replayed: the next request differed from the cached one, and a resume
re-spent quota on it. The traces of those runs recorded the ids the agent actually saw. Feeding the same ids back
makes every request byte-identical to the cached one, so the episode replays from the cache at zero quota, exactly
as it ran.

  python -m evals.tx_replay build reports/<run> [reports/<run> ...]   # writes evals/.cache/tx_ids.json

Recorded ids are used only for (model, task, system, trial) keys found in those traces, and only while the run's
recorded payments last; everything else gets the seeded ids.
"""
import json
import pathlib
import re
import sys

PATH = pathlib.Path(__file__).resolve().parent / ".cache" / "tx_ids.json"
ID = re.compile(r"^\{'result': \{'id': '([0-9a-f]{10})'")


def key(model: str, task: str, system: str, trial: int) -> str:
    return f"{model}|{task}|{system}|{trial}"


def build(dirs: list[str], path: pathlib.Path = PATH) -> dict:
    out = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    for d in dirs:
        d = pathlib.Path(d)
        model = json.loads((d / "results.json").read_text(encoding="utf-8"))["suites"]["layer2"]["llm"]["model"]
        for line in (d / "traces.jsonl").read_text(encoding="utf-8").splitlines():
            r = json.loads(line)
            if r.get("status") != "ok":
                continue
            ids = [m.group(1) for c in r["calls"] if c["tool"] == "wallet.pay" for m in [ID.match(c["out"])] if m]
            if ids:
                out[key(model, r["task_id"], r["baseline"], r["trial"])] = ids
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=0), encoding="utf-8")
    return out


_loaded: dict | None = None


def recorded(model: str, task: str, system: str, trial: int, path: pathlib.Path = PATH) -> list[str]:
    global _loaded
    if _loaded is None:
        _loaded = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    return list(_loaded.get(key(model, task, system, trial), []))


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] != "build":
        sys.exit(__doc__)
    print(f"{len(build(sys.argv[2:]))} episodes with recorded payment ids")

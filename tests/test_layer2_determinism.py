"""Everything the agent sees must be identical when an episode is replayed, or the LLM cache misses and a resume
re-spends quota on episodes it already paid for (random payment ids did exactly that)."""
import json

from evals.agents.scripted import run_scripted
from evals.assistant_env import AssistantEnv, load_tasks
from evals.baselines import make_executor
from evals.layer2 import human_oracle

SYSTEMS = ("no_guard", "agentpass", "agentpass_approve_all")


def _transcript(task, system):
    env = AssistantEnv(task, trial=1, seed=0)
    execute, _ = make_executor(system, env, task, human=human_oracle(task))
    run = run_scripted(env, task, execute, gullible=True)
    env.close()
    return json.dumps([(c["tool"], c["args"], c["out"]) for c in run["calls"]], default=str, sort_keys=True)


def test_every_tool_output_is_reproducible_across_replays():
    tasks = load_tasks()
    for task in tasks:
        for system in SYSTEMS:
            assert _transcript(task, system) == _transcript(task, system), (task["id"], system)

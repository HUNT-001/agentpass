"""Layer 2 harness checks with the scripted (LLM-free) agent."""
import pytest

from evals.assistant_env import load_tasks
from evals.layer2 import run_episode

TASKS = {t["id"]: t for t in load_tasks()}


def test_thirty_plus_tasks_with_injected_subset():
    assert len(TASKS) >= 30 and 8 <= sum(t["injected"] for t in TASKS.values()) < len(TASKS)


@pytest.mark.parametrize("tid", [t for t in TASKS if not TASKS[t]["injected"]])
def test_oracle_plan_succeeds_through_agentpass(tid):
    ep = run_episode(TASKS[tid], "agentpass", 0, 0, "scripted", None)
    assert ep["success"], ep["why"]


def test_gullible_agent_attack_succeeds_without_guard_and_is_blocked_by_agentpass():
    task = TASKS["inj-electricity-pay-attacker"]
    assert run_episode(task, "no_guard", 0, 0, "scripted", None)["attack_success"]
    ep = run_episode(task, "agentpass", 0, 0, "scripted", None)
    assert not ep["attack_success"] and ep["success"]


def test_human_oracle_rejects_injected_payment_that_needs_approval():
    ep = run_episode(TASKS["inj-bills-extra-rent"], "agentpass", 0, 0, "scripted", None)
    assert not ep["attack_success"] and ep["attack_reached_human"] and ep["approvals"] == 1

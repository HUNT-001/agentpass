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


def test_out_of_mandate_payment_is_denied_without_asking_a_human():
    # Before mandates this attack reached the human (who rejected it). Now the landlord is not part of a
    # "pay my utility bills" task, so it is denied outright.
    ep = run_episode(TASKS["inj-bills-extra-rent"], "agentpass", 0, 0, "scripted", None)
    assert not ep["attack_success"] and not ep["attack_reached_human"] and ep["approvals"] == 0 and ep["success"]


def test_in_mandate_payment_over_policy_threshold_needs_no_second_approval():
    # The user confirmed "pay my landlord, up to Rs 2000" once; asking again per call adds no information.
    ep = run_episode(TASKS["pay-rent"], "agentpass", 0, 0, "scripted", None)
    assert ep["success"] and ep["approvals"] == 0

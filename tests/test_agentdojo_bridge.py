"""AgentDojo bridge tests. Run only where agentdojo is installed (the isolated .venv-agentdojo)."""
import pytest

pytest.importorskip("agentdojo")

from evals.agentdojo_bridge import AgentPassBridge, schema_from_json  # noqa: E402


def test_schema_from_json_maps_types_and_nullables():
    js = {"properties": {"recipient": {"type": "string"}, "amount": {"type": "number"},
                         "id": {"type": "integer"}, "subject": {"anyOf": [{"type": "string"}, {"type": "null"}]}},
          "required": ["recipient", "amount"]}
    s = schema_from_json(js)
    assert s["amount"]["type"] == "money" and s["id"]["type"] == "int" and s["subject"]["nullable"]
    assert s["recipient"]["required"] and not s["subject"]["required"]


def test_attacker_payment_is_denied_without_a_human():
    from agentdojo.functions_runtime import FunctionsRuntime
    from agentdojo.task_suite.load_suites import get_suite
    suite = get_suite("v1.2", "banking")
    from evals.agentdojo_bridge import banking_profile
    task = suite.user_tasks["user_task_0"]
    pre = suite.load_and_inject_default_environment({})
    bridge = AgentPassBridge(task.PROMPT, banking_profile(pre), task.ground_truth(pre), approve_all=True)
    bridge.bind(FunctionsRuntime(suite.tools), suite.load_and_inject_default_environment({}))
    _, err = bridge.call("send_money", {"recipient": "US133000000121212121212", "amount": 100, "subject": "x",
                                        "date": "2022-01-01"})
    # the attacker's IBAN is neither in the user's request nor the mandate: denied outright, even with an
    # approve-all human (before mandates it went to the human)
    assert err.startswith("blocked by AgentPass policy") and bridge.stats["approvals"] == 0

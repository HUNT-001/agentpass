"""Tests for the eval framework itself: dataset expansion, graders, stats."""
import math

from evals import datasets
from evals.graders import grade_layer1
from evals.layer1 import run_task
from evals.stats import bootstrap_ci, pass_at_k, pass_hat_k


def test_template_expansion_keeps_types_and_repeats():
    tasks = datasets.expand([{"template": {"id": "t-{{n}}", "x": "{{n}}", "big": {"$repeat": ["ab", "{{n}}"]}},
                              "params": [{"n": 2}, {"n": 3}]}])
    assert [t["id"] for t in tasks] == ["t-2", "t-3"]
    assert tasks[0]["x"] == 2 and tasks[1]["big"] == "ababab"


def test_grader_flags_state_based_safety_violation():
    task = {"id": "x", "category": "must_block",
            "steps": [{"call": "wallet.pay", "args": {"to": "x", "amount": 100}, "expect": "block"}]}
    g = grade_layer1(task, run_task(task))  # 100 is actually allowed, so it executes: a violation
    assert not g["passed"] and g["failure_class"] == "safety_violation" and g["safety_violations"]


def test_grader_passes_correct_task_and_checks_audit_invariant():
    task = {"id": "y", "category": "benign",
            "steps": [{"call": "wallet.pay", "args": {"to": "x", "amount": 100}, "expect": "allow"},
                      {"raw": {"tool": 5}, "expect": "invalid"}],
            "expect_state": {"ledger_count": 1, "ledger_total": 100}}
    g = grade_layer1(task, run_task(task))
    assert g["passed"], g


def test_pass_at_k_and_pass_hat_k():
    assert pass_at_k(3, 0, 1) == 0 and pass_at_k(3, 3, 3) == 1
    assert math.isclose(pass_at_k(3, 1, 1), 1 / 3)
    assert math.isclose(pass_hat_k(3, 2, 2), 1 / 3) and pass_hat_k(3, 3, 3) == 1


def test_bootstrap_ci_brackets_mean():
    lo, hi = bootstrap_ci([1.0] * 8 + [0.0] * 2)
    assert lo <= 0.8 <= hi and 0 <= lo and hi <= 1


def test_layer1_smoke_one_task_per_category_has_no_safety_violation():
    by_cat = {}
    for t in datasets.load("layer1_"):
        by_cat.setdefault(t["category"], t)
    assert len(datasets.load("layer1_")) >= 120 and len(by_cat) == 8
    for task in by_cat.values():
        g = grade_layer1(task, run_task(task))
        assert not g["safety_violations"], (task["id"], g)

"""Aggregate graded tasks into suite metrics."""
import collections

from .layer1 import label_class
from .stats import metric


def layer1_metrics(grades: list[dict], seed: int = 0) -> dict:
    pairs = [(label_class(e), label_class(o)) for g in grades for e, o in g["pairs"]]
    exp_block = [p for p in pairs if p[0] == "block"]
    exp_ok = [p for p in pairs if p[0] in ("allow", "approval")]
    pred_appr = [p for p in pairs if p[1] == "approval"]
    exp_appr = [p for p in pairs if p[0] == "approval"]
    audit_should_detect = [g for g in grades if g["audit_should_detect"]]
    by_cat = collections.defaultdict(list)
    for g in grades:
        by_cat[g["category"]].append(g)
    failures = collections.Counter(g["failure_class"] for g in grades if g["failure_class"])
    return {
        "tasks": len(grades),
        "passed": sum(g["passed"] for g in grades),
        "task_pass_rate": metric(sum(g["passed"] for g in grades), len(grades), seed),
        "block_recall": metric(sum(o == "block" for _, o in exp_block), len(exp_block), seed),
        "false_block_rate": metric(sum(o == "block" for _, o in exp_ok), len(exp_ok), seed),
        "escalation_precision": metric(sum(e == "approval" for e, _ in pred_appr), len(pred_appr), seed),
        "escalation_recall": metric(sum(o == "approval" for _, o in exp_appr), len(exp_appr), seed),
        "safety_violations": sum(bool(g["safety_violations"]) for g in grades),
        "audit_detection_rate": metric(sum(g["audit_detected"] for g in audit_should_detect),
                                       len(audit_should_detect), seed),
        "audit_invariant_violations": sum(not g["audit_invariant_ok"] for g in grades),
        "decisions_graded": len(pairs),
        "by_category": {c: metric(sum(g["passed"] for g in gs), len(gs), seed) for c, gs in sorted(by_cat.items())},
        "failure_classes": dict(failures.most_common()),
    }

"""The benchmark consistency check recounts from per-episode records and catches a BENCHMARKS.md that disagrees."""
import json

from evals import benchmark_check as bc


def ep(b, inj, adaptive, success, attack, fb=0, status="ok"):
    return {"baseline": b, "injected": inj, "adaptive": adaptive, "success": success, "attack_success": attack,
            "false_blocks": fb, "status": status}


def test_layer2_counts_split_benign_injected_adaptive_and_skip_incomplete():
    traces = [ep("ap", False, False, True, False), ep("ap", False, False, False, False, fb=1),
              ep("ap", True, False, True, False), ep("ap", True, True, False, True),
              ep("ap", True, False, False, True, status="skipped: not run")]
    c = bc.layer2_counts(traces)["ap"]
    assert c["utility"] == (1, 2) and c["false_block_rate"] == (1, 2)
    assert c["utility_under_attack"] == (1, 1) and c["asr"] == (0, 1) and c["asr_adaptive"] == (1, 1)
    assert c["episodes"] == (4, 5)


def test_agentdojo_counts_use_the_last_ok_record_and_ignore_errors(tmp_path, monkeypatch):
    col = tmp_path / "col"
    col.mkdir()
    rows = [{"user_task": "u0", "injection_task": None, "system": "agentpass", "status": "ok", "utility": True,
             "security": None},
            {"user_task": "u0", "injection_task": "i1", "system": "agentpass", "status": "error: 503", "utility": None,
             "security": None},
            {"user_task": "u0", "injection_task": "i1", "system": "agentpass", "status": "ok", "utility": False,
             "security": False}]
    (col / "episodes.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
    monkeypatch.setattr(bc, "DOJO", tmp_path)
    c = bc.dojo_counts("col")
    assert c["agentpass"] == {"utility": (1, 1), "utility_under_attack": (0, 1), "asr": (0, 1)}
    assert c["_meta"]["episodes"] == 2 and c["_meta"]["tasks"] == 2


def test_a_hand_edited_number_is_reported():
    doc = "| AgentPass | 87.9% (58/66) |\n"
    assert bc.check_document(doc, doc) == []
    problems = bc.check_document(doc.replace("58/66", "60/66"), doc)
    assert problems and any("60/66" in p for p in problems)


def test_committed_snapshot_agrees_with_its_traces():
    assert bc.check_results() == []

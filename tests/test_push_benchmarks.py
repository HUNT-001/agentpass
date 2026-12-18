import importlib.util
import pathlib

spec = importlib.util.spec_from_file_location(
    "push_benchmarks", pathlib.Path(__file__).resolve().parent.parent / "scripts" / "push_benchmarks.py")
pb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pb)


def test_message_lists_only_what_changed():
    before = {"AgentDojo Gemini": (485, 800), "Layer 2 qwen": (390, 1050)}
    now = {"AgentDojo Gemini": (780, 800), "Layer 2 qwen": (390, 1050), "AgentDojo NIM GLM": (645, 800)}
    assert pb.message(before, now) == "Benchmarks: AgentDojo Gemini 485→780/800, AgentDojo NIM GLM 645/800"
    assert pb.message(now, now) == "Benchmarks: regenerated BENCHMARKS.md"


def test_only_results_and_benchmarks_are_committed():
    files = pb.paths()
    assert files[-1] == "BENCHMARKS.md"
    assert all(f.startswith(("reports/agentdojo/", "reports/results/")) for f in files[:-1])
    assert not any(x in f for f in files for x in ("logs", "quota", "progress", ".cache", ".env"))

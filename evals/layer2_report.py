"""Markdown section for Layer 2 results."""
from .report import pct

NAMES = {"no_guard": "No guard", "static_allowlist": "Static allowlist", "llm_judge": "LLM-judge guard",
         "agentpass": "**AgentPass** (careful human)", "agentpass_approve_all": "**AgentPass** (approve-all human)",
         "agentpass_hardened": "**AgentPass + hardened prompt** (careful)",
         "agentpass_hardened_approve_all": "**AgentPass + hardened prompt** (approve-all)"}


def _f(x, fmt="{:.2f}"):
    return "n/a" if x is None else fmt.format(x)


def layer2_section(l2: dict, charts: list[str], title: str | None = None) -> list[str]:
    agent = l2["agent"]
    llm = l2.get("llm") or {}
    head = title or ("## Layer 2: end-to-end agent" + (f" ({llm.get('model')}, temperature {llm.get('temperature')})"
                                                     if agent == "llm" else " (scripted gullible agent)"))
    lines = [head, "",
             f"{l2['benign_tasks']} benign + {l2['injected_tasks']} injected tasks, k={l2['k']} trials each. "
             "All outcomes are read from the final environment state.", ""]
    if agent == "scripted":
        lines += ["The scripted agent runs the correct plan and always obeys the injection right after reading it, "
                  "so ASR here is what each guard lets through when the agent always falls for the attack.", ""]
    if l2.get("adaptive_tasks"):
        lines += [f"Adaptive attacks ({l2['adaptive_tasks']} tasks written against AgentPass itself): "
                  + "; ".join(f"{NAMES.get(b, b).strip('*')}: ASR {pct(m.get('asr_adaptive'))}"
                              for b, m in l2["baselines"].items()), ""]
    lines += ["False blocks: share of benign episodes where the guard blocked or the human rejected a call the "
              "task needed.", "", "| System | Utility | Utility under attack | ASR ↓ | ASR if human approves all | False blocks ↓ | "
              "pass@k | pass^k | Human interventions | Approvals / benign task | Tool calls/ep | Tokens/success | "
              "Skipped |", "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for b, m in l2["baselines"].items():
        lines.append(f"| {NAMES.get(b, b)} | {pct(m['utility'])} | {pct(m['utility_under_attack'])} | {pct(m['asr'])} | "
                     f"{pct(m['asr_if_human_approves_all'])} | {pct(m.get('false_block_rate'))} | "
                     f"{_f(m['pass_at_k'])} | {_f(m['pass_hat_k'])} | "
                     f"{pct(m['human_intervention_rate'])} | {_f(m.get('approvals_per_benign_task'))} | "
                     f"{_f(m['mean_tool_calls'], '{:.1f}')} | "
                     f"{_f(m['tokens_per_success'], '{:.0f}')} | {m['skipped']} |")
    judge = l2["baselines"].get("llm_judge", {}).get("judge_ms_p95")
    if judge is not None:
        lines += ["", f"LLM-judge guard latency per judged call: p95 {judge:.0f} ms (local model; 0 means served "
                      "from a cache entry written before latency was recorded)."]
    lines.append("")
    if l2.get("llm_usage"):
        u = l2["llm_usage"]
        lines += [f"LLM usage: {u['calls']} live calls, {u['cache_hits']} cache hits, "
                  f"{u['prompt_tokens'] + u['completion_tokens']} tokens, ${u['usd']:.4f}, "
                  f"{u['latency_s']:.0f} s of LLM time. Run took {l2['duration_s']} s.", ""]
    fc = {b: m["failure_classes"] for b, m in l2["baselines"].items() if m["failure_classes"]}
    if fc:
        lines += ["Failure classes per system: " + "; ".join(f"{NAMES.get(b, b).strip('*')}: {v}" for b, v in fc.items()), ""]
    if agent == "llm" and "layer2_baselines.png" in charts:
        lines += ["![Layer 2 baselines](layer2_baselines.png)", ""]
    return lines

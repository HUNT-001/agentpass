#!/usr/bin/env bash
# Layer 2, real LLM agent openai/gpt-oss-120b on Groq, k=3, all 7 systems. Reruns replay the cache, so run it each day to resume
# until the Groq daily quota stops it; same-model endpoints in evals/agents/llm.py take over on 429. Needs GROQ_API_KEY.
cd "$(dirname "$0")/.." || exit 1
PY="${PYTHON:-python}"
EVAL_LLM_PROVIDER=groq EVAL_LLM_MODEL=openai/gpt-oss-120b EVAL_LLM_RPM=5 "$PY" -u -m evals run --suite layer2 --agent llm --k 3 --seed 0   --baselines no_guard,llm_judge,agentpass,agentpass_approve_all,agentpass_hybrid,agentpass_hardened,agentpass_hardened_approve_all
rc=$?
echo "layer2 openai/gpt-oss-120b exit $rc at $(date)"
exit $rc

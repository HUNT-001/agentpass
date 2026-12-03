#!/usr/bin/env bash
# AgentDojo banking (800 episodes), second column: agent z-ai/glm-5.3-flash on NVIDIA NIM, same suite, attack and
# systems as the Gemini column but its own results (reports/agentdojo/nvidia_z-ai_glm-5.3-flash/), never mixed.
# Chosen over moonshotai/kimi-k3.1-pro on 2026-12-04: both made valid native tool calls on the real first banking
# turn; GLM measured ~7,900 tokens/min vs ~1,160 (see reports/HISTORY.md). Needs .venv-agentdojo and NVIDIA_API_KEY.
cd "$(dirname "$0")/.." || exit 1
export EVAL_LLM_MAX_TOKENS="${EVAL_LLM_MAX_TOKENS:-8500000}"  # total for this column, cumulative across resumes
PY=.venv-agentdojo/Scripts/python; [ -x "$PY" ] || PY=.venv-agentdojo/bin/python
while true; do
  "$PY" -u -m evals.agentdojo_bridge run --provider nvidia --model z-ai/glm-5.3-flash --completion-cap 1024 \
    --rpm 20 --max-seconds 1800
  rc=$?
  echo "slice exit $rc at $(date)"
  [ $rc -eq 3 ] || break
done
exit $rc

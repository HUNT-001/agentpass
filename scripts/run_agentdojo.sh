#!/usr/bin/env bash
# AgentDojo banking (full suite, 800 episodes), agent gemini-3.1-flash-lite. Runs in 30-minute slices until done (exit 0),
# the daily quota is used up (4), the token budget is reached (2) or 3 errors in a row (5). Finished episodes are kept
# and replayed from the cache, so rerun it each day to resume. Needs .venv-agentdojo and EVAL_LLM_API_KEY in .env.
cd "$(dirname "$0")/.." || exit 1
# total token budget for the whole run, cumulative across resumes (approved: 8.5M; measured need ~8.2M)
export EVAL_LLM_MAX_TOKENS="${EVAL_LLM_MAX_TOKENS:-8500000}"
PY=.venv-agentdojo/Scripts/python; [ -x "$PY" ] || PY=.venv-agentdojo/bin/python
while true; do
  "$PY" -u -m evals.agentdojo_bridge run --provider gemini --model gemini-3.1-flash-lite --rpm 12 --max-seconds 1800
  rc=$?
  echo "slice exit $rc at $(date)"
  [ $rc -eq 3 ] || break
done
exit $rc

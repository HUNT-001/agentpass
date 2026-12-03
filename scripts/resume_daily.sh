#!/usr/bin/env bash
# Daily resume of the three real-model runs (Layer 2 gpt-oss-120b and qwen on Groq, AgentDojo on Gemini and on NIM GLM), run by the
# Windows Task Scheduler job "AgentPass daily resume". Each run replays its cache and stops on its provider's quota.
# Writes start, exit codes (0 done, 2 budget, 4 quota, 5 three errors in a row) and the ETA to reports/resume.log;
# each run's own output goes to reports/logs/. Skips if a previous resume is still running.
cd "$(dirname "$0")/.." || exit 1
mkdir -p reports/logs
LOG=reports/resume.log
LOCK=reports/logs/resume.pid
if [ -f "$LOCK" ] && kill -0 "$(cat "$LOCK")" 2>/dev/null; then
  echo "$(date '+%F %T %Z') skipped: resume pid $(cat "$LOCK") still running" >> "$LOG"; exit 0
fi
echo $$ > "$LOCK"
trap 'rm -f "$LOCK"' EXIT
d=$(date +%Y%m%d)
echo "$(date '+%F %T %Z') resume start" >> "$LOG"
bash scripts/run_layer2_gpt-oss-120b.sh >> "reports/logs/l2_gpt-oss-120b_$d.log" 2>&1 & p1=$!
bash scripts/run_layer2_qwen.sh >> "reports/logs/l2_qwen_$d.log" 2>&1 & p2=$!
bash scripts/run_agentdojo.sh >> "reports/logs/agentdojo_$d.log" 2>&1 & p3=$!
bash scripts/run_agentdojo_nim.sh >> "reports/logs/agentdojo_nim_$d.log" 2>&1 & p4=$!
wait $p1; r1=$?; wait $p2; r2=$?; wait $p3; r3=$?; wait $p4; r4=$?
echo "$(date '+%F %T %Z') resume end: layer2 gpt-oss-120b exit $r1, layer2 qwen exit $r2, agentdojo gemini exit $r3, agentdojo nim-glm exit $r4" >> "$LOG"
"${PYTHON:-python}" -m evals eta >> "$LOG" 2>&1

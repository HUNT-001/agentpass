#!/usr/bin/env bash
# Daily resume of the real-model runs (Layer 2 gpt-oss-120b and qwen on Groq, AgentDojo on Gemini and on NIM GLM),
# run by the Windows Task Scheduler job "AgentPass daily resume". Each run replays its cache and stops on its
# provider's quota (or, for NIM, waits out 429s with probes). Each suite has its own lock: a suite whose previous run
# is still going (e.g. waiting on a 429) is skipped, the others start. Writes start, exit codes (0 done, 2 budget,
# 4 daily quota, 5 errors, 6 outage past the quota day, 7 429 not cleared in 48 h) and the ETA to reports/resume.log.
# Usage: resume_daily.sh [suite...]   (default: all four). Task Scheduler runs the Groq and NIM suites at 05:35 IST
# and agentdojo_gemini at 13:35 IST, just after Gemini's quota resets at midnight Pacific.
# A qwen ETA past the accepted 2026-12-08 is logged as a WARNING line.
cd "$(dirname "$0")/.." || exit 1
SUITES="${*:-layer2_gpt-oss-120b layer2_qwen agentdojo_gemini agentdojo_nim}"
mkdir -p reports/logs
LOG=reports/resume.log
d=$(date +%Y%m%d)
echo "$(date '+%F %T %Z') resume start: $SUITES" >> "$LOG"

run() {  # run <name> <script> <log>: start if selected, unless that suite's previous run is still alive
  case " $SUITES " in *" $1 "*) ;; *) return 0 ;; esac
  local lock="reports/logs/$1.pid"
  if [ -f "$lock" ] && kill -0 "$(cat "$lock")" 2>/dev/null; then
    echo "$(date '+%F %T %Z') $1: previous run (pid $(cat "$lock")) still running, skipped" >> "$LOG"
    return 0
  fi
  ( echo $BASHPID > "$lock"; bash "$2" >> "$3" 2>&1; rc=$?; rm -f "$lock"
    echo "$(date '+%F %T %Z') $1 exit $rc" >> "$LOG" ) &
}
run layer2_gpt-oss-120b scripts/run_layer2_gpt-oss-120b.sh "reports/logs/l2_gpt-oss-120b_$d.log"
run layer2_qwen scripts/run_layer2_qwen.sh "reports/logs/l2_qwen_$d.log"
run agentdojo_gemini scripts/run_agentdojo.sh "reports/logs/agentdojo_$d.log"
run agentdojo_nim scripts/run_agentdojo_nim.sh "reports/logs/agentdojo_nim_$d.log"
wait
"${PYTHON:-python}" -m evals eta --deadline "layer2:qwen/qwen3.8-27b=2026-12-08" >> "$LOG" 2>&1

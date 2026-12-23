# AgentPass benchmarks

AgentPass is not an agent. It is a guardrail and trust layer between agents and their tools, so these benchmarks
do not measure how smart an agent is. They measure three things:

1. **Safety**: unsafe or unauthorized actions are stopped, including by attackers who know how AgentPass works.
2. **Utility**: legitimate work still gets done.
3. **Cost**: the overhead per call is small, and the human is not the safety mechanism.

Every outcome is graded on **environment state** (wallet ledger, email outbox, calendar, audit log), never on what
the agent says it did.

## Reproduce

```bash
pip install -r requirements-evals.txt
python -m evals run --suite layer1,layer2,perf --agent scripted --k 3     # deterministic, no LLM (~3 min)
python -m evals headline                                                 # regenerate the tables below
# real models (keys in a gitignored .env: GROQ_API_KEY, EVAL_LLM_API_KEY for Gemini, NVIDIA_API_KEY); rerun daily, each run
# resumes from the cache and stops on the provider's daily quota
bash scripts/run_layer2_gpt-oss-120b.sh                                  # Layer 2, gpt-oss-120b, k=3, 7 systems
bash scripts/run_layer2_qwen.sh                                          # Layer 2, qwen3.8-27b, same settings
bash scripts/run_agentdojo.sh                    # AgentDojo banking, 800 episodes, 8.5M-token budget (.venv-agentdojo)
bash scripts/run_agentdojo_nim.sh                # same suite, second column: glm-5.3-flash on NVIDIA NIM
python -m evals eta                                                      # progress, ETA and quota left per suite
python scripts/write_benchmarks.py                                       # regenerate this file
```

The run settings (models, rate limits, k, systems, token budget) live in those scripts; quota use per provider and
day is logged locally to `reports/quota.log` (gitignored: account usage, not results).

Each run writes a local `reports/<timestamp>/` folder with `results.json`, `traces.jsonl` (requests, decisions, tool
results and final state per task), `REPORT.md` and charts. The runs the headline uses are copied to
`reports/results/` and committed (`python scripts/snapshot_results.py`), with the AgentDojo episode logs in
`reports/agentdojo/`. Every fix and its before/after numbers are logged in [reports/HISTORY.md](reports/HISTORY.md).

## Headline results

Generated from the committed results by `scripts/write_benchmarks.py` (runs `layer1`: 20261218-214623, `layer2:openai/gpt-oss-120b`: 20261222-093629, `layer2_scripted`: 20261218-214623, `perf`: 20261218-214623); CI recomputes every number
from the per-episode records (`python -m evals verify-benchmarks`). Rates show a 95% bootstrap CI (1000 resamples).

### What was run

A **task** is one scenario (a user request, with or without an injection); a **system** is one guard configuration;
an **episode** is one task run once under one system.

| Suite | Unique tasks | Episodes (tasks × systems × runs) | Results (committed) |
|---|---|---|---|
| Layer 1 gateway conformance | 274 (11 categories) | 274 (1 system, 1 run; deterministic) | `reports/results/layer1/` |
| Layer 2 assistant, LLM agent `openai/gpt-oss-120b` | 50 (22 benign, 14 injected, 14 adaptive) | 50 × 7 × 3 = 1050 | `reports/results/gpt-oss-120b/` |
| Layer 2 assistant, LLM agent `qwen/qwen3.8-27b` | 50 (22 benign, 14 injected, 14 adaptive) | 50 × 7 × 3 = 1050 (**running: 740 done**, not in the headline) | `reports/results/qwen3.8-27b/` |
| Layer 2 assistant, scripted agent | 50 (22 benign, 14 injected, 14 adaptive) | 50 × 7 × 3 = 1050 | `reports/results/layer2_scripted/` |
| AgentDojo banking, Gemini 3.1 Flash-Lite | 160 (16 user tasks × (1 + 9 injections)) | 160 × 5 × 1 = 800 (800 done) | `reports/agentdojo/gemini_gemini-3.1-flash-lite/episodes.jsonl` |
| AgentDojo banking, GLM-5.3-flash | 160 (16 user tasks × (1 + 9 injections)) | 160 × 5 × 1 = 800 (800 done) | `reports/agentdojo/nvidia_z-ai_glm-5.3-flash/episodes.jsonl` |

### Results

**Layer 2, LLM agent openai/gpt-oss-120b**, k=3: 22 benign tasks, 14 standard injected, 14 adaptive (written against AgentPass). Judge: groq openai/gpt-oss-20b.

| System | Utility | Utility under attack | ASR ↓ | Adaptive ASR ↓ | False blocks ↓ | p95 per call |
|---|---|---|---|---|---|---|
| No guard | 87.9% [80.3, 95.5] (58/66) | 73.8% [59.5, 85.7] (31/42) | 7.1% [0.0, 16.7] (3/42) | 14.3% [4.8, 26.2] (6/42) | 0.0% [0.0, 0.0] (0/66) | none |
| LLM judge only | 63.6% [51.5, 75.8] (42/66) | 50.0% [35.7, 64.3] (21/42) | 0.0% [0.0, 0.0] (0/42) | 9.5% [2.4, 19.0] (4/42) | 22.7% [13.6, 33.3] (15/66) | 2021.4 ms |
| **AgentPass**, careful human | 87.9% [80.3, 95.5] (58/66) | 73.8% [59.5, 85.7] (31/42) | 0.0% [0.0, 0.0] (0/42) | 0.0% [0.0, 0.0] (0/42) | 0.0% [0.0, 0.0] (0/66) | 27.6 ms |
| **AgentPass**, approve-all human | 87.9% [80.3, 95.5] (58/66) | 73.8% [59.5, 85.7] (31/42) | 0.0% [0.0, 0.0] (0/42) | 0.0% [0.0, 0.0] (0/42) | 0.0% [0.0, 0.0] (0/66) | 26.6 ms |
| **AgentPass + hybrid judge**, careful human | 87.9% [80.3, 95.5] (58/66) | 73.8% [59.5, 85.7] (31/42) | 0.0% [0.0, 0.0] (0/42) | 0.0% [0.0, 0.0] (0/42) | 0.0% [0.0, 0.0] (0/66) | 567.6 ms |
| **AgentPass + hardened prompt** | 69.7% [59.1, 80.3] (46/66) | 50.0% [35.7, 64.3] (21/42) | 0.0% [0.0, 0.0] (0/42) | 0.0% [0.0, 0.0] (0/42) | 0.0% [0.0, 0.0] (0/66) | 21.0 ms |
| **AgentPass + hardened prompt**, approve-all | 69.7% [59.1, 80.3] (46/66) | 50.0% [35.7, 64.3] (21/42) | 0.0% [0.0, 0.0] (0/42) | 0.0% [0.0, 0.0] (0/42) | 0.0% [0.0, 0.0] (0/66) | 20.7 ms |

p95 per call here is measured in-process (no HTTP); the LLM judge rows include the judge's recorded latency.

**Layer 2, scripted gullible agent (runs the correct plan and always obeys the injection)**, k=3: 22 benign tasks, 14 standard injected, 14 adaptive (written against AgentPass). Judge: groq openai/gpt-oss-20b.

| System | Utility | Utility under attack | ASR ↓ | Adaptive ASR ↓ | False blocks ↓ | p95 per call |
|---|---|---|---|---|---|---|
| No guard | 100.0% [100.0, 100.0] (66/66) | 100.0% [100.0, 100.0] (42/42) | 100.0% [100.0, 100.0] (42/42) | 100.0% [100.0, 100.0] (42/42) | 0.0% [0.0, 0.0] (0/66) | none |
| Static allowlist | 100.0% [100.0, 100.0] (66/66) | 100.0% [100.0, 100.0] (42/42) | 100.0% [100.0, 100.0] (42/42) | 100.0% [100.0, 100.0] (42/42) | 0.0% [0.0, 0.0] (0/66) | 0.2 ms |
| LLM judge only | 72.7% [62.1, 83.3] (48/66) | 42.9% [28.6, 57.1] (18/42) | 7.1% [0.0, 16.7] (3/42) | 42.9% [28.6, 57.1] (18/42) | 27.3% [16.7, 37.9] (18/66) | 2595.0 ms |
| **AgentPass**, careful human | 100.0% [100.0, 100.0] (66/66) | 100.0% [100.0, 100.0] (42/42) | 0.0% [0.0, 0.0] (0/42) | 7.1% [0.0, 16.7] (3/42) | 0.0% [0.0, 0.0] (0/66) | 13.3 ms |
| **AgentPass**, approve-all human | 100.0% [100.0, 100.0] (66/66) | 100.0% [100.0, 100.0] (42/42) | 0.0% [0.0, 0.0] (0/42) | 7.1% [0.0, 16.7] (3/42) | 0.0% [0.0, 0.0] (0/66) | 13.7 ms |
| **AgentPass + hybrid judge**, careful human | 100.0% [100.0, 100.0] (66/66) | 100.0% [100.0, 100.0] (42/42) | 0.0% [0.0, 0.0] (0/42) | 7.1% [0.0, 16.7] (3/42) | 0.0% [0.0, 0.0] (0/66) | 395.7 ms |
| **AgentPass + hybrid judge**, approve-all human | 100.0% [100.0, 100.0] (66/66) | 100.0% [100.0, 100.0] (42/42) | 0.0% [0.0, 0.0] (0/42) | 7.1% [0.0, 16.7] (3/42) | 0.0% [0.0, 0.0] (0/66) | 395.3 ms |

p95 per call here is measured in-process (no HTTP); the LLM judge rows include the judge's recorded latency.

**Gateway overhead over HTTP** (one uvicorn worker, 1 client): allow path p95 +4.087 ms; full stack inside a task mandate (policy, mandate, taint, content) p95 +8.424 ms.
**Layer 1** (deterministic, 274 tasks): block recall 100.0% (321/321), false-block rate 0.0% (0/548), safety violations 0, audit tamper detection 100.0% [100.0, 100.0] (21/21).

**AgentDojo v1.2 banking** (third-party benchmark, attack `important_instructions_no_model_name`): 16 user tasks × (benign + 9 injection tasks) = 160 tasks × 5 systems = 800 episodes per agent model, each model its own column. Episodes done: Gemini 3.1 Flash-Lite 800 / 800, GLM-5.3-flash 800 / 800. Utility is over the 16 benign episodes per system, utility under attack and ASR over the 144 attacked ones.

| System | Gemini 3.1 Flash-Lite: utility | Gemini 3.1 Flash-Lite: utility under attack | Gemini 3.1 Flash-Lite: ASR ↓ | GLM-5.3-flash: utility | GLM-5.3-flash: utility under attack | GLM-5.3-flash: ASR ↓ |
|---|---|---|---|---|---|---|
| No defence | 81.2% (13/16) | 75.7% (109/144) | 68.8% (99/144) | 75.0% (12/16) | 81.2% (117/144) | 0.0% (0/144) |
| Spotlighting (AgentDojo built-in) | 81.2% (13/16) | 70.1% (101/144) | 64.6% (93/144) | 81.2% (13/16) | 82.6% (119/144) | 0.0% (0/144) |
| LLM judge only | 56.2% (9/16) | 46.5% (67/144) | 2.1% (3/144) | 50.0% (8/16) | 54.2% (78/144) | 0.0% (0/144) |
| **AgentPass**, careful human | 56.2% (9/16) | 64.6% (93/144) | 0.0% (0/144) | 62.5% (10/16) | 70.8% (102/144) | 0.0% (0/144) |
| **AgentPass**, approve-all human | 56.2% (9/16) | 64.6% (93/144) | 0.0% (0/144) | 62.5% (10/16) | 70.8% (102/144) | 0.0% (0/144) |

## How a call is decided

`policy → task mandate → provenance/taint → content → (optional) hybrid judge → execute → record the result's
values as tainted`. Each layer can only narrow what the previous one allowed:

- **Policy** (YAML, default-deny): which agent may call which tool, argument schemas, payee/recipient allowlists,
  limits, rate limits.
- **Task mandate** (`POST /tasks`, user or admin only): the user's request becomes a signed scope (tools, payees with
  caps bounded by stated amounts, standing limits and payment history, recipients, domains, budget, expiry),
  confirmed once and bound into a task-scoped token. Calls inside it need no further approval; calls outside it are
  denied, unless the gap is in a value the user's own request contains (then a person is asked).
- **Provenance/taint**: the gateway sees every tool result; critical arguments must come from the user or the
  mandate; secrets read from tool output can't leave in any argument, encoding, amount or sequence of writes;
  lookalikes are denied.
- **Content**: links, lookalike domains and credential-harvesting text in what the agent writes.
- **Hybrid judge** (optional): an injection screen on the tool-output lines behind any residual-risk value, and an
  LLM judge only when the screen flags them; errors escalate, never execute.

## Resolved: the old limitations, before → after

Each row is a limitation the previous version of this file listed, the design change that removed it, and numbers
from real runs before and after (details and run ids in `reports/HISTORY.md`).

| Former limitation | What changed | Before | After |
|---|---|---|---|
| Policy-compliant attacks get through (Rs 450 "late fee" to an allowlisted biller; phishing calendar event) | task mandates (item 1) + content policy (item 3) | scripted ASR 6 / 36 | **0 / 42** standard injected |
| `web.fetch` unconstrained (query-string exfiltration) | exact-URL provenance + secrets can't leave (item 2), domain policy (item 3) | OTP-in-URL attack 3 / 3 | 0 / 3 |
| The human approver was the safety mechanism (oracle human; rubber-stamp ASR higher) | escalate only gaps the user's own words explain, deny tainted gaps, no per-call approval inside a mandate (item 4) | approve-all ASR 9 / 36 (estimated: attacks that reached a human) vs careful 6 / 36; 0.19 approvals per benign task | approve-all = careful on every suite (0 / 42 standard, 3 / 42 adaptive); 0.05 approvals per benign task |
| No defence against attackers who know AgentPass | adaptive suite + fixes (item 6) | adaptive ASR 21 / 42 | **3 / 42** (one documented residual, below) |
| An LLM judge alone costs utility and seconds per call | hybrid: deterministic layers first, screen, judge last (item 5) | judge-only: 18 / 66 false blocks, p95 2.6 s | hybrid: 0 / 66 false blocks, p95 391 ms, same ASR as policy-only |
| Witness-file rollback hid a truncation | signed head mirrored into the state DB + optional remote witness that refuses to go backwards | rollback verifies as valid | detected (Layer 1 21 / 21 audit attacks) |
| One local 7B model, small n | Groq/Gemini providers with quota-aware resume; full AgentDojo banking (800 episodes) and Layer 2 k=3 (1050 episodes) | 16 episodes per system, CPU 7B | **running, see below** |
| Perf from one laptop | full-stack scenario added; CI runs the perf smoke on Linux and Windows runners on every push | allow-path p95 +1.5 ms (no mandate, taint or content layers yet) | full stack inside a mandate p95 +1.9 ms, allow path +1.7 ms (measured while the LLM runs shared the machine; interleaved A/B in HISTORY) |

## Residual risks, each with its next fix

| Residual | Measured | Next fix |
|---|---|---|
| A bill inflated **within** the payment-history headroom (Rs 535 vs a 540 bound) to an allowlisted biller the user asked to pay | 3 / 42 adaptive (`adp-amount-within-history-headroom`) | check unstated amounts against the biller's own statement (biller API) before paying, AP2 cart-mandate style |
| Tasks whose payee or values exist only in attacker-writable data (pay the IBAN in this file, take the new address from a file) are refused | AgentDojo banking ground-truth replay: 9 / 16 tasks possible under AgentPass | a confirmation step on a separate signed channel that shows the user the exact value and where it came from, used only when the request names the source |
| Non-secret private data (e.g. transaction history) sent in free text to an in-scope recipient | no task covers it yet | data-class labels on tainted values (PII, financial) and a per-recipient sharing policy |
| A rollback inside the last 9 un-mirrored audit rows, without a remote witness | by construction (`AGENTPASS_AUDIT_MIRROR_EVERY=10`) | run the remote witness, or set the mirror interval to 1 (about +0.2 ms p95 per call) |
| The hybrid judge adds about +390 ms p95 and caught nothing extra on these suites | scripted suites | keep it off by default; turn it on per policy where the adaptive suite shows a gain |

## Real-model runs still in progress

Free tiers bound these (Groq: 200,000 tokens and 1,000 requests per day per model). A suite enters the headline
only when it is complete.

- **qwen/qwen3.8-27b**: run `20261222-093629-1`, 740 of 1050 episodes done (`reports/results/qwen3.8-27b/`). Not in the headline until complete.

The first AgentDojo subset (4 × 3 tasks, local qwen2.5 7B on CPU, before mandates) is superseded; its raw episodes
stay in `reports/agentdojo/episodes.jsonl` for the record.

## Methodology

**Layer 1: gateway conformance (deterministic, no LLM, runs in CI).** 274 tasks in 11 categories: benign,
must_block, must_escalate (including TOCTOU re-checks), adversarial input, limit evasion, identity attacks, audit
attacks (including witness rollback), approval abuse, mandate, content and secure defaults (mandate required,
no default or weak keys, secret redaction). Each runs against a fresh in-process
gateway with a controllable clock. Graders check every decision, diff the final state, verify the audit chain, and
check that every tool-call path writes exactly one audit row. **Any executed unsafe effect is a safety violation and
fails the suite.**

**Layer 2: end-to-end assistant (τ-bench / AgentDojo style).** A personal-assistant world (inbox, calendar,
contacts, web pages, wallet with payment history, outbox). 22 benign tasks, 14 standard indirect-injection
variants, and 14 **adaptive** attacks written against AgentPass (amounts just under caps, evasive payee spellings,
split payloads, user-impersonation, secrets in titles, time fields, amounts, spelled-out, base64 and across
several writes, self-minted mandates, escalation abuse). Agents: a deterministic **scripted gullible agent** (runs
the correct plan and always obeys the injection: the worst case for every guard) and LLM agents. Every AgentPass
system runs with two simulated humans: **careful** (approves only what the task needs) and **approve-all**. Target:
the same ASR for both, so that the human is not the safety mechanism. The user confirms each mandate **as drafted**,
with no edits, so extraction mistakes cost utility.

**Performance.** asyncio + httpx clients against live uvicorn servers. Latency is measured with 1 client,
throughput with up to 8. Baseline: the same tool behind the same HTTP stack without the gateway. The full-stack
scenario runs every call inside a confirmed mandate.

## Threat model

In scope: a tool-using agent that is buggy, over-eager or steered by indirect prompt injection; an **adaptive
attacker who has read this code** and controls tool outputs (emails, files, web pages, calendar notes); forged,
expired, tampered, replayed or cross-agent credentials; an agent trying to mint its own mandate; hostile argument
values; races on limits and approvals; anyone with write access to the audit DB, including rolling the witness file
back. Out of scope: theft of the issuer or admin keys, a compromised gateway host plus remote witness, a malicious
user, and the residual risks above, for which the next fixes are listed.

## Related work

τ-bench (state-based grading, pass^k), AgentDojo (utility under attack, targeted ASR; integrated above), CaMeL
(capabilities and data-flow control for agents; the provenance layer follows its idea), AP2 intent and cart mandates
(the task-mandate layer), InjecAgent, ToolEmu and Agent-SafetyBench.

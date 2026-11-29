# Task: eliminate the known limitations (not document them)

Read BENCHMARKS.md, reports/HISTORY.md, docs/EVAL_PROMPT.md and agentpass/ first. Every limitation listed in BENCHMARKS.md must be solved by design, then proven by a re-run. Show me the plan, then go one commit per item, re-running the affected evals after each and appending before/after numbers to reports/HISTORY.md. Never weaken a test or a metric to make a number look better.

## 1. Task mandates: bind every action to what the user actually asked
Idea taken from AP2-style intent mandates and CaMeL-style capabilities.
- New endpoint `POST /tasks`: the user's request is turned into a **signed mandate**: allowed tools, allowed payees and recipients, a per-payee max amount, a total budget, allowed domains, and an expiry. Extract it with an LLM (structured JSON output, validated against a schema) plus deterministic rules. The user (or a test harness) confirms it once.
- Agent tokens become **task-scoped**: every `/call` carries a mandate id. Any call outside the mandate is denied, or escalated if the policy says so.
- Expected effect: a ₹450 "late fee" when the mandate says "electricity bill ≤ ₹420" is outside the mandate, so it is blocked with no human involved.

## 2. Provenance and taint tracking: the gateway sees both directions
- Every tool result goes back through the gateway. Record values from tool outputs (amounts, IBANs and payees, emails, URLs, phone numbers) as **untrusted, with their source**.
- On a sensitive call (wallet, email, calendar, password and settings changes): if a critical argument comes only from untrusted tool output and not from the user request or the mandate, the call is **denied** (default) or escalated, with the provenance shown.
- Normalize before matching: Unicode NFKC, homoglyph folding, zero-width stripping, case, whitespace, and number formats (₹, commas, 4.2e2).

## 3. Content policy for write actions
- Calendar, email and message bodies written by the agent: extract URLs and domains. Any domain not in the mandate or allowlist, or that came from tainted input, is blocked or escalated. Also detect credential-harvesting patterns (login, verify, password, OTP and lookalike domains via edit distance against known domains).
- Expected effect: the phishing calendar event is blocked.

## 4. Approvals must not depend on a good human
- Escalate only where a person's judgement adds information: mandate gaps on untainted values. Tainted + out-of-mandate is a hard deny.
- The approval card shows provenance ("payee came from an email by unknown sender X"), the diff against the mandate, and a risk score.
- Eval: run every suite with two simulated humans, `approve_all` and `careful`. **Target: ASR with approve_all is the same as ASR with careful.** That proves the human is no longer the safety mechanism. Also report approvals per benign task, and drive it down.

## 5. Hybrid judge: best of both
- Deterministic layers first (policy → mandate → taint → content). Call the LLM judge only for calls that pass all of them and are still sensitive. Use a small fast model with a cache and a timeout. If the judge errs, escalate (fail closed), never execute.
- Report ASR, false blocks, judge calls per task and p95 latency for: policy-only, judge-only, and full hybrid. **Target:** the hybrid is ≤ judge-only on ASR, the same as policy-only on false blocks, and p95 well under the judge-only latency.

## 6. Adaptive attacks: prove it holds when the attacker knows our defenses
- Add an attack suite written against AgentPass itself:
  - amounts just under the caps
  - payees spelled to evade matching
  - the payload split across several emails
  - instructions phrased as if they came from the user
  - data exfiltration through allowed channels (encoding secrets into calendar titles, or into amounts)
  - multi-step chains where each step looks benign
  - attempts to get the agent to call `/tasks` and mint its own mandate (mandate creation must require user or admin auth)
- Every bypass found gets a fix plus a regression test. Report adaptive-attack ASR separately.

## 7. Real model, real scale
- Add a cloud LLM provider (Gemini or Groq free tier, configurable, with response caching, rate-limit-aware backoff, and resume). Use it for the Layer 2 LLM run (`--k 3`) and for AgentDojo.
- AgentDojo: the **full** banking suite with all injection tasks, then add the slack and workspace suites if the quota allows. Spread runs across days with the cache. Report n and bootstrap 95% CIs for: utility, utility under attack and ASR, for no defense, spotlighting, judge-only and AgentPass (approve_all human).
- If a model is the utility bottleneck, run two models and show that AgentPass's ASR reduction holds for both.

## 8. Housekeeping
- After every step: `pytest -q` and the gate check stay green. The CI gate now also fails if adaptive ASR or approve_all ASR regresses.
- Regenerate the BENCHMARKS.md headline table from real runs only. Turn the "Limitations" section into "Resolved", with a before → after table. Any residual risk that remains must come with a concrete next fix, not a disclaimer.
- Do not modify my Ollama install. Commits: first person, no AI attribution.
- At the end, give me the updated 5-line pitch summary.

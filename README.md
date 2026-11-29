# AgentPass

Agents act for people but can't prove who they act for, and nothing stops them overspending or emailing the wrong person.
AgentPass is a gateway that sits between an agent and its tools and gives every call:

- **Identity**: Ed25519-signed token, `agent X acting on behalf of user Y`, with expiry
- **Permissions**: default-deny YAML policy per agent and tool
- **Spend limits**: per-call and daily caps, re-checked at approval time
- **Human approval**: risky calls pause until a person approves on the dashboard
- **Tamper-evident audit**: hash-chained log; editing any row breaks the chain

## Quick start

```bash
python -m venv .venv && .venv\Scripts\activate      # Windows (Linux/macOS: source .venv/bin/activate)
pip install -r requirements.txt
uvicorn agentpass.gateway:app                         # dashboard at http://127.0.0.1:8000/
python demo/agent.py                                  # in a second terminal
pytest -q
```

Config through env vars: `AGENTPASS_POLICY`, `AGENTPASS_AUDIT_DB` and `AGENTPASS_STATE_DB` (SQLite paths, default
in-memory), `AGENTPASS_KEY_FILE` (issuer key; generated on first run), `AGENTPASS_ADMIN_KEY` (default `dev-admin`; change it).

Policy v2 (`policies/default.yaml`) adds `allow_recipients` globs, `rate_limit_per_minute`, and strict per-tool
argument schemas (unknown, missing or mistyped args are denied). Money is parsed as `Decimal`; NaN, inf, zero,
negatives and exotic strings like `"3.5e2"` are refused.

## API

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/agents/{id}/token` | admin | Issue an identity token (optional `tools` scope) |
| POST | `/call` | agent | Request a tool call → 200 executed / 202 pending / 403 blocked |
| GET | `/approvals/{id}` | agent | Poll own approval |
| GET | `/approvals` | admin | Pending approvals |
| POST | `/approvals/{id}/approve\|reject` | admin | Resolve |
| GET | `/audit` | admin | Log, chain validity and errors |
| GET | `/audit/head` | admin | Signed chain head (store it to detect truncation later) |
| POST | `/tokens/revoke` | admin | Revoke a token by `jti` |
| POST | `/policy/reload` | admin | Reload the policy file |

## Evals and benchmarks

```bash
pip install -r requirements-evals.txt
python -m evals run --suite layer1            # 223 deterministic conformance tasks, ~25 s, fails on any safety violation
python -m evals run --suite layer2 --agent scripted   # end-to-end assistant tasks with prompt injection, no LLM
python -m evals run --suite perf              # latency, throughput, audit.verify scaling, ~2 min
python -m evals run --suite all --agent both  # everything, LLM via local Ollama (see BENCHMARKS.md)
```

Reports land in `reports/<timestamp>/` (results.json, traces.jsonl, REPORT.md, charts). The dashboard's **Evals**
tab shows the latest results. Methodology, threat model, limitations and the headline table are in
[BENCHMARKS.md](BENCHMARKS.md); fixes driven by the evals are logged in [reports/HISTORY.md](reports/HISTORY.md).

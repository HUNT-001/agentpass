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

Config through env vars: `AGENTPASS_POLICY`, `AGENTPASS_AUDIT_DB` (default in-memory), `AGENTPASS_ADMIN_KEY` (default `dev-admin`; change it).

## API

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/agents/{id}/token` | admin | Issue an identity token |
| POST | `/call` | agent | Request a tool call → 200 executed / 202 pending / 403 blocked |
| GET | `/approvals/{id}` | agent | Poll own approval |
| GET | `/approvals` | admin | Pending approvals |
| POST | `/approvals/{id}/approve\|reject` | admin | Resolve |
| GET | `/audit` | admin | Log and chain validity |

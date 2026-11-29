# AgentPass: build spec (2 weeks)

Hackathon track: **A1, Software built for agents** (identity, permissions, payments, sandboxes, testing).

## Pitch
Agents are becoming users of software, but they have no identity, no limits and no audit trail.
AgentPass is the trust layer: any agent, any tool, every call checked, signed and logged.

## Architecture
```
Agent (LLM / MCP client) ──token──▶ AgentPass gateway ──▶ tools (email, calendar, wallet, …)
                                      │ verify identity
                                      │ evaluate policy  → allow | deny | approval
                                      │ approval queue   ◀── human (dashboard / Telegram)
                                      └ hash-chained audit log
```

## Done (scaffold, 16 tests passing)
- Signed tokens, policy engine, spend limits, approval queue, audit chain, mock wallet and tools, dashboard, demo agent

## Milestones
**Week 1: make it real**
1. **MCP server front-end**: expose the gateway as an MCP server so Claude Desktop or any MCP client can use it with no code changes (`mcp` Python SDK). *This is the headline feature.*
2. **Real LLM agent**: replace the scripted demo with an LLM tool-calling agent (Gemini or Groq free tier) that goes through AgentPass.
3. **Persistence**: SQLite for approvals and wallet; persist the issuer key (`AGENTPASS_KEY_FILE`).
4. **Policy v2**: recipient allowlists (`email.send to: *@company.com`), time windows, rate limits per minute.

**Week 2: wow and polish**
5. **Telegram approvals**: approve or reject from a phone with inline buttons.
6. **Sandbox / dry-run mode**: `X-AgentPass-Mode: dry-run` evaluates and logs without executing; a replay of a recorded agent session against a new policy answers "what would this policy have blocked?".
7. **Real-ish payments**: Razorpay or Stripe test mode behind the `MockWallet` interface.
8. **Dashboard polish**, a 3-minute demo video, the deck, and deployment (Render or Railway).

## Demo script (3 min)
1. The agent is asked to "pay my bills and tell my landlord". 2. Calendar read is allowed. 3. A ₹900 payment is blocked (over limit).
4. A ₹350 payment appears on the phone, is approved, executes. 5. An email to an unknown address is rejected.
6. Someone edits the DB → the dashboard shows **AUDIT CHAIN BROKEN**.

## Out of scope
Multi-tenant auth, KMS-backed keys, real money.

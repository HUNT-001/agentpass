# AgentPass: notes for Claude Code

- Python 3.10+, FastAPI, pydantic v2. Package lives in `agentpass/`. Work through `SPEC.md` milestones in order.
- Keep the gateway default-deny. Every tool call path must write exactly one audit entry per outcome.
- New tools: add them to `ToolRegistry` and to `policies/default.yaml`, with tests.
- Run `pytest -q` after every change; don't finish a task with failing tests.
- Keep modules small and dependency-free where possible; no new frameworks without a reason.
- Commits: plain first-person messages, no AI attribution lines.

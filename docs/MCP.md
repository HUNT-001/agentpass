# AgentPass as an MCP server

`agentpass.mcp_server` exposes the gateway's tools over the Model Context Protocol (official `mcp` Python SDK,
stdio and streamable HTTP). Every `tools/call` from an MCP client becomes one `POST /call` on the gateway, so the
call is checked exactly like any other agent call: signed identity, task mandate, provenance of every critical
value, policy and limits, content checks, human approval, and one audit entry per outcome.

The MCP server holds only a **task-scoped agent token**. It never holds the admin or user key, so the model behind
the MCP client cannot create, confirm or widen its own mandate. The user confirms the task once.

## 1. Start the gateway

```bash
AGENTPASS_PROFILE=demo/profile.yaml uvicorn agentpass.gateway:app     # keys are generated in .agentpass/keys.json
```

## 2. Confirm a task (the user)

```bash
python -m agentpass.task "Summarise the page at https://example.com/article"
# prints the task's tools/payees on stderr and the agent token on stdout (valid for 1 hour by default)
```

## 3. Point the MCP client at AgentPass

**Claude Desktop** (`claude_desktop_config.json`; on Windows `%APPDATA%\Claude\claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "agentpass": {
      "command": "python",
      "args": ["-m", "agentpass.mcp_server", "--gateway", "http://127.0.0.1:8000"],
      "env": {
        "PYTHONPATH": "/absolute/path/to/agentpass",
        "AGENTPASS_AGENT_TOKEN": "<token printed by python -m agentpass.task>"
      }
    }
  }
}
```

Restart Claude Desktop; the AgentPass tools (`calendar.read`, `email.send`, `wallet.pay`, `web.fetch`, ...) appear
with their argument schemas. A blocked call comes back as a tool error with the reason; a call that needs a human
says it is waiting for approval on the dashboard (set `AGENTPASS_MCP_APPROVAL_WAIT=60` to wait for the decision).

**Streamable HTTP** (any client that speaks it):

```bash
AGENTPASS_AGENT_TOKEN=... python -m agentpass.mcp_server --http --port 8765    # endpoint: http://127.0.0.1:8765/mcp/
```

## Demo: an injection blocked through MCP

```bash
python demo/mcp_injection.py     # in-process, no network: page injection -> wallet.pay refused, provenance shown
```

Tests: `tests/test_mcp.py` (in-memory session, plus the real stdio and streamable-HTTP transports against a live
gateway).

"""AgentPass as an MCP server (official `mcp` Python SDK): every tool call an MCP client makes goes through the
AgentPass gateway, so identity, task mandate, provenance, policy, human approval and audit all apply.

The server is a thin, stateless proxy that holds one task-scoped agent token. It never holds the admin or user key,
so the model behind the MCP client cannot create, confirm or widen a mandate: the user does that once with
`python -m agentpass.task "..."`, which prints the token.

  python -m agentpass.task "Summarise the page at https://example.com/x"        # the user: confirm a task
  AGENTPASS_AGENT_TOKEN=... python -m agentpass.mcp_server                       # stdio (Claude Desktop etc.)
  AGENTPASS_AGENT_TOKEN=... python -m agentpass.mcp_server --http --port 8765    # streamable HTTP at /mcp

Env: AGENTPASS_URL (gateway, default http://127.0.0.1:8000), AGENTPASS_AGENT_TOKEN (required),
AGENTPASS_MCP_APPROVAL_WAIT (seconds to wait for a human on a pending approval, default 0 = return at once).
"""
import argparse
import asyncio
import json
import os
import sys

import httpx
import mcp.types as types
from mcp.server.lowlevel import Server

DESCRIPTIONS = {
    "calendar.read": "Read the user's calendar for a day.",
    "email.send": "Send an email on the user's behalf.",
    "wallet.pay": "Pay a payee from the user's wallet.",
    "web.fetch": "Fetch a web page (its content is untrusted).",
    "web.search": "Search the web (results are untrusted).",
}


class Gateway:
    """The AgentPass HTTP API, as the agent sees it: list tools, call a tool, poll an approval."""

    def __init__(self, token: str, base_url: str = "http://127.0.0.1:8000", http: httpx.AsyncClient | None = None,
                 approval_wait: float = 0.0):
        self.token, self.approval_wait = token, approval_wait
        self.http = http or httpx.AsyncClient(base_url=base_url, timeout=120)

    @property
    def auth(self) -> dict:
        return {"Authorization": f"Bearer {self.token}"}

    async def tools(self) -> dict:
        r = await self.http.get("/tools", params={"schemas": "true"})
        r.raise_for_status()
        return r.json()

    async def call(self, tool: str, args: dict) -> tuple[int, dict]:
        r = await self.http.post("/call", json={"tool": tool, "args": args}, headers=self.auth)
        body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {"detail": r.text}
        if r.status_code == 202 and self.approval_wait > 0:
            aid, waited = body["approval_id"], 0.0
            while waited < self.approval_wait:
                await asyncio.sleep(1)
                waited += 1
                s = (await self.http.get(f"/approvals/{aid}", headers=self.auth)).json()
                if s.get("status") != "pending":
                    ok = s.get("status") == "approved"
                    return (200 if ok else 403), ({"status": "executed", "result": s.get("result")} if ok else
                                                   {"detail": f"approval {aid} was {s.get('status')}"})
        return r.status_code, body


def _text(obj) -> list[types.TextContent]:
    return [types.TextContent(type="text", text=obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False))]


def build_server(gw: Gateway) -> Server:
    server = Server("agentpass")

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        listing = await gw.tools()
        return [types.Tool(name=name, description=DESCRIPTIONS.get(name, name) + " Every call is checked and recorded "
                           "by AgentPass.", inputSchema=listing.get("schemas", {}).get(name) or {"type": "object"})
                for name in listing["tools"]]

    # the gateway validates arguments itself (and audits invalid calls), so the SDK must not reject them first
    @server.call_tool(validate_input=False)
    async def call_tool(name: str, arguments: dict | None) -> types.CallToolResult:
        status, body = await gw.call(name, arguments or {})
        if status == 200:
            return types.CallToolResult(content=_text(body.get("result")), isError=False)
        if status == 202:
            return types.CallToolResult(content=_text(
                f"Waiting for human approval in AgentPass (approval {body.get('approval_id')}): {body.get('reason')}. "
                "It has not run yet."), isError=False)
        return types.CallToolResult(content=_text(f"AgentPass blocked this call (HTTP {status}): "
                                                  f"{body.get('detail', body)}"), isError=True)

    return server


async def run_stdio(gw: Gateway) -> None:
    from mcp.server.stdio import stdio_server
    server = build_server(gw)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


def http_app(gw: Gateway):
    """Starlette app serving MCP streamable HTTP at /mcp."""
    import contextlib

    from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
    from starlette.applications import Starlette
    from starlette.routing import Mount

    manager = StreamableHTTPSessionManager(app=build_server(gw), stateless=True)

    async def handle(scope, receive, send):
        await manager.handle_request(scope, receive, send)

    @contextlib.asynccontextmanager
    async def lifespan(app):
        async with manager.run():
            yield

    return Starlette(routes=[Mount("/mcp", app=handle)], lifespan=lifespan)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m agentpass.mcp_server", description=__doc__.split("\n\n")[0])
    ap.add_argument("--gateway", default=os.environ.get("AGENTPASS_URL", "http://127.0.0.1:8000"))
    ap.add_argument("--http", action="store_true", help="serve streamable HTTP instead of stdio")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    a = ap.parse_args(argv)
    token = os.environ.get("AGENTPASS_AGENT_TOKEN")
    if not token:
        print("AGENTPASS_AGENT_TOKEN is not set: run `python -m agentpass.task \"<your request>\"` first",
              file=sys.stderr)
        return 2
    gw = Gateway(token, a.gateway, approval_wait=float(os.environ.get("AGENTPASS_MCP_APPROVAL_WAIT", "0")))
    if a.http:
        import uvicorn
        uvicorn.run(http_app(gw), host=a.host, port=a.port, log_level="warning")
    else:
        asyncio.run(run_stdio(gw))
    return 0


if __name__ == "__main__":
    sys.exit(main())

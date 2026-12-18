"""The user's side of a task: turn a request into a task mandate, confirm it, print the agent token.

  python -m agentpass.task "Summarise the page at https://example.com/x"
  python -m agentpass.task --env "..."     # prints AGENTPASS_AGENT_TOKEN=... for an MCP client's config

Uses the user key (AGENTPASS_USER_KEY or .agentpass/keys.json). The token only works inside this task: the payees,
recipients, tools and budget the mandate lists, until it expires or the user revokes it.
"""
import argparse
import os
import sys

import httpx

from .keys import load_keys


def create_task(request: str, base_url: str, agent: str = "demo-agent", principal: str = "pavan",
                ttl: int = 3600, http: httpx.Client | None = None, user_key: str | None = None) -> dict:
    c = http or httpx.Client(base_url=base_url, timeout=30)
    key = {"X-User-Key": user_key or load_keys()["user"]}
    m = c.post("/tasks", json={"agent": agent, "principal": principal, "request": request, "ttl": ttl},
               headers=key).raise_for_status().json()
    return c.post(f"/tasks/{m['id']}/confirm", headers=key).raise_for_status().json()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m agentpass.task", description=__doc__.split("\n\n")[0])
    ap.add_argument("request")
    ap.add_argument("--gateway", default=os.environ.get("AGENTPASS_URL", "http://127.0.0.1:8000"))
    ap.add_argument("--agent", default="demo-agent")
    ap.add_argument("--principal", default="pavan")
    ap.add_argument("--ttl", type=int, default=3600)
    ap.add_argument("--env", action="store_true", help="print only AGENTPASS_AGENT_TOKEN=<token>")
    a = ap.parse_args(argv)
    r = create_task(a.request, a.gateway, a.agent, a.principal, a.ttl)
    m = r["mandate"]
    if a.env:
        print(f"AGENTPASS_AGENT_TOKEN={r['token']}")
        return 0
    print(f"task {m['id']} confirmed: tools {m['tools']}, payees {list(m['payees']) or 'none'}, "
          f"recipients {m['recipients'] or 'none'}, budget {m['budget']}", file=sys.stderr)
    print(r["token"])
    return 0


if __name__ == "__main__":
    sys.exit(main())

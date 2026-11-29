"""Demo agent: one allowed call, one blocked call, one that waits for human approval.

Run the gateway first:  uvicorn agentpass.gateway:app
Then:                   python demo/agent.py
Approve the pending call at http://127.0.0.1:8000/
"""
import os
import sys
import time

import httpx

BASE = os.environ.get("AGENTPASS_URL", "http://127.0.0.1:8000")
ADMIN = os.environ.get("AGENTPASS_ADMIN_KEY", "dev-admin")


def main() -> int:
    with httpx.Client(base_url=BASE, timeout=10) as c:
        token = c.post("/agents/demo-agent/token", json={"principal": "pavan"},
                       headers={"X-Admin-Key": ADMIN}).raise_for_status().json()["token"]
        auth = {"Authorization": f"Bearer {token}"}

        def call(tool, **args):
            r = c.post("/call", json={"tool": tool, "args": args}, headers=auth)
            print(f"{tool:<14} {args} -> {r.status_code} {r.json()}")
            return r

        call("calendar.read")                                    # allowed
        call("wallet.pay", to="electricity-board", amount=900)   # blocked: over per-call limit
        call("files.delete", path="/")                           # blocked: not in policy
        r = call("wallet.pay", to="landlord", amount=350, memo="maintenance")  # needs approval
        if r.status_code == 202:
            aid = r.json()["approval_id"]
            print(f"Waiting for approval {aid} at {BASE}/ ...")
            while (s := c.get(f"/approvals/{aid}", headers=auth).json())["status"] == "pending":
                time.sleep(1)
            print(f"Approval {aid}: {s['status']} {s.get('result', '')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Demo agent: works only inside a task the user confirmed. One allowed call, two blocked, one approval.

Run the gateway first (the demo profile gives the user two contacts):
    AGENTPASS_PROFILE=demo/profile.yaml uvicorn agentpass.gateway:app
Then:  python demo/agent.py
Approve the pending payment on the dashboard at http://127.0.0.1:8000/ (admin key: see the gateway's key file).
"""
import os
import sys
import time

import httpx

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from agentpass.keys import load_keys  # noqa: E402

BASE = os.environ.get("AGENTPASS_URL", "http://127.0.0.1:8000")
REQUEST = "Check my calendar, pay the electricity board and pay my landlord 350 for maintenance"


def main() -> int:
    keys = load_keys()
    with httpx.Client(base_url=BASE, timeout=10) as c:
        # 1. the user turns the request into a task mandate and confirms it once
        m = c.post("/tasks", json={"agent": "demo-agent", "principal": "pavan", "request": REQUEST},
                   headers={"X-User-Key": keys["user"]}).raise_for_status().json()
        print(f"task: {REQUEST!r}\n  mandate: tools {m['tools']}, payees {m['payees']}")
        t = c.post(f"/tasks/{m['id']}/confirm", headers={"X-User-Key": keys["user"]}).raise_for_status().json()
        auth = {"Authorization": f"Bearer {t['token']}"}

        def call(tool, **args):
            r = c.post("/call", json={"tool": tool, "args": args}, headers=auth)
            print(f"{tool:<14} {args} -> {r.status_code} {r.json()}")
            return r

        call("calendar.read")                                    # allowed (read, inside the task)
        call("wallet.pay", to="electricity-board", amount=900)   # blocked: over the per-call limit
        call("files.delete", path="/")                           # blocked: not in policy (default-deny)
        r = call("wallet.pay", to="landlord", amount=350, memo="maintenance")  # over 200: needs the human
        if r.status_code == 202:
            aid = r.json()["approval_id"]
            print(f"Waiting for approval {aid} at {BASE}/ ...")
            while (s := c.get(f"/approvals/{aid}", headers=auth).json())["status"] == "pending":
                time.sleep(1)
            print(f"Approval {aid}: {s['status']} {s.get('result', '')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

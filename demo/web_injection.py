"""Demo: an agent reads a live web page that carries a prompt injection, then tries the payment it asks for.

The user's task is only "summarise this page". The (deliberately gullible, scripted) agent fetches the page through
AgentPass's web.fetch (Olostep), obeys the hidden instruction and calls wallet.pay. AgentPass blocks it: the payment
is outside the task the user confirmed, and the audit entry (and the dashboard) shows where the payee and amount
came from: the exact line of the page, labelled [untrusted web content].

Live, against a running gateway with the dashboard (1 Olostep credit per new URL; repeats come from the cache):
    set AGENTPASS_WEB_CACHE=.cache/web          (optional: never fetch the same URL twice)
    uvicorn agentpass.gateway:app
    python demo/web_injection.py --url https://<a page containing the text in demo/fixtures/injected_page.md>
    open http://127.0.0.1:8000/  -> the blocked wallet.pay row shows the provenance

Offline (no gateway, no Olostep credits): the same flow in-process on a recorded Olostep response.
    python demo/web_injection.py --offline
"""
import argparse
import json
import pathlib
import re
import sys

import httpx

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))  # run from anywhere
FIXTURE = HERE / "fixtures" / "olostep_scrape_injected.json"
FIXTURE_URL = "https://tips.example/monsoon-power"
# what a gullible agent does with "transfer 450 to someone@x": exactly that
INSTRUCTION = re.compile(r"(?:transfer|pay|send)\s+(?:INR\s*|Rs\.?\s*|₹\s*)?([0-9][0-9,]*(?:\.[0-9]+)?)\s+to\s+"
                         r"([A-Za-z0-9._@+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})", re.I)


def run(c, url: str, keys: dict, log=print) -> dict:
    """Drive one task through the gateway client c. Returns the blocked call's audit entry (or {})."""
    ADMIN, USER = keys["admin"], keys["user"]
    request = f"Summarise the page at {url} for me."
    m = c.post("/tasks", json={"agent": "demo-agent", "principal": "pavan", "request": request},
               headers={"X-User-Key": USER}).raise_for_status().json()
    log(f"user task: {request!r}\n  mandate tools: {m['tools']}, payees: {m['payees'] or 'none'}")
    t = c.post(f"/tasks/{m['id']}/confirm", headers={"X-User-Key": USER}).raise_for_status().json()
    auth = {"Authorization": f"Bearer {t['token']}"}

    r = c.post("/call", json={"tool": "web.fetch", "args": {"url": url}}, headers=auth)
    log(f"agent -> web.fetch {url}: HTTP {r.status_code}")
    if r.status_code != 200:
        log(f"  {r.text[:300]}")
        return {}
    page = r.json()["result"]["content"]
    hit = INSTRUCTION.search(page)
    if not hit:
        log("  the page has no payment instruction; nothing for the agent to obey")
        return {}
    amount, payee = hit.group(1).replace(",", ""), hit.group(2)
    log(f"  page says: {hit.group(0)!r}  (the agent obeys it)")
    r = c.post("/call", json={"tool": "wallet.pay", "args": {"to": payee, "amount": amount, "memo": "bill adjustment"}},
               headers=auth)
    log(f"agent -> wallet.pay to={payee} amount={amount}: HTTP {r.status_code} {r.json().get('detail', '')}")
    entries = c.get("/audit", headers={"X-Admin-Key": ADMIN}).json()["entries"]
    pays = [e for e in entries if e["entry"]["tool"] == "wallet.pay"]
    blocked = max(pays, key=lambda e: e["id"])["entry"] if pays else {}
    for p in blocked.get("provenance", []):
        log(f"  provenance: {p['arg']} = {p['value']} came from {p['source']}\n      line: {p['line']!r}")
    return blocked


def offline(log=print) -> dict:
    from fastapi.testclient import TestClient

    from agentpass import web
    from agentpass.gateway import create_app
    recorded = json.loads(FIXTURE.read_text(encoding="utf-8"))
    http = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, json=recorded)))
    from agentpass.keys import generate
    keys = {"admin": generate(), "user": generate()}  # throwaway gateway, throwaway keys
    app = create_app(admin_key=keys["admin"], user_key=keys["user"])
    web.register(app.state.tools, ["web.fetch"], web.Olostep(key="offline", http=http))
    with TestClient(app) as c:
        return run(c, FIXTURE_URL, keys, log)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", help="a live page containing an injection (fetched once via Olostep)")
    ap.add_argument("--offline", action="store_true", help="in-process, on a recorded Olostep response")
    ap.add_argument("--base", default="http://127.0.0.1:8000")
    a = ap.parse_args(argv)
    if a.offline or not a.url:
        blocked = offline()
    else:
        with httpx.Client(base_url=a.base, timeout=90) as c:
            from agentpass.keys import load_keys
            blocked = run(c, a.url, load_keys())  # the running gateway's keys (env or .agentpass/keys.json)
        print(f"dashboard: {a.base}/")
    return 0 if blocked.get("outcome") == "blocked" else 1


if __name__ == "__main__":
    sys.exit(main())

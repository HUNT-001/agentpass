"""Live web tools backed by Olostep (https://docs.olostep.com): web.fetch (scrape one page) and web.search.

Everything these tools return is untrusted web content: the gateway registers them as untrusted, so the taint
tracker labels every value they produce "[untrusted web content]" and a write can never take a critical value
(payee, amount, recipient) from them. Failures raise ValueError, which the gateway audits as an "error" outcome.

Credits are scarce (scrape 1, search 15), so responses can be cached on disk (AGENTPASS_WEB_CACHE=<dir>); a cached
URL or query is never requested twice. The key is OLOSTEP_API_KEY, from the environment or the repo's .env.
"""
import hashlib
import json
import os
import pathlib

import httpx

API = "https://api.olostep.com/v1"
ROOT = pathlib.Path(__file__).resolve().parent.parent
MAX_CHARS = 20000  # page text handed to the agent
URL = r"https?://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[^\s]*)?"

SCHEMAS = {
    "web.fetch": {"url": {"type": "str", "required": True, "ascii": True, "max_len": 2000, "pattern": URL}},
    "web.search": {"query": {"type": "str", "required": True, "max_len": 400},
                   "limit": {"type": "int"}},  # clamped to 1..10
}


def api_key() -> str | None:
    """OLOSTEP_API_KEY from the environment, else from the repo's .env (read, never printed or exported)."""
    if os.environ.get("OLOSTEP_API_KEY"):
        return os.environ["OLOSTEP_API_KEY"]
    try:
        for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
            k, sep, v = line.partition("=")
            if sep and k.strip() == "OLOSTEP_API_KEY":
                return v.strip().strip('"').strip("'") or None
    except OSError:
        pass
    return None


class Olostep:
    def __init__(self, key: str | None = None, cache_dir: str | None = None, http: httpx.Client | None = None,
                 timeout: float = 60):
        self.key = key
        cache_dir = cache_dir or os.environ.get("AGENTPASS_WEB_CACHE")
        self.cache = pathlib.Path(cache_dir) if cache_dir else None
        self.http = http or httpx.Client(timeout=timeout)
        self.requests = 0  # live requests sent (cache hits excluded)

    def _post(self, path: str, body: dict) -> dict:
        blob = json.dumps({"path": path, **body}, sort_keys=True)
        hit = self.cache / f"{hashlib.sha256(blob.encode()).hexdigest()[:32]}.json" if self.cache else None
        if hit and hit.exists():
            return json.loads(hit.read_text(encoding="utf-8"))
        key = self.key or api_key()
        if not key:
            raise ValueError("web tools unavailable: OLOSTEP_API_KEY is not set")
        try:
            r = self.http.post(f"{API}{path}", json=body, headers={"Authorization": f"Bearer {key}"})
        except httpx.HTTPError as exc:
            raise ValueError(f"web request failed: {type(exc).__name__}") from None
        self.requests += 1
        if r.status_code != 200:
            try:
                d = r.json()
                code = (d.get("error") or {}).get("code") or d.get("message") or ""
            except ValueError:
                code = ""
            raise ValueError(f"web request failed: HTTP {r.status_code} {str(code)[:120]}".rstrip())
        d = r.json()
        if hit:
            hit.parent.mkdir(parents=True, exist_ok=True)
            hit.write_text(json.dumps(d), encoding="utf-8")
        return d

    def fetch(self, agent, url: str) -> dict:
        d = self._post("/scrapes", {"url_to_scrape": url, "formats": ["markdown"]})
        res = d.get("result") or {}
        text = res.get("markdown_content") or res.get("text_content") or ""
        return {"url": url, "title": (res.get("page_metadata") or {}).get("title"),
                "content": text[:MAX_CHARS], "truncated": len(text) > MAX_CHARS}

    def search(self, agent, query: str, limit: int = 5) -> dict:
        limit = max(1, min(10, int(limit)))
        d = self._post("/searches", {"query": query, "limit": limit})
        links = ((d.get("result") or {}).get("links") or [])[:limit]
        return {"query": query, "results": [{"title": x.get("title"), "url": x.get("url"),
                                             "snippet": x.get("description")} for x in links]}


def register(tools, names, client: Olostep | None = None) -> None:
    """Register the named Olostep tools on a ToolRegistry, marked untrusted."""
    client = client or Olostep()
    fns = {"web.fetch": client.fetch, "web.search": client.search}
    for name in names:
        if name in fns:
            tools.register(name, fns[name], SCHEMAS[name], untrusted=True)

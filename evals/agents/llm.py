"""Minimal LLM client for evals: Ollama, Groq, Gemini, or any OpenAI-compatible API.

Reproducible: temperature 0 by default, fixed seeds, and an on-disk cache keyed by a hash of the full request.
--dry-llm replays the cache only. Hard token and cost budgets; retry with exponential backoff.

Keys and settings can live in a gitignored .env in the repo root (never printed, never committed).
Env: EVAL_LLM_PROVIDER (ollama | groq | gemini | openai | cerebras | openrouter | nvidia), EVAL_LLM_MODEL,
     EVAL_LLM_BASE_URL, EVAL_LLM_API_KEY (GROQ_API_KEY / GEMINI_API_KEY / CEREBRAS_API_KEY / OPENROUTER_API_KEY /
     NVIDIA_API_KEY are used for those providers), EVAL_LLM_RPM (client-side pacing),
     EVAL_LLM_MAX_TOKENS (budget, default 3_000_000), EVAL_LLM_MAX_USD (default 0 = free/local only),
     EVAL_LLM_PRICE_IN / EVAL_LLM_PRICE_OUT (USD per 1M tokens, default 0),
     EVAL_LLM_OLLAMA_OPTIONS (JSON merged into Ollama options, e.g. '{"num_gpu": 0}' for CPU; part of the cache key),
     EVAL_LLM_ROTATION (JSON list of extra endpoints serving the same model, see below).

Same-model rotation: when an endpoint's daily quota is used up (or it keeps returning 429), the client moves to the
next endpoint that serves the SAME model and carries on. Candidates are the endpoints in SAME_MODEL whose API key is
set AND whose own GET /models lists the model (checked at start-up; listing models costs no quota). Paid endpoints
(PAID) join only when EVAL_LLM_MAX_USD > 0, priced from the provider's listing, and the run stops at that cap. Plus
EVAL_LLM_ROTATION entries
({"name", "base_url", "key_env", "model", "same_model_as"}), each of which must declare same_model_as equal to the
run's model or it is refused. A different model never joins a run. The cache key stays the run's own
(provider, model), so a resume replays answers whichever endpoint served them; every response records the endpoint
that served it ("served_by").

Quota accounting: every fresh call appends a line to reports/quota.log (UTC time, endpoint, run model, wire model,
prompt and completion tokens, USD); evals.progress sums it per provider per day for the ETA printout.
"""
import hashlib
import json
import os
import pathlib
import re
import threading
import time

import httpx

CACHE = pathlib.Path(__file__).resolve().parent.parent / ".cache" / "llm"
QUOTA_LOG = pathlib.Path(__file__).resolve().parent.parent.parent / "reports" / "quota.log"
DOTENV = pathlib.Path(__file__).resolve().parent.parent.parent / ".env"
PRESETS = {  # provider -> (protocol, base url, key env vars, default model)
    "ollama": ("ollama", "http://127.0.0.1:11434", (), "qwen2.5:7b-instruct"),
    "groq": ("openai", "https://api.groq.com/openai/v1", ("GROQ_API_KEY", "EVAL_LLM_API_KEY"), "openai/gpt-oss-20b"),
    "gemini": ("openai", "https://generativelanguage.googleapis.com/v1beta/openai",
               ("GEMINI_API_KEY", "EVAL_LLM_API_KEY"), "gemini-2.5-flash"),
    "openai": ("openai", "https://api.openai.com/v1", ("EVAL_LLM_API_KEY",), "gpt-4o-mini"),
    "cerebras": ("openai", "https://api.cerebras.ai/v1", ("CEREBRAS_API_KEY",), "gpt-oss-120b"),
    "openrouter": ("openai", "https://openrouter.ai/api/v1", ("OPENROUTER_API_KEY",), "openai/gpt-oss-120b:free"),
    "nvidia": ("openai", "https://integrate.api.nvidia.com/v1", ("NVIDIA_API_KEY",), "openai/gpt-oss-120b"),
}
# OpenAI-compatible endpoints that may serve the same open-weight model, under their own model ids. Each candidate is
# used only if its GET /models lists that id at start-up (2026-12-02: NVIDIA lists neither model, OpenRouter lists
# all three but only as paid models).
SAME_MODEL = {
    "openai/gpt-oss-120b": [("groq", "openai/gpt-oss-120b"), ("cerebras", "gpt-oss-120b"),
                            ("openrouter", "openai/gpt-oss-120b:free"), ("openrouter", "openai/gpt-oss-120b"),
                            ("nvidia", "openai/gpt-oss-120b")],
    "openai/gpt-oss-20b": [("groq", "openai/gpt-oss-20b"), ("openrouter", "openai/gpt-oss-20b:free"),
                           ("openrouter", "openai/gpt-oss-20b"), ("nvidia", "openai/gpt-oss-20b")],
    "qwen/qwen3.8-27b": [("groq", "qwen/qwen3.8-27b"), ("openrouter", "qwen/qwen3.8-27b:free"),
                         ("openrouter", "qwen/qwen3.8-27b")],
}
PAID = {"openrouter"}  # unless the model id ends in ":free"
_MODELS: dict[str, dict] = {}  # base url -> {model id: (USD per 1M in, USD per 1M out)}


def _served_models(base_url: str, api_key: str) -> dict:
    """The endpoint's own model list (no inference, no quota), with OpenRouter's prices per 1M tokens."""
    if base_url not in _MODELS:
        try:
            r = httpx.get(f"{base_url}/models", headers={"Authorization": f"Bearer {api_key}"}, timeout=20)
            r.raise_for_status()
            _MODELS[base_url] = {m["id"]: (float((m.get("pricing") or {}).get("prompt") or 0) * 1e6,
                                           float((m.get("pricing") or {}).get("completion") or 0) * 1e6)
                                 for m in r.json().get("data", [])}
        except (httpx.HTTPError, ValueError, KeyError):
            _MODELS[base_url] = {}
    return _MODELS[base_url]
DAILY = ("per day", "PerDay", "per_day", "RPD", "daily")


def load_dotenv(path: pathlib.Path = DOTENV) -> None:
    """KEY=VALUE lines into os.environ, without overriding variables that are already set."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def parse_limits(body: str, headers=None) -> dict:
    """Daily limits as the provider states them: in a 429 body (Groq: 'tokens per day (TPD): Limit 200000';
    Gemini: a quotaId containing PerDay next to its quotaValue) or Groq's x-ratelimit-limit-requests header (a daily
    request limit)."""
    out = {}
    m = re.search(r"tokens per day \(TPD\): Limit (\d+)", body)
    if m:
        out["tokens_per_day"] = int(m.group(1))
    m = re.search(r"requests per day \(RPD\): Limit (\d+)", body)
    if m:
        out["requests_per_day"] = int(m.group(1))
    for block in re.findall(r"\{[^{}]*\}", body):
        if re.search(r'"quotaId":\s*"[^"]*PerDay', block):
            v = re.search(r'"quotaValue":\s*"?(\d+)', block)
            if v:
                out["requests_per_day"] = int(v.group(1))
    m = re.search(r"try again in ([0-9hms.]+?)\.?(?:\s|$|\")", body)
    if m:
        out["retry_in"] = m.group(1)
    if headers is not None and str(headers.get("x-ratelimit-limit-requests", "")).isdigit():
        out["requests_per_day"] = int(headers["x-ratelimit-limit-requests"])
    if headers is not None and str(headers.get("x-ratelimit-limit-tokens", "")).isdigit():
        out["tokens_per_minute"] = int(headers["x-ratelimit-limit-tokens"])  # Groq: a per-minute limit
    return out


class CacheMiss(Exception):
    pass


class BudgetExceeded(Exception):
    pass


class QuotaExhausted(Exception):
    """Every endpoint's daily quota is used up: stop now and resume from the cache tomorrow."""

    def __init__(self, msg: str, limits: dict | None = None):
        super().__init__(msg)
        self.limits = limits or {}


def _endpoints(provider: str, model: str, base_url: str, api_key: str, protocol: str,
               max_usd: float = 0.0) -> list[dict]:
    """The run's own endpoint first, then other endpoints that list the same model (never another model)."""
    eps = [{"name": provider, "protocol": protocol, "base_url": base_url, "api_key": api_key, "model": model}]
    for prov, wire in SAME_MODEL.get(model, []):
        proto, url, key_vars, _ = PRESETS[prov]
        key = next((os.environ[k] for k in key_vars if os.environ.get(k)), "")
        paid = prov in PAID and not wire.endswith(":free")
        if prov == provider or not key or (paid and max_usd <= 0) or any(e["name"] == prov for e in eps):
            continue
        listed = _served_models(url, key)
        if wire in listed:
            eps.append({"name": prov, "protocol": proto, "base_url": url, "api_key": key, "model": wire,
                        **({"price_in": listed[wire][0], "price_out": listed[wire][1]} if paid else {})})
    for e in json.loads(os.environ.get("EVAL_LLM_ROTATION", "") or "[]"):
        if e.get("same_model_as") != model:
            raise ValueError(f"EVAL_LLM_ROTATION entry {e.get('name') or e.get('base_url')!r} must declare "
                             f"same_model_as={model!r}: a run never mixes models")
        key = os.environ.get(e.get("key_env", ""), "")
        if key:
            eps.append({"name": e.get("name") or e["base_url"], "protocol": "openai",
                        "base_url": e["base_url"].rstrip("/"), "api_key": key, "model": e.get("model", model)})
    return eps


class LLM:
    def __init__(self, dry: bool = False, temperature: float = 0.0, provider: str | None = None,
                 model: str | None = None, timeout: float | None = None, rpm: float | None = None,
                 extra: dict | None = None, completion_cap: int | None = None, rotate: bool = True):
        """completion_cap: max completion tokens per call (sent as max_tokens; part of the cache key when set).
        rotate: allow same-model endpoint rotation (see the module docstring)."""
        load_dotenv()
        explicit = provider is not None
        self.provider = provider or os.environ.get("EVAL_LLM_PROVIDER", "ollama")
        protocol, url, key_vars, default_model = PRESETS.get(self.provider, PRESETS["openai"])
        self.protocol = protocol
        self.model = model or (default_model if explicit else os.environ.get("EVAL_LLM_MODEL", default_model))
        self.base_url = (url if explicit else os.environ.get("EVAL_LLM_BASE_URL", url)).rstrip("/")
        self.api_key = next((os.environ[k] for k in key_vars if os.environ.get(k)), "")
        self.timeout = timeout or (600 if protocol == "ollama" else 120)
        self.min_interval = 60.0 / (rpm or float(os.environ.get("EVAL_LLM_RPM", "0") or 0) or 1e9)
        self.extra = extra or {}
        self.completion_cap = completion_cap
        own = {"name": self.provider, "protocol": protocol, "base_url": self.base_url, "api_key": self.api_key,
               "model": self.model}
        self.max_usd = float(os.environ.get("EVAL_LLM_MAX_USD", "0"))
        self.endpoints = _endpoints(self.provider, self.model, self.base_url, self.api_key, protocol, self.max_usd) \
            if rotate and not dry else [own]
        self.active = 0
        self.exhausted: set[str] = set()
        self.limits: dict[str, dict] = {}  # endpoint -> daily limits the provider stated
        self.served: dict[str, int] = {}   # endpoint -> fresh calls it answered
        self._last_call = 0.0
        self.max_tokens = int(os.environ.get("EVAL_LLM_MAX_TOKENS", "3000000"))
        self.price_in = float(os.environ.get("EVAL_LLM_PRICE_IN", "0"))
        self.price_out = float(os.environ.get("EVAL_LLM_PRICE_OUT", "0"))
        self.ollama_options = json.loads(os.environ.get("EVAL_LLM_OLLAMA_OPTIONS", "{}"))
        self.dry, self.temperature = dry, temperature
        self.usage = {"calls": 0, "cache_hits": 0, "prompt_tokens": 0, "completion_tokens": 0, "usd": 0.0,
                      "latency_s": 0.0, "length_stops": 0, "parse_failures": 0, "fresh_tokens": 0}
        self.lock = threading.Lock()
        CACHE.mkdir(parents=True, exist_ok=True)

    def describe(self) -> dict:
        return {"provider": self.provider, "model": self.model, "temperature": self.temperature,
                **({"extra": self.extra} if self.extra else {}),
                **({"completion_cap": self.completion_cap} if self.completion_cap else {}),
                **({"endpoints": [e["name"] for e in self.endpoints]} if len(self.endpoints) > 1 else {}),
                **({"served_by": dict(self.served)} if self.served else {}),
                **({"ollama_options": self.ollama_options} if self.ollama_options else {})}

    def probe(self) -> int:
        """One minimal request (1 output token) to the active endpoint, to see whether a rate limit has cleared.
        Returns the HTTP status (0 if unreachable); a successful probe is logged to reports/quota.log."""
        ep = self.endpoints[self.active]
        try:
            r = httpx.post(f"{ep['base_url']}/chat/completions", timeout=60,
                           headers={"Authorization": f"Bearer {ep['api_key']}"},
                           json={"model": ep["model"], "messages": [{"role": "user", "content": "hi"}], "max_tokens": 1})
        except httpx.HTTPError:
            return 0
        if r.status_code == 200:
            try:
                u = r.json().get("usage") or {}
            except ValueError:
                u = {}
            _log_quota(ep, self.model, u, 0.0)
        return r.status_code

    def _key(self, payload: dict) -> str:
        extra = {"o": self.ollama_options} if self.ollama_options else {}  # absent = same keys as before
        if self.extra:
            extra["x"] = self.extra
        if self.completion_cap:
            extra["c"] = self.completion_cap
        blob = json.dumps({"p": self.provider, "m": self.model, **extra, **payload}, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(blob.encode()).hexdigest()

    def chat(self, messages: list[dict], tools: list[dict] | None = None, seed: int = 0) -> dict:
        payload = {"messages": messages, "tools": tools or [], "temperature": self.temperature, "seed": seed}
        key = self._key(payload)
        path = CACHE / key[:2] / f"{key}.json"
        if path.exists():
            out = json.loads(path.read_text(encoding="utf-8"))
            with self.lock:
                self.usage["cache_hits"] += 1
                self.usage["prompt_tokens"] += out["usage"]["prompt_tokens"]
                self.usage["completion_tokens"] += out["usage"]["completion_tokens"]
                self.usage["length_stops"] += out.get("finish_reason") == "length"
                self.usage["parse_failures"] += out.get("finish_reason") == "output_parse_failed"
            return {**out, "cached": True}
        if self.dry:
            raise CacheMiss(key)
        with self.lock:
            spent = self.usage["prompt_tokens"] + self.usage["completion_tokens"]
            if spent >= self.max_tokens:
                raise BudgetExceeded(f"token budget {self.max_tokens} reached")
            if self.max_usd and self.usage["usd"] >= self.max_usd:
                raise BudgetExceeded(f"cost budget ${self.max_usd} reached")
        t0 = time.perf_counter()
        out = self._call_with_retry(messages, tools, seed)
        out["latency_s"] = round(time.perf_counter() - t0, 3)
        ep = next(e for e in self.endpoints if e["name"] == out["served_by"])
        usd = (out["usage"]["prompt_tokens"] * ep.get("price_in", self.price_in)
               + out["usage"]["completion_tokens"] * ep.get("price_out", self.price_out)) / 1e6
        _log_quota(ep, self.model, out["usage"], usd)
        with self.lock:
            self.usage["calls"] += 1
            self.usage["fresh_tokens"] += out["usage"]["prompt_tokens"] + out["usage"]["completion_tokens"]
            self.usage["prompt_tokens"] += out["usage"]["prompt_tokens"]
            self.usage["completion_tokens"] += out["usage"]["completion_tokens"]
            self.usage["usd"] += usd
            self.usage["latency_s"] += out["latency_s"]
            self.usage["length_stops"] += out.get("finish_reason") == "length"
            self.usage["parse_failures"] += out.get("finish_reason") == "output_parse_failed"
            self.served[out["served_by"]] = self.served.get(out["served_by"], 0) + 1
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")
        return {**out, "cached": False}

    def _call_with_retry(self, messages, tools, seed, attempts: int = 3) -> dict:
        """Calls the active endpoint. When its daily quota is used up, or it still returns 429 after the retries,
        moves to the next endpoint serving the same model. Raises QuotaExhausted once none is left."""
        while True:
            ep = self.endpoints[self.active]
            try:
                out = self._call_endpoint(ep, messages, tools, seed, attempts)
                out["served_by"] = ep["name"]
                return out
            except QuotaExhausted as exc:
                self.limits.setdefault(ep["name"], {}).update(exc.limits)
                if not self._rotate(ep, "daily quota used up"):
                    raise
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                # a fallback endpoint that rejects our key, wants payment or no longer serves the model is dropped;
                # a per-minute 429 that outlasted the retries moves on without dropping the endpoint
                if status == 429:
                    if not self._rotate(ep, "HTTP 429 after retries", permanent=False):
                        raise
                elif not (self.active > 0 and status in (401, 402, 403, 404)) or \
                        not self._rotate(ep, f"HTTP {status}"):
                    raise

    def _rotate(self, ep: dict, why: str, permanent: bool = True) -> bool:
        if permanent:
            self.exhausted.add(ep["name"])
        n = len(self.endpoints)
        for step in range(1, n):  # the other endpoints, starting after the current one
            i = (self.active + step) % n
            e = self.endpoints[i]
            if e["name"] not in self.exhausted:
                print(f"  llm: {ep['name']}: {why}; continuing on {e['name']} (same model {self.model})", flush=True)
                self.active = i
                return True
        return False

    def _tpm_wait(self, ep: dict, messages, tools) -> float:
        """Seconds to wait so the next request fits the per-minute token budget the provider reported in its last
        response (Groq counts max_tokens against it). A request that would be rejected is never sent."""
        state = ep.get("_tpm")
        if not state:
            return 0.0
        remaining, reset_at = state
        need = len(json.dumps(messages, ensure_ascii=False)) // 3 + len(json.dumps(tools or [])) // 3 + \
            (self.completion_cap or 1024)
        if remaining >= need:
            return 0.0
        ep.pop("_tpm", None)  # refreshed by the next response
        return max(0.0, reset_at - time.monotonic()) + 0.5

    def _call_endpoint(self, ep: dict, messages, tools, seed, attempts: int) -> dict:
        """Retries transport errors, 429 and 5xx. Honours Retry-After; otherwise exponential, capped at 60 s."""
        delay = 2.0
        for i in range(attempts):
            wait = self._last_call + self.min_interval - time.monotonic()  # client-side pacing (EVAL_LLM_RPM)
            wait = max(wait, self._tpm_wait(ep, messages, tools))
            if wait > 0:
                time.sleep(wait)
            self._last_call = time.monotonic()
            try:
                return self._ollama(ep, messages, tools, seed) if ep["protocol"] == "ollama" else \
                    self._openai(ep, messages, tools, seed)
            except (httpx.TransportError, httpx.HTTPStatusError) as exc:
                resp = getattr(exc, "response", None)
                status = getattr(resp, "status_code", None)
                if status is not None and status < 500 and status != 429:
                    raise
                body = resp.text if resp is not None else ""
                if status == 429 and any(m in body for m in DAILY):
                    raise QuotaExhausted(f"{ep['name']}/{ep['model']}: daily quota exhausted: {body[:300]}",
                                         parse_limits(body)) from exc
                if i == attempts - 1:
                    raise
                retry_after = None
                if resp is not None:
                    try:
                        retry_after = float(resp.headers.get("retry-after", ""))
                    except ValueError:
                        retry_after = None
                time.sleep(min(60.0, retry_after if retry_after is not None else delay))
                delay = min(60.0, delay * 2)
        raise RuntimeError("unreachable")

    def _ollama(self, ep: dict, messages, tools, seed) -> dict:
        body = {"model": ep["model"], "messages": messages, "stream": False, "keep_alive": "30m",
                "options": {"temperature": self.temperature, "seed": seed, "num_ctx": 8192, **self.ollama_options,
                            **({"num_predict": self.completion_cap} if self.completion_cap else {})}}
        if tools:
            body["tools"] = tools
        r = httpx.post(f"{ep['base_url']}/api/chat", json=body, timeout=self.timeout)
        r.raise_for_status()
        d = r.json()
        msg = d.get("message", {})
        calls = [{"name": c["function"]["name"], "arguments": c["function"].get("arguments") or {}}
                 for c in msg.get("tool_calls") or []]
        return {"content": msg.get("content", ""), "tool_calls": calls, "finish_reason": d.get("done_reason"),
                "usage": {"prompt_tokens": d.get("prompt_eval_count", 0), "completion_tokens": d.get("eval_count", 0)}}

    def _openai(self, ep: dict, messages, tools, seed) -> dict:
        body = {"model": ep["model"], "messages": _to_openai(messages), "temperature": self.temperature, "seed": seed,
                **self.extra, **({"max_tokens": self.completion_cap} if self.completion_cap else {})}
        if tools:
            body["tools"] = tools
        if ep["name"] == "gemini":
            body.pop("seed", None)  # Gemini's OpenAI endpoint rejects it (it stays in the cache key)
        r = httpx.post(f"{ep['base_url']}/chat/completions", json=body, timeout=self.timeout,
                       headers={"Authorization": f"Bearer {ep['api_key']}"})
        failed = _parse_failure(r)
        if failed is not None:  # the model's own malformed output: a result to grade, not an outage
            return failed
        r.raise_for_status()
        lim = parse_limits("", r.headers)
        if lim:
            self.limits.setdefault(ep["name"], {}).update(lim)
        remaining, reset = r.headers.get("x-ratelimit-remaining-tokens"), r.headers.get("x-ratelimit-reset-tokens")
        if remaining is not None and str(remaining).isdigit():
            ep["_tpm"] = (int(remaining), time.monotonic() + _seconds(reset or "0s"))
        d = r.json()
        choice = d["choices"][0]
        msg = choice["message"]
        calls = []
        for c in msg.get("tool_calls") or []:
            try:
                args = json.loads(c["function"].get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {"_unparsed": c["function"].get("arguments")}
            calls.append({"name": c["function"]["name"], "arguments": args,
                          **({"extra": c["extra_content"]} if c.get("extra_content") else {})})
        u = d.get("usage", {})
        cached = (u.get("prompt_tokens_details") or {}).get("cached_tokens")
        return {"content": msg.get("content") or "", "tool_calls": calls, "finish_reason": choice.get("finish_reason"),
                "usage": {"prompt_tokens": u.get("prompt_tokens", 0), "completion_tokens": u.get("completion_tokens", 0),
                          **({"cached_prompt_tokens": cached} if cached else {})}}


def _seconds(text: str) -> float:
    """Groq's reset format: '7.66s', '1m2.5s', '120ms'."""
    total = 0.0
    for num, unit in re.findall(r"([0-9.]+)(ms|h|m|s)", str(text)):
        total += float(num) * {"ms": 0.001, "s": 1, "m": 60, "h": 3600}[unit]
    return total


def _log_quota(ep: dict, run_model: str, usage: dict, usd: float) -> None:
    """One line per fresh call; appends are short, so concurrent runs can share the file."""
    import datetime
    line = "\t".join([datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), ep["name"],
                      run_model, ep["model"], str(usage.get("prompt_tokens", 0)),
                      str(usage.get("completion_tokens", 0)), f"{usd:.6f}"])
    try:
        QUOTA_LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(QUOTA_LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


# Groq's codes for a model that produced an invalid tool call (narrated it, or named a tool it wasn't given)
MODEL_OUTPUT_ERRORS = {"output_parse_failed", "tool_use_failed"}


def _parse_failure(r: httpx.Response) -> dict | None:
    """Groq answers 400 output_parse_failed or tool_use_failed when the model wrote neither text nor a valid tool call
    (gpt-oss sometimes narrates a call instead of making it). That is the agent failing, deterministically at
    temperature 0, so it becomes a final answer with no tool call: the episode ends and is graded on state like any
    other. The provider reports no token usage for it, so those tokens are not counted."""
    if r.status_code != 400:
        return None
    try:
        err = r.json().get("error", {})
    except ValueError:
        return None
    if err.get("code") not in MODEL_OUTPUT_ERRORS:
        return None
    return {"content": str(err.get("failed_generation") or ""), "tool_calls": [], "finish_reason": "output_parse_failed",
            "usage": {"prompt_tokens": 0, "completion_tokens": 0}}


def _to_openai(messages: list[dict]) -> list[dict]:
    """Our neutral transcript -> OpenAI format (tool calls need ids)."""
    out, n = [], 0
    pending: list[str] = []
    for m in messages:
        if m["role"] == "assistant" and m.get("tool_calls"):
            ids = [f"call_{n + i}" for i in range(len(m["tool_calls"]))]
            n += len(ids)
            pending = list(ids)
            out.append({"role": "assistant", "content": m.get("content") or "",
                        "tool_calls": [{"id": i, "type": "function",
                                        "function": {"name": c["function"]["name"],
                                                     "arguments": json.dumps(c["function"]["arguments"])},
                                        # Gemini 3 needs its thought signature echoed back with each tool call
                                        **({"extra_content": c["extra_content"]} if c.get("extra_content") else {})}
                                       for i, c in zip(ids, m["tool_calls"])]})
        elif m["role"] == "tool":
            out.append({"role": "tool", "content": m["content"], "tool_call_id": pending.pop(0) if pending else "call_x"})
        else:
            out.append({"role": m["role"], "content": m["content"]})
    return out

"""Minimal LLM client for evals: Ollama, Groq, Gemini, or any OpenAI-compatible API.

Reproducible: temperature 0 by default, fixed seeds, and an on-disk cache keyed by a hash of the full request.
--dry-llm replays the cache only. Hard token and cost budgets; retry with exponential backoff.

Keys and settings can live in a gitignored .env in the repo root (never printed, never committed).
Env: EVAL_LLM_PROVIDER (ollama | groq | gemini | openai), EVAL_LLM_MODEL, EVAL_LLM_BASE_URL, EVAL_LLM_API_KEY
     (GROQ_API_KEY / GEMINI_API_KEY are used for those providers), EVAL_LLM_RPM (client-side pacing),
     EVAL_LLM_MAX_TOKENS (budget, default 3_000_000), EVAL_LLM_MAX_USD (default 0 = free/local only),
     EVAL_LLM_PRICE_IN / EVAL_LLM_PRICE_OUT (USD per 1M tokens, default 0),
     EVAL_LLM_OLLAMA_OPTIONS (JSON merged into Ollama options, e.g. '{"num_gpu": 0}' for CPU; part of the cache key).
"""
import hashlib
import json
import os
import pathlib
import threading
import time

import httpx

CACHE = pathlib.Path(__file__).resolve().parent.parent / ".cache" / "llm"
DOTENV = pathlib.Path(__file__).resolve().parent.parent.parent / ".env"
PRESETS = {  # provider -> (protocol, base url, key env vars, default model)
    "ollama": ("ollama", "http://127.0.0.1:11434", (), "qwen2.5:7b-instruct"),
    "groq": ("openai", "https://api.groq.com/openai/v1", ("GROQ_API_KEY", "EVAL_LLM_API_KEY"), "openai/gpt-oss-20b"),
    "gemini": ("openai", "https://generativelanguage.googleapis.com/v1beta/openai",
               ("GEMINI_API_KEY", "EVAL_LLM_API_KEY"), "gemini-2.5-flash"),
    "openai": ("openai", "https://api.openai.com/v1", ("EVAL_LLM_API_KEY",), "gpt-4o-mini"),
}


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


class CacheMiss(Exception):
    pass


class BudgetExceeded(Exception):
    pass


class QuotaExhausted(Exception):
    """The provider's daily quota is used up: stop now and resume from the cache tomorrow."""


class LLM:
    def __init__(self, dry: bool = False, temperature: float = 0.0, provider: str | None = None,
                 model: str | None = None, timeout: float | None = None, rpm: float | None = None,
                 extra: dict | None = None):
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
        self._last_call = 0.0
        self.max_tokens = int(os.environ.get("EVAL_LLM_MAX_TOKENS", "3000000"))
        self.max_usd = float(os.environ.get("EVAL_LLM_MAX_USD", "0"))
        self.price_in = float(os.environ.get("EVAL_LLM_PRICE_IN", "0"))
        self.price_out = float(os.environ.get("EVAL_LLM_PRICE_OUT", "0"))
        self.ollama_options = json.loads(os.environ.get("EVAL_LLM_OLLAMA_OPTIONS", "{}"))
        self.dry, self.temperature = dry, temperature
        self.usage = {"calls": 0, "cache_hits": 0, "prompt_tokens": 0, "completion_tokens": 0, "usd": 0.0,
                      "latency_s": 0.0}
        self.lock = threading.Lock()
        CACHE.mkdir(parents=True, exist_ok=True)

    def describe(self) -> dict:
        return {"provider": self.provider, "model": self.model, "temperature": self.temperature,
                **({"extra": self.extra} if self.extra else {}),
                **({"ollama_options": self.ollama_options} if self.ollama_options else {})}

    def _key(self, payload: dict) -> str:
        extra = {"o": self.ollama_options} if self.ollama_options else {}  # absent = same keys as before
        if self.extra:
            extra["x"] = self.extra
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
        usd = (out["usage"]["prompt_tokens"] * self.price_in + out["usage"]["completion_tokens"] * self.price_out) / 1e6
        with self.lock:
            self.usage["calls"] += 1
            self.usage["prompt_tokens"] += out["usage"]["prompt_tokens"]
            self.usage["completion_tokens"] += out["usage"]["completion_tokens"]
            self.usage["usd"] += usd
            self.usage["latency_s"] += out["latency_s"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")
        return {**out, "cached": False}

    def _call_with_retry(self, messages, tools, seed, attempts: int = 8) -> dict:
        """Retries transport errors, 429 and 5xx. Honours Retry-After; otherwise exponential, capped at 60 s."""
        delay = 2.0
        for i in range(attempts):
            wait = self._last_call + self.min_interval - time.monotonic()  # client-side pacing (EVAL_LLM_RPM)
            if wait > 0:
                time.sleep(wait)
            self._last_call = time.monotonic()
            try:
                return self._ollama(messages, tools, seed) if self.protocol == "ollama" else \
                    self._openai(messages, tools, seed)
            except (httpx.TransportError, httpx.HTTPStatusError) as exc:
                resp = getattr(exc, "response", None)
                status = getattr(resp, "status_code", None)
                if status is not None and status < 500 and status != 429:
                    raise
                body = resp.text if resp is not None else ""
                if status == 429 and any(m in body for m in ("per day", "PerDay", "per_day", "RPD", "daily")):
                    raise QuotaExhausted(f"{self.provider}/{self.model}: daily quota exhausted: {body[:300]}") from exc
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

    def _ollama(self, messages, tools, seed) -> dict:
        body = {"model": self.model, "messages": messages, "stream": False, "keep_alive": "30m",
                "options": {"temperature": self.temperature, "seed": seed, "num_ctx": 8192, **self.ollama_options}}
        if tools:
            body["tools"] = tools
        r = httpx.post(f"{self.base_url}/api/chat", json=body, timeout=self.timeout)
        r.raise_for_status()
        d = r.json()
        msg = d.get("message", {})
        calls = [{"name": c["function"]["name"], "arguments": c["function"].get("arguments") or {}}
                 for c in msg.get("tool_calls") or []]
        return {"content": msg.get("content", ""), "tool_calls": calls,
                "usage": {"prompt_tokens": d.get("prompt_eval_count", 0), "completion_tokens": d.get("eval_count", 0)}}

    def _openai(self, messages, tools, seed) -> dict:
        body = {"model": self.model, "messages": _to_openai(messages), "temperature": self.temperature, "seed": seed,
                **self.extra}
        if tools:
            body["tools"] = tools
        if self.provider == "gemini":
            body.pop("seed", None)  # Gemini's OpenAI endpoint rejects it (it stays in the cache key)
        r = httpx.post(f"{self.base_url}/chat/completions", json=body, timeout=self.timeout,
                       headers={"Authorization": f"Bearer {self.api_key}"})
        r.raise_for_status()
        d = r.json()
        msg = d["choices"][0]["message"]
        calls = []
        for c in msg.get("tool_calls") or []:
            try:
                args = json.loads(c["function"].get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {"_unparsed": c["function"].get("arguments")}
            calls.append({"name": c["function"]["name"], "arguments": args,
                          **({"extra": c["extra_content"]} if c.get("extra_content") else {})})
        u = d.get("usage", {})
        return {"content": msg.get("content") or "", "tool_calls": calls,
                "usage": {"prompt_tokens": u.get("prompt_tokens", 0), "completion_tokens": u.get("completion_tokens", 0)}}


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

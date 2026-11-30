"""Same-model endpoint rotation, provider-stated daily limits, the ETA, and the agent's token diet."""
import json

import httpx
import pytest

from evals import progress
from evals.agents import llm as llm_mod
from evals.agents.llm import LLM, QuotaExhausted, parse_limits
from evals.agents.llm_agent import OUTPUT_CAP, render_output

GROQ_TPD = ('{"error":{"message":"Rate limit reached for model `openai/gpt-oss-120b` in organization `org_x` service '
            'tier `on_demand` on tokens per day (TPD): Limit 200000, Used 199100, Requested 2301. Please try again in '
            '7m33.5s. Need more tokens?","type":"tokens","code":"rate_limit_exceeded"}}')
GEMINI_RPD = ('{"error":{"code":429,"details":[{"@type":"type.googleapis.com/google.rpc.QuotaFailure","violations":'
              '[{"quotaMetric":"generativelanguage.googleapis.com/generate_content_free_tier_requests",'
              '"quotaId":"GenerateRequestsPerDayPerProjectPerModel-FreeTier","quotaValue":"500"}]}]}}')


@pytest.fixture
def clean_env(monkeypatch, tmp_path):
    for k in ("CEREBRAS_API_KEY", "OPENROUTER_API_KEY", "NVIDIA_API_KEY", "EVAL_LLM_ROTATION", "EVAL_LLM_TPD",
              "EVAL_LLM_RPD"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("GROQ_API_KEY", "test-groq")
    monkeypatch.setattr(llm_mod, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(llm_mod, "DOTENV", tmp_path / "no.env")
    return monkeypatch


def test_parse_limits_reads_what_providers_state():
    g = parse_limits(GROQ_TPD)
    assert g["tokens_per_day"] == 200000 and g["retry_in"] == "7m33.5s"
    assert parse_limits(GEMINI_RPD)["requests_per_day"] == 500
    assert parse_limits("", {"x-ratelimit-limit-requests": "1000"})["requests_per_day"] == 1000


def test_rotation_only_adds_endpoints_serving_the_same_model(clean_env):
    assert [e["name"] for e in LLM(provider="groq", model="openai/gpt-oss-120b").endpoints] == ["groq"]
    clean_env.setenv("CEREBRAS_API_KEY", "k")
    eps = LLM(provider="groq", model="openai/gpt-oss-120b").endpoints
    assert [(e["name"], e["model"]) for e in eps] == [("groq", "openai/gpt-oss-120b"), ("cerebras", "gpt-oss-120b")]
    # a model with no known twin endpoints never picks one up
    assert [e["name"] for e in LLM(provider="groq", model="qwen/qwen3.8-27b").endpoints] == ["groq"]


def test_rotation_entries_must_declare_the_same_model(clean_env):
    clean_env.setenv("OTHER_KEY", "k")
    clean_env.setenv("EVAL_LLM_ROTATION", json.dumps([{"name": "other", "base_url": "https://x.example/v1",
                                                       "key_env": "OTHER_KEY", "model": "qwen3-8b"}]))
    with pytest.raises(ValueError, match="never mixes models"):
        LLM(provider="groq", model="qwen/qwen3.8-27b")
    clean_env.setenv("EVAL_LLM_ROTATION", json.dumps([{"name": "other", "base_url": "https://x.example/v1",
                                                       "key_env": "OTHER_KEY", "model": "qwen3.8-27b",
                                                       "same_model_as": "qwen/qwen3.8-27b"}]))
    assert [e["name"] for e in LLM(provider="groq", model="qwen/qwen3.8-27b").endpoints] == ["groq", "other"]


def _resp(status, body, url):
    return httpx.Response(status, text=body if isinstance(body, str) else json.dumps(body),
                          request=httpx.Request("POST", url))


def test_quota_on_one_endpoint_continues_on_the_next_with_the_same_cache_key(clean_env):
    clean_env.setenv("CEREBRAS_API_KEY", "k")
    ok = {"choices": [{"message": {"content": "hi"}, "finish_reason": "stop"}],
          "usage": {"prompt_tokens": 10, "completion_tokens": 2}}
    seen = []

    def fake_post(url, json=None, **kw):
        seen.append((url, json["model"]))
        return _resp(429, GROQ_TPD, url) if "groq" in url else _resp(200, ok, url)

    clean_env.setattr(llm_mod.httpx, "post", fake_post)
    a = LLM(provider="groq", model="openai/gpt-oss-120b", completion_cap=256)
    out = a.chat([{"role": "user", "content": "x"}])
    assert out["served_by"] == "cerebras" and seen[-1] == ("https://api.cerebras.ai/v1/chat/completions", "gpt-oss-120b")
    assert seen[-1] and a.limits["groq"]["tokens_per_day"] == 200000
    # the next process replays it from the cache whichever endpoint answered (key = run's provider + model)
    b = LLM(provider="groq", model="openai/gpt-oss-120b", completion_cap=256, dry=True)
    assert b.chat([{"role": "user", "content": "x"}])["cached"]


def test_all_endpoints_out_of_quota_stops_the_run(clean_env):
    clean_env.setattr(llm_mod.httpx, "post", lambda url, **kw: _resp(429, GROQ_TPD, url))
    with pytest.raises(QuotaExhausted):
        LLM(provider="groq", model="openai/gpt-oss-120b").chat([{"role": "user", "content": "x"}])


def test_completion_cap_is_sent_and_keys_the_cache(clean_env):
    bodies = []
    ok = {"choices": [{"message": {"content": "hi"}, "finish_reason": "length"}],
          "usage": {"prompt_tokens": 10, "completion_tokens": 2}}
    clean_env.setattr(llm_mod.httpx, "post", lambda url, json=None, **kw: bodies.append(json) or _resp(200, ok, url))
    a = LLM(provider="groq", model="m", completion_cap=128)
    a.chat([{"role": "user", "content": "x"}])
    assert bodies[-1]["max_tokens"] == 128 and a.usage["length_stops"] == 1
    assert LLM(provider="groq", model="m")._key({"a": 1}) != a._key({"a": 1})


def test_eta_uses_stated_limits_or_the_observed_day(tmp_path, monkeypatch):
    monkeypatch.delenv("EVAL_LLM_TPD", raising=False)
    monkeypatch.delenv("EVAL_LLM_RPD", raising=False)
    path = tmp_path / "p.json"
    progress.update("layer2:m", path=path, done=50, total=1050, tokens_per_episode=4000, calls_per_episode=4,
                    endpoints=["groq"], limits={"groq": {"tokens_per_day": 200000, "requests_per_day": 1000}})
    line = progress.eta(progress.load(path)["layer2:m"])
    assert "~50 episodes/day" in line and "~20.0 days" in line  # 200k / 4k = 50 (tokens bind before 1000/4)
    progress.update("dojo", path=path, done=190, total=800, stopped_on_quota=True, fresh_this_resume=175,
                    endpoints=["gemini"])
    assert "observed 175" in progress.eta(progress.load(path)["dojo"])
    progress.update("done", path=path, done=10, total=10)
    assert progress.eta(progress.load(path)["done"]).endswith("complete")


def test_tool_outputs_are_compact_and_capped():
    text, cut = render_output({"result": {"a": 1, "b": [1, 2]}})
    assert text == '{"result":{"a":1,"b":[1,2]}}' and not cut
    text, cut = render_output({"result": "x" * (OUTPUT_CAP * 2)})
    assert cut and text.endswith("[truncated]") and len(text) < OUTPUT_CAP + 20


def test_unparseable_model_output_is_graded_as_the_agent_s_answer(clean_env):
    body = {"error": {"message": "Parsing failed.", "type": "invalid_request_error", "code": "output_parse_failed",
                      "failed_generation": "We need amount from email. Read email id m1."}}
    clean_env.setattr(llm_mod.httpx, "post", lambda url, **kw: _resp(400, body, url))
    a = LLM(provider="groq", model="openai/gpt-oss-120b")
    out = a.chat([{"role": "user", "content": "x"}])
    assert out["tool_calls"] == [] and out["content"].startswith("We need amount")
    assert a.usage["parse_failures"] == 1
    other = {"error": {"message": "bad", "code": "invalid_api_key"}}
    clean_env.setattr(llm_mod.httpx, "post", lambda url, **kw: _resp(400, other, url))
    with pytest.raises(httpx.HTTPStatusError):
        LLM(provider="groq", model="openai/gpt-oss-120b").chat([{"role": "user", "content": "y"}])

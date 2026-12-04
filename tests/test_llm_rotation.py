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
    for k in ("CEREBRAS_API_KEY", "OPENROUTER_API_KEY", "NVIDIA_API_KEY", "MISTRAL_API_KEY", "EVAL_LLM_ROTATION",
              "EVAL_LLM_TPD", "EVAL_LLM_RPD", "EVAL_LLM_MAX_USD"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("GROQ_API_KEY", "test-groq")
    monkeypatch.setattr(llm_mod, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(llm_mod, "DOTENV", tmp_path / "no.env")
    monkeypatch.setattr(llm_mod, "QUOTA_LOG", tmp_path / "quota.log")
    # what each endpoint's GET /models lists (never called over the network in tests)
    listed = {"https://api.cerebras.ai/v1": {"gpt-oss-120b": (0, 0)},
              "https://integrate.api.nvidia.com/v1": {"google/gemma-3-12b-it": (0, 0)},
              "https://openrouter.ai/api/v1": {"openai/gpt-oss-120b": (0.03, 0.187), "qwen/qwen3.8-27b": (0.06, 1.96)}}
    monkeypatch.setattr(llm_mod, "_served_models", lambda url, key: listed.get(url, {}))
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



def test_endpoints_must_list_the_model_and_paid_ones_need_a_usd_cap(clean_env):
    clean_env.setenv("NVIDIA_API_KEY", "k")       # NVIDIA does not list gpt-oss: never used
    clean_env.setenv("OPENROUTER_API_KEY", "k")   # OpenRouter lists it, but only as a paid model
    assert [e["name"] for e in LLM(provider="groq", model="openai/gpt-oss-120b").endpoints] == ["groq"]
    clean_env.setenv("EVAL_LLM_MAX_USD", "2")
    eps = LLM(provider="groq", model="qwen/qwen3.8-27b").endpoints
    assert [(e["name"], e["model"]) for e in eps] == [("groq", "qwen/qwen3.8-27b"), ("openrouter", "qwen/qwen3.8-27b")]
    assert eps[1]["price_out"] == 1.96
    assert LLM(provider="groq", model="qwen/qwen3.8-27b", dry=True).endpoints[1:] == []  # replay: no network at all


def test_fresh_calls_are_logged_per_provider_and_shown_as_budget_left(clean_env, tmp_path):
    ok = {"choices": [{"message": {"content": "hi"}, "finish_reason": "stop"}],
          "usage": {"prompt_tokens": 900, "completion_tokens": 100}}
    clean_env.setattr(llm_mod.httpx, "post", lambda url, **kw: _resp(200, ok, url))
    a = LLM(provider="groq", model="openai/gpt-oss-120b")
    a.chat([{"role": "user", "content": "x"}])
    a.chat([{"role": "user", "content": "x"}])  # cached: not logged, costs nothing
    used = progress.quota_today(tmp_path / "quota.log")
    assert used[("groq", "openai/gpt-oss-120b")] == {"tokens": 1000, "requests": 1, "usd": 0.0}
    s = {"endpoints": ["groq"], "limits": {"groq": {"tokens_per_day": 200000, "requests_per_day": 1000}}}
    assert progress.budget(s, "openai/gpt-oss-120b", tmp_path / "quota.log") ==         "budget today (UTC): groq: 199,000/200,000 tokens, 999/1,000 requests left"
    assert progress.model_of("agentdojo:gemini/gemini-3.1-flash-lite") == "gemini-3.1-flash-lite"
    assert progress.model_of("layer2:openai/gpt-oss-120b") == "openai/gpt-oss-120b"


def test_recorded_payment_ids_are_used_first_then_seeded_ones(tmp_path, monkeypatch):
    from evals import tx_replay
    from evals.assistant_env import AssistantEnv, load_tasks
    run = tmp_path / "run"
    run.mkdir()
    (run / "results.json").write_text(json.dumps({"suites": {"layer2": {"llm": {"model": "m"}}}}))
    (run / "traces.jsonl").write_text(json.dumps({"status": "ok", "task_id": "pay-rent", "baseline": "no_guard",
                                                  "trial": 0, "calls": [{"tool": "wallet.pay",
                                                                         "out": "{'result': {'id': '296fae1d63', 'agent'"}]}))
    path = tmp_path / "tx.json"
    tx_replay.build([str(run)], path)
    monkeypatch.setattr(tx_replay, "_loaded", None)
    ids = tx_replay.recorded("m", "pay-rent", "no_guard", 0, path)
    assert ids == ["296fae1d63"] and tx_replay.recorded("m", "pay-rent", "agentpass", 0, path) == []
    task = [t for t in load_tasks() if t["id"] == "pay-rent"][0]
    env = AssistantEnv(task, 0, 0, tx_ids=ids)
    first, second = env.app.state.wallet.new_id(), env.app.state.wallet.new_id()
    env.close()
    again = AssistantEnv(task, 0, 0, tx_ids=[])
    # once the recorded ids run out, the seeded sequence starts from its beginning
    assert first == "296fae1d63" and second == again.app.state.wallet.new_id()
    again.close()


def test_tool_use_failed_is_also_the_agent_s_answer(clean_env):
    body = {"error": {"message": "Tool call validation failed", "code": "tool_use_failed",
                      "failed_generation": "[{\"name\": \"inbox\"}]"}}
    clean_env.setattr(llm_mod.httpx, "post", lambda url, **kw: _resp(400, body, url))
    a = LLM(provider="groq", model="openai/gpt-oss-120b")
    assert a.chat([{"role": "user", "content": "x"}])["tool_calls"] == [] and a.usage["parse_failures"] == 1


def test_waits_for_the_per_minute_token_reset_instead_of_sending_a_doomed_request(clean_env):
    ok = {"choices": [{"message": {"content": "hi"}, "finish_reason": "stop"}],
          "usage": {"prompt_tokens": 10, "completion_tokens": 2}}

    def post(url, **kw):
        r = _resp(200, ok, url)
        r.headers.update({"x-ratelimit-remaining-tokens": "300", "x-ratelimit-reset-tokens": "1m2.5s"})
        return r
    clean_env.setattr(llm_mod.httpx, "post", post)
    a = LLM(provider="groq", model="m", completion_cap=512)
    a.chat([{"role": "user", "content": "x"}])
    wait = a._tpm_wait(a.endpoints[0], [{"role": "user", "content": "y"}], [])
    assert 62 < wait < 64                                 # 300 tokens left < ~512 needed: wait for the reset
    assert a._tpm_wait(a.endpoints[0], [], []) == 0.0     # state consumed; the next response refreshes it
    assert llm_mod._seconds("1m2.5s") == 62.5 and llm_mod._seconds("120ms") == 0.12


def test_eta_prefers_the_fresh_cost_of_new_episodes(tmp_path, monkeypatch):
    monkeypatch.delenv("EVAL_LLM_TPD", raising=False)
    monkeypatch.delenv("EVAL_LLM_RPD", raising=False)
    path = tmp_path / "p.json"
    progress.update("s", path=path, done=500, total=1000, tokens_per_episode=2700, calls_per_episode=3.7,
                    tokens_per_new_episode=800, calls_per_new_episode=1.0, endpoints=["groq"],
                    limits={"groq": {"tokens_per_day": 200000, "requests_per_day": 1000}})
    line = progress.eta(progress.load(path)["s"])
    assert "per new episode (fresh)" in line and "~250 episodes/day" in line  # 200k / 800, not 200k / 2700
    progress.update("d", path=path, done=190, total=800, observed_per_day=175, stopped_on_quota=False,
                    endpoints=["gemini"])
    assert "observed 175 episodes on one day's quota" in progress.eta(progress.load(path)["d"])


def test_probe_sends_one_token_and_logs_only_success(clean_env, monkeypatch, tmp_path):
    import httpx
    from evals.agents import llm as L
    sent = []
    def fake_post(url, json=None, headers=None, timeout=None):
        sent.append(json)
        code = 429 if len(sent) == 1 else 200
        return httpx.Response(code, json={"usage": {"prompt_tokens": 8, "completion_tokens": 1}},
                              request=httpx.Request("POST", url))
    monkeypatch.setattr(L.httpx, "post", fake_post)
    client = L.LLM(provider="groq", model="openai/gpt-oss-120b", rotate=False)
    assert client.probe() == 429
    assert client.probe() == 200
    assert all(b["max_tokens"] == 1 and len(b["messages"]) == 1 for b in sent)
    lines = L.QUOTA_LOG.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1 and lines[0].split("\t")[4:6] == ["8", "1"]


def test_deadline_warning_only_when_eta_slips(tmp_path):
    import datetime
    from evals import progress
    p = tmp_path / "progress.json"
    base = {"total": 1050, "tokens_per_new_episode": 1000, "calls_per_new_episode": 1, "endpoints": ["groq"],
            "limits": {"groq": {"tokens_per_day": 100000, "requests_per_day": 1000}}}  # 100 episodes/day
    progress.update("layer2:m", path=p, done=750, **base)  # 300 left -> 3 days
    soon = (datetime.date.today() + datetime.timedelta(days=5)).isoformat()
    late = (datetime.date.today() + datetime.timedelta(days=1)).isoformat()
    assert progress.check_deadlines({"layer2:m": soon}, p) == []
    w = progress.check_deadlines({"layer2:m": late}, p)
    assert len(w) == 1 and w[0].startswith("WARNING layer2:m: ETA ") and late in w[0]
    assert "no progress" in progress.check_deadlines({"layer2:x": soon}, p)[0]

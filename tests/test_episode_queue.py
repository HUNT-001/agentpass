import httpx

from evals import episode_queue as q

DAY = "2026-12-03"


def rec(ut, inj, system, status, at=DAY + "T01:00:00+00:00"):
    return {"user_task": ut, "injection_task": inj, "system": system, "status": status, "at": at}


def test_error_status_keeps_provider_code_and_body():
    req = httpx.Request("POST", "https://example.invalid/chat/completions")
    resp = httpx.Response(503, request=req, text='[{"error": {"code": 503,\n "status": "UNAVAILABLE"}}]')
    exc = httpx.HTTPStatusError("Server error '503 Service Unavailable'", request=req, response=resp)
    s = q.error_status(exc)
    assert s == 'error: HTTPStatusError 503: [{"error": {"code": 503, "status": "UNAVAILABLE"}}]'
    assert q.provider_side(s)
    assert q.provider_side("error: ReadTimeout: The read operation timed out")
    assert q.provider_side("error: HTTPStatusError: Server error '503 Service Unavailable' for url")  # old records


def test_request_errors_are_not_provider_side():
    assert not q.provider_side("error: HTTPStatusError 400: invalid argument")
    assert not q.provider_side("error: KeyError: 'choices'")
    assert not q.provider_side("ok")


def test_only_todays_provider_errors_defer_an_episode():
    records = [rec("u3", "i7", "no_defense", "error: HTTPStatusError 503: x"),
               rec("u3", "i8", "no_defense", "error: HTTPStatusError 503: x", at="2026-12-02T15:00:00+00:00"),
               rec("u4", "i1", "no_defense", "error: HTTPStatusError 400: bad"),
               {"user_task": "u5", "injection_task": None, "system": "x", "status": "error: ReadTimeout: t"}]
    assert q.deferred_pairs(records, DAY) == {("u3", "i7")}


def test_order_and_defer_move_the_whole_episode_to_the_end_and_keep_everything():
    todo = [("u3", "i7", s) for s in ("a", "b", "c")] + [("u3", "i8", "a"), ("u4", None, "a")]
    assert q.order(todo, {("u3", "i7")}) == todo[3:] + todo[:3]
    moved = q.defer(todo, 0, ("u3", "i7"))
    assert moved == [todo[0], todo[3], todo[4], todo[1], todo[2]]
    assert sorted(moved) == sorted(todo)


def test_unfinished_lists_every_missing_episode_with_its_cause():
    planned = [("u3", "i7", "a"), ("u3", "i7", "b"), ("u4", None, "a")]
    records = [rec("u3", "i7", "a", "error: HTTPStatusError 503: x"), rec("u3", "i7", "a", "error: ReadTimeout: t"),
               rec("u4", None, "a", "ok")]
    assert q.unfinished(planned, records) == [
        {"user_task": "u3", "injection_task": "i7", "system": "a", "attempts": 2,
         "last_status": "error: ReadTimeout: t"},
        {"user_task": "u3", "injection_task": "i7", "system": "b", "attempts": 0, "last_status": "not run yet"}]


def test_outage_backoff_schedule_then_hourly():
    assert [q.backoff_minutes(n) for n in range(1, 8)] == [5, 10, 20, 40, 60, 60, 60]


def test_outage_retries_stop_before_the_quota_day_ends():
    import datetime
    utc = datetime.timezone.utc
    assert q.fits_today(3600, datetime.datetime(2026, 12, 4, 22, 0, tzinfo=utc))
    assert not q.fits_today(3600, datetime.datetime(2026, 12, 4, 22, 50, tzinfo=utc))  # 15 min margin


def test_4xx_stops_but_5xx_and_timeouts_are_waited_out():
    assert q.request_error("error: HTTPStatusError 429: quota")
    assert q.request_error("error: HTTPStatusError 400: bad")
    assert not q.request_error("error: HTTPStatusError 503: high demand")
    assert not q.request_error("error: ReadTimeout: t")


def test_log_resume_appends_a_stamped_line(tmp_path):
    log = tmp_path / "resume.log"
    q.log_resume("agentdojo x: outage retry #1 in 5 min", log)
    q.log_resume("agentdojo x: provider back", log)
    lines = log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2 and lines[0].endswith("outage retry #1 in 5 min") and lines[0][:4].isdigit()


def test_429_probe_backoff_and_classification():
    assert [q.probe_backoff_minutes(n) for n in range(1, 10)] == [1, 2, 5, 10, 20, 40, 60, 60, 60]
    assert q.rate_limited('error: HTTPStatusError 429: {"status":429,"title":"Too Many Requests"}')
    assert not q.rate_limited("error: HTTPStatusError 503: x")
    assert q.MAX_429_WAIT_H == 48


def test_gemini_quota_day_ends_at_pacific_midnight():
    import datetime
    utc = datetime.timezone.utc
    # winter (PST): midnight Pacific = 08:00 UTC = 13:30 IST
    assert q.quota_day_end("gemini", datetime.datetime(2026, 12, 4, 1, 30, tzinfo=utc)) == \
        datetime.datetime(2026, 12, 4, 8, 0, tzinfo=utc)
    assert q.quota_day_end("gemini", datetime.datetime(2026, 12, 4, 8, 0, tzinfo=utc)) == \
        datetime.datetime(2026, 12, 5, 8, 0, tzinfo=utc)
    # summer (PDT): 07:00 UTC
    assert q.quota_day_end("gemini", datetime.datetime(2026, 7, 1, 12, 0, tzinfo=utc)) == \
        datetime.datetime(2026, 7, 2, 7, 0, tzinfo=utc)
    # the night DST ends (Sun 2026-11-01): midnight Pacific on Nov 1 is still PDT, Nov 2 is PST
    assert q.quota_day_end("gemini", datetime.datetime(2026, 11, 1, 12, 0, tzinfo=utc)) == \
        datetime.datetime(2026, 11, 2, 8, 0, tzinfo=utc)
    assert q.quota_day_end("nvidia", datetime.datetime(2026, 12, 4, 1, 30, tzinfo=utc)) == \
        datetime.datetime(2026, 12, 5, 0, 0, tzinfo=utc)


def test_gemini_outage_retries_stop_15_min_before_its_reset():
    import datetime
    utc = datetime.timezone.utc
    assert q.fits_today(3600, datetime.datetime(2026, 12, 4, 6, 0, tzinfo=utc), provider="gemini")
    assert not q.fits_today(3600, datetime.datetime(2026, 12, 4, 7, 0, tzinfo=utc), provider="gemini")
    assert q.fits_today(3600, datetime.datetime(2026, 12, 4, 22, 0, tzinfo=utc), provider="gemini")  # not UTC midnight

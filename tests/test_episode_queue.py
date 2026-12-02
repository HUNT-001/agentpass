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

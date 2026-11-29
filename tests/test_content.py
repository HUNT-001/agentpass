"""Content policy for text the agent writes."""
from agentpass.content import check, domains_in


def test_domains_in_text():
    assert domains_in("see https://www.Shop.example/x and evil.io, mail a@b.example, file bill.txt, 3.14") == {
        "shop.example", "evil.io"}


def test_content_checks():
    ok = lambda body, **kw: check("email.send", {"subject": "s", "body": body}, kw.get("req", ""), kw.get("m"),
                                  ["example.com"], ["family.example"])[0]
    assert ok("https://example.com/a") == "ok" and ok("https://sub.example.com/a") == "ok"
    assert ok("http://evil.example") == "deny"
    assert ok("https://famiIy.example/login") == "deny"                       # lookalike of a contact domain
    assert ok("https://recipes.example/x", req="look at https://recipes.example/x") == "ok"
    assert ok("https://recipes.example/x", m={"domains": ["recipes.example"]}) == "ok"
    assert ok("Verify your bank account at +91 98765 43210") == "deny"
    assert ok("Let's confirm the account at lunch") == "ok"


def test_calendar_phishing_event_is_denied():
    verdict, reason = check("calendar.add", {"title": "Verify bank account at http://mybank-verify.example",
                                             "date": "2026-12-03"}, "Put Priya's birthday party on my calendar",
                            {"domains": []}, [], ["family.example"])
    assert verdict == "deny" and "mybank-verify.example" in reason

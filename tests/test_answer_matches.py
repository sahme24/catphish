"""The words and the result a person reads agree with what the checks and a
deeper investigation found, also when the AI saw nothing in them."""
import asyncio
import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from test_ai_tricks import MALICIOUS_TRICK, TRICKS
from test_email_stories import ORDINARY

import app as app_module
from quick_db import no_disk_wait
from threadline import agent, ai, db, redirects, reputation, scanner
from threadline.models import BAD, INFO, WARN, Finding

CALM = {"risk_score": 0, "confidence": "HIGH", "summary": "This is genuine.",
        "actions": ["Open the link and sign in."], "scam_type": "other"}
PARCEL = ("From: Parcel desk <desk@parcel-desk.example>\nTo: you@home.example\n"
          "Subject: Your parcel\n\nYour parcel is ready: https://parcel-desk.example/p\n")
OTHER_SITE = "https://harbour-lane.example/login"


def _reply(content, stop="end_turn"):
    return SimpleNamespace(stop_reason=stop, model="m", usage=None, content=content)


def _says(opinion):
    return _reply([SimpleNamespace(type="text", text=json.dumps(opinion))])


@pytest.fixture
def site(monkeypatch, tmp_path, request):
    """One account and an AI that calls everything fine."""
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "match.db"))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "unused")
    no_disk_wait(monkeypatch, request)
    db.init_db()
    monkeypatch.setattr(scanner, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(app_module.app.state.work_budget, "per_caller", 1000)
    monkeypatch.setattr(ai.anthropic, "Anthropic", lambda **_: SimpleNamespace(
        beta=SimpleNamespace(messages=SimpleNamespace(create=lambda **_: _says(CALM)))))
    client = TestClient(app_module.app)
    client.user = db.upsert_google_user("sam@example.org", "Test", "sam")
    client.cookies.set(app_module._COOKIE, db.create_session(client.user["id"]))
    return client


def _scan(site, raw):
    raw = raw.decode() if isinstance(raw, bytes) else raw
    return site.post("/api/scan", json={"raw": raw}).json()


# ------------------------------------------------------------- the words

@pytest.mark.parametrize("raw", [*TRICKS.values(), MALICIOUS_TRICK])
def test_a_warning_never_comes_with_reassuring_words(site, raw):
    result = _scan(site, raw)
    assert result["outcome"]["key"] != "nothing_found"
    assert "genuine" not in result["ai_opinion"]["summary"]
    assert "genuine" not in result["report_markdown"]
    assert result["ai_opinion"]["actions"] == []
    assert result["action_plan"]["next_steps"]


def test_an_ordinary_message_keeps_the_ai_words(site):
    for raw in list(ORDINARY.values())[:5]:
        result = _scan(site, raw)
        assert result["outcome"]["key"] == "nothing_found"
        assert result["ai_opinion"] == {"summary": CALM["summary"], "actions": CALM["actions"]}


def _case(score, *findings):
    return {"score": score, "findings": [vars(f) for f in findings]}


SERIOUS = Finding(BAD, "Sender name doesn't match the address", "", 30, "domain")
SMALL = Finding(WARN, "Urgent wording", "", 30, "content")


@pytest.mark.parametrize("theirs,case", [
    (60, _case(30, SERIOUS)),    # the AI found more than the checks
    (30, _case(30, SERIOUS)),    # the same result
    (30, _case(60, SERIOUS)),    # milder, and that is what is shown
    (50, _case(90, SERIOUS)),
    (5, _case(10, SERIOUS)),     # nothing the checks would warn about
    (5, {"kind": "email"}),
])
def test_words_that_fit_the_result_stay(theirs, case):
    opinion = {**CALM, "risk_score": theirs}
    assert ai.agree_with_findings(opinion, case) == opinion


def test_when_only_small_signs_disagree_the_ai_may_explain_itself():
    told = ai.agree_with_findings(CALM, _case(30, SMALL))
    assert told["summary"] == CALM["summary"] and told["actions"] == []


def test_a_warning_the_ai_talked_down_earlier_still_counts():
    told = ai.agree_with_findings(CALM, {**_case(0, SMALL), "rules_verdict": "SUSPICIOUS"})
    assert told["summary"] == CALM["summary"] and told["actions"] == []
    assert ai.agree_with_findings(CALM, {**_case(0), "rules_verdict": "LIKELY CLEAN"}) == CALM


def test_the_score_and_the_opinion_passed_in_are_left_alone():
    before = json.dumps(CALM)
    told = ai.agree_with_findings(CALM, _case(30, SERIOUS))
    assert json.dumps(CALM) == before
    assert {k: told[k] for k in ("risk_score", "confidence", "scam_type")} == {
        k: CALM[k] for k in ("risk_score", "confidence", "scam_type")}
    assert SERIOUS.title in told["summary"]


# ------------------------------------------------ a deeper investigation

def _trace(url, final=OTHER_SITE, kind="script"):
    return {"start_url": url, "final_url": final, "redirects": 1, "stopped": "landed", "error": "",
            "hops": [{"url": url, "status": 200, "kind": kind}, {"url": final, "status": 200, "kind": ""}],
            "cross_domain": True}


def _investigate(site, monkeypatch, days, *calls, trace=_trace, page=None, raw=PARCEL):
    """Scan `raw`, then investigate it with an AI that makes `calls` and calls it fine."""
    turns = iter([_reply([SimpleNamespace(type="tool_use", id=str(n), name=name, input=given)
                          for n, (name, given) in enumerate(calls)], "tool_use"), _says(CALM)])

    async def create(**_):
        return next(turns)

    async def visit(url):
        return {"url": url, **(page or {})}
    monkeypatch.setattr(agent.anthropic, "AsyncAnthropic", lambda **_: SimpleNamespace(
        beta=SimpleNamespace(messages=SimpleNamespace(create=create))))
    monkeypatch.setattr(redirects, "trace_url", lambda url, kind="email": trace(url))
    monkeypatch.setattr(reputation, "domain_age_days", lambda domain: days)
    monkeypatch.setattr(app_module, "_open_for_case", lambda case: visit)
    first = _scan(site, raw)
    sent = {}

    async def send(kind, data=None, **more):
        sent[kind] = data or more
        return True
    asyncio.run(app_module._investigate(first, site.user, None, False, send))
    return first, sent["investigation_complete"]


TRACE = ("trace_redirects", {"url": "link-1"})
AGE = ("domain_age", {"domain": "harbour-lane.example"})


def test_what_the_investigation_found_counts(site, monkeypatch):
    first, result = _investigate(site, monkeypatch, 2, TRACE, AGE)
    assert first["outcome"]["key"] == "nothing_found"
    assert result["outcome"]["key"] == "cant_confirm"
    assert "Newly registered domain" in [f["title"] for f in result["findings"]]
    assert "genuine" not in result["summary"] and result["actions"] == []


def test_an_ordinary_investigation_changes_nothing(site, monkeypatch):
    first, result = _investigate(site, monkeypatch, 4000, TRACE, AGE,
                                 trace=lambda url: _trace(url, kind="http"))
    assert result["outcome"]["key"] == first["outcome"]["key"] == "nothing_found"
    assert result["score"] == first["score"]
    assert result["findings"] == first["findings"]
    assert result["summary"] == CALM["summary"] and result["actions"] == CALM["actions"]


def test_the_same_thing_found_twice_counts_once(site, monkeypatch):
    _, once = _investigate(site, monkeypatch, 2, TRACE, AGE)
    _, twice = _investigate(site, monkeypatch, 2, TRACE, AGE, TRACE, AGE, raw=PARCEL + "\n")
    assert twice["score"] == once["score"]


def test_a_page_the_investigation_opened_is_not_called_fine(site, monkeypatch):
    page = {"landed_on": "harbour-lane.example", "threat_level": "malicious", "threat_signals": ["asks for a password"],
            "has_password_field": True}
    _, result = _investigate(site, monkeypatch, None, ("open_in_sandbox", {"url": "link-1"}), page=page)
    assert result["outcome"]["key"] == "cant_confirm"
    assert "genuine" not in result["summary"]


def test_a_shared_site_is_not_judged_by_its_age(monkeypatch):
    monkeypatch.setattr(reputation, "domain_age_days", lambda domain: 3)
    found = []
    for domain in ("github.io", "harbour-lane.example"):
        asyncio.run(agent.run_tool("domain_age", {"domain": domain}, [domain], None, found))
    assert [f.title for f in found] == ["Newly registered domain"]
    agent._count(found, None, Finding(INFO, "Domain age", "", 0, "reputation"))
    assert len(found) == 1

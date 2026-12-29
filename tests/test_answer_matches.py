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
from threadline import agent, ai, db, open_link, outcome, redirects, reputation, scanner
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


def test_a_warning_the_ai_talked_down_gets_new_words_too():
    for case in (_case(30, SMALL), {**_case(0, SMALL), "rules_verdict": "SUSPICIOUS"}):
        told = ai.agree_with_findings(CALM, case)
        assert "genuine" not in told["summary"] and SMALL.title in told["summary"] and told["actions"] == []
    assert ai.agree_with_findings(CALM, {**_case(0), "rules_verdict": "LIKELY CLEAN"}) == CALM


def test_a_result_our_checks_were_sure_of_always_gets_new_words():
    """Also when an earlier AI answer had already lowered the score."""
    sure = [Finding(WARN, name, "", 25, "content") for name in ("Urgent wording", "Asks for a code")]
    for case in (_case(50, *sure), {**_case(20, *sure), "rules_verdict": "MALICIOUS"}):
        told = ai.agree_with_findings(CALM, case)
        assert "Urgent wording" in told["summary"] and told["actions"] == []


@pytest.mark.parametrize("earlier,summary_stays", [(30, True), (60, False)])
def test_an_earlier_ai_answer_is_not_called_our_checks(earlier, summary_stays):
    """The rules found nothing here: the score to compare with is another AI's."""
    case = {**_case(earlier, Finding(WARN, "Small sign", "", 5, "content")), "rules_verdict": "LIKELY CLEAN"}
    told = ai.agree_with_findings({**CALM, "risk_score": 5}, case)
    if summary_stays:
        assert told["summary"] == CALM["summary"] and told["actions"] == CALM["actions"]
    else:
        assert "genuine" not in told["summary"] and "Small sign" not in told["summary"]
        assert told["actions"] == []


def test_the_words_never_repeat_text_from_the_message():
    lure = Finding(BAD, 'Brand lure: "Sign in at bad.example now"', "", 40, "content")
    told = ai.agree_with_findings(CALM, _case(40, lure))
    assert told["summary"].endswith("What counted most: Brand lure.")


@pytest.mark.parametrize("findings", [
    None, 5, "text", [None, "text", 7], [{"title": 5, "weight": "9"}], [{"title": "", "weight": 60}]])
def test_a_strange_case_from_the_browser_breaks_nothing(findings):
    told = ai.agree_with_findings(CALM, {"score": 60, "findings": findings})
    assert "genuine" not in told["summary"] and "counted most" not in told["summary"]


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


def _investigate(site, monkeypatch, days, *calls, trace=_trace, page=None, raw=PARCEL, earlier=0):
    """Scan `raw`, which the AI gives the score `earlier`, then investigate it with an AI that
    makes `calls` and calls it fine."""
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
    monkeypatch.setitem(CALM, "risk_score", earlier)
    first = _scan(site, raw)
    monkeypatch.setitem(CALM, "risk_score", 0)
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


@pytest.mark.parametrize("earlier", [0, 15, 19, 30])
def test_a_small_sign_does_not_add_up_with_what_an_ai_thought(site, monkeypatch, earlier):
    """A lunch invitation with a new cafe's website, and an earlier AI review that wasn't sure."""
    lunch = ("From: Jamie <jamie@lakeside.example>\nTo: you@home.example\nSubject: Saturday lunch\n\n"
             "Lunch at the new cafe on Saturday? The menu: https://www.maplecafe.example/menu\n")
    _, result = _investigate(site, monkeypatch, 90, ("domain_age", {"domain": "maplecafe.example"}),
                             raw=lunch, earlier=earlier)
    assert "Recently registered domain" in [f["title"] for f in result["findings"]]
    assert (result["outcome"]["key"], result["score"]) == ("nothing_found", 0)
    assert result["summary"] == CALM["summary"] and result["actions"] == CALM["actions"]


SIGNS = [Finding(WARN, "One", "", 10, "url"), Finding(WARN, "Two", "", 15, "url"),
         Finding(BAD, "Three", "", 25, "reputation")]


@pytest.mark.parametrize("known", [[], [SIGNS[0]], [SIGNS[1]], [SIGNS[2]], SIGNS[:2]])
@pytest.mark.parametrize("found", [[], [SIGNS[0]], [SIGNS[1]], [SIGNS[2]], SIGNS])
@pytest.mark.parametrize("earlier", [None, 0, 15, 30, 60])
def test_after_an_investigation_the_words_fit_the_result(known, found, earlier):
    """Counted as if the scan had found it all itself, whatever an earlier AI made of it."""
    own = sum(f.weight for f in known)
    case = SimpleNamespace(score=own if earlier is None else earlier, findings=list(known), confidence="",
                           verdict=outcome.verdict_for(own if earlier is None else earlier),
                           rules_verdict="" if earlier is None else outcome.verdict_for(own))
    open_link.count_findings(case, list(found))
    rules = case.rules_verdict or case.verdict
    assert rules == outcome.verdict_for(sum(f.weight for f in case.findings))
    for theirs in (0, 19, 20, 44, 45, 100):
        opinion = {**CALM, "risk_score": theirs}
        shown = ai.apply_opinion(case.score, opinion, case.findings)
        key = outcome.decide(shown["verdict"], rules, (), shown["score"])
        told = ai.agree_with_findings(opinion, vars(case))
        assert (told == opinion) == (key == outcome.for_score(theirs))


def test_the_same_thing_found_twice_counts_once(site, monkeypatch):
    _, once = _investigate(site, monkeypatch, 2, TRACE, AGE)
    _, twice = _investigate(site, monkeypatch, 2, TRACE, AGE, TRACE, AGE, raw=PARCEL + "\n")
    assert twice["score"] == once["score"]


def test_two_new_addresses_with_one_name_are_one_sign():
    def aged(domain, days):
        return reputation.age_finding(domain, days)
    seen = {"findings": [vars(aged("maplecafe.example", 90)), None, {"detail": 5}]}
    found = [aged("maplecafe.test", 5), aged("harbour-lane.example", 90)]
    agent._count_twins_once(seen, found)
    assert [f.weight for f in found] == [15, 10]     # 10 of the 25 was counted before
    found = [aged("maplecafe.test", 90), aged("maplecafe.example", 5)]
    agent._count_twins_once({}, found)
    assert [f.weight for f in found] == [25]


@pytest.mark.parametrize("before,days,weights", [(5, 90, [10]), (90, 5, [25, 15])])
def test_a_known_name_never_hides_another_new_site(before, days, weights):
    """Findings with one title count once, so the site that counts most comes first."""
    seen = {"findings": [vars(reputation.age_finding("maplecafe.example", before))]}
    found = [reputation.age_finding(site, days) for site in ("maplecafe.test", "harbour-lane.example")]
    agent._count_twins_once(seen, found)
    assert [f.weight for f in found] == weights and found[0].detail.startswith("harbour-lane.example")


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

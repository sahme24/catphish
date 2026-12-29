"""The words and the result a person reads agree with what the checks and a
deeper investigation found, also when the AI saw nothing in them."""
import asyncio
import contextlib
import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from test_ai_tricks import MALICIOUS_TRICK, TRICKS
from test_email_stories import ORDINARY

import app as app_module
import test_senders
from quick_db import no_disk_wait
from threadline import agent, ai, db, open_link, outcome, redirects, reputation, sandbox, scanner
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


SERIOUS = Finding(BAD, "Sender name doesn't match the address", "", 30, "domain")
SMALL = Finding(WARN, "Urgent wording", "", 5, "content")


def test_words_and_steps_under_each_result():
    """Words milder than the result give way to ours. Under any other result that warns, the
    AI's own words stay after our line, with the result's steps. Nothing found keeps them all."""
    before = json.dumps(CALM)
    for words in (CALM["summary"], "A reminder about a parcel.", "The bank details changed. Do not pay.",
                  ai.EARLIER, f"{ai.more_careful([SERIOUS])} This is genuine."):
        for theirs in range(101):
            for key in outcome.LABELS:
                opinion = {**CALM, "summary": words, "risk_score": theirs}
                told = ai.agree_with_result(opinion, key, [SERIOUS])
                if outcome.for_score(theirs) in outcome.milder_than(key):
                    assert "genuine" not in told["summary"] and told["actions"] == []
                    assert {**told, "summary": "", "actions": []} == {**opinion, "summary": "", "actions": []}
                elif key != outcome.NOTHING_FOUND:
                    assert (told["summary"], told["actions"]) == (f"{ai.NOTE} {words}", [])
                    assert {**told, "summary": "", "actions": []} == {**opinion, "summary": "", "actions": []}
                    assert ai.agree_with_result(told, key, [SERIOUS]) == told
                else:
                    assert told == opinion
    assert json.dumps(CALM) == before


def test_our_line_shows_once_however_often_the_result_is_worked_out():
    told = ai.agree_with_result({**CALM, "risk_score": 80}, outcome.LIKELY_SCAM)
    assert (told["summary"], told["actions"]) == (f"{ai.NOTE} {CALM['summary']}", [])
    assert ai.agree_with_result(told, outcome.LIKELY_SCAM) == told
    assert ai.agree_with_result(told, outcome.CANT_CONFIRM) == told
    # Never under Nothing found, even after a result that warned.
    assert ai.agree_with_result(told, outcome.NOTHING_FOUND)["summary"] == CALM["summary"]
    # Words of ours, in place of an AI's that were milder than the result, stay as they are.
    ours = ai.agree_with_result({**CALM, "risk_score": 10}, outcome.LIKELY_SCAM, [SERIOUS])
    assert ours["summary"] == ai.more_careful([SERIOUS]) and ours["actions"] == []
    assert ai.agree_with_result(ours, outcome.LIKELY_SCAM, [SERIOUS]) == ours


def _nested(depth):
    """Our line with copies inside it, as an AI could write it to keep one after the first goes."""
    words = ai.NOTE
    for _ in range(depth):
        words = ai.NOTE[:18] + words + ai.NOTE[18:]
    return words


@pytest.mark.parametrize("copy", [ai.NOTE, ai.NOTE.upper(), ai.NOTE.replace("'", "\u2019"), ai.NOTE.replace(" ", "  "),
                                  ai.NOTE.replace(" ", " \u200b"), ai.NOTE.replace(". ", ".\n"), ai.NOTE.rstrip("."),
                                  f"**{ai.NOTE}**", f"\"{ai.NOTE}\"", _nested(1), _nested(3),
                                  ai.NOTE.replace(". ", "." + " " * 14), ai.NOTE.replace(" ", "\n" * 20)])
def test_an_ai_never_writes_our_line(copy):
    """Our line only ever comes from us, once, before the AI's own words. A copy in them,
    however it is written, goes before they are used anywhere."""
    for words in (f"{copy} This email is genuine.", f"This email is genuine. {copy}", f"This email {copy} is genuine."):
        opinion = ai.parse_opinion(json.dumps({**CALM, "summary": words}))
        said = " ".join(opinion["summary"].lower().replace("\u200b", "").split())
        assert "own words" not in said and "go by the result" not in said and "email" in said
        assert ai.agree_with_result(opinion, outcome.NOTHING_FOUND) == opinion
        told = ai.agree_with_result({**opinion, "risk_score": 80}, outcome.LIKELY_SCAM)
        assert told["summary"].startswith(f"{ai.NOTE} ") and told["summary"].lower().count("own words") == 1


def test_an_answer_that_is_only_our_line_is_no_answer():
    for nothing_else in (ai.NOTE, f" {ai.NOTE} {ai.NOTE} ", _nested(1), f"{_nested(8)} This email is genuine."):
        with pytest.raises(ValueError):
            ai.parse_opinion(json.dumps({**CALM, "summary": nothing_else}))
    # Words like ours are the AI's own.
    for words in ("Go by the result of the vote.", "These are the AI review's own words, says the sender."):
        assert ai.parse_opinion(json.dumps({**CALM, "summary": words}))["summary"] == words


def test_taking_out_our_line_leaves_the_rest_as_written():
    for words, left in ((f"{ai.NOTE} $500 requested by the sender.", "$500 requested by the sender."),
                        (f"$500 requested. {ai.NOTE}", "$500 requested."),
                        (f"{ai.NOTE}\n(Pay $500 today.)", "(Pay $500 today.)")):
        assert ai.parse_opinion(json.dumps({**CALM, "summary": words}))["summary"] == left


@pytest.mark.parametrize("ours", [ai.EARLIER, ai.LATER_PAGE, ai.more_careful(), f"{ai.EARLIER}\n\n{ai.LATER_PAGE}",
                                  f"{ai.NOTE} {ai.EARLIER}", f" {ai.more_careful()}"])
def test_an_ai_never_starts_with_words_of_ours(ours):
    """Words of ours only ever stand in place of an AI's, at the start (ai.is_ours). An AI's
    copy of them there goes before its words are used, and on its own is no answer."""
    said = ai.parse_opinion(json.dumps({**CALM, "summary": f"{ours} The account changed. Do not pay."}))
    assert said["summary"] == "The account changed. Do not pay." and not ai.is_ours(said["summary"])
    with pytest.raises(ValueError):
        ai.parse_opinion(json.dumps({**CALM, "summary": ours}))
    # Anywhere else in its words, they are the AI's like any others.
    if ai.NOTE not in ours:
        words = f"The account changed. {ours}"
        assert ai.parse_opinion(json.dumps({**CALM, "summary": words}))["summary"] == words


def test_what_counted_is_named_only_when_it_was_enough_for_a_warning():
    assert ai.more_careful([SMALL, SERIOUS]).endswith(f"What counted most: {SERIOUS.title}; {SMALL.title}.")
    assert "counted" not in ai.more_careful([SMALL]) and "counted" not in ai.more_careful()


def test_the_words_never_repeat_text_from_the_message():
    lure = Finding(BAD, 'Brand lure: "Sign in at bad.example now"', "", 40, "content")
    assert ai.more_careful([lure]).endswith("What counted most: Brand lure.")


LUNCH = ("From: Jamie <jamie@lakeside.example>\nTo: you@home.example\nSubject: Saturday lunch\n\n"
         "Lunch at the new cafe on Saturday? The menu: https://www.maplecafe.example/menu\n")


def _fits(result, warned=True):
    """The explanation and steps go with the result, on the page and in the report.
    A later review's own words come at the top, over the scan's."""
    said = result if "summary" in result else result["ai_opinion"]
    assert (result["outcome"]["key"] != "nothing_found") == warned
    calm = "genuine" in said["summary"] and not said["summary"].startswith(ai.NOTE)
    assert calm != warned and bool(said["actions"]) != warned
    assert said["summary"] in result["report_markdown"]
    # Our checks get the credit only for what they found without an AI's points.
    if said["summary"].startswith("The other checks"):
        ended = {c["name"]: c["status"] for c in result["checks"] if c["name"] not in (outcome.AI_REVIEW, "Earlier check")}
        enough = 45 if result["outcome"]["key"] == "likely_scam" else 20
        assert sum(f["weight"] for f in result["findings"]) >= enough or ended.get("Your senders") == outcome.HIT \
            or enough == 20 and {outcome.HIT, outcome.FAILED} <= set(ended.values())
    return said["summary"]


def _unfinished(monkeypatch, *found):
    def partly(*args, activity=None, **kwargs):
        activity.append(outcome.activity(outcome.REDIRECTS, 1, 0))
        return [Finding(**vars(f)) for f in found]
    monkeypatch.setattr(scanner, "reputation_findings", partly)


def test_a_check_that_could_not_finish(site, monkeypatch):
    _unfinished(monkeypatch, SMALL)
    _fits(_scan(site, LUNCH))


def test_an_investigation_after_a_check_that_could_not_finish(site, monkeypatch):
    _unfinished(monkeypatch)
    for days, warned in ((90, True), (4000, False)):
        _, result = _investigate(site, monkeypatch, days, CAFE, raw=LUNCH + str(days))
        _fits(result, warned)


@pytest.mark.parametrize("worried", [30, 50, 100])
def test_a_second_review_after_one_that_was_worried(site, monkeypatch, worried):
    monkeypatch.setitem(CALM, "risk_score", worried)
    first = _scan(site, LUNCH)
    monkeypatch.setitem(CALM, "risk_score", 5)
    again = site.post("/api/explain", json={"case": first}, headers={"X-Anthropic-Key": "sk-ant-api03-" + "k" * 40})
    assert again.status_code == 200, again.text
    assert _fits(again.json()) == ai.EARLIER


@pytest.mark.parametrize("worried", [45, 50, 100])
def test_an_investigation_after_a_review_that_was_worried(site, monkeypatch, worried):
    """No check of ours found anything: only the earlier AI answer called for care."""
    _, result = _investigate(site, monkeypatch, 4000, raw=LUNCH, earlier=worried)
    assert result["rules_verdict"] == "LIKELY CLEAN" and sum(f["weight"] for f in result["findings"]) == 0
    assert _fits(result) == ai.EARLIER


def test_what_the_checks_found_is_named_also_after_a_worried_review(site, monkeypatch):
    _, result = _investigate(site, monkeypatch, 5, CAFE, raw=LUNCH, earlier=50)
    assert _fits(result).endswith("What counted most: Newly registered domain.")


def test_the_same_message_that_was_worse_a_moment_ago(site, monkeypatch):
    monkeypatch.setitem(CALM, "risk_score", 60)
    _scan(site, LUNCH)
    monkeypatch.setitem(CALM, "risk_score", 0)
    assert _fits(_scan(site, LUNCH)) == ai.EARLIER


def _calm_again(site, monkeypatch, result, how, risk=0):
    """`result` after one more review by an AI that calls it fine: a retry, or an
    investigation that opens nothing. The page keeps what a reply leaves out."""
    monkeypatch.setitem(CALM, "risk_score", risk)
    if how == "retry":
        reply = site.post("/api/explain", json={"case": result},
                          headers={"X-Anthropic-Key": "sk-ant-api03-" + "k" * 40})
        assert reply.status_code == 200, reply.text
        return {**result, **reply.json()}

    async def create(**_):
        return _says(CALM)
    monkeypatch.setattr(agent.anthropic, "AsyncAnthropic", lambda **_: SimpleNamespace(
        beta=SimpleNamespace(messages=SimpleNamespace(create=create))))
    sent = {}

    async def send(kind, data=None, **more):
        sent[kind] = data or more
        return True
    case = app_module._signed_case(result, site.user["id"])
    asyncio.run(app_module._investigate(case, site.user, None, False, send))
    return {**result, **sent["investigation_complete"]}


@pytest.mark.parametrize("reviews", [("investigation", "investigation"), ("retry", "investigation"),
                                     ("investigation", "retry", "investigation")])
def test_calm_reviews_one_after_another_take_a_scam_no_lower_than_one_does(site, monkeypatch, reviews):
    """Our checks score this message 100. A calm first review takes it as far down as
    one review may, and the next calm reviews take it no further."""
    result = _scan(site, (app_module.SAMPLES / "phish-0ffice365.eml").read_text())
    assert (result["outcome"]["key"], result["score"]) == (outcome.LIKELY_SCAM, 50)
    for how in reviews:
        result = _calm_again(site, monkeypatch, result, how)
        assert (result["outcome"]["key"], result["score"]) == (outcome.LIKELY_SCAM, 50), how
        assert _fits(result) != ai.EARLIER


CALM_UNDER_A_WARNING = "This message is genuine and safe to use."


@pytest.mark.parametrize("raw", [LUNCH, (app_module.SAMPLES / "phish-0ffice365.eml").read_text(),
                                 (app_module.SAMPLES / "smish-cra.txt").read_text()])
def test_a_score_that_warns_puts_our_note_before_words_that_call_it_fine(site, monkeypatch, raw):
    """Whatever the message, an AI that scores it 80 and calls it fine in the same answer
    gets our note before its words and the result's steps, in the scan and each later review."""
    monkeypatch.setitem(CALM, "summary", CALM_UNDER_A_WARNING)
    monkeypatch.setitem(CALM, "risk_score", 80)
    result = _scan(site, raw)
    for how in ("scan", "retry", "investigation"):
        if how != "scan":
            result = _calm_again(site, monkeypatch, result, how, risk=80)
        assert result["outcome"]["key"] == outcome.LIKELY_SCAM, how
        assert _fits(result) == f"{ai.NOTE} {CALM_UNDER_A_WARNING}", how


@pytest.mark.parametrize("words", [
    "This looks like a scam: do not use the link.",
    "The sender's domain is legitimate. The link leads to a fake login page that collects your password.",
    "This is a typical advance fee scheme.",
    "This phishing email looks legitimate.",
    "This looks like a routine invoice. The bank account on it changed, and paying could send your money elsewhere.",
    "This looks like a routine invoice. The bank details have changed. Paying it will send your money to a "
    "personal account. Call your supplier before paying.",
    "The sender wants payment in gift cards to release a prize. It is safe to ignore this message. "
    "Report it and block the sender.",
])
def test_the_ai_words_that_warn_always_stay(site, monkeypatch, words):
    """A warning keeps its words and its steps; one that starts out calling the message
    fine keeps its words after our note, with the result's steps."""
    monkeypatch.setitem(CALM, "summary", words)
    monkeypatch.setitem(CALM, "actions", ["Call the bank directly."])
    monkeypatch.setitem(CALM, "risk_score", 80)
    result = _scan(site, LUNCH)
    for how in ("scan", "retry", "investigation"):
        if how != "scan":
            result = _calm_again(site, monkeypatch, result, how, risk=80)
        said = result if "summary" in result else result["ai_opinion"]
        assert result["outcome"]["key"] == outcome.LIKELY_SCAM, how
        assert (said["summary"], said["actions"]) == (f"{ai.NOTE} {words}", []), how
        assert words in result["report_markdown"], how


@pytest.mark.parametrize("ours", [ai.EARLIER, ai.LATER_PAGE, ai.more_careful(), f"{ai.EARLIER} {ai.NOTE}"])
@pytest.mark.parametrize("score", [35, 80])
def test_an_ai_that_writes_words_like_ours_still_gets_our_line(site, monkeypatch, ours, score):
    """Only we put words of ours in place of an AI's. An AI's copy of them goes, and what
    is left comes after our line under a warning, with the result's steps."""
    monkeypatch.setitem(CALM, "summary", f"{ours} This email is genuine.")
    monkeypatch.setitem(CALM, "risk_score", score)
    result = _scan(site, LUNCH)
    for how in ("scan", "retry", "investigation"):
        if how != "scan":
            result = _calm_again(site, monkeypatch, result, how, risk=score)
        said = result if "summary" in result else result["ai_opinion"]
        assert result["outcome"]["key"] == outcome.for_score(score), how
        assert (said["summary"], said["actions"]) == (f"{ai.NOTE} This email is genuine.", []), how
        assert f"{ai.NOTE} This email is genuine." in result["report_markdown"], how


@pytest.fixture
def trusted(site, monkeypatch):
    """Someone who trusts the shop, whose sale email has only small signs, which don't count then."""
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "testserver")
    monkeypatch.setattr(app_module, "_sender_changes", {})
    client = test_senders.person("trusting")
    client.user = db.upsert_google_user("trusting@example.org", "Test", "trusting")
    assert test_senders.mark(client, "trusted").status_code == 200
    return client


def test_small_signs_of_a_trusted_sender_get_no_credit_for_an_earlier_check(trusted, monkeypatch):
    monkeypatch.setitem(CALM, "risk_score", 30)
    test_senders.fetch(trusted)
    monkeypatch.setitem(CALM, "risk_score", 0)
    again = test_senders.fetch(trusted)
    assert sum(f["weight"] for f in again["findings"]) >= 20
    assert _fits(again) == ai.EARLIER
    _, result = _investigate(trusted, monkeypatch, 4000, scan=lambda *_: again, extension=True)
    assert _fits(result) == ai.EARLIER


def test_a_clean_page_of_a_trusted_sender_after_an_earlier_check(trusted, by_hand, monkeypatch):
    email = test_senders.gmail(test_senders.SALE + "\nhttp://maple-books.example/member?token=abc123")
    calm = test_senders.fetch(trusted, email)
    _fits(calm, warned=False)
    monkeypatch.setitem(CALM, "risk_score", 30)
    test_senders.fetch(trusted, email)
    assert _fits(_open(trusted, monkeypatch, calm, 0, {})) == ai.EARLIER


def test_a_sender_you_trust_or_block(site, monkeypatch):
    """Small signs don't count for a trusted sender with proof, so nothing may say they did."""
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "testserver")
    monkeypatch.setattr(app_module, "_sender_changes", {})
    for name in ("trusted", "blocked"):
        client = test_senders.person(name)
        _fits(test_senders.fetch(client))
        assert test_senders.mark(client, name).status_code == 200
        _fits(test_senders.fetch(client, test_senders.gmail() + "\n"), warned=name == "blocked")


# In a language our word checks don't cover. The AI read it, so nothing failed.
FINNISH = "Hei, pakettisi on saapunut ja odottaa sinua. Voit katsoa aukioloajat ja noutopaikan osoitteesta: "
PARCELS = ("From: a@shop.example\nSubject: Hi\n\nYour parcels: https://parcel-help.example/confirm?token=abc123 "
           "https://parcel-desk.example/confirm?token=abc456")
# A page that adds 15 points, and one that is a warning by itself.
ODD = {"threat_level": "suspicious", "threat_signals": ["asks for a password"], "has_password_field": True}
BAD_PAGE = {**ODD, "threat_level": "malicious"}


def _open(site, monkeypatch, result, link, page):
    """The result after the person opens one of its links by hand."""
    async def visit(url, *args, **kwargs):
        host = url.split("/")[2]
        return {**sandbox._blank_result(), "url": url, "final_url": url, "landed_on": host,
                "status": 200, "text_length": 50, "title": "Parcel", **page}
    monkeypatch.setattr(app_module, "_open_asked_link", visit)
    reply = site.post("/api/open-link", json={"ticket": result["open_links"]["ticket"], "link": link})
    assert reply.status_code == 200, reply.text
    return {**result, **reply.json()["case"], "open_links": reply.json()["open_links"]}


@pytest.fixture
def by_hand(site, monkeypatch):
    """The scan's own browser works, and leaves personal links for the person to open."""
    @contextlib.asynccontextmanager
    async def browser():
        yield None

    async def detonate(url, **_):
        host = url.split("/")[2]
        return sandbox.skipped_result(url, host, "skipped") if sandbox.is_sensitive_link(url) else {
            **sandbox._blank_result(), "url": url, "final_url": url, "landed_on": host, "status": 200, "text_length": 50}
    monkeypatch.setattr(sandbox, "browser_session", browser)
    monkeypatch.setattr(sandbox, "detonate_bounded", detonate)
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: True)
    monkeypatch.setattr(app_module, "_OPEN_CLAIMS", open_link.Claims())
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", None)
    return site


def test_the_note_and_the_words_stay_after_a_page(by_hand, monkeypatch):
    """The result was already as serious as it gets, and the AI's own score still warns."""
    monkeypatch.setitem(CALM, "summary", CALM_UNDER_A_WARNING)
    monkeypatch.setitem(CALM, "risk_score", 80)
    first = _scan(by_hand, PARCELS)
    assert first["outcome"]["key"] == outcome.LIKELY_SCAM
    assert _fits(first) == f"{ai.NOTE} {CALM_UNDER_A_WARNING}"
    assert _fits(_open(by_hand, monkeypatch, first, 0, BAD_PAGE)) == f"{ai.NOTE} {CALM_UNDER_A_WARNING}"


@pytest.mark.parametrize("words", [f"{ai.EARLIER} The account changed. Do not pay.",
                                   f"\u2014\n{ai.EARLIER} The account changed. Do not pay.",
                                   f"\u00a0{ai.more_careful()} The account changed. Do not pay."])
def test_a_page_opened_later_keeps_an_ai_s_words_that_start_like_ours(by_hand, monkeypatch, words):
    """Words of ours are worked out again after a page; an AI's never are, so a warning in
    them stays, also when they begin like ours."""
    monkeypatch.setitem(CALM, "summary", words)
    first = _scan(by_hand, PARCELS)
    said = first["ai_opinion"]["summary"]
    assert first["outcome"]["key"] == outcome.NOTHING_FOUND and said.endswith("Do not pay.")
    later = _open(by_hand, monkeypatch, first, 0, {})
    assert later["outcome"]["key"] == outcome.NOTHING_FOUND
    assert later["ai_opinion"]["summary"] == said and said in later["report_markdown"]


def test_a_link_opened_later_that_turns_out_bad(by_hand, monkeypatch):
    first = _scan(by_hand, PARCELS)
    _fits(first, warned=False)
    said = _fits(_open(by_hand, monkeypatch, first, 0, BAD_PAGE))
    assert said.startswith("The other checks") and "What counted most: Landing page is a credential trap." in said


@pytest.mark.parametrize("raw", [PARCELS, PARCELS.replace("Your parcels: ", FINNISH)])
@pytest.mark.parametrize("earlier, score, warned", [(0, 15, False), (4, 19, False), (5, 20, True), (15, 30, True)])
def test_a_link_opened_later_that_is_only_a_little_odd(by_hand, monkeypatch, earlier, score, warned, raw):
    """15 points from the page are a warning only together with what the AI thought before."""
    monkeypatch.setitem(CALM, "risk_score", earlier)
    first = _scan(by_hand, raw)
    assert (raw == PARCELS) != ("Language not covered" in [f["title"] for f in first["findings"]])
    _fits(first, warned=False)
    result = _open(by_hand, monkeypatch, first, 0, ODD)
    assert (sum(f["weight"] for f in result["findings"]), result["score"]) == (15, score)
    assert _fits(result, warned) == (ai.LATER_PAGE if warned else CALM["summary"])


@pytest.mark.parametrize("before, now, result_is, score", [(20, 15, "cant_confirm", 30), (45, 35, "likely_scam", 50)])
def test_a_page_that_takes_over_from_an_earlier_check(by_hand, monkeypatch, before, now, result_is, score):
    """The words follow the reason: a clean page changes nothing, an odd one is enough with what this AI thought."""
    monkeypatch.setitem(CALM, "risk_score", before)
    _scan(by_hand, PARCELS)
    monkeypatch.setitem(CALM, "risk_score", now)
    result = _scan(by_hand, PARCELS)
    for page, points, words in (({}, before, ai.EARLIER), (ODD, score, ai.LATER_PAGE)):
        assert _fits(result) == ai.EARLIER
        result = _open(by_hand, monkeypatch, result, 0 if page == {} else 1, page)
        assert (result["outcome"]["key"], result["score"]) == (result_is, points)
        assert _fits(result) == words


def test_a_second_odd_page_is_enough_without_the_ai(by_hand, monkeypatch):
    monkeypatch.setitem(CALM, "risk_score", 5)
    one = _open(by_hand, monkeypatch, _scan(by_hand, PARCELS), 0, ODD)
    assert _fits(one) == ai.LATER_PAGE
    two = _open(by_hand, monkeypatch, one, 1, ODD)
    assert two["outcome"]["key"] == one["outcome"]["key"]
    assert _fits(two).startswith("The other checks")


# ------------------------------------------------ a deeper investigation

def _trace(url, final=OTHER_SITE, kind="script"):
    return {"start_url": url, "final_url": final, "redirects": 1, "stopped": "landed", "error": "",
            "hops": [{"url": url, "status": 200, "kind": kind}, {"url": final, "status": 200, "kind": ""}],
            "cross_domain": True}


def _investigate(site, monkeypatch, days, *calls, trace=_trace, page=None, raw=PARCEL, earlier=0,
                 scan=_scan, extension=False):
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
    first = scan(site, raw)
    monkeypatch.setitem(CALM, "risk_score", 0)
    sent = {}

    async def send(kind, data=None, **more):
        sent[kind] = data or more
        return True
    asyncio.run(app_module._investigate(first, site.user, None, extension, send))
    return first, sent["investigation_complete"]


TRACE = ("trace_redirects", {"url": "link-1"})
AGE = ("domain_age", {"domain": "harbour-lane.example"})
CAFE = ("domain_age", {"domain": "maplecafe.example"})


def test_what_the_investigation_found_counts(site, monkeypatch):
    first, result = _investigate(site, monkeypatch, 2, TRACE, AGE)
    assert first["outcome"]["key"] == "nothing_found"
    assert result["outcome"]["key"] == "cant_confirm"
    assert "Newly registered domain" in [f["title"] for f in result["findings"]]
    assert "genuine" not in result["summary"] and result["actions"] == []


VISIT = ("open_in_sandbox", {"url": "link-1"})


@pytest.mark.parametrize("raw", [PARCEL, PARCEL.replace("Your parcel is ready: ", FINNISH)])
@pytest.mark.parametrize("earlier, score", [(0, 0), (4, 0), (5, 20), (15, 20), (35, 20)])
def test_a_page_is_not_enough_without_an_earlier_review(site, monkeypatch, earlier, score, raw):
    """A page worth 15 points, which isn't a warning in a scan with the same AI answer."""
    page = {**ODD, "landed_on": "harbour-lane.example"}
    _, result = _investigate(site, monkeypatch, 4000, VISIT, page=page, earlier=earlier, raw=raw)
    assert (sum(f["weight"] for f in result["findings"]), result["score"]) == (15, score)
    assert _fits(result, warned=score > 0) == (ai.EARLIER if score else CALM["summary"])


@pytest.mark.parametrize("earlier, result_is", [(0, "cant_confirm"), (15, "cant_confirm"), (60, "cant_confirm"),
                                               (100, "likely_scam")])
def test_a_bad_page_gets_the_credit_for_what_it_shows(site, monkeypatch, earlier, result_is):
    """30 points are "Be careful" by themselves, but not "Likely scam"."""
    page = {**BAD_PAGE, "landed_on": "harbour-lane.example"}
    _, result = _investigate(site, monkeypatch, 4000, VISIT, page=page, earlier=earlier)
    assert result["outcome"]["key"] == result_is
    said = _fits(result)
    assert said == ai.EARLIER if result_is == "likely_scam" else said.startswith("The other checks")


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
    _, result = _investigate(site, monkeypatch, 90, CAFE, raw=LUNCH, earlier=earlier)
    assert "Recently registered domain" in [f["title"] for f in result["findings"]]
    assert (result["outcome"]["key"], result["score"]) == ("nothing_found", 0)
    assert result["summary"] == CALM["summary"] and result["actions"] == CALM["actions"]


SIGNS = [Finding(WARN, "One", "", 10, "url"), Finding(WARN, "Two", "", 15, "url"),
         Finding(BAD, "Three", "", 25, "reputation")]


@pytest.mark.parametrize("known", [[], [SIGNS[0]], [SIGNS[1]], [SIGNS[2]], SIGNS[:2]])
@pytest.mark.parametrize("found", [[], [SIGNS[0]], [SIGNS[1]], [SIGNS[2]], SIGNS])
@pytest.mark.parametrize("earlier", [None, 0, 15, 30, 60])
def test_an_investigation_counts_like_a_scan(known, found, earlier):
    """As if the scan had found it all itself, whatever an earlier AI made of it."""
    own = sum(f.weight for f in known)
    score = own if earlier is None else earlier
    case = SimpleNamespace(score=score, findings=list(known), confidence="", verdict=outcome.verdict_for(score),
                           rules_verdict="" if earlier is None else outcome.verdict_for(own))
    open_link.count_findings(case, list(found))
    total = sum(f.weight for f in case.findings)
    assert (case.rules_verdict or case.verdict) == outcome.verdict_for(total)
    assert case.score == (max(score, total) if total > own else score)


SITES = ("maplecafe.example", "harbour-bistro.example")


@pytest.mark.parametrize("sites", [SITES[:1], SITES, ("maplecafe.example", "maplecafe.test")])
@pytest.mark.parametrize("days", [0, 5, 30, 31, 90, 180, 181, None])
def test_new_websites_count_the_same_in_a_scan_and_an_investigation(monkeypatch, sites, days):
    """30 days or newer is worth a warning by itself in both, and two unrelated sites are two signs."""
    raw = "From: Lee <lee@place.example>\nSubject: Lunch\n\nMenus: " + " ".join(f"https://{s}/menu" for s in sites)
    monkeypatch.setattr(reputation, "domain_age_days", lambda domain: days if domain in sites else None)
    monkeypatch.setattr(redirects, "trace_url", lambda url, kind="email": None)
    scanned = scanner.scan(raw)
    later = scanner.scan(raw, offline=True)
    before, found = later.score, []
    for site in sites * 2:
        asyncio.run(agent.run_tool("domain_age", {"domain": site}, list(sites), None, found))
    agent._count_twins_once(later.to_dict(), found)
    open_link.count_findings(later, found)
    assert later.score == scanned.score
    if days == 5 and sites == SITES[:1]:
        assert (before, later.score) == (0, 25)


@pytest.mark.parametrize("days", [5, 30, 31, 90, 180, 181])
@pytest.mark.parametrize("unfinished", [False, True])
def test_an_investigation_never_warns_more_than_a_scan_that_knew_the_same(site, monkeypatch, days, unfinished):
    """The same lunch invitation, with the cafe's website looked up in the scan or in the investigation."""
    def looks_up(*known):
        def checks(*args, activity=None, **kwargs):
            activity.append(outcome.activity(outcome.REDIRECTS, 1, 0 if unfinished else 1))
            return [f for f in known if f]
        monkeypatch.setattr(scanner, "reputation_findings", checks)
    monkeypatch.setattr(app_module, "_DEEP_DAILY_LIMIT", 10)
    looks_up(reputation.age_finding("maplecafe.example", days))
    knew = _scan(site, LUNCH + "knew")
    looks_up()
    for earlier in (0, 15, 30):
        _, result = _investigate(site, monkeypatch, days, CAFE, raw=LUNCH + str(earlier), earlier=earlier)
        assert result["score"] <= knew["score"]
        assert knew["outcome"]["key"] not in outcome.milder_than(result["outcome"]["key"])
    assert (knew["score"] >= 20) == (days <= 30 or unfinished and days <= 180)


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


@pytest.mark.parametrize("reviews", [
    [["maplecafe.test"], ["maplecafe.invalid"]],
    [["maplecafe.test", "harbour-lane.example"], ["maplecafe.invalid", "maplecafe.test"], ["maplecafe.invalid"]],
    [["maplecafe.example"], ["maplecafe.test"], ["maplecafe.invalid", "harbour-lane.example"]],
])
def test_one_name_stays_one_sign_over_several_investigations(reviews):
    """The scan knew one address was 90 days old (10 points), the others are 5 days old (25)."""
    def aged(site):
        return reputation.age_finding(site, 90 if site == "maplecafe.example" else 5)
    first = [aged("maplecafe.example")]
    case = SimpleNamespace(score=10, findings=first, confidence="", verdict=outcome.verdict_for(10), rules_verdict="")
    for sites in reviews:
        found = [aged(site) for site in sites]
        agent._count_twins_once({"findings": [vars(f) for f in case.findings]}, found)
        open_link.count_findings(case, found)
    maple = sum(f.weight for f in case.findings if f.detail.startswith("maplecafe."))
    others = 25 * any("harbour-lane.example" in sites for sites in reviews)
    assert (maple, case.score) == (25, 25 + others)


def test_a_known_name_never_hides_another_new_site():
    seen = {"findings": [vars(reputation.age_finding("maplecafe.example", 5))]}
    found = [reputation.age_finding(site, 90) for site in ("maplecafe.test", "harbour-lane.example")]
    agent._count_twins_once(seen, found)
    assert [f.detail.split()[0] for f in found] == ["harbour-lane.example"]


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

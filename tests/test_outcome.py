"""The three results, the check list and what left the device
(threadline/outcome.py), and the plain punctuation for AI text."""

import os
import tempfile
from itertools import count

os.environ.setdefault("THREADLINE_DB", os.path.join(tempfile.mkdtemp(), "test.db"))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import app as app_module  # noqa: E402
from threadline import db, ocr, outcome, playbooks, reputation, sandbox  # noqa: E402
from threadline.models import Finding  # noqa: E402
from threadline.privacy import is_sensitive_link  # noqa: E402
from threadline.scanner import scan  # noqa: E402
from threadline.sms import scan_sms  # noqa: E402
from threadline.wording import plain_opinion, without_em_dashes  # noqa: E402

db.init_db()
_users = count()
CLEAN_TEXT = "Your weekly team meeting notes are ready to read."
EM = "\u2014"


def _client():
    n = next(_users)
    user = db.upsert_google_user(f"outcome{n}@example.com", "Tester", f"out-sub-{n}")
    c = TestClient(app_module.app)
    c.cookies.set("__session", db.create_session(user["id"]))
    return c, user


def _run(**kw):
    kw.setdefault("is_private_link", is_sensitive_link)
    return outcome.Run(**kw)


def _by_name(checks):
    return {c["name"]: c for c in checks}


def _sent_to(result):
    return {e["to"]: e["what"] for e in result["left_device"]}


def _ai(score, **extra):
    def analyze(case, **_):
        return {"risk_score": score, "confidence": "HIGH", "summary": "stub",
                "actions": [], **extra}
    return analyze


@pytest.fixture
def ai_on(monkeypatch):
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(app_module.ai, "analyze_case", _ai(2))
    return monkeypatch


# ----------------------------------------------------------------- mapping

AI_READ_IT = [{"name": "AI review", "status": outcome.DONE, "detail": ""}]


@pytest.mark.parametrize("verdict, key, label", [
    ("MALICIOUS", "likely_scam", "Likely scam"),
    ("SUSPICIOUS", "cant_confirm", "Be careful"),
    ("LIKELY CLEAN", "nothing_found", "Nothing found"),
])
def test_three_results(verdict, key, label):
    assert outcome.decide(verdict, "", AI_READ_IT) == key
    assert outcome.describe(key, AI_READ_IT)["label"] == label


@pytest.mark.parametrize("odd", ["", None, "CLEAN?"])
def test_an_unknown_verdict_is_never_nothing_found(odd):
    assert outcome.decide(odd) == outcome.CANT_CONFIRM


@pytest.mark.parametrize("rules", ["SUSPICIOUS", "MALICIOUS"])
def test_ai_lowering_a_flagged_message_is_cant_confirm(rules):
    assert outcome.decide("LIKELY CLEAN", rules, AI_READ_IT) == outcome.CANT_CONFIRM
    assert outcome.decide("LIKELY CLEAN", "LIKELY CLEAN", AI_READ_IT) == outcome.NOTHING_FOUND


@pytest.mark.parametrize("checks", [
    [], [{"name": "AI review", "status": outcome.SKIPPED, "detail": ""}],
    [{"name": "AI review", "status": outcome.FAILED, "detail": ""}],
    [{"name": "Wording", "status": outcome.DONE, "detail": ""}]])
def test_without_an_ai_review_a_low_score_is_nothing_found_by_our_checks(checks):
    # The owner's rule since 1.9.1: the result follows the score, never
    # "we don't know". The label says only our checks looked.
    assert outcome.decide("LIKELY CLEAN", "LIKELY CLEAN", checks) == outcome.NOTHING_FOUND
    assert outcome.describe(outcome.NOTHING_FOUND, checks)["label"] == outcome.CHECKS_ONLY
    # A deeper investigation is an AI reading the message too.
    deeper = [c for c in checks if c["status"] != outcome.FAILED] + [
        {"name": "Deeper investigation", "status": outcome.DONE, "detail": ""}]
    assert outcome.decide("LIKELY CLEAN", "LIKELY CLEAN", deeper) == outcome.NOTHING_FOUND
    assert outcome.describe(outcome.NOTHING_FOUND, deeper)["label"] == "Nothing found"


@pytest.mark.parametrize("ending", [
    outcome.AI_LIMIT, outcome.AI_BASIC, outcome.AI_OFFLINE, outcome.AI_NOT_NEEDED, outcome.AI_OFF])
def test_a_clean_scan_without_ai_says_why_it_is_not_an_all_clear(ending):
    case = scan_sms(CLEAN_TEXT, offline=True)
    shown = outcome.present(case, _run(ai=ending))["outcome"]
    assert shown["key"] == "nothing_found"
    assert shown["label"] == "Nothing found by our checks"
    assert "The AI review didn't run on this one" in shown["advice"]
    assert "not a guarantee" in shown["advice"]


def test_a_failed_check_says_so_and_a_skipped_one_is_listed():
    failed = AI_READ_IT + [{"name": "Opening the links", "status": outcome.FAILED, "detail": ""}]
    skipped = AI_READ_IT + [{"name": "Opening the links", "status": outcome.SKIPPED, "detail": ""}]
    assert outcome.decide("LIKELY CLEAN", "", failed) == outcome.NOTHING_FOUND
    shown = outcome.describe(outcome.NOTHING_FOUND, failed)
    assert shown["label"] == outcome.CHECKS_ONLY
    assert shown["advice"].startswith("We couldn't finish every check.")
    assert outcome.decide("LIKELY CLEAN", "", skipped) == outcome.NOTHING_FOUND
    # A failed check never softens a warning.
    assert outcome.decide("MALICIOUS", "", failed) == outcome.LIKELY_SCAM


@pytest.mark.parametrize("status", [outcome.DONE, outcome.SKIPPED])
def test_nothing_found_always_says_it_is_no_guarantee(status):
    checks = AI_READ_IT + [{"name": "Opening the links", "status": status, "detail": ""}]
    advice = outcome.describe(outcome.NOTHING_FOUND, checks)["advice"]
    assert "not a guarantee" in advice
    assert ("skipped" in advice) == (status == outcome.SKIPPED)


# -------------------------------------------------------------- through the API

def test_ai_lowering_a_flagged_message_over_the_api(ai_on):
    # The rules score this above the warning line, and the AI calls it clean.
    raw = ("Final notice: your account is suspended. Confirm your password and "
           "credit card within 24 hours.")
    rules = scan_sms(raw, offline=True)
    assert rules.verdict == "SUSPICIOUS"
    c, _ = _client()
    case = c.post("/api/scan", json={"raw": raw, "kind": "sms"}).json()
    assert case["verdict"] == "LIKELY CLEAN"
    assert case["rules_verdict"] == "SUSPICIOUS"
    assert case["outcome"]["key"] == "cant_confirm"
    # Older extensions show verdict_label, so it has to be honest too.
    assert case["verdict_label"] == "Be careful"
    assert "Be careful" in case["report_markdown"]
    assert "Nothing found" not in case["report_markdown"]
    # And so does the history, which outlives this result.
    row = c.get("/api/history").json()["scans"][0]
    assert (row["outcome"], row["verdict_label"]) == ("cant_confirm", "Be careful")
    assert c.get("/api/my/stats").json()["cant_confirm"] == 1


def test_the_ai_line_says_what_the_ai_thought_not_the_final_result(ai_on):
    # The floor keeps this above the warning line although the AI shrugged.
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    c, _ = _client()
    case = c.post("/api/scan", json={"raw": raw}).json()
    assert case["outcome"]["key"] == "likely_scam"
    assert _by_name(case["checks"])["AI review"]["status"] == "done"
    ai_on.setattr(app_module.ai, "analyze_case", _ai(95))
    case = c.post("/api/scan", json={"raw": raw}).json()
    assert _by_name(case["checks"])["AI review"]["status"] == "hit"


def test_an_ai_failure_is_tried_twice_and_says_so_but_still_went_to_the_ai(ai_on):
    tries = []

    def broken(case, **_):
        tries.append(1)
        raise ValueError("no answer")
    ai_on.setattr(app_module.ai, "analyze_case", broken)
    c, _ = _client()
    case = c.post("/api/scan", json={"raw": CLEAN_TEXT, "kind": "sms"}).json()
    assert len(tries) == 2      # one retry on the server's key, then give up
    assert case["verdict"] == "LIKELY CLEAN"
    assert case["outcome"]["key"] == "nothing_found"
    assert case["verdict_label"] == case["outcome"]["label"] == "Nothing found by our checks"
    assert _by_name(case["checks"])["AI review"]["status"] == "failed"
    assert "Our AI provider" in _sent_to(case)


def test_a_finished_clean_scan_is_nothing_found(ai_on):
    c, _ = _client()
    case = c.post("/api/scan", json={"raw": CLEAN_TEXT, "kind": "sms"}).json()
    assert case["outcome"]["key"] == "nothing_found"
    assert "not a guarantee" in case["outcome"]["advice"]
    review = _by_name(case["checks"])["AI review"]
    assert review["status"] == "done" and "no clear warning signs" in review["detail"]
    sent = _sent_to(case)
    assert "history" in sent["CatPhish's server"]
    assert "Our AI provider" in sent and "The linked websites" not in sent


def test_small_signs_carry_no_warning_mark_under_nothing_found():
    case = scan_sms("Please reply today. " + CLEAN_TEXT, offline=True)
    case.findings = [Finding("warn", "Urgency and pressure language", "x", weight=8,
                             category="content")]
    case.score, case.verdict, case.rules_verdict = 8, "LIKELY CLEAN", "LIKELY CLEAN"
    quiet = outcome.present(case, _run(ai=outcome.AI_DONE, ai_name="Claude"))
    assert quiet["outcome"]["key"] == "nothing_found"
    assert outcome.HIT not in [c["status"] for c in quiet["checks"]]
    assert "Urgency and pressure language" in _by_name(quiet["checks"])["Wording"]["detail"]

    case.verdict = "SUSPICIOUS"     # the same sign under a warning keeps its mark
    loud = outcome.present(case, _run(ai=outcome.AI_DONE, ai_name="Claude"))
    assert _by_name(loud["checks"])["Wording"]["status"] == outcome.HIT


def test_an_offline_scan_says_nothing_else_left(ai_on):
    c, _ = _client()
    case = c.post("/api/scan", json={"raw": CLEAN_TEXT + " https://example.com/a",
                                     "kind": "sms", "offline": True}).json()
    assert set(_sent_to(case)) == {"CatPhish's server", "AI"}
    checks = _by_name(case["checks"])
    for name in ("AI review", "Opening the links", "Scam and abuse lists"):
        assert checks[name]["status"] == "skipped"
        assert "turned off" in checks[name]["detail"]


def test_over_the_limit_lists_what_was_skipped(ai_on):
    c, user = _client()
    for _ in range(app_module._AI_DAILY_LIMIT):
        db.reserve_paid_use(user["id"], "scan", 99, 10_000)
    case = c.post("/api/scan", json={"raw": CLEAN_TEXT, "kind": "sms"}).json()
    assert case["ai_status"] == "limit_reached"
    assert _by_name(case["checks"])["AI review"]["detail"] == "You've used today's AI scans."
    assert _sent_to(case)["AI"] == "Nothing went to an AI."
    assert case["outcome"]["key"] == "nothing_found"
    assert "The AI review didn't run on this one" in case["outcome"]["advice"]


def test_an_own_key_is_named_as_your_key_never_its_model(ai_on):
    c, _ = _client()
    key = "sk-or-v1-" + "a" * 64
    case = c.post("/api/scan", json={"raw": CLEAN_TEXT, "kind": "sms"},
                  headers={"X-Anthropic-Key": key}).json()
    label = app_module.userkey.MODELS[app_module.userkey.DEFAULT_MODEL]
    assert "Your AI key" in _sent_to(case)
    assert label not in str(case) and "OpenRouter" not in str(case)
    assert key not in str(case)


def test_a_retry_settles_the_result_and_keeps_the_rules_flag(ai_on):
    def broken(case, **_):
        raise ValueError("no answer")
    ai_on.setattr(app_module.ai, "analyze_case", broken)
    c, user = _client()
    case = c.post("/api/scan", json={"raw": CLEAN_TEXT, "kind": "sms"}).json()
    ai_on.setattr(app_module.ai, "analyze_case", _ai(2))
    again = c.post("/api/explain", json={"case": case["case_ticket"]}).json()
    assert again["outcome"]["key"] == "nothing_found"
    assert c.get("/api/history").json()["scans"][0]["outcome"] == "nothing_found"
    # A flagged message stays "Can't confirm" however often it is retried.
    flagged = app_module._case_ticket(user["id"], {**case, "rules_verdict": "SUSPICIOUS"})
    assert c.post("/api/explain", json={"case": flagged}).json()["outcome"]["key"] == "cant_confirm"


def test_a_client_cannot_write_its_own_lines_into_a_result(ai_on):
    c, user = _client()
    case = c.post("/api/scan", json={"raw": CLEAN_TEXT, "kind": "sms"}).json()
    case["ai_sent_to"] = ["<b>Evil</b>"]
    case["activity"] = [{"what": "evil", "count": 1, "answered": 1},
                        {"what": "virustotal", "count": "9", "answered": 1}, "x"]
    without = {k: v for k, v in case.items() if k != "case_ticket"}
    assert c.post("/api/explain", json={"case": without}).status_code == 403
    # Around our signed copy they aren't read, and not even one with them inside shows them.
    for sent in (case, app_module._case_ticket(user["id"], case)):
        again = c.post("/api/explain", json={"case": sent}).json()
        assert again["outcome"] and "Evil" not in str(again) and "VirusTotal" not in str(again["left_device"])


# -------------------------------------------------------------------- links

LINK = "https://example.com/offer"


def _sms(*links):
    return scan_sms("See " + " ".join(links or (LINK,)), sender="12345", offline=True)


def _opening(case, results, **kw):
    case.findings = [f for f in case.findings if f.title != "Reputation checks skipped"]
    return _by_name(outcome.check_list(case, _run(sandbox=results, **kw)))["Opening the links"]


def _result(url=LINK, **kw):
    return {"url": url, "error": "", "bot_blocked": False, **kw}


@pytest.mark.parametrize("bad", [{"error": "timeout"}, {"error": "skipped"},
                                 {"error": "unavailable"}, {"bot_blocked": True}])
def test_a_link_nobody_could_see_is_a_failed_check(bad):
    case = _sms()
    assert _opening(case, [_result(**bad)])["status"] == "failed"
    run = _run(sandbox=[_result(**bad)], ai=outcome.AI_DONE)
    shown = outcome.present(case, run)["outcome"]
    assert (shown["key"], shown["label"]) == ("nothing_found", outcome.CHECKS_ONLY)
    assert shown["advice"].startswith("We couldn't finish every check.")


def test_some_links_opened_gives_the_real_numbers():
    two = _sms(LINK, "https://example.org/b")
    check = _opening(two, [_result(), _result("https://example.org/b", error="timeout")])
    assert check["status"] == "done" and "1 of 2 links" in check["detail"]


def test_an_odd_looking_link_we_could_not_open_is_a_failure():
    case = _sms(LINK, "https://example.org/b")
    case.urls[1].flags.append("looks odd")
    check = _opening(case, [_result(), _result("https://example.org/b", error="timeout")])
    assert check["status"] == "failed"


def test_private_links_are_skipped_on_purpose():
    link = "https://example.com/unsubscribe/me"
    check = _opening(_sms(link), [_result(link, error="skipped")])
    assert check["status"] == "skipped" and "personal" in check["detail"]


def test_a_warning_from_one_page_does_not_hide_a_failure():
    case = _sms()
    case.findings.append(Finding("warn", "Page hidden", "", category="sandbox"))
    check = _opening(case, [_result(bot_blocked=True)])
    assert check["status"] == "failed" and "Page hidden" in check["detail"]


def test_linked_websites_are_listed_only_when_contacted():
    case = _sms()
    for error, contacted in (("", True), ("timeout", True), ("skipped", False),
                             ("unavailable", False)):
        shown = outcome.present(case, _run(sandbox=[_result(error=error)]))
        assert ("The linked websites" in _sent_to(shown)) is contacted, error
    shown = outcome.present(case, _run(sandbox=[_result(via_proxy=True)]))
    assert "proxy" in _sent_to(shown)["The linked websites"]


@pytest.mark.parametrize("followed, status, key", [
    (2, "done", "Nothing found"), (1, "failed", outcome.CHECKS_ONLY), (0, "failed", outcome.CHECKS_ONLY)])
def test_one_link_we_could_not_follow_is_never_an_all_clear(followed, status, key):
    # On a server with no browser, following the links is all we do with them.
    case = _sms(LINK, "https://example.org/b")
    case.activity.append(outcome.activity(outcome.REDIRECTS, 2, followed))
    check = _opening(case, [])
    assert check["status"] == status
    assert ("1 of 2 links" in check["detail"]) is (followed == 1)
    assert outcome.present(case, _run(ai=outcome.AI_DONE))["outcome"]["label"] == key


# ------------------------------------------------------------------ lookups

def _lookups(monkeypatch, vt):
    monkeypatch.setenv("VT_API_KEY", "k")
    for name in ("ABUSEIPDB_API_KEY", "URLHAUS_API_KEY", "HYBRID_ANALYSIS_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(reputation, "_age_finding", lambda d: None)
    monkeypatch.setattr(reputation.redirects, "is_enabled", lambda: False)
    monkeypatch.setattr(reputation, "_virustotal_domain", vt)
    return scan_sms("See " + LINK, sender="12345")


def test_lookups_are_recorded_as_they_happened(monkeypatch):
    case = _lookups(monkeypatch, lambda d, k: None)
    assert {"what": "virustotal", "count": 1, "answered": 1} in case.activity
    shown = outcome.present(case, _run())
    assert _sent_to(shown)["VirusTotal"] == "1 website name from the links."
    assert "URLhaus" not in _sent_to(shown)
    assert _by_name(shown["checks"])["Scam and abuse lists"]["detail"] == "Nothing bad on VirusTotal."


def test_a_lookup_with_no_answer_failed_but_the_name_was_still_sent(monkeypatch):
    case = _lookups(monkeypatch, lambda d, k: reputation.lookup_failed("VirusTotal", 429))
    shown = outcome.present(case, _run(sandbox=[_result()], ai=outcome.AI_DONE))
    assert _by_name(shown["checks"])["Scam and abuse lists"]["status"] == "failed"
    assert shown["outcome"]["label"] == outcome.CHECKS_ONLY
    assert "VirusTotal" in _sent_to(shown)


# ----------------------------------------------------------------- pictures

def test_a_picture_nobody_could_read_is_cant_confirm(monkeypatch):
    from tests.test_ocr import _email_with_image
    monkeypatch.setattr(ocr, "is_available", lambda: True)
    raw = _email_with_image(b"\x89PNG not really a picture")
    case = scan(raw, offline=True)
    assert _by_name(outcome.check_list(case))["Text in pictures"]["status"] == "failed"
    monkeypatch.setattr(ocr, "try_text", lambda data: "")
    case = scan(raw, offline=True)
    assert _by_name(outcome.check_list(case))["Text in pictures"]["status"] == "done"


def test_a_picture_that_ran_out_of_time_is_not_a_plain_all_clear(monkeypatch):
    import pytesseract
    from tests.test_ocr import _email_with_image, _phish_png
    limits = []

    def out_of_time(img, timeout=0, **kwargs):
        limits.append(timeout)
        raise RuntimeError("Tesseract process timeout")

    monkeypatch.setattr(ocr, "is_available", lambda: True)
    monkeypatch.setattr(pytesseract, "image_to_string", out_of_time)
    case = scan(_email_with_image(_phish_png()), offline=True)
    assert limits == [10]
    shown = outcome.present(case, _run(ai=outcome.AI_DONE))
    assert _by_name(shown["checks"])["Text in pictures"]["status"] == "failed"
    assert shown["outcome"]["label"] == outcome.CHECKS_ONLY


def test_a_screenshot_without_a_link_says_a_button_can_hide_one():
    case = scan_sms("Your mailbox password expires today. Keep my password", offline=True)
    shown = outcome.present(case, _run(ai=outcome.AI_DONE, screenshot=True))
    assert "A button" in _by_name(shown["checks"])["Links"]["detail"]
    shown = outcome.present(case, _run(ai=outcome.AI_DONE))
    assert _by_name(shown["checks"])["Links"]["detail"] == "None in this message."


# ------------------------------------------------------------ investigation

def test_an_investigation_adds_its_own_check_and_visits():
    case = _sms()
    steps = [{"tool": "open_in_sandbox", "outcome": "loaded example.com", "failed": False},
             {"tool": "domain_age", "outcome": "refused: no", "failed": True}]
    shown = outcome.present(case, _run(ai=outcome.AI_DONE, links_allowed=False, deep_steps=steps))
    check = _by_name(shown["checks"])["Deeper investigation"]
    assert "2 more steps" in check["detail"] and "Not all" in check["detail"]
    sent = _sent_to(shown)
    assert "The linked websites" in sent and "Our AI provider" in sent
    assert "The public website register (rdap.org)" not in sent


def test_skipped_result_reasons_still_match():
    # outcome._visited relies on these two words meaning "never opened".
    for reason in ("skipped", "unavailable"):
        assert not outcome._visited(sandbox.skipped_result(LINK, "example.com", reason))


# ----------------------------------------------------------------- feedback

def _rate(c, **body):
    return c.post("/api/feedback", json={"case_id": "ABCDEF1234", "verdict": "LIKELY CLEAN",
                                         "kind": "sms", **body})


def _last_feedback():
    with db._connect() as conn:
        return dict(conn.execute("SELECT * FROM feedback ORDER BY id DESC LIMIT 1").fetchone())


def test_not_sure_is_recorded_and_confirms_nothing():
    c, _ = _client()
    assert _rate(c, rating="unsure", correct_label="phish").status_code == 200
    row = _last_feedback()
    assert (row["rating"], row["confirmed_label"], row["note"]) == ("unsure", "", "")


def test_agreeing_with_cant_confirm_confirms_nothing():
    c, _ = _client()
    assert _rate(c, rating="accurate", outcome="cant_confirm").status_code == 200
    assert _last_feedback()["confirmed_label"] == ""
    assert _rate(c, rating="accurate", outcome="nothing_found").status_code == 200
    assert _last_feedback()["confirmed_label"] == "legit"
    assert _rate(c, rating="accurate", outcome="made up").status_code == 422


# ------------------------------------------------------------- punctuation

@pytest.mark.parametrize("before, after", [
    (f"It asks for money {EM} a classic trick.", "It asks for money, a classic trick."),
    (f"Fake{EM}and urgent.", "Fake, and urgent."),
    (f"Stop. {EM} Call them.", "Stop. Call them."),
    (f"{EM} Call them.", "- Call them."),
    (f"Call them {EM}", "Call them"),
    (f'It says "pay now {EM} or else" {EM} a threat.',
     f'It says "pay now {EM} or else", a threat.'),
    ("No dash, no change.", "No dash, no change."),
])
def test_ai_text_loses_em_dashes_but_quotes_keep_them(before, after):
    assert without_em_dashes(before) == after


def test_plain_opinion_leaves_the_original_alone():
    opinion = {"summary": f"a {EM} b", "actions": [f"c {EM} d"], "risk_score": 1}
    assert plain_opinion(opinion) == {"summary": "a, b", "actions": ["c, d"], "risk_score": 1}
    assert EM in opinion["summary"]


def test_scan_cleans_ai_text_and_never_the_message(ai_on):
    ai_on.setattr(app_module.ai, "analyze_case", lambda case, **_: {
        "risk_score": 2, "confidence": "HIGH", "summary": f"Fine {EM} routine.",
        "actions": [f"Relax {EM} it's ok."]})
    c, _ = _client()
    raw = f"Notes are ready {EM} see you Monday."
    case = c.post("/api/scan", json={"raw": raw, "kind": "sms"}).json()
    assert case["ai_opinion"] == {"summary": "Fine, routine.", "actions": ["Relax, it's ok."]}
    assert case["body_preview"] == raw
    assert "Fine, routine." in case["report_markdown"]


def test_cant_confirm_gets_the_careful_plan():
    shown = playbooks.presentation("LIKELY CLEAN", "bank", outcome.CANT_CONFIRM)
    careful = playbooks.presentation("SUSPICIOUS", "bank")
    assert shown["action_plan"] == careful["action_plan"]



def test_a_failed_check_with_any_other_warning_sign_is_be_careful():
    """Security review of #135: a link we couldn't open, or a picture we ran
    out of time reading, next to a small warning sign is never an all-clear."""
    failed = {"name": "Opening the links", "status": outcome.FAILED, "detail": ""}
    weak = {"name": "Wording", "status": outcome.HIT, "detail": "Urgent."}
    assert outcome.decide("LIKELY CLEAN", "", AI_READ_IT + [failed, weak]) == outcome.CANT_CONFIRM
    assert outcome.decide("LIKELY CLEAN", "", AI_READ_IT + [weak]) == outcome.NOTHING_FOUND
    alone = outcome.describe(outcome.NOTHING_FOUND, AI_READ_IT + [failed])
    assert (alone["label"], alone["tone"]) == (outcome.CHECKS_ONLY, "neutral")


def test_only_a_full_nothing_found_is_green():
    assert outcome.describe(outcome.NOTHING_FOUND, AI_READ_IT)["tone"] == "ok"
    assert outcome.describe(outcome.NOTHING_FOUND, [])["tone"] == "neutral"
    assert outcome.describe(outcome.CANT_CONFIRM, [])["tone"] == "warn"
    assert outcome.describe(outcome.LIKELY_SCAM, [])["tone"] == "bad"


def test_a_refusal_is_asked_once_more(ai_on):
    answers = [ValueError("AI review declined by the model"), _ai(10)({})]

    def review(case, **_):
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer
    ai_on.setattr(app_module.ai, "analyze_case", review)
    c, _ = _client()
    case = c.post("/api/scan", json={"raw": CLEAN_TEXT, "kind": "sms"}).json()
    assert answers == [] and case["outcome"]["label"] == "Nothing found"

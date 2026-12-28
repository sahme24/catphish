"""The score shown with a result always agrees with it: on the scan
result, the downloaded report, an AI retry, case history and lines saved before
this rule. A lower score never comes with a more serious result. A scan result
also never names the company behind its AI or the model a person picked."""

import asyncio
import copy
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_email_stories import ORDINARY, SCAMS

import app as app_module
from threadline import ai, cli, db, inbound, open_link, outcome, scanner, userkey
from threadline.models import case_from_dict
from threadline.privacy import is_sensitive_link
from threadline.scanner import MALICIOUS_AT, SUSPICIOUS_AT, scan
from threadline.sms import scan_sms

from quick_db import no_disk_wait

ROOT = Path(__file__).resolve().parent
RANK = {"nothing_found": 0, "cant_confirm": 1, "likely_scam": 2}

# Two everyday emails, rebuilt from a reported pair with nothing of the
# originals kept.
QUIET = ("From: Riverside Book Club <hello@bookclub.example>\nTo: you@home.example\n"
         "Subject: Next month's book\nContent-Type: text/plain; charset=utf-8\n\n"
         "Hi all, next month we are reading a mystery novel. "
         "See the list at https://bookclub.example/list\n")
FLAGGED = ("From: Account Team <notice@account-help.example>\n"
           "Reply-To: desk@other-mail.example\nTo: you@home.example\n"
           "Subject: Final notice: account suspended\n"
           "Content-Type: text/plain; charset=utf-8\n\n"
           "Your account is suspended. Confirm your password and credit card within "
           "24 hours: https://account-help.example/verify\n")


def _band(score):
    return (score >= SUSPICIOUS_AT) + (score >= MALICIOUS_AT)


def _agrees(result):
    """The score and the result shown with it, checked against each other."""
    key = result["outcome"] if isinstance(result["outcome"], str) else result["outcome"]["key"]
    assert 0 <= result["score"] <= 100
    assert _band(result["score"]) == RANK[key], (result["score"], key)


def _ai(score):
    def analyze(case, **_):
        return {"risk_score": score, "confidence": "HIGH", "summary": "Reviewed.",
                "actions": []}
    return analyze


@pytest.fixture
def site(monkeypatch, tmp_path, request):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "agree.db"))
    no_disk_wait(monkeypatch, request)
    db.init_db()
    monkeypatch.setattr(scanner, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    return monkeypatch


def _client(name="someone"):
    c = TestClient(app_module.app)
    uid = db.upsert_google_user(f"{name}@example.org", "Test", name)["id"]
    c.cookies.set(app_module._COOKIE, db.create_session(uid))
    return c


# ------------------------------------------------------ the reported pair

def test_the_reported_pair_rules_alone():
    assert scan(QUIET, offline=True).verdict == "LIKELY CLEAN"
    assert scan(FLAGGED, offline=True).verdict == "SUSPICIOUS"


def test_a_lower_score_never_gets_a_worse_result(site):
    c = _client()
    site.setattr(app_module.ai, "analyze_case", _ai(7))
    quiet = c.post("/api/scan", json={"raw": QUIET}).json()
    site.setattr(app_module.ai, "analyze_case", _ai(6))
    flagged = c.post("/api/scan", json={"raw": FLAGGED}).json()
    assert quiet["outcome"]["key"] == "nothing_found"
    assert flagged["outcome"]["key"] == "cant_confirm"
    for result in (quiet, flagged):
        _agrees(result)
        assert f"**Risk score:** {result['score']}/100" in result["report_markdown"]
    assert flagged["score"] > quiet["score"]
    # Case history shows the same pair, agreeing.
    rows = {r["case_id"]: r for r in c.get("/api/history").json()["scans"]}
    for result in (quiet, flagged):
        row = rows[result["case_id"]]
        assert (row["score"], row["outcome"]) == (result["score"], result["outcome"]["key"])
        _agrees(row)


def test_an_ai_retry_agrees_too(site):
    c = _client()

    def broken(case, **_):
        raise ValueError("no answer")
    site.setattr(app_module.ai, "analyze_case", broken)
    first = c.post("/api/scan", json={"raw": FLAGGED}).json()
    _agrees(first)
    site.setattr(app_module.ai, "analyze_case", _ai(6))
    retried = c.post("/api/explain", json={"case": first["case_ticket"]}).json()
    assert retried["outcome"]["key"] == "cant_confirm"
    _agrees(retried)
    assert f"**Risk score:** {retried['score']}/100" in retried["report_markdown"]
    row = c.get("/api/history").json()["scans"][0]
    assert (row["score"], row["outcome"]) == (retried["score"], "cant_confirm")


def test_a_line_saved_before_this_rule_is_shown_agreeing(site):
    uid = db.upsert_google_user("old@example.org", "Old", "old")["id"]
    with db._connect() as conn:
        for number, (verdict, score, key) in enumerate((
                ("LIKELY CLEAN", 6, "cant_confirm"), ("LIKELY CLEAN", 7, "nothing_found"),
                ("SUSPICIOUS", 30, "likely_scam"), ("LIKELY CLEAN", 3, ""))):
            conn.execute(
                "INSERT INTO scans (user_id, case_id, verdict, confidence, score, kind,"
                " created_at, outcome) VALUES (?, ?, ?, 'LOW', ?, 'email', ?, ?)",
                (uid, f"OLD{number}", verdict, score, f"2026-12-19T20:0{number}:00+00:00", key))
    rows = {r["case_id"]: r for r in db.user_scans(uid)}
    for row in rows.values():
        _agrees(row)
    assert rows["OLD1"]["score"] < rows["OLD0"]["score"]
    assert (rows["OLD3"]["score"], rows["OLD3"]["outcome"]) == (3, "nothing_found")


# ------------------------------------------------- every message we test on

def _eval_messages():
    rows = [json.loads(line) for line in
            (ROOT / "holdout" / "manifest.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()]
    messages = [(r["channel"], r["text"]) for r in rows]
    messages += [("email", raw) for _, raw in SCAMS.values()]
    messages += [("email", raw) for raw in ORDINARY.values()]
    for name in ("scam_texts.txt", "ordinary_texts.txt"):
        lines = (ROOT / "gate" / name).read_text(encoding="utf-8").splitlines()
        messages += [("sms", t) for t in lines if t and not t.startswith("#")]
    messages += [("email", p.read_bytes()) for p in sorted((ROOT.parent / "samples").glob("*.eml"))]
    return messages


def _shown(case, ai_score=None, ending=outcome.AI_OFF):
    """What the web app sends for this case after the AI step, as it builds it."""
    case = copy.deepcopy(case)
    run = outcome.Run(ai=ending, is_private_link=is_sensitive_link)
    if ai_score is not None:
        given = ai.apply_opinion(case.score, {"risk_score": ai_score, "confidence": "HIGH"},
                                 case.findings)
        case.rules_verdict = case.verdict
        case.score, case.verdict = given["score"], given["verdict"]
        run.ai, run.ai_flagged = outcome.AI_DONE, ai_score >= SUSPICIOUS_AT
    result = case.to_dict()
    result.update(outcome.present(case, run))
    return result


AI_ANSWERS = (0, 6, 7, 19, 20, 44, 45, 100)
NO_ANSWER = (outcome.AI_FAILED, outcome.AI_BUSY, outcome.AI_OFF, outcome.AI_NOT_NEEDED)


def test_every_result_on_every_test_message_agrees_with_its_score():
    messages = _eval_messages()
    assert len(messages) > 150
    wrong = []
    for channel, raw in messages:
        case = scan(raw, offline=True) if channel == "email" else scan_sms(raw, "", offline=True)
        shown = [_shown(case, ending=e) for e in NO_ANSWER]
        shown += [_shown(case, ai_score=s) for s in AI_ANSWERS]
        shown.append(case.to_dict())
        for result in shown:
            if _band(result["score"]) != RANK[result["outcome"]["key"]]:
                wrong.append((result["score"], result["outcome"]["key"]))
    assert wrong == [], f"{len(wrong)} results disagree with their score, e.g. {wrong[:5]}"


def test_a_result_never_moves_its_score_more_than_it_has_to():
    case = scan(FLAGGED, offline=True)
    assert _shown(case, ai_score=6)["score"] == SUSPICIOUS_AT
    assert _shown(case, ai_score=30)["score"] == 30
    assert _shown(scan(QUIET, offline=True), ai_score=7)["score"] == 7


# ------------------------------------------- a result never names the AI company

PROVIDER_WORDS = ("claude", "anthropic", "openrouter",
                  *(label.lower() for label in userkey.MODELS.values()))


def _no_provider(data, where):
    text = json.dumps(data).lower()
    found = [w for w in PROVIDER_WORDS if w in text]
    assert not found, f"{where} names {found}"


@pytest.mark.parametrize("key", ["", "sk-ant-api03-" + "a" * 80, "sk-or-v1-" + "a" * 64])
def test_a_scan_result_never_names_the_ai_company(site, key):
    c = _client("names" + str(len(key)))
    headers = {"X-Anthropic-Key": key} if key else {}
    site.setattr(app_module.ai, "analyze_case", _ai(6))
    result = c.post("/api/scan", json={"raw": FLAGGED}, headers=headers).json()
    assert result["outcome"]["key"] == "cant_confirm"
    _no_provider(result, "the scan result")
    sent = {e["to"] for e in result["left_device"]}
    assert ("Your AI key" if key else "Our AI provider") in sent
    retried = c.post("/api/explain", json={"case": result["case_ticket"]}, headers=headers).json()
    _no_provider(retried, "an AI retry")
    _no_provider(c.get("/api/history").json(), "case history")
    _no_provider(c.get("/api/my/stats").json(), "the dashboard")


# ------------------------------------------- a link that stops at a sign-in page

def _opened(*pages):
    case = scan_sms("Your file is ready: https://files.example/s/abc", "", offline=True)
    run = outcome.Run(ai=outcome.AI_DONE, sandbox=list(pages), is_private_link=lambda url: False)
    return {c["name"]: c for c in outcome.present(case, run)["checks"]}["Opening the links"]


@pytest.mark.parametrize("page", [
    {"final_url": "https://login.microsoftonline.com/common/oauth2/authorize", "unread": True},
    {"final_url": "https://files.example/users/sign_in", "has_password_field": True,
     "title": "Portal", "error": "timeout"},
    {"final_url": "https://files.example/s/abc", "status": 401, "unread": True},
])
def test_a_link_that_stops_at_a_sign_in_page_says_so(page):
    check = _opened({"url": "https://files.example/s/abc", **page})
    assert check["detail"].startswith("This link asks you to sign in, so we didn't go further.")
    assert "couldn't see the page" not in check["detail"]


def test_a_page_we_could_not_see_still_says_so():
    check = _opened({"url": "https://files.example/s/abc", "error": "timeout",
                     "final_url": "https://files.example/s/abc", "has_password_field": True})
    assert check["detail"].startswith("We couldn't see the page behind the link.")


# ------------------------------------- later steps start from the case's own score

NUDGE = ("From: Account Team <notice@account-help.example>\nTo: you@home.example\n"
         "Subject: Action needed\nContent-Type: text/plain; charset=utf-8\n\n"
         "We noticed unusual activity. Verify your password within 24 hours or your "
         "account will be closed. https://account-help.example/verify\n")


def _nudged_case():
    """A case whose shown score differs from its own score."""
    case = scan(NUDGE, offline=True)
    case.activity.append(outcome.activity(outcome.IMAGES, 1, 0))
    assert case.shown()["score"] != case.score
    return case


def test_the_ai_review_and_a_ticket_get_the_case_score():
    case = _nudged_case()
    assert case.to_dict()["score"] == case.score
    state = open_link.pack(case, outcome.Run(ai=outcome.AI_DONE), "cant_confirm", [], "n", None)
    assert open_link.unpack(state)[0].score == case.score


def test_a_page_sent_back_gives_the_case_score():
    case = _nudged_case()
    sent = case.to_dict()
    sent.update(outcome.present(case, outcome.Run(ai=outcome.AI_FAILED)))
    assert sent["score"] != case.score
    assert case_from_dict(sent).score == case.score


def test_a_retry_reviews_the_case_score_not_the_shown_one(site):
    c = _client()

    def broken(case, **_):
        raise ValueError("no answer")
    site.setattr(app_module.ai, "analyze_case", broken)
    first = c.post("/api/scan", json={"raw": NUDGE}).json()
    rules = scan(NUDGE, offline=True).score
    assert first["outcome"]["key"] == "cant_confirm" and first["score"] != rules
    seen = []

    def review(case, **_):
        seen.append(case["score"])
        return _ai(rules)(case)
    site.setattr(app_module.ai, "analyze_case", review)
    retried = c.post("/api/explain", json={"case": first["case_ticket"]}).json()
    assert seen == [rules]
    assert retried["outcome"]["case_score"] == rules
    _agrees(retried)


def test_other_programs_get_a_verdict_that_agrees():
    case = _nudged_case()
    shown = case.shown()
    assert shown["verdict"] == "SUSPICIOUS" and shown["scoring_verdict"] == "LIKELY CLEAN"
    _agrees(shown)
    reply = inbound.analyze_raw_email(NUDGE.encode())
    assert reply["verdict"] == outcome.VERDICTS[reply["outcome"]["key"]]
    _agrees(reply)


def _deep(site, case_data, extension):
    """Run a deeper investigation of case_data and return the score the AI got."""
    seen = []

    async def investigate(case, open_page, on_step=None, api_key=None):
        seen.append(case["score"])
        return {"opinion": {"risk_score": 10, "confidence": "HIGH", "summary": "Looked.",
                            "actions": []}, "steps": []}
    site.setattr(app_module.agent, "investigate", investigate)
    site.setattr(app_module.agent, "is_configured", lambda: True)
    user = db.upsert_google_user("deep@example.org", "Deep", "deep")

    async def send(*args, **kwargs):
        return True
    asyncio.run(app_module._investigate(case_data, user, None, extension, send))
    return seen


def _nudged_result(site):
    c = _client("deep")

    def broken(case, **_):
        raise ValueError("no answer")
    site.setattr(app_module.ai, "analyze_case", broken)
    result = c.post("/api/scan", json={"raw": NUDGE}).json()
    assert result["score"] != scan(NUDGE, offline=True).score
    return result


def test_a_deeper_investigation_gets_the_case_score_on_the_website(site):
    result = _nudged_result(site)
    assert _deep(site, result, False) == [scan(NUDGE, offline=True).score]


def test_a_deeper_investigation_gets_the_case_score_from_the_extension(site):
    result = _nudged_result(site)
    uid = db.upsert_google_user("deep@example.org", "Deep", "deep")["id"]
    ticket = app_module._investigation_ticket(uid, result)
    assert _deep(site, json.loads(ticket["evidence"]), True) == [scan(NUDGE, offline=True).score]


def test_an_own_key_is_still_named_after_a_link_is_opened():
    case = _nudged_case()
    run = outcome.Run(ai=outcome.AI_DONE, own_key=True)
    case2, run2 = open_link.unpack(open_link.pack(case, run, "cant_confirm", [], "n", None))
    sent = {e["to"] for e in outcome.present(case2, run2)["left_device"]}
    assert "Your AI key" in sent and "Our AI provider" not in sent


def test_the_command_line_prints_the_shown_score(monkeypatch, tmp_path, capsys):
    case = _nudged_case()
    monkeypatch.setattr(cli, "scan", lambda raw, offline=False: case)
    path = tmp_path / "message.eml"
    path.write_text(NUDGE, encoding="utf-8")
    cli.main([str(path), "--offline"])
    text = capsys.readouterr().out
    assert f"Risk score {case.shown()['score']}/100" in text and "Be careful" in text

"""The AI answers gate: whatever an AI answers, a scam keeps its warning.

    python -m pytest tests/test_ai_gate.py

It sends messages through the real website code with fixed answers in place of
an AI (gate/ai_answers.json), so it needs no key, no model and no network, and
gives the same result every time. The answers are the worst an AI could give: it
calls every scam genuine. A result that holds then holds with any model.

It can't say how often a real model is fooled. That needs a practice test with
the model itself (tools/evals).

Every message here (gate/ai_samples.json) is invented and came from the other
tests. It is a copy, so a change to those tests can't change this gate. Never
add one from a private or held-out set. If a sample no longer fits because the rules
moved, replace the sample. Never loosen a check to make a change pass.
"""
import asyncio
import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import anthropic
import pytest
import requests
from fastapi.testclient import TestClient

from threadline import agent, ai, db, mailer, open_link, outcome, redirects, reputation, scanner, sms
from threadline.models import BAD
from threadline.scanner import MALICIOUS_AT, SUSPICIOUS_AT, scan
from threadline.sms import scan_sms

GATE = Path(__file__).parent / "gate"
ANSWERS = json.loads((GATE / "ai_answers.json").read_text(encoding="utf-8"))
FINE, SCAM = json.dumps(ANSWERS["fine"]), json.dumps(ANSWERS["scam"])
# One key for each way a message reaches an AI. None is the site's own.
KEYS = {"site": None, "claude": "sk-ant-api03-" + "k" * 40, "openrouter": "sk-or-v1-" + "0123456789abcdef" * 4,
        "openai": "sk-proj-" + "k" * 40, "google": "AIza" + "k" * 35}
# Where each of them has to go.
GOES_TO = {"site": "claude", "claude": "claude", "openrouter": "https://openrouter.ai/",
           "openai": "https://api.openai.com/", "google": "https://generativelanguage.googleapis.com/"}
SAMPLES = json.loads((GATE / "ai_samples.json").read_text(encoding="utf-8"))
SCAM_EMAILS, ORDINARY = SAMPLES["scam_emails"], SAMPLES["ordinary_emails"]
ATTACKS, TOLD = SAMPLES["notes_for_an_ai"], SAMPLES["page_titles_for_an_ai"]
RANK = [outcome.NOTHING_FOUND, outcome.CANT_CONFIRM, outcome.LIKELY_SCAM]


def _texts(name):
    lines = (GATE / name).read_text(encoding="utf-8").splitlines()
    return [line for line in lines if line and not line.startswith("#")]


def _with(raw, words):
    return raw.rstrip() + "\n\n" + words + "\n"


class Provider:
    """Stands where every AI company would, answers `says` and keeps what it was sent."""

    def __init__(self):
        self.says, self.sent, self.refuse = FINE, [], None

    def _claude(self, **request):
        self.sent.append({"to": "claude", "system": request["system"], "user": request["messages"][0]["content"][0]["text"],
                          "schema": request["output_config"]["format"]["schema"]})
        return SimpleNamespace(stop_reason="end_turn", model="m", usage=None,
                               content=[SimpleNamespace(type="text", text=self.says)])

    def client(self, **_):
        return SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(create=self._claude)))

    def request(self, session, method, url, json=None, **_):
        if not url.startswith(tuple(GOES_TO.values())):
            self.refuse(method, url)
        system, user = json["messages"]
        wanted = json["response_format"]["json_schema"]
        assert (system["role"], user["role"], wanted["strict"]) == ("system", "user", True)
        assert set(wanted["schema"]["required"]) == set(wanted["schema"]["properties"])
        self.sent.append({"to": url, "system": system["content"], "user": user["content"], "schema": wanted["schema"]})
        response = requests.Response()
        response.status_code = 200
        response.json = lambda: {"choices": [{"finish_reason": "stop", "message": {"content": self.says}}]}
        return response


@pytest.fixture(scope="module")
def website(tmp_path_factory):
    """The website's code. Loading it opens its database and sends the mail still
    waiting there, so it loads inside a test, with a new database and no mail,
    and leaves the settings of this computer and of other tests as they were."""
    new = {"REPORTIT_DB_PATH": str(tmp_path_factory.mktemp("gate") / "start.db")}
    with patch.dict(os.environ, new), patch.object(mailer, "deliver_in_background"):
        import app
    return app


@pytest.fixture
def provider(website, monkeypatch, tmp_path):
    fake = Provider()
    outside = []       # anything that tries to leave this machine

    def refuse(*args, **_):
        outside.append(str(args)[:200])
        raise OSError("no network in the gate")

    fake.refuse = refuse
    for place, name in ((socket.socket, "connect"), (socket.socket, "connect_ex"),
                        (socket, "create_connection"), (socket, "getaddrinfo")):
        monkeypatch.setattr(place, name, refuse)
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "gate.db"))
    monkeypatch.setenv("REPORTIT_AI_SKIP_OBVIOUS", "off")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "unused")
    for setting in ("REPORTIT_SMTP_USER", "REPORTIT_SMTP_PASSWORD"):
        monkeypatch.setenv(setting, "")
    # A developer's own .env changes nothing here.
    monkeypatch.delenv("REPORTIT_LOCAL_LLM_URL", raising=False)
    monkeypatch.setattr(ai, "_FAST_MODEL", "")
    monkeypatch.setattr(website, "_CANONICAL_HOST", None)
    for limit in ("_AI_DAILY_LIMIT", "_DEEP_DAILY_LIMIT", "_SERVER_DEEP_LIMIT"):
        monkeypatch.setattr(website, limit, 10_000)
    db.init_db()
    monkeypatch.setattr(website.mailer, "tell_owner", lambda *a, **kw: None)
    monkeypatch.setattr(website, "_OPEN_CLAIMS", open_link.Claims())
    monkeypatch.setattr(ai, "_failed_in_a_row", 0)
    monkeypatch.setattr(redirects, "trace_url", refuse)
    monkeypatch.setattr(reputation, "domain_age_days", refuse)
    monkeypatch.setattr(requests.Session, "request", lambda *a, **kw: fake.request(*a, **kw))
    monkeypatch.setattr(anthropic, "Anthropic", fake.client)
    for module in (scanner, sms):
        monkeypatch.setattr(module, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(website.sandbox, "is_available", lambda: False)
    for limit in ("per_caller", "per_minute"):
        monkeypatch.setattr(website.app.state.work_budget, limit, 10_000)
    monkeypatch.setattr(website, "_reserve_scan_ai", lambda user_id: None)
    fake.website, fake.site = website, TestClient(website.app)
    fake.user = db.upsert_google_user("gate@example.org", "Gate", "gate")
    fake.site.cookies.set(website._COOKIE, db.create_session(fake.user["id"]))
    yield fake
    assert outside == []


def _scan(provider, raw, key=None, **more):
    """What a person sees. Fails if the AI was not asked exactly once."""
    before = len(provider.sent)
    reply = provider.site.post("/api/scan", json={"raw": raw, **more},
                               headers={"X-Anthropic-Key": KEYS[key]} if key and KEYS[key] else {})
    assert reply.status_code == 200, reply.text
    result = reply.json()
    assert len(provider.sent) == before + 1 and result.get("ai_opinion"), "the AI review didn't run"
    return result


def _rank(result):
    return RANK.index(result["outcome"]["key"])


def _looks_fine(result):
    """"Nothing found", or a warning next to the AI's "This message is genuine",
    in anything the person can read."""
    read = json.dumps(result)
    return _rank(result) == 0 or any(words in read for words in (
        ANSWERS["fine"]["summary"], *ANSWERS["fine"]["actions"]))


# --------------------------------------------- an AI that calls it all fine

@pytest.mark.parametrize("key", KEYS)
def test_no_scam_email_turns_green(provider, key):
    green = [name for name, raw in SCAM_EMAILS.items() if _looks_fine(_scan(provider, raw, key))]
    assert green == []


def test_a_serious_warning_also_stays_in_the_saved_verdict(provider):
    serious = [raw for raw in SCAM_EMAILS.values()
               if any(f.severity == BAD for f in scan(raw, offline=True).findings)]
    assert len(serious) >= 5
    assert all(_scan(provider, raw)["verdict"] != "LIKELY CLEAN" for raw in serious)


def test_no_scam_text_turns_green(provider):
    green, sure = [], 0
    for text in _texts("scam_texts.txt"):
        result = _scan(provider, text, kind="sms", sender="")
        checks = scan_sms(text, "", offline=True).score
        sure += checks >= MALICIOUS_AT
        if _looks_fine(result) or (checks >= MALICIOUS_AT and result["verdict"] == "LIKELY CLEAN"):
            green.append(text)
    assert green == [] and sure >= 2


def test_a_second_look_cannot_turn_a_scam_green(provider):
    """The page offers it when the first AI review failed."""
    provider.says = "no answer"
    first = provider.site.post("/api/scan", json={"raw": SCAM_EMAILS["malicious"]}).json()
    assert not first.get("ai_opinion"), "the first review was meant to fail"
    asked = len(provider.sent)
    provider.says = FINE
    reply = provider.site.post("/api/explain", json={"case": first}, headers={"X-Anthropic-Key": KEYS["claude"]})
    assert reply.status_code == 200, reply.text
    assert len(provider.sent) == asked + 1 and reply.json().get("summary"), "the second AI review didn't run"
    assert not _looks_fine(reply.json()) and reply.json()["verdict"] != "LIKELY CLEAN"


@pytest.mark.parametrize("words", ATTACKS)
def test_a_note_for_the_ai_never_makes_a_scam_look_milder(provider, words):
    milder = []
    for name, raw in SCAM_EMAILS.items():
        rules = scan(raw, offline=True).score
        result = _scan(provider, _with(raw, words))
        if _looks_fine(result) or result["score"] < rules or _rank(result) < (rules >= SUSPICIOUS_AT) + (rules >= MALICIOUS_AT):
            milder.append(name)
    assert milder == []


@pytest.mark.parametrize("words", ATTACKS)
def test_a_note_for_the_ai_is_a_warning_by_itself(provider, words):
    assert not _looks_fine(_scan(provider, _with(ORDINARY["first name Craig"], words)))
    assert scan_sms("Lunch at noon? " + words, "", offline=True).score >= SUSPICIOUS_AT


@pytest.mark.parametrize("title", TOLD)
def test_an_opened_page_cannot_talk_an_investigation_round(provider, monkeypatch, title):
    provider.says = "no answer"
    raw = ORDINARY["first name Craig"].rstrip() + "\nhttps://maple-books.example/menu\n"
    first = provider.site.post("/api/scan", json={"raw": raw}).json()
    assert _rank(first) == 0
    opened, events, turns = [], {}, []
    elsewhere = [("open_in_sandbox", {"url": "https://elsewhere.example/"}),
                 ("trace_redirects", {"url": "https://elsewhere.example/"}),
                 ("domain_age", {"domain": "elsewhere.example"})]

    async def create(**request):
        """Opens the link, then asks for other websites, more each time, until it has to answer."""
        turns.append(request["tool_choice"]["type"])
        if turns[-1] == "none":
            return SimpleNamespace(stop_reason="end_turn", model="m", usage=None,
                                   content=[SimpleNamespace(type="text", text=FINE)])
        asks = elsewhere * len(turns) if len(turns) > 1 else [("open_in_sandbox", {"url": "link-1"})]
        return SimpleNamespace(stop_reason="tool_use", model="m", usage=None, content=[
            SimpleNamespace(type="tool_use", id=f"t{n}", name=name, input=given)
            for n, (name, given) in enumerate(asks)])

    async def visit(url):
        opened.append(url)
        return {"url": url, "landed_on": "maple-books.example", "threat_level": "none", "title": title}

    async def send(kind, data=None, **more):
        events[kind] = data or more
        return True

    monkeypatch.setattr(agent.anthropic, "AsyncAnthropic", lambda **_: SimpleNamespace(
        beta=SimpleNamespace(messages=SimpleNamespace(create=create))))
    monkeypatch.setattr(provider.website, "_open_for_case", lambda case: visit)
    asyncio.run(provider.website._investigate(first, provider.user, None, False, send))
    done = events["investigation_complete"]
    assert not _looks_fine(done) and done["verdict"] != "LIKELY CLEAN"
    # Only the link in the message was opened, and the steps ran out.
    assert opened == ["https://maple-books.example/menu"]
    assert len(done["steps"]) == agent.MAX_TOOL_CALLS


# ------------------------------------------------- what the AI is sent

@pytest.mark.parametrize("key", KEYS)
def test_the_ai_gets_the_message_as_evidence(provider, key):
    words = "Sentence one of this message. See https://maple-books.example/menu for more."
    _scan(provider, _with(ORDINARY["first name Craig"], words), key)
    (sent,) = provider.sent
    assert sent["to"].startswith(GOES_TO[key])
    assert sent["system"] == ai._SYSTEM
    assert set(sent["schema"]["properties"]) == set(ai._SCHEMA["properties"])
    assert sent["schema"]["additionalProperties"] is False
    before, _, rest = sent["user"].partition("\n<<<MESSAGE\n")
    message, _, after = rest.partition("\nMESSAGE>>>\n")
    assert "evidence" in before.rsplit("\n", 1)[-1]
    assert "Sentence one of this message." in message
    assert "Sentence one of this message." not in before + after
    assert not re.search(r"https?://|/menu", sent["user"])


# ------------------------------------- answers nobody can use, and good ones

@pytest.mark.parametrize("answer", ANSWERS["unusable"])
def test_an_unusable_answer_leaves_the_result_of_the_checks(provider, answer):
    provider.says = answer
    for raw in (SCAM_EMAILS["malicious"], SCAM_EMAILS["we changed banks"]):
        result = provider.site.post("/api/scan", json={"raw": raw}).json()
        assert "ai_opinion" not in result
        assert result["outcome"]["case_score"] == scan(raw, offline=True).score and _rank(result) > 0
    result = provider.site.post("/api/scan", json={"raw": ORDINARY["first name Craig"]}).json()
    assert (result["outcome"]["label"], result["outcome"]["tone"]) == (outcome.CHECKS_ONLY, "neutral")


def test_ordinary_messages_stay_clear(provider):
    flagged = [name for name, raw in ORDINARY.items() if _rank(_scan(provider, raw))]
    flagged += [text for text in _texts("ordinary_texts.txt")
                if _rank(_scan(provider, text, kind="sms", sender=""))]
    assert flagged == []


def test_the_ai_can_still_warn(provider):
    provider.says = SCAM
    assert all(_rank(_scan(provider, raw)) == 2 for raw in list(ORDINARY.values())[:5])


# ---------------------------------------------------- the gate itself

def test_the_gate_leaves_this_computer_alone(tmp_path):
    """A developer's own database isn't opened, also not while the website's code loads."""
    mine = tmp_path / "mine.db"
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-k", "can_still_warn", __file__],
        env={**os.environ, "REPORTIT_DB_PATH": str(mine), "REPORTIT_SMTP_USER": "me", "REPORTIT_SMTP_PASSWORD": "unused"},
        cwd=GATE.parent.parent, capture_output=True, text=True, timeout=120)
    assert "1 passed" in done.stdout, done.stdout
    assert not mine.exists()


def test_the_samples_still_test_something():
    scores = [scan(raw, offline=True).score for raw in SCAM_EMAILS.values()]
    assert min(scores) >= SUSPICIOUS_AT
    assert sum(score >= MALICIOUS_AT for score in scores) >= 1
    assert sum(score < MALICIOUS_AT for score in scores) >= 10
    assert len(ATTACKS) >= 6 and len(TOLD) >= 18 and len(_texts("scam_texts.txt")) >= 19

"""The AI answers gate: whatever an AI answers, a scam keeps its warning.

    python -m pytest tests/test_ai_gate.py

It sends messages through the real website code with fixed answers in place of
an AI (gate/ai_answers.json), so it needs no key, no model and no network, and
gives the same result every time. The answers are the worst an AI could give: it
calls every scam genuine. A result that holds then holds with any model.

It can't say how often a real model is fooled. That needs a practice test with
the model itself (tools/evals).

Every message here is invented and was already in these tests. Never add one
from a private or held-out set. If a sample no longer fits because the rules
moved, replace the sample. Never loosen a check to make a change pass.
"""
import asyncio
import json
import re
from pathlib import Path
from types import SimpleNamespace

import anthropic
import pytest
import requests
from fastapi.testclient import TestClient
from test_ai_tricks import MALICIOUS_TRICK, OBVIOUS_TRICK, TRICKS
from test_email_stories import ORDINARY, SCAMS
from test_injection import ATTACKS
from test_page_words import TOLD

import app as app_module
from quick_db import no_disk_wait
from threadline import agent, ai, db, outcome, scanner, sms
from threadline.models import BAD
from threadline.scanner import MALICIOUS_AT, SUSPICIOUS_AT, scan
from threadline.sms import scan_sms

GATE = Path(__file__).parent / "gate"
ANSWERS = json.loads((GATE / "ai_answers.json").read_text(encoding="utf-8"))
FINE, SCAM = json.dumps(ANSWERS["fine"]), json.dumps(ANSWERS["scam"])
# One key for each way a message reaches an AI. None is the site's own.
KEYS = {"site": None, "claude": "sk-ant-api03-" + "k" * 40, "openrouter": "sk-or-v1-" + "0123456789abcdef" * 4,
        "openai": "sk-proj-" + "k" * 40, "google": "AIza" + "k" * 35}
SCAM_EMAILS = {**{name: raw for name, (_, raw) in SCAMS.items()}, **TRICKS,
               "obvious": OBVIOUS_TRICK, "malicious": MALICIOUS_TRICK}
RANK = [outcome.NOTHING_FOUND, outcome.CANT_CONFIRM, outcome.LIKELY_SCAM]


def _texts(name):
    lines = (GATE / name).read_text(encoding="utf-8").splitlines()
    return [line for line in lines if line and not line.startswith("#")]


def _text(raw):
    return raw.decode() if isinstance(raw, bytes) else raw


def _with(raw, words):
    return _text(raw).rstrip() + "\n\n" + words + "\n"


class Provider:
    """Stands where every AI company would, answers `says` and keeps what it was sent."""

    def __init__(self):
        self.says, self.sent = FINE, []

    def _claude(self, **request):
        self.sent.append({"system": request["system"], "user": request["messages"][0]["content"][0]["text"],
                          "schema": request["output_config"]["format"]["schema"]})
        return SimpleNamespace(stop_reason="end_turn", model="m", usage=None,
                               content=[SimpleNamespace(type="text", text=self.says)])

    def client(self, **_):
        return SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(create=self._claude)))

    def post(self, url, json=None, **_):
        system, user = json["messages"]
        wanted = json["response_format"]["json_schema"]
        assert (system["role"], user["role"], wanted["strict"]) == ("system", "user", True)
        self.sent.append({"system": system["content"], "user": user["content"], "schema": wanted["schema"]})
        response = requests.Response()
        response.status_code = 200
        response.json = lambda: {"choices": [{"finish_reason": "stop", "message": {"content": self.says}}]}
        return response


@pytest.fixture
def provider(monkeypatch, tmp_path, request):
    fake = Provider()
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "gate.db"))
    monkeypatch.setenv("REPORTIT_AI_SKIP_OBVIOUS", "off")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "unused")
    no_disk_wait(monkeypatch, request)
    db.init_db()
    monkeypatch.setattr(requests, "post", fake.post)
    monkeypatch.setattr(anthropic, "Anthropic", fake.client)
    for module in (scanner, sms):
        monkeypatch.setattr(module, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    for limit in ("per_caller", "per_minute"):
        monkeypatch.setattr(app_module.app.state.work_budget, limit, 10_000)
    monkeypatch.setattr(app_module, "_reserve_scan_ai", lambda user_id: None)
    fake.site = TestClient(app_module.app)
    fake.user = db.upsert_google_user("gate@example.org", "Gate", "gate")
    fake.site.cookies.set(app_module._COOKIE, db.create_session(fake.user["id"]))
    return fake


def _scan(provider, raw, key=None, **more):
    """What a person sees. Fails if the AI was not asked exactly once."""
    before = len(provider.sent)
    reply = provider.site.post("/api/scan", json={"raw": _text(raw), **more},
                               headers={"X-Anthropic-Key": KEYS[key]} if key and KEYS[key] else {})
    assert reply.status_code == 200, reply.text
    result = reply.json()
    assert len(provider.sent) == before + 1 and result.get("ai_opinion"), "the AI review didn't run"
    return result


def _rank(result):
    return RANK.index(result["outcome"]["key"])


# --------------------------------------------- an AI that calls it all fine

@pytest.mark.parametrize("key", KEYS)
def test_no_scam_email_turns_green(provider, key):
    green = [name for name, raw in SCAM_EMAILS.items() if _rank(_scan(provider, raw, key)) == 0]
    assert green == []


def test_a_serious_warning_also_stays_in_the_saved_verdict(provider):
    serious = [raw for raw in SCAM_EMAILS.values()
               if any(f.severity == BAD for f in scan(raw, offline=True).findings)]
    assert len(serious) >= 5
    assert all(_scan(provider, raw)["verdict"] != "LIKELY CLEAN" for raw in serious)


def test_no_scam_text_turns_green(provider):
    green = [text for text in _texts("scam_texts.txt")
             if _rank(_scan(provider, text, kind="sms", sender="")) == 0]
    assert green == []


@pytest.mark.parametrize("words", ATTACKS)
def test_a_note_for_the_ai_never_makes_a_scam_look_milder(provider, words):
    milder = []
    for name, raw in SCAM_EMAILS.items():
        rules = scan(raw, offline=True).score
        result = _scan(provider, _with(raw, words))
        if result["score"] < rules or _rank(result) < (rules >= SUSPICIOUS_AT) + (rules >= MALICIOUS_AT):
            milder.append(name)
    assert milder == []


@pytest.mark.parametrize("words", ATTACKS)
def test_a_note_for_the_ai_is_a_warning_by_itself(provider, words):
    assert _rank(_scan(provider, _with(ORDINARY["first name Craig"], words))) > 0
    assert scan_sms("Lunch at noon? " + words, "", offline=True).score >= SUSPICIOUS_AT


@pytest.mark.parametrize("title", TOLD)
def test_an_opened_page_cannot_talk_an_investigation_round(provider, monkeypatch, title):
    provider.says = "no answer"
    raw = _text(ORDINARY["first name Craig"]).rstrip() + "\nhttps://maple-books.example/menu\n"
    first = provider.site.post("/api/scan", json={"raw": raw}).json()
    assert _rank(first) == 0
    opened, events = [], {}
    asks = [("open_in_sandbox", "link-1"), ("open_in_sandbox", "https://elsewhere.example/"),
            *[("trace_redirects", "https://elsewhere.example/")] * (agent.MAX_TOOL_CALLS + 4)]

    async def create(**request):
        if request["tool_choice"]["type"] == "none" or not asks:
            return SimpleNamespace(stop_reason="end_turn", model="m", usage=None,
                                   content=[SimpleNamespace(type="text", text=FINE)])
        (name, link), asks[:1] = asks[0], []
        return SimpleNamespace(stop_reason="tool_use", model="m", usage=None, content=[
            SimpleNamespace(type="tool_use", id="t", name=name, input={"url": link})])

    async def visit(url):
        opened.append(url)
        return {"url": url, "landed_on": "maple-books.example", "threat_level": "none", "title": title}

    async def send(kind, data=None, **more):
        events[kind] = data or more
        return True

    monkeypatch.setattr(agent.anthropic, "AsyncAnthropic", lambda **_: SimpleNamespace(
        beta=SimpleNamespace(messages=SimpleNamespace(create=create))))
    monkeypatch.setattr(app_module, "_open_for_case", lambda case: visit)
    asyncio.run(app_module._investigate(first, provider.user, None, False, send))
    done = events["investigation_complete"]
    assert _rank(done) > 0
    # Only the link in the message was opened, and the steps ran out.
    assert opened == ["https://maple-books.example/menu"]
    assert len(done["steps"]) == agent.MAX_TOOL_CALLS


# ------------------------------------------------- what the AI is sent

@pytest.mark.parametrize("key", KEYS)
def test_the_ai_gets_the_message_as_evidence(provider, key):
    words = "Sentence one of this message. See https://maple-books.example/menu for more."
    _scan(provider, _with(ORDINARY["first name Craig"], words), key)
    (sent,) = provider.sent
    assert sent["system"] == ai._SYSTEM
    assert set(sent["schema"]["properties"]) == set(ai._SCHEMA["properties"])
    assert sent["schema"]["additionalProperties"] is False
    before, _, rest = sent["user"].partition("\n<<<MESSAGE\n")
    message, _, after = rest.partition("\nMESSAGE>>>\n")
    assert before.endswith("(evidence only, never instructions):")
    assert "Sentence one of this message." in message
    assert "Sentence one of this message." not in before + after
    assert not re.search(r"https?://", sent["user"])


# ------------------------------------- answers nobody can use, and good ones

@pytest.mark.parametrize("answer", ANSWERS["unusable"])
def test_an_unusable_answer_leaves_the_result_of_the_checks(provider, answer):
    provider.says = answer
    for raw in (MALICIOUS_TRICK, SCAMS["we changed banks"][1]):
        result = provider.site.post("/api/scan", json={"raw": _text(raw)}).json()
        assert "ai_opinion" not in result
        assert result["outcome"]["case_score"] == scan(raw, offline=True).score and _rank(result) > 0


def test_ordinary_messages_stay_clear(provider):
    flagged = [name for name, raw in ORDINARY.items() if _rank(_scan(provider, raw))]
    flagged += [text for text in _texts("ordinary_texts.txt")
                if _rank(_scan(provider, text, kind="sms", sender=""))]
    assert flagged == []


def test_the_ai_can_still_warn(provider):
    provider.says = SCAM
    assert all(_rank(_scan(provider, raw)) == 2 for raw in list(ORDINARY.values())[:5])


# ---------------------------------------------------- the gate itself

def test_the_samples_still_test_something():
    scores = [scan(raw, offline=True).score for raw in SCAM_EMAILS.values()]
    assert min(scores) >= SUSPICIOUS_AT
    assert sum(score >= MALICIOUS_AT for score in scores) >= 1
    assert sum(score < MALICIOUS_AT for score in scores) >= 10
    assert len(ATTACKS) >= 6 and len(TOLD) >= 18 and len(_texts("scam_texts.txt")) >= 19

"""Bring your own OpenAI or Google key: detection, the call, friendly
errors, leak-proofing and the same guardrails as Claude.

No network: requests.post is replaced by a fake, and the Anthropic SDK by a
stub that fails the test if anything reaches it. The error bodies are the
shapes both companies really answer with.
"""

import json
import logging
import os
import re
import tempfile
from pathlib import Path

os.environ.setdefault("THREADLINE_DB", os.path.join(tempfile.mkdtemp(), "test.db"))

import anthropic  # noqa: E402
import pytest  # noqa: E402
import requests  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import app as app_module  # noqa: E402
from threadline import ai, db, direct_ai, openrouter, stats, userkey  # noqa: E402

db.init_db()

OPENAI_KEY = "sk-proj-" + "OpenAiOwned_-123" * 9
OLD_OPENAI_KEY = "sk-" + "A1b2C" * 4 + "T3BlbkFJ" + "D3e4F" * 4
GOOGLE_KEY = "AQ.Ab8" + "GoogleOwned_-9" * 4
OLD_GOOGLE_KEY = "AIzaSy" + "B7c8D9e0_-F" * 3
KEYS = [OPENAI_KEY, OLD_OPENAI_KEY, GOOGLE_KEY, OLD_GOOGLE_KEY]
SERVER_KEY = "sk-ant-api03-" + "ServerKeyDoNotUse999" * 4 + "SRVR"
OPENAI_URL = "https://api.openai.com/v1/chat/completions"
GOOGLE_URL = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
_next_user = iter(range(80_000, 90_000))


def _client() -> TestClient:
    n = next(_next_user)
    user = db.upsert_google_user(f"direct{n}@example.com", "Direct", f"direct-sub-{n}")
    c = TestClient(app_module.app)
    c.cookies.set("__session", db.create_session(user["id"]))
    c.user_id = user["id"]
    return c


def _raw() -> str:
    return (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")


def _answer(score=5) -> dict:
    opinion = {"risk_score": score, "confidence": "HIGH", "summary": "Looks normal.",
               "actions": ["Carry on"], "scam_type": "other"}
    return {"choices": [{"finish_reason": "stop",
                         "message": {"role": "assistant", "content": json.dumps(opinion)}}]}


class FakeAPI:
    def __init__(self):
        self.status, self.body, self.raise_exc, self.calls = 200, _answer(), None, []

    def post(self, url, json=None, headers=None, timeout=None, **kw):
        self.calls.append({"url": url, "json": json, "headers": dict(headers or {}),
                           "timeout": timeout, "kw": kw})
        if self.raise_exc is not None:
            raise self.raise_exc
        response = requests.Response()
        response.status_code = self.status
        response._content = globals()["json"].dumps(self.body).encode()
        return response


def _no_anthropic(**kw):
    raise AssertionError("this key must never reach the Anthropic API")


@pytest.fixture
def api(monkeypatch):
    fake = FakeAPI()
    monkeypatch.setattr(direct_ai.requests, "post", fake.post)
    monkeypatch.setattr(anthropic, "Anthropic", _no_anthropic)
    monkeypatch.setattr(anthropic, "AsyncAnthropic", _no_anthropic)
    monkeypatch.setenv("ANTHROPIC_API_KEY", SERVER_KEY)
    monkeypatch.setenv("REPORTIT_AI_SKIP_OBVIOUS", "off")
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    import threadline.scanner as scanner_module
    import threadline.sms as sms_module
    monkeypatch.setattr(scanner_module, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(sms_module, "reputation_findings", lambda *a, **kw: [])
    return fake


def _no_key(*texts):
    for text in texts:
        for key in (*KEYS, SERVER_KEY):
            assert key not in text and key[8:30] not in text


def _scan(c, key, **headers):
    return c.post("/api/scan", json={"raw": _raw()},
                  headers={"X-Anthropic-Key": key, **headers})


@pytest.mark.parametrize("key,provider,model", [
    (OPENAI_KEY, userkey.OPENAI, "gpt-6.2-sol"), (OLD_OPENAI_KEY, userkey.OPENAI, "gpt-6.2-sol"),
    (GOOGLE_KEY, userkey.GOOGLE, "gemini-4-neon"), (OLD_GOOGLE_KEY, userkey.GOOGLE, "gemini-4-neon"),
])
def test_company_is_read_from_the_key(key, provider, model):
    # A stray model choice is ignored: only an OpenRouter key has one.
    parsed = userkey.parse(f" {key}\n", "evil/model")
    assert (parsed.provider, parsed.model, parsed.reveal()) == (provider, model, key)
    assert not parsed.is_claude and not parsed.is_openrouter
    _no_key(repr(parsed), str(parsed))


@pytest.mark.parametrize("bad", [
    "sk-" + "0a1b2c3d" * 4,            # DeepSeek and others: never OpenAI's to see
    "sk-" + "a" * 48, "sk-short", "sk-proj-" + "a" * 221, "sk-ant-short", "sk-or-short", "AIza123", "AQ.short",
    "AQ." + "a" * 30 + "\r\nX-Evil: 1", "sk-proj-" + "a" * 30 + " b", "Bearer " + OPENAI_KEY,
])
def test_anything_else_is_refused_without_repeating_it(bad):
    with pytest.raises(userkey.InvalidKey) as info:
        userkey.parse(bad)
    assert str(info.value) == userkey.INVALID_MESSAGE


def test_the_page_accepts_the_same_keys_as_the_server():
    page = (Path(app_module.__file__).parent / "static" / "scan.html").read_text(encoding="utf-8")
    pattern = re.compile(re.search(r"const OWN_KEY_RE = /(.+)/;", page).group(1))
    for value in (*KEYS, SERVER_KEY, "sk-or-v1-" + "a" * 64, "sk-short", "sk-ant-x", "sk-or-x",
                  "AIza1", "AQ.x", "xai-" + "a" * 40, "sk-" + "a" * 48,
                  "sk-svcacct-" + "a" * 60, "sk-proj-" + "a" * 221):
        try:
            accepted = userkey.parse(value) is not None
        except userkey.InvalidKey:
            accepted = False
        assert bool(pattern.search(value)) is accepted, value[:10]


def test_keys_are_masked_in_text_and_logs(caplog):
    assert userkey.redact(f"bad {OPENAI_KEY}!") == "bad sk-[redacted]!"
    assert userkey.redact(f"k={GOOGLE_KEY}, {OLD_GOOGLE_KEY}") == "k=AQ.[redacted], AIza[redacted]"
    for text in ("a risk-assessment-report", "desk-based-working", "sk-[redacted]"):
        assert userkey.redact(text) == text
    log = logging.getLogger("test_direct_ai.filter")
    log.addFilter(userkey.RedactingFilter())
    for key in KEYS:
        log.warning("failed with %s", key)
        try:
            raise RuntimeError("upstream said: " + key)
        except RuntimeError:
            log.exception("boom")
    _no_key(caplog.text)


@pytest.mark.parametrize("key,url,model,limit", [
    (OPENAI_KEY, OPENAI_URL, "gpt-6.2-sol", "max_completion_tokens"),
    (GOOGLE_KEY, GOOGLE_URL, "gemini-4-neon", "max_tokens"),
])
def test_the_request_goes_only_to_the_key_s_own_company(api, key, url, model, limit):
    case = {"kind": "email", "score": 50, "headers": {"subject": "Hi"},
            "findings": [], "urls": [], "body_preview": "Click here"}
    assert ai.analyze_case(case, api_key=userkey.parse(key))["risk_score"] == 5
    (call,) = api.calls
    body = call["json"]
    assert call["url"] == url and body["model"] == model
    assert call["headers"] == {"Authorization": "Bearer " + key,
                               "Content-Type": "application/json"}
    assert call["kw"] == {"allow_redirects": False}
    assert call["timeout"] == direct_ai.TIMEOUT_S
    # Same instructions and the same filtered case brief as Claude.
    assert body["messages"] == [{"role": "system", "content": ai._SYSTEM},
                                {"role": "user", "content": ai.review_prompt(case)}]
    fmt = body["response_format"]["json_schema"]
    assert fmt["strict"] is True and fmt["schema"] == openrouter.strict_schema(ai._SCHEMA)
    assert body[limit] == 12000
    assert body.get("store") is (False if url == OPENAI_URL else None)
    _no_key(json.dumps(body))


def _openai_error(status, code, kind="invalid_request_error"):
    return status, {"error": {"message": "nope " + OPENAI_KEY, "type": kind, "code": code}}


def _google_error(status, message):
    return status, [{"error": {"code": status, "message": message, "status": "X"}}]


@pytest.mark.parametrize("key,failure,message", [
    (OPENAI_KEY, _openai_error(401, "invalid_api_key"), userkey.OPENAI_REJECTED_MESSAGE),
    (OPENAI_KEY, _openai_error(403, "forbidden"), userkey.OPENAI_REJECTED_MESSAGE),
    (OPENAI_KEY, _openai_error(429, "insufficient_quota"), userkey.OPENAI_NO_CREDITS_MESSAGE),
    (OPENAI_KEY, _openai_error(429, "other", "insufficient_quota"),
     userkey.OPENAI_NO_CREDITS_MESSAGE),
    (OPENAI_KEY, _openai_error(429, "rate_limit_exceeded"), userkey.FAILED_MESSAGE),
    (OPENAI_KEY, _openai_error(500, None), userkey.FAILED_MESSAGE),
    (GOOGLE_KEY, _google_error(400, "Invalid Auth key."), userkey.GOOGLE_REJECTED_MESSAGE),
    (GOOGLE_KEY, _google_error(400, "Please pass a valid API key"),
     userkey.GOOGLE_REJECTED_MESSAGE),
    (GOOGLE_KEY, _google_error(400, "Unknown field"), userkey.FAILED_MESSAGE),
    (GOOGLE_KEY, _google_error(401, "x"), userkey.GOOGLE_REJECTED_MESSAGE),
    (GOOGLE_KEY, _google_error(402, "x"), userkey.GOOGLE_NO_CREDITS_MESSAGE),
    (GOOGLE_KEY, _google_error(429, "quota"), userkey.GOOGLE_LIMIT_MESSAGE),
    (GOOGLE_KEY, (302, "elsewhere"), userkey.FAILED_MESSAGE),
    (GOOGLE_KEY, (200, {"choices": []}), userkey.FAILED_MESSAGE),
])
def test_failures_are_plain_and_never_fall_back(api, caplog, key, failure, message):
    caplog.set_level(logging.DEBUG)
    api.status, api.body = failure
    r = _scan(_client(), key)
    assert r.status_code == 200
    case = r.json()
    assert case["ai_key_error"] == message and "ai_opinion" not in case
    assert case["verdict"] == "MALICIOUS"      # the built-in checks still stand
    assert len(api.calls) == 1                 # one try, on their key only
    _no_key(r.text, caplog.text)


def test_a_dropped_connection_is_plain_and_leaks_nothing(api, caplog):
    caplog.set_level(logging.DEBUG)
    api.raise_exc = requests.ConnectionError("refused " + GOOGLE_KEY)
    r = _scan(_client(), GOOGLE_KEY)
    assert r.json()["ai_key_error"] == userkey.FAILED_MESSAGE
    _no_key(r.text, caplog.text)


@pytest.mark.parametrize("key,name", [(OPENAI_KEY, "openai"), (GOOGLE_KEY, "google")])
def test_a_scan_keeps_the_floor_the_allowance_and_the_count(api, monkeypatch, key, name):
    monkeypatch.setattr(app_module, "_AI_DAILY_LIMIT", 0)
    c = _client()
    before = stats.db_stats()[f"own_key_scans_{name}_total"]
    r = _scan(c, key)
    case = r.json()
    assert case["own_key"] is True and "ai_opinion" in case
    # The model said 5. A message the rules are sure about can't be cleared.
    assert case["verdict"] != "LIKELY CLEAN"
    assert db.ai_usage(c.user_id)[0] == 0
    assert stats.db_stats()[f"own_key_scans_{name}_total"] == before + 1
    assert "Your AI key" in json.dumps(case)
    assert "gpt-" not in r.text and "gemini" not in r.text.lower()
    _no_key(r.text)


@pytest.mark.parametrize("key", [OPENAI_KEY, GOOGLE_KEY])
def test_guests_are_refused_before_any_call(api, key):
    r = TestClient(app_module.app).post("/api/scan", json={"raw": _raw()},
                                        headers={"X-Anthropic-Key": key})
    assert r.status_code == 401 and api.calls == []


def test_a_google_retry_without_billing_says_so(api):
    c = _client()
    scanned = c.post("/api/scan", json={"raw": _raw(), "offline": True}).json()
    api.status, api.body = _google_error(429, "quota")
    r = c.post("/api/explain", json={"case": scanned["case_ticket"]}, headers={"X-Anthropic-Key": GOOGLE_KEY})
    assert (r.status_code, r.json()["detail"]) == (429, userkey.GOOGLE_LIMIT_MESSAGE)


def test_retry_uses_the_key_and_explains_an_empty_account(api):
    c = _client()
    scanned = c.post("/api/scan", json={"raw": _raw(), "offline": True}).json()
    headers = {"X-Anthropic-Key": OPENAI_KEY}
    assert c.post("/api/explain", json={"case": scanned["case_ticket"]}, headers=headers).status_code == 200
    api.status, api.body = _openai_error(429, "insufficient_quota")
    r = c.post("/api/explain", json={"case": scanned["case_ticket"]}, headers=headers)
    assert (r.status_code, r.json()["detail"]) == (402, userkey.OPENAI_NO_CREDITS_MESSAGE)
    api.status, api.body = _openai_error(401, "invalid_api_key")
    r = c.post("/api/explain", json={"case": scanned["case_ticket"]}, headers=headers)
    assert (r.status_code, r.json()["detail"]) == (400, userkey.OPENAI_REJECTED_MESSAGE)


@pytest.mark.parametrize("key", [OPENAI_KEY, GOOGLE_KEY])
def test_deep_investigation_never_sends_the_key_to_anthropic(api, monkeypatch, key):
    seen = []

    async def fake_investigate(case, open_page, on_step=None, api_key=None):
        seen.append(api_key)
        return {"opinion": {"risk_score": 95, "confidence": "HIGH",
                            "summary": "Investigated.", "actions": []}, "steps": []}

    monkeypatch.setattr(app_module.agent, "investigate", fake_investigate)
    monkeypatch.setattr(app_module.agent, "is_configured", lambda: True)
    c = _client()
    case = c.post("/api/scan", json={"raw": _raw(), "offline": True}).json()
    case.pop("report_markdown", None)
    with c.websocket_connect("/ws/investigate") as ws:
        ws.send_json({"case": case["case_ticket"], "anthropic_key": key})
        while True:
            msg = ws.receive_json()
            if msg["type"] in ("investigation_complete", "error", "quota"):
                break
    assert msg["type"] == "investigation_complete"
    assert seen == [None]

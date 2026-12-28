"""Bring your own Anthropic key: validation, routing, limits and leak-proofing.

No network: every Anthropic call goes through the real SDK client, but with
an httpx MockTransport standing in for api.anthropic.com. That way these
tests see the exact credential headers the SDK would have sent, and the
SDK's own logging and exception text are part of what's checked for leaks.
"""

import asyncio
import json
import logging
import os
import pickle
import tempfile

os.environ.setdefault("THREADLINE_DB", os.path.join(tempfile.mkdtemp(), "test.db"))

import anthropic  # noqa: E402
# The Anthropic SDK runs on httpx2 (a fork of httpx with the same API), and
# refuses plain httpx objects.
import httpx2 as httpx  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import app as app_module  # noqa: E402
from threadline import agent, ai, db, userkey  # noqa: E402

# Create the tables in the database these tests use, even when another test
# file imported the app first.
db.init_db()

USER_KEY = "sk-ant-api03-" + "UserOwnedKeyAbc123_-" * 4 + "WXYZ"
SERVER_KEY = "sk-ant-api03-" + "ServerKeyDoNotUse999" * 4 + "SRVR"

_RealAnthropic = anthropic.Anthropic
_RealAsyncAnthropic = anthropic.AsyncAnthropic
_next_user = iter(range(50_000, 60_000))


def _signed_in_client() -> TestClient:
    n = next(_next_user)
    user = db.upsert_google_user(f"byok{n}@example.com", "Byok", f"byok-sub-{n}")
    c = TestClient(app_module.app)
    c.cookies.set("__session", db.create_session(user["id"]))
    c.user_id = user["id"]
    return c


def _raw(name="phish-0ffice365.eml") -> str:
    return (app_module.SAMPLES / name).read_text(encoding="utf-8")


def _message_body(score=90) -> dict:
    opinion = {"risk_score": score, "confidence": "HIGH",
               "summary": "Fake login page on a new domain.",
               "actions": ["Delete it"]}
    return {"id": "msg_test", "type": "message", "role": "assistant",
            "model": "claude-sonnet-5-5",
            "content": [{"type": "text", "text": json.dumps(opinion)}],
            "stop_reason": "end_turn", "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1}}


def _error_body(kind: str, message: str) -> dict:
    return {"type": "error", "error": {"type": kind, "message": message}}


class FakeAnthropicAPI:
    """Records each request's credentials and answers with a set response."""

    def __init__(self, status=200, body=None, raise_connect=False):
        self.status = status
        self.body = body if body is not None else _message_body()
        self.raise_connect = raise_connect
        self.seen = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.seen.append({"x-api-key": request.headers.get("x-api-key"),
                          "authorization": request.headers.get("authorization")})
        if self.raise_connect:
            raise httpx.ConnectError("connection refused", request=request)
        return httpx.Response(self.status, json=self.body)

    def keys_used(self) -> list:
        """The credential each request carried. This SDK version sends the
        API key as a Bearer token; older ones used x-api-key."""
        used = []
        for s in self.seen:
            auth = s["authorization"] or ""
            if auth.startswith("Bearer "):
                used.append(auth[len("Bearer "):])
            else:
                used.append(s["x-api-key"])
        return used


@pytest.fixture
def api(monkeypatch):
    """Route every Anthropic client through a FakeAnthropicAPI, with the
    server's own key configured, sandbox and outside lookups off."""
    fake = FakeAnthropicAPI()
    transport = httpx.MockTransport(fake.handler)

    def sync_factory(**kw):
        return _RealAnthropic(http_client=httpx.Client(transport=transport), **kw)

    def async_factory(**kw):
        return _RealAsyncAnthropic(
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(fake.handler)),
            **kw)

    monkeypatch.setattr(anthropic, "Anthropic", sync_factory)
    monkeypatch.setattr(anthropic, "AsyncAnthropic", async_factory)
    monkeypatch.setenv("ANTHROPIC_API_KEY", SERVER_KEY)
    monkeypatch.delenv("REPORTIT_AGENT_API_KEY", raising=False)
    monkeypatch.setenv("REPORTIT_AI_SKIP_OBVIOUS", "off")
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    import threadline.scanner as scanner_module
    import threadline.sms as sms_module
    monkeypatch.setattr(scanner_module, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(sms_module, "reputation_findings", lambda *a, **kw: [])
    return fake


@pytest.fixture
def logs(caplog):
    """Capture every log record at DEBUG, SDK and httpx included."""
    caplog.set_level(logging.DEBUG)
    return caplog


def _assert_no_key(*texts):
    for text in texts:
        assert USER_KEY not in text
        # Not even a recognisable chunk of it.
        assert USER_KEY[13:40] not in text


# ------------------------------------------------------------ validation

def test_parse_accepts_a_real_looking_key_and_treats_blank_as_none():
    assert userkey.parse(None) is None
    assert userkey.parse("") is None
    assert userkey.parse("   ") is None
    key = userkey.parse("  " + USER_KEY + "\n")
    assert key.reveal() == USER_KEY


@pytest.mark.parametrize("bad", [
    "xai-" + "a" * 40,                     # another provider's key
    "sk-ant-short",                        # too short
    "sk-ant-" + "a" * 201,                 # too long
    "sk-ant-api03-abc def ghi jkl mno pqr",  # spaces
    "sk-ant-api03-" + "a" * 30 + "\r\nX-Evil: 1",  # header injection
    "sk-ant-api03-" + "a" * 30 + "é",      # non-ASCII
    "Bearer sk-ant-api03-" + "a" * 30,
    12345,
    ["sk-ant-api03-" + "a" * 30],
])
def test_parse_rejects_anything_not_shaped_like_a_key(bad):
    with pytest.raises(userkey.InvalidKey) as info:
        userkey.parse(bad)
    assert str(info.value) == userkey.INVALID_MESSAGE
    if isinstance(bad, str):
        assert bad not in str(info.value)


def test_user_key_never_prints_itself():
    key = userkey.parse(USER_KEY)
    for text in (repr(key), str(key), f"{key}", "%s" % key, "{}".format(key),
                 repr({"k": key}), repr([key])):
        _assert_no_key(text)
        assert "redacted" in text
    with pytest.raises(TypeError):
        pickle.dumps(key)


def test_redact_masks_keys_in_free_text():
    text = f"Error: bad credential {USER_KEY} for request"
    assert userkey.redact(text) == "Error: bad credential sk-ant-[redacted] for request"
    assert userkey.redact(ValueError(USER_KEY)) == "sk-ant-[redacted]"


def test_redacting_filter_masks_messages_and_tracebacks(logs):
    log = logging.getLogger("test_userkey.filter")
    log.addFilter(userkey.RedactingFilter())
    log.warning("failed with %s", USER_KEY)
    try:
        raise RuntimeError("upstream said: " + USER_KEY)
    except RuntimeError:
        log.exception("boom")
    _assert_no_key(logs.text, "\n".join(
        logging.Formatter("%(message)s").format(r) for r in logs.records))
    assert "sk-ant-[redacted]" in logs.text


# ------------------------------------------------------------ the API

def test_malformed_key_is_a_400_that_does_not_echo_it(api, logs):
    c = _signed_in_client()
    bad = "sk-ant-oops spaces " + USER_KEY[13:40]
    r = c.post("/api/scan", json={"raw": _raw()}, headers={"X-Anthropic-Key": bad})
    assert r.status_code == 400
    assert r.json()["detail"] == userkey.INVALID_MESSAGE
    assert bad not in r.text
    _assert_no_key(r.text, logs.text)
    assert api.seen == []


def test_guests_cannot_use_a_key_and_it_costs_them_no_free_scan(api, logs):
    with db._connect() as conn:
        conn.execute("DELETE FROM anon_uses")
    before = db.public_stats()["anon_scans"]
    r = TestClient(app_module.app).post(
        "/api/scan", json={"raw": _raw()}, headers={"X-Anthropic-Key": USER_KEY})
    assert r.status_code == 401
    assert r.json()["detail"] == userkey.GUEST_MESSAGE
    assert db.public_stats()["anon_scans"] == before
    _assert_no_key(r.text, logs.text)
    assert api.seen == []


def test_own_key_is_used_for_that_request_only(api, logs):
    c = _signed_in_client()
    with_key = c.post("/api/scan", json={"raw": _raw()},
                      headers={"X-Anthropic-Key": USER_KEY})
    assert with_key.status_code == 200
    assert with_key.json()["own_key"] is True
    assert with_key.json()["ai_opinion"]["summary"]
    # Sent as the credential, and the server's key went nowhere.
    assert api.keys_used() == [USER_KEY]
    assert SERVER_KEY not in json.dumps(api.seen)

    # The next scan, without the header, is back on the server's key: the
    # server kept nothing from the previous request.
    without = c.post("/api/scan", json={"raw": _raw()})
    assert without.status_code == 200
    assert "own_key" not in without.json()
    assert api.keys_used() == [USER_KEY, SERVER_KEY]
    _assert_no_key(with_key.text, without.text, logs.text)


def test_own_key_works_when_the_server_has_no_key(api, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    c = _signed_in_client()
    r = c.post("/api/scan", json={"raw": _raw()}, headers={"X-Anthropic-Key": USER_KEY})
    assert r.status_code == 200
    assert r.json()["ai_opinion"]
    assert api.keys_used() == [USER_KEY]


def test_own_key_scans_do_not_use_the_daily_limit(api, monkeypatch):
    monkeypatch.setattr(app_module, "_GUEST_AI_DAILY_CAP", 0)
    monkeypatch.setattr(app_module, "_AI_DAILY_LIMIT", 3)
    c = _signed_in_client()
    db.carry_guest_ai(c.user_id, db.utc_day())
    for _ in range(2):
        assert c.post("/api/scan", json={"raw": _raw()}).status_code == 200
    assert c.post("/api/scan", json={"raw": _raw()}).json()["ai_status"] == "limit_reached"
    used_before, _ = db.ai_usage(c.user_id)

    for _ in range(4):
        r = c.post("/api/scan", json={"raw": _raw()},
                   headers={"X-Anthropic-Key": USER_KEY})
        assert r.status_code == 200
        assert "uses_left" not in r.json()
    assert db.ai_usage(c.user_id)[0] == used_before
    assert api.keys_used().count(USER_KEY) == 4


@pytest.mark.parametrize("status,kind", [(401, "authentication_error"),
                                         (403, "permission_error")])
def test_rejected_key_gives_the_friendly_message_and_a_non_ai_result(
        api, logs, status, kind):
    api.status = status
    api.body = _error_body(kind, "invalid x-api-key")
    c = _signed_in_client()
    r = c.post("/api/scan", json={"raw": _raw()}, headers={"X-Anthropic-Key": USER_KEY})
    assert r.status_code == 200
    case = r.json()
    assert case["ai_key_error"] == userkey.REJECTED_MESSAGE
    assert "ai_opinion" not in case
    # The built-in checks still give their verdict.
    assert case["verdict"] == "MALICIOUS"
    assert USER_KEY not in case["report_markdown"]
    # One attempt, on the person's key. Never retried on the server's.
    assert api.keys_used() == [USER_KEY]
    _assert_no_key(r.text, logs.text)


@pytest.mark.parametrize("setup", ["server_error", "rate_limit", "connect", "garbage"])
def test_other_failures_on_own_key_never_fall_back_or_leak(api, logs, setup):
    if setup == "server_error":
        api.status, api.body = 500, _error_body("api_error", "oops " + USER_KEY)
    elif setup == "rate_limit":
        api.status, api.body = 429, _error_body("rate_limit_error", "slow down")
    elif setup == "connect":
        api.raise_connect = True
    else:
        api.body = {**_message_body(), "content": [{"type": "text", "text": "not json"}]}
    c = _signed_in_client()
    r = c.post("/api/scan", json={"raw": _raw()}, headers={"X-Anthropic-Key": USER_KEY})
    assert r.status_code == 200
    assert r.json()["ai_key_error"] == userkey.FAILED_MESSAGE
    assert set(api.keys_used()) == {USER_KEY}
    _assert_no_key(r.text, logs.text)


def test_ws_scan_takes_the_key_from_the_first_message(api, logs):
    c = _signed_in_client()
    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": _raw(), "anthropic_key": USER_KEY})
        events = []
        while True:
            msg = ws.receive_json()
            events.append(msg)
            if msg["type"] in ("scan_complete", "error"):
                break
    assert events[-1]["type"] == "scan_complete"
    assert events[-1]["data"]["own_key"] is True
    assert api.keys_used() == [USER_KEY]
    _assert_no_key(json.dumps(events), logs.text)


def test_ws_scan_rejects_a_malformed_key_and_a_guest_key(api, logs):
    c = _signed_in_client()
    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": _raw(), "anthropic_key": "nope-" + USER_KEY})
        msg = ws.receive_json()
    assert msg == {"type": "error", "message": userkey.INVALID_MESSAGE}

    with TestClient(app_module.app).websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": _raw(), "anthropic_key": USER_KEY})
        msg = ws.receive_json()
    assert msg == {"type": "error", "message": userkey.GUEST_MESSAGE}
    assert api.seen == []
    _assert_no_key(logs.text)


def test_ws_scan_rejected_key_still_completes_without_ai(api, logs):
    api.status, api.body = 401, _error_body("authentication_error", "invalid x-api-key")
    c = _signed_in_client()
    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": _raw(), "anthropic_key": USER_KEY})
        while True:
            msg = ws.receive_json()
            if msg["type"] in ("scan_complete", "error"):
                break
    assert msg["type"] == "scan_complete"
    assert msg["data"]["ai_key_error"] == userkey.REJECTED_MESSAGE
    assert api.keys_used() == [USER_KEY]
    _assert_no_key(json.dumps(msg), logs.text)


def test_explain_retry_runs_on_own_key_without_a_prior_scan(api, logs):
    c = _signed_in_client()
    scanned = c.post("/api/scan", json={"raw": _raw(), "offline": True}).json()
    assert db.ai_usage(c.user_id)[0] == 0
    r = c.post("/api/explain", json={"case": scanned["case_ticket"]},
               headers={"X-Anthropic-Key": USER_KEY})
    assert r.status_code == 200
    assert api.keys_used() == [USER_KEY]
    assert db.ai_usage(c.user_id)[0] == 0

    api.status, api.body = 401, _error_body("authentication_error", "invalid x-api-key")
    r = c.post("/api/explain", json={"case": scanned["case_ticket"]},
               headers={"X-Anthropic-Key": USER_KEY})
    assert r.status_code == 400
    assert r.json()["detail"] == userkey.REJECTED_MESSAGE
    assert api.keys_used() == [USER_KEY, USER_KEY]
    _assert_no_key(r.text, logs.text)


def test_deep_investigation_uses_own_key_and_skips_the_deep_allowance(
        api, logs, monkeypatch):
    seen = []

    async def fake_investigate(case, open_page, on_step=None, api_key=None):
        seen.append(api_key)
        return {"opinion": {"risk_score": 95, "confidence": "HIGH",
                            "summary": "Investigated.", "actions": []},
                "steps": []}

    monkeypatch.setattr(app_module.agent, "investigate", fake_investigate)
    monkeypatch.setattr(app_module, "_DEEP_DAILY_LIMIT", 0)
    c = _signed_in_client()
    case = c.post("/api/scan", json={"raw": _raw(), "offline": True}).json()
    case.pop("report_markdown", None)

    with c.websocket_connect("/ws/investigate") as ws:
        ws.send_json({"case": case["case_ticket"], "anthropic_key": USER_KEY})
        while True:
            msg = ws.receive_json()
            if msg["type"] in ("investigation_complete", "error", "quota"):
                break
    assert msg["type"] == "investigation_complete"
    assert msg["data"]["deep_uses_left"] is None
    assert len(seen) == 1 and seen[0].reveal() == USER_KEY
    assert db.deep_usage(c.user_id)[0] == 0
    _assert_no_key(json.dumps(msg), logs.text)

    # Without the key the (zero) allowance applies as before.
    with c.websocket_connect("/ws/investigate") as ws:
        ws.send_json({"case": case["case_ticket"]})
        msg = ws.receive_json()
        if msg["type"] == "investigation_started":
            msg = ws.receive_json()
    assert msg["type"] == "quota"


def test_deep_investigation_rejected_key_message(api, logs):
    api.status, api.body = 401, _error_body("authentication_error", "invalid x-api-key")
    c = _signed_in_client()
    case = c.post("/api/scan", json={"raw": _raw(), "offline": True}).json()
    case.pop("report_markdown", None)
    with c.websocket_connect("/ws/investigate") as ws:
        ws.send_json({"case": case["case_ticket"], "anthropic_key": USER_KEY})
        while True:
            msg = ws.receive_json()
            if msg["type"] in ("investigation_complete", "error", "quota"):
                break
    assert msg == {"type": "error", "message": userkey.REJECTED_MESSAGE}
    assert api.keys_used() == [USER_KEY]
    _assert_no_key(logs.text)


# ------------------------------------------------------------ the AI modules

def test_analyze_case_sends_only_the_given_key(api):
    case = {"kind": "email", "score": 50, "headers": {}, "findings": [], "urls": []}
    ai.analyze_case(case, api_key=userkey.parse(USER_KEY))
    ai.analyze_case(case)
    assert api.keys_used() == [USER_KEY, SERVER_KEY]


def test_agent_sends_only_the_given_key_even_with_its_own_server_key(api, monkeypatch):
    monkeypatch.setenv("REPORTIT_AGENT_API_KEY", "sk-ant-api03-" + "AgentKey" * 6)
    case = {"kind": "email", "score": 50, "headers": {}, "findings": [], "urls": [],
            "sandbox": []}

    async def open_page(url):
        raise AssertionError("no tools in this test")

    result = asyncio.run(agent.investigate(case, open_page,
                                           api_key=userkey.parse(USER_KEY)))
    assert result["opinion"]["risk_score"] == 90
    assert api.keys_used() == [USER_KEY]

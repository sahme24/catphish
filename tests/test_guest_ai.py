"""Guest reviews, cross-transport quota and same-browser sign-in."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

import app as app_module
from threadline import db, scanner, stats

from quick_db import no_disk_wait

REAL_ANALYZE = app_module.ai.analyze_case
PAYLOAD = {"raw": "From: customer@example.org\n\nPlease check the invoice."}


@pytest.fixture
def guest(monkeypatch, tmp_path, request):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "guest.db"))
    no_disk_wait(monkeypatch, request)
    db.init_db()
    monkeypatch.setattr(scanner, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    # Below the 10 scans a minute one person may start.
    monkeypatch.setattr(app_module, "_AI_DAILY_LIMIT", 3)
    review = Mock(return_value={"risk_score": 35, "confidence": "HIGH",
                                "summary": "Double-check.", "actions": []})
    monkeypatch.setattr(app_module.ai, "analyze_case", review)
    return TestClient(app_module.app, base_url="https://testserver"), review


def start_sign_in(client):
    response = client.get("/auth/google", follow_redirects=False)
    return parse_qs(urlparse(response.headers["location"]).query)["state"][0]


def login(client, monkeypatch, email="review@example.org"):
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "client")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "test")
    token, info = Mock(), Mock()
    token.json.return_value = {"id_token": "test"}
    info.json.return_value = {"aud": "client", "email_verified": True,
                              "email": email, "sub": email}
    monkeypatch.setattr(app_module.http, "post", Mock(return_value=token))
    monkeypatch.setattr(app_module.http, "get", Mock(return_value=info))
    response = client.get("/auth/google/callback", params={
        "state": start_sign_in(client), "code": "test"}, follow_redirects=False)
    assert response.headers["location"] == "/dashboard"
    return client.get("/api/my/stats").json()["ai_uses_left"]


def test_a_stuck_database_costs_a_guest_only_the_ai_review(guest, monkeypatch):
    client, review = guest

    def stuck(*args, **kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(db, "reserve_guest_ai", stuck)
    reply = client.post("/api/scan", json=PAYLOAD)
    assert reply.status_code == 200 and reply.json()["verdict_label"]
    assert reply.json()["ai_status"] != "included" and not review.called


def test_cookie_carried_once_and_only_for_this_browser(guest, monkeypatch):
    client, review = guest
    assert client.get("/api/config").json()["guest_ai_available"]
    first = client.post("/api/scan", json=PAYLOAD)
    assert all(flag in first.headers["set-cookie"].lower()
               for flag in ("httponly", "secure", "samesite=lax"))
    assert client.get("/api/config").json()["guest_ai_used"]
    # An older page promised one AI scan a day, so the next one is basic.
    older = client.post("/api/scan", json=PAYLOAD, headers={"X-CatPhish-Guest-AI": "1"})
    assert older.json()["signin_prompt"]
    other = TestClient(app_module.app)
    assert login(other, monkeypatch, "other@example.org") == 3
    assert login(client, monkeypatch) == 2
    assert "__guest_ai" not in client.cookies
    client.cookies.set("__guest_ai", db.utc_day(), domain="testserver.local")
    assert login(client, monkeypatch) == 2
    assert client.post("/api/explain", json={"case": first.json()}).status_code == 403
    for left in (1, 0):
        assert client.post("/api/scan", json=PAYLOAD).json()["uses_left"] == left
    over = client.post("/api/scan", json=PAYLOAD)
    assert over.status_code == 200 and over.json()["ai_status"] == "limit_reached"
    assert review.call_count == 3
    monkeypatch.setenv("REPORTIT_ADMIN_EMAILS", "review@example.org")
    assert client.get("/api/admin/stats").json()["usage"]["guest"] == {
        "ai_scans": 1, "basic_scans": 1, "signin_prompts": 1,
        "signins": 1, "ai_cap_hits": 0}

    class Tomorrow(datetime):
        @classmethod
        def now(cls, tz=None):
            # Just after midnight, still inside the old rolling window.
            return (datetime.now(tz) + timedelta(days=1)).replace(
                hour=0, minute=0, second=0, microsecond=0)

    monkeypatch.setattr(db, "datetime", Tomorrow)
    assert client.get("/api/my/stats").json()["ai_uses_left"] == 3
    assert db.guest_ai_available(1)
    assert other.get("/api/config").json()["anon_scans_left"] == 3
    assert client.post("/api/scan", json=PAYLOAD).json()["uses_left"] == 2


def test_expired_cookie_does_not_charge_new_day(guest, monkeypatch):
    client, _ = guest
    yesterday = datetime.now(timezone.utc) - timedelta(days=1)
    client.cookies.set("__guest_ai", yesterday.date().isoformat())
    assert login(client, monkeypatch) == 3
    assert stats.db_stats()["guest"]["signins"] == 0


@pytest.mark.parametrize("headers", [
    {"origin": "chrome-extension://abc", "X-CatPhish-Guest-AI": "1"},
    {"origin": "moz-extension://abc"},
    {"user-agent": "Mozilla/5.0", "sec-fetch-site": "none"},
])
def test_extension_guests_stay_basic(guest, headers):
    client, review = guest
    result = client.post("/api/scan", json=PAYLOAD, headers=headers).json()
    assert result["ai_status"] == "basic" and "ai_opinion" not in result
    assert "__guest_ai" not in client.cookies
    review.assert_not_called()


def test_cap_falls_back_for_another_network(guest, monkeypatch):
    client, review = guest
    monkeypatch.setattr(app_module, "_GUEST_AI_DAILY_CAP", 1)
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", "on")
    assert client.post("/api/scan", json=PAYLOAD).json()["ai_status"] == "included"
    other = TestClient(app_module.app, headers={"X-Forwarded-For": "192.0.2.1"})
    assert not other.get("/api/config").json()["guest_ai_available"]
    result = other.post("/api/scan", json=PAYLOAD).json()
    assert result["ai_status"] == "unavailable" and not result["signin_prompt"]
    assert result["action_plan"] and "ai_opinion" not in result
    assert "__guest_ai" not in other.cookies
    review.assert_called_once()
    assert stats.db_stats()["guest"]["ai_cap_hits"] == 1


def test_failed_calls_spend_budget_without_claiming_review(guest):
    client, review = guest
    review.side_effect = RuntimeError()
    result = client.post("/api/scan", json=PAYLOAD).json()
    assert result["ai_status"] == "unavailable" and "ai_opinion" not in result
    assert not db.guest_ai_available(1)
    assert "__guest_ai" not in client.cookies


def test_atomic_guest_cap(guest):
    with ThreadPoolExecutor(max_workers=6) as pool:
        days = list(pool.map(db.reserve_guest_ai, [2] * 10))
    assert days.count(db.utc_day()) == 2
    assert stats.db_stats()["guest"]["ai_cap_hits"] == 8


def test_streamed_review_sets_cookie_via_http(guest):
    client, review = guest
    with client.websocket_connect("/ws/scan?guest_ai=1", headers={"origin": "https://testserver"}) as ws:
        ws.send_json(PAYLOAD)
        while (event := ws.receive_json())["type"] != "scan_complete":
            assert event["type"] != "error"
    result = event["data"]
    assert result["ai_opinion"]["summary"] == f"{app_module.ai.NOTE} Double-check."
    response = client.post("/api/guest-ai-cookie", headers={"X-Guest-AI-Day": result["guest_ai_day"]})
    assert response.status_code == 204
    assert client.cookies["__guest_ai"] == db.utc_day()
    older = client.post("/api/scan", json=PAYLOAD, headers={"X-CatPhish-Guest-AI": "1"})
    assert older.json()["signin_prompt"]
    review.assert_called_once()


def test_guest_screenshot_uses_filtered_text_pipeline(guest, monkeypatch):
    client, review = guest
    monkeypatch.setattr(app_module.ocr, "is_available", lambda: True)
    monkeypatch.setattr(app_module.ocr, "try_text", lambda image: "Check your invoice")
    response = client.post("/api/scan/image", headers={"X-CatPhish-Guest-AI": "1"},
                           files={"file": ("sms.png", b"\x89PNG\r\n\x1a\n" + bytes(32), "image/png")})
    assert response.json()["ai_status"] == "included"
    assert client.cookies["__guest_ai"] == db.utc_day()
    review.assert_called_once()


def test_streaming_cap_does_not_announce_ai_start(guest, monkeypatch):
    client, review = guest
    monkeypatch.setattr(app_module, "_GUEST_AI_DAILY_CAP", 0)
    with client.websocket_connect("/ws/scan?guest_ai=1") as ws:
        ws.send_json(PAYLOAD)
        while (event := ws.receive_json())["type"] != "ai_started":
            assert event["type"] not in ("scan_complete", "error")
        assert not event["data"]["enabled"]
        assert ws.receive_json()["data"]["ai_status"] == "unavailable"
    review.assert_not_called()


def test_explicit_basic_choice_never_sends_text(guest):
    client, review = guest
    response = client.post("/api/scan", json=PAYLOAD, headers={"X-CatPhish-Guest-AI": "0"})
    assert response.json()["ai_status"] == "basic"
    assert db.guest_ai_available(1)
    review.assert_not_called()


EXTENSION = {"origin": "chrome-extension://odannfdijmddamkgnfgodpklipcpimoo",
             "X-CatPhish-Guest-AI": "extension-v2", "accept": "application/x-ndjson"}


def _stream(response):
    import json
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["content-type"].startswith("application/x-ndjson")
    return [json.loads(line) for line in response.iter_lines()]


def test_extension_consent_stream_screenshots_and_shared_limit(guest, monkeypatch):
    client, review = guest

    async def visit(case, offline, on_result):
        assert not offline
        await on_result(None, {"_starting": 1, "_total": 1})
        shot = {"final_url": "https://example.org", "landed_on": "example.org",
                "screenshot": "/9j/AAAA", "error": ""}
        await on_result(case.urls[0], shot)
        return [shot]

    monkeypatch.setattr(app_module, "_detonate_case", visit)
    events = _stream(client.post("/api/scan", headers=EXTENSION,
                                 json={"raw": PAYLOAD["raw"] + " https://example.org"}))
    types = [e["type"] for e in events]
    assert types[0] == "accepted"
    assert types[-4:] == ["sandbox_starting", "sandbox_url_result", "ai_started", "scan_complete"]
    assert events[-3]["data"]["loaded"] and events[-3]["data"]["screenshot"] == "/9j/AAAA"
    result = events[-1]["data"]
    assert "screenshot" not in result["sandbox"][0]
    assert result["link_check"] and "investigation" not in result
    assert result["ai_status"] == "included"
    client.post("/api/guest-ai-cookie", headers={"X-Guest-AI-Day": result["guest_ai_day"]})
    again = _stream(client.post("/api/scan", headers=EXTENSION, json=PAYLOAD))
    assert again[-1]["data"]["ai_status"] == "basic"
    assert again[-1]["data"]["signin_prompt"]
    assert not again[-1]["data"]["link_check"]
    review.assert_called_once()
    assert login(client, monkeypatch) == 2


def test_extension_image_uses_stream_and_no_raw_image(guest, monkeypatch):
    client, review = guest
    monkeypatch.setattr(app_module.ocr, "is_available", lambda: True)
    monkeypatch.setattr(app_module.ocr, "try_text", lambda image: "Check an invoice")
    events = _stream(client.post("/api/scan/image", headers=EXTENSION, files={
        "file": ("sms.png", b"\x89PNG\r\n\x1a\n" + b"private-image"*3, "image/png")}))
    assert events[-1]["data"]["ai_status"] == "included"
    assert "private-image" not in str(events) + str(review.call_args)


@pytest.mark.parametrize("marker, headers, ai_scans", [
    ("1", {"origin": "https://testserver"}, 1),
    ("2", {"origin": "https://testserver"}, 3),
    ("extension-v2", {"origin": "chrome-extension://abc"}, 1),
    ("extension-v3", {"origin": "chrome-extension://abc"}, 3),
    ("extension-v4", {"origin": "chrome-extension://abc"}, 3),
    ("shortcut-v2", {}, 3),
    ("0", {}, 0),
    ("extension-v3", {"origin": "https://example.org"}, 0),
    ("extension-v4", {"origin": "https://example.org"}, 0),
    ("shortcut-v2", {"origin": "https://example.org"}, 0),
    ("2", {"origin": "chrome-extension://abc"}, 0),
    ("extension-v9", {"origin": "chrome-extension://abc"}, 0),
])
def test_guests_get_the_ai_scans_their_text_promised(guest, marker, headers, ai_scans):
    client, review = guest
    got = [client.post("/api/scan", json=PAYLOAD,
                       headers={**headers, "X-CatPhish-Guest-AI": marker}).json()
           for _ in range(3)]
    assert [r["ai_status"] for r in got] == ["included"] * ai_scans + ["basic"] * (3 - ai_scans)
    assert [r["link_check"] for r in got] == [True] * ai_scans + [False] * (3 - ai_scans)
    assert review.call_count == ai_scans
    assert client.post("/api/scan", json=PAYLOAD).status_code == 429


def test_web_origin_cannot_use_extension_opt_in(guest):
    client, review = guest
    result = _stream(client.post("/api/scan", headers={**EXTENSION, "origin": "https://example.org"},
                                 json=PAYLOAD))[-1]["data"]
    assert result["ai_status"] == "basic" and not result["link_check"]
    review.assert_not_called()


def test_extension_deep_cannot_use_different_account(guest, monkeypatch):
    client, _ = guest
    login(client, monkeypatch)
    monkeypatch.setattr(app_module.agent, "is_configured", lambda: True)
    case = _stream(client.post("/api/scan", headers=EXTENSION, json=PAYLOAD))[-1]["data"]["investigation"]
    assert "report_markdown" not in case["evidence"]
    headers = {**EXTENSION, "X-CatPhish-Client": "extension-v2"}
    for altered in ({"evidence": case["evidence"] + " "}, {"expires": 0}, {"signature": "abc"}):
        response = client.post("/api/investigate", headers=headers, json={"case": {**case, **altered}})
        assert response.status_code == 403
    client.cookies.clear()
    login(client, monkeypatch, "next@example.org")
    response = client.post("/api/investigate", headers={**EXTENSION, "X-CatPhish-Client": "extension-v2"},
                           json={"case": case})
    assert response.status_code == 403 and "account that scanned" in response.json()["detail"]


def test_extension_deep_requires_login_and_client_marker(guest, monkeypatch):
    client, _ = guest
    payload = {"case": {}}
    assert client.post("/api/investigate", json=payload).status_code == 401
    login(client, monkeypatch)
    assert client.post("/api/investigate", json=payload).status_code == 403
    headers = {"origin": "https://example.org", "X-CatPhish-Client": "extension-v2"}
    assert client.post("/api/investigate", headers=headers, json=payload).status_code == 403
    assert "/api/investigate" in app_module.admission._PATHS


def test_sign_in_only_finishes_in_the_browser_that_started_it(guest, monkeypatch):
    client, _ = guest
    assert login(client, monkeypatch) == 3
    assert "__signin" not in client.cookies

    started = client.get("/auth/google", follow_redirects=False)
    cookie = started.headers["set-cookie"].lower()
    assert all(flag in cookie for flag in ("httponly", "secure", "samesite=lax", "max-age=600"))
    state = parse_qs(urlparse(started.headers["location"]).query)["state"][0]
    link = {"state": state, "code": "test"}

    other = TestClient(app_module.app, base_url="https://testserver")
    start_sign_in(other)    # a different sign-in of their own doesn't help
    for browser in (TestClient(app_module.app, base_url="https://testserver"), other):
        refused = browser.get("/auth/google/callback", params=link, follow_redirects=False)
        assert refused.headers["location"] == "/login?error=state"
        assert browser.get("/api/me").json()["user"] is None
    for bad in ("", "é"):
        refused = client.get("/auth/google/callback", params={"state": bad, "code": "test"},
                             follow_redirects=False)
        assert refused.headers["location"] == "/login?error=state"

    # Nobody else's attempt used it up, and it works once.
    cookies = {"__signin": client.cookies["__signin"]}
    done = client.get("/auth/google/callback", params=link, follow_redirects=False)
    assert done.headers["location"] == "/dashboard"
    again = TestClient(app_module.app, base_url="https://testserver", cookies=cookies)
    assert again.get("/auth/google/callback", params=link,
                     follow_redirects=False).headers["location"] == "/login?error=state"


def _real_review(monkeypatch, replies):
    """The real ai.analyze_case with a second opinion on, against a fake
    client: no network, no key, no cost. Returns the requests it was sent."""
    import json as _json
    from types import SimpleNamespace
    requests = []

    def reply(score):
        return SimpleNamespace(
            stop_reason="end_turn", model="m",
            content=[SimpleNamespace(type="text", text=_json.dumps({
                "risk_score": score, "confidence": "MEDIUM",
                "summary": "Borderline.", "actions": ["Check it."]}))],
            usage=None)

    def create(**kwargs):
        requests.append(kwargs)
        step = replies[len(requests) - 1]
        if isinstance(step, BaseException):
            raise step
        return reply(step)

    ai = app_module.ai
    monkeypatch.setattr(ai, "analyze_case", REAL_ANALYZE)
    monkeypatch.setattr(ai, "_client", lambda key: SimpleNamespace(
        beta=SimpleNamespace(messages=SimpleNamespace(create=create))))
    monkeypatch.setattr(ai, "_MODEL", "claude-haiku-5-5")
    monkeypatch.setattr(ai, "_FAST_MODEL", "")
    monkeypatch.setattr(ai, "should_skip_ai", lambda evidence: False)
    monkeypatch.setenv("REPORTIT_AI_ESCALATE_MODEL", "claude-sonnet-5-6")
    return requests


def _guest_calls_today() -> int:
    return next(n for n in range(0, 10) if db.guest_ai_available(n + 1))


def test_a_guest_with_one_slot_left_never_gets_two_ai_calls(guest, monkeypatch):
    client, _ = guest
    monkeypatch.setattr(app_module, "_GUEST_AI_DAILY_CAP", 1)
    requests = _real_review(monkeypatch, [42, 80])
    result = client.post("/api/scan", json=PAYLOAD).json()
    assert len(requests) == 1
    assert result["ai_status"] == "included"
    assert _guest_calls_today() == 1


def test_a_guest_second_opinion_is_charged_to_the_guest_budget(guest, monkeypatch):
    client, _ = guest
    monkeypatch.setattr(app_module, "_GUEST_AI_DAILY_CAP", 2)
    requests = _real_review(monkeypatch, [42, 80])
    client.post("/api/scan", json=PAYLOAD)
    assert [r["model"] for r in requests] == ["claude-haiku-5-5", "claude-sonnet-5-6"]
    assert _guest_calls_today() == 2


def test_a_guest_retry_and_second_opinion_stay_inside_the_cap(guest, monkeypatch):
    client, _ = guest
    monkeypatch.setattr(app_module, "_GUEST_AI_DAILY_CAP", 2)
    requests = _real_review(monkeypatch, [RuntimeError("overloaded"), 42, 80])
    client.post("/api/scan", json=PAYLOAD)
    assert len(requests) == 2
    assert _guest_calls_today() == 2

"""API smoke tests, run against a temp database, no network calls."""

import contextlib
import hashlib
import os
import re
import subprocess
import sys
import threading
import tempfile

os.environ["THREADLINE_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import app as app_module  # noqa: E402
from threadline import db  # noqa: E402

# Reinitialize the isolated path even if another module imported app first.
db.init_db()
client = TestClient(app_module.app)


_next_user = iter(range(10_000))


def _signed_in_client() -> TestClient:
    """Fresh account per call so AI-quota tests can't leak usage into each
    other via a shared user, the way they would with one fixed email."""
    n = next(_next_user)
    user = db.upsert_google_user(f"tester{n}@example.com", "Tester", f"sub-{n}")
    token = db.create_session(user["id"])
    c = TestClient(app_module.app)
    c.cookies.set("__session", token)
    return c


def test_public_pages_render():
    for path in ("/", "/login", "/scan"):
        r = client.get(path)
        assert r.status_code == 200, path


def test_favicon_ico_serves():
    r = client.get("/favicon.ico")
    assert r.status_code == 200
    assert "icon" in r.headers.get("content-type", "").lower()


def _clear_anon_state():
    with db._connect() as conn:
        conn.execute("DELETE FROM anon_uses")
        conn.execute("DELETE FROM feedback")


def test_every_guest_scan_gets_ai_then_the_daily_limit(monkeypatch):
    client = TestClient(app_module.app)
    _clear_anon_state()
    import threadline.scanner as scanner_module

    from threadline.privacy import is_guest_scan

    guest_flags = []

    def guest_reputation(*args, **kwargs):
        guest_flags.append(is_guest_scan())
        return []

    monkeypatch.setattr(scanner_module, "reputation_findings", guest_reputation)
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    calls = []

    def review(case, **kw):
        calls.append(case)
        return {"risk_score": 0, "confidence": "HIGH", "summary": "Reviewed", "actions": []}

    monkeypatch.setattr(app_module.ai, "analyze_case", review)
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: True)

    shot = {"url": "hxxps://0ffice365-login[.]com/", "landed_on": "", "title": "",
            "threat_level": "none", "threat_signals": [], "observations": []}
    sandbox_calls = []

    async def _sandbox(*a, **kw):
        sandbox_calls.append(1)
        return [shot]
    monkeypatch.setattr(app_module, "_detonate_case", _sandbox)

    before_scans = db.public_stats()["scans"]
    before_anon = db.public_stats()["anon_scans"]
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")

    # The guest review uses the same score floor as an account review.
    r1 = client.post("/api/scan", json={"raw": raw, "offline": False})
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["tier"] == "anonymous"
    assert d1["verdict"] == "MALICIOUS"
    assert d1["score"] == 100 - app_module.ai.MAX_REDUCTION
    # The review ran, but it saw nothing in a scam, so its words don't stand under the warning.
    assert d1["ai_status"] == "included"
    assert d1["ai_opinion"]["summary"].startswith("The other checks of this message call for more care")
    # The free scan is the full scan: links followed and opened in the sandbox.
    assert guest_flags == [False] and sandbox_calls == [1]
    assert d1["sandbox"] and calls[0]["sandbox"] == [shot]
    assert d1["link_check"] is True
    assert client.cookies["__guest_ai"] == db.utc_day()
    assert d1["anon_scans_left"] == app_module._ANON_DAILY_LIMIT - 1
    assert db.public_stats()["scans"] == before_scans
    assert db.public_stats()["anon_scans"] == before_anon + 1

    # Guest scan #2 (WebSocket)
    with client.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": raw, "offline": False})
        events = _drain_ws(ws)
    assert events[-1]["type"] == "scan_complete"
    assert events[-1]["data"]["tier"] == "anonymous"
    second = events[-1]["data"]
    assert second["anon_scans_left"] == 1
    assert second["ai_status"] == "included"
    assert second["ai_opinion"]["summary"].startswith("The other checks of this message call for more care")
    assert second["link_check"] is True
    assert second["action_plan"] and second["verification_step"]
    # And so is the third: every guest scan is the whole scan.
    last = client.post("/api/scan", json={"raw": raw}).json()
    assert last["anon_scans_left"] == 0 and last["ai_status"] == "included"
    assert len(calls) == 3
    assert guest_flags == [False] * 3 and sandbox_calls == [1] * 3

    # The fourth scan hits the IP daily limit on either transport.
    r3 = client.post("/api/scan", json={"raw": raw, "offline": False})
    assert r3.status_code == 429
    assert r3.json()["detail"]["needs_auth"] is True

    with client.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": raw, "offline": False})
        msg = ws.receive_json()
    assert msg["type"] == "error"
    assert msg["needs_auth"] is True


def test_guests_on_one_network_share_their_scans(monkeypatch):
    _clear_anon_state()
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", "on")

    def scan(address):
        return client.post("/api/scan", json={"raw": "Hi, lunch at noon?", "kind": "sms", "offline": True},
                           headers={"X-Forwarded-For": address}).status_code

    used = [scan(f"2001:db8::{n + 1}") for n in range(app_module._ANON_DAILY_LIMIT)]
    assert set(used) == {200}
    assert scan("2001:db8::ffff") == 429
    assert scan("2001:db8:0:1::1") == 200    # the phone next door
    assert scan("2001:db8:1::1") == 200 and scan("198.51.100.1") == 200 and scan("198.51.100.2") == 200


def test_one_address_written_two_ways_shares_its_scans(monkeypatch):
    _clear_anon_state()
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", "on")

    def left(address):
        return client.get("/api/config", headers={"X-Forwarded-For": address}).json()["anon_scans_left"]

    before = left("::ffff:192.0.2.44")
    assert client.post("/api/scan", json={"raw": "Hi, lunch at noon?", "kind": "sms", "offline": True},
                       headers={"X-Forwarded-For": "192.0.2.44"}).status_code == 200
    assert left("192.0.2.44") == left("::ffff:192.0.2.44") == left("::ffff:c000:22c") == before - 1


def test_how_guests_are_counted():
    def key(address):
        return app_module._client_ip_hash(address, {})

    def written(network):
        return app_module.db.scramble(hashlib.sha256(f"catphish-ip:{network}".encode()).hexdigest()[:32])

    # Counts already kept must still be found, so these never change.
    for address in ("1.2.3.4", "198.51.100.7", "testclient"):
        assert key(address) == written(address)
    assert key(None) == written("unknown")
    assert key("::ffff:1.2.3.4") == key("::ffff:102:304") == key("::FFFF:1.2.3.4") == written("1.2.3.4")
    assert key("2001:db8::1") == key("2001:DB8:0:0:ffff::9") == written("2001:db8::/64")
    assert key("2001:db8::1") != key("2001:db8:0:1::1")
    assert key("not:an:address") == written("not:an:address")


def test_trust_proxy_uses_rightmost_xff_against_spoofing(monkeypatch):
    _clear_anon_state()
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", "on")
    raw = (app_module.SAMPLES / "clean-notification.eml").read_text(encoding="utf-8")
    for idx in range(app_module._ANON_DAILY_LIMIT):
        r = client.post(
            "/api/scan",
            json={"raw": raw, "offline": True},
            headers={"X-Forwarded-For": f"198.51.100.{idx + 1}, 203.0.113.9",
                     "X-Real-IP": f"198.51.100.{idx + 1}"},
        )
        assert r.status_code == 200
    blocked = client.post(
        "/api/scan",
        json={"raw": raw, "offline": True},
        headers={"X-Forwarded-For": "198.51.100.99, 203.0.113.9"},
    )
    assert blocked.status_code == 429


def test_skip_obvious_sets_ai_skipped_without_spending_quota(monkeypatch):
    c = _signed_in_client()
    import threadline.scanner as scanner_module

    monkeypatch.setattr(scanner_module, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "analyze_case",
                        lambda case, **kw: (_ for _ in ()).throw(AssertionError("skip_obvious should skip AI")))
    monkeypatch.setenv("REPORTIT_AI_SKIP_OBVIOUS", "on")

    raw = (app_module.SAMPLES / "clean-notification.eml").read_text(encoding="utf-8")
    r = c.post("/api/scan", json={"raw": raw, "offline": False})
    assert r.status_code == 200
    data = r.json()
    assert data.get("ai_skipped") is True
    assert "ai_opinion" not in data
    assert c.get("/api/my/stats").json()["ai_uses_left"] == app_module._AI_DAILY_LIMIT


def test_private_endpoints_still_require_auth():
    assert client.get("/api/history").status_code == 401
    assert client.get("/api/my/stats").status_code == 401
    assert client.post("/api/explain", json={"case": {}}).status_code == 401


def test_scan_roundtrip_and_history():
    c = _signed_in_client()
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    r = c.post("/api/scan", json={"raw": raw, "offline": True})
    assert r.status_code == 200
    case = r.json()
    assert case["verdict"] == "MALICIOUS"
    assert case["recommendations"] and case["report_markdown"]

    history = c.get("/api/history").json()["scans"]
    assert history and history[0]["case_id"] == case["case_id"]


def test_repeat_offender_counts_only_confirmed_scams():
    """The scanner's own MALICIOUS verdicts are never evidence on their own:
    counting them made one false alarm raise every later scan of that sender.
    A sender/domain only becomes a "Repeat offender" once a signed-in account
    confirms a phish on its own scan, and each account counts once.

    Domains are made unique per call so this test doesn't collide with
    scan history left behind by other tests sharing the same database.
    """
    _clear_anon_state()
    n = next(_next_user)
    malicious_raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(
        encoding="utf-8").replace("0ffice365-secure.com", f"evil{n}.example")
    clean_raw = (app_module.SAMPLES / "clean-notification.eml").read_text(
        encoding="utf-8").replace("github.com", f"clean{n}.example")

    def titles(case):
        return {f["title"] for f in case["findings"]}

    first = _signed_in_client()
    case1 = first.post(
        "/api/scan", json={"raw": malicious_raw, "offline": True}).json()
    assert case1["verdict"] == "MALICIOUS"
    assert "Repeat offender" not in titles(case1)

    # Flagged before, but nobody confirmed it: not a repeat offender.
    case2 = _signed_in_client().post(
        "/api/scan", json={"raw": malicious_raw, "offline": True}).json()
    assert "Repeat offender" not in titles(case2)

    # A guest saying "looks right" teaches nothing.
    assert client.post("/api/feedback", json={
        "case_id": case1["case_id"], "verdict": "MALICIOUS",
        "kind": "email", "rating": "accurate"}).status_code == 200
    case3 = _signed_in_client().post(
        "/api/scan", json={"raw": malicious_raw, "offline": True}).json()
    assert "Repeat offender" not in titles(case3)

    # The account that scanned it confirms it: now it counts.
    assert first.post("/api/feedback", json={
        "case_id": case1["case_id"], "verdict": "MALICIOUS",
        "kind": "email", "rating": "accurate"}).status_code == 200
    case4 = _signed_in_client().post(
        "/api/scan", json={"raw": malicious_raw, "offline": True}).json()
    assert "Repeat offender" in titles(case4)

    case5 = _signed_in_client().post(
        "/api/scan", json={"raw": clean_raw, "offline": True}).json()
    assert "Repeat offender" not in titles(case5)
    case6 = _signed_in_client().post(
        "/api/scan", json={"raw": clean_raw, "offline": True}).json()
    assert "Repeat offender" not in titles(case6)
    assert "Known sender" in titles(case6)


def test_wrong_verdict_with_an_answer_confirms_a_phish():
    """"Wrong" on a LIKELY CLEAN case, answered "it was a scam", is a
    confirmed phish; a bare "wrong" confirms nothing."""
    _clear_anon_state()
    n = next(_next_user)
    clean_raw = (app_module.SAMPLES / "clean-notification.eml").read_text(
        encoding="utf-8").replace("github.com", f"sneaky{n}.example")
    owner = _signed_in_client()
    case = owner.post("/api/scan", json={"raw": clean_raw, "offline": True}).json()
    assert case["verdict"] == "LIKELY CLEAN"

    owner.post("/api/feedback", json={
        "case_id": case["case_id"], "verdict": case["verdict"],
        "kind": "email", "rating": "wrong"})
    with db._connect() as conn:
        labels = [r["confirmed_label"] for r in conn.execute(
            "SELECT confirmed_label FROM feedback WHERE case_id = ?",
            (case["case_id"],))]
    assert labels == [""]

    owner.post("/api/feedback", json={
        "case_id": case["case_id"], "verdict": case["verdict"],
        "kind": "email", "rating": "wrong", "correct_label": "phish"})
    later = _signed_in_client().post(
        "/api/scan", json={"raw": clean_raw, "offline": True}).json()
    assert "Repeat offender" in {f["title"] for f in later["findings"]}


def test_feedback_rejects_an_unknown_correct_label():
    r = client.post("/api/feedback", json={
        "case_id": "ABCDEF1234", "verdict": "MALICIOUS", "kind": "email",
        "rating": "wrong", "correct_label": "spam"})
    assert r.status_code == 422


def test_real_brand_domains_never_become_repeat_offenders(monkeypatch):
    """A phish linking to the real microsoft.com must not mark it."""
    seen = []
    monkeypatch.setattr(app_module.db, "prior_sightings",
                        lambda sender, domain: seen.append(domain) or {
                            "sender_total": 0, "sender_bad": 0,
                            "domain_total": 0, "domain_bad": 0})

    class U:
        def __init__(self, domain):
            self.domain = domain
    app_module._sightings_finding("a@b.example", [U("login.microsoftonline.com")])
    app_module._sightings_finding("a@b.example", [U("micr0soft-login.example")])
    assert seen == ["", "micr0soft-login.example"]


def test_ai_score_replaces_heuristic_score(monkeypatch):
    """There's one result, not two: the AI's 0-100 score becomes the
    case's score, the verdict is derived from it, and the advice list is
    recomputed to match, not a second opinion shown next to a conflicting
    top-level badge."""
    c = _signed_in_client()
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "analyze_case", lambda case, **kw: {
        "risk_score": 30, "confidence": "HIGH",
        "summary": "stub", "actions": ["check it yourself"]})

    # This sample is heuristically clean (score 0); the mocked AI sees more.
    raw = (app_module.SAMPLES / "clean-notification.eml").read_text(encoding="utf-8")
    r = c.post("/api/scan", json={"raw": raw})
    assert r.status_code == 200
    case = r.json()

    assert case["score"] == 30
    assert case["verdict"] == "SUSPICIOUS"
    assert case["confidence"] == "HIGH"
    # The AI-side payload carries explanation only, not a rival verdict.
    assert "verdict" not in case["ai_opinion"]
    # A score that warns: our line, then the AI's words, and the steps are the result's.
    assert case["ai_opinion"]["summary"] == f"{app_module.ai.NOTE} stub"
    assert case["ai_opinion"]["actions"] == []
    # Advice matches the FINAL verdict, and the report says it too.
    assert case["recommendations"]
    assert "Be careful" in case["report_markdown"]


def test_ai_cannot_talk_a_phish_down_to_clean(monkeypatch):
    """The message text now reaches the model, and a phishing email can
    contain text telling an AI it's safe. However the AI is persuaded, it
    may only pull the score MAX_REDUCTION points below the heuristics, so
    a message the checks scored 100 stays MALICIOUS."""
    c = _signed_in_client()
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "analyze_case", lambda case, **kw: {
        "risk_score": 2, "confidence": "HIGH",
        "summary": "stub", "actions": []})

    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    case = c.post("/api/scan", json={"raw": raw}).json()

    assert case["score"] == 100 - app_module.ai.MAX_REDUCTION
    assert case["verdict"] == "MALICIOUS"
    # Overruled by the floor, so the shown number isn't one it stood behind.
    assert case["confidence"] == "LOW"


def test_basic_scans_carry_on_after_the_daily_ai_scans(monkeypatch):
    """Running out of AI scans used to block a signed-in person with a 429
    while a guest's basic scans carried on. Now the scan runs without the AI
    and without opening links, and says so."""
    import threadline.scanner as scanner_module

    from threadline.privacy import is_guest_scan

    c = _signed_in_client()
    # Below the 10 scans a minute one person may start.
    monkeypatch.setattr(app_module, "_AI_DAILY_LIMIT", 3)
    calls, visits, no_visit_flags = [], [], []

    def review(case, **kw):
        calls.append(case)
        return {"risk_score": 90, "confidence": "HIGH", "summary": "stub", "actions": []}

    async def visit(*a, **kw):
        visits.append(1)
        return []

    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "analyze_case", review)
    monkeypatch.setattr(app_module, "_detonate_case", visit)
    monkeypatch.setattr(scanner_module, "reputation_findings",
                        lambda *a, **kw: no_visit_flags.append(is_guest_scan()) or [])

    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    limit = app_module._AI_DAILY_LIMIT
    allowed = [c.post("/api/scan", json={"raw": raw}) for _ in range(limit)]
    assert all(r.status_code == 200 for r in allowed)
    assert all(r.json()["verdict"] == "MALICIOUS" for r in allowed)
    assert allowed[-1].json()["uses_left"] == 0
    assert "ai_status" not in allowed[-1].json()

    basic = [c.post("/api/scan", json={"raw": raw}) for _ in range(2)]
    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": raw})
        events = _drain_ws(ws)
    started = next(e for e in events if e["type"] == "ai_started")
    assert started["data"]["limit_reached"] and not started["data"]["enabled"]
    for case in [r.json() for r in basic] + [events[-1]["data"]]:
        assert case["tier"] == "signed_in"
        assert case["ai_status"] == "limit_reached"
        assert case["uses_left"] == 0 and case["refresh_at"]
        assert case["link_check"] is False
        assert "ai_opinion" not in case
        assert case["verdict"] == "MALICIOUS" and case["action_plan"]

    # Nothing was spent, no page was opened, and the cap itself is unchanged.
    user_id = c.get("/api/me").json()["user"]["id"]
    assert db.ai_usage(user_id)[0] == limit
    assert len(calls) == limit and len(visits) == limit
    assert no_visit_flags == [False] * limit + [True] * 3
    # The same message scanned again soon after is one line in the history,
    # and it keeps the most serious result of all of them.
    history = c.get("/api/history").json()["scans"]
    assert len(history) == 1
    assert (history[0]["verdict"], history[0]["outcome"]) == ("MALICIOUS", "likely_scam")

    # Offline mode never touches the AI, so nothing about it changes.
    offline = c.post("/api/scan", json={"raw": raw, "offline": True}).json()
    assert "ai_status" not in offline


def test_last_ai_scan_spent_mid_scan_still_gives_a_result(monkeypatch):
    c = _signed_in_client()
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "analyze_case", lambda *a, **kw: 1 / 0)
    monkeypatch.setattr(app_module.db, "reserve_paid_use", lambda *a: "account")
    r = c.post("/api/scan", json={"raw": "From: a@example.org\n\nHello"})
    assert r.status_code == 200
    assert r.json()["ai_status"] == "limit_reached"


def test_explain_retry_does_not_spend_quota(monkeypatch):
    """/api/explain retries the AI portion of an already-scanned case; it
    must not re-check or consume the scan quota, since that's spent once
    when the scan itself runs. It does, however, require that a scan
    actually happened: with no recorded AI use there's nothing to retry,
    and an ungated endpoint would be a free side door to the AI."""
    c = _signed_in_client()
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "analyze_case", lambda case, **kw: {
        "risk_score": 90, "confidence": "HIGH",
        "summary": "stub", "actions": []})

    # No scan yet -> nothing to retry.
    user_id = c.get("/api/me").json()["user"]["id"]
    never_scanned = app_module._case_ticket(user_id, app_module.scan("From: a@b.example\n\nHi", offline=True).to_dict())
    assert c.post("/api/explain", json={"case": never_scanned}).status_code == 400

    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    scanned = c.post("/api/scan", json={"raw": raw})
    assert scanned.status_code == 200
    payload = {"case": scanned.json()["case_ticket"]}

    # Retries have a separate cap so they cannot bypass the paid budget.
    responses = [c.post("/api/explain", json=payload)
                 for _ in range(app_module._AI_RETRY_LIMIT)]
    assert c.post("/api/explain", json=payload).status_code == 429
    assert db.ai_usage(c.get("/api/me").json()["user"]["id"])[0] == 1
    assert all(r.status_code == 200 for r in responses)
    assert all("uses_left" not in r.json() for r in responses)


def test_explain_retry_updates_the_report_and_history(monkeypatch):
    # Before the fix a retry changed only the badge: the report a person
    # downloads to send to their bank still said the old score, with no AI
    # summary, and Case History disagreed with the screen.
    c = _signed_in_client()
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    scanned = c.post("/api/scan", json={"raw": raw, "offline": True}).json()

    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    db.record_ai_use(c.get("/api/me").json()["user"]["id"])
    monkeypatch.setattr(app_module.ai, "analyze_case", lambda case, **kw: {
        "risk_score": 97, "confidence": "HIGH",
        "summary": "Retry summary text", "actions": ["Delete it"]})
    r = c.post("/api/explain", json={"case": scanned["case_ticket"]})

    assert r.status_code == 200
    body = r.json()
    assert body["score"] == 97
    assert "97/100" in body["report_markdown"]
    assert "Retry summary text" in body["report_markdown"]
    assert len(body["recommendations"]) > 0
    newest = c.get("/api/history").json()["scans"][0]
    assert newest["score"] == 97


def test_explain_rejects_a_malformed_case(monkeypatch):
    # A case this server didn't make is refused before it can spend an AI
    # call, and it must not blame the AI with a 502.
    c = _signed_in_client()
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    db.record_ai_use(c.get("/api/me").json()["user"]["id"])
    calls = []
    monkeypatch.setattr(app_module.ai, "analyze_case", lambda case, **kw: calls.append(case))
    r = c.post("/api/explain", json={"case": {"verdict": "MALICIOUS", "score": 80}})
    assert r.status_code == 403
    assert calls == []


def test_personal_dashboard_stats():
    c = _signed_in_client()
    s = c.get("/api/my/stats").json()
    assert {"scans", "malicious", "suspicious", "clean",
            "ai_uses_left", "ai_limit", "recent", "instance"} <= s.keys()
    assert {"scans", "users", "threats"} <= s["instance"].keys()


def test_public_stats_expose_threats():
    s = client.get("/api/stats").json()
    assert "threats" in s and s["threats"] >= 0


# ------------------------------------------------------------- security

def test_security_headers_on_every_response():
    r = client.get("/")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["Referrer-Policy"] == "no-referrer"


def test_android_share_files_are_served_from_the_root():
    # The worker can only answer /share if it is served from the root, and
    # browsers refuse a worker that isn't sent as JavaScript.
    sw = client.get("/sw.js")
    assert sw.status_code == 200
    assert sw.headers["Content-Type"].startswith("text/javascript")

    manifest = client.get("/manifest.webmanifest")
    assert manifest.headers["Content-Type"].startswith("application/manifest+json")
    target = manifest.json()["share_target"]
    # POST, never GET: a GET share would put the message in the address and
    # so in the server's log.
    assert (target["action"], target["method"]) == ("/share", "POST")
    for icon in manifest.json()["icons"]:
        assert client.get(icon["src"]).status_code == 200, icon["src"]


def test_a_share_that_reaches_the_server_is_not_processed():
    r = client.post("/share", data={"text": "secret message"},
                    follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["Location"] == "/scan?shared=failed"


def test_api_responses_are_never_cacheable():
    # Behind a CDN, a cached per-user API response served to the wrong
    # person is a cross-user data leak. Every /api/ response must opt out.
    for path in ("/api/me", "/api/stats", "/api/config"):
        assert client.get(path).headers["Cache-Control"] == "no-store", path


def test_pages_and_static_files_revalidate():
    # With no Cache-Control a browser guesses how long to keep a file, so
    # after a deploy a returning visitor could get the new HTML with the old
    # stylesheet and a broken layout. no-cache makes it check first.
    for path in ("/", "/static/theme.css", "/static/shared.js"):
        assert client.get(path).headers["Cache-Control"] == "no-cache", path


def test_oversized_scan_rejected():
    c = _signed_in_client()
    r = c.post("/api/scan", json={"raw": "x" * 2_000_000, "offline": True})
    assert r.status_code == 413


def test_history_is_isolated_between_users():
    """User B must never see user A's cases: every history/stats query is
    scoped to the session's own user id."""
    a, b = _signed_in_client(), _signed_in_client()
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    case = a.post("/api/scan", json={"raw": raw, "offline": True}).json()

    a_ids = {s["case_id"] for s in a.get("/api/history").json()["scans"]}
    b_ids = {s["case_id"] for s in b.get("/api/history").json()["scans"]}
    assert case["case_id"] in a_ids
    assert case["case_id"] not in b_ids
    assert b.get("/api/my/stats").json()["scans"] == 0


# ------------------------------------------------- streaming scan (websocket)

@contextlib.asynccontextmanager
async def _fake_browser():
    """Stands in for a real Chromium so detonation paths can be exercised
    on a machine with no browser installed."""
    yield object()


def _drain_ws(ws) -> list[dict]:
    """Collect every event up to and including the terminal one."""
    events = []
    while True:
        msg = ws.receive_json()
        events.append(msg)
        if msg["type"] in ("scan_complete", "error"):
            return events


def test_ws_scan_streams_stages_then_the_same_case_as_post():
    """The streaming endpoint is the POST endpoint with progress events in
    front of it: the stages must arrive in order and the final case must
    match what /api/scan produces for the same message."""
    c = _signed_in_client()
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")

    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": raw, "offline": True})
        events = _drain_ws(ws)

    kinds = [e["type"] for e in events]
    assert kinds[-1] == "scan_complete"
    # The progress callback fires from a worker thread; if it were dropped
    # (e.g. an un-awaited coroutine) these stages would simply never arrive.
    for stage in ("parse_started", "urls_extracted",
                  "reputation_check_started", "reputation_check_completed"):
        assert stage in kinds, f"missing {stage}: {kinds}"
    assert kinds.index("parse_started") < kinds.index("urls_extracted")
    assert kinds.index("urls_extracted") < kinds.index("reputation_check_started")

    urls_event = events[kinds.index("urls_extracted")]["data"]
    assert urls_event["count"] >= 1
    assert urls_event["urls"][0]["domain"]

    case = events[-1]["data"]
    expected = _signed_in_client().post(
        "/api/scan", json={"raw": raw, "offline": True}).json()
    assert case["verdict"] == expected["verdict"] == "MALICIOUS"
    assert case["score"] == expected["score"]
    assert case["report_markdown"]

    # ...and it landed in history, same as a POST scan would.
    assert any(s["case_id"] == case["case_id"]
               for s in c.get("/api/history").json()["scans"])


def test_ws_scan_skips_sandbox_when_playwright_is_missing(monkeypatch):
    """Playwright is an optional dependency: with no browser installed the
    scan must still finish rather than erroring or hanging on that stage."""
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    c = _signed_in_client()
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")

    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": raw, "offline": False})
        events = _drain_ws(ws)

    kinds = [e["type"] for e in events]
    assert kinds[-1] == "scan_complete"
    assert "sandbox_starting" not in kinds
    assert "sandbox" not in events[-1]["data"]


def test_ws_scan_offline_never_opens_links(monkeypatch):
    """Offline mode is a promise that nothing leaves this machine, so it must
    suppress detonation even when a browser IS available."""
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: True)

    async def _boom(*a, **kw):
        raise AssertionError("offline scan attempted to open a link")
    monkeypatch.setattr(app_module.sandbox, "detonate", _boom)

    c = _signed_in_client()
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": raw, "offline": True})
        events = _drain_ws(ws)
    assert events[-1]["type"] == "scan_complete"


def test_ws_scan_detonation_findings_change_the_verdict(monkeypatch):
    """A sandbox hit has to actually move the case: its finding is added and
    the score/verdict recomputed, not left at the pre-sandbox value."""
    # This checks the heuristic recompute, so the AI is switched off. With a
    # real API key on the machine it would otherwise review this made-up
    # case (a GitHub link "landing" on evil.example), rightly doubt it, and
    # the result would vary run to run.
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: False)
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: True)
    monkeypatch.setattr(app_module.sandbox, "browser_session", _fake_browser)

    async def _fake(url, timeout_ms=0, browser=None, **kwargs):
        return {"url": url, "landed_on": "evil.example", "title": "Sign in",
                "threat_level": "malicious", "screenshot": None, "error": "",
                "threat_signals": ["asks for credentials on a domain the link "
                                   "didn't claim to go to"],
                "observations": ["collects password"]}
    monkeypatch.setattr(app_module.sandbox, "detonate", _fake)

    c = _signed_in_client()
    raw = (app_module.SAMPLES / "clean-notification.eml").read_text(encoding="utf-8")
    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": raw, "offline": False})
        events = _drain_ws(ws)

    kinds = [e["type"] for e in events]
    assert "sandbox_starting" in kinds
    assert "sandbox_url_result" in kinds

    case = events[-1]["data"]
    assert any(f["category"] == "sandbox" for f in case["findings"])
    assert case["verdict"] in ("SUSPICIOUS", "MALICIOUS")
    # Screenshots are streamed for display but must not bloat the stored case.
    assert all("screenshot" not in entry for entry in case["sandbox"])


def test_post_scan_also_detonates_links(monkeypatch):
    """Firebase Hosting doesn't forward websocket upgrades, so for anyone on
    the public domain the POST endpoint is the only path that runs. Gating
    detonation on the transport would make the sandbox unreachable for real
    users, so /api/scan has to detonate too."""
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: True)
    monkeypatch.setattr(app_module.sandbox, "browser_session", _fake_browser)

    async def _fake(url, timeout_ms=0, browser=None, **kwargs):
        return {"url": url, "landed_on": "evil.example", "title": "Sign in",
                "threat_level": "malicious", "error": "",
                "screenshot": "Zm9v", "observations": ["collects password"],
                "threat_signals": ["asks for credentials on a domain the link "
                                   "didn't claim to go to"]}
    monkeypatch.setattr(app_module.sandbox, "detonate", _fake)

    c = _signed_in_client()
    raw = (app_module.SAMPLES / "clean-notification.eml").read_text(encoding="utf-8")
    case = c.post("/api/scan", json={"raw": raw, "offline": False}).json()

    assert any(f["category"] == "sandbox" for f in case["findings"])
    assert case["verdict"] in ("SUSPICIOUS", "MALICIOUS")
    assert case["sandbox"] and "screenshot" not in case["sandbox"][0]
    # Screenshots ride alongside for display rather than inside the case.
    assert case["sandbox_screenshots"][0]["screenshot"] == "Zm9v"


def test_post_scan_offline_never_opens_links(monkeypatch):
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: True)
    monkeypatch.setattr(app_module.sandbox, "browser_session", _fake_browser)

    async def _boom(*a, **kw):
        raise AssertionError("offline scan attempted to open a link")
    monkeypatch.setattr(app_module.sandbox, "detonate", _boom)

    c = _signed_in_client()
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    r = c.post("/api/scan", json={"raw": raw, "offline": True})
    assert r.status_code == 200
    assert "sandbox" not in r.json()


def test_ws_scan_rejects_oversized_input():
    c = _signed_in_client()
    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": "x" * 2_000_000, "offline": True})
        msg = ws.receive_json()
    assert msg["type"] == "error"
    assert "too large" in msg["message"]


def test_scan_rejects_an_unknown_kind():
    # "fax" used to be scanned silently as an email, so a client bug would
    # get a confident verdict for the wrong kind of message instead of an
    # error that names the field.
    c = _signed_in_client()
    r = c.post("/api/scan", json={"raw": "hi", "kind": "fax", "offline": True})
    assert r.status_code == 422


def test_ws_scan_rejects_non_text_input():
    # The socket reads raw JSON with no model in front of it. A number in
    # "raw" crashed the handler on .strip() and dropped the connection with
    # no message; the user must get a readable error instead.
    c = _signed_in_client()
    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": 12345, "offline": True})
        msg = ws.receive_json()
    assert msg["type"] == "error"
    assert "text" in msg["message"]


def test_ws_scan_rejects_an_unknown_kind():
    # Same rule as the POST endpoint, so the two transports can't disagree
    # about what counts as a valid scan.
    c = _signed_in_client()
    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": "hi", "kind": "fax", "offline": True})
        msg = ws.receive_json()
    assert msg["type"] == "error"


def test_ws_investigate_requires_auth():
    # The agent spends real money per run; an anonymous socket must be
    # closed before it can ask for anything.
    from starlette.websockets import WebSocketDisconnect
    closed_with = None
    try:
        with client.websocket_connect("/ws/investigate") as ws:
            ws.receive_json()
    except WebSocketDisconnect as e:
        closed_with = e.code
    assert closed_with == 1008


def test_ws_investigate_rejects_a_malformed_case():
    # A case this server didn't make is refused before any AI call is made.
    c = _signed_in_client()
    with c.websocket_connect("/ws/investigate") as ws:
        ws.send_json({"case": {"score": 50}})
        msg = ws.receive_json()
    assert msg["type"] == "error"
    assert msg["message"] == app_module._CASE_REFUSED


def test_ws_investigate_enforces_its_own_daily_allowance():
    # Deep investigations cost several scans' worth each, so they have a
    # separate, smaller allowance. Once it's used, the next request is
    # refused with the time a slot frees up, without running the agent.
    c = _signed_in_client()
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    case = c.post("/api/scan", json={"raw": raw, "offline": True}).json()
    user_id = c.get("/api/me").json()["user"]["id"]
    for _ in range(app_module._DEEP_DAILY_LIMIT):
        db.record_deep_use(user_id)

    had_key = os.environ.get("REPORTIT_AGENT_API_KEY")
    os.environ["REPORTIT_AGENT_API_KEY"] = "test-key-never-used"
    try:
        with c.websocket_connect("/ws/investigate") as ws:
            ws.send_json({"case": case["case_ticket"]})
            msg = ws.receive_json()
    finally:
        if had_key is None:
            del os.environ["REPORTIT_AGENT_API_KEY"]
        else:
            os.environ["REPORTIT_AGENT_API_KEY"] = had_key
    assert msg["type"] == "quota"
    assert msg["refresh_at"] is not None
    assert msg["message"] == "You've used today's deep investigations."   # no number


def test_config_says_whether_deep_investigation_is_available():
    # The page hides the button when the agent isn't set up, so the flag
    # and the allowance have to be in the public config.
    cfg = client.get("/api/config").json()
    assert "deep" in cfg
    assert cfg["deep_daily_limit"] == app_module._DEEP_DAILY_LIMIT
    assert cfg["anon_daily_limit"] == app_module._ANON_DAILY_LIMIT


def test_feedback_endpoint_records_without_storing_body_and_rate_limits():
    _clear_anon_state()
    before_fb = db.public_stats()["feedback"]
    r = client.post("/api/feedback", json={
        "case_id": "ABC123", "verdict": "MALICIOUS", "kind": "sms",
        "rating": "wrong", "note": "Legitimate bank alert",
    })
    assert r.status_code == 200
    assert r.json() == {"ok": True}
    assert db.public_stats()["feedback"] == before_fb + 1

    bad = client.post("/api/feedback", json={
        "case_id": "ABC123", "verdict": "BOGUS", "kind": "sms",
        "rating": "wrong", "note": "",
    })
    assert bad.status_code == 400

    bad_id = client.post("/api/feedback", json={
        "case_id": "../bad id!", "verdict": "MALICIOUS", "kind": "sms",
        "rating": "wrong", "note": "",
    })
    assert bad_id.status_code == 400

    for _ in range(app_module._FEEDBACK_DAILY_LIMIT - 1):
        assert client.post("/api/feedback", json={
            "case_id": "ABC123", "verdict": "SUSPICIOUS", "kind": "email",
            "rating": "accurate", "note": "",
        }).status_code == 200
    limited = client.post("/api/feedback", json={
        "case_id": "ABC123", "verdict": "SUSPICIOUS", "kind": "email",
        "rating": "accurate", "note": "",
    })
    assert limited.status_code == 429


def test_expired_sessions_are_purged():
    n = next(_next_user)
    user = db.upsert_google_user(f"purge{n}@example.com", "Purge", f"sub-p{n}")
    token = db.create_session(user["id"])
    with db._connect() as conn:
        conn.execute("UPDATE sessions SET expires_at = '2000-01-01T00:00:00'"
                     " WHERE token = ?", (token,))
    db.purge_stale()
    assert db.user_for_session(token) is None
    with db._connect() as conn:
        row = conn.execute("SELECT 1 FROM sessions WHERE token = ?",
                           (token,)).fetchone()
    assert row is None


def test_healthz_is_open_and_touches_nothing():
    # Docker restarts the container when this check fails, so it must depend
    # on nothing that can break independently of the process being alive: no
    # session, no database, no outbound API. If it ever starts requiring
    # auth or a DB read, a bad API key or a locked database would look like
    # a dead app and trigger a restart loop mid-scan.
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_healthz_is_exempt_from_the_canonical_host_redirect():
    # The health check is called from inside the container as
    # http://localhost:8080/healthz. Every other path 308s to the canonical
    # domain, and if /healthz did too the probe would be testing DNS, TLS
    # and the reverse proxy instead of the process, and would fail on a
    # brand-new VM before the certificate exists.
    original = app_module._CANONICAL_HOST
    app_module._CANONICAL_HOST = "catphish.example.com"
    try:
        health = client.get("/healthz", follow_redirects=False)
        other = client.get("/login", follow_redirects=False)
    finally:
        app_module._CANONICAL_HOST = original
    assert health.status_code == 200
    assert other.status_code == 308


_MINI_PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


def test_scan_image_ocr_guest_and_validation(monkeypatch):
    _clear_anon_state()
    monkeypatch.setattr(app_module.ocr, "is_available", lambda: True)
    monkeypatch.setattr(
        app_module.ocr,
        "try_text",
        lambda raw: "CRA: Your tax refund is ready. Verify urgently at https://cra-refund-pay.top/login",
    )

    # Non-multipart rejected
    r_bad_ct = client.post("/api/scan/image", content=b"hi", headers={"Content-Type": "text/plain"})
    assert r_bad_ct.status_code == 415

    # Non-image MIME rejected
    r_txt = client.post(
        "/api/scan/image",
        files={"file": ("note.txt", b"hello", "text/plain")},
    )
    assert r_txt.status_code == 415

    # Fake image MIME with bad magic bytes rejected
    r_fake = client.post(
        "/api/scan/image",
        files={"file": ("fake.png", b"not actually a png", "image/png")},
    )
    assert r_fake.status_code == 415

    # Missing file field rejected
    r_missing = client.post(
        "/api/scan/image",
        files={"other": ("x.png", _MINI_PNG, "image/png")},
    )
    assert r_missing.status_code == 422

    # Oversized payload rejected before OCR
    r_big = client.post(
        "/api/scan/image",
        files={"file": ("huge.png", _MINI_PNG + b"0" * (5 * 1024 * 1024 + 100), "image/png")},
    )
    assert r_big.status_code == 413

    # OCR unavailable returns 503 and does NOT consume guest quota
    monkeypatch.setattr(app_module.ocr, "is_available", lambda: False)
    r_no_ocr = client.post(
        "/api/scan/image",
        files={"file": ("sms.png", _MINI_PNG, "image/png")},
        data={"offline": "true"},
    )
    assert r_no_ocr.status_code == 503

    # Valid guest screenshot scans run deterministically and count against guest quota
    monkeypatch.setattr(app_module.ocr, "is_available", lambda: True)
    r1 = client.post(
        "/api/scan/image",
        files={"file": ("sms.png", _MINI_PNG, "image/png")},
        data={"sender": "+18735550193", "offline": "true"},
    )
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["kind"] == "sms"
    assert d1["tier"] == "anonymous"
    assert d1["verdict"] in ("MALICIOUS", "SUSPICIOUS")
    assert d1["anon_scans_left"] == app_module._ANON_DAILY_LIMIT - 1

    # The screenshot endpoint uses the same three guest slots.
    r2 = client.post(
        "/api/scan/image",
        files={"file": ("sms.png", _MINI_PNG, "image/png")},
        data={"offline": "true"},
    )
    assert r2.status_code == 200
    assert r2.json()["anon_scans_left"] == 1
    assert client.post("/api/scan", json={"raw": "hello", "offline": True}).is_success

    r3 = client.post(
        "/api/scan/image",
        files={"file": ("sms.png", _MINI_PNG, "image/png")},
        data={"offline": "true"},
    )
    assert r3.status_code == 429
    assert r3.json()["detail"]["needs_auth"] is True

    # Signed-in empty OCR text returns 422
    monkeypatch.setattr(app_module.ocr, "try_text", lambda raw: "   ")
    c = _signed_in_client()
    r_empty = c.post(
        "/api/scan/image",
        files={"file": ("blank.png", _MINI_PNG, "image/png")},
        data={"offline": "true"},
    )
    assert r_empty.status_code == 422
    assert "sharper image" in r_empty.json()["detail"]

    # A picture that took too long to read isn't a blurry one.
    monkeypatch.setattr(app_module.ocr, "try_text", lambda raw: None)
    r_slow = c.post(
        "/api/scan/image",
        files={"file": ("slow.png", _MINI_PNG, "image/png")},
        data={"offline": "true"},
    )
    assert r_slow.status_code == 422
    assert "took too long" in r_slow.json()["detail"]


def test_capacity_shared_across_guests_accounts_and_transports(monkeypatch):
    from threadline.admission import _BUSY

    _clear_anon_state()
    budget = app_module.app.state.work_budget
    monkeypatch.setattr(budget, "slots", 1)
    monkeypatch.setattr(budget, "waiters", 0)    # nobody waits, so the answer comes at once
    signed = _signed_in_client()
    scanning, finish = threading.Event(), threading.Event()
    real = app_module.scan

    def slow(*args, **kwargs):
        scanning.set()
        finish.wait(20)
        return real(*args, **kwargs)

    monkeypatch.setattr(app_module, "scan", slow)
    with client.websocket_connect("/ws/scan") as busy:
        # A real scan holds the only place, even against the caller's own key.
        busy.send_json({"raw": "From: a@example.org\n\nHello", "offline": True})
        assert scanning.wait(10)
        for path in ("/api/scan", "/api/scan/image", "/api/explain", "/api/inbound/email"):
            response = signed.post(path, json={}, headers={"X-Anthropic-Key": "sk-ant-" + "a" * 30})
            assert response.status_code == 429
            assert response.headers["Retry-After"] == "5"
        with signed.websocket_connect("/ws/investigate") as ws:
            ws.send_json({"case": {}})
            assert ws.receive_json() == {"type": "error", "message": _BUSY}
        assert signed.get("/healthz").status_code == 200
        finish.set()
        assert _drain_ws(busy)[-1]["type"] == "scan_complete"
    # The finished scan also released its slot.
    assert signed.post("/api/scan", json={"raw": "hello", "offline": True}).status_code == 200


def test_caller_limit_follows_account_and_expires(monkeypatch):
    import time

    from threadline import admission

    budget = app_module.app.state.work_budget
    monkeypatch.setattr(budget, "per_caller", 1)
    c = _signed_in_client()
    raw = {"raw": "From: sender@example.org\n\nHello", "offline": True}
    assert c.post("/api/scan", json=raw).status_code == 200
    with c.websocket_connect("/ws/scan") as ws:
        assert "wait a minute" in ws.receive_json()["message"]
    other = _signed_in_client()
    assert other.post("/api/scan", json=raw).status_code == 200
    now = time.monotonic()
    from types import SimpleNamespace
    monkeypatch.setattr(admission, "time", SimpleNamespace(monotonic=lambda: now + 61))
    assert c.post("/api/scan", json=raw).status_code == 200


def test_oversized_wire_body_rejected_before_json_parse(monkeypatch):
    from threadline import admission

    monkeypatch.setattr(admission, "_BODY_BYTES", 12)
    r = client.post("/api/scan", content=iter([b"x" * 10, b"y" * 10]),
                    headers={"Content-Type": "application/json"})
    assert r.status_code == 413


def test_shared_ai_budget_rejects_retry_and_scan_before_provider(monkeypatch):
    import threadline.scanner as scanner

    c = _signed_in_client()
    monkeypatch.setattr(app_module, "_SERVER_AI_LIMIT", 0)
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "should_skip_ai", lambda case: False)
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(scanner, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(app_module.ai, "analyze_case",
                        lambda *a, **kw: (_ for _ in ()).throw(AssertionError()))
    payload = {"raw": "From: sender@example.org\n\nHello"}
    # A scan goes on without its AI review, and says only our checks looked.
    scan = c.post("/api/scan", json=payload).json()
    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json(payload)
        streamed = _drain_ws(ws)[-1]["data"]
    for result in (scan, streamed):
        assert "ai_opinion" not in result and result["outcome"]["label"] == "Nothing found by our checks"
    case = c.post("/api/scan", json={**payload, "offline": True}).json()
    db.record_ai_use(c.get("/api/me").json()["user"]["id"])
    assert c.post("/api/explain", json={"case": case["case_ticket"]}).status_code == 429


def test_iphone_shortcut_link_must_be_an_icloud_shortcut(monkeypatch):
    def link(url):
        monkeypatch.setenv("CATPHISH_IPHONE_SHORTCUT_URL", url)
        return client.get("/api/config").json()["iphone_shortcut"]

    good = "https://www.icloud.com/shortcuts/0123456789abcdef0123456789abcdef"
    assert link(good) == good
    for bad in ("", "http://www.icloud.com/shortcuts/a", "https://www.icloud.com/photos/a",
                "https://www.icloud.com.evil.example/shortcuts/a", "javascript:alert(1)"):
        assert link(bad) == ""


def test_extension_links_only_accept_the_official_stores(monkeypatch):
    monkeypatch.setenv("CATPHISH_CHROME_EXTENSION_URL",
                       "https://chromewebstore.google.com/detail/odannfdljmddamkgnfgodpklipcpimoo")
    monkeypatch.setenv("CATPHISH_FIREFOX_EXTENSION_URL", "https://evil.example/catphish")
    links = client.get("/api/config").json()["extension_links"]
    assert links == {"chrome": "https://chromewebstore.google.com/detail/odannfdljmddamkgnfgodpklipcpimoo"}
    monkeypatch.delenv("CATPHISH_CHROME_EXTENSION_URL")
    assert client.get("/api/config").json()["extension_links"] == {}


def test_hosted_store_and_iphone_download(monkeypatch):
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "catphishai.com")
    monkeypatch.delenv("CATPHISH_CHROME_EXTENSION_URL", raising=False)
    monkeypatch.delenv("CATPHISH_FIREFOX_EXTENSION_URL", raising=False)
    hosted = TestClient(app_module.app, base_url="https://catphishai.com")
    assert hosted.get("/api/config").json()["extension_links"] == {
        "chrome": "https://chromewebstore.google.com/detail/odannfdijmddamkgnfgodpklipcpimoo",
        "firefox": "https://addons.mozilla.org/firefox/addon/catphish-ai-scam-email-checker/"}
    assert 'id="getExt"' in hosted.get("/").text
    assert "Scan architecture" in hosted.get("/architecture").text
    path = "/iphone/CatPhish-Quick-Check.shortcut"
    assert path not in hosted.get("/iphone").text      # No longer offered. It keeps working for those who have it.
    shortcut = hosted.get(path)
    assert shortcut.content.startswith(b"AEA1")
    assert "attachment" in shortcut.headers["content-disposition"]



def _guest_access(**kw):
    _clear_anon_state()
    allowed, left, _, row = db.consume_anon_quota("guest-net", app_module._ANON_DAILY_LIMIT)
    assert allowed
    return app_module._ScanAccess(kw.pop("ai", False), anon_left=left, anon_use=row, **kw)


def _stream(access, monkeypatch, fail_on=None, scanner=None):
    """Run one guest scan stream. `fail_on` names the event whose send fails,
    as when the tab closes just then."""
    sent = []

    async def send(kind, **payload):
        sent.append(kind)
        return kind != fail_on
    if scanner:
        monkeypatch.setattr(app_module, "scan", scanner)
    import asyncio
    asyncio.run(app_module._stream_scan("From: a@example.org\n\nHello https://x.example/a",
                                        "email", "", True, None, None, access, True, send))
    return sent


def test_a_guest_scan_our_server_failed_is_given_back_once_a_day(monkeypatch):
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)

    def broken(*args, **kwargs):
        raise RuntimeError("the scanner fell over")
    access = _guest_access()
    assert "error" in _stream(access, monkeypatch, scanner=broken)
    assert db.anon_usage("guest-net")[0] == 0
    # A second failure the same day still counts: failures are never a way
    # around the daily limit.
    allowed, _, _, row = db.consume_anon_quota("guest-net", app_module._ANON_DAILY_LIMIT)
    assert not db.refund_anon_use(row)
    assert db.anon_usage("guest-net")[0] == 1


def test_a_closed_connection_at_the_result_still_counts(monkeypatch):
    """Security review of #135: refunding when the result couldn't be sent
    let one network get unlimited AI reviews by closing the tab at the end."""
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "should_skip_ai", lambda case: False)
    monkeypatch.setattr(app_module.ai, "analyze_case", lambda *a, **kw: {
        "risk_score": 5, "confidence": "low", "summary": "stub", "actions": []})
    access = _guest_access(ai=True, full=True)
    sent = _stream(access, monkeypatch, fail_on="scan_complete")
    assert "ai_started" in sent and sent[-1] == "scan_complete"
    assert access.costly
    assert db.anon_usage("guest-net")[0] == 1


def test_a_server_failure_after_the_ai_review_started_still_counts(monkeypatch):
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "should_skip_ai", lambda case: False)

    def finalize_fails(*args, **kwargs):
        raise RuntimeError("after the AI was asked")
    monkeypatch.setattr(app_module, "_finalize_case", finalize_fails)
    access = _guest_access(ai=True, full=True)
    assert "error" in _stream(access, monkeypatch)
    assert db.anon_usage("guest-net")[0] == 1


def test_a_guest_ai_retry_is_charged_to_the_guest_budget(monkeypatch):
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "should_skip_ai", lambda case: False)
    tries = []

    def broken(case, **_):
        tries.append(1)
        raise TimeoutError
    monkeypatch.setattr(app_module.ai, "analyze_case", broken)

    def spent():
        with db._connect() as conn:
            row = conn.execute("SELECT value FROM metrics WHERE key = ?",
                               ("guest_ai_calls:" + db.utc_day(),)).fetchone()
        return row[0] if row else 0
    before = spent()
    monkeypatch.setattr(app_module, "_GUEST_AI_DAILY_CAP", before + 10)
    access = _guest_access(ai=True, full=True)
    _stream(access, monkeypatch)
    assert len(tries) == 2 and spent() == before + 2
    # With the budget spent after the first try, there is no second one.
    tries.clear()
    monkeypatch.setattr(app_module, "_GUEST_AI_DAILY_CAP", spent() + 1)
    _stream(_guest_access(ai=True, full=True), monkeypatch)
    assert len(tries) == 1


def test_the_list_of_api_addresses_is_off_unless_asked_for():
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404, path
    code = ("import app; from fastapi.testclient import TestClient; c = TestClient(app.app); "
            "print([c.get(p).status_code for p in ('/docs', '/redoc', '/openapi.json')])")
    asked = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                           cwd=app_module.STATIC.parent, env={**os.environ, "REPORTIT_API_DOCS": "on"})
    assert "[200, 200, 200]" in asked.stdout, asked.stderr


_LIVE = {"Host": "catphishai.com", "X-Forwarded-Proto": "https", "X-Forwarded-Host": "catphishai.com"}
_BEHIND = {"Host": "app:8080", "X-Forwarded-Proto": "https"}


@pytest.mark.parametrize("proxy, home, headers, ours", [
    ("off", None, {"Host": "example.org", "X-Forwarded-Proto": "https"}, "'self' wss://example.org"),
    ("off", None, {"Host": "localhost:8000"}, "'self' ws://localhost:8000 wss://localhost:8000"),
    ("off", None, {"Host": "example.org; x"}, "'self'"),
    # The live site: Caddy passes on the address people opened.
    ("on", "catphishai.com", _LIVE, "'self' wss://catphishai.com"),
    ("off", "catphishai.com", _LIVE, "'self' wss://catphishai.com"),
    ("on", None, {**_BEHIND, "X-Forwarded-Host": "example.org"}, "'self' wss://example.org"),
    # Only a trusted proxy may say which address that was, and only its own word counts.
    ("off", None, {"Host": "localhost:8000", "X-Forwarded-Host": "evil.example"},
     "'self' ws://localhost:8000 wss://localhost:8000"),
    ("off", None, {**_LIVE, "X-Forwarded-Host": "evil.example, catphishai.com"}, "'self' wss://catphishai.com"),
    ("on", None, {**_BEHIND, "X-Forwarded-Host": "evil.example, example.org"}, "'self' wss://example.org"),
    ("on", None, {**_LIVE, "X-Forwarded-Host": " , "}, "'self' wss://catphishai.com"),
    # A site that knows its own name never adds another.
    ("off", "catphishai.com", {**_LIVE, "Host": "evil.example"}, "'self'"),
    ("on", "catphishai.com", {**_LIVE, "X-Forwarded-Host": "catphishai.com, evil.example"}, "'self'"),
])
@pytest.mark.parametrize("path", ["/", "/scan", "/history"])
def test_pages_connect_only_to_our_own_site(monkeypatch, path, proxy, home, headers, ours):
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", proxy)
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", home)
    page = client.get(path, headers=headers, follow_redirects=False)
    assert page.status_code == 200
    assert re.search("connect-src ([^;]*);", page.headers["Content-Security-Policy"])[1] == ours


def test_a_page_moving_to_our_address_names_no_other_site(monkeypatch):
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "catphishai.com")
    moved = client.get("/scan", headers={"Host": "evil.example"}, follow_redirects=False)
    assert moved.status_code == 308 and moved.headers["location"] == "https://catphishai.com/scan"
    assert "evil.example" not in moved.headers["Content-Security-Policy"]

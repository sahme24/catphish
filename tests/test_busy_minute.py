"""A busy minute, as each visitor sees it: who is served, who waits, and what counts."""
import asyncio
import contextlib
import json
import os
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import Mock

os.environ.setdefault("REPORTIT_DB_PATH", os.path.join(tempfile.mkdtemp(), "minute.db"))
os.environ.setdefault("REPORTIT_SANDBOX", "off")

import pytest
from fastapi.testclient import TestClient

import app as app_module
from threadline import admission, db, open_link, scanner

# Another file may have started the app first, on the database it had then: give the one named above its tables too.
db.init_db()

SMS = {"kind": "sms", "raw": "Can we meet at the library at four?"}
MAIL = "From: Sam <sam@example.org>\nSubject: Library\n\nSee you at four."
IMAGE = {"file": ("note.png", b"\x89PNG\r\n\x1a\n" + bytes(32), "image/png")}
EXT = {"accept": "application/x-ndjson", "x-catphish-client": "extension-v2"}
OPINION = {"risk_score": 5, "confidence": "HIGH", "summary": "A meeting.", "actions": []}
BOTH = pytest.mark.parametrize("work", [False, True], ids=["refused", "worked"])


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "minute.db"))
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", "on")
    db.init_db()
    monkeypatch.setattr(app_module, "_ATTEMPTS", admission.Attempts())
    monkeypatch.setattr(app_module, "_OPEN_CLAIMS", open_link.Claims())
    monkeypatch.setattr(app_module, "_ANON_DAILY_LIMIT", 3)
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: False)
    monkeypatch.setattr(app_module.local_llm, "review", lambda case: case)
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(app_module.proxy, "load", lambda: None)
    monkeypatch.setattr(app_module.mailer, "tell_owner", lambda *a, **kw: None)
    monkeypatch.setattr(scanner, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr("threadline.sms.reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(app_module, "scan_sms", Mock(wraps=app_module.scan_sms))
    with TestClient(app_module.app) as c:
        yield c


@pytest.fixture
def budget(client):
    return app_module.app.state.work_budget


@pytest.fixture
def member(client):
    uid = db.upsert_google_user("sam@example.org", "Sam", "sam-local")["id"]
    client.cookies.set(app_module._COOKIE, db.create_session(uid))
    return uid


def address(n):
    return {"x-forwarded-for": f"192.0.2.{n}"}


def guest(n=1):
    return app_module._client_ip_hash(None, address(n))


def until(condition):
    deadline = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < deadline, "budget did not reach the expected state"
        time.sleep(0.01)


def check(budget, starts, refused=()):
    """Account for every caller, including previous work used to set up a case."""
    until(lambda: not (budget._held or budget._active or budget._door
                       or budget._line or budget._ending))
    assert not budget._checking
    assert Counter(who for _, who in budget._starts) == Counter(starts)
    assert {who: len(times) for who, times in budget._unused.items()} == Counter(refused)


def live(client, path, body, n=1):
    with client.websocket_connect(path, headers=address(n)) as ws:
        ws.send_json(body)
        while True:
            event = ws.receive_json()
            if event["type"] in {"error", "quota", "scan_complete", "investigation_complete"}:
                return event


def stream(client, path, body):
    response = client.post(path, headers=EXT, json=body)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/x-ndjson")
    events = [json.loads(line) for line in response.iter_lines()]
    assert events[0] == {"type": "accepted"}
    return events


def scan(client, n=1, body=SMS):
    return client.post("/api/scan", json=body, headers=address(n))


@BOTH
@pytest.mark.parametrize("path", ["/api/scan", "/ws/scan", "/api/scan/image"])
def test_guest(client, budget, monkeypatch, work, path):
    read = Mock(return_value=SMS["raw"])
    monkeypatch.setattr(app_module.ocr, "is_available", lambda: True)
    monkeypatch.setattr(app_module.ocr, "try_text", read)
    if not work:
        monkeypatch.setattr(app_module, "_ANON_DAILY_LIMIT", 0)
    if path == "/ws/scan":
        event = live(client, path, SMS)
        assert event["type"] == ("scan_complete" if work else "error")
        result = event["data"] if work else event
    else:
        reply = (client.post(path, files=IMAGE, headers=address(1))
                 if path.endswith("image") else scan(client))
        assert reply.status_code == (200 if work else 429)
        result = reply.json() if work else reply.json()["detail"]
    if work:
        assert result["tier"] == "anonymous" and result["anon_scans_left"] == 2
        assert result["kind"] == "sms" and result["report_markdown"]
        assert bool(result.get("from_screenshot")) == path.endswith("image")
    else:
        assert result["needs_auth"] is True
    assert read.call_count == int(work and path.endswith("image"))
    assert app_module.scan_sms.call_count == int(work)
    check(budget, [guest()] * work, [guest()] * (not work))


@BOTH
def test_forward(client, budget, monkeypatch, work):
    monkeypatch.setenv("INBOUND_SHARED_SECRET", "local-stand-in")
    monkeypatch.setattr(app_module, "_inbound_hits", {})
    monkeypatch.setattr(app_module, "_INBOUND_HOURLY_LIMIT", int(work))
    analyze = Mock(wraps=app_module.inbound.analyze_raw_email)
    monkeypatch.setattr(app_module.inbound, "analyze_raw_email", analyze)
    reply = client.post("/api/inbound/email", json={"raw": MAIL},
                        headers={**address(1), "X-Inbound-Secret": "local-stand-in"})
    assert reply.status_code == (200 if work else 429)
    if work:
        assert reply.json()["reply"] and reply.json()["verdict_label"]
    assert analyze.call_count == int(work)
    check(budget, [guest()] * work, [guest()] * (not work))


@BOTH
def test_gmail(client, budget, monkeypatch, work):
    monkeypatch.setenv("CATPHISH_GMAIL_CLIENT_ID", "local-button")
    monkeypatch.setattr(app_module, "_gmail_person", lambda connection: "sam")
    monkeypatch.setattr(app_module, "_GMAIL_WAITING", app_module.gmail_addon.Waiting())
    analyze = Mock(wraps=app_module.scan)
    monkeypatch.setattr(app_module, "scan", analyze)
    reply = client.post("/api/gmail/check", content=MAIL if work else "  ")
    assert reply.status_code == (200 if work else 400)
    if work:
        assert reply.json()["status"] == "done" and reply.json()["answer"]["label"]
    assert analyze.call_count == int(work)
    check(budget, ["sam"] * work, ["sam"] * (not work))


@BOTH
def test_explain(client, budget, member, monkeypatch, work):
    case = scan(client).json()
    assert case["history_row"] and case["kind"] == "sms"
    analyze = Mock(return_value=OPINION.copy())
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "analyze_case", analyze)
    db.record_ai_use(member)
    monkeypatch.setattr(app_module, "_AI_RETRY_LIMIT", int(work))
    reply = client.post("/api/explain", json={"case": case["case_ticket"]})
    assert reply.status_code == (200 if work else 429)
    if work:
        assert reply.json()["summary"] == OPINION["summary"]
    assert analyze.call_count == int(work)
    check(budget, [member] * (1 + work), [member] * (not work))


@BOTH
@pytest.mark.parametrize("path", ["/api/investigate", "/ws/investigate"])
def test_deep(client, budget, member, monkeypatch, work, path):
    calls = []

    async def investigate(case, *args, **kwargs):
        calls.append(case["case_id"])
        return {"opinion": OPINION.copy(), "steps": []}

    monkeypatch.setattr(app_module.agent, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.agent, "investigate", investigate)
    monkeypatch.setattr(app_module, "_DEEP_DAILY_LIMIT", int(work))
    if path.startswith("/api"):
        events = stream(client, "/api/scan", SMS)
        assert events[-1]["type"] == "scan_complete"
        case = events[-1]["data"]
        events = stream(client, path, {"case": case["investigation"]})
        assert ("investigation_started" in [e["type"] for e in events]) == work
        final = events[-1]
    else:
        case = scan(client).json()
        final = live(client, path, {"case": case["case_ticket"]})
    assert final["type"] == ("investigation_complete" if work else "quota")
    if work:
        assert final["data"]["summary"] == OPINION["summary"]
        assert final["data"]["deep_uses_left"] == 0
    assert calls == [case["case_id"]] * work
    check(budget, [member] * (1 + work), [member] * (not work))


@pytest.fixture
def link(client, monkeypatch):
    """A checked email with one link nobody opened yet. Gives what opens it."""
    url, visits = "https://library.example/confirm?token=abc123", []

    async def skipped(*args, **kwargs):
        return [app_module.sandbox.skipped_result(url, "library.example")]

    @contextlib.asynccontextmanager
    async def browser(*args, **kwargs):
        yield None

    async def visit(link, **kwargs):
        visits.append(link)
        return {**app_module.sandbox._blank_result(), "url": link, "final_url": link,
                "landed_on": "library.example", "status": 200, "title": "Library"}

    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: True)
    monkeypatch.setattr(app_module.sandbox, "browser_session", browser)
    monkeypatch.setattr(app_module.sandbox, "detonate_bounded", visit)
    monkeypatch.setattr(app_module, "_detonate_case", skipped)
    ticket = scan(client, body={"raw": f"{MAIL} {url}"}).json()["open_links"]["ticket"]

    def go():
        return client.post("/api/open-link", json={"ticket": ticket, "link": 0}, headers=address(1))
    return go, visits


@BOTH
def test_open(budget, monkeypatch, link, work):
    go, visits = link
    monkeypatch.setattr(app_module, "_OPEN_CLAIMS", open_link.Claims(per_person=int(work)))
    reply = go()
    assert reply.status_code == (200 if work else 429)
    if work:
        assert reply.json()["page"]["title"] == "Library"
    assert len(visits) == int(work)
    check(budget, [guest()] * (1 + work), [guest()] * (not work))


def test_open_while_the_browser_is_busy(budget, monkeypatch, link):
    go, visits = link

    async def no_room(*args):
        return False

    monkeypatch.setattr(app_module.sandbox, "acquire_within", no_room)
    for _ in range(3):
        assert go().status_code == 503
    assert not visits
    check(budget, [guest()], [guest()] * 3)


def test_failed_review(client, budget, member, monkeypatch):
    """The investigator started, then failed before any result could be saved."""
    case = scan(client).json()
    ran = threading.Event()

    async def fail(*args, **kwargs):
        ran.set()
        raise ValueError("unusable answer")

    monkeypatch.setattr(app_module.agent, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.agent, "investigate", fail)
    budget.per_minute = 2
    event = live(client, "/ws/investigate", {"case": case["case_ticket"]})
    assert ran.is_set() and event["type"] == "error"
    assert "usable verdict" in event["message"]
    check(budget, [member, member])
    client.cookies.clear()
    assert scan(client, 2).status_code == 429


@pytest.fixture
def clock(monkeypatch):
    # Leave asyncio and the test timeouts on the real clock.
    fake = SimpleNamespace(now=60.0)
    monkeypatch.setattr(admission, "time", SimpleNamespace(monotonic=lambda: fake.now))
    return fake


def test_fresh_visitors(client, budget, clock):
    budget.per_minute, budget.per_caller = 6, 3
    refused = []
    for second in (0, 25, 59):
        clock.now = 60 + second
        for n in (1, 2, 3):
            assert scan(client, n, {"raw": " "}).status_code == 400
            refused.append(guest(n))
    check(budget, [], refused)
    for n in (1, 2, 3):
        response = scan(client, n)
        assert response.status_code == 429 and response.headers["retry-after"] == "60"
    assert not app_module.scan_sms.called
    assert scan(client, 4).json()["anon_scans_left"] == 2
    assert live(client, "/ws/scan", SMS, 5)["type"] == "scan_complete"
    check(budget, [guest(4), guest(5)], refused)


def test_minute_edge(client, budget, clock):
    budget.per_minute, budget.per_caller = 2, 2
    clock.now = 119.75
    assert scan(client).status_code == 200
    clock.now = 119.875
    assert live(client, "/ws/scan", {"raw": ""})["type"] == "error"
    check(budget, [guest()], [guest()])
    clock.now = 120
    assert scan(client).status_code == 429
    assert scan(client, 2).status_code == 200
    clock.now = 179.749
    assert scan(client, 3).status_code == 429
    clock.now = 179.75
    assert scan(client).status_code == 200
    check(budget, [guest(2), guest()], [guest()])
    assert budget._over_limit(guest())
    clock.now = 180
    assert not budget._over_limit(guest())
    assert scan(client).status_code == 200
    assert [who for _, who in budget._starts] == [guest(), guest()]


def test_caller_expiry(client, budget, clock):
    budget.per_caller = 1
    clock.now = 119.875
    assert scan(client, body={}).status_code == 422
    clock.now = 179.874
    assert scan(client).status_code == 429
    clock.now = 179.875
    assert live(client, "/ws/scan", SMS)["type"] == "scan_complete"
    assert app_module.scan_sms.call_count == 1
    assert list(budget._starts) == [(179.875, guest())]


@pytest.fixture
def paused(monkeypatch):
    started, resume = threading.Event(), threading.Event()
    scan_sms = app_module.scan_sms

    def wait(*args, **kwargs):
        started.set()
        assert resume.wait(20)
        return scan_sms(*args, **kwargs)

    monkeypatch.setattr(app_module, "scan_sms", wait)
    try:
        yield started, resume, scan_sms
    finally:
        resume.set()


@pytest.mark.parametrize("same", [True, False], ids=["one", "many"])
def test_together(client, budget, paused, same):
    """Hold the only slot until all the overlapping requests have arrived."""
    started, resume, calls = paused
    budget.slots, budget.wait_s = 1, 3
    budget.per_minute, budget.per_caller = (5, 2) if same else (2, 5)
    with ThreadPoolExecutor(4) as pool:
        first = pool.submit(scan, client)
        try:
            assert started.wait(5)
            others = [pool.submit(scan, client, 1 if same else n) for n in (2, 3, 4)]
            if same:
                until(lambda: len(budget._door) == 1 and sum(f.done() for f in others) == 2)
            else:
                until(lambda: len(budget._line) == 3)
            assert budget._active == {guest()}
            assert len(budget._starts) == 1
        finally:
            resume.set()
        assert first.result().status_code == 200
        replies = [f.result() for f in others]
    assert sorted(r.status_code for r in replies) == [200, 429, 429]
    assert calls.call_count == 2
    winner = next(n for n, r in enumerate(replies, 2) if r.status_code == 200)
    check(budget, [guest(), guest(1 if same else winner)])
    assert scan(client, 1 if same else 5).status_code == 429
    assert calls.call_count == 2


def test_leaving_line(client, budget, paused):
    started, resume, calls = paused
    budget.slots = 1
    with client.websocket_connect("/ws/scan", headers=address(1)) as first:
        first.send_json(SMS)
        assert started.wait(5)
        with client.websocket_connect("/ws/scan", headers=address(2)) as second:
            second.send_json(SMS)
            until(lambda: budget._line == [guest(2)])
            second.close()
            until(lambda: not budget._line and not budget._held)
        assert budget._active == {guest()}
        resume.set()
        while (event := first.receive_json())["type"] not in ("scan_complete", "error"):
            pass
        assert event["type"] == "scan_complete"
    assert calls.call_count == 1
    check(budget, [guest()])
    assert scan(client, 2).status_code == 200
    check(budget, [guest(), guest(2)])


def test_leaving_work(client, budget, paused):
    started, resume, calls = paused
    budget.slots, budget.waiters = 1, 0
    with client.websocket_connect("/ws/scan", headers=address(1)) as ws:
        ws.send_json(SMS)
        assert started.wait(5)
        ws.close()
        until(lambda: budget._ending == {guest()})
        assert budget._active == {guest()}
        assert scan(client, 2).status_code == 429
    resume.set()
    check(budget, [guest()])
    assert calls.call_count == 1
    assert scan(client, 2).status_code == 200
    check(budget, [guest(), guest(2)])


def test_long_scan(client, budget, paused, clock):
    started, resume, _ = paused
    budget.per_minute = 1
    clock.now = 119.875
    with ThreadPoolExecutor(1) as pool:
        first = pool.submit(scan, client)
        try:
            assert started.wait(5)
            clock.now = 179.874
            assert scan(client, 2).status_code == 429
            clock.now = 179.875
            assert scan(client, 2, {}).status_code == 422
            assert budget._active == {guest()}
        finally:
            resume.set()
        assert first.result().status_code == 200
    check(budget, [], [guest(2)])
    assert scan(client, 3).status_code == 200
    check(budget, [guest(3)], [guest(2)])


def test_large_picture(client, budget, clock):
    """A picture can be turned down from its size before OCR or parsing."""
    for _ in range(budget.per_caller - 1):
        assert scan(client, body={"raw": " "}).status_code == 400
    check(budget, [], [guest()] * (budget.per_caller - 1))
    picture = {"file": ("large.png", bytes(app_module._MAX_IMAGE_BODY_BYTES), "image/png")}
    reply = client.post("/api/scan/image", files=picture, headers=address(1))
    assert reply.status_code == 413
    assert not budget._starts and not app_module.scan_sms.called
    retry = scan(client)
    assert retry.status_code == 429, f"after 413, same caller got {retry.status_code}"
    check(budget, [], [guest()] * budget.per_caller)


def _turned_down(budget, who):
    assert budget._admit(who, 1) is None and budget._take(who) is None
    budget.leave(who)


def test_what_is_remembered_stays_small(budget, clock, monkeypatch):
    monkeypatch.setattr(admission, "_REMEMBERED", 50)
    for n in range(120):
        _turned_down(budget, n)
    assert list(budget._unused) == list(range(70, 120))
    clock.now += 60
    _turned_down(budget, "later")
    assert list(budget._unused) == ["later"]
    assert not (budget._starts or budget._active or budget._held or budget._checking)


def test_a_crowd_changes_nothing_for_one_visitor(client, budget, clock):
    for _ in range(budget.per_caller):
        assert scan(client, body={"raw": " "}).status_code == 400
    check(budget, [], [guest()] * budget.per_caller)
    assert scan(client).status_code == 429
    for n in range(5000):
        clock.now = 60 + (n + 1) / 100
        _turned_down(budget, n)
    assert scan(client).status_code == 429
    assert not app_module.scan_sms.called
    clock.now = 120
    assert scan(client).status_code == 200


def test_shared_allowance(client, budget, member, monkeypatch):
    """An account still has reviews left, but the shared daily allowance is spent."""
    case = scan(client).json()
    monkeypatch.setattr(app_module.agent, "is_configured", lambda: True)
    monkeypatch.setattr(app_module, "_SERVER_DEEP_LIMIT", 0)
    investigate = Mock(side_effect=AssertionError("no investigation should start"))
    monkeypatch.setattr(app_module.agent, "investigate", investigate)
    event = live(client, "/ws/investigate", {"case": case["case_ticket"]})
    assert event == {"type": "error", "message": app_module._PAID_BUSY}
    investigate.assert_not_called()
    check(budget, [member], [member])


def test_mixed_requests(client, budget, paused):
    """A refusal gives back its own start while another caller still works."""
    started, resume, calls = paused
    budget.slots = budget.per_minute = 2
    with ThreadPoolExecutor(1) as pool:
        first = pool.submit(scan, client)
        try:
            assert started.wait(5)
            assert scan(client, 2, {"raw": " "}).status_code == 400
            assert [who for _, who in budget._starts] == [guest()]
            assert list(budget._unused) == [guest(2)]
            assert budget._active == {guest()}
        finally:
            resume.set()
        assert first.result().status_code == 200
    assert scan(client, 3).status_code == 200
    assert scan(client, 4).status_code == 429
    assert calls.call_count == 2
    check(budget, [guest(), guest(3)], [guest(2)])


# ---- while others are still being checked -------------------------------------

@pytest.fixture
def held_checks(client, budget, monkeypatch):
    """Visitors 1 and 2 stay in their checks until the test lets them go on."""
    budget.per_minute = 3
    assert scan(client, 9).status_code == 200    # leaves room for just those two
    going, served, real = threading.Event(), [], app_module._scan_access

    def access(connection, *args):
        who = connection.headers["x-forwarded-for"]
        if who in ("192.0.2.1", "192.0.2.2"):
            assert going.wait(20)
            if who not in served:
                raise app_module._no_guest_scans("2026-12-27T00:00:00Z")
        return real(connection, *args)

    monkeypatch.setattr(app_module, "_scan_access", access)
    with ThreadPoolExecutor(6) as pool:
        first = [pool.submit(scan, client, n) for n in (1, 2)]
        try:
            until(lambda: len(budget._checking) == 2)
            yield pool, first, going, served
        finally:
            going.set()


@pytest.mark.parametrize("socket", [False, True])
def test_a_new_visitor_waits_for_a_moment(client, budget, held_checks, socket):
    pool, first, going, _ = held_checks
    new = pool.submit(live, client, "/ws/scan", SMS, 3) if socket else pool.submit(scan, client, 3)
    until(lambda: budget._line == [guest(3)])
    assert not new.done()
    going.set()
    if socket:
        assert new.result()["type"] == "scan_complete"
    else:
        assert new.result().status_code == 200
    assert [f.result().status_code for f in first] == [429, 429]
    check(budget, [guest(9), guest(3)], [guest(1), guest(2)])


def test_a_new_visitor_waits_with_a_place_free(client, budget, held_checks):
    pool, first, going, _ = held_checks
    budget.slots = 3
    new = pool.submit(scan, client, 3)
    until(lambda: budget._line == [guest(3)])
    assert len(budget._active) == 2
    going.set()
    assert new.result().status_code == 200


def test_the_minute_stays_full_when_they_were_all_real(client, budget, held_checks):
    pool, first, going, served = held_checks
    served.extend(["192.0.2.1", "192.0.2.2"])
    budget.wait_s = 1
    new = [pool.submit(scan, client, n) for n in (3, 4, 5)]
    until(lambda: len(budget._line) == 3)
    going.set()
    assert [f.result().status_code for f in first] == [200, 200]
    assert [f.result().status_code for f in new] == [429] * 3
    assert app_module.scan_sms.call_count == 3
    check(budget, [guest(9), guest(1), guest(2)])


@pytest.mark.parametrize("body, count", [({"raw": " "}, 1), (SMS, 0)])
def test_only_a_no_from_us_counts(client, budget, paused, body, count):
    """Someone told to come back later has not used anything."""
    started, resume, _ = paused
    if count:
        assert scan(client, 2, body).status_code == 400
        return check(budget, [], [guest(2)])
    budget.slots, budget.waiters = 1, 0
    with ThreadPoolExecutor(1) as pool:
        first = pool.submit(scan, client)
        assert started.wait(5)
        assert scan(client, 2, body).status_code == 429
        resume.set()
        assert first.result().status_code == 200
    check(budget, [guest()])


def test_an_upload_that_breaks_off_leaves_nothing_behind(client, budget):
    async def go():
        async def receive():
            return parts.pop(0)

        parts = [{"type": "http.request", "body": b"{", "more_body": True}, {"type": "http.disconnect"}]
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
                 "path": "/api/scan", "raw_path": b"/api/scan", "root_path": "", "scheme": "http",
                 "query_string": b"", "client": ("127.0.0.1", 1), "server": ("testserver", 80),
                 "headers": [(b"host", b"testserver"), (b"content-type", b"application/json")]}

        async def send(message):
            pass

        await app_module.app(scope, receive, send)

    with contextlib.suppress(Exception):
        asyncio.run(go())
    assert not (budget._starts or budget._active or budget._held or budget._checking)

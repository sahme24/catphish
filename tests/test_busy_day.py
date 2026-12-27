"""What people see on a busy or a bad day: a dropped connection, a stuck
database, an unreadable screenshot, and a page on another site."""
import asyncio
import json
import os
import sqlite3
import tempfile
import threading
import time

os.environ.setdefault("REPORTIT_DB_PATH", os.path.join(tempfile.mkdtemp(), "busy.db"))
os.environ.setdefault("REPORTIT_SANDBOX", "off")

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import app as app_module
from threadline import db

TROUBLE = "CatPhish is having trouble right now. Please try again in a few minutes."
SCAN_TROUBLE = ("CatPhish is having trouble right now. Your message wasn't saved. "
                "Please try again in a few minutes.")
SMS = {"raw": "Hi, lunch at noon? https://example.org/menu", "kind": "sms"}


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "busy.db"))
    db.init_db()
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: False)
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(app_module, "_ATTEMPTS", app_module.admission.Attempts())
    monkeypatch.setattr("threadline.sms.reputation_findings", lambda *a, **k: [])
    monkeypatch.setitem(getattr(app_module, "_ready", {}), "at", 0.0)
    with TestClient(app_module.app) as c:
        yield c


def _wait_until(true, seconds=5):
    end = time.monotonic() + seconds
    while not true() and time.monotonic() < end:
        time.sleep(0.02)
    return true()


# ---- a dropped connection ---------------------------------------------------

@pytest.fixture
def slow_scan(monkeypatch):
    """A scan whose first step takes until the test says so. Lists what ran."""
    ran, scanning, finish = [], threading.Event(), threading.Event()
    real = app_module.scan_sms

    def scan(raw, on_progress=None, **kwargs):
        ran.append("read")
        scanning.set()
        finish.wait(20)
        on_progress and on_progress("urls_extracted", {"count": 1})
        ran.append("looked up")
        return real(raw, on_progress=on_progress, **kwargs)

    async def opened(*args, **kwargs):
        ran.append("opened links")
        return []

    monkeypatch.setattr(app_module, "scan_sms", scan)
    monkeypatch.setattr(app_module, "_detonate_case", opened)
    return ran, scanning, finish


def _nothing_held():
    budget = app_module.app.state.work_budget
    return not (budget._active or budget._held or budget._line or budget._door
                or budget._ending)


def _ending():
    return bool(app_module.app.state.work_budget._ending)


def test_closing_the_live_page_stops_the_scan_and_frees_the_place(client, slow_scan):
    ran, scanning, finish = slow_scan
    with client.websocket_connect("/ws/scan") as ws:
        ws.send_json(SMS)
        assert scanning.wait(10)
        ws.close()
        # The scan's thread is still at work, so its place isn't free yet.
        assert _wait_until(_ending)
    finish.set()
    assert _wait_until(_nothing_held)
    assert ran == ["read"]
    # The same person can try again straight away.
    assert client.post("/api/scan", json=SMS).status_code == 200


def test_a_message_too_many_does_not_hide_that_the_page_was_closed(client, slow_scan):
    ran, scanning, finish = slow_scan
    with client.websocket_connect("/ws/scan") as ws:
        ws.send_json(SMS)
        assert scanning.wait(10)
        ws.send_json({"one": "more"})
        ws.close()
        assert _wait_until(_ending)
    finish.set()
    assert _wait_until(_nothing_held)
    assert ran == ["read"]


async def _plain_scan(accept, left, send):
    """A scan as one request. The connection closes when `left` is set."""
    body = [{"type": "http.request", "body": json.dumps(SMS).encode(), "more_body": False}]

    async def receive():
        if body:
            return body.pop()
        await left.wait()
        return {"type": "http.disconnect"}

    scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"},
             "http_version": "1.1", "method": "POST", "path": "/api/scan", "raw_path": b"/api/scan",
             "root_path": "", "scheme": "http", "query_string": b"", "client": ("192.0.2.9", 1),
             "server": ("testserver", 80), "headers": [
                 (b"host", b"testserver"), (b"content-type", b"application/json"),
                 (b"accept", accept.encode())]}
    await app_module.app(scope, receive, send)


@pytest.mark.parametrize("accept", ["application/json", "application/x-ndjson"])
def test_closing_a_plain_request_does_the_same(client, slow_scan, accept):
    ran, scanning, finish = slow_scan

    async def go():
        left = asyncio.Event()
        request = asyncio.create_task(_plain_scan(accept, left, lambda message: asyncio.sleep(0)))
        assert await asyncio.to_thread(scanning.wait, 10)
        left.set()
        await asyncio.wait_for(asyncio.gather(request, return_exceptions=True), 5)
        assert _ending()
        finish.set()
        assert await asyncio.to_thread(_wait_until, _nothing_held)

    asyncio.run(go())
    assert ran == ["read"]


def test_a_phone_that_stops_reading_gives_its_place_back(client, slow_scan, monkeypatch):
    ran, scanning, finish = slow_scan
    monkeypatch.setattr(app_module.admission, "_WRITE_SECONDS", 0.3)

    async def go():
        async def send(message):
            if message.get("body"):
                await asyncio.sleep(30)    # it fell asleep after the first line

        request = asyncio.create_task(_plain_scan("application/x-ndjson", asyncio.Event(), send))
        assert await asyncio.to_thread(scanning.wait, 10)
        finish.set()
        assert await asyncio.to_thread(_wait_until, _nothing_held)
        assert not request.done()
        request.cancel()
        await asyncio.gather(request, return_exceptions=True)

    asyncio.run(go())


def test_leaving_during_the_last_step_keeps_the_place_until_it_ends(client, monkeypatch):
    asking, finish, done = threading.Event(), threading.Event(), []
    real = app_module._finalize_case

    def finalize(*args, **kwargs):
        asking.set()
        finish.wait(20)
        done.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(app_module, "_finalize_case", finalize)
    with client.websocket_connect("/ws/scan") as ws:
        ws.send_json(SMS)
        assert asking.wait(10)
    assert _wait_until(_ending) and not done
    # Trying again waits for that to end instead of being refused.
    again = []
    retry = threading.Thread(target=lambda: again.append(client.post("/api/scan", json=SMS)))
    retry.start()
    assert _wait_until(lambda: app_module.app.state.work_budget._door)
    finish.set()
    retry.join(10)
    assert again[0].status_code == 200 and _wait_until(_nothing_held)


# ---- the page tries the same scan again -------------------------------------

ATTEMPT = "3f0c2a9e-7b1d-4c55-9a10-2f6f0c1d2e3b"


def _scans_left(client):
    return client.get("/api/config").json()["anon_scans_left"]


def _drop_a_live_scan(client, slow_scan, attempt):
    ran, scanning, finish = slow_scan
    scanning.clear()
    finish.clear()
    with client.websocket_connect("/ws/scan") as ws:
        ws.send_json({**SMS, "attempt": attempt})
        assert scanning.wait(10)
        ws.close()
        assert _wait_until(_ending)
    finish.set()
    assert _wait_until(_nothing_held)


def test_a_dropped_scan_is_tried_again_on_the_same_free_scan(client, slow_scan):
    before = _scans_left(client)
    _drop_a_live_scan(client, slow_scan, ATTEMPT)
    assert _scans_left(client) == before - 1
    reply = client.post("/api/scan", json={**SMS, "attempt": ATTEMPT})
    assert reply.status_code == 200 and reply.json()["anon_scans_left"] == before - 1
    assert _scans_left(client) == before - 1
    # Once.
    client.post("/api/scan", json={**SMS, "attempt": ATTEMPT})
    assert _scans_left(client) == before - 2


def _stream(client, attempt):
    """A streamed scan. Returns what its generator hands over, one by one."""
    from starlette.requests import Request
    request = Request({"type": "http", "method": "POST", "path": "/api/scan", "query_string": b"",
                       "headers": [(b"accept", b"application/x-ndjson")], "client": ("testclient", 1)})
    access = app_module._scan_access(request, None, None, False, attempt, "sms", "", SMS["raw"])
    return app_module._events(app_module._stream_scan, (
        SMS["raw"], "sms", "", False, None, None, access, True))


@pytest.mark.parametrize("until", ["accepted", "scan_complete"])
def test_a_dropped_stream_is_tried_again_on_the_same_free_scan(client, until):
    before = _scans_left(client)

    async def go():
        events = _stream(client, ATTEMPT)
        async for line in events:
            if json.loads(line)["type"] == until:
                break
        await events.aclose()

    asyncio.run(go())
    client.post("/api/scan", json={**SMS, "attempt": ATTEMPT})
    assert _scans_left(client) == before - 1


def test_only_the_same_attempt_shares_a_free_scan(client, slow_scan, monkeypatch):
    monkeypatch.setattr(app_module, "_ANON_DAILY_LIMIT", 9)
    before = _scans_left(client)
    _drop_a_live_scan(client, slow_scan, ATTEMPT)
    client.post("/api/scan", json={**SMS, "attempt": ATTEMPT[::-1]})
    client.post("/api/scan", json={**SMS, "attempt": {"not": "an id"}})
    assert _scans_left(client) == before - 3
    _drop_a_live_scan(client, slow_scan, "short")
    client.post("/api/scan", json={**SMS, "attempt": "short"})
    assert _scans_left(client) == before - 5


def _finish_a_live_scan(client, attempt):
    with client.websocket_connect("/ws/scan") as ws:
        ws.send_json({**SMS, "attempt": attempt})
        while ws.receive_json()["type"] != "scan_complete":
            pass
    assert _wait_until(_nothing_held)


def test_an_answer_lost_on_the_way_does_not_cost_a_second_scan(client):
    """A phone that slept never got the answer the server sent, so its page asks again."""
    before = _scans_left(client)
    _finish_a_live_scan(client, ATTEMPT)
    again = client.post("/api/scan", json={**SMS, "attempt": ATTEMPT})
    assert again.status_code == 200 and _scans_left(client) == before - 1


@pytest.mark.parametrize("other", [{"raw": "A new message to check."}, {"sender": "+1 613 555 0144"},
                                   {"kind": "email"}, {"offline": True}])
def test_only_the_same_message_shares_a_free_scan(client, other):
    before = _scans_left(client)
    _finish_a_live_scan(client, ATTEMPT)
    client.post("/api/scan", json={**SMS, **other, "attempt": ATTEMPT})
    assert _scans_left(client) == before - 2


def test_a_guests_check_never_ends_up_in_an_account(client, slow_scan):
    """They sign in while it runs, and the connection drops before the answer."""
    _drop_a_live_scan(client, slow_scan, ATTEMPT)
    user = db.upsert_google_user("new@example.org", "New", "sub-new")
    client.cookies.set("__session", db.create_session(user["id"]))
    reply = client.post("/api/scan", json={**SMS, "attempt": ATTEMPT})
    assert reply.status_code == 409 and "signed in" in reply.json()["detail"]["message"]
    assert db.user_scans(user["id"]) == []
    # Asking for it again is their own choice.
    assert client.post("/api/scan", json={**SMS, "attempt": ATTEMPT}).status_code == 200
    assert len(db.user_scans(user["id"])) == 1


def test_a_check_our_server_failed_is_tried_again_on_the_same_free_scan(client, monkeypatch):
    """Also when today's one give-back is already used."""
    works = app_module.scan_sms

    def broken(*args, **kwargs):
        raise RuntimeError("the scanner fell over")
    left = [_scans_left(client)]
    for attempt in (ATTEMPT, ATTEMPT[::-1]):
        for scan in (broken, works):
            monkeypatch.setattr(app_module, "scan_sms", scan)
            events = client.post("/api/scan", json={**SMS, "attempt": attempt},
                                 headers={"accept": "application/x-ndjson"}).text
            assert ("scan_complete" in events) == (scan is works)
            left.append(_scans_left(client))
    start = left[0]
    assert left == [start, start, start - 1, start - 2, start - 2]


def test_trying_again_still_counts_toward_the_daily_ai_limit(client, slow_scan, monkeypatch):
    asked = []
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "should_skip_ai", lambda evidence: False)
    monkeypatch.setattr(app_module, "_ai_opinion", lambda *a, **k: asked.append(1) or (None, None))
    monkeypatch.setattr(app_module, "_GUEST_AI_DAILY_CAP", 1)
    slow_scan[2].set()
    assert client.post("/api/scan", json=SMS).status_code == 200 and asked == [1]
    _drop_a_live_scan(client, slow_scan, ATTEMPT)
    assert client.post("/api/scan", json={**SMS, "attempt": ATTEMPT}).status_code == 200
    assert asked == [1]


# ---- a closer look ----------------------------------------------------------

@pytest.fixture
def signed_in(client, monkeypatch):
    user = db.upsert_google_user("look@example.org", "Look", "sub-look")
    client.cookies.set("__session", db.create_session(user["id"]))
    monkeypatch.setattr(app_module.agent, "is_configured", lambda: True)
    return client, client.post("/api/scan", json={**SMS, "offline": True}).json()


def test_closing_a_closer_look_stops_it_and_frees_the_place(signed_in, monkeypatch):
    client, case = signed_in
    thinking, stopped = threading.Event(), threading.Event()

    async def investigate(*args, **kwargs):
        thinking.set()
        try:
            await asyncio.sleep(30)
        finally:
            stopped.set()

    monkeypatch.setattr(app_module.agent, "investigate", investigate)
    with client.websocket_connect("/ws/investigate") as ws:
        ws.send_json({"case": case["case_ticket"]})
        assert thinking.wait(10)
        ws.close()
        assert stopped.wait(5)
    assert _wait_until(_nothing_held)


def test_an_account_gets_one_review_at_a_time(signed_in, monkeypatch):
    """Two reviews of one scan could each undo what the other found. So a second
    one, from any device, is asked to try again."""
    client, case = signed_in
    thinking, answer = threading.Event(), threading.Event()

    async def investigate(*args, **kwargs):
        thinking.set()
        while not answer.is_set():
            await asyncio.sleep(0.02)
        return {"opinion": {"risk_score": 90, "confidence": "HIGH", "summary": "A scam.", "actions": [],
                            "scam_type": "other"}, "steps": []}

    monkeypatch.setattr(app_module.agent, "investigate", investigate)
    monkeypatch.setattr(app_module.admission, "_ROOM_SECONDS", 0.1)
    busy = "The scanner is busy. Please try again shortly."
    first_device = client.cookies.get("__session")
    with client.websocket_connect("/ws/investigate") as ws:
        ws.send_json({"case": case["case_ticket"]})
        assert thinking.wait(10)
        user = db.user_for_session(first_device)
        client.cookies.set("__session", db.create_session(user["id"]))
        for path, body in (("/api/explain", {"case": case["case_ticket"]}), ("/api/open-link", {"ticket": {}, "link": 0})):
            assert client.post(path, json=body).json()["detail"]["message"] == busy
        with client.websocket_connect("/ws/investigate") as second:
            assert second.receive_json() == {"type": "error", "message": busy}
        answer.set()
        while (event := ws.receive_json())["type"] not in ("investigation_complete", "error"):
            pass
    assert event["type"] == "investigation_complete"
    assert _wait_until(_nothing_held)


def test_a_closer_look_keeps_the_database_off_the_event_loop(signed_in, monkeypatch):
    client, case = signed_in
    on_the_loop = []
    real = db._connect

    def connect(*args):
        try:
            asyncio.get_running_loop()
            on_the_loop.append(1)
        except RuntimeError:
            pass
        return real(*args)

    async def investigate(*args, **kwargs):
        return {"opinion": {"risk_score": 90, "confidence": "HIGH", "summary": "A scam.", "actions": [],
                            "scam_type": "other"}, "steps": []}

    monkeypatch.setattr(app_module.agent, "investigate", investigate)
    monkeypatch.setattr(db, "_connect", connect)
    with client.websocket_connect("/ws/investigate") as ws:
        ws.send_json({"case": case["case_ticket"]})
        while (event := ws.receive_json())["type"] not in ("investigation_complete", "error"):
            pass
    assert event["type"] == "investigation_complete" and on_the_loop == []


def test_a_closer_look_that_cannot_be_saved_says_so(signed_in, stuck, monkeypatch):
    client, case = signed_in

    async def investigate(*args, **kwargs):
        return {"opinion": {"risk_score": 90, "confidence": "HIGH", "summary": "A scam.", "actions": [],
                            "scam_type": "other"}, "steps": []}

    monkeypatch.setattr(app_module.agent, "investigate", investigate)
    with client.websocket_connect("/ws/investigate") as ws:
        ws.send_json({"case": case["case_ticket"]})
        while (event := ws.receive_json())["type"] not in ("investigation_complete", "error"):
            pass
    assert event == {"type": "error", "message": SCAN_TROUBLE}
    assert _wait_until(_nothing_held)


@pytest.mark.parametrize("path,first", [("/ws/investigate", {"case": {}}), ("/ws/scan", SMS)])
def test_a_live_connection_says_so_when_the_sign_in_cannot_be_read(signed_in, monkeypatch, path, first):
    client, _ = signed_in
    asked, real = [], db.user_for_session

    def lookup(*args):
        asked.append(args)
        if len(asked) == 2:     # the first one is for the caller's place
            raise sqlite3.OperationalError("disk I/O error")
        return real(*args)

    monkeypatch.setattr(db, "user_for_session", lookup)
    with client.websocket_connect(path) as ws:
        ws.send_json(first)
        assert ws.receive_json() == {"type": "error", "message": SCAN_TROUBLE}
    assert len(asked) == 2 and _wait_until(_nothing_held)


def test_no_more_links_open_once_the_person_has_left(monkeypatch):
    from contextlib import asynccontextmanager
    from types import SimpleNamespace
    opened = []

    @asynccontextmanager
    async def session():
        yield object()

    async def visit(url, **kwargs):
        opened.append(url)
        await asyncio.sleep(0.2)
        return app_module.sandbox.skipped_result(url, "example.org", "skipped")

    links = [SimpleNamespace(url=f"https://example.org/{n}", domain="example.org", defanged="")
             for n in range(3)]
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: True)
    monkeypatch.setattr(app_module.sandbox, "browser_session", session)
    monkeypatch.setattr(app_module.sandbox, "detonate_bounded", visit)
    monkeypatch.setattr(app_module.open_link, "targets", lambda urls, limit: urls)

    async def go():
        case = SimpleNamespace(urls=links, kind="sms", findings=[])
        job = asyncio.create_task(app_module._detonate_case(case, False))
        await asyncio.sleep(0.1)
        job.cancel()
        await asyncio.sleep(0.6)
        assert not app_module._DETONATION_GATE.locked()

    asyncio.run(go())
    assert len(opened) == 1


# ---- a stuck database or a full disk ----------------------------------------

@pytest.fixture
def stuck(client, monkeypatch):
    """Another process holds the database's write lock."""
    real = sqlite3.connect
    monkeypatch.setattr(sqlite3, "connect",
                        lambda *a, **k: real(*a, **{**k, "timeout": min(k.get("timeout", 0.1), 0.1)}))
    holder = real(os.environ["REPORTIT_DB_PATH"], isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    yield holder
    holder.close()


def _shortcut_says(reply):
    """The two lines the iPhone Shortcut shows. Without them it tells people
    their free scans are used up."""
    body = reply.json()
    return body.get("verdict_label"), body.get("outcome", {}).get("advice")


@pytest.mark.parametrize("step", ["knock", "enter"])
def test_the_iphone_shortcut_says_a_busy_scan_was_not_checked(client, monkeypatch, step):
    async def busy(*args, **kwargs):
        return app_module.admission._BUSY

    monkeypatch.setattr(app_module.app.state.work_budget, step, busy)
    reply = client.post("/api/scan", json={**SMS, "offline": True}, headers={"X-CatPhish-Guest-AI": "0"})
    assert reply.status_code == 429 and reply.headers["retry-after"] == "5"
    assert reply.json()["detail"] == {"message": app_module.admission._BUSY}
    assert _shortcut_says(reply) == ("Not checked", app_module.admission._BUSY)
    # Everyone else reads only the message.
    other = client.post("/api/explain", json={"case": {}})
    assert other.status_code == 429 and list(other.json()) == ["detail"]


@pytest.mark.parametrize("raw,status", [("x" * 6_300_000, 413), ("   ", 400)])
def test_the_iphone_shortcut_says_why_a_message_could_not_be_checked(client, raw, status):
    reply = client.post("/api/scan", json={**SMS, "raw": raw}, headers={"X-CatPhish-Guest-AI": "0"})
    assert reply.status_code == status
    label, advice = _shortcut_says(reply)
    assert label == "Not checked" and advice and reply.json()["verification_step"] == advice


def test_a_used_up_day_still_offers_the_free_sign_in(client, monkeypatch):
    monkeypatch.setattr(app_module, "_ANON_DAILY_LIMIT", 0)
    reply = client.post("/api/scan", json={**SMS, "offline": True}, headers={"X-CatPhish-Guest-AI": "0"})
    assert reply.status_code == 429 and reply.json()["detail"]["needs_auth"]
    assert _shortcut_says(reply) == (None, None)


def test_a_stuck_database_gets_plain_words(client, stuck, monkeypatch):
    reply = client.post("/api/scan", json=SMS)
    assert reply.status_code == 503 and reply.json()["detail"] == SCAN_TROUBLE
    assert _shortcut_says(reply) == ("Not checked", SCAN_TROUBLE)
    with client.websocket_connect("/ws/scan") as ws:
        ws.send_json(SMS)
        assert ws.receive_json() == {"type": "error", "message": SCAN_TROUBLE}
    # A page visit gets a sentence, not JSON.
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "client")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "test")
    page = client.get("/auth/google", headers={"accept": "text/html"}, follow_redirects=False)
    assert page.status_code == 503 and page.text == TROUBLE
    stuck.execute("ROLLBACK")
    assert client.post("/api/scan", json=SMS).status_code == 200


def test_not_being_able_to_tell_who_is_calling_gets_plain_words(client, monkeypatch):
    def broken(*args):
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(app_module.db, "user_for_session", broken)
    client.cookies.set("__session", "x")
    reply = client.post("/api/scan", json=SMS)
    assert reply.status_code == 503
    assert reply.json()["detail"]["message"] == SCAN_TROUBLE
    with client.websocket_connect("/ws/scan") as ws:
        assert ws.receive_json()["message"] == SCAN_TROUBLE
    assert client.get("/api/me").json() == {"detail": TROUBLE}
    assert client.get("/api/me", headers={"accept": "text/html"}).text == TROUBLE


@pytest.mark.parametrize("step", ["scan_sms", "_finalize_case", "_offer_links"])
def test_a_plain_scan_that_breaks_gets_plain_words(client, monkeypatch, step):
    def broken(*args, **kwargs):
        raise KeyError("sender")

    monkeypatch.setattr(app_module, step, broken)
    reply = client.post("/api/scan", json=SMS)
    assert reply.status_code == 503 and reply.json()["detail"] == SCAN_TROUBLE
    assert _shortcut_says(reply) == ("Not checked", SCAN_TROUBLE)


def test_the_log_says_where_a_scan_broke_and_not_what_was_in_it(client, monkeypatch, caplog):
    def broken(raw, **kwargs):
        return {}[raw]      # this error's own words are the whole message

    monkeypatch.setattr(app_module, "scan_sms", broken)
    assert client.post("/api/scan", json={**SMS, "raw": "My code is 4711"}).status_code == 503
    said = "\n".join(record.getMessage() for record in caplog.records)
    assert "scan failed: KeyError" in said and "in broken" in said and "4711" not in said


@pytest.mark.parametrize("live", [True, False])
def test_a_finished_guest_scan_is_shown_even_if_it_cannot_be_counted(client, monkeypatch, live):
    """The database gets stuck after the last check, when only our own count is left."""
    real = app_module._shown_result
    holder = sqlite3.connect(os.environ["REPORTIT_DB_PATH"], isolation_level=None, check_same_thread=False)

    def shown(*args, **kwargs):
        holder.execute("BEGIN IMMEDIATE")
        return real(*args, **kwargs)

    monkeypatch.setattr(app_module, "_shown_result", shown)
    began = time.monotonic()
    if live:
        with client.websocket_connect("/ws/scan") as ws:
            ws.send_json(SMS)
            while (event := ws.receive_json())["type"] not in ("scan_complete", "error"):
                pass
        assert event["type"] == "scan_complete" and event["data"]["verdict_label"]
    else:
        reply = client.post("/api/scan", json=SMS)
        assert reply.status_code == 200 and reply.json()["anon_scans_left"] == 2
    assert time.monotonic() - began < 8
    holder.close()


@pytest.mark.parametrize("step", ["scan_sms", "_finalize_case"])
def test_a_failed_scan_never_shows_a_programming_name(client, monkeypatch, step):
    def broken(*args, **kwargs):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(app_module, step, broken)
    with client.websocket_connect("/ws/scan") as ws:
        ws.send_json(SMS)
        while (event := ws.receive_json())["type"] != "error":
            pass
    assert event["message"] == SCAN_TROUBLE


def test_readyz_says_when_scans_cannot_be_saved(client, stuck, monkeypatch):
    def ask():
        monkeypatch.setitem(app_module._ready, "at", 0.0)
        return client.get("/readyz")

    assert ask().status_code == 503
    assert client.get("/healthz").json() == {"status": "ok"}
    stuck.execute("ROLLBACK")
    assert ask().status_code == 200 and ask().json() == {"status": "ok"}
    assert stuck.execute("SELECT count(*) FROM metrics WHERE key = 'ready-check'").fetchone() == (0,)
    monkeypatch.setattr(app_module, "_MIN_FREE_BYTES", 1 << 62)
    assert ask().status_code == 503


def test_readyz_checks_once_however_often_it_is_asked(client, monkeypatch):
    checks = []
    monkeypatch.setattr(app_module, "_can_save", lambda: checks.append(1) or True)
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "example.org")
    assert [client.get("/readyz", follow_redirects=False).status_code for _ in range(5)] == [200] * 5
    assert len(checks) == 1


# ---- an unreadable screenshot -----------------------------------------------

def _send_picture(client, attempt="", end=b""):
    return client.post("/api/scan/image", data={"attempt": attempt}, files={
        "file": ("blank.png", b"\x89PNG\r\n\x1a\n" + bytes(32) + end, "image/png")})


@pytest.mark.parametrize("text", [None, "  \n"])
def test_unreadable_screenshots_never_cost_a_guest_scan(client, monkeypatch, text):
    monkeypatch.setattr(app_module.ocr, "is_available", lambda: True)
    monkeypatch.setattr(app_module.ocr, "try_text", lambda image: text)
    before = _scans_left(client)
    assert [_send_picture(client).status_code for _ in range(3)] == [422] * 3
    assert _scans_left(client) == before


def test_a_picture_is_only_read_for_someone_with_scans_left(client, monkeypatch):
    read = []
    monkeypatch.setattr(app_module.ocr, "is_available", lambda: True)
    monkeypatch.setattr(app_module.ocr, "try_text", lambda image: read.append(1) or SMS["raw"])
    monkeypatch.setattr(app_module, "_ANON_DAILY_LIMIT", 1)
    assert _send_picture(client).status_code == 200 and read == [1]
    reply = _send_picture(client)
    assert reply.status_code == 429 and reply.json()["detail"]["needs_auth"] is True
    assert read == [1]


def test_a_picture_is_tried_again_on_the_same_free_scan(client, monkeypatch):
    """Also when that was the last one of the day."""
    monkeypatch.setattr(app_module.ocr, "is_available", lambda: True)
    monkeypatch.setattr(app_module.ocr, "try_text", lambda image: SMS["raw"])
    monkeypatch.setattr(app_module, "_ANON_DAILY_LIMIT", 1)
    assert _send_picture(client, ATTEMPT).status_code == 200
    assert _send_picture(client, ATTEMPT, b"another picture").status_code == 429
    assert _send_picture(client, ATTEMPT[::-1]).status_code == 429
    assert _send_picture(client, ATTEMPT).status_code == 200
    assert _send_picture(client, ATTEMPT).status_code == 429


# ---- which site opened the live scan ----------------------------------------

def _live_scan(client, origin):
    with client.websocket_connect("/ws/scan", headers={"origin": origin} if origin else {}) as ws:
        ws.send_json(SMS)
        while (event := ws.receive_json())["type"] not in ("scan_complete", "error"):
            pass
    return event["type"]


@pytest.mark.parametrize("home,origin,works", [
    ("https://example.org", "https://example.org", True),
    ("https://example.org", None, True),    # not a browser
    ("https://example.org", "https://other.example", False),
    ("https://example.org", "null", False),
    ("https://example.org", "http://example.org", False),
    # Self-hosted copies: plain http, their own port, or no address set.
    ("http://localhost:8000", "http://localhost:8000", True),
    ("https://scan.home.example:8443", "https://scan.home.example:8443", True),
    ("http://localhost:8000", "https://other.example", False),
    (None, "http://192.168.1.20:8000", True),
])
def test_live_scans_start_from_our_own_page(client, monkeypatch, home, origin, works):
    from urllib.parse import urlparse
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", urlparse(home).hostname if home else None)
    if home:
        monkeypatch.setenv("OAUTH_REDIRECT_URL", home + "/auth/google/callback")
    else:
        monkeypatch.delenv("OAUTH_REDIRECT_URL", raising=False)
    if works:
        assert _live_scan(client, origin) == "scan_complete"
    else:
        with pytest.raises(WebSocketDisconnect):
            _live_scan(client, origin)


@pytest.mark.parametrize("origin", ["chrome-extension://odannfdijmddamkgnfgodpklipcpimoo",
                                    "moz-extension://1b2c3d4e-0000-4000-8000-000000000000"])
def test_the_extension_still_scans(client, monkeypatch, origin):
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "testserver")
    monkeypatch.setenv("OAUTH_REDIRECT_URL", "https://testserver/auth/google/callback")
    reply = client.post("/api/scan", json=SMS, headers={
        "origin": origin, "x-catphish-guest-ai": "extension-v4", "accept": "application/x-ndjson"})
    assert reply.status_code == 200
    assert json.loads(reply.text.splitlines()[-1])["type"] == "scan_complete"


@pytest.mark.parametrize("home,origin,works", [
    ("https://example.org", "https://example.org", True),
    ("https://example.org", None, True),
    ("https://example.org", "chrome-extension://odannfdijmddamkgnfgodpklipcpimoo", True),
    ("https://example.org", "moz-extension://1b2c3d4e-0000-4000-8000-000000000000", True),
    ("https://scan.home.example:8443", "https://scan.home.example:8443", True),
    (None, "http://192.168.1.20:8000", True),
    ("https://example.org", "https://other.example", False),
    ("https://example.org", "null", False),
])
def test_pictures_are_sent_from_our_own_page(client, monkeypatch, home, origin, works):
    from urllib.parse import urlparse
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", urlparse(home).hostname if home else None)
    if home:
        monkeypatch.setenv("OAUTH_REDIRECT_URL", home + "/auth/google/callback")
    else:
        monkeypatch.delenv("OAUTH_REDIRECT_URL", raising=False)
    monkeypatch.setattr(app_module.ocr, "is_available", lambda: True)
    monkeypatch.setattr(app_module.ocr, "try_text", lambda image: SMS["raw"])
    client.headers["x-forwarded-host"] = urlparse(home).hostname if home else "testserver"
    reply = client.post("/api/scan/image", files={"file": ("a.png", b"\x89PNG\r\n\x1a\n" + bytes(32),
                                                                 "image/png")},
                        headers={"origin": origin} if origin else {})
    left = client.get("/api/config").json()["anon_scans_left"]
    assert (reply.status_code, left) == ((200, 2) if works else (403, 3))


# ---- who a request counts for ------------------------------------------------

GUARDED = sorted(app_module.admission._PATHS)
OURS = [None, "https://testserver", "chrome-extension://odannfdijmddamkgnfgodpklipcpimoo",
        "moz-extension://1b2c3d4e-0000-4000-8000-000000000000"]


@pytest.fixture
def home(client, monkeypatch):
    """The site at its own address, with every button on and one request a minute for each visitor."""
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "testserver")
    monkeypatch.setenv("OAUTH_REDIRECT_URL", "https://testserver/auth/google/callback")
    monkeypatch.setenv("CATPHISH_OUTLOOK_BUTTON", "on")
    monkeypatch.setenv("CATPHISH_GMAIL_CLIENT_ID", "ours.apps.googleusercontent.com")
    monkeypatch.setattr(app_module.app.state.work_budget, "per_caller", 1)
    return client


def _knock(client, path, origin):
    """One request that says where it comes from. Its status, or None for a live connection we didn't take."""
    headers = {"origin": origin} if origin else {}
    if not path.startswith("/ws/"):
        return client.post(path, content="x", headers={"Content-Type": "text/plain", **headers})
    try:
        with client.websocket_connect(path, headers=headers) as ws:
            ws.send_json({})
    except WebSocketDisconnect:
        pass


def _counted():
    budget = app_module.app.state.work_budget
    return len(budget._unused) + len(budget._starts)


@pytest.mark.parametrize("path", GUARDED)
def test_what_a_visitor_did_not_ask_for_never_makes_us_busy_for_them(home, path):
    for origin in ("https://other.example", "null", "http://testserver", "https://testserver.other.example") * 2:
        reply = _knock(home, path, origin)
        assert reply is None or (reply.status_code, reply.json()["detail"]) == (403, "Check it on the CatPhish website.")
    assert _counted() == 0
    assert home.post("/api/scan", json=SMS, headers={"origin": "https://testserver"}).status_code == 200
    assert home.get("/api/config").json()["anon_scans_left"] == 2


@pytest.mark.parametrize("path", GUARDED)
def test_our_page_the_extension_and_programs_are_counted_as_before(home, path):
    budget = app_module.app.state.work_budget
    for origin in OURS:
        budget._unused.clear()
        reply = _knock(home, path, origin)
        if path == "/outlook/check" and origin in OURS[2:]:      # only our own pane asks there
            assert reply.status_code == 403
            budget._starts.clear()
            assert _counted() == 0
            continue
        assert reply is None or "Check it on the CatPhish website." not in reply.text
        assert _wait_until(lambda: _counted() == 1), origin
        assert home.post("/api/scan", json=SMS).status_code == 429


@pytest.mark.parametrize("path", GUARDED)
def test_a_copy_without_an_address_of_its_own_takes_every_page(home, monkeypatch, path):
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", None)
    monkeypatch.delenv("OAUTH_REDIRECT_URL")
    reply = _knock(home, path, "http://192.168.1.20:8000")
    assert reply is None or "Check it on the CatPhish website." not in reply.text
    assert _wait_until(lambda: _counted() == 1)


@pytest.mark.parametrize("path", ["/api/gmail/check", "/outlook/check"])
def test_a_button_that_is_off_stays_an_address_that_does_not_exist(home, monkeypatch, path):
    monkeypatch.delenv("CATPHISH_OUTLOOK_BUTTON")
    monkeypatch.delenv("CATPHISH_GMAIL_CLIENT_ID")
    for origin in (*OURS, "https://other.example"):
        assert _knock(home, path, origin).status_code == 404


# ---- a busy minute ----------------------------------------------------------

def _from(address):
    return {"X-Forwarded-For": address}


def _over_socket(client, address, message):
    with client.websocket_connect("/ws/scan", headers=_from(address)) as ws:
        ws.send_json(message)
        while (event := ws.receive_json())["type"] not in ("error", "scan_complete"):
            pass
        return event


def _mistakes(client, address):
    """Requests with nothing in them to check, ten in all."""
    said = [client.post("/api/scan", json=body, headers=_from(address)).status_code
            for body in ({}, {"raw": " "}, {"raw": "hi", "kind": "fax"}, {"raw": "hi", "sender": "a" * 600})]
    said.append(client.post("/api/scan", content=b"{", headers=_from(address)).status_code)
    said.append(client.post("/api/scan/image", files={"file": ("a.txt", b"a", "text/plain")},
                            headers=_from(address)).status_code)
    said.append(client.post("/api/explain", json={"case": {}}, headers=_from(address)).status_code)
    said.append(client.post("/api/open-link", json={"ticket": {}, "link": 0},
                            headers=_from(address)).status_code)
    assert all(400 <= code < 500 and code != 429 for code in said), said
    for message in ([], {"raw": ""}):
        assert _over_socket(client, address, message)["type"] == "error"


def test_a_first_visitor_is_served_in_a_minute_of_mistakes(client, monkeypatch):
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", "on")
    for n in range(3):
        _mistakes(client, f"192.0.2.{n + 1}")
    answer = client.post("/api/scan", json=SMS, headers=_from("198.51.100.1"))
    assert answer.status_code == 200, answer.json()
    assert _over_socket(client, "198.51.100.2", SMS)["type"] == "scan_complete"
    assert _nothing_held()


def test_a_first_visitor_is_served_after_guests_who_are_done_for_today(client, monkeypatch):
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", "on")
    monkeypatch.setattr(app_module, "_ANON_DAILY_LIMIT", 0)
    for n in range(3):
        for _ in range(5):
            answer = client.post("/api/scan", json=SMS, headers=_from(f"192.0.2.{n + 1}"))
            assert answer.status_code == 429 and answer.json()["detail"]["needs_auth"]
            assert _over_socket(client, f"192.0.2.{n + 1}", SMS)["needs_auth"]
    monkeypatch.setattr(app_module, "_ANON_DAILY_LIMIT", 3)
    assert client.post("/api/scan", json=SMS, headers=_from("198.51.100.1")).status_code == 200


def test_one_visitor_still_waits_after_many_tries(client, monkeypatch):
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", "on")
    _mistakes(client, "192.0.2.1")
    answer = client.post("/api/scan", json=SMS, headers=_from("192.0.2.1"))
    assert answer.status_code == 429
    assert "wait a minute" in answer.json()["detail"]["message"]


@pytest.mark.parametrize("socket", [False, True])
def test_real_scans_count_as_before(client, monkeypatch, socket):
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", "on")
    budget = app_module.app.state.work_budget
    monkeypatch.setattr(budget, "per_minute", 4)

    def scan(address):
        if socket:
            event = _over_socket(client, address, SMS)
            return event["type"] == "scan_complete" or event["message"]
        answer = client.post("/api/scan", json=SMS, headers=_from(address))
        return answer.status_code == 200 or answer.json()["detail"]["message"]

    for n in range(4):
        assert scan(f"192.0.2.{n + 1}") is True
    assert "wait a minute" in scan("198.51.100.1")

    app_module.app.state.work_budget = app_module.admission.WorkBudget()
    monkeypatch.setattr(app_module.app.state.work_budget, "per_caller", 2)
    assert scan("192.0.2.9") is True and scan("192.0.2.9") is True
    assert "wait a minute" in scan("192.0.2.9")


def test_a_scan_that_fails_and_a_picture_without_words_count(client, monkeypatch):
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", "on")
    monkeypatch.setattr(app_module.app.state.work_budget, "per_minute", 2)
    picture = {"file": ("a.png", b"\x89PNG\r\n\x1a\n" + b"0" * 20, "image/png")}
    monkeypatch.setattr(app_module.ocr, "is_available", lambda: True)
    monkeypatch.setattr(app_module.ocr, "try_text", lambda raw: "")
    assert client.post("/api/scan/image", files=picture, headers=_from("192.0.2.1")).status_code == 422

    def broken(*args, **kwargs):
        raise RuntimeError

    monkeypatch.setattr(app_module, "scan_sms", broken)
    assert client.post("/api/scan", json=SMS, headers=_from("192.0.2.2")).status_code == 503
    assert client.post("/api/scan", json=SMS, headers=_from("192.0.2.3")).status_code == 429

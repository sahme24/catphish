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
    return not budget._active and not budget._held and not budget._line


def test_closing_the_live_page_stops_the_scan_and_frees_the_place(client, slow_scan):
    ran, scanning, finish = slow_scan
    with client.websocket_connect("/ws/scan") as ws:
        ws.send_json(SMS)
        assert scanning.wait(10)
    assert _wait_until(_nothing_held)
    finish.set()
    time.sleep(0.3)
    assert ran == ["read"]
    # The same person can try again straight away.
    assert client.post("/api/scan", json=SMS).status_code == 200


@pytest.mark.parametrize("accept", ["application/json", "application/x-ndjson"])
def test_closing_a_plain_request_does_the_same(client, slow_scan, accept):
    ran, scanning, finish = slow_scan

    async def go():
        left = asyncio.Event()
        body = [{"type": "http.request", "body": json.dumps(SMS).encode(), "more_body": False}]

        async def receive():
            if body:
                return body.pop()
            await left.wait()
            return {"type": "http.disconnect"}

        async def send(message):
            pass

        scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"},
                 "http_version": "1.1", "method": "POST", "path": "/api/scan", "raw_path": b"/api/scan",
                 "root_path": "", "scheme": "http", "query_string": b"", "client": ("192.0.2.9", 1),
                 "server": ("testserver", 80), "headers": [
                     (b"host", b"testserver"), (b"content-type", b"application/json"),
                     (b"accept", accept.encode())]}
        request = asyncio.create_task(app_module.app(scope, receive, send))
        assert await asyncio.to_thread(scanning.wait, 10)
        left.set()
        await asyncio.wait_for(asyncio.gather(request, return_exceptions=True), 5)
        assert _nothing_held()
        finish.set()
        await asyncio.sleep(0.3)

    asyncio.run(go())
    assert ran == ["read"]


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


def test_a_stuck_database_gets_plain_words(client, stuck, monkeypatch):
    reply = client.post("/api/scan", json=SMS)
    assert reply.status_code == 503 and reply.json() == {"detail": SCAN_TROUBLE}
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

@pytest.mark.parametrize("text", [None, "  \n"])
def test_an_unreadable_screenshot_does_not_cost_a_guest_scan(client, monkeypatch, text):
    monkeypatch.setattr(app_module.ocr, "is_available", lambda: True)
    monkeypatch.setattr(app_module.ocr, "try_text", lambda image: text)
    before = client.get("/api/config").json()["anon_scans_left"]
    reply = client.post("/api/scan/image", files={
        "file": ("blank.png", b"\x89PNG\r\n\x1a\n" + bytes(32), "image/png")})
    assert reply.status_code == 422
    assert client.get("/api/config").json()["anon_scans_left"] == before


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

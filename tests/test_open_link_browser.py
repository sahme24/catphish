"""What a yes covers, in a real browser against a server on this machine that
writes down every request. Skipped where Chromium isn't installed."""

import asyncio
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from threadline import sandbox

TRAPS = ("<img src='/img/unsubscribe?id=1'><iframe src='/frame/reset?token=1'></iframe>"
         "<form id=f method=post action='/post/confirm?token=1' target=w></form>"
         "<script>fetch('/fetch/confirm?token=1');navigator.sendBeacon('/beacon/confirm?token=1');"
         "window.open('/popup/confirm?token=1');f.submit();"
         "new WebSocket('ws://'+location.host+'/ws/confirm?token=1')</script>")


class _Server(BaseHTTPRequestHandler):
    hits: list = []

    def _answer(self):
        type(self).hits.append((self.command, self.path))
        where = {"/start/confirm?token=1": "/middle/verify?code=2",
                 "/middle/verify?code=2": "/end/confirm?token=3",
                 "/plain": "/secret/confirm?token=9"}.get(self.path)
        if self.path.startswith("/loop/"):
            where = "/loop/confirm?token=" + str(int(self.path.split("=")[1]) + 1)
        self.send_response(302 if where else 200)
        if where:
            self.send_header("Location", where)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        if self.path == "/script/confirm?token=1":
            self.wfile.write(b"<script>location='/later/confirm?token=2'</script>")
        elif self.path == "/again/confirm?token=1":
            self.wfile.write(b"<script>location.reload()</script>")
        elif self.path == "/selfpost/confirm?token=1":
            self.wfile.write(b"<form id=f method=post action='/main/confirm?token=1'></form>"
                             b"<script>f.submit()</script>")
        elif not where:
            self.wfile.write(("<h1>Welcome</h1>" + TRAPS).encode())

    do_GET = do_POST = _answer

    def log_message(self, *args):
        pass


@pytest.fixture(params=["route", "worker"])
def visit(request, monkeypatch):
    """Both guards: Playwright's own, and the one the isolated worker adds."""
    if not sandbox._PLAYWRIGHT_AVAILABLE:
        pytest.skip("playwright isn't installed here")
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Server)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(sandbox, "host_problem", lambda host: "")
    monkeypatch.setattr(sandbox, "_WORKER", request.param == "worker")
    monkeypatch.setattr(sandbox, "public_address", lambda host: True)
    _Server.hits = []

    def go(path, consented, until=None):
        async def run():
            async with sandbox.async_playwright() as playwright:
                try:
                    browser = await playwright.chromium.launch()
                except sandbox.PlaywrightError:
                    return None
                result = await sandbox.detonate(f"http://localhost:{server.server_port}{path}", 8000,
                                                browser=browser, consented=consented,
                                                until=until)
                await browser.close()
                return result
        result = asyncio.run(run())
        if result is None:
            pytest.skip("Chromium isn't installed here")
        return result, [hit for hit in _Server.hits if hit[1] != "/favicon.ico"]

    yield go
    server.shutdown()
    server.server_close()


def test_no_yes_no_request(visit):
    result, hits = visit("/start/confirm?token=1", False)
    assert result["error"] == "skipped" and hits == []


@pytest.mark.parametrize("visit", ["worker"], indirect=True)
def test_a_plain_link_never_reaches_a_personal_one_without_a_yes(visit):
    # Playwright's own guard doesn't see every redirect, which is why the
    # worker, the only browser the live site uses, has a second one.
    result, hits = visit("/plain", False)
    assert hits == [("GET", "/plain")] and result["error"]


def test_a_yes_follows_redirects_and_nothing_else(visit):
    result, hits = visit("/start/confirm?token=1", True)
    assert hits == [("GET", "/start/confirm?token=1"), ("GET", "/middle/verify?code=2"),
                    ("GET", "/end/confirm?token=3")]
    assert result["error"] == "" and result["screenshot"]


def test_a_yes_never_sends_a_form(visit):
    _, hits = visit("/selfpost/confirm?token=1", True)
    assert hits == [("GET", "/selfpost/confirm?token=1")]


def test_a_yes_covers_a_page_that_moves_on_by_itself(visit):
    _, hits = visit("/script/confirm?token=1", True)
    assert hits == [("GET", "/script/confirm?token=1"), ("GET", "/later/confirm?token=2")]


def test_a_yes_has_an_end(visit):
    result, hits = visit("/loop/confirm?token=1", True)
    assert result["error"] and len(hits) == (10 if sandbox._WORKER else len(hits))
    assert len(hits) <= 21    # Playwright's own guard doesn't see every redirect


@pytest.mark.parametrize("visit", ["worker"], indirect=True)
def test_going_round_one_address_has_an_end_too(visit):
    result, hits = visit("/again/confirm?token=1", True)
    assert hits == [("GET", "/again/confirm?token=1")] * 10


def test_nothing_starts_after_the_ticket_ends(visit):
    result, hits = visit("/start/confirm?token=1", True, until=time.time() - 1)
    assert result["error"] == "skipped" and hits == []
    result, hits = visit("/start/confirm?token=1", True, until=time.time() + 60)
    assert result["error"] == "" and len(hits) == 3

"""Signing in works from start to finish in a real browser, while the sign-in
pages run only our own files and the scripts written in them.

No real mail leaves (smtplib.SMTP_SSL is a sink) and Google is never asked:
the browser's trip there is answered on the spot, and the server's two
questions to Google are stand-ins, as in test_extension_signin.py.
"""

import re
import socket
import threading
import time
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import pytest

import app as app_module
from threadline import db, mailer
from threadline import email_signin as es

from quick_db import no_disk_wait

sync_api = pytest.importorskip("playwright.sync_api")
uvicorn = pytest.importorskip("uvicorn")

CODE = re.compile(r"^Your CatPhish sign-in code: ([0-9]{6})$")
# Every script or file the page's rules refuse, said where the test can hear it
# on every page the window goes to.
WATCH = """document.addEventListener("securitypolicyviolation",
  e => console.error("REFUSED " + e.violatedDirective + " " + (e.blockedURI || "inline")));"""
REFUSED = re.compile(r"REFUSED|Refused to|Content-Security-Policy", re.I)


class Sink:
    """Stands in for smtplib.SMTP_SSL and keeps each message."""

    sent: list = []

    def __init__(self, *args, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def login(self, user, password):
        pass

    def send_message(self, msg):
        Sink.sent.append(msg)


@pytest.fixture
def site(monkeypatch, tmp_path, request):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "signin.db"))
    monkeypatch.setenv("REPORTIT_SMTP_USER", "robot@example.org")
    monkeypatch.setenv("REPORTIT_SMTP_PASSWORD", "app-password")
    monkeypatch.setenv("REPORTIT_PUBLIC_URL", base)
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "client")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "test")
    for name in ("REPORTIT_SMTP_FROM", "OAUTH_REDIRECT_URL", "REPORTIT_EMAIL_SIGNIN_DAILY_CAP",
                 "REPORTIT_ADMIN_EMAILS", "REPORTIT_TRUST_PROXY", "MICROSOFT_CLIENT_ID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(mailer.smtplib, "SMTP_SSL", Sink)
    monkeypatch.setattr(es, "RESEND_SECONDS", 0)
    token, info = Mock(), Mock()
    token.json.return_value = {"id_token": "test"}
    info.json.return_value = {"aud": "client", "email_verified": True,
                              "email": "ada@example.org", "sub": "ada"}
    monkeypatch.setattr(app_module.http, "post", Mock(return_value=token))
    monkeypatch.setattr(app_module.http, "get", Mock(return_value=info))
    Sink.sent = []
    no_disk_wait(monkeypatch, request)
    db.init_db()
    server = uvicorn.Server(uvicorn.Config(app_module.app, host="127.0.0.1", port=port,
                                           log_level="warning", lifespan="off"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    with sync_api.sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch()
        except sync_api.Error:
            pytest.skip("Chromium isn't installed here")
        yield browser, base
        browser.close()
    server.should_exit = True
    thread.join(timeout=10)


def _window(browser):
    """A new browser window that writes down whatever the page's rules refuse,
    and every script error, on each page it opens."""
    context = browser.new_context()
    context.add_init_script(WATCH)
    page = context.new_page()
    page.problems = []
    page.on("console", lambda m: REFUSED.search(m.text) and page.problems.append(m.text))
    page.on("pageerror", lambda e: page.problems.append(f"error: {e}"))
    return page


def _mail(count=1):
    deadline = time.monotonic() + 10
    while len(Sink.sent) < count and time.monotonic() < deadline:
        time.sleep(0.05)
    assert len(Sink.sent) >= count, "no sign-in email was sent"
    return Sink.sent[count - 1]


def _signed_in_as(page):
    return (page.evaluate("fetch('/api/me').then(r => r.json())")["user"] or {}).get("email")


def _ask_for_a_code(page, base, address="person@example.org"):
    page.goto(base + "/login?next=/history")
    # Hidden until the page's own script hears that email sign-in is on.
    page.locator("#emailForm").wait_for(state="visible", timeout=10000)
    page.fill("#emailInput", address)
    page.click("#emailBtn")
    page.locator("#emailSent").wait_for(state="visible", timeout=10000)
    return _mail()


def test_signing_in_with_the_emailed_code_works_from_start_to_finish(site):
    browser, base = site
    page = _window(browser)
    sent = _ask_for_a_code(page, base)
    page.fill("#codeInput", CODE.match(sent["Subject"]).group(1))
    page.click("#codeBtn")
    page.wait_for_url(base + "/history", timeout=10000)
    assert _signed_in_as(page) == "person@example.org"
    assert page.problems == []


def test_signing_in_with_the_emailed_link_works_from_start_to_finish(site):
    browser, base = site
    computer = _window(browser)
    sent = _ask_for_a_code(computer, base)
    link = re.search(re.escape(base) + r"/auth/email/verify#token=[A-Za-z0-9_-]{43}", sent.get_content())[0]
    # Opened on a phone: another browser, which never saw the sign-in page.
    phone = _window(browser)
    phone.goto(link)
    phone.locator("#ready").wait_for(state="visible", timeout=10000)
    phone.click("#signIn")
    phone.wait_for_url(re.compile(re.escape(base) + r"/(dashboard|history)$"), timeout=10000)
    assert _signed_in_as(phone) == "person@example.org"
    assert computer.problems == [] and phone.problems == []


def test_signing_in_with_google_works_from_start_to_finish(site):
    browser, base = site
    page = _window(browser)

    def google(route):
        asked = parse_qs(urlsplit(route.request.url).query)
        back = f"{asked['redirect_uri'][0]}?code=test&state={asked['state'][0]}"
        route.fulfill(status=302, headers={"Location": back})

    page.route(re.compile(r"^https://accounts\.google\.com/"), google)
    page.goto(base + "/login?next=/history")
    # The page's own script carries where to return on the button.
    assert "next=%2Fhistory" in page.get_attribute("#googleBtn", "href")
    page.click("#googleBtn")
    page.wait_for_url(base + "/history", timeout=10000)
    assert _signed_in_as(page) == "ada@example.org"
    assert page.problems == []


def test_the_extension_pages_open_with_nothing_refused(site):
    browser, base = site
    page = _window(browser)
    page.goto(base + "/auth/extension/done")
    assert "You're signed in" in page.inner_text("body")
    user = db.upsert_google_user("ada@example.org", "Ada", "ada")
    page.context.add_cookies([{"name": "__session", "value": db.create_session(user["id"]),
                               "url": base}])
    page.goto(base + "/auth/extension/connect?link=x")
    assert "ada@example.org" in page.inner_text("body")
    assert page.problems == []

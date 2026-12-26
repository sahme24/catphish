"""Signing in the browser extension: every sign-in ends on a one-click
Connect step, then on a page whose address carries a one-time code, and the
extension swaps it for its own session. Google and the mail server are faked,
so nothing touches the network."""

import base64
import hashlib
import re
import secrets
from unittest.mock import Mock
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

import app as app_module
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from threadline import db, email_signin, mailer, next_page, scanner

from quick_db import no_disk_wait

EXTENSION = {"Origin": "chrome-extension://odannfdijmddamkgnfgodpklipcpimoo"}


def pair():
    verifier = secrets.token_urlsafe(32)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def browser():
    return TestClient(app_module.app, base_url="https://testserver")


@pytest.fixture
def site(monkeypatch, tmp_path, request):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "ext.db"))
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "client")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "test")
    monkeypatch.delenv("OAUTH_REDIRECT_URL", raising=False)
    no_disk_wait(monkeypatch, request)
    db.init_db()
    token, info = Mock(), Mock()
    token.json.return_value = {"id_token": "test"}
    info.json.return_value = {"aud": "client", "email_verified": True,
                              "email": "ada@example.org", "sub": "ada"}
    monkeypatch.setattr(app_module.http, "post", Mock(return_value=token))
    monkeypatch.setattr(app_module.http, "get", Mock(return_value=info))
    monkeypatch.setattr(scanner, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: False)
    return browser()


def google(client, **params):
    started = client.get("/auth/google", params=params, follow_redirects=False)
    state = parse_qs(urlparse(started.headers["location"]).query)["state"][0]
    return client.get("/auth/google/callback", params={"state": state, "code": "c"},
                      follow_redirects=False)


def start(client, challenge, **params):
    """Open the extension's sign-in tab. Returns where it goes and its link."""
    started = client.get("/auth/extension", params={"challenge": challenge, **params},
                         follow_redirects=False)
    location = started.headers["location"]
    return location, parse_qs(urlparse(location).query).get("link", [""])[0]


def connect(client, signed_in):
    """Signed in for an extension sign-in: the tab is on the Connect step.
    Press its one button. Returns the code and the reply."""
    location = signed_in.headers["location"]
    assert location.startswith("/auth/extension/connect?link=")
    assert extension_codes() == 0
    page = client.get(location)
    assert page.status_code == 200 and "Connect CatPhish to this browser" in page.text
    done = client.post(location, follow_redirects=False)
    assert done.status_code == 303 and done.headers["location"].startswith("/auth/extension/done#")
    return done.headers["location"].split("#", 1)[1], done


def sign_in_from_extension(client, challenge):
    started = client.get("/auth/extension", params={"challenge": challenge},
                         follow_redirects=False)
    location = started.headers["location"]
    link = parse_qs(urlparse(location).query)["link"][0]
    assert location == f"/login?from=extension&link={link}"
    cookie = started.headers["set-cookie"].lower()
    assert f"__signin_ext={link.lower()};" in cookie and "path=/auth;" in cookie
    assert challenge.lower() not in cookie
    assert all(flag in cookie for flag in ("httponly", "secure", "samesite=lax", "max-age=900"))
    signed_in = google(client, link=link)
    assert "__session=" in signed_in.headers["set-cookie"]
    return connect(client, signed_in)


def redeem(client, code, verifier, headers=EXTENSION):
    return client.post("/api/extension/session", json={"code": code, "verifier": verifier},
                       headers=headers)


def test_round_trip_gives_the_extension_its_own_session(site):
    verifier, challenge = pair()
    code, _ = sign_in_from_extension(site, challenge)
    # The website is signed in as usual, and the hand-off cookie is gone.
    assert "__signin_ext" not in site.cookies
    assert site.get("/api/me").json()["user"]["email"] == "ada@example.org"
    token = redeem(browser(), code, verifier).json()["token"]
    # The extension, with no cookies at all, is signed in with its own session.
    extension = browser()
    me = extension.get("/api/me", headers={"Authorization": f"Bearer {token}"}).json()
    assert me["user"]["email"] == "ada@example.org"
    # The code works once.
    assert redeem(browser(), code, verifier).status_code == 400


def test_the_done_page_is_plain(site):
    page = site.get("/auth/extension/done")
    assert page.status_code == 200 and "You're signed in" in page.text
    assert "<script" not in page.text and "http" not in page.text.split("<body>")[1]
    assert page.headers["cache-control"] == "no-store"
    assert page.headers["referrer-policy"] == "no-referrer"


def test_the_code_needs_the_extensions_secret(site):
    verifier, challenge = pair()
    code, _ = sign_in_from_extension(site, challenge)
    other, _ = pair()
    assert redeem(browser(), code, other).status_code == 400
    assert redeem(browser(), code, verifier).status_code == 400


def test_a_code_for_an_erased_account_is_refused_like_an_old_one(site):
    verifier, challenge = pair()
    code, _ = sign_in_from_extension(site, challenge)
    with db._connect() as conn:
        (uid,), = conn.execute("SELECT id FROM users").fetchall()
    db.delete_account(uid)
    refused, old = redeem(browser(), code, verifier), redeem(browser(), code, verifier)
    assert refused.status_code == old.status_code == 400 and refused.json() == old.json()


def test_a_web_page_cannot_swap_the_code(site):
    verifier, challenge = pair()
    code, _ = sign_in_from_extension(site, challenge)
    refused = redeem(browser(), code, verifier, {"Origin": "https://evil.example"})
    assert refused.status_code == 403
    assert redeem(browser(), code, verifier).status_code == 200


def test_the_code_is_short_lived(site, monkeypatch):
    verifier, challenge = pair()
    code, _ = sign_in_from_extension(site, challenge)
    now = app_module.time.time()
    monkeypatch.setattr(app_module.time, "time", lambda: now + 121)
    assert redeem(browser(), code, verifier).status_code == 400


def extension_codes():
    with db._connect() as conn:
        return conn.execute("SELECT COUNT(*) FROM oauth_states WHERE provider = 'extension'"
                            ).fetchone()[0]


def test_already_signed_in_on_the_website_connects_with_one_click(site):
    google(site)
    verifier, challenge = pair()
    location, link = start(site, challenge)
    assert location == f"/auth/extension/connect?link={link}"
    page = site.get(location)
    assert page.status_code == 200 and "Connect CatPhish to this browser" in page.text
    assert page.text.count("<button") == 1 and "<script" not in page.text
    assert extension_codes() == 0
    connected = site.post(location, follow_redirects=False)
    assert connected.status_code == 303
    assert connected.headers["location"].startswith("/auth/extension/done#")
    code = connected.headers["location"].split("#", 1)[1]
    assert redeem(browser(), code, verifier).status_code == 200
    # One click, one code.
    assert site.post(location, follow_redirects=False).headers["location"] == "/login?error=state"


def test_no_code_without_the_click(site):
    google(site)
    _, challenge = pair()
    location, _ = start(site, challenge)
    site.get(location)
    assert extension_codes() == 0
    refused = site.post(location, headers={"Sec-Fetch-Site": "cross-site"},
                        follow_redirects=False)
    assert refused.status_code == 403 and extension_codes() == 0
    other = site.post("/auth/extension/connect?link=" + "x" * 32, follow_redirects=False)
    assert other.headers["location"] == "/login?error=state" and extension_codes() == 0


def test_odd_links_go_to_the_sign_in_page(site):
    for challenge in ("", "short", "x" * 44, "a" * 42 + "!"):
        assert site.get("/auth/extension", params={"challenge": challenge},
                        follow_redirects=False).headers["location"] == "/login?error=state"


def test_choosing_google_on_the_welcome_page_skips_a_step(site):
    verifier, challenge = pair()
    # Microsoft isn't set up here, so it falls back to the sign-in page.
    location, link = start(site, challenge, via="microsoft")
    assert location == f"/login?from=extension&link={link}"
    location, link = start(site, challenge, via="google")
    assert location == f"/auth/google?link={link}"
    # Straight through Google, and still one click on Connect before any code.
    code, _ = connect(site, google(site, link=link))
    assert redeem(browser(), code, verifier).status_code == 200


def test_a_plain_website_sign_in_still_ends_on_the_dashboard(site):
    assert google(site).headers["location"] == "/dashboard"


@pytest.mark.parametrize("page", ["/scan", "/history", "/stats", "/dashboard", "/",
                                  "/scan?from=extension", "/guides/fake-cra-message"])
def test_sign_in_returns_you_to_the_page_that_sent_you(site, page):
    assert google(site, next=page).headers["location"] == page
    # Used once: the next sign-in starts fresh.
    assert google(site).headers["location"] == "/dashboard"


BAD_NEXT = [
    "//evil.example/", "https://evil.example/", "http:/evil.example", "/\\evil.example",
    "\\\\evil.example", "javascript:alert(1)", "scan", " /scan", "/scan\r\nSet-Cookie: x=1",
    "/auth/google", "/auth/extension/done", "/auth/extension/connect", "/api/logout", "/api/me", "/x\x00y", "/x\ty",
    "/%5Cevil.example", "/guides/../api/logout", "/guides/%2e%2e/auth/google",
    "/guides/Fake-Page", "/favicon.ico", "/scan/../api/x", "/sc\u00e4n", "/" + "a" * 600,
]


@pytest.mark.parametrize("page", BAD_NEXT)
def test_sign_in_never_returns_you_somewhere_else(site, page):
    assert next_page.safe_next(page) == ""
    assert google(site, next=page).headers["location"] == "/dashboard"


def test_where_to_return_stays_on_the_server(site):
    started = site.get("/auth/google", params={"next": "/history"}, follow_redirects=False)
    assert "/history" not in started.headers["set-cookie"]
    assert "/history" not in started.headers["location"]
    assert all("history" not in value for value in site.cookies.values())


def test_the_extension_hand_off_wins_over_where_to_return(site):
    verifier, challenge = pair()
    _, link = start(site, challenge)
    code, _ = connect(site, google(site, next="/history", link=link))
    assert redeem(site, code, verifier).status_code == 200


def test_the_login_page_carries_where_to_return():
    page = (app_module.STATIC / "auth.html").read_text()
    assert 'button.href = button.getAttribute("href") + "?" + carry;' in page
    assert 'location.href = link ? "/auth/extension/connect?link=" + link : returnTo || "/scan";' in page


def test_an_abandoned_extension_sign_in_leaves_the_next_website_sign_in_alone(site):
    _, challenge = pair()
    start(site, challenge)
    assert google(site, next="/history").headers["location"] == "/history"
    assert "__signin_ext" not in site.cookies


def test_the_older_of_two_extension_tabs_finishes_as_a_plain_sign_in(site):
    _, first = pair()
    verifier, second = pair()
    _, old = start(site, first)
    _, new = start(site, second)
    assert google(site, link=old).headers["location"] == "/dashboard"
    code, _ = connect(site, google(site, link=new))
    assert redeem(browser(), code, verifier).status_code == 200


def test_microsoft_sign_in_keeps_where_to_return(site, monkeypatch):
    monkeypatch.setenv("MICROSOFT_CLIENT_ID", "client")
    monkeypatch.setenv("MICROSOFT_CLIENT_SECRET", "test")
    started = site.get("/auth/microsoft", params={"next": "/history"}, follow_redirects=False)
    state = parse_qs(urlparse(started.headers["location"]).query)["state"][0]
    assert db.consume_oauth_state(state, "microsoft")["next"] == "/history"
    started = site.get("/auth/microsoft", params={"next": "//evil.example"}, follow_redirects=False)
    state = parse_qs(urlparse(started.headers["location"]).query)["state"][0]
    assert db.consume_oauth_state(state, "microsoft")["next"] == ""


@pytest.mark.parametrize("body", ['{"code": "\\ud800", "verifier": "x"}',
                                  '{"code": "abc", "verifier": "\\udfff\\ud800"}',
                                  '{"code": 5, "verifier": []}'])
def test_a_malformed_swap_is_refused_plainly(site, body):
    answer = browser().post("/api/extension/session", content=body,
                            headers={**EXTENSION, "Content-Type": "application/json"})
    assert answer.status_code == 400


@pytest.mark.parametrize("body", ["[" * 100_000 + "]" * 100_000,
                                  '{"code": "' + "a" * 50_000 + '", "verifier": "x"}'])
def test_a_deep_or_huge_swap_is_refused_plainly(site, body):
    answer = browser().post("/api/extension/session", content=body,
                            headers={**EXTENSION, "Content-Type": "application/json"})
    assert answer.status_code == 400


def test_deep_nesting_inside_the_size_limit_is_refused_plainly(site):
    body = "[" * 2000 + "]" * 2000
    assert len(body) <= app_module._EXT_SESSION_BODY_BYTES
    answer = browser().post("/api/extension/session", content=body,
                            headers={**EXTENSION, "Content-Type": "application/json"})
    assert answer.status_code == 400


def test_a_parser_that_runs_out_of_depth_is_refused_plainly(site, monkeypatch):
    def too_deep(*args, **kwargs):
        raise RecursionError
    monkeypatch.setattr(app_module.json, "loads", too_deep)
    answer = browser().post("/api/extension/session", content="[[[]]]",
                            headers={**EXTENSION, "Content-Type": "application/json"})
    assert answer.status_code == 400


class Sink:
    """Stands in for smtplib.SMTP_SSL and keeps each message."""

    sent: list = []

    def __init__(self, host, port, timeout=None, context=None):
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
def mail(monkeypatch):
    monkeypatch.setenv("REPORTIT_SMTP_USER", "robot@example.org")
    monkeypatch.setenv("REPORTIT_SMTP_PASSWORD", "app-password")
    monkeypatch.setenv("REPORTIT_PUBLIC_URL", "https://testserver")
    monkeypatch.delenv("REPORTIT_EMAIL_SIGNIN_DAILY_CAP", raising=False)
    monkeypatch.setattr(mailer.smtplib, "SMTP_SSL", Sink)
    Sink.sent = []
    return Sink.sent


def email_link(client, address, opened_in=None, **body):
    """Ask for an email sign-in link and open it, in this browser unless
    `opened_in` names another. Returns where the "Sign in" button leads."""
    assert client.post("/auth/email/start", json={"email": address, **body}).status_code == 200
    token = re.search(r"/auth/email/verify#token=([A-Za-z0-9_-]{43})",
                      Sink.sent[-1].get_content()).group(1)
    client = opened_in or client
    csrf = client.post("/auth/email/check", json={"token": token}).json()["csrf"]
    return client.post("/auth/email/verify", data={"token": token, "csrf": csrf},
                       follow_redirects=False)


def test_email_sign_in_from_the_extension_connects_it(site, mail):
    verifier, challenge = pair()
    _, link = start(site, challenge)
    signed_in = email_link(site, "grace@example.org", next="/scan", link=link)
    assert "__session=" in signed_in.headers["set-cookie"]
    code, _ = connect(site, signed_in)
    token = redeem(browser(), code, verifier).json()["token"]
    me = browser().get("/api/me", headers={"Authorization": f"Bearer {token}"}).json()
    assert me["user"]["email"] == "grace@example.org"
    assert "__signin_ext" not in site.cookies


def test_email_sign_in_needs_the_browser_that_started_it(site, mail):
    _, challenge = pair()
    _, link = start(site, challenge)
    # A link asked for from another browser is a plain website sign-in.
    elsewhere = browser()
    assert email_link(elsewhere, "grace@example.org", link=link).headers["location"] == "/dashboard"
    assert extension_codes() == 0


def test_an_email_link_opened_in_another_browser_returns_you_there(site, mail):
    _, challenge = pair()
    _, link = start(site, challenge)
    phone = browser()
    landed = email_link(site, "grace@example.org", opened_in=phone, next="/history", link=link)
    assert landed.headers["location"] == "/history"
    assert extension_codes() == 0


def test_an_extension_sign_in_lasts_as_long_as_the_email_link(site, mail):
    assert db.EXTENSION_START_MINUTES == email_signin.LINK_MINUTES
    verifier, challenge = pair()
    _, link = start(site, challenge)
    assert site.post("/auth/email/start", json={"email": "grace@example.org", "link": link}
                     ).status_code == 200
    token = re.search(r"/auth/email/verify#token=([A-Za-z0-9_-]{43})",
                      Sink.sent[-1].get_content()).group(1)
    # 14 minutes later: both still work.
    then = (datetime.now(timezone.utc) - timedelta(minutes=14)).isoformat()
    with db._connect() as conn:
        conn.execute("UPDATE oauth_states SET created_at = ? WHERE provider = 'extension-start'", (then,))
        conn.execute("UPDATE email_signin_links SET created_at = ?", (then,))
    csrf = site.post("/auth/email/check", json={"token": token}).json()["csrf"]
    signed_in = site.post("/auth/email/verify", data={"token": token, "csrf": csrf},
                          follow_redirects=False)
    code, _ = connect(site, signed_in)
    assert redeem(browser(), code, verifier).status_code == 200


def test_an_extension_sign_in_ends_when_the_email_link_does(site, mail):
    _, challenge = pair()
    _, link = start(site, challenge)
    then = (datetime.now(timezone.utc) - timedelta(minutes=16)).isoformat()
    with db._connect() as conn:
        conn.execute("UPDATE oauth_states SET created_at = ? WHERE provider = 'extension-start'", (then,))
    google(site)
    refused = site.post(f"/auth/extension/connect?link={link}", follow_redirects=False)
    assert refused.headers["location"] == "/login?error=state" and extension_codes() == 0


def test_the_connect_step_names_the_account(site, monkeypatch):
    google(site)
    _, challenge = pair()
    location, _ = start(site, challenge)
    page = site.get(location).text
    assert "Signed in as <b>ada@example.org</b>" in page and "Not your account?" in page
    monkeypatch.setattr(db, "user_for_session", lambda *a, **kw: {"email": "<i>x</i>@example.org"})
    page = site.get(location).text
    assert "&lt;i&gt;x&lt;/i&gt;@example.org" in page and "<i>x</i>" not in page


def test_the_connect_step_names_no_account_when_signed_out(site):
    page = browser().get("/auth/extension/connect?link=" + "x" * 32).text
    assert "Signed in as" not in page and "Connect CatPhish to this browser" in page


def typed_code():
    return re.match(r"^Your CatPhish sign-in code: ([0-9]{6})$", Sink.sent[-1]["Subject"]).group(1)


def test_typing_the_email_code_from_the_extension_connects_it(site, mail):
    verifier, challenge = pair()
    _, link = start(site, challenge)
    assert site.post("/auth/email/start", json={"email": "grace@example.org", "next": "/scan",
                                                "link": link}).status_code == 200
    typed = site.post("/auth/email/code", json={"code": typed_code()})
    assert typed.status_code == 200 and "__session=" in typed.headers["set-cookie"]
    went = typed.json()["next"]
    assert went == f"/auth/extension/connect?link={link}"
    code, _ = connect(site, SimpleNamespace(headers={"location": went}))
    token = redeem(browser(), code, verifier).json()["token"]
    me = browser().get("/api/me", headers={"Authorization": f"Bearer {token}"}).json()
    assert me["user"]["email"] == "grace@example.org"


def test_a_typed_code_without_the_extensions_sign_in_returns_you(site, mail):
    _, challenge = pair()
    _, link = start(site, challenge)
    assert site.post("/auth/email/start", json={"email": "grace@example.org", "next": "/history",
                                                "link": link}).status_code == 200
    # This browser no longer holds the extension's sign-in.
    site.cookies.delete("__signin_ext", domain="testserver.local", path="/auth")
    site.cookies.delete("__signin_ext")
    assert "__signin_ext" not in site.cookies
    typed = site.post("/auth/email/code", json={"code": typed_code()})
    assert typed.status_code == 200 and typed.json()["next"] == "/history"
    assert extension_codes() == 0


def test_a_typed_code_in_another_browser_does_nothing(site, mail):
    _, challenge = pair()
    _, link = start(site, challenge)
    assert site.post("/auth/email/start", json={"email": "grace@example.org", "link": link}
                     ).status_code == 200
    refused = browser().post("/auth/email/code", json={"code": typed_code()})
    assert refused.status_code == 410 and extension_codes() == 0


def test_a_plain_email_sign_in_still_returns_you(site, mail):
    assert email_link(site, "grace@example.org", next="/history").headers["location"] == "/history"


def test_scans_with_the_extension_session_and_no_cookie(site):
    verifier, challenge = pair()
    code, _ = sign_in_from_extension(site, challenge)
    token = redeem(browser(), code, verifier).json()["token"]
    bearer = {"Authorization": f"Bearer {token}"}
    extension = browser()
    scanned = extension.post("/api/scan", json={"raw": "From: a@example.org\n\nHello"},
                             headers=bearer)
    assert scanned.status_code == 200 and scanned.json()["tier"] == "signed_in"
    assert extension.post("/api/scan", json={"raw": "Hello"}).json()["tier"] == "anonymous"


def test_the_extension_session_works_only_where_the_extension_needs_it(site):
    verifier, challenge = pair()
    code, _ = sign_in_from_extension(site, challenge)
    token = redeem(browser(), code, verifier).json()["token"]
    bearer = {"Authorization": f"Bearer {token}"}
    assert browser().get("/api/history", headers=bearer).status_code == 401
    assert browser().get("/api/me", headers={"Authorization": f"Basic {token}"}).json()["user"] is None
    # Never as the website's cookie.
    as_cookie = browser()
    as_cookie.cookies.set("__session", token)
    assert as_cookie.get("/api/history").status_code == 401
    assert as_cookie.get("/api/me").json()["user"] is None


def test_the_website_session_is_not_an_extension_session(site):
    google(site)
    web = site.cookies["__session"]
    bearer = {"Authorization": f"Bearer {web}"}
    assert browser().get("/api/me", headers=bearer).json()["user"] is None
    assert browser().post("/api/logout", headers=bearer).status_code == 200
    assert site.get("/api/me").json()["user"]["email"] == "ada@example.org"


def test_signing_out_the_extension_leaves_the_website_signed_in(site):
    verifier, challenge = pair()
    code, _ = sign_in_from_extension(site, challenge)
    token = redeem(browser(), code, verifier).json()["token"]
    bearer = {"Authorization": f"Bearer {token}"}
    out = browser().post("/api/logout", headers=bearer)
    assert out.status_code == 200 and "set-cookie" not in out.headers
    assert browser().get("/api/me", headers=bearer).json()["user"] is None
    assert site.get("/api/me").json()["user"]["email"] == "ada@example.org"
    # The website's own sign-out still works as before.
    site.post("/api/logout")
    assert site.get("/api/me").json()["user"] is None

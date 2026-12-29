"""Sign in with a one-time email code or link: threadline/email_signin.py and its routes.

No real mail leaves: smtplib.SMTP_SSL is replaced by a sink that keeps each
message in a list.
"""

import hashlib
import logging
import re
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

import smtplib

import pytest
from fastapi.testclient import TestClient

import app as app_module
from threadline import db, mailer
from threadline import email_signin as es

from quick_db import no_disk_wait

LINK = re.compile(r"https://testserver/auth/email/verify#token=([A-Za-z0-9_-]{43})")
SUBJECT_CODE = re.compile(r"^Your CatPhish sign-in code: ([0-9]{6})$")


class Sink:
    """Stands in for smtplib.SMTP_SSL."""

    sent: list = []
    fail = False

    def __init__(self, host, port, timeout=None, context=None):
        self.host, self.port = host, port

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def login(self, user, password):
        pass

    def send_message(self, msg):
        if Sink.fail:
            raise Sink.fail if isinstance(Sink.fail, Exception) else OSError("connection reset")
        Sink.sent.append(msg)


@pytest.fixture
def site(monkeypatch, tmp_path, request):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "email.db"))
    monkeypatch.setenv("REPORTIT_SMTP_USER", "robot@example.org")
    monkeypatch.setenv("REPORTIT_SMTP_PASSWORD", "app-password")
    monkeypatch.delenv("REPORTIT_SMTP_FROM", raising=False)
    monkeypatch.setenv("REPORTIT_PUBLIC_URL", "https://testserver")
    monkeypatch.delenv("OAUTH_REDIRECT_URL", raising=False)
    monkeypatch.delenv("REPORTIT_EMAIL_SIGNIN_DAILY_CAP", raising=False)
    monkeypatch.delenv("REPORTIT_ADMIN_EMAILS", raising=False)
    monkeypatch.delenv("REPORTIT_TRUST_PROXY", raising=False)
    monkeypatch.setattr(mailer.smtplib, "SMTP_SSL", Sink)
    # Most tests ask for several codes in a row. The wait between them has
    # its own tests below, under "Resend code" (the `waits` fixture).
    monkeypatch.setattr(es, "RESEND_SECONDS", 0)
    Sink.sent = []
    Sink.fail = False
    no_disk_wait(monkeypatch, request)
    db.init_db()
    return TestClient(app_module.app, base_url="https://testserver")


def _start(client, email="Person@Outlook.com", next_path="", **kw):
    return client.post("/auth/email/start", json={"email": email, "next": next_path}, **kw)


def _token(index=-1):
    return LINK.search(Sink.sent[index].get_content()).group(1)


def _check(client, token):
    return client.post("/auth/email/check", json={"token": token})


def _sign_in(client, token, csrf=None):
    if csrf is None:
        checked = _check(client, token)
        assert checked.status_code == 200
        csrf = checked.json()["csrf"]
    return client.post("/auth/email/verify", data={"token": token, "csrf": csrf},
                       follow_redirects=False)


def _age_links(minutes):
    then = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
    with db._connect() as conn:
        conn.execute("UPDATE email_signin_links SET created_at = ?", (then,))


# ------------------------------------------------------------------ schema

def test_a_failed_schema_update_is_not_taken_as_done(site, monkeypatch):
    real = db._connect

    class Locked:
        """A connection whose schema update meets a locked database."""

        def __init__(self):
            self.conn = real()

        def __getattr__(self, name):
            return getattr(self.conn, name)

        def execute(self, sql, *args):
            if sql.startswith("ALTER TABLE"):
                raise sqlite3.OperationalError("database is locked")
            return self.conn.execute(sql, *args)

    # A database from before the extension sign-in column.
    es._connect().close()
    with real() as conn:
        conn.execute("ALTER TABLE email_signin_links DROP COLUMN link")
    es._ready.clear()
    monkeypatch.setattr(db, "_connect", Locked)
    with pytest.raises(sqlite3.OperationalError):
        es._connect()
    assert not es._ready
    monkeypatch.setattr(db, "_connect", real)
    es._connect().close()
    with real() as conn:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(email_signin_links)")}
    assert "link" in columns and es._ready


# ---------------------------------------------------------------- happy path

def test_link_signs_in_once_and_lands_on_the_dashboard(site):
    started = _start(site)
    assert started.status_code == 200
    assert started.json()["message"] == es.SENT_REPLY
    assert len(Sink.sent) == 1
    # No account exists until the link is used.
    with db._connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0

    token = _token()
    page = site.get("/auth/email/verify")
    assert page.status_code == 200 and 'action="/auth/email/verify"' in page.text

    checked = _check(site, token)
    assert checked.status_code == 200
    assert checked.json()["email"] == "person@outlook.com"
    csrf_cookie = [c for c in checked.headers.get_list("set-cookie") if c.startswith("__signin_email=")]
    assert csrf_cookie and "HttpOnly" in csrf_cookie[0] and "SameSite=strict" in csrf_cookie[0]
    assert "Path=/auth/email" in csrf_cookie[0] and "Secure" in csrf_cookie[0]

    done = _sign_in(site, token, checked.json()["csrf"])
    assert done.status_code == 303
    assert done.headers["location"] == "/dashboard"
    session = [c for c in done.headers.get_list("set-cookie") if c.startswith("__session=")]
    assert session, "no session cookie"
    # The same flags Google sign-in uses.
    assert "HttpOnly" in session[0] and "SameSite=lax" in session[0] and "Secure" in session[0]
    assert "Max-Age=%d" % (db.SESSION_DAYS * 86400) in session[0]

    me = site.get("/api/me").json()["user"]
    assert me["email"] == "person@outlook.com"
    assert me["provider"] == "email"
    assert me["is_admin"] is False


def test_the_email_is_plain_calm_and_has_no_tracking(site):
    _start(site, "someone@yahoo.com")
    msg = Sink.sent[0]
    code = SUBJECT_CODE.match(msg["Subject"]).group(1)
    assert msg["From"] == "CatPhish <robot@example.org>"
    assert msg["To"] == "someone@yahoo.com"
    assert msg.get_content_type() == "text/plain" and not msg.is_multipart()
    body = msg.get_content()
    assert LINK.search(body)
    # The code stands on its own line, so it is easy to read and copy.
    assert f"\n    {code}\n" in body
    assert "expire in 15 minutes" in body
    assert "using one cancels the other" in body
    assert "same browser where you" in body
    assert "never asks for this code" in body
    assert "If you didn't ask for this, ignore it." in body
    assert "<img" not in body.lower() and "<html" not in body.lower()
    for scary in ("urgent", "immediately", "suspended", "verify your account",
                  "act now", "locked", "within 24 hours", "!"):
        assert scary not in body.lower(), scary
    # The code rides after the "#", so it never reaches a server log.
    assert "?token=" not in body


def test_next_survives_the_email_round_trip(site):
    _start(site, next_path="/scan")
    done = _sign_in(site, _token())
    assert done.status_code == 303
    assert done.headers["location"] == "/scan"


def test_next_with_a_query_is_kept(site):
    _start(site, next_path="/scan?from=extension")
    assert _sign_in(site, _token()).headers["location"] == "/scan?from=extension"


def test_signed_in_on_scan_after_following_the_redirect(site):
    _start(site, next_path="/scan")
    landed = site.post("/auth/email/verify",
                       data={"token": _token(), "csrf": _check(site, _token()).json()["csrf"]})
    assert landed.status_code == 200
    assert landed.url.path == "/scan"
    assert site.get("/api/me").json()["user"]["provider"] == "email"


def test_plus_address_signs_in_as_typed(site):
    _start(site, "Name+CatPhish@Hotmail.com")
    assert Sink.sent[0]["To"] == "name+catphish@hotmail.com"
    _sign_in(site, _token())
    assert site.get("/api/me").json()["user"]["email"] == "name+catphish@hotmail.com"


def test_second_sign_in_uses_the_same_account(site):
    _start(site)
    _sign_in(site, _token())
    first = site.get("/api/me").json()["user"]["id"]
    other = TestClient(app_module.app, base_url="https://testserver")
    _start(other)
    _sign_in(other, _token())
    assert other.get("/api/me").json()["user"]["id"] == first


# ----------------------------------------------------- expiry, reuse, wrong

def test_expired_link_is_refused(site):
    _start(site)
    token = _token()
    checked = _check(site, token)
    _age_links(es.LINK_MINUTES + 1)
    assert _check(site, token).status_code == 410
    done = _sign_in(site, token, checked.json()["csrf"])
    assert done.status_code == 303
    assert done.headers["location"] == "/login?error=email_link"
    assert site.get("/api/me").json()["user"] is None


def test_link_just_inside_the_window_still_works(site):
    _start(site)
    _age_links(es.LINK_MINUTES - 1)
    assert _sign_in(site, _token()).headers["location"] == "/dashboard"


def test_link_works_only_once(site):
    _start(site)
    token = _token()
    assert _sign_in(site, token).headers["location"] == "/dashboard"
    # A second browser with a valid CSRF cookie of its own (from another link)
    # still can't use the code again.
    again = TestClient(app_module.app, base_url="https://testserver")
    assert _check(again, token).status_code == 410
    _start(again, "other@example.com")
    csrf = _check(again, _token()).json()["csrf"]
    reused = _sign_in(again, token, csrf)
    assert reused.headers["location"] == "/login?error=email_link"
    assert again.get("/api/me").json()["user"] is None


@pytest.mark.parametrize("token", [
    secrets.token_urlsafe(32),          # right shape, never issued
    "short",
    "A" * 44,
    "' OR 1=1 --" + "A" * 32,
    "",
])
def test_wrong_token_is_refused(site, token):
    _start(site)
    assert _check(site, token).status_code in (410, 422)
    csrf = _check(site, _token()).json()["csrf"]
    done = _sign_in(site, token, csrf)
    assert done.headers["location"] == "/login?error=email_link"
    assert site.get("/api/me").json()["user"] is None
    # The real code is untouched.
    assert _sign_in(site, _token()).headers["location"] == "/dashboard"


def test_only_a_hash_of_the_code_is_stored(site):
    _start(site)
    token = _token()
    with db._connect() as conn:
        rows = [tuple(r) for r in conn.execute("SELECT * FROM email_signin_links")]
    assert rows and all(token not in str(v) for row in rows for v in row)
    assert rows[0][0] == es._hash(token)


# ----------------------------------------------------------- pre-fetch, CSRF

def test_opening_the_link_does_not_use_it_up(site):
    _start(site)
    token = _token()
    scanner = TestClient(app_module.app, base_url="https://testserver")
    for _ in range(5):  # a mail scanner opening and rendering the page
        assert scanner.get("/auth/email/verify").status_code == 200
        assert _check(scanner, token).status_code == 200
    assert scanner.get("/api/me").json()["user"] is None
    assert _sign_in(site, token).headers["location"] == "/dashboard"


def test_post_without_the_csrf_cookie_is_refused_and_keeps_the_code(site):
    _start(site)
    token = _token()
    csrf = _check(site, token).json()["csrf"]
    stranger = TestClient(app_module.app, base_url="https://testserver")
    forged = stranger.post("/auth/email/verify", data={"token": token, "csrf": csrf},
                           follow_redirects=False)
    assert forged.headers["location"] == "/login?error=state"
    assert stranger.get("/api/me").json()["user"] is None
    assert es.peek(token) == "person@outlook.com"


def test_post_with_a_wrong_csrf_value_is_refused(site):
    _start(site)
    token = _token()
    _check(site, token)
    done = _sign_in(site, token, csrf="x" * 43)
    assert done.headers["location"] == "/login?error=state"
    assert es.peek(token)


def test_cross_site_post_is_refused(site):
    _start(site)
    token = _token()
    csrf = _check(site, token).json()["csrf"]
    forged = site.post("/auth/email/verify", data={"token": token, "csrf": csrf},
                       headers={"Sec-Fetch-Site": "cross-site"}, follow_redirects=False)
    assert forged.headers["location"] == "/login?error=state"
    assert es.peek(token)


def test_start_needs_json_so_other_sites_cannot_send_mail(site):
    sent = site.post("/auth/email/start", content='{"email": "a@example.com"}',
                     headers={"Content-Type": "text/plain"})
    assert sent.status_code == 422
    form = site.post("/auth/email/start", data={"email": "a@example.com"})
    assert form.status_code == 422
    cross = _start(site, headers={"Sec-Fetch-Site": "cross-site"})
    assert cross.status_code == 403
    assert Sink.sent == []


# ------------------------------------------------------------------- limits

def _from(ip):
    return {"headers": {"X-Forwarded-For": ip}}


def test_three_links_per_address_per_hour(site):
    replies = [_start(site, "a@example.com") for _ in range(3)]
    assert {r.status_code for r in replies} == {200}
    assert {r.json()["message"] for r in replies} == {es.SENT_REPLY}
    fourth = _start(site, "a@example.com")
    assert fourth.status_code == 429
    assert "spam or junk" in fourth.json()["detail"]
    assert len(Sink.sent) == es.PER_ADDRESS_PER_HOUR == 3


def test_plus_addresses_and_gmail_dots_share_one_limit(site):
    for address in ("x.y@gmail.com", "xy+1@gmail.com", "X.Y+2@googlemail.com"):
        assert _start(site, address).status_code == 200
    assert _start(site, "xy@gmail.com").status_code == 429
    assert len(Sink.sent) == 3
    for address in ("pat@outlook.com", "pat+a@outlook.com", "pat+b@outlook.com"):
        _start(site, address)
    assert _start(site, "pat+c@outlook.com").status_code == 429
    assert len(Sink.sent) == 6


def test_others_cannot_lock_your_network_out_or_flood_an_inbox(site, monkeypatch):
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", "on")
    for _ in range(3):  # someone else asks for your address three times
        _start(site, "victim@example.com", **_from("198.51.100.7"))
    mine = _start(site, "victim@example.com", **_from("203.0.113.9"))
    assert mine.status_code == 200 and len(Sink.sent) == 4
    # From every network together an inbox gets at most PER_INBOX_PER_HOUR,
    # and past that the person asking is told, never left waiting.
    replies = [_start(site, "victim@example.com", **_from(f"192.0.2.{n}")) for n in range(10)]
    assert [r.status_code for r in replies] == [200, 200] + [429] * 8
    assert len(Sink.sent) == es.PER_INBOX_PER_HOUR
    late = _start(site, "victim@example.com", **_from("203.0.113.9"))
    assert late.status_code == 429 and "spam or junk" in late.json()["detail"]


def test_refused_recipient_still_counts(site):
    Sink.fail = smtplib.SMTPRecipientsRefused({"a@example.com": (550, b"no such user")})
    for _ in range(3):
        assert _start(site, "a@example.com").status_code == 503
    assert _start(site, "a@example.com").status_code == 429
    with db._connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM email_signin_sends").fetchone()[0] == 3


def test_failed_send_gives_its_place_back(site):
    Sink.fail = True
    for _ in range(5):
        failed = _start(site, "a@example.com")
        assert failed.status_code == 503 and "couldn't send the email" in failed.json()["detail"]
    with db._connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM email_signin_sends").fetchone()[0] == 0
    Sink.fail = False
    assert _start(site, "a@example.com").status_code == 200
    assert len(Sink.sent) == 1


def test_a_slow_mail_server_does_not_hold_the_page(site, monkeypatch):
    done = threading.Event()
    monkeypatch.setattr(app_module, "_SIGNIN_MAIL_WAIT_S", 0.05)
    monkeypatch.setattr(mailer, "send_signin_link", lambda *a: done.wait(10) and "sent")
    reply = _start(site, "a@example.com").json()
    # Nothing has gone out yet, so it says so and what to do if nothing comes.
    assert reply["sending"] is True and reply["message"] == es.SENDING_REPLY
    assert "still sending" in reply["message"] and "ask for a new one" in reply["message"]
    done.set()
    page = site.get("/login").text
    assert "if (data.sending)" in page and "We're still sending a 6-digit code to " in page


def test_limit_frees_up_after_an_hour(site):
    for _ in range(3):
        _start(site, "a@example.com")
    then = (datetime.now(timezone.utc) - timedelta(minutes=61)).isoformat()
    with db._connect() as conn:
        conn.execute("UPDATE email_signin_sends SET created_at = ?", (then,))
    _start(site, "a@example.com")
    assert len(Sink.sent) == 4


def test_ten_links_per_network_per_hour(site):
    for n in range(es.PER_NETWORK_PER_HOUR):
        assert _start(site, f"user{n}@example.com").status_code == 200
    blocked = _start(site, "one.more@example.com")
    assert blocked.status_code == 429
    assert "network" in blocked.json()["detail"]
    assert len(Sink.sent) == 10


def test_an_ipv6_network_counts_once(site, monkeypatch):
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", "on")
    for n in range(es.PER_NETWORK_PER_HOUR):
        assert _start(site, f"u{n}@example.com", **_from(f"2001:db8:1:{n:x}::1")).status_code == 200
    rotated = _start(site, "next@example.com", **_from("2001:db8:1:ff:ffff:ffff:ffff:fffe"))
    assert rotated.status_code == 429
    other = _start(site, "next@example.com", **_from("2001:db8:1:100::1"))
    assert other.status_code == 200


def test_network_key():
    assert es.network_key("2001:db8::1") == es.network_key("2001:db8::ffff:1")
    assert es.network_key("2001:db8::1") == es.network_key("2001:db8:0:ff::1")
    assert es.network_key("2001:db8::1") != es.network_key("2001:db8:0:100::1")
    assert es.network_key("::ffff:198.51.100.7") == es.network_key("198.51.100.7")
    assert es.network_key("198.51.100.7") != es.network_key("198.51.100.8")


def test_daily_cap_per_network(site, monkeypatch):
    then = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()
    key = db.scramble(es.network_key("testclient"))
    with db._connect() as conn:
        es._connect().close()
        for n in range(es.PER_NETWORK_PER_DAY):
            conn.execute("INSERT INTO email_signin_sends (inbox, ip_hash, created_at)"
                         " VALUES (?, ?, ?)", (f"old{n}@example.com", key, then))
    assert _start(site, "fresh@example.com").status_code == 429


def test_daily_cap(site, monkeypatch):
    monkeypatch.setenv("REPORTIT_EMAIL_SIGNIN_DAILY_CAP", "2")
    assert _start(site, "a@example.com").status_code == 200
    assert _start(site, "b@example.com").status_code == 200
    busy = _start(site, "c@example.com")
    assert busy.status_code == 503
    assert len(Sink.sent) == 2


@pytest.mark.parametrize("address", [
    "", "plain", "a@b", "@example.com", "a@@example.com", "a b@example.com",
    "a@exa mple.com", "Name <a@example.com>", "a@example.com\r\nBcc: x@evil.com",
    "a..b@example.com", ".a@example.com", "a@-example.com", "a@example.c",
    "\u00e9@example.com", "a@[127.0.0.1]", "a@example.com,b@example.com",
    "x" * 65 + "@example.com",
])
def test_invalid_addresses_are_refused(site, address):
    reply = _start(site, address)
    assert reply.status_code == 422
    assert Sink.sent == []


def test_normalize():
    assert es.normalize("  Pat.Lee+news@Outlook.COM ") == "pat.lee+news@outlook.com"
    assert es.normalize("o'brien@example.co.uk") == "o'brien@example.co.uk"
    assert es.normalize("a@xn--bcher-kva.example") == "a@xn--bcher-kva.example"
    assert es.inbox_key("Pat.Lee+news@Outlook.com") == "pat.lee@outlook.com"
    assert es.inbox_key("p.a.t+x@googlemail.com") == "pat@gmail.com"


# -------------------------------------------------------------- enumeration

def test_same_reply_for_every_address(site, monkeypatch):
    db.upsert_google_user("google.user@example.com", "G", "sub-1")
    _start(site, "email.user@example.com")
    _sign_in(site, _token())
    fresh = TestClient(app_module.app, base_url="https://testserver")
    replies = [_start(fresh, address) for address in
               ("nobody@example.com", "google.user@example.com", "email.user@example.com")]
    assert len({(r.status_code, r.text) for r in replies}) == 1
    assert replies[0].status_code == 200
    # Past the hourly limit, an address with an account and one without also
    # get the same answer.
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", "on")
    for address in ("google.user@example.com", "nobody@example.com"):
        for n in range(es.PER_INBOX_PER_HOUR):
            _start(site, address, **_from(f"192.0.2.{n}"))
    limited = [_start(fresh, address, **_from("203.0.113.50"))
               for address in ("google.user@example.com", "nobody@example.com")]
    assert limited[0].status_code == 429
    assert limited[0].text == limited[1].text


# ------------------------------------------------------------- bad "next"

@pytest.mark.parametrize("bad", [
    "//evil.example/", "https://evil.example/", "http:/evil.example", "/\\evil.example",
    "\\\\evil.example", "javascript:alert(1)", "scan", " /scan", "/scan\r\nSet-Cookie: x=1",
    "/auth/email/verify", "/auth/google", "/api/logout", "/x\x00y", "/x\ty",
    "/%5Cevil.example", "/guides/../api/logout", "/guides/%2e%2e/auth/google",
    "/guides/Fake-Page", "/guides/a/b", "/favicon.ico", "/iphone/CatPhish-Quick-Check.shortcut", "/scan/../api/x",
    "/sc\u00e4n", "/" + "a" * 600,
])
def test_bad_next_is_dropped(site, bad):
    assert es.safe_next(bad) == ""
    _start(site, next_path=bad)
    done = _sign_in(site, _token())
    assert done.headers["location"] == "/dashboard"


@pytest.mark.parametrize("good", ["/", "/scan", "/history", "/scan?x=1#top",
                                  "/guides/fake-cra-message", "/dashboard"])
def test_good_next_is_kept(good):
    assert es.safe_next(good) == good


# ------------------------------------------------------------- one account

def test_email_link_signs_a_google_user_into_their_account(site):
    google = db.upsert_google_user("Pat@Example.com", "Pat", "sub-9")
    _start(site, "pat@example.com")
    _sign_in(site, _token())
    me = site.get("/api/me").json()["user"]
    assert me["id"] == google["id"]
    assert me["provider"] == "google"


def test_google_sign_in_later_keeps_the_email_account(site):
    _start(site, "sam@example.com")
    _sign_in(site, _token())
    first = site.get("/api/me").json()["user"]
    linked = db.upsert_google_user("sam@example.com", "Sam", "sub-3")
    assert linked["id"] == first["id"]
    assert linked["provider"] == "google"
    # And the email link still finds it afterwards.
    other = TestClient(app_module.app, base_url="https://testserver")
    _start(other, "sam@example.com")
    _sign_in(other, _token())
    assert other.get("/api/me").json()["user"]["id"] == first["id"]


def test_email_link_never_reaches_a_microsoft_account(site):
    ms = db.upsert_microsoft_user("9188040d-6c67-4c5b-b112-36a304b66dad",
                                  "00000000-0000-0000-0000-000000000001", "M", "m@example.com")
    _start(site, "m@example.com")
    _sign_in(site, _token())
    me = site.get("/api/me").json()["user"]
    assert me["id"] != ms["id"] and me["provider"] == "email"


def test_email_account_is_never_the_owner(site, monkeypatch):
    monkeypatch.setenv("REPORTIT_ADMIN_EMAILS", "owner@example.org")
    _start(site, "owner@example.org")
    _sign_in(site, _token())
    assert site.get("/api/admin/stats").status_code == 404
    # Control: once the owner signs in with Google, the same account is theirs.
    db.upsert_google_user("owner@example.org", "Owner", "sub-owner")
    assert site.get("/api/admin/stats").status_code == 200


# ------------------------------------------------------------ odd requests

@pytest.mark.parametrize("body", [
    "token=" + "A" * 5000 + "&csrf=x",
    "a=1&b=2&c=3&d=4&e=5&token=x&csrf=y",
    "token=\u00e9&csrf=x".encode("utf-8").decode("latin-1"),
])
def test_odd_verify_bodies_are_refused_without_using_the_code(site, body):
    _start(site)
    token = _token()
    _check(site, token)
    done = site.post("/auth/email/verify", content=body.encode("latin-1"),
                     headers={"Content-Type": "application/x-www-form-urlencoded"},
                     follow_redirects=False)
    assert done.status_code == 303 and done.headers["location"] == "/login?error=state"
    assert es.peek(token)


def test_code_is_used_once_even_when_two_tabs_race(site):
    _start(site)
    token = _token()
    results = []
    gate = threading.Barrier(8)

    def use():
        gate.wait()
        results.append(es.consume(token))

    threads = [threading.Thread(target=use) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(r is not None for r in results) == 1


def test_a_second_tab_keeps_the_first_tabs_button_working(site):
    _start(site)
    first = _token()
    csrf = _check(site, first).json()["csrf"]
    _start(site, "second@example.com")
    assert _check(site, _token()).json()["csrf"] == csrf
    assert _sign_in(site, first, csrf).headers["location"] == "/dashboard"


def test_google_and_email_first_sign_ins_racing_share_one_account(site):
    results = []
    gate = threading.Barrier(2)

    def google():
        gate.wait()
        results.append(db.upsert_google_user("race@example.com", "R", "sub-r")["id"])

    def by_email():
        gate.wait()
        results.append(db.upsert_email_user("race@example.com")["id"])

    threads = [threading.Thread(target=google), threading.Thread(target=by_email)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(results) == 2 and results[0] == results[1]


# ------------------------------------------------------ setup and secrets

def test_no_links_built_from_an_untrusted_host(site, monkeypatch):
    monkeypatch.delenv("REPORTIT_PUBLIC_URL")
    evil = TestClient(app_module.app, base_url="https://evil.example")
    assert _start(evil).status_code == 503
    assert evil.get("/api/config").json()["email"] is False
    assert Sink.sent == []


def test_oauth_redirect_url_pins_the_link_origin(site, monkeypatch):
    monkeypatch.delenv("REPORTIT_PUBLIC_URL")
    monkeypatch.setenv("OAUTH_REDIRECT_URL", "https://catphishai.example/auth/google/callback")
    evil = TestClient(app_module.app, base_url="https://testserver",
                      headers={"Host": "evil.example"})
    assert _start(evil).status_code == 200
    assert "https://catphishai.example/auth/email/verify#token=" in Sink.sent[0].get_content()


def test_local_dev_links_point_at_localhost(site, monkeypatch):
    monkeypatch.delenv("REPORTIT_PUBLIC_URL")
    local = TestClient(app_module.app, base_url="http://localhost:8000")
    assert _start(local).status_code == 200
    assert "http://localhost:8000/auth/email/verify#token=" in Sink.sent[0].get_content()


def test_hidden_without_mail_settings(site, monkeypatch):
    monkeypatch.delenv("REPORTIT_SMTP_PASSWORD")
    assert site.get("/api/config").json()["email"] is False
    assert _start(site).status_code == 503


@pytest.mark.parametrize("sender", ["onboarding@resend.dev", "Onboarding@Resend.DEV",
                                    "CatPhish <onboarding@resend.dev>", "x@mail.resend.dev"])
def test_hidden_while_the_sender_only_reaches_the_owner(site, monkeypatch, sender):
    # Resend's test sender delivers to the Resend account's owner and nobody else.
    monkeypatch.setenv("REPORTIT_SMTP_FROM", sender)
    assert site.get("/api/config").json()["email"] is False
    assert _start(site).status_code == 503
    assert site.post("/auth/email/resend", json={}).status_code == 503
    assert Sink.sent == []
    # Notes to the owner still go from it.
    assert mailer.configured()


def test_back_once_the_sender_is_our_own(site, monkeypatch):
    for sender in ("signin@catphishai.example", "signin@notresend.dev"):
        monkeypatch.setenv("REPORTIT_SMTP_FROM", sender)
        assert site.get("/api/config").json()["email"] is True
        assert _start(site).status_code == 200
    assert len(Sink.sent) == 2


def test_config_offers_email_when_ready(site):
    assert site.get("/api/config").json()["email"] is True


def test_nothing_secret_reaches_the_logs(site, caplog):
    caplog.set_level(logging.DEBUG)
    Sink.fail = True
    _start(site, "quiet@example.com")
    Sink.fail = False
    _start(site, "quiet@example.com")
    token = _token()
    _sign_in(site, token)
    text = caplog.text
    assert "Sign-in email failed (OSError)" in text
    assert token not in text
    assert "quiet@example.com" not in text


def test_sign_in_page_has_the_email_form_and_keeps_microsoft_hidden(site):
    page = site.get("/login").text
    assert 'id="emailForm"' in page and "Continue with email" in page
    assert "Check your inbox" in page
    assert re.search(r'id="microsoftBtn"[^>]*hidden', page)
    assert "/auth/email/start" in page and 'get("next")' in page


def test_old_rows_are_cleared_by_the_regular_cleanup(site):
    _start(site)
    _age_links(es.LINK_MINUTES + 1)
    then = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
    with db._connect() as conn:
        conn.execute("UPDATE email_signin_sends SET created_at = ?", (then,))
    db.purge_stale()
    with db._connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM email_signin_links").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM email_signin_sends").fetchone()[0] == 0


# ------------------------------------------------------------ typed codes
#
# The code is the main way in: it signs in the browser that asked for it,
# even when the email is read on a phone.

def _code(index=-1):
    msg = Sink.sent[index]
    code = SUBJECT_CODE.match(msg["Subject"]).group(1)
    assert f"\n    {code}\n" in msg.get_content()
    return code


def _type(client, code, **kw):
    return client.post("/auth/email/code", json={"code": code}, **kw)


def _wrong(code):
    return f"{(int(code) + 1) % 1000000:06d}"


def _row():
    with db._connect() as conn:
        return dict(conn.execute("SELECT * FROM email_signin_links").fetchone())


def test_right_code_signs_in_and_lands_on_the_dashboard(site):
    _start(site)
    typed = _type(site, _code())
    assert typed.status_code == 200
    assert typed.json() == {"ok": True, "next": "/dashboard"}
    assert "__session" in typed.headers.get("set-cookie", "") or site.cookies
    me = site.get("/api/me").json()["user"]
    assert me["email"] == "person@outlook.com"
    assert me["provider"] == "email"
    # The cookie that tied the code to this browser is cleared.
    assert not any(c.name == "__signin_email_code" for c in site.cookies.jar)


def test_code_keeps_next_and_lands_signed_in_on_scan(site):
    _start(site, next_path="/scan")
    typed = _type(site, _code())
    assert typed.json()["next"] == "/scan"
    landed = site.get(typed.json()["next"])
    assert landed.status_code == 200 and landed.url.path == "/scan"
    assert site.get("/api/me").json()["user"]["provider"] == "email"


def test_code_keeps_next_with_a_query(site):
    _start(site, next_path="/scan?from=extension")
    assert _type(site, _code()).json()["next"] == "/scan?from=extension"


def test_wrong_code_is_refused_and_the_right_one_still_works(site):
    _start(site)
    code = _code()
    wrong = _type(site, _wrong(code))
    assert wrong.status_code == 400
    assert "4 tries left" in wrong.json()["detail"]
    assert site.get("/api/me").json()["user"] is None
    assert _type(site, code).status_code == 200


def test_five_wrong_codes_and_the_code_is_dead_but_the_link_works(site):
    _start(site)
    code = _code()
    replies = [_type(site, _wrong(code)) for _ in range(es.MAX_TRIES)]
    assert [r.status_code for r in replies] == [400, 400, 400, 400, 410]
    assert [r.json()["detail"].count(f"{n} tries left") for r, n in
            zip(replies[:4], (4, 3, 2, 1))] == [1, 1, 1, 1]
    assert "Too many wrong tries for this code" in replies[-1].json()["detail"]
    # Even the right code is refused now.
    assert _type(site, code).status_code == 410
    assert site.get("/api/me").json()["user"] is None
    assert _row()["code_hash"] is None
    # The link in the same email is still good.
    assert _sign_in(site, _token()).headers["location"] == "/dashboard"


def test_expired_code_is_refused(site):
    _start(site)
    _age_links(es.LINK_MINUTES + 1)
    refused = _type(site, _code())
    assert refused.status_code == 410
    assert "expired" in refused.json()["detail"]
    assert site.get("/api/me").json()["user"] is None


def test_code_just_inside_the_window_still_works(site):
    _start(site)
    _age_links(es.LINK_MINUTES - 1)
    assert _type(site, _code()).status_code == 200


def test_code_works_only_once(site):
    _start(site)
    code = _code()
    assert _type(site, code).status_code == 200
    site.post("/api/logout")
    assert _type(site, code).status_code == 410
    assert site.get("/api/me").json()["user"] is None


def test_another_browser_cannot_use_the_code(site):
    _start(site)
    code = _code()
    # No cookie at all: the code alone is worth nothing.
    stranger = TestClient(app_module.app, base_url="https://testserver")
    refused = _type(stranger, code)
    assert refused.status_code == 410
    assert "another browser" in refused.json()["detail"]
    # A browser with a live code of its own can't use this one either.
    _start(stranger, "person@outlook.com")
    assert _type(stranger, code).status_code == 400
    assert stranger.get("/api/me").json()["user"] is None
    # Neither try touched the code in the browser that asked for it.
    assert _type(site, code).status_code == 200


def test_a_stolen_cookie_value_is_not_enough_without_the_code(site):
    _start(site)
    pending = site.cookies.get("__signin_email_code")
    thief = TestClient(app_module.app, base_url="https://testserver",
                       headers={"Cookie": f"__signin_email_code={pending}"})
    code = _code()
    assert _type(thief, _wrong(code)).status_code == 400
    assert thief.get("/api/me").json()["user"] is None


def test_code_burns_the_link(site):
    _start(site)
    token = _token()
    assert _type(site, _code()).status_code == 200
    assert _check(site, token).status_code == 410
    other = TestClient(app_module.app, base_url="https://testserver")
    _start(other, "other@example.com")
    csrf = _check(other, _token()).json()["csrf"]
    assert _sign_in(other, token, csrf).headers["location"] == "/login?error=email_link"


def test_link_burns_the_code(site):
    _start(site)
    code = _code()
    phone = TestClient(app_module.app, base_url="https://testserver")
    assert _sign_in(phone, _token()).headers["location"] == "/dashboard"
    assert _type(site, code).status_code == 410
    assert site.get("/api/me").json()["user"] is None


def test_the_newest_code_wins_in_one_browser(site):
    _start(site)
    first = _code()
    _start(site)
    second = _code()
    if first != second:
        assert _type(site, first).status_code == 400
    assert _type(site, second).status_code == 200


def test_an_inbox_gets_a_capped_number_of_wrong_codes_a_day(site, monkeypatch):
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", "on")
    rounds = es.MISSES_PER_INBOX_PER_DAY // es.MAX_TRIES
    for n in range(rounds):
        attacker = TestClient(app_module.app, base_url="https://testserver")
        _start(attacker, "victim@example.com", **_from(f"198.51.100.{n}"))
        code = _code()
        for _ in range(es.MAX_TRIES):
            _type(attacker, _wrong(code))
    # Now even the owner's right code is refused today, but their link works.
    _start(site, "victim@example.com", **_from("203.0.113.9"))
    refused = _type(site, _code())
    assert refused.status_code == 410
    assert "Too many wrong codes for this address today" in refused.json()["detail"]
    assert "link" in refused.json()["detail"]
    assert site.get("/api/me").json()["user"] is None
    assert _sign_in(site, _token()).headers["location"] == "/dashboard"
    # Plus-addressed copies of the inbox share the cap.
    _start(site, "victim+x@example.com", **_from("203.0.113.10"))
    assert _type(site, _code()).status_code == 410


@pytest.mark.parametrize("typed", ["12345", "1234567", "abcdef", "12 34 5", "", "１２３４５６",
                                   "1" * 40])
def test_malformed_codes_cost_no_tries(site, typed):
    _start(site)
    assert _type(site, typed).status_code == 422
    assert _row()["tries"] == 0
    assert _type(site, _code()).status_code == 200


def test_pasted_codes_with_a_space_or_dash_work(site):
    _start(site)
    code = _code()
    assert _type(site, f"{code[:3]} {code[3:]}").status_code == 200
    _start(site, "second@example.com")
    code = _code()
    site.post("/api/logout")
    assert _type(site, f"{code[:3]}-{code[3:]}").status_code == 200


def test_code_post_must_be_same_site_json(site):
    _start(site)
    code = _code()
    cross = _type(site, code, headers={"Sec-Fetch-Site": "cross-site"})
    assert cross.status_code == 403
    form = site.post("/auth/email/code", data={"code": code})
    assert form.status_code == 422
    plain = site.post("/auth/email/code", content=f'{{"code": "{code}"}}',
                      headers={"Content-Type": "text/plain"})
    assert plain.status_code == 422
    assert _row()["tries"] == 0
    assert _type(site, code).status_code == 200


def test_code_cookie_is_httponly_strict_secure_and_short_lived(site):
    started = _start(site)
    cookie = [c for c in started.headers.get_list("set-cookie")
              if c.startswith("__signin_email_code=")]
    assert len(cookie) == 1
    flags = cookie[0].lower()
    assert "httponly" in flags and "secure" in flags and "samesite=strict" in flags
    assert "path=/auth/email" in flags and f"max-age={es.LINK_MINUTES * 60}" in flags


def test_refused_start_sets_no_code_cookie(site):
    for _ in range(es.PER_ADDRESS_PER_HOUR):
        _start(site, "a@example.com")
    fresh = TestClient(app_module.app, base_url="https://testserver")
    refused = _start(fresh, "a@example.com")
    assert refused.status_code == 429
    assert "__signin_email_code" not in refused.headers.get("set-cookie", "")


def test_code_and_pending_value_are_stored_only_as_hashes(site):
    _start(site)
    code = _code()
    pending = site.cookies.get("__signin_email_code")
    row = _row()
    assert all(code not in str(v) and pending not in str(v) for v in row.values())
    assert row["pending_hash"] == es._hash(pending)
    assert row["code_hash"] == es._code_hash(pending, code)
    # Without the pending value, the stored hash can't be matched by trying codes.
    assert row["code_hash"] not in {es._hash(code), hashlib.sha256(code.encode()).hexdigest()}


def test_racing_guesses_get_no_extra_tries(site):
    _start(site)
    code = _code()
    pending = site.cookies.get("__signin_email_code")
    results = []
    gate = threading.Barrier(12)

    def guess(n):
        gate.wait()
        results.append(es.use_code(pending, f"{(int(code) + n) % 1000000:06d}").status)

    threads = [threading.Thread(target=guess, args=(n,)) for n in range(1, 13)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("wrong") == es.MAX_TRIES - 1
    assert _row()["tries"] == es.MAX_TRIES


def test_right_code_racing_signs_in_once(site):
    _start(site)
    code = _code()
    pending = site.cookies.get("__signin_email_code")
    results = []
    gate = threading.Barrier(8)

    def use():
        gate.wait()
        results.append(es.use_code(pending, code).status)

    threads = [threading.Thread(target=use) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("ok") == 1


def test_codes_are_six_digits_and_vary():
    codes = {es.new_code() for _ in range(200)}
    assert all(re.fullmatch(r"[0-9]{6}", c) for c in codes)
    assert len(codes) > 190


def test_same_reply_and_cookie_shape_for_every_address(site):
    db.upsert_google_user("google.user@example.com", "G", "sub-1")
    replies = [_start(TestClient(app_module.app, base_url="https://testserver"), address)
               for address in ("nobody@example.com", "google.user@example.com")]
    assert replies[0].text == replies[1].text
    shapes = [re.sub(r"__signin_email_code=[^;]+", "X", r.headers["set-cookie"])
              for r in replies]
    assert shapes[0] == shapes[1]


def test_the_code_never_reaches_the_logs(site, caplog):
    caplog.set_level(logging.DEBUG)
    _start(site, "quiet@example.com")
    code = _code()
    _type(site, _wrong(code))
    _type(site, code)
    assert code not in caplog.text
    assert "quiet@example.com" not in caplog.text


def test_a_database_from_before_codes_gets_the_new_columns(site, tmp_path, monkeypatch):
    old = tmp_path / "old.db"
    monkeypatch.setenv("REPORTIT_DB_PATH", str(old))
    db.init_db()
    with db._connect() as conn:
        conn.executescript("""
            DROP TABLE IF EXISTS email_signin_links;
            DROP TABLE IF EXISTS email_signin_sends;
            CREATE TABLE email_signin_links (token_hash TEXT PRIMARY KEY, email TEXT NOT NULL,
                next TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
            CREATE TABLE email_signin_sends (id INTEGER PRIMARY KEY AUTOINCREMENT,
                inbox TEXT NOT NULL, ip_hash TEXT NOT NULL, created_at TEXT NOT NULL);
        """)
        token = secrets.token_urlsafe(32)
        conn.execute("INSERT INTO email_signin_links VALUES (?, ?, '', ?)",
                     (es._hash(token), "old@example.com", db._now()))
    es._ready.discard(str(old))
    # A link mailed before the upgrade still signs in.
    assert _sign_in(site, token).headers["location"] == "/dashboard"
    # And new sign-ins get codes.
    _start(site, "new@example.com")
    site.post("/api/logout")
    assert _type(site, _code()).status_code == 200


def test_sign_in_page_has_the_code_field(site):
    page = site.get("/login").text
    assert 'id="codeInput"' in page
    assert 'inputmode="numeric"' in page and 'autocomplete="one-time-code"' in page
    assert "/auth/email/code" in page and "requestSubmit" in page
    assert "clipboardData" in page
    # The server says where a code sign-in goes next, the extension's Connect
    # step included (tests/test_extension_signin.py).
    assert "location.assign(data.next);" in page
    # The extension's sign-in goes with the email, so the code or link connects it.
    assert "JSON.stringify({email: address, link," in page


def test_a_failed_send_keeps_the_misses_its_code_already_had(site):
    _start(site)
    code = _code()
    _type(site, _wrong(code))
    es.refund(_row()["send_id"])
    with db._connect() as conn:
        assert conn.execute("SELECT SUM(misses) FROM email_signin_sends").fetchone()[0] == 1


def test_a_migration_racing_another_worker_is_harmless(site, monkeypatch):
    # Both workers saw the column missing; the second ALTER finds it there.
    path = str(db._db_path())
    es._connect().close()
    es._ready.discard(path)
    real = sqlite3.Connection.execute

    class Racing(sqlite3.Connection):
        def execute(self, sql, *args):
            if sql.startswith("PRAGMA table_info"):
                return real(self, "SELECT 'token_hash' AS name")
            return real(self, sql, *args)

    monkeypatch.setattr(db, "_connect", lambda: _racing_connect(Racing))
    es._connect().close()
    assert path in es._ready


def _racing_connect(factory):
    conn = sqlite3.connect(db._db_path(), timeout=15.0, factory=factory)
    conn.row_factory = sqlite3.Row
    return conn


# ------------------------------------------------------------ "Resend code"
#
# The button on the "Check your inbox" screen, the wait between codes, and
# which account a code signs in to.


@pytest.fixture
def waits(site, monkeypatch):
    """The real wait between codes."""
    monkeypatch.setattr(es, "RESEND_SECONDS", 60)
    return site


def _resend(client, **kw):
    return client.post("/auth/email/resend", json={}, **kw)


def _age_sends(seconds):
    """Make every send so far `seconds` older."""
    with db._connect() as conn:
        for row in conn.execute("SELECT id, created_at FROM email_signin_sends").fetchall():
            then = datetime.fromisoformat(row["created_at"]) - timedelta(seconds=seconds)
            conn.execute("UPDATE email_signin_sends SET created_at = ? WHERE id = ?",
                         (then.isoformat(), row["id"]))


def _sends():
    with db._connect() as conn:
        return conn.execute("SELECT COUNT(*) FROM email_signin_sends").fetchone()[0]


# ------------------------------------------------------------ resend

def test_resend_mails_a_new_code_to_the_same_address(site):
    _start(site, "Person@Outlook.com")
    replied = _resend(site)
    assert replied.status_code == 200
    assert replied.json()["message"] == es.SENT_REPLY
    assert len(Sink.sent) == 2
    assert Sink.sent[1]["To"] == "person@outlook.com"


def test_only_the_newest_code_and_link_work_after_a_resend(site):
    _start(site)
    old_code, old_token = _code(), _token()
    _resend(site)
    new_code = _code()
    if old_code != new_code:
        assert _type(site, old_code).status_code == 400
    # The old email's link is gone too.
    assert _check(site, old_token).status_code == 410
    assert _type(site, new_code).status_code == 200
    assert site.get("/api/me").json()["user"]["email"] == "person@outlook.com"


def test_resend_kills_every_older_link_this_browser_had_for_the_address(site):
    _start(site)
    first = _token()
    _start(site)
    second = _token()
    assert _resend(site).status_code == 200
    assert _check(site, first).status_code == 410
    assert _check(site, second).status_code == 410
    assert _type(site, _code()).status_code == 200


def test_resend_leaves_another_network_and_another_address_alone(site, monkeypatch):
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", "on")
    phone = TestClient(app_module.app, base_url="https://testserver")
    _start(phone, "person@outlook.com", **_from("198.51.100.7"))
    elsewhere = _token()
    _start(site, "other@example.com", **_from("203.0.113.9"))
    other = _token()
    _start(site, "person@outlook.com", **_from("203.0.113.9"))
    assert _resend(site, **_from("203.0.113.9")).status_code == 200
    assert _check(phone, elsewhere).status_code == 200
    assert _check(site, other).status_code == 200


def test_resend_to_a_locked_inbox_sends_nothing_and_points_to_the_link(site, monkeypatch):
    monkeypatch.setattr(es, "MISSES_PER_INBOX_PER_DAY", es.MAX_TRIES)
    _start(site)
    code = _code()
    for _ in range(es.MAX_TRIES):
        _type(site, _wrong(code))
    refused = _resend(site)
    assert refused.status_code == 410
    assert "Open the link in the email instead" in refused.json()["detail"]
    assert len(Sink.sent) == 1 and _sends() == 1
    # The link already in the inbox still signs in.
    assert _sign_in(site, _token()).headers["location"] == "/dashboard"


def test_resend_keeps_where_to_go_next(site):
    _start(site, next_path="/scan")
    _resend(site)
    assert _type(site, _code()).json()["next"] == "/scan"


def test_resend_needs_a_live_code_in_this_browser(site):
    assert _resend(site).status_code == 410  # never asked
    _start(site)
    stranger = TestClient(app_module.app, base_url="https://testserver")
    assert _resend(stranger).status_code == 410
    with db._connect() as conn:
        conn.execute("UPDATE email_signin_links SET created_at = ?",
                     ((datetime.now(timezone.utc) - timedelta(minutes=es.LINK_MINUTES + 1))
                      .isoformat(),))
    gone = _resend(site)
    assert gone.status_code == 410
    assert "Enter your email again" in gone.json()["detail"]
    assert len(Sink.sent) == 1


def test_resend_after_signing_in_sends_nothing(site):
    _start(site)
    assert _type(site, _code()).status_code == 200
    assert _resend(site).status_code == 410
    assert len(Sink.sent) == 1


def test_resend_must_be_same_site_json(site):
    _start(site)
    cross = _resend(site, headers={"Sec-Fetch-Site": "cross-site"})
    assert cross.status_code == 403
    form = site.post("/auth/email/resend", data={"x": "1"})
    assert form.status_code == 422
    assert len(Sink.sent) == 1


def test_resend_reply_is_the_same_for_every_address(site):
    db.upsert_google_user("known@example.com", "Known", "sub-1")
    replies = []
    for address in ("known@example.com", "nobody@example.com"):
        client = TestClient(app_module.app, base_url="https://testserver")
        _start(client, address)
        replies.append(_resend(client))
    assert [r.status_code for r in replies] == [200, 200]
    assert replies[0].json() == replies[1].json()
    assert [sorted(r.cookies.keys()) for r in replies][0] == \
        [sorted(r.cookies.keys()) for r in replies][1]


# ------------------------------------------------------------ the wait

def test_start_says_how_long_until_a_resend(waits):
    assert _start(waits).json()["resend_in"] == 60


def test_resend_waits_on_the_server_and_the_wait_grows(waits):
    _start(waits)
    early = _resend(waits)
    assert early.status_code == 429
    assert 0 < int(early.headers["retry-after"]) <= 60
    assert "seconds" in early.json()["detail"]
    assert len(Sink.sent) == 1
    _age_sends(61)
    second = _resend(waits)
    assert second.status_code == 200 and second.json()["resend_in"] == 120
    _age_sends(61)
    assert _resend(waits).status_code == 429  # 120 s this time
    _age_sends(60)
    third = _resend(waits)
    assert third.status_code == 200 and third.json()["resend_in"] == 240
    assert len(Sink.sent) == 3


def test_asking_again_from_the_form_waits_too(waits):
    _start(waits, "a@example.com")
    again = _start(waits, "A@Example.com")
    assert again.status_code == 429 and "seconds" in again.json()["detail"]
    # Plus-addressed copies of the inbox share the wait.
    assert _start(waits, "a+x@example.com").status_code == 429
    assert len(Sink.sent) == 1
    # Another inbox doesn't wait.
    assert _start(waits, "b@example.com").status_code == 200


def test_a_waiting_resend_keeps_the_current_code(waits):
    _start(waits)
    code = _code()
    assert _resend(waits).status_code == 429
    assert _type(waits, code).status_code == 200


def test_the_wait_is_per_network_so_others_cannot_hold_you_up(waits, monkeypatch):
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", "on")
    other = TestClient(app_module.app, base_url="https://testserver")
    _start(other, "victim@example.com", **_from("198.51.100.7"))
    mine = _start(waits, "victim@example.com", **_from("203.0.113.9"))
    assert mine.status_code == 200


def test_a_failed_send_frees_the_wait(waits):
    Sink.fail = True
    _start(waits)
    Sink.fail = False
    assert _resend(waits).status_code == 200


# ------------------------------------------------------------ limits still hold

def test_resends_count_toward_the_hourly_address_limit(site):
    _start(site, "a@example.com")
    for _ in range(es.PER_ADDRESS_PER_HOUR - 1):
        assert _resend(site).status_code == 200
    refused = _resend(site)
    assert refused.status_code == 429
    assert "spam or junk" in refused.json()["detail"]
    assert _sends() == len(Sink.sent) == es.PER_ADDRESS_PER_HOUR


def test_resends_count_toward_the_network_limit(site, monkeypatch):
    monkeypatch.setattr(es, "PER_ADDRESS_PER_HOUR", 100)
    monkeypatch.setattr(es, "PER_INBOX_PER_HOUR", 100)
    _start(site)
    for _ in range(es.PER_NETWORK_PER_HOUR - 1):
        assert _resend(site).status_code == 200
    refused = _resend(site)
    assert refused.status_code == 429
    assert "this network" in refused.json()["detail"]


def test_resends_count_toward_the_daily_total(site, monkeypatch):
    monkeypatch.setenv("REPORTIT_EMAIL_SIGNIN_DAILY_CAP", "2")
    _start(site)
    assert _resend(site).status_code == 200
    assert _resend(site).status_code == 503


def test_a_resend_never_wipes_wrong_guesses(site, monkeypatch):
    # Two codes' worth of wrong guesses locks the inbox for the day. Asking
    # for a fresh code in between doesn't reset the count.
    monkeypatch.setattr(es, "MISSES_PER_INBOX_PER_DAY", 2 * es.MAX_TRIES)
    _start(site)
    code = _code()
    for _ in range(es.MAX_TRIES):
        _type(site, _wrong(code))
    assert _type(site, code).status_code == 410  # this code is dead
    _resend(site)
    code = _code()
    assert _row()["tries"] == 0
    for _ in range(es.MAX_TRIES):
        _type(site, _wrong(code))
    # Locked for the day: no third code, and the second one is dead.
    refused = _resend(site)
    assert refused.status_code == 410
    assert "Too many wrong codes for this address today" in refused.json()["detail"]
    assert _type(site, code).status_code == 410
    assert len(Sink.sent) == 2
    assert site.get("/api/me").json()["user"] is None
    with db._connect() as conn:
        assert conn.execute("SELECT SUM(misses) FROM email_signin_sends").fetchone()[0] \
            == 2 * es.MAX_TRIES


def test_wrong_guesses_on_the_old_code_still_count_after_a_resend(site):
    _start(site)
    _type(site, _wrong(_code()))
    _type(site, _wrong(_code()))
    assert _resend(site).status_code == 200
    with db._connect() as conn:
        assert conn.execute("SELECT SUM(misses) FROM email_signin_sends").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM email_signin_links").fetchone()[0] == 1


# ------------------------------------------------------------ which account

@pytest.mark.parametrize("typed", ["pat@example.com", "Pat@Example.com", "  PAT@EXAMPLE.COM  "])
def test_code_signs_a_google_user_into_their_own_account(site, typed):
    google = db.upsert_google_user("Pat@Example.com", "Pat", "sub-9")
    _start(site, typed)
    assert _type(site, _code()).status_code == 200
    me = site.get("/api/me").json()["user"]
    assert me["id"] == google["id"]
    assert me["provider"] == "google"
    with db._connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1


def test_code_finds_an_email_account_whatever_the_case(site):
    first = db.upsert_email_user("sam@example.com")
    _start(site, "SAM@example.COM")
    assert _type(site, _code()).status_code == 200
    assert site.get("/api/me").json()["user"]["id"] == first["id"]
    with db._connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1


def test_gmail_dots_and_plus_tags_are_not_merged_into_one_account(site):
    google = db.upsert_google_user("jo.ann@gmail.com", "Jo", "sub-5")
    ids = set()
    for address in ("joann@gmail.com", "jo.ann+x@gmail.com"):
        client = TestClient(app_module.app, base_url="https://testserver")
        _start(client, address)
        assert _type(client, _code()).status_code == 200
        me = client.get("/api/me").json()["user"]
        assert me["email"] == address and me["id"] != google["id"]
        ids.add(me["id"])
    assert len(ids) == 2


# ------------------------------------------------------------ the page

def test_sign_in_page_has_a_resend_button_with_a_countdown(site):
    page = site.get("/login").text
    assert 'id="resendBtn"' in page
    assert "/auth/email/resend" in page
    assert "resend_in" in page and "Retry-After" in page


# ------------------------------------------------------- an account being erased

@pytest.mark.parametrize("way", ["link", "code"])
@pytest.mark.parametrize("moment", ["the link was used", "the account was read"])
def test_a_sign_in_that_loses_to_an_erasure_does_not_bring_the_account_back(
        site, monkeypatch, way, moment):
    uid = db.upsert_email_user("person@outlook.com")["id"]
    _start(site)
    name = {"link": "consume", "code": "use_code"}[way]
    where, name = (es, name) if moment == "the link was used" else (db, "get_user")
    real = getattr(where, name)

    def then_erased(*args):
        found = real(*args)
        db.delete_account(uid)
        return found

    if way == "link":
        token = _token()
        csrf = _check(site, token).json()["csrf"]
        monkeypatch.setattr(where, name, then_erased)
        assert _sign_in(site, token, csrf).headers["location"] == "/login?error=state"
    else:
        monkeypatch.setattr(where, name, then_erased)
        assert _type(site, _code()).json()["next"] == "/login?error=state"
    with db._connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
    assert site.get("/api/me").json() == {"user": None}

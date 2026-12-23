"""Help tickets and deletion requests: who can send them, and the email."""

import smtplib
import sqlite3

import pytest
from fastapi.testclient import TestClient

import app as app_module
from threadline import db, email_signin, mailer

guest = TestClient(app_module.app)
HELP = {"topic": "support", "category": "not_working", "message": "The scan button does nothing."}


def _client_for(email, sub):
    user = db.upsert_google_user(email, "Someone", sub)
    c = TestClient(app_module.app)
    c.cookies.set("__session", db.create_session(user["id"]))
    return c


@pytest.fixture(autouse=True)
def fresh(monkeypatch, tmp_path):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "support.db"))
    monkeypatch.setenv("REPORTIT_ACCESS_LOG_DIR", str(tmp_path))
    monkeypatch.setenv("REPORTIT_ADMIN_EMAILS", "owner@example.org")
    for name in ("USER", "PASSWORD", "HOST", "PORT", "FROM"):
        monkeypatch.delenv(f"REPORTIT_SMTP_{name}", raising=False)
    monkeypatch.delenv("REPORTIT_SUPPORT_EMAIL", raising=False)
    monkeypatch.setattr(mailer, "_retry_later", lambda: None)
    db.init_db()


@pytest.fixture
def outbox(monkeypatch):
    monkeypatch.setenv("REPORTIT_SMTP_USER", "support@example.org")
    monkeypatch.setenv("REPORTIT_SMTP_PASSWORD", "app-password")
    sent = []

    class FakeSMTP:
        fail = None

        def __init__(self, *args, **kwargs):
            if FakeSMTP.fail:
                raise FakeSMTP.fail

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def login(self, user, password):
            assert (user, password) == ("support@example.org", "app-password")

        def send_message(self, msg):
            sent.append(msg)

    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSMTP)
    sent_box = type("Outbox", (), {"sent": sent, "smtp": FakeSMTP})
    return sent_box


def test_deletion_needs_the_typed_word():
    member = _client_for("member@example.org", "member")
    for confirm in ({}, {"confirm": ""}, {"confirm": "yes"}, {"confirm": "DELET"}):
        assert member.post("/api/contact", json={"topic": "deletion", **confirm}).status_code == 422
    assert db.support_queue() == []
    first = member.post("/api/contact", json={"topic": "deletion", "confirm": " delete "})
    again = member.post("/api/contact", json={"topic": "deletion", "confirm": "DELETE"})
    assert first.is_success and first.json() == again.json()
    assert [t["topic"] for t in db.support_queue()] == ["deletion"]


def test_help_needs_a_message_and_is_limited_per_day():
    member = _client_for("member@example.org", "member")
    assert guest.post("/api/contact", json=HELP).status_code == 401
    assert member.post("/api/contact", json={"topic": "other"}).status_code == 422
    assert member.post("/api/contact", json={"topic": "support", "message": "  hi  "}).status_code == 422
    assert member.post("/api/contact", json={**HELP, "message": "x" * 2001}).status_code == 422
    assert member.post("/api/contact", json={**HELP, "category": "a\r\nBcc: x"}).status_code == 422
    for _ in range(db.TICKETS_PER_DAY):
        assert member.post("/api/contact", json=HELP).is_success
    assert member.post("/api/contact", json=HELP).status_code == 429
    # The help limit never blocks someone from asking for deletion.
    assert member.post("/api/contact", json={"topic": "deletion", "confirm": "DELETE"}).is_success


def test_ticket_is_emailed_to_support_and_replies_go_to_the_person(outbox):
    member = _client_for("member@example.org", "member")
    number = member.post("/api/contact", json=HELP).json()["ticket"]
    [msg] = outbox.sent
    assert msg["To"] == "support@example.org"
    assert msg["Reply-To"] == "member@example.org"
    assert msg["Subject"] == f"[CatPhish #{number}] Something isn't working"
    assert "The scan button does nothing." in msg.get_content()
    assert db.support_queue()[0]["emailed_at"]
    assert mailer.deliver_pending() == 0 and len(outbox.sent) == 1


def test_a_service_with_a_fixed_login_name_sends_from_the_configured_address(outbox, monkeypatch):
    monkeypatch.setenv("REPORTIT_SMTP_FROM", "onboarding@resend.dev")
    monkeypatch.setenv("REPORTIT_SUPPORT_EMAIL", "inbox@example.org")
    member = _client_for("member@example.org", "member")
    assert member.post("/api/contact", json=HELP).is_success
    [msg] = outbox.sent
    assert msg["From"] == "CatPhish support <onboarding@resend.dev>"
    assert msg["To"] == "inbox@example.org"


def test_one_refused_ticket_does_not_block_the_rest(outbox, monkeypatch):
    user = db.upsert_google_user("member@example.org", "Someone", "member")
    for text in ("first one is refused", "second one is fine"):
        db.open_ticket(user["id"], "support", "other", text)
    send = outbox.smtp.send_message

    def picky(self, msg):
        if "refused" in msg.get_content():
            raise smtplib.SMTPDataError(550, b"no")
        send(self, msg)

    monkeypatch.setattr(outbox.smtp, "send_message", picky)
    assert mailer.deliver_pending() == 1
    assert [t["emailed_at"] is None for t in db.support_queue()] == [True, False]


def test_an_odd_contact_address_still_reaches_support(outbox):
    user = db.upsert_google_user("member@example.org", "Someone", "member")
    for text in ("odd address", "ordinary one"):
        db.open_ticket(user["id"], "support", "other", text)
    odd = {**db.unsent_tickets()[0], "email": "a@[b.c"}
    msg = mailer.build(odd)
    assert msg["Reply-To"] is None
    assert "odd address" in msg.get_content()
    assert "[CatPhish #" in msg["Subject"]


def test_a_ticket_that_cannot_be_written_does_not_block_the_rest(outbox, monkeypatch):
    user = db.upsert_google_user("member@example.org", "Someone", "member")
    for text in ("this one breaks", "second one is fine"):
        db.open_ticket(user["id"], "support", "other", text)
    build = mailer.build

    def fragile(ticket):
        if "breaks" in ticket["message"]:
            raise AttributeError("no")
        return build(ticket)

    monkeypatch.setattr(mailer, "build", fragile)
    assert mailer.deliver_pending() == 1
    assert [t["emailed_at"] is None for t in db.support_queue()] == [True, False]


@pytest.mark.parametrize("error", [OSError("down"), smtplib.SMTPAuthenticationError(535, b"no")])
def test_a_mail_failure_keeps_the_ticket_for_the_next_try(outbox, error):
    member = _client_for("member@example.org", "member")
    outbox.smtp.fail = error
    assert member.post("/api/contact", json=HELP).is_success
    assert db.support_queue()[0]["emailed_at"] is None
    outbox.smtp.fail = None
    assert mailer.deliver_pending() == 1 and len(outbox.sent) == 1


def test_requests_from_before_tickets_are_moved_once_and_emailed(outbox, tmp_path):
    user = db.upsert_google_user("early@example.org", "Early", "early")
    with sqlite3.connect(tmp_path / "support.db") as conn:
        conn.execute("INSERT INTO support_requests VALUES (?, 'support', '2026-12-14T16:53:16+00:00')",
                     (user["id"],))
    db.init_db()
    db.init_db()
    assert len(db.support_queue()) == 1
    assert mailer.deliver_pending() == 1
    assert "14 Dec 2026, 16:53 UTC" in outbox.sent[0].get_content()


def test_only_the_owner_sees_and_resolves_tickets():
    owner = _client_for("owner@example.org", "admin")
    member = _client_for("member@example.org", "member")
    number = member.post("/api/contact", json=HELP).json()["ticket"]
    [ticket] = owner.get("/api/admin/stats").json()["support_requests"]
    assert ticket["id"] == number and ticket["message"] == HELP["message"]
    assert "member@example.org" not in guest.get("/api/stats").text
    route = "/api/admin/contact/resolve"
    assert member.post(route, json={"id": number}).status_code == 404
    assert guest.post(route, json={"id": number}).status_code == 404
    assert owner.post(route, json={"id": number}).is_success
    assert owner.get("/api/admin/stats").json()["support_requests"] == []


# ---- erasing an account -----------------------------------------------------

def _used_account(name):
    uid = db.upsert_google_user(f"{name}@example.org", "Someone", name)["id"]
    for kind in ("scan", "retry", "deep"):
        db.reserve_paid_use(uid, kind, 9, 99)
    db.carry_guest_ai(uid, db.utc_day())
    db.record_scan(uid, {"case_id": f"c{uid}", "verdict": "LIKELY CLEAN", "confidence": "LOW", "score": 1,
                         "headers": {"from_addr": "", "subject": "s"}, "urls": [], "findings": [],
                         "kind": "email", "outcome": {"key": "nothing_found"}})
    db.record_feedback(f"c{uid}", "LIKELY CLEAN", "email", "wrong", "", "signed_in", "h", user_id=uid)
    email_signin.request_link(f"{name}@example.org", "network-" + name)
    return uid


def _rows(column, value):
    """How many rows each table holds for one account or address."""
    with db._connect() as conn:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
        return {t: conn.execute(f"SELECT COUNT(*) FROM {t} WHERE {column} = ?", (value,)).fetchone()[0]
                for t in tables if column in {c["name"] for c in conn.execute(f"PRAGMA table_info({t})")}}


def test_erasing_an_account_leaves_nothing_behind_and_touches_nobody_else():
    with db._connect() as conn:    # tables somebody adds later
        conn.execute("CREATE TABLE later_list (user_id INTEGER NOT NULL REFERENCES users(id), sender TEXT)")
        conn.execute("CREATE TABLE later_note (author INTEGER NOT NULL REFERENCES users(id))")
    owner, member, other = (_client_for(f"{n}@example.org", n) for n in ("owner", "member", "other"))
    ids = {n: _used_account(n) for n in ("member", "other")}
    with db._connect() as conn:
        for uid in ids.values():
            conn.execute("INSERT INTO later_list VALUES (?, 'a@example.com')", (uid,))
            conn.execute("INSERT INTO later_note VALUES (?)", (uid,))
    help_id = member.post("/api/contact", json=HELP).json()["ticket"]
    other.post("/api/contact", json=HELP)
    number = member.post("/api/contact", json={"topic": "deletion", "confirm": "DELETE"}).json()["ticket"]
    before = _rows("user_id", ids["member"])
    # Nearly every kind of row is really there, so an empty table can't hide a gap.
    assert before["later_list"] == before["scans"] == before["guest_ai_debits"] == 1
    kept = _rows("user_id", ids["other"]), _rows("author", ids["other"]), _rows("email", "other@example.org")

    route = "/api/admin/contact/erase"
    assert guest.post(route, json={"id": number}).status_code == 404
    assert member.post(route, json={"id": number}).status_code == 404
    assert owner.post(route, json={"id": help_id}).status_code == 409
    assert owner.post(route, json={"id": number}).json() == {"ok": True}

    assert set(_rows("user_id", ids["member"]).values()) == {0}
    assert _rows("author", ids["member"]) == {"later_note": 0}
    assert set(_rows("email", "member@example.org").values()) == {0}
    assert _rows("inbox", "member@example.org") == {"email_signin_sends": 0}
    assert (_rows("user_id", ids["other"]), _rows("author", ids["other"]),
            _rows("email", "other@example.org")) == kept
    assert member.get("/api/me").json() == {"user": None}
    assert other.get("/api/history").status_code == 200
    assert owner.post(route, json={"id": number}).status_code == 409


def test_an_erase_that_fails_changes_nothing():
    uid = _used_account("member")
    before = _rows("user_id", uid)
    with db._connect() as conn:
        conn.execute("CREATE TRIGGER no BEFORE DELETE ON users BEGIN SELECT RAISE(ABORT, 'no'); END")
    with pytest.raises(sqlite3.IntegrityError):
        db.delete_account(uid)
    assert _rows("user_id", uid) == before


def test_the_owner_cannot_erase_their_own_account_by_mistake():
    owner = _client_for("owner@example.org", "owner")
    number = owner.post("/api/contact", json={"topic": "deletion", "confirm": "DELETE"}).json()["ticket"]
    assert owner.post("/api/admin/contact/erase", json={"id": number}).status_code == 409
    assert owner.get("/api/me").json()["user"]

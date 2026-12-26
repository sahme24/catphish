"""Help tickets and deletion requests: who can send them, and the email."""

import json
import re
import smtplib
import sqlite3
import threading
import time
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

import app as app_module
from threadline import db, email_signin, mailer, stats

from quick_db import no_disk_wait

guest = TestClient(app_module.app)
RETRY_LATER = mailer._retry_later    # the fixture below turns it off
HELP = {"topic": "support", "category": "not_working", "message": "The scan button does nothing."}


def _request(number):
    """What the Stats page sends to erase the account behind a request."""
    with db._connect() as conn:
        row = conn.execute("SELECT created_at FROM support_tickets WHERE id = ?", (number,)).fetchone()
    return {"id": number, "requested": row["created_at"] if row else ""}


def _client_for(email, sub):
    user = db.upsert_google_user(email, "Someone", sub)
    c = TestClient(app_module.app)
    c.cookies.set("__session", db.create_session(user["id"]))
    return c


@pytest.fixture(autouse=True)
def fresh(monkeypatch, tmp_path, request):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "support.db"))
    monkeypatch.setenv("REPORTIT_ACCESS_LOG_DIR", str(tmp_path))
    monkeypatch.setenv("REPORTIT_ADMIN_EMAILS", "owner@example.org")
    for name in ("USER", "PASSWORD", "HOST", "PORT", "FROM"):
        monkeypatch.delenv(f"REPORTIT_SMTP_{name}", raising=False)
    monkeypatch.delenv("REPORTIT_SUPPORT_EMAIL", raising=False)
    monkeypatch.setattr(mailer, "_retry_later", lambda: None)
    no_disk_wait(monkeypatch, request)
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


def test_a_ticket_is_tried_again_until_the_mail_server_is_back(outbox, monkeypatch):
    monkeypatch.setattr(mailer, "_retry_later", RETRY_LATER)
    monkeypatch.setattr(mailer, "_retry", None)
    monkeypatch.setattr(mailer, "RETRY_SECONDS", 0.05)
    tries, working = [], smtplib.SMTP_SSL

    def down_three_times(*args, **kwargs):
        tries.append(1)
        if len(tries) <= 3:
            raise ConnectionRefusedError
        return working(*args, **kwargs)

    monkeypatch.setattr(smtplib, "SMTP_SSL", down_three_times)
    db.open_ticket(db.upsert_email_user("ann@example.org")["id"], "support", "other", "Hello there, help")
    assert mailer.deliver_pending() == 0
    end = time.monotonic() + 10
    while db.unsent_tickets() and time.monotonic() < end:
        time.sleep(0.02)
    assert len(tries) == 4 and len(outbox.sent) == 1 and not db.unsent_tickets()


def test_a_stuck_database_neither_ends_the_tries_nor_sends_twice(outbox, monkeypatch):
    monkeypatch.setattr(mailer, "_retry_later", RETRY_LATER)
    monkeypatch.setattr(mailer, "_retry", None)
    monkeypatch.setattr(mailer, "_went", set())
    monkeypatch.setattr(mailer, "RETRY_SECONDS", 0.05)
    db.open_ticket(db.upsert_email_user("ann@example.org")["id"], "support", "other", "Hello there, help")
    stuck = []

    def stuck_once(name):
        real = getattr(db, name)

        def call(*args):
            if name not in stuck:
                stuck.append(name)
                raise sqlite3.OperationalError("database is locked")
            return real(*args)

        monkeypatch.setattr(db, name, call)

    stuck_once("unsent_tickets")
    stuck_once("mark_ticket_emailed")
    assert mailer.deliver_pending() == 0
    end = time.monotonic() + 10
    while (len(stuck) < 2 or db.unsent_tickets()) and time.monotonic() < end:
        time.sleep(0.02)
    assert len(outbox.sent) == 1 and not db.unsent_tickets()


def test_a_slow_mail_server_gets_time_to_answer(outbox, monkeypatch):
    """It may have the email already, and a second try would send it twice."""
    waits, working = [], smtplib.SMTP_SSL
    monkeypatch.setattr(smtplib, "SMTP_SSL", lambda *args, **kwargs: waits.append(kwargs["timeout"]) or working())
    db.open_ticket(db.upsert_email_user("ann@example.org")["id"], "support", "other", "Hello there, help")
    assert mailer.deliver_pending() == 1 and waits == [120]


def test_the_waits_between_tries_grow_and_stay_bounded(monkeypatch):
    waits = []

    class Timer(threading.Thread):
        def __init__(self, interval, function):
            super().__init__()
            self.interval = interval
            waits.append(interval)

        def start(self):
            pass

    monkeypatch.setattr(threading, "Timer", Timer)
    monkeypatch.setattr(mailer, "_retry", None)
    RETRY_LATER()
    for _ in range(6):    # each try fails, inside the timer that made it
        monkeypatch.setattr(threading, "current_thread", lambda: mailer._retry)
        RETRY_LATER()
    assert waits[:3] == [600, 1200, 2400] and set(waits[3:]) == {3600}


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
    db.mark_sender(uid, "shop@example.com", "trusted")
    db.mark_sender(uid, "deals@example.com", "blocked")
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
    assert before["sender_lists"] == 2
    kept = _rows("user_id", ids["other"]), _rows("author", ids["other"]), _rows("email", "other@example.org")

    route, request = "/api/admin/contact/erase", _request(number)
    assert guest.post(route, json=request).status_code == 404
    assert member.post(route, json=request).status_code == 404
    assert owner.post(route, json=_request(help_id)).status_code == 409
    assert owner.post(route, json=request).json() == {"ok": True}

    assert set(_rows("user_id", ids["member"]).values()) == {0}
    assert _rows("author", ids["member"]) == {"later_note": 0}
    assert set(_rows("email", "member@example.org").values()) == {0}
    assert _rows("inbox", "member@example.org") == {"email_signin_sends": 0}
    assert (_rows("user_id", ids["other"]), _rows("author", ids["other"]),
            _rows("email", "other@example.org")) == kept
    assert member.get("/api/me").json() == {"user": None}
    assert other.get("/api/history").status_code == 200
    assert owner.post(route, json=request).status_code == 409


def test_an_erase_that_fails_changes_nothing():
    uid = _used_account("member")
    before = _rows("user_id", uid)
    with db._connect() as conn:
        conn.execute("CREATE TRIGGER no BEFORE DELETE ON users BEGIN SELECT RAISE(ABORT, 'no'); END")
    with pytest.raises(sqlite3.IntegrityError):
        db.delete_account(uid)
    assert _rows("user_id", uid) == before


def test_a_sign_in_that_ends_after_the_erasure_leaves_nothing_behind():
    uid = _used_account("member")
    db.delete_account(uid)
    db.carry_guest_ai(uid, db.utc_day())
    assert set(_rows("user_id", uid).values()) == {0}


def test_the_owner_cannot_erase_their_own_account_by_mistake():
    owner = _client_for("owner@example.org", "owner")
    number = owner.post("/api/contact", json={"topic": "deletion", "confirm": "DELETE"}).json()["ticket"]
    assert owner.post("/api/admin/contact/erase", json=_request(number)).json() == {
        "detail": "That is your own account."}
    assert owner.get("/api/me").json()["user"]


def _asks_to_be_erased(name):
    member = _client_for(f"{name}@example.org", name)
    number = member.post("/api/contact", json={"topic": "deletion", "confirm": "DELETE"}).json()["ticket"]
    return db.upsert_google_user(f"{name}@example.org", "Someone", name)["id"], number


def test_a_request_closed_at_the_last_moment_erases_nothing(monkeypatch):
    owner = _client_for("owner@example.org", "owner")
    uid, number = _asks_to_be_erased("member")
    at_the_lock, real, request = threading.Event(), db._connect, _request(number)

    def connect():
        conn = real()
        conn.set_trace_callback(lambda sql: sql == "BEGIN IMMEDIATE" and at_the_lock.set())
        return conn

    replies = []
    with closing(real()) as closing_it:
        closing_it.execute("BEGIN IMMEDIATE")    # somebody is closing the request
        monkeypatch.setattr(db, "_connect", connect)
        erase = threading.Thread(target=lambda: replies.append(
            owner.post("/api/admin/contact/erase", json=request)))
        erase.start()
        assert at_the_lock.wait(10)
        closing_it.execute("DELETE FROM support_tickets WHERE id = ?", (number,))
        closing_it.commit()
        erase.join(10)
    assert replies[0].status_code == 409 and db.get_user(uid)
    assert not db._erased_list().exists()


def test_erasing_one_account_keeps_the_limits_it_shares():
    uid = _used_account("member")
    db.upsert_google_user("member+shop@example.org", "Someone", "shop")
    before = _rows("ip_hash", "network-member")["email_signin_sends"]
    assert db.delete_account(uid)
    # The other account's sign-in emails still count against their one inbox.
    assert _rows("ip_hash", "network-member")["email_signin_sends"] == before == 1
    with pytest.raises(email_signin.Refused):
        email_signin.request_link("member+shop@example.org", "network-member")
    # And what was spent of the shared AI budgets stays spent: one scan and
    # one retry share a budget, a closer look has its own.
    other = db.upsert_google_user("other@example.org", "Someone", "other")["id"]
    assert db.reserve_paid_use(other, "scan", 9, 2) == "server"
    assert db.reserve_paid_use(other, "deep", 9, 1) == "server"
    assert '"accounts": 2' in json.dumps(stats.report())


def test_what_stays_names_nobody_and_goes_after_its_day():
    uid = _used_account("member")
    db.delete_account(uid)
    dump = "\n".join(_everything())
    assert "member" not in dump.replace("network-member", "")
    with db._connect() as conn:
        assert {r["name"] for r in conn.execute("PRAGMA table_info(erased_uses)")} == {
            "counted_in", "created_at"}
        for table in ("erased_uses", "email_signin_sends"):
            assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            conn.execute(f"UPDATE {table} SET created_at = '2020-01-01'")
    db.purge_stale()
    with db._connect() as conn:
        for table in ("erased_uses", "email_signin_sends"):
            assert not conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def _everything():
    with closing(db._connect()) as conn:
        return list(conn.iterdump())


def test_send_counts_from_before_the_scrambling_still_count():
    email_signin.request_link("pat@example.org", "net")
    with db._connect() as conn:
        conn.execute("UPDATE email_signin_sends SET inbox = 'pat@example.org'")
    email_signin._ready.discard(str(db._db_path()))
    with pytest.raises(email_signin.Refused):
        email_signin.request_link("pat+x@example.org", "net")
    assert _rows("inbox", "pat@example.org") == {"email_signin_sends": 0}


def test_an_account_erased_while_the_mail_goes_out_is_not_mailed(outbox, monkeypatch):
    uid, _ = _asks_to_be_erased("member")
    db.open_ticket(uid, "support", "other", "Something private.")
    other = db.upsert_google_user("other@example.org", "Someone", "other")["id"]
    db.open_ticket(other, "support", "other", "Mail this one.")
    with db._connect() as conn:
        conn.execute("UPDATE support_tickets SET emailed_at = NULL")
    outbox.sent.clear()
    # The tickets are loaded before the login, and sent after it.
    monkeypatch.setattr(outbox.smtp, "login", lambda *a: db.delete_account(uid))
    assert mailer.deliver_pending() == 1
    assert [m["Reply-To"] for m in outbox.sent] == ["other@example.org"]


# ---- an older backup --------------------------------------------------------

def _restore(backup):
    with closing(sqlite3.connect(backup)) as old, closing(sqlite3.connect(db._db_path())) as live:
        old.backup(live)


def test_restoring_an_older_backup_does_not_bring_erased_accounts_back(tmp_path):
    uid, kept = _used_account("member"), _used_account("other")
    with closing(sqlite3.connect(tmp_path / "backup.db")) as copy, closing(db._connect()) as live:
        live.backup(copy)
    db.delete_account(uid)
    listed = db._erased_list()
    assert listed.parent == db._db_path().parent and listed.stat().st_mode & 0o777 == 0o600
    assert re.fullmatch(rf"{uid} [0-9T:.+-]+\n", listed.read_text())
    _restore(tmp_path / "backup.db")
    assert db.get_user(uid)
    db.init_db()
    assert db.get_user(uid) is None and set(_rows("user_id", uid).values()) == {0}
    assert db.get_user(kept) and _rows("user_id", kept)["scans"] == 1


def test_a_new_account_with_an_erased_ones_number_is_left_alone(tmp_path):
    with closing(sqlite3.connect(tmp_path / "empty.db")) as copy, closing(db._connect()) as live:
        live.backup(copy)
    uid = _used_account("member")
    db.delete_account(uid)
    _restore(tmp_path / "empty.db")
    assert _used_account("newcomer") == uid
    db.init_db()
    assert db.get_user(uid)["email"] == "newcomer@example.org"


def test_a_page_opened_before_the_restore_cannot_erase_someone_else(tmp_path):
    with closing(sqlite3.connect(tmp_path / "empty.db")) as copy, closing(db._connect()) as live:
        live.backup(copy)
    _, number = _asks_to_be_erased("member")
    shown = _request(number)
    _restore(tmp_path / "empty.db")
    owner = _client_for("owner@example.org", "owner")
    uid, again = _asks_to_be_erased("newcomer")
    assert again == number
    assert owner.post("/api/admin/contact/erase", json=shown).status_code == 409 and db.get_user(uid)
    assert owner.post("/api/admin/contact/erase", json=_request(number)).status_code == 200


def test_a_damaged_list_does_not_keep_catphish_from_starting(tmp_path):
    uid, other = _used_account("member"), _used_account("other")
    with closing(sqlite3.connect(tmp_path / "backup.db")) as copy, closing(db._connect()) as live:
        live.backup(copy)
    db.delete_account(uid)
    listed = db._erased_list()
    listed.write_bytes(b"\xff\x00\n\n" + str(other).encode() + b"\n1.0 x\nnot a line\n" + listed.read_bytes())
    _restore(tmp_path / "backup.db")
    db.init_db()
    assert db.get_user(uid) is None and db.get_user(other)


def test_nobody_is_erased_when_the_list_is_cut_short(monkeypatch):
    uid = _used_account("member")
    real = db.os.write
    monkeypatch.setattr(db.os, "write", lambda file, data: real(file, data[:3]))
    with pytest.raises(OSError):
        db.delete_account(uid)
    assert db.get_user(uid) and db._erased_list().read_text() == ""


def test_an_account_is_listed_only_when_it_was_erased():
    uid = _used_account("member")
    with db._connect() as conn:    # this fails at the very end, when it is saved
        conn.execute("CREATE TABLE later (scan INTEGER REFERENCES scans(id)"
                     " DEFERRABLE INITIALLY DEFERRED)")
        conn.execute("INSERT INTO later SELECT id FROM scans")
    with pytest.raises(sqlite3.IntegrityError):
        db.delete_account(uid)
    assert db.get_user(uid) and db._erased_list().read_text() == ""
    # And nobody is erased when the list can't be written.
    with db._connect() as conn:
        conn.execute("DROP TABLE later")
    db._erased_list().unlink()
    db._erased_list().mkdir()
    with pytest.raises(OSError):
        db.delete_account(uid)
    assert db.get_user(uid)

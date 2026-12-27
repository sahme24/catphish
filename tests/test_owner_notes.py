"""Short emails to the owner, scrambled addresses, and the page for a wrong address."""
import hashlib
import smtplib
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import app as app_module
from threadline import ai, db, mailer, outcome
from threadline.models import WARN, Case, Finding

from quick_db import no_disk_wait

INBOX = "inbox@example.org"
SECRET = "Dear Ann, your parcel is waiting"


class Mail:
    """Stands in for smtplib.SMTP_SSL."""
    sent: list = []
    connects = logs_in = True

    def __init__(self, *args, **kwargs):
        if not Mail.connects:
            raise OSError("down")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def login(self, *args):
        if not Mail.logs_in:
            raise smtplib.SMTPAuthenticationError(535, b"no")

    def send_message(self, msg):
        Mail.sent.append(msg)


class Now:
    """A thread that has finished by the time it is started."""
    def __init__(self, target, args=(), kwargs=None, daemon=None):
        self.run = lambda: target(*args, **(kwargs or {}))

    def start(self):
        self.run()


@pytest.fixture(autouse=True)
def site(monkeypatch, tmp_path, request):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "notes.db"))
    monkeypatch.setenv("REPORTIT_SMTP_USER", "robot@example.org")
    monkeypatch.setenv("REPORTIT_SMTP_PASSWORD", "x")
    monkeypatch.setenv("REPORTIT_SUPPORT_EMAIL", INBOX)
    monkeypatch.delenv("REPORTIT_IP_KEY", raising=False)
    monkeypatch.setattr(mailer.smtplib, "SMTP_SSL", Mail)
    monkeypatch.setattr(mailer, "threading", SimpleNamespace(Thread=Now))
    monkeypatch.setattr(ai, "_failed_in_a_row", 0, raising=False)
    Mail.sent, Mail.connects, Mail.logs_in = [], True, True
    no_disk_wait(monkeypatch, request)
    db.init_db()


def _tomorrow(monkeypatch, day="2999-01-01"):
    monkeypatch.setattr(db, "utc_day", lambda: day)


def _wrong(n=1, rating="wrong"):
    for _ in range(n):
        db.record_feedback("case-1", "LIKELY CLEAN", "email", rating, SECRET, "anonymous", "h")


# ---- "this was wrong" -------------------------------------------------------

def test_one_email_a_day_counts_the_new_wrong_answers(monkeypatch):
    assert not mailer.report_wrong() and not Mail.sent
    _wrong(3)
    _wrong(2, "accurate")
    assert mailer.report_wrong()
    _wrong(2)
    assert not mailer.report_wrong()    # once a day
    _tomorrow(monkeypatch)
    assert mailer.report_wrong()
    assert not mailer.report_wrong()
    first, second = Mail.sent
    assert first["To"] == INBOX and '"this was wrong" answers: 3' in first["Subject"]
    assert "answers: 2" in second["Subject"]
    assert SECRET not in str(first) and "case-1" not in str(first)


def test_old_answers_are_not_news_and_a_restart_forgets_nothing():
    with db._connect() as conn:
        conn.execute("DELETE FROM settings")
    _wrong(4)
    db.init_db()    # the first start with this feature
    assert not mailer.report_wrong()
    _wrong()
    db.init_db()    # a later restart
    assert mailer.report_wrong() and "answers: 1" in Mail.sent[0]["Subject"]


def test_an_email_that_never_left_is_tried_again():
    _wrong(2)
    Mail.connects = False
    assert not mailer.report_wrong()
    Mail.connects = True
    assert mailer.report_wrong() and "answers: 2" in Mail.sent[0]["Subject"]


def test_a_refused_password_is_not_tried_all_day():
    Mail.logs_in = False
    assert not mailer.send_notice("ai_failing")
    Mail.logs_in = True
    assert not mailer.send_notice("ai_failing") and not Mail.sent


def test_nothing_is_sent_without_mail_settings(monkeypatch):
    monkeypatch.delenv("REPORTIT_SMTP_PASSWORD")
    _wrong()
    mailer.tell_owner("ai_failing")
    assert not mailer.report_wrong() and not Mail.sent


# ---- the AI -----------------------------------------------------------------

def test_the_owner_hears_once_that_the_shared_ai_reviews_are_used_up(monkeypatch):
    monkeypatch.setattr(app_module, "_GUEST_AI_DAILY_CAP", 1)
    assert app_module._reserve_guest_ai() and not Mail.sent
    for _ in range(3):
        assert app_module._reserve_guest_ai() is None
    assert len(Mail.sent) == 1 and "for guests are used up" in Mail.sent[0].get_content()
    _tomorrow(monkeypatch)
    monkeypatch.setattr(app_module, "_SERVER_AI_LIMIT", 1)
    user = db.upsert_google_user("a@example.org", "A", "a")["id"]
    assert app_module._reserve_scan_ai(user) is None and len(Mail.sent) == 1
    assert app_module._reserve_scan_ai(user) == "server"
    assert len(Mail.sent) == 2 and "for accounts are used up" in Mail.sent[1].get_content()


def test_one_persons_own_limit_or_ai_turned_off_is_not_news(monkeypatch):
    monkeypatch.setattr(app_module, "_AI_DAILY_LIMIT", 0)
    monkeypatch.setattr(app_module, "_GUEST_AI_DAILY_CAP", 0)
    user = db.upsert_google_user("a@example.org", "A", "a")["id"]
    assert app_module._reserve_scan_ai(user) == "account"
    assert app_module._reserve_guest_ai() is None and not Mail.sent


def test_the_owner_hears_when_the_ai_keeps_failing(monkeypatch):
    works = []

    def answer(case, api_key):
        if not works:
            raise ValueError("no answer about " + SECRET)
        return {"risk_score": 1, "confidence": "HIGH", "summary": "ok", "actions": []}

    monkeypatch.setattr(ai, "_analyze_case", answer)
    app_module._ai_opinion({})    # two calls each: a try and one more
    app_module._ai_opinion({})
    assert ai.failed_in_a_row() == 4 and not Mail.sent
    works.append(1)
    app_module._ai_opinion({})
    assert ai.failed_in_a_row() == 0
    works.clear()
    for _ in range(4):
        app_module._ai_opinion({})
    assert len(Mail.sent) == 1
    assert "AI reviews aren't working" in Mail.sent[0]["Subject"] and SECRET not in str(Mail.sent[0])


def test_a_persons_own_key_failing_is_not_counted(monkeypatch):
    def broken(case, api_key):
        raise ValueError

    monkeypatch.setattr(ai, "_analyze_case", broken)
    for _ in range(6):
        with pytest.raises(ValueError):
            ai.analyze_case({}, api_key=SimpleNamespace())
    assert ai.failed_in_a_row() == 0


# ---- scrambled addresses ----------------------------------------------------

def _plain(ip):
    return hashlib.sha256(f"catphish-ip:{ip}".encode()).hexdigest()[:32]


def test_the_stored_form_needs_the_servers_key(monkeypatch):
    stored = app_module._client_ip_hash("203.0.113.77", {})
    assert stored != _plain("203.0.113.77") and len(stored) == 32
    db._kept_keys.clear()    # a restart
    db.init_db()
    assert stored == app_module._client_ip_hash("203.0.113.77", {})
    monkeypatch.setenv("REPORTIT_IP_KEY", "from the settings")
    given = app_module._client_ip_hash("203.0.113.77", {})
    assert given not in (stored, _plain("203.0.113.77"))


def test_two_copies_make_different_keys(monkeypatch, tmp_path):
    first = app_module._client_ip_hash("203.0.113.77", {})
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "another.db"))
    db.init_db()
    assert app_module._client_ip_hash("203.0.113.77", {}) != first


def test_a_new_database_file_gets_its_own_key(monkeypatch, tmp_path):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "fresh.db"))    # not set up yet
    who = app_module._client_ip_hash("203.0.113.77", {})
    db.init_db()
    assert app_module._client_ip_hash("203.0.113.77", {}) == who


def test_todays_limits_carry_on_through_the_change():
    old = _plain("203.0.113.77")
    with db._connect() as conn:    # the database as the last version left it
        conn.execute("DELETE FROM settings")
        for table in ("anon_uses", "anon_refunds"):
            conn.execute(f"INSERT INTO {table} (ip_hash, created_at) VALUES (?, ?)", (old, db._now()))
    db.record_feedback("case-1", "LIKELY CLEAN", "email", "wrong", "", "anonymous", old)
    db.record_feedback("case-2", "LIKELY CLEAN", "email", "wrong", "", "anonymous", "")
    db._kept_keys.clear()
    db.init_db()
    db.init_db()    # only ever once
    who = app_module._client_ip_hash("203.0.113.77", {})
    assert db.anon_usage(who)[0] == 1 and db.feedback_usage(who) == 1 and db.feedback_usage("") == 1
    with db._connect() as conn:
        for table in ("anon_uses", "anon_refunds", "feedback"):
            assert old not in {r[0] for r in conn.execute(f"SELECT ip_hash FROM {table}")}


# ---- say when a check couldn't run ------------------------------------------

@pytest.mark.parametrize("answered,label,tone", [(1, "Nothing found", "ok"),
                                                 (0, "Nothing found by our checks", "neutral")])
def test_a_spam_filter_that_did_not_answer_is_said(answered, label, tone):
    case = Case(case_id="c", verdict="LIKELY CLEAN", confidence="LOW", score=0,
                headers={"from_addr": "a@example.org"},
                auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"}, urls=[], findings=[], chain=[],
                body_preview="", attachments=[], kind="email",
                activity=[outcome.activity(outcome.SPAMASSASSIN, 1, answered)])
    shown = outcome.present(case, outcome.Run(ai=outcome.AI_DONE))["outcome"]
    assert (shown["label"], shown["tone"]) == (label, tone)
    assert ("couldn't finish every check" in shown["advice"]) is not bool(answered)
    # One small warning sign is still no reason for "Be careful".
    case.findings = [Finding(WARN, "Small sign", "x", weight=1, category="content")]
    assert outcome.present(case, outcome.Run(ai=outcome.AI_DONE))["outcome"]["key"] == "nothing_found"


# ---- a wrong address --------------------------------------------------------

BROWSER = {"accept": "text/html,application/xhtml+xml,*/*;q=0.8"}


@pytest.mark.parametrize("own_page", [True, False])
def test_a_wrong_address_shows_a_page_with_a_way_home(monkeypatch, tmp_path, own_page):
    if own_page:
        (tmp_path / "404.html").write_text("<h1>Our own page</h1>")
    monkeypatch.setattr(app_module, "STATIC", tmp_path)
    page = TestClient(app_module.app).get("/nope", headers=BROWSER)
    assert page.status_code == 404 and page.headers["content-type"].startswith("text/html")
    assert ("Our own page" if own_page else 'href="/"') in page.text
    assert "content-security-policy" in page.headers


def test_programs_still_get_json():
    client = TestClient(app_module.app)
    for path, headers in (("/api/nope", BROWSER), ("/nope", {}), ("/api/admin/stats", BROWSER)):
        reply = client.get(path, headers=headers)
        assert reply.status_code == 404 and reply.json() == {"detail": "Not Found"}
    assert client.post("/nope", headers=BROWSER).json() == {"detail": "Not Found"}


def test_the_stats_page_contacts_no_other_site():
    page = (app_module.STATIC / "stats.html").read_text()
    assert "googleapis" not in page and "IBM Plex" not in page

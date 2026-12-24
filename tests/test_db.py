"""Tests for the configurable SQLite location in threadline.db.

Every test that opens a file points REPORTIT_DB_PATH at tmp_path, so the
repo's real threadline.db is never touched.
"""

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from threadline import db


def _clear_db_env(monkeypatch):
    monkeypatch.delenv("REPORTIT_DB_PATH", raising=False)
    monkeypatch.delenv("THREADLINE_DB", raising=False)


def test_default_path_is_threadline_db(monkeypatch):
    _clear_db_env(monkeypatch)
    assert db._db_path() == Path("threadline.db")


def test_reportit_db_path_override_is_honored(monkeypatch, tmp_path):
    _clear_db_env(monkeypatch)
    target = tmp_path / "nested" / "catphish.db"
    monkeypatch.setenv("REPORTIT_DB_PATH", str(target))

    db.init_db()

    assert target.is_file()


def test_legacy_threadline_db_is_still_honored(monkeypatch, tmp_path):
    # Older deployments (and tests/test_api.py) set THREADLINE_DB; it must
    # keep working now that REPORTIT_DB_PATH is the documented name.
    _clear_db_env(monkeypatch)
    target = tmp_path / "legacy.db"
    monkeypatch.setenv("THREADLINE_DB", str(target))

    db.init_db()

    assert target.is_file()


def test_wal_mode_is_enabled(monkeypatch, tmp_path):
    _clear_db_env(monkeypatch)
    target = tmp_path / "wal.db"
    monkeypatch.setenv("REPORTIT_DB_PATH", str(target))

    db.init_db()

    conn = db._connect()
    try:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    finally:
        conn.close()
    assert mode.lower() == "wal"


def test_confirmed_label_only_trusts_unambiguous_answers():
    from threadline import db as _db
    assert _db.confirmed_label("MALICIOUS", "accurate") == "phish"
    assert _db.confirmed_label("LIKELY CLEAN", "accurate") == "legit"
    # SUSPICIOUS isn't an answer, and "wrong" alone could mean either way.
    assert _db.confirmed_label("SUSPICIOUS", "accurate") == ""
    assert _db.confirmed_label("MALICIOUS", "wrong") == ""
    assert _db.confirmed_label("SUSPICIOUS", "wrong", "unsure") == ""
    assert _db.confirmed_label("MALICIOUS", "wrong", "legit") == "legit"
    assert _db.confirmed_label("LIKELY CLEAN", "wrong", "phish") == "phish"


def test_case_ids_are_long_enough_not_to_collide():
    from threadline.models import case_id_for
    ids = {case_id_for(f"message {i}".encode()) for i in range(5000)}
    assert len(ids) == 5000
    assert all(len(i) == 10 and i == i.upper() for i in ids)
    assert case_id_for(b"same") == case_id_for(b"same")


def test_paid_reservations_atomic_across_accounts(monkeypatch, tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "billing.db"))
    db.init_db()
    users = [db.upsert_google_user(f"{i}@example.org", "Test", str(i))["id"]
             for i in range(6)]
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda user: db.reserve_paid_use(user, "scan", 2, 1), users))
    assert results.count(None) == 1
    assert results.count("server") == 5
    assert db.reserve_paid_use(users[0], "retry", 1, 1) == "server"
    assert db.reserve_paid_use(users[0], "deep", 1, 2) is None
    assert db.reserve_paid_use(users[0], "deep", 1, 2) == "account"
    assert db.reserve_paid_use(users[1], "deep", 1, 2) is None
    assert db.reserve_paid_use(users[2], "deep", 1, 2) == "server"


def test_history_never_keeps_the_words_of_a_text(tmp_path, monkeypatch):
    from threadline.sms import scan_sms
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "words.db"))
    db.init_db()
    uid = db.upsert_google_user("w@example.org", "W", "w")["id"]
    text = "Reset here https://x.example/r?t=SECRETWORD"
    db.record_scan(uid, scan_sms(text, sender="+15550100", offline=True).to_dict())
    assert db.user_scans(uid)[0]["subject"] == "Text message"
    assert b"SECRETWORD" not in (tmp_path / "words.db").read_bytes()


def test_a_quick_rescan_replaces_its_line_and_a_later_one_adds_one(tmp_path, monkeypatch):
    """2026-12-19: a scan cut off at 30 s and its retry saved two lines with
    one case number. A retry now replaces the earlier line, under a new row
    number, so a page still showing the earlier scan can't rewrite it."""
    from datetime import datetime, timedelta, timezone

    from threadline.sms import scan_sms
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "rescan.db"))
    db.init_db()
    uid = db.upsert_google_user("r@example.org", "R", "r")["id"]
    other = db.upsert_google_user("o@example.org", "O", "o")["id"]
    case = scan_sms("Your parcel is waiting https://parcel.example/p", sender="+15550100",
                    offline=True).to_dict()
    first = db.record_scan(uid, case)
    second = db.record_scan(uid, {**case, "score": 77})
    assert second != first
    assert [(s["case_id"], s["score"]) for s in db.user_scans(uid)] == [(case["case_id"], 77)]
    # An update aimed at the replaced line finds nothing to change.
    db.update_scan_result(uid, first, case["case_id"], "LIKELY CLEAN", "LOW", 0, "nothing_found")
    assert db.user_scans(uid)[0]["score"] == 77
    # Someone else scanning the same message keeps their own line.
    db.record_scan(other, case)
    assert len(db.user_scans(uid)) == 1 and len(db.user_scans(other)) == 1
    # A scan after the window is a new scan, with its own line.
    old = (datetime.now(timezone.utc) - timedelta(minutes=db.RESCAN_MINUTES + 1)).isoformat()
    with db._connect() as conn:
        conn.execute("UPDATE scans SET created_at = ? WHERE id = ?", (old, second))
    db.record_scan(uid, case)
    assert len(db.user_scans(uid)) == 2


def test_a_refunded_guest_scan_is_given_back(tmp_path, monkeypatch):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "refund.db"))
    db.init_db()
    for left in (2, 1):
        allowed, remaining, _, row = db.consume_anon_quota("ip", 3)
        assert allowed and remaining == left
    db.refund_anon_use(row)
    db.refund_anon_use(row)          # twice gives back only once
    db.refund_anon_use(None)
    assert db.anon_usage("ip")[0] == 1


def test_records_of_ai_use_are_cleared_once_no_limit_needs_them(tmp_path, monkeypatch):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "uses.db"))
    db.init_db()
    user = db.upsert_email_user("ann@example.org")["id"]
    now = datetime.now(timezone.utc)
    with db._connect() as conn:
        for table in ("ai_uses", "ai_retries", "deep_uses"):
            conn.executemany(f"INSERT INTO {table} (user_id, created_at) VALUES (?, ?)",
                             [(user, (now - timedelta(hours=h)).isoformat()) for h in (1, 23, 49, 900)])
    db.purge_stale()
    with db._connect() as conn:
        assert [conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                for t in ("ai_uses", "ai_retries", "deep_uses")] == [2, 2, 2]
    # The limits still count the last day.
    assert db.deep_usage(user)[0] == 2 and db.has_retryable_scan(user)


def test_what_is_erased_is_gone_from_the_file_too(tmp_path, monkeypatch):
    # A row that is only deleted stays readable for anyone who gets the file.
    path = tmp_path / "erase.db"
    monkeypatch.setenv("THREADLINE_DB", str(path))
    monkeypatch.delenv("REPORTIT_DB_PATH", raising=False)
    db.init_db()
    user = db.upsert_google_user("wipe-me@example.org", "Wipe Me", "sub-wipe")
    assert db.record_feedback_if_allowed("AB12", "MALICIOUS", "sms", "wrong", "note-wipe-me", "signed_in",
                                         "hash", 5, user["id"])

    def in_file(words):
        with db._connect() as conn:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return words.encode() in path.read_bytes()

    assert in_file("wipe-me@example.org") and in_file("note-wipe-me")
    assert db.delete_account(user["id"])
    assert not in_file("wipe-me@example.org") and not in_file("note-wipe-me")


def test_what_was_erased_before_is_cleared_once(tmp_path, monkeypatch):
    path = tmp_path / "before.db"
    monkeypatch.setenv("THREADLINE_DB", str(path))
    monkeypatch.delenv("REPORTIT_DB_PATH", raising=False)
    db.init_db()
    with sqlite3.connect(path) as conn:    # the way it was done until now
        conn.execute("PRAGMA secure_delete = OFF")
        conn.execute("DELETE FROM settings WHERE key = 'wiped'")
        conn.execute("INSERT INTO settings (key, value) VALUES ('old', 'left-behind-text')")
        conn.commit()
        conn.execute("DELETE FROM settings WHERE key = 'old'")
        conn.commit()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    assert b"left-behind-text" in path.read_bytes()
    db.init_db()
    assert b"left-behind-text" not in path.read_bytes()
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM settings WHERE key = 'wiped'").fetchone()[0] == 1


def test_a_busy_database_does_not_stop_the_start(tmp_path, monkeypatch):
    path = tmp_path / "busy.db"
    monkeypatch.setenv("THREADLINE_DB", str(path))
    monkeypatch.delenv("REPORTIT_DB_PATH", raising=False)
    db.init_db()
    with db._connect() as conn:
        conn.execute("DELETE FROM settings WHERE key = 'wiped'")
    reader = sqlite3.connect(path, isolation_level=None)
    reader.execute("BEGIN IMMEDIATE")    # someone else is writing
    try:
        db._wipe_what_was_erased()       # no error, and tried again next time
    finally:
        reader.execute("ROLLBACK")
        reader.close()
    with db._connect() as conn:
        assert not conn.execute("SELECT 1 FROM settings WHERE key = 'wiped'").fetchone()

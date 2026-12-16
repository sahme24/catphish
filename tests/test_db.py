"""Tests for the configurable SQLite location in threadline.db.

Every test that opens a file points REPORTIT_DB_PATH at tmp_path, so the
repo's real threadline.db is never touched.
"""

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

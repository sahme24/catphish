"""Times leave the server with an explicit zone, so each browser can show them
in the viewer's own time zone. Emails, which can't know the reader's zone,
name it."""

import os
import re
import tempfile
from email import utils

os.environ.setdefault("THREADLINE_DB", os.path.join(tempfile.mkdtemp(), "test.db"))

from fastapi.testclient import TestClient  # noqa: E402

import app as app_module  # noqa: E402
from threadline import db, mailer  # noqa: E402

db.init_db()

ZONED = re.compile(r"T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")


def _client_with_scan(created_at: str, n: int) -> TestClient:
    user = db.upsert_google_user(f"timezone{n}@example.com", "Tester", f"tz-sub-{n}")
    db.record_scan(user["id"], {"case_id": f"TZ{n}", "verdict": "LIKELY CLEAN", "confidence": "low",
                                "score": 0, "kind": "email", "urls": [], "findings": [],
                                "headers": {"subject": "Hi", "from_addr": "a@example.com"}})
    with db._connect() as conn:
        conn.execute("UPDATE scans SET created_at = ? WHERE user_id = ?", (created_at, user["id"]))
    client = TestClient(app_module.app)
    client.cookies.set("__session", db.create_session(user["id"]))
    return client


def test_history_times_carry_a_zone():
    client = _client_with_scan("2026-12-19T15:30:00.123456+00:00", 1)
    scans = client.get("/api/history").json()["scans"]
    assert [s["created_at"] for s in scans] == ["2026-12-19T15:30:00.123456Z"]


def test_a_time_saved_without_a_zone_is_sent_as_utc():
    client = _client_with_scan("2026-12-19T15:30:00", 2)
    assert client.get("/api/history").json()["scans"][0]["created_at"] == "2026-12-19T15:30:00Z"


def test_dashboard_times_carry_a_zone():
    client = _client_with_scan("2026-12-19T10:30:00-05:00", 3)
    stats = client.get("/api/my/stats").json()
    assert stats["recent"][0]["created_at"] == "2026-12-19T15:30:00Z"
    for key in ("ai_refresh_at", "deep_refresh_at"):
        assert stats[key] is None or ZONED.search(stats[key]), key


def test_support_email_names_the_zone(monkeypatch):
    monkeypatch.setenv("REPORTIT_SMTP_USER", "robot@example.com")
    msg = mailer.build({"id": 7, "topic": "help", "category": "other", "email": "p@example.com",
                        "message": "Hello", "requested": "2026-12-19T15:30:00+00:00"})
    body = msg.get_content()
    assert "Sent:    19 Dec 2026, 15:30 UTC" in body
    # Mail apps show the Date header in the reader's own zone.
    assert utils.parsedate_to_datetime(msg["Date"]).utcoffset().total_seconds() == 0

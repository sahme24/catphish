"""The owner's /stats dashboard: who can see it, and the log counting."""

import gzip
import json
from datetime import datetime, timezone

from fastapi.testclient import TestClient

import app as app_module
from threadline import db, stats

client = TestClient(app_module.app)
NOW = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)


def _client_for(email, sub):
    user = db.upsert_google_user(email, "Someone", sub)
    c = TestClient(app_module.app)
    c.cookies.set("__session", db.create_session(user["id"]))
    return c, user


def test_stats_api_is_hidden_from_guests_and_other_accounts(monkeypatch):
    monkeypatch.delenv("REPORTIT_ADMIN_EMAILS", raising=False)
    assert client.get("/api/admin/stats").status_code == 404
    other, _ = _client_for("not-the-owner@example.com", "sub-stats-other")
    assert other.get("/api/admin/stats").status_code == 404


def test_first_sign_up_is_not_made_admin(monkeypatch, tmp_path):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "fresh.db"))
    db.init_db()
    first = db.upsert_google_user("first@example.com", "First", "sub-first")
    assert first["is_admin"] is False


def test_a_stale_admin_flag_does_not_open_the_stats(monkeypatch):
    monkeypatch.delenv("REPORTIT_ADMIN_EMAILS", raising=False)
    c, user = _client_for("stale-admin@example.com", "sub-stale-admin")
    with db._connect() as conn:
        conn.execute("UPDATE users SET is_admin = 1 WHERE id = ?", (user["id"],))
    assert c.get("/api/admin/stats").status_code == 404


def test_owner_email_list_opens_the_stats(monkeypatch, tmp_path):
    monkeypatch.setenv("REPORTIT_ACCESS_LOG_DIR", str(tmp_path))
    owner, _ = _client_for("owner-stats@example.com", "sub-stats-owner")
    monkeypatch.setenv("REPORTIT_ADMIN_EMAILS", "someone@example.com, Owner-Stats@example.com")
    r = owner.get("/api/admin/stats")
    assert r.status_code == 200
    body = r.json()
    assert body["usage"]["accounts"] >= 1
    assert len(body["usage"]["scans_per_day"]) == 30
    assert body["traffic"] == {"available": False}


def test_stats_page_shell_is_public_and_not_indexed():
    r = client.get("/stats")
    assert r.status_code == 200
    assert "noindex" in r.text


def _line(ts, uri, method="GET", status=200, ip="203.0.113.7",
          agent="Mozilla/5.0 (Windows NT 10.0) Chrome/140", referer=""):
    headers = {"User-Agent": [agent]}
    if referer:
        headers["Referer"] = [referer]
    return json.dumps({"ts": ts, "status": status, "request": {
        "client_ip": ip, "method": method, "uri": uri, "host": "catphish.example",
        "headers": headers}})


def test_traffic_counts_people_pages_funnel_and_errors(tmp_path):
    t = NOW.timestamp() - 3600
    old = NOW.timestamp() - 40 * 86400
    lines = [
        _line(t, "/", referer="https://www.linkedin.com/feed/"),
        _line(t + 5, "/static/theme.css"),
        _line(t + 9, "/scan"),
        _line(t + 30, "/api/scan", method="POST"),
        _line(t, "/", ip="198.51.100.9"),                          # second visitor
        _line(t, "/", ip="192.0.2.1", agent="Googlebot/2.1"),      # bot
        _line(t, "/api/scan", method="POST", status=502),          # server error
        _line(old, "/", ip="192.0.2.50"),                          # too old
        "not json",
    ]
    (tmp_path / "access.log").write_text("\n".join(lines) + "\n")
    with gzip.open(tmp_path / "access-2026-12-10.log.gz", "wt") as fh:
        fh.write(_line(t - 86400, "/privacy", ip="198.51.100.20") + "\n")

    r = stats.traffic_stats(NOW, directory=tmp_path)
    assert r["available"] is True
    assert r["views_total"] == 4          # 2x "/", "/scan", "/privacy"
    assert r["visitors_total"] == 3       # two today, one yesterday
    assert r["bot_page_hits"] == 1
    assert r["funnel"]["landed"] == 2
    assert r["funnel"]["opened_scan"] == 1
    assert r["funnel"]["scanned"] == 1
    assert r["errors_7d"] == 1
    assert r["errors_by_path"] == [{"route": "POST /api/scan", "count": 1}]
    assert r["referrers"] == [{"site": "linkedin.com", "visits": 1}]
    assert r["sources"] == [{"source": "linkedin", "visitors": 1, "opened_scan": 1, "scanned": 1}]
    assert {"page": "/", "views": 2} in r["top_pages"]
    # No IP address or visitor token ever comes back out.
    assert "203.0.113.7" not in json.dumps(r)


def test_no_log_directory_means_unavailable(tmp_path):
    assert stats.traffic_stats(NOW, directory=tmp_path / "missing") == {"available": False}


def test_own_key_scans_are_counted_without_identifying_anyone():
    before = stats.db_stats(NOW)["own_key_scans_total"]
    db.bump_metric("own_key_scans")
    db.bump_metric("own_key_scans")
    assert stats.db_stats(NOW)["own_key_scans_total"] == before + 2


def test_sources_count_tagged_links_and_known_sites_through_to_a_scan(tmp_path):
    t = NOW.timestamp() - 3600
    lines = [
        # Tagged LinkedIn link, opens the scanner, scans over the socket.
        _line(t, "/?ref=LinkedIn", ip="203.0.113.1"),
        _line(t + 5, "/scan", ip="203.0.113.1"),
        _line(t + 9, "/ws/scan?guest_ai=1", status=101, ip="203.0.113.1"),
        # Untagged, but the LinkedIn app's short link shows as the referrer.
        _line(t, "/", ip="203.0.113.2", referer="https://lnkd.in/abc"),
        # Tagged with utm_source, lands on the scan page directly.
        _line(t, "/scan?utm_source=reddit&utm_medium=post", ip="203.0.113.3"),
        # A junk tag is cleaned down to a short slug.
        _line(t, "/?ref=<script>x", ip="203.0.113.4"),
        # Coming back from our own site isn't a referrer or a source.
        _line(t, "/", ip="203.0.113.5", referer="https://www.catphish.example:443/scan"),
    ]
    (tmp_path / "access.log").write_text("\n".join(lines) + "\n")
    r = stats.traffic_stats(NOW, directory=tmp_path)
    rows = {row["source"]: row for row in r["sources"]}
    assert rows["linkedin"] == {"source": "linkedin", "visitors": 2,
                                "opened_scan": 1, "scanned": 1}
    assert rows["reddit"]["visitors"] == 1 and rows["reddit"]["opened_scan"] == 1
    assert "scriptx" in rows
    assert set(rows) == {"linkedin", "reddit", "scriptx"}
    assert r["funnel"]["scanned"] == 1
    assert r["referrers"] == [{"site": "lnkd.in", "visits": 1}]
    assert {"page": "/", "views": 4} in r["top_pages"]


def test_sign_in_returns_and_redirects_are_not_sources_or_views(tmp_path):
    t = NOW.timestamp() - 3600
    lines = [
        # Back from Google sign-in: not a visit "from Google".
        _line(t, "/scan", ip="203.0.113.8", referer="https://accounts.google.com/"),
        # The www -> canonical redirect, then the real page.
        _line(t, "/", status=307, ip="203.0.113.9", referer="https://catphishai.com/"),
        _line(t + 1, "/", ip="203.0.113.9"),
        # Google search still counts.
        _line(t, "/", ip="203.0.113.10", referer="https://www.google.ca/"),
    ]
    (tmp_path / "access.log").write_text("\n".join(lines) + "\n")
    r = stats.traffic_stats(NOW, directory=tmp_path)
    assert r["views_total"] == 3
    assert r["sources"] == [{"source": "google", "visitors": 1,
                             "opened_scan": 0, "scanned": 0}]
    assert r["referrers"] == [{"site": "google.ca", "visits": 1}]


def test_results_follow_what_people_saw_and_old_rows_still_count(monkeypatch, tmp_path):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "results.db"))
    db.init_db()
    user = db.upsert_google_user("results@example.com", "Someone", "sub-results")
    # (stored verdict, the result shown): the last two are from before 1.7.
    for number, (verdict, key) in enumerate((
            ("LIKELY CLEAN", "cant_confirm"), ("LIKELY CLEAN", "nothing_found"),
            ("LIKELY CLEAN", ""), ("MALICIOUS", ""))):
        db.record_scan(user["id"], {
            "case_id": f"case{number}", "verdict": verdict, "confidence": "LOW", "score": 1,
            "headers": {"from_addr": "", "subject": ""}, "urls": [], "findings": [], "kind": "email",
            "outcome": {"key": key}})
    db.record_feedback("case0", "LIKELY CLEAN", "email", "unsure", "", "signed_in", "hash")
    usage = stats.db_stats()
    assert usage["results"] == {"likely_scam": 1, "cant_confirm": 1, "nothing_found": 2}
    assert usage["verdicts"]["LIKELY CLEAN"] == 3
    assert (usage["rated_unsure"], usage["rated_wrong"]) == (1, 0)


def test_every_public_page_is_counted():
    routes = {r.path for r in app_module.app.routes if "GET" in (getattr(r, "methods", None) or ())}
    for page in ("/iphone", "/architecture"):
        assert page in routes and page in stats.PAGES


def test_ai_reviews_today_and_wrong_reports_are_all_shown(monkeypatch, tmp_path):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "today.db"))
    db.init_db()
    user = db.upsert_google_user("today@example.com", "Someone", "sub-today")
    assert db.reserve_guest_ai(5) and db.reserve_guest_ai(5)
    db.reserve_paid_use(user["id"], "scan", 10, 100)
    with db._connect() as conn:  # an old one doesn't count towards today
        conn.execute("INSERT INTO ai_uses (user_id, created_at) VALUES (?, '2026-01-01T00:00:00+00:00')",
                     (user["id"],))
    for number in range(12):
        db.record_feedback(f"case{number}", "LIKELY CLEAN", "email", "wrong", "", "signed_in", f"h{number}")
    usage = stats.db_stats()
    assert usage["ai_today"] == {"guests": 2, "accounts": 1}
    assert len(usage["recent_wrong"]) == 12


def test_people_turned_away_are_counted(tmp_path):
    t = NOW.timestamp() - 3600
    lines = [
        _line(t, "/api/scan", method="POST", status=429),
        _line(t, "/api/scan/image", method="POST", status=429, ip="203.0.113.8"),
        _line(t, "/auth/email/start", method="POST", status=429),          # not a scan
        _line(NOW.timestamp() - 9 * 86400, "/api/scan", method="POST", status=429),  # last week
    ]
    (tmp_path / "access.log").write_text("\n".join(lines) + "\n")
    assert stats.traffic_stats(NOW, directory=tmp_path)["scans_refused_7d"] == 2

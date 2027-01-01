"""Owner-only usage and health numbers for the /stats dashboard.

Everything here is counted on the server: the app's own database and the
web server's access log. Nothing runs in the visitor's browser, so there are
no tracking cookies and nothing to ask consent for.

Privacy: the access log contains IP addresses. They are only used, in
memory, to tell visitors apart within a day (hashed with the date, so the
same person on two days is two visitors) and are never returned or stored.
No names, emails, subjects or message text leave this module.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs

from . import db, outcome

# The pages a person can land on. Everything else (/static, /api, /healthz)
# is a resource or a call, not a page view.
PAGES = ("/", "/scan", "/login", "/history", "/dashboard", "/privacy", "/terms", "/stats",
         "/iphone", "/architecture", "/research", "/guides", "/guides/fake-cra-message", "/guides/407-etr-text-scam",
         "/guides/interac-e-transfer-scam", "/guides/unpaid-toll-text-scam",
         "/guides/parcel-delivery-text-scam", "/guides/tax-refund-text-scam",
         "/guides/canada-post-text-scam", "/guides/job-offer-scam", "/guides/bank-text-scam",
         "/guides/check-a-link", "/guides/hi-mum-text-scam")

# Crawlers, uptime checks and scripts. Not exhaustive, just the bulk of it.
_BOT_RE = re.compile(
    r"bot|crawl|spider|slurp|curl|wget|python|httpx|go-http|java/|okhttp|"
    r"headless|monitor|uptime|zgrab|scanner|nmap|zap|masscan|facebookexternalhit|"
    r"preview|lighthouse", re.I)

_SCAN_PATHS = ("/api/scan", "/api/scan/image")
# The uses of "Warn someone" on the scan page that are counted (app.py's
# WarnCount, static/share.js), each as one total.
WARN_STEPS = ("shown", "shared", "copied", "picture")
# The scan page streams its scans over this socket; the upgrade is logged as
# a GET with status 101 when the socket closes.
_SCAN_SOCKET = "/ws/scan"

# A tag in a shared link, e.g. catphishai.com/?ref=linkedin. Only the tag is
# kept, cleaned to a short slug, never anything else from the address.
_TAG_KEYS = ("ref", "utm_source")
_TAG_RE = re.compile(r"[^a-z0-9._-]+")

# Sites whose apps often hide the full referrer, folded to one name each so a
# post's visits add up in one row whether or not the link was tagged.
_KNOWN_SITES = {
    "linkedin.com": "linkedin", "lnkd.in": "linkedin",
    "instagram.com": "instagram", "facebook.com": "facebook", "fb.com": "facebook",
    "t.co": "x", "x.com": "x", "twitter.com": "x",
    "reddit.com": "reddit", "news.ycombinator.com": "hackernews",
    "producthunt.com": "producthunt", "youtube.com": "youtube",
    "tiktok.com": "tiktok", "google.com": "google", "google.ca": "google",
    "bing.com": "bing", "duckduckgo.com": "duckduckgo",
    "chatgpt.com": "chatgpt", "github.com": "github",
}


def _log_dir() -> Path:
    return Path(os.environ.get("REPORTIT_ACCESS_LOG_DIR", "/caddy-logs"))


def _day(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%d")


def _days(now: datetime, n: int) -> list[str]:
    return [_day(now - timedelta(days=i)) for i in range(n - 1, -1, -1)]


# ------------------------------------------------------------------ database

def db_stats(now: datetime | None = None, days: int = 30) -> dict:
    now = now or datetime.now(timezone.utc)
    week = (now - timedelta(days=7)).isoformat()
    since = (now - timedelta(days=days)).isoformat()
    day_ago = (now - timedelta(days=1)).isoformat()
    with db._connect() as conn:
        def one(sql, *args):
            return conn.execute(sql, args).fetchone()[0] or 0

        per_day = {r["d"]: r["c"] for r in conn.execute(
            "SELECT substr(created_at, 1, 10) d, COUNT(*) c FROM scans"
            " WHERE created_at >= ? GROUP BY d", (since,))}
        signups = {r["d"]: r["c"] for r in conn.execute(
            "SELECT substr(created_at, 1, 10) d, COUNT(*) c FROM users"
            " WHERE created_at >= ? GROUP BY d", (since,))}
        verdicts, results = Counter(), Counter()
        for r in conn.execute(
                "SELECT verdict, outcome, COUNT(*) c FROM scans WHERE created_at >= ? AND replaced_by = 0"
                " GROUP BY verdict, outcome", (since,)):
            verdicts[r["verdict"]] += r["c"]
            # Scans from before results were stored only have the verdict.
            results[r["outcome"] or outcome.from_verdict(r["verdict"])] += r["c"]
        wrong = [dict(r) for r in conn.execute(
            "SELECT case_id, verdict, confirmed_label, tier, substr(note, 1, 140) note,"
            " substr(created_at, 1, 16) created_at FROM feedback"
            " WHERE rating = 'wrong' ORDER BY created_at DESC LIMIT 50")]
        return {
            "accounts": one("SELECT COUNT(*) FROM users"),
            "new_accounts_7d": one("SELECT COUNT(*) FROM users WHERE created_at >= ?", week),
            "active_accounts_7d": one(
                "SELECT COUNT(DISTINCT user_id) FROM scans WHERE created_at >= ?", week),
            "returning_accounts": one(
                "SELECT COUNT(*) FROM (SELECT user_id FROM scans WHERE user_id IS NOT NULL"
                " GROUP BY user_id HAVING COUNT(DISTINCT substr(created_at, 1, 10)) > 1)"),
            "account_scans_total": one("SELECT COUNT(*) FROM scans"),
            "account_scans_7d": one("SELECT COUNT(*) FROM scans WHERE created_at >= ?", week),
            "guest": {key: one("SELECT COALESCE(SUM(value), 0) FROM metrics WHERE key = ?",
                               "guest_" + key)
                      for key in ("ai_scans", "basic_scans", "signin_prompts",
                                  "signins", "ai_cap_hits")},
            # What the shared daily AI budgets have used so far. Guests' starts
            # again at midnight UTC, accounts' covers the last 24 hours.
            "ai_today": {
                "guests": one("SELECT COALESCE(SUM(value), 0) FROM metrics WHERE key = ?",
                              "guest_ai_calls:" + db.utc_day()),
                "accounts": sum(db.shared_uses(conn, name, day_ago)
                                for name in ("ai_uses", "ai_retries"))},
            # "Warn someone": offered, sent as words, copied, and sent or saved as a
            # picture. The people a warning brought are in traffic, source "warn".
            "warn": {step: one("SELECT COALESCE(SUM(value), 0) FROM metrics WHERE key = ?",
                               "warn_" + step) for step in WARN_STEPS},
            "guest_scans_total": one(
                "SELECT COALESCE(SUM(value), 0) FROM metrics WHERE key = 'anon_scans'"),
            "own_key_scans_total": one(
                "SELECT COALESCE(SUM(value), 0) FROM metrics WHERE key = 'own_key_scans'"),
            # Subsets of own_key_scans, by who issued the key. The rest are Claude.
            **{f"own_key_scans_{name}_total": one(
                "SELECT COALESCE(SUM(value), 0) FROM metrics WHERE key = ?",
                f"own_key_scans_{name}") for name in ("openai", "google", "openrouter")},
            "rated_accurate": one("SELECT COUNT(*) FROM feedback WHERE rating = 'accurate'"),
            "rated_wrong": one("SELECT COUNT(*) FROM feedback WHERE rating = 'wrong'"),
            "rated_unsure": one("SELECT COUNT(*) FROM feedback WHERE rating = 'unsure'"),
            "confirmed_phish": one(
                "SELECT COUNT(*) FROM feedback WHERE confirmed_label = 'phish'"),
            "scans_per_day": [{"day": d, "count": per_day.get(d, 0)}
                              for d in _days(now, days)],
            "signups_per_day": [{"day": d, "count": signups.get(d, 0)}
                                for d in _days(now, days)],
            "verdicts": {k: verdicts.get(k, 0)
                         for k in ("MALICIOUS", "SUSPICIOUS", "LIKELY CLEAN")},
            "results": {k: results[k] for k in outcome.LABELS},
            "recent_wrong": wrong,
        }


# ---------------------------------------------------------------- access log

def _host(url: str) -> str:
    """Bare host of a URL: no scheme, path, port or leading www."""
    host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", url.strip().lower())
    host = re.split(r"[/?#]", host, 1)[0].rsplit("@", 1)[-1].split(":", 1)[0]
    return host[4:] if host.startswith("www.") else host


def _tag(uri: str) -> str:
    """The cleaned ?ref= / ?utm_source= tag of a page address, or ""."""
    query = parse_qs(uri.split("?", 1)[1]) if "?" in uri else {}
    for key in _TAG_KEYS:
        if query.get(key):
            return _TAG_RE.sub("", query[key][0].strip().lower())[:32]
    return ""


# Hosts that send people back here as part of using the site, not as a
# source: the Google sign-in page, and the old addresses that redirect here.
_NOT_A_SOURCE = ("accounts.google.com", "accounts.google.ca",
                 "catphish.web.app", "catphish.firebaseapp.com")


def _site_name(host: str) -> str:
    for domain, name in _KNOWN_SITES.items():
        if host == domain or host.endswith("." + domain):
            return name
    return ""


def _log_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    files = sorted(directory.glob("access-*.log.gz")) + sorted(directory.glob("access-*.log"))
    current = directory / "access.log"
    if current.exists():
        files.append(current)
    return files


def _lines(path: Path):
    opener = gzip.open if path.suffix == ".gz" else open
    try:
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            yield from fh
    except OSError:
        return


def traffic_stats(now: datetime | None = None, days: int = 30,
                  directory: Path | None = None) -> dict:
    """Page views, visitors, the visit-to-scan funnel and server errors,
    from Caddy's JSON access log. Returns available=False when there's no
    log to read (local development, or the volume isn't mounted)."""
    now = now or datetime.now(timezone.utc)
    directory = directory or _log_dir()
    files = _log_files(directory)
    if not files:
        return {"available": False}

    cutoff = (now - timedelta(days=days)).timestamp()
    week_cutoff = (now - timedelta(days=7)).timestamp()
    views_per_day: Counter = Counter()
    visitors_per_day: dict[str, set] = defaultdict(set)
    top_pages: Counter = Counter()
    referrers: Counter = Counter()
    source_of: dict[str, str] = {}
    landed, opened_scan, scanned = set(), set(), set()
    errors_per_day: Counter = Counter()
    errors_by_path: Counter = Counter()
    bots = refused = 0

    for path in files:
        for line in _lines(path):
            try:
                entry = json.loads(line)
                ts = float(entry["ts"])
            except (ValueError, KeyError, TypeError):
                continue
            if ts < cutoff:
                continue
            req = entry.get("request") or {}
            uri = str(req.get("uri") or "/")
            route = uri.split("?", 1)[0] or "/"
            method = req.get("method") or "GET"
            status = int(entry.get("status") or 0)
            day = _day(datetime.fromtimestamp(ts, timezone.utc))

            if status >= 500:
                errors_per_day[day] += 1
                if ts >= week_cutoff:
                    errors_by_path[f"{method} {route}"[:80]] += 1

            # Someone wanted a scan and was told the scanner is busy or their
            # scans are used up. The scan page's socket always logs a 101, so
            # its refusals can't be seen here.
            if status == 429 and method == "POST" and route in _SCAN_PATHS and ts >= week_cutoff:
                refused += 1

            headers = req.get("headers") or {}
            agent = (headers.get("User-Agent") or [""])[0]
            if _BOT_RE.search(agent):
                if method == "GET" and route in PAGES:
                    bots += 1
                continue
            ip = req.get("client_ip") or req.get("remote_ip") or ""
            # Same person, same day -> same token. Never leaves this function.
            visitor = hashlib.sha256(f"{day}|{ip}|{agent}".encode()).hexdigest()[:16]

            # A redirect (e.g. www -> canonical) isn't a page view; the page
            # it lands on is logged separately.
            if method == "GET" and route in PAGES and (status < 300 or status == 304):
                views_per_day[day] += 1
                visitors_per_day[day].add(visitor)
                top_pages[route] += 1
                own = _host(str(req.get("host") or ""))
                ref_host = _host((headers.get("Referer") or [""])[0])
                if (ref_host == own or (own and ref_host.endswith("." + own))
                        or ref_host in _NOT_A_SOURCE):
                    ref_host = ""
                # First tagged or outside visit of the day decides the source.
                if visitor not in source_of:
                    source = _tag(uri) or _site_name(ref_host)
                    if source:
                        source_of[visitor] = source
                if route == "/":
                    landed.add(visitor)
                    if ref_host:
                        referrers[ref_host[:60]] += 1
                elif route == "/scan":
                    opened_scan.add(visitor)
            elif status < 400 and (
                    (method == "POST" and route in _SCAN_PATHS)
                    or (method == "GET" and route == _SCAN_SOCKET)):
                scanned.add(visitor)

    by_source: dict[str, set] = defaultdict(set)
    for visitor, source in source_of.items():
        by_source[source].add(visitor)
    sources = sorted(
        ({"source": name, "visitors": len(members),
          "opened_scan": len(members & opened_scan), "scanned": len(members & scanned)}
         for name, members in by_source.items()),
        key=lambda row: (-row["visitors"], row["source"]))[:10]

    day_list = _days(now, days)
    return {
        "available": True,
        "views_per_day": [{"day": d, "count": views_per_day.get(d, 0)} for d in day_list],
        "visitors_per_day": [{"day": d, "count": len(visitors_per_day.get(d, ()))}
                             for d in day_list],
        "visitors_total": sum(len(v) for v in visitors_per_day.values()),
        "views_total": sum(views_per_day.values()),
        "bot_page_hits": bots,
        "top_pages": [{"page": p, "views": c} for p, c in top_pages.most_common(8)],
        "referrers": [{"site": s, "visits": c} for s, c in referrers.most_common(6)],
        # Visitor-days per tagged link (?ref=) or known site, and how many of
        # them went on to open the scanner and run a scan.
        "sources": sources,
        # Visitor-days, so one person on two days counts twice everywhere.
        "funnel": {
            "landed": len(landed),
            "opened_scan": len(opened_scan & landed),
            "scanned": len(scanned & opened_scan & landed),
            "opened_scan_any": len(opened_scan),
            "scanned_any": len(scanned),
        },
        "scans_refused_7d": refused,
        "errors_7d": sum(errors_by_path.values()),
        "errors_per_day": [{"day": d, "count": errors_per_day.get(d, 0)}
                           for d in day_list],
        "errors_by_path": [{"route": r, "count": c}
                           for r, c in errors_by_path.most_common(8)],
    }


def report(now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    return {"generated_at": now.isoformat(timespec="seconds"),
            "usage": db_stats(now), "traffic": traffic_stats(now)}

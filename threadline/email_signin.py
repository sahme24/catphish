"""Sign in with a one-time link sent by email.

For people whose mail isn't Gmail (Outlook, Hotmail, Yahoo and the rest), so
they can sign in without a Google account. app.py owns the routes, cookies and
sessions; mailer.py sends the email. This module holds the rules:

- The link carries a random code (32 bytes) after the "#", so it never reaches
  a server log, a proxy log or a Referer header. Only its SHA-256 is stored.
- A code works once and for LINK_MINUTES. Opening the link only shows a "Sign
  in" button; the code is used up when that button is pressed (a POST), so a
  mail scanner that opens links ahead of the person doesn't use it up.
- Every request gets the same reply, whether or not the address has an
  account: anyone may sign in this way, and the account is made on first use.
- Limits: a few links an hour per address from one network (plus-addressed
  copies of one inbox count as one), a few more per address from anywhere, a
  cap per network (an IPv6 network is its /64, so rotating addresses inside
  it doesn't help), and a daily total so the mail account behind
  REPORTIT_SMTP_* stays under its sending limit. A send that fails gives its
  place back.
- Where to go after signing in ("next") is kept on the server with the code,
  and only a same-site path is ever accepted.

Nothing here logs an address, a code or a link.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from . import db

LINK_MINUTES = 15
# One address, asked for from one network, and from every network together,
# so others can't fill someone's inbox. Past either, the person is told (the
# limits are the same for every address, so that says nothing about accounts).
PER_ADDRESS_PER_HOUR = 3
PER_INBOX_PER_HOUR = 6
PER_NETWORK_PER_HOUR = 10
PER_NETWORK_PER_DAY = 30
# Gmail lets a personal account send about 500 a day, and support tickets use
# the same account. Self-hosters on a bigger mail service can raise it.
DEFAULT_DAILY_CAP = 300

# What /auth/email/start says every time it accepts an address.
SENT_REPLY = "If that address can sign in, a link is on its way."

_LOCAL = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*")
_LABEL = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_TLD = re.compile(r"[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59}")
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
_GMAIL = {"gmail.com", "googlemail.com"}
# Pages a sign-in may end on. Nothing else, so a link someone else asked for
# can only ever drop the person on an ordinary page.
_NEXT_PAGES = frozenset({"/", "/scan", "/history", "/dashboard", "/privacy", "/terms",
                         "/iphone", "/guides", "/architecture", "/stats"})
_GUIDE = re.compile(r"/guides/[a-z0-9]+(-[a-z0-9]+)*")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS email_signin_links (
    token_hash TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    next TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_email_signin_links_created
    ON email_signin_links(created_at);
CREATE TABLE IF NOT EXISTS email_signin_sends (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    inbox TEXT NOT NULL,
    ip_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_email_signin_sends_inbox
    ON email_signin_sends(inbox, created_at);
CREATE INDEX IF NOT EXISTS idx_email_signin_sends_ip
    ON email_signin_sends(ip_hash, created_at);
CREATE INDEX IF NOT EXISTS idx_email_signin_sends_created
    ON email_signin_sends(created_at);
"""


# --------------------------------------------------------------------------
# Addresses and "next"
# --------------------------------------------------------------------------

def normalize(raw: str) -> str | None:
    """The address in lower case, or None when it isn't a plain, complete
    address. Plain ASCII only: no display names, quotes, comments, IP
    literals or spaces, so what reaches a mail header is exactly one address."""
    if not isinstance(raw, str):
        return None
    address = raw.strip()
    if not address or len(address) > 254 or not address.isascii():
        return None
    local, at, domain = address.rpartition("@")
    if not at or not local or len(local) > 64 or not _LOCAL.fullmatch(local):
        return None
    labels = domain.split(".")
    if len(labels) < 2 or not all(_LABEL.fullmatch(label) for label in labels[:-1]) \
            or not _TLD.fullmatch(labels[-1]):
        return None
    return address.lower()


def inbox_key(address: str) -> str:
    """One key per real inbox, for the limits only: name+tag@ and name@ reach
    the same mailbox, and so do Gmail addresses with or without dots. The
    person still signs in as the exact address they typed."""
    local, _, domain = address.lower().rpartition("@")
    local = local.split("+", 1)[0]
    if domain in _GMAIL:
        local, domain = local.replace(".", ""), "gmail.com"
    return f"{local}@{domain}"


def safe_next(value) -> str:
    """A path on this site to go to after signing in, or "" for the default.

    Only "/something": never another site ("//host", "https://..."), never a
    backslash (some browsers read "/\\host" as "//host"), never control
    characters, and never back into a sign-in route."""
    if not isinstance(value, str) or not value or len(value) > 512 or not value.isascii():
        return ""
    if not value.startswith("/") or value.startswith("//") or "\\" in value:
        return ""
    if any(ord(ch) < 0x21 or ord(ch) == 0x7f for ch in value):
        return ""
    parsed = urlparse(value)
    if parsed.scheme or parsed.netloc:
        return ""
    if parsed.path not in _NEXT_PAGES and not _GUIDE.fullmatch(parsed.path):
        return ""
    return value


# --------------------------------------------------------------------------
# Codes and limits
# --------------------------------------------------------------------------

def network_key(ip: str) -> str:
    """A scrambled name for the network an address belongs to: the address
    itself for IPv4, its /56 for IPv6 (a home connection or a server is
    usually given at least that many addresses to pick from)."""
    try:
        parsed = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        network = (ip or "unknown").strip()
    else:
        if parsed.version == 6 and parsed.ipv4_mapped:
            parsed = parsed.ipv4_mapped
        network = (str(ipaddress.ip_network(f"{parsed}/56", strict=False))
                   if parsed.version == 6 else str(parsed))
    return hashlib.sha256(f"catphish-email-net:{network}".encode()).hexdigest()[:32]


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def daily_cap() -> int:
    try:
        return max(0, int(os.environ.get("REPORTIT_EMAIL_SIGNIN_DAILY_CAP", DEFAULT_DAILY_CAP)))
    except ValueError:
        return DEFAULT_DAILY_CAP


_ready: set[str] = set()


def _connect() -> sqlite3.Connection:
    conn = db._connect()
    path = str(db._db_path())
    if path not in _ready:
        conn.executescript(_SCHEMA)
        _ready.add(path)
    return conn


def _ago(**delta) -> str:
    return (datetime.now(timezone.utc) - timedelta(**delta)).isoformat()


def purge() -> None:
    """Drop codes past their time and send counts older than a day."""
    conn = _connect()
    try:
        with conn:
            conn.execute("DELETE FROM email_signin_links WHERE created_at < ?",
                         (_ago(minutes=LINK_MINUTES),))
            conn.execute("DELETE FROM email_signin_sends WHERE created_at < ?", (_ago(days=1),))
    finally:
        conn.close()


class Refused(Exception):
    """No link is sent, and the person is told why. `reason` is "address" (the
    address has had its links this hour, from this network or from all),
    "network" (too many from one network) or "busy" (the daily total is
    reached). None of them says whether the address has an account."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def request_link(address: str, ip_hash: str, next_path: str = "") -> tuple[str, int]:
    """Make a sign-in code for `address` (already normalized). `ip_hash` is
    network_key() of where the request came from.

    Returns (code to email, send id for refund()). Raises Refused when a
    limit is reached."""
    inbox = inbox_key(address)
    hour_ago, day_ago = _ago(hours=1), _ago(days=1)
    conn = _connect()
    try:
        # One writer at a time, so two requests can't both see room for one more.
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM email_signin_sends WHERE created_at < ?", (day_ago,))
        conn.execute("DELETE FROM email_signin_links WHERE created_at < ?",
                     (_ago(minutes=LINK_MINUTES),))
        sent_today = conn.execute("SELECT COUNT(*) FROM email_signin_sends").fetchone()[0]
        if sent_today >= daily_cap():
            conn.rollback()
            raise Refused("busy")
        network_day, network_hour = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(created_at >= ?), 0) FROM email_signin_sends"
            " WHERE ip_hash = ?", (hour_ago, ip_hash)).fetchone()
        if network_hour >= PER_NETWORK_PER_HOUR or network_day >= PER_NETWORK_PER_DAY:
            conn.rollback()
            raise Refused("network")
        inbox_all, inbox_here = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(ip_hash = ?), 0) FROM email_signin_sends"
            " WHERE inbox = ? AND created_at >= ?", (ip_hash, inbox, hour_ago)).fetchone()
        if inbox_here >= PER_ADDRESS_PER_HOUR or inbox_all >= PER_INBOX_PER_HOUR:
            conn.rollback()
            raise Refused("address")
        token = secrets.token_urlsafe(32)  # 43 characters
        now = db._now()
        send_id = conn.execute("INSERT INTO email_signin_sends (inbox, ip_hash, created_at)"
                               " VALUES (?, ?, ?)", (inbox, ip_hash, now)).lastrowid
        conn.execute("INSERT INTO email_signin_links (token_hash, email, next, created_at)"
                     " VALUES (?, ?, ?, ?)", (_hash(token), address, safe_next(next_path), now))
        conn.commit()
        return token, send_id
    finally:
        conn.close()


def refund(send_id: int) -> None:
    """The mail server didn't take the email: give its place in the limits back."""
    conn = _connect()
    try:
        with conn:
            conn.execute("DELETE FROM email_signin_sends WHERE id = ?", (send_id,))
    finally:
        conn.close()


def peek(token: str) -> str | None:
    """The address a code signs in, without using it up. None when the code
    is unknown, used or expired."""
    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        return None
    conn = _connect()
    try:
        row = conn.execute("SELECT email FROM email_signin_links"
                           " WHERE token_hash = ? AND created_at >= ?",
                           (_hash(token), _ago(minutes=LINK_MINUTES))).fetchone()
    finally:
        conn.close()
    return row["email"] if row else None


def consume(token: str) -> dict | None:
    """Use a code up. Returns {"email", "next"} once; None when the code is
    unknown, already used or expired."""
    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        return None
    digest = _hash(token)
    conn = _connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT email, next, created_at FROM email_signin_links"
                           " WHERE token_hash = ?", (digest,)).fetchone()
        # Gone either way: a used code, and an expired one, never come back.
        conn.execute("DELETE FROM email_signin_links WHERE token_hash = ?", (digest,))
        conn.commit()
    finally:
        conn.close()
    if not row or row["created_at"] < _ago(minutes=LINK_MINUTES):
        return None
    return {"email": row["email"], "next": safe_next(row["next"])}

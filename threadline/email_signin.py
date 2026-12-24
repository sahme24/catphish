"""Sign in with a one-time code or link sent by email.

For people whose mail isn't Gmail (Outlook, Hotmail, Yahoo and the rest), so
they can sign in without a Google account. app.py owns the routes, cookies and
sessions; mailer.py sends the email. This module holds the rules:

- Each email holds a 6-digit code and a link. Both sign in the same address,
  and using either one uses up the other.
- The code is the main way: people often read mail on a phone, where a link
  would sign in the phone and not the computer they started on. It works only
  in the browser that asked for it: that browser gets a random "pending" value
  in an HttpOnly cookie, and the code is stored as a SHA-256 of the pending
  value and the code together. So the stored hash can't be reversed by trying
  all million codes, and a code typed in any other browser matches nothing.
- A code allows MAX_TRIES wrong guesses, then it stops working (the link in
  the same email still works). An inbox also gets at most
  MISSES_PER_INBOX_PER_DAY wrong guesses a day over all its codes, so asking
  for code after code doesn't buy an attacker enough guesses.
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
- After each send the same browser (or anyone on its network) waits before
  the next code for that inbox: RESEND_SECONDS after the first, twice that
  after the second, and so on. A resend replaces the browser's old code and
  link, so only the newest email works. (Asking again from the form keeps
  the old link, so a second address tried in the same browser doesn't break
  the first one's email.) Wrong guesses stay counted against the inbox, so
  a new code never buys extra guesses for the day.
- Where to go after signing in ("next") is kept on the server with the code,
  and only a same-site path is ever accepted.

Nothing here logs an address, a code or a link.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import NamedTuple

from . import db
from .next_page import safe_next

LINK_MINUTES = 15
CODE_DIGITS = 6
# Wrong guesses one code allows before it stops working.
MAX_TRIES = 5
# Wrong guesses an inbox allows over a day, over every code sent to it. With
# PER_INBOX_PER_HOUR codes an hour this keeps guessing far below any real
# chance of hitting one of a million codes.
MISSES_PER_INBOX_PER_DAY = 20
# One address, asked for from one network, and from every network together,
# so others can't fill someone's inbox. Past either, the person is told (the
# limits are the same for every address, so that says nothing about accounts).
PER_ADDRESS_PER_HOUR = 3
PER_INBOX_PER_HOUR = 6
PER_NETWORK_PER_HOUR = 10
PER_NETWORK_PER_DAY = 30
# Wait after a send before the next one to the same inbox from the same
# network. Doubles with each send in the hour: 60 s, 120 s, 240 s.
RESEND_SECONDS = 60
# Gmail lets a personal account send about 500 a day, and support tickets use
# the same account. Self-hosters on a bigger mail service can raise it.
DEFAULT_DAILY_CAP = 300

# What /auth/email/start says every time it accepts an address.
SENT_REPLY = "If that address can sign in, a code is on its way."
# And when the mail server hasn't answered yet.
SENDING_REPLY = ("We're still sending the email. If no code arrives in a few minutes, check your "
                 "spam or junk folder, then ask for a new one or continue with Google.")

_LOCAL = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*")
_LABEL = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_TLD = re.compile(r"[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59}")
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
_CODE = re.compile(r"[0-9]{%d}" % CODE_DIGITS)
_GMAIL = {"gmail.com", "googlemail.com"}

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
# Added with sign-in codes. Rows made before then have no code: their link
# still works and nothing else changes.
_NEW_COLUMNS = {
    "email_signin_links": (("pending_hash", "TEXT"), ("code_hash", "TEXT"),
                           ("tries", "INTEGER NOT NULL DEFAULT 0"), ("send_id", "INTEGER"),
                           # The extension sign-in this one finishes, if any.
                           ("link", "TEXT NOT NULL DEFAULT ''")),
    "email_signin_sends": (("misses", "INTEGER NOT NULL DEFAULT 0"),),
}
_AFTER_COLUMNS = """
CREATE UNIQUE INDEX IF NOT EXISTS idx_email_signin_links_pending
    ON email_signin_links(pending_hash);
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


def _inbox(address: str) -> str:
    """What the send counts keep: inbox_key() scrambled. Erasing one account
    leaves them, because another account may share the inbox."""
    return db.scramble(inbox_key(address))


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


def _code_hash(pending: str, code: str) -> str:
    # The pending value is 256 random bits the server never stores, so this
    # can't be reversed by trying every code.
    return hashlib.sha256(f"catphish-email-code:{pending}:{code}".encode("ascii")).hexdigest()


def new_code() -> str:
    return f"{secrets.randbelow(10 ** CODE_DIGITS):0{CODE_DIGITS}d}"


def clean_code(raw) -> str | None:
    """The digits of a typed or pasted code ("123 456" and "123-456" are
    fine), or None when that isn't a whole code."""
    if not isinstance(raw, str) or len(raw) > 32:
        return None
    digits = re.sub(r"[\s-]", "", raw)
    return digits if _CODE.fullmatch(digits) else None


def daily_cap() -> int:
    try:
        return max(0, int(os.environ.get("REPORTIT_EMAIL_SIGNIN_DAILY_CAP", DEFAULT_DAILY_CAP)))
    except ValueError:
        return DEFAULT_DAILY_CAP


_ready: set[str] = set()


def _connect() -> sqlite3.Connection:
    path = str(db._db_path())
    if path not in _ready:
        db._ip_key()    # made before any transaction needs it (_inbox)
    conn = db._connect()
    if path not in _ready:
        conn.executescript(_SCHEMA)
        for table, columns in _NEW_COLUMNS.items():
            have = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
            for name, kind in columns:
                if name not in have:
                    try:
                        conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {kind}")
                    except sqlite3.OperationalError as exc:
                        # Another worker added it a moment ago.
                        if "duplicate column" not in str(exc):
                            conn.close()
                            raise
        # Send counts from before inboxes were scrambled.
        for row in conn.execute("SELECT id, inbox FROM email_signin_sends"
                                " WHERE inbox LIKE '%@%'").fetchall():
            conn.execute("UPDATE email_signin_sends SET inbox = ? WHERE id = ?",
                         (db.scramble(row["inbox"]), row["id"]))
        conn.executescript(_AFTER_COLUMNS)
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
    "wait" (a code went to it from this network moments ago; `wait` says how
    many seconds are left), "locked" (a resend to an inbox that has had its
    wrong codes for the day), "network" (too many from one network) or "busy"
    (the daily total is reached). None of them says whether the address has
    an account."""

    def __init__(self, reason: str, wait: int = 0):
        super().__init__(reason)
        self.reason = reason
        self.wait = wait


class Issued(NamedTuple):
    token: str    # goes in the link
    code: str     # the 6 digits in the email
    pending: str  # goes in the asking browser's cookie, never in the email
    send_id: int  # for refund()
    wait: int = 0  # seconds before another code can be asked for


def sent_today() -> int:
    """How many sign-in emails went out since midnight UTC."""
    conn = _connect()
    try:
        return conn.execute("SELECT COUNT(*) FROM email_signin_sends WHERE created_at >= ?",
                            (db.utc_day(),)).fetchone()[0]
    finally:
        conn.close()


def cooldown(sends: int) -> int:
    """Seconds to wait after the `sends`-th send of the hour (1, 2, ...)."""
    return RESEND_SECONDS * 2 ** max(0, sends - 1) if sends > 0 else 0


def _seconds_since(stamp: str) -> float:
    return (datetime.now(timezone.utc) - datetime.fromisoformat(stamp)).total_seconds()


def request_link(address: str, ip_hash: str, next_path: str = "", link: str = "",
                 replaces: str = "") -> Issued:
    """Make a sign-in link and code for `address` (already normalized).
    `ip_hash` is network_key() of where the request came from. `replaces` is
    the asking browser's old pending value, if any: its code and link stop
    working once the new one is made.

    Raises Refused when a limit is reached."""
    inbox = _inbox(address)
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
        if replaces:
            # A resend to an inbox that has had its wrong codes for the day
            # would mail a code that can't work. The link already sent still does.
            misses = conn.execute(
                "SELECT COALESCE(SUM(misses), 0) FROM email_signin_sends"
                " WHERE inbox = ? AND created_at >= ?", (inbox, day_ago)).fetchone()[0]
            if misses >= MISSES_PER_INBOX_PER_DAY:
                conn.rollback()
                raise Refused("locked")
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
        if inbox_here:
            last = conn.execute("SELECT MAX(created_at) FROM email_signin_sends"
                                " WHERE inbox = ? AND ip_hash = ?", (inbox, ip_hash)).fetchone()[0]
            left = cooldown(inbox_here) - _seconds_since(last)
            if left > 0:
                conn.rollback()
                raise Refused("wait", wait=int(left) + (left % 1 > 0))
        if replaces and _TOKEN.fullmatch(replaces):
            # Only the newest email works: the browser's own code and link, and
            # any older ones it asked for this address from this network. Their
            # send rows stay, wrong guesses and all.
            conn.execute("DELETE FROM email_signin_links WHERE pending_hash = ?"
                         " OR (email = ? AND send_id IN (SELECT id FROM email_signin_sends"
                         " WHERE ip_hash = ?))", (_hash(replaces), address, ip_hash))
        token = secrets.token_urlsafe(32)  # 43 characters
        pending = secrets.token_urlsafe(32)
        code = new_code()
        now = db._now()
        send_id = conn.execute("INSERT INTO email_signin_sends (inbox, ip_hash, created_at)"
                               " VALUES (?, ?, ?)", (inbox, ip_hash, now)).lastrowid
        conn.execute("INSERT INTO email_signin_links (token_hash, email, next, created_at,"
                     " pending_hash, code_hash, send_id, link) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                     (_hash(token), address, safe_next(next_path), now,
                      _hash(pending), _code_hash(pending, code), send_id, link))
        conn.commit()
        return Issued(token, code, pending, send_id, cooldown(inbox_here + 1))
    finally:
        conn.close()


def pending_request(pending: str) -> dict | None:
    """What the browser holding `pending` last asked for: {"email", "next",
    "link"}, or None when it has no live code (expired, used, or never)."""
    if not isinstance(pending, str) or not _TOKEN.fullmatch(pending):
        return None
    conn = _connect()
    try:
        row = conn.execute("SELECT email, next, link FROM email_signin_links"
                           " WHERE pending_hash = ? AND created_at >= ?",
                           (_hash(pending), _ago(minutes=LINK_MINUTES))).fetchone()
    finally:
        conn.close()
    return dict(row) if row else None


def refund(send_id: int) -> None:
    """The mail server didn't take the email: give its place in the limits back."""
    conn = _connect()
    try:
        with conn:
            # Kept when its code already had wrong guesses, so those still count.
            conn.execute("DELETE FROM email_signin_sends WHERE id = ? AND misses = 0",
                         (send_id,))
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
    """Use a code up. Returns {"email", "next", "link", "user_id"} once; None when
    the code is unknown, already used or expired. The account is found or made in
    the same transaction, so an erased one can't come back afterwards."""
    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        return None
    digest = _hash(token)
    conn = _connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT email, next, link, created_at FROM email_signin_links"
                           " WHERE token_hash = ?", (digest,)).fetchone()
        # Gone either way: a used code, and an expired one, never come back.
        conn.execute("DELETE FROM email_signin_links WHERE token_hash = ?", (digest,))
        found = (_found(conn, row) if row and row["created_at"] >= _ago(minutes=LINK_MINUTES)
                 else None)
        conn.commit()
        return found
    finally:
        conn.close()


def _found(conn: sqlite3.Connection, row: sqlite3.Row) -> dict:
    return {"email": row["email"], "next": safe_next(row["next"]), "link": row["link"],
            "user_id": db.email_user_id(conn, row["email"])}


class CodeResult(NamedTuple):
    """What typing a code did. `status` is one of:
    "ok": signed in; `found` is what consume() gives.
    "wrong": not the code; `left` more guesses before it stops working.
    "dead": too many wrong guesses for this code.
    "locked": too many wrong guesses for this inbox today (the link still works).
    "gone": this browser has no live code (expired, used, the link was used,
            or the code was asked for in another browser)."""
    status: str
    found: dict | None = None
    left: int = 0


def use_code(pending: str, code: str) -> CodeResult:
    """Use the code this browser asked for. `pending` is the browser's cookie
    value and `code` what the person typed (already clean_code()d)."""
    if not isinstance(pending, str) or not _TOKEN.fullmatch(pending) \
            or not isinstance(code, str) or not _CODE.fullmatch(code):
        return CodeResult("gone")
    pending_hash = _hash(pending)
    conn = _connect()
    try:
        # One guess at a time, so racing requests can't take extra guesses.
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT token_hash, email, next, link, created_at, code_hash, tries,"
                           " send_id FROM email_signin_links WHERE pending_hash = ?",
                           (pending_hash,)).fetchone()
        if not row or row["created_at"] < _ago(minutes=LINK_MINUTES):
            conn.rollback()
            return CodeResult("gone")
        if not row["code_hash"] or row["tries"] >= MAX_TRIES:
            conn.rollback()
            return CodeResult("dead")
        misses = conn.execute(
            "SELECT COALESCE(SUM(misses), 0) FROM email_signin_sends"
            " WHERE inbox = ? AND created_at >= ?",
            (_inbox(row["email"]), _ago(days=1))).fetchone()[0]
        if misses >= MISSES_PER_INBOX_PER_DAY:
            conn.rollback()
            return CodeResult("locked")
        if hmac.compare_digest(row["code_hash"], _code_hash(pending, code)):
            # Used up, and the link with it.
            conn.execute("DELETE FROM email_signin_links WHERE token_hash = ?",
                         (row["token_hash"],))
            found = _found(conn, row)
            conn.commit()
            return CodeResult("ok", found)
        tries = row["tries"] + 1
        if tries >= MAX_TRIES:
            # The code stops working. The link in the same email still works.
            conn.execute("UPDATE email_signin_links SET tries = ?, code_hash = NULL"
                         " WHERE token_hash = ?", (tries, row["token_hash"]))
        else:
            conn.execute("UPDATE email_signin_links SET tries = ? WHERE token_hash = ?",
                         (tries, row["token_hash"]))
        if row["send_id"] is not None:
            conn.execute("UPDATE email_signin_sends SET misses = misses + 1 WHERE id = ?",
                         (row["send_id"],))
        conn.commit()
        if tries >= MAX_TRIES:
            return CodeResult("dead")
        if misses + 1 >= MISSES_PER_INBOX_PER_DAY:
            return CodeResult("locked")
        return CodeResult("wrong", left=MAX_TRIES - tries)
    finally:
        conn.close()

"""Emails people send us to check, received through Resend.

Off until every setting is there, and while it is on it answers only the
addresses named in REPORTIT_FORWARD_ONLY. A webhook tells us an email came in.
This module makes sure the webhook is Resend's, fetches the email, decides
whether we may answer it, and keeps the counts. app.py does the check itself.

Only a sender that the receiving mail server vouches for is ever answered.
Anyone can write any address into an email, and an answer to a made-up one
would go to a stranger.

Of an email nothing is kept: no words and no addresses, in the database or the
log. The counts hold a scrambled form that only this server can recognise, for
a few days.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import re
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import getaddresses, parsedate_to_datetime
from urllib.parse import urlsplit

import requests

from . import db, email_signin, mailer
from .parser import read_message

logger = logging.getLogger(__name__)

EVERYONE = "everyone"
# A webhook only says that an email came in, so it is small.
WEBHOOK_BYTES = 256 * 1024
# As much as the website takes in one upload.
MOST_BYTES = 6 * 1024 * 1024
_START_BYTES = 256 * 1024
_TIMEOUT = 20
_WEBHOOK_SECONDS = 300
_ID = re.compile(r"[A-Za-z0-9-]{8,64}")


# --------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------

def _list(name: str) -> list[str]:
    return [item.strip().lower() for item in os.environ.get(name, "").split(",") if item.strip()]


def _secret() -> bytes:
    """The key webhooks are signed with, or b"" when it isn't a real one."""
    said = os.environ.get("REPORTIT_RESEND_WEBHOOK_SECRET", "").strip()
    try:
        key = base64.b64decode(said.removeprefix("whsec_"), validate=True)
    except (binascii.Error, ValueError):
        return b""
    return key if len(key) >= 16 else b""


def _read_key() -> str:
    return os.environ.get("REPORTIT_RESEND_READ_KEY", "").strip()


def our_addresses() -> set[str]:
    return {address for item in _list("REPORTIT_FORWARD_TO") if (address := email_signin.normalize(item))}


def is_on() -> bool:
    """Everything it needs is set, the people it may answer included."""
    return bool(_secret() and _read_key() and our_addresses()
                and _list("REPORTIT_FORWARD_ONLY") and mailer.configured())


def _may_answer(address: str) -> bool:
    allowed = _list("REPORTIT_FORWARD_ONLY")
    return EVERYONE in allowed or email_signin.inbox_key(address) in {
        email_signin.inbox_key(item) for item in allowed if "@" in item}


# --------------------------------------------------------------------------
# The webhook
# --------------------------------------------------------------------------

def is_from_resend(headers, body: bytes) -> bool:
    """Whether Resend signed this webhook, a moment ago."""
    message, stamp = headers.get("svix-id", ""), headers.get("svix-timestamp", "")
    key = _secret()
    if not key or not message or not re.fullmatch(r"[0-9]{1,12}", stamp):
        return False
    if abs(time.time() - int(stamp)) > _WEBHOOK_SECONDS:
        return False
    signed = hmac.new(key, f"{message}.{stamp}.".encode("utf-8", "replace") + body, hashlib.sha256).digest()
    right = False
    # A changed key signs with the old and the new one for a while.
    for given in headers.get("svix-signature", "").split()[:10]:
        version, _, value = given.partition(",")
        try:
            right |= version == "v1" and hmac.compare_digest(base64.b64decode(value), signed)
        except (binascii.Error, ValueError):
            pass
    return right


def email_id(body: bytes) -> str | None:
    """Which email came in, or None when the webhook is about something else."""
    try:
        event = json.loads(body)
        found = event["data"]["email_id"] if event["type"] == "email.received" else None
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    return found if isinstance(found, str) and _ID.fullmatch(found) else None


# --------------------------------------------------------------------------
# Fetching the email
# --------------------------------------------------------------------------

class TooBig(Exception):
    """More than we take. `start` is what came before we stopped."""

    def __init__(self, start: bytes = b""):
        super().__init__()
        self.start = start


class NoEmail(Exception):
    """Resend didn't give us the email."""


def _api() -> str:
    # Another address only for trying it out with a made-up Resend.
    return os.environ.get("REPORTIT_RESEND_API", "").rstrip("/") or "https://api.resend.com"


def _read(url: str, headers: dict, most: int) -> bytes:
    """What's at this address, as long as it isn't more than `most`."""
    for wait in (2, 8, None):
        try:
            with requests.get(url, headers=headers, timeout=_TIMEOUT, stream=True,
                              allow_redirects=False) as answer:
                if answer.status_code == 200:
                    until, data = time.monotonic() + 3 * _TIMEOUT, bytearray()
                    for piece in answer.iter_content(64 * 1024):
                        data += piece
                        if len(data) > most:
                            raise TooBig(bytes(data[:_START_BYTES]))
                        if time.monotonic() > until:
                            raise requests.Timeout
                    return bytes(data)
                reason = str(answer.status_code)
                if answer.status_code in (400, 401, 403):
                    break
        except (requests.RequestException, ValueError) as exc:
            reason = type(exc).__name__     # its words can hold the address of the email
        if wait is None:
            break
        time.sleep(wait)
    logger.warning("A forwarded email couldn't be fetched (%s).", reason)
    raise NoEmail


@dataclass
class Received:
    """An email we may answer."""
    sender: str
    subject: str
    message_id: str
    where: str      # where the whole email can be fetched


def look_up(which: str) -> Received | None:
    """Who sent it, or None when we don't answer it."""
    try:
        said = json.loads(_read(f"{_api()}/emails/receiving/{which}?html_format=cid",
                                {"Authorization": f"Bearer {_read_key()}"}, MOST_BYTES))
        proof, where = said.get("authentication"), said["raw"]["download_url"]
        sender = _only_address([str(said["from"])])
        subject, message_id = str(said.get("subject") or ""), str(said.get("message_id") or "")
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, TooBig):
        raise NoEmail from None
    if not sender or not _proven(proof) or not _may_answer(sender) or _is_a_robot(sender):
        return None
    if urlsplit(str(where)).scheme != urlsplit(_api()).scheme:
        raise NoEmail
    return Received(sender, subject, message_id, str(where))


def fetch(received: Received) -> tuple[bytes, bool]:
    """The email, and whether that's all of it. Of one that is too big only
    the start is kept. Raises NoEmail."""
    try:
        return _read(received.where, {}, MOST_BYTES), True
    except TooBig as big:
        return big.start, False


# --------------------------------------------------------------------------
# May we answer it?
# --------------------------------------------------------------------------

def _proven(proof) -> bool:
    """Whether the receiving mail server vouches for the sender. This is its own
    answer, not a line in the email, which the sender could have written."""
    return (isinstance(proof, dict) and proof.get("dkim") == "pass"
            and proof.get("dmarc") in ("pass", "gray"))


def _only_address(lines: list[str]) -> str:
    """The one address in this header, or "" when there isn't exactly one."""
    if len(lines) != 1:
        return ""
    found = getaddresses(lines)
    return (email_signin.normalize(found[0][1]) or "") if len(found) == 1 else ""


_ROBOT = re.compile(
    r"(?:mailer-?daemon|post-?master|(?:no|do-?not|dont|never)[-_.]?reply|ne-?pas-?repondre|bounces?|"
    r"auto-?(?:reply|responder|mated)|notifications?|abuse|root|daemon|"
    r"(?:mailing-?)?list(?:serv|s)?|majordomo)(?:[-_.+=].*)?|.*[-_.+](?:no-?reply|bounces?)|.*-(?:request|owner)|owner-.*",
    re.I)
_RESEND = ("resend.app", "resend.dev")


def _is_a_robot(address: str) -> bool:
    """Nobody reads mail at this address, or it is one of ours."""
    name, _, domain = address.rpartition("@")
    senders = [address for item in (os.environ.get("REPORTIT_SMTP_FROM", ""), os.environ.get(
        "REPORTIT_FORWARD_FROM", "")) if (address := email_signin.normalize(item))]
    ours = our_addresses()
    return bool(_ROBOT.fullmatch(name) or address in ours or address in senders
                or any(domain == site or domain.endswith("." + site) for site in _RESEND))


_LIST_LINES = ("list-id", "list-unsubscribe", "list-post", "list-help", "x-autoreply", "x-autorespond",
               "x-autoresponder", "x-auto-reply", "x-loop", "x-failed-recipients", mailer.ANSWER_MARK.lower())
_FRESH = timedelta(days=2)


def is_a_person(raw: bytes, received: Received) -> bool:
    """Whether a person wrote this email to us themselves, just now. Automatic
    mail, bounces, lists and copies of older mail get no answer."""
    message = read_message(raw)
    lines: dict[str, list[str]] = {}
    for name, value in message.raw_items():
        lines.setdefault(name.lower(), []).append(" ".join(str(value).split()))

    if _only_address(lines.get("from", [])) != received.sender:
        return False
    to = lines.get("to", [])
    named = {email_signin.normalize(address) for _, address in getaddresses(to)}
    if len(to) != 1 or not named & our_addresses():
        return False
    if any(value.partition(";")[0].strip().lower() != "no" for value in lines.get("auto-submitted", [])):
        return False
    if any(re.match(r"bulk|junk|list|auto", value, re.I) for value in lines.get("precedence", [])):
        return False
    if any(name in lines for name in _LIST_LINES) or "<>" in lines.get("return-path", []):
        return False
    if message.get_content_type() == "multipart/report":
        return False
    try:
        sent = parsedate_to_datetime(lines["date"][0])
        sent = sent if sent.tzinfo else sent.replace(tzinfo=timezone.utc)
        return abs(datetime.now(timezone.utc) - sent) <= _FRESH
    except (KeyError, ValueError, TypeError, OverflowError):
        return False


# --------------------------------------------------------------------------
# Counts
# --------------------------------------------------------------------------

# What an answer can be, and how many of each one person gets in a day.
CHECK, HELP, LIMIT = "check", "help", "limit"
_HELPS, _LIMITS = 2, 1
# Received and sent emails share one daily allowance with the sign-in codes.
_DAILY_MAIL = 60
_SPARE = 20
_KEPT_DAYS = 4

_SCHEMA = """
CREATE TABLE IF NOT EXISTS forward_counts (
    day TEXT NOT NULL,
    who TEXT NOT NULL,
    kind TEXT NOT NULL,
    n INTEGER NOT NULL,
    PRIMARY KEY (day, who, kind)
);
CREATE TABLE IF NOT EXISTS forward_seen (
    mark TEXT PRIMARY KEY,
    created_at TEXT NOT NULL
);
"""
_ready: set[str] = set()


def _connect() -> sqlite3.Connection:
    path = str(db._db_path())
    if path not in _ready:
        db._ip_key()    # made before any transaction needs it
    conn = db._connect()
    if path not in _ready:
        conn.executescript(_SCHEMA)
        _ready.add(path)
    return conn


def _scrambled(what: str, value: str) -> str:
    return db.scramble(hashlib.sha256(f"catphish-forward-{what}:{value}".encode()).hexdigest())


def _add(conn, who: str, kind: str, by: int = 1) -> None:
    conn.execute("INSERT INTO forward_counts (day, who, kind, n) VALUES (?, ?, ?, ?)"
                 " ON CONFLICT(day, who, kind) DO UPDATE SET n = max(0, n + excluded.n)",
                 (db.utc_day(), who, kind, by))


def _count(conn, who: str, kind: str) -> int:
    row = conn.execute("SELECT n FROM forward_counts WHERE day = ? AND who = ? AND kind = ?",
                       (db.utc_day(), who, kind)).fetchone()
    return row[0] if row else 0


def mark(what: str, value: str) -> str:
    """A scrambled name for one email."""
    return _scrambled(what, value)


def first_time(what: str, value: str) -> bool:
    """True once for each email, however often we are told about it."""
    conn = _connect()
    try:
        with conn:
            new = conn.execute("INSERT OR IGNORE INTO forward_seen (mark, created_at) VALUES (?, ?)",
                               (mark(what, value), db._now())).rowcount > 0
            if new and what == "email":
                _add(conn, "", "received")
            return new
    finally:
        conn.close()


def daily_mail() -> int:
    try:
        return max(0, int(os.environ.get("REPORTIT_FORWARD_DAILY_MAIL", _DAILY_MAIL)))
    except ValueError:
        return _DAILY_MAIL


FULL = "full"


def claim(sender: str, checks: int, kind: str = CHECK) -> str:
    """Which answer this sender may get now: `kind`, or LIMIT the first time
    their checks for today are gone, or "" for none. FULL when nobody gets one
    any more today."""
    who = _scrambled("sender", email_signin.inbox_key(sender))
    codes = email_signin.sent_today()
    conn = _connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        mail = _count(conn, "", "received") + _count(conn, "", "answered") + 1
        most = daily_mail()
        if mail > most or mail + codes > most + _SPARE:
            conn.rollback()
            return FULL
        if kind == CHECK and _count(conn, who, CHECK) >= checks:
            kind = LIMIT
        if kind != CHECK and _count(conn, who, kind) >= (_HELPS if kind == HELP else _LIMITS):
            conn.rollback()
            return ""
        _add(conn, who, kind)
        _add(conn, "", "answered")
        conn.commit()
        return kind
    finally:
        conn.close()


def instead(sender: str) -> bool:
    """The check this sender claimed turned into a line of help. False when
    they've had enough of those today."""
    who = _scrambled("sender", email_signin.inbox_key(sender))
    conn = _connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        _add(conn, who, CHECK, -1)
        allowed = _count(conn, who, HELP) < _HELPS
        _add(conn, *((who, HELP) if allowed else ("", "answered", -1)))
        conn.commit()
        return allowed
    finally:
        conn.close()


def purge() -> None:
    """Forget the counts and marks of earlier days."""
    now = datetime.now(timezone.utc)
    conn = _connect()
    try:
        with conn:
            conn.execute("DELETE FROM forward_counts WHERE day < ?", (now.date().isoformat(),))
            conn.execute("DELETE FROM forward_seen WHERE created_at < ?",
                         ((now - timedelta(days=_KEPT_DAYS)).isoformat(),))
    finally:
        conn.close()

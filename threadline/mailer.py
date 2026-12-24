"""Emails support tickets to the site owner's support inbox.

The ticket is always saved first (see db.open_ticket), so a mail problem never
loses one: it stays in the owner's /stats queue and is sent on a later try.
Nothing here emails the person who wrote in, and the recipient is never taken
from a request.
"""
from __future__ import annotations

import logging
import os
import re
import smtplib
import sqlite3
import ssl
import threading
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import format_datetime

from . import db

logger = logging.getLogger(__name__)
TIMEOUT = 20
# For help requests, which nobody waits for. A mail server that is slow to answer
# may have taken the email already, and a second try would send it twice.
PATIENT = 120
RETRY_SECONDS = 600
MOST_RETRY_SECONDS = 3600
_sending = threading.Lock()
_retry: threading.Timer | None = None
# Emailed, but our database was stuck when we came to note that down.
_went: set[int] = set()

CATEGORIES = {
    "wrong_result": "A scan result looks wrong",
    "not_working": "Something isn't working",
    "account": "My account or sign-in",
    "privacy": "Privacy or my data",
    "other": "Something else",
}


def configured() -> bool:
    return bool(os.environ.get("REPORTIT_SMTP_USER") and os.environ.get("REPORTIT_SMTP_PASSWORD"))


def _utc_words(stamp: str) -> str:
    """A ticket time such as "19 Dec 2026, 14:05 UTC". The email can't know the
    reader's time zone, so it names the zone. A time saved without one is UTC."""
    try:
        when = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except ValueError:
        return str(stamp)
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    when = when.astimezone(timezone.utc)
    return f"{when.day} {when:%b %Y, %H:%M} UTC"


def build(ticket: dict) -> EmailMessage:
    # Some services sign in with a fixed name ("resend"), not an address.
    sender = os.environ.get("REPORTIT_SMTP_FROM") or os.environ["REPORTIT_SMTP_USER"]
    deletion = ticket["topic"] == "deletion"
    what = ("Delete my account and history" if deletion
            else CATEGORIES.get(ticket["category"], "Help"))
    msg = EmailMessage()
    msg["From"] = f"CatPhish support <{sender}>"
    msg["To"] = os.environ.get("REPORTIT_SUPPORT_EMAIL") or sender
    # Hitting Reply in the inbox answers the person, not the robot.
    if ticket["email"]:  # a Microsoft account may come without one
        try:
            msg["Reply-To"] = ticket["email"]
        except Exception:  # the email package has no one error for a bad address
            logger.warning("Ticket #%s has an address we can't reply to.", ticket["id"])
    msg["Subject"] = f"[CatPhish #{ticket['id']}] {what}"
    # Mail apps show this header in the reader's own time zone.
    msg["Date"] = format_datetime(datetime.now(timezone.utc))
    body = (
        "They asked for their account and scan history to be deleted. "
        "Nothing has been deleted yet." if deletion
        else ticket["message"] or "(No message. Sent before the ticket form existed.)")
    # Microsoft doesn't always verify the email it sends for an account, so
    # say so before anyone replies to it.
    where = (" (Microsoft sign-in, address not verified by CatPhish)"
             if ticket.get("provider") == "microsoft" else "")
    msg.set_content(
        f"Ticket:  #{ticket['id']}\n"
        f"From:    {ticket['email']}{where}\n"
        f"Sent:    {_utc_words(ticket['requested'])}\n"
        f"About:   {what}\n\n{body}\n\n--\n"
        "Reply to this email to answer them. "
        "Mark the ticket resolved on the /stats page when it's done.\n")
    return msg


def deliver_pending() -> int:
    """Send every ticket that hasn't been emailed yet. Returns how many went."""
    if not configured():
        return 0
    sent = 0
    with _sending:  # two tickets at once must not send the same one twice
        try:
            pending = db.unsent_tickets()
            if not pending:
                return 0
            with smtplib.SMTP_SSL(os.environ.get("REPORTIT_SMTP_HOST") or "smtp.gmail.com",
                                  int(os.environ.get("REPORTIT_SMTP_PORT") or 465),
                                  timeout=PATIENT,
                                  # smtplib skips certificate checks without this.
                                  context=ssl.create_default_context()) as smtp:
                smtp.login(os.environ["REPORTIT_SMTP_USER"], os.environ["REPORTIT_SMTP_PASSWORD"])
                for ticket in pending:
                    # The account may have been erased, or the ticket closed, since.
                    ticket = db.unsent_ticket(ticket["id"])
                    if ticket is None:
                        continue
                    try:
                        if ticket["id"] not in _went:
                            smtp.send_message(build(ticket))
                    except smtplib.SMTPServerDisconnected:
                        raise
                    except smtplib.SMTPException as exc:
                        # One refused ticket must not hold up the ones behind it.
                        logger.warning("Ticket #%s was refused (%s), will retry.",
                                       ticket["id"], type(exc).__name__)
                        _retry_later()
                        continue
                    except OSError:  # the connection itself, so none of them can go
                        raise
                    except Exception as exc:
                        logger.error("Ticket #%s couldn't be written as an email (%s). "
                                     "It is still on /stats.", ticket["id"], type(exc).__name__)
                        continue
                    _went.add(ticket["id"])
                    db.mark_ticket_emailed(ticket["id"])
                    _went.discard(ticket["id"])
                    sent += 1
        except smtplib.SMTPAuthenticationError:
            # Retrying a bad password only gets the mailbox locked.
            logger.error("Support email sign-in was refused. Check REPORTIT_SMTP_PASSWORD.")
        except (OSError, ValueError, smtplib.SMTPException, sqlite3.Error) as exc:
            logger.warning("Support email failed (%s), will retry.", type(exc).__name__)
            _retry_later()
    return sent


def _retry_later() -> None:
    """Try again after a while, and after a longer while each time that fails."""
    global _retry
    wait = RETRY_SECONDS
    if _retry is not None and _retry is threading.current_thread():
        # This is that next try, and it failed too. Its timer is used up.
        wait = min(_retry.interval * 2, MOST_RETRY_SECONDS)
    elif _retry is not None and _retry.is_alive():
        return
    _retry = threading.Timer(wait, deliver_pending)
    _retry.daemon = True
    _retry.start()


def deliver_in_background() -> None:
    if configured():
        threading.Thread(target=deliver_pending, daemon=True).start()


# --------------------------------------------------------------------------
# Short notes to the owner, at most one of each kind a day. They hold counts
# and plain facts only: never a message, a sender or anyone's address.
# --------------------------------------------------------------------------

NOTICES = {
    "wrong": ('New "this was wrong" answers: {count}',
              'People said {count} new results were wrong. The latest are listed on the /stats page.'),
    "ai_limit": ("Today's shared AI reviews are used up",
                 "The shared daily AI reviews for {who} are used up. Scans still run, with our own "
                 "checks only, and say so. The /stats page shows today's use."),
    "mail_limit": ("Today's email answers are used up",
                   "People sent more emails to check than we can answer in a day. The rest get no "
                   "answer today, so that sign-in codes still go out. It starts again tomorrow."),
    "ai_failing": ("AI reviews aren't working",
                   "Several AI reviews in a row have failed. Scans still run, with our own checks "
                   "only, and say so. The AI provider may be down, or the account out of credit."),
}
_REPORT_SECONDS = 3600


def notice(kind: str, **facts) -> EmailMessage:
    subject, body = NOTICES[kind]
    sender = os.environ.get("REPORTIT_SMTP_FROM") or os.environ["REPORTIT_SMTP_USER"]
    msg = EmailMessage()
    msg["From"] = f"CatPhish <{sender}>"
    msg["To"] = os.environ.get("REPORTIT_SUPPORT_EMAIL") or sender
    msg["Subject"] = "[CatPhish] " + subject.format(**facts)
    msg["Date"] = format_datetime(datetime.now(timezone.utc))
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(body.format(**facts) + "\n\nYou get at most one of these a day.\n")
    return msg


def send_notice(kind: str, **facts) -> bool:
    """Send one note now, unless today's has gone. True when it was sent."""
    if not configured():
        return False
    reached = False
    try:
        if not db.claim_notice(kind):
            return False
        with smtplib.SMTP_SSL(os.environ.get("REPORTIT_SMTP_HOST") or "smtp.gmail.com",
                              int(os.environ.get("REPORTIT_SMTP_PORT") or 465),
                              timeout=TIMEOUT, context=ssl.create_default_context()) as smtp:
            # From here a second try could send it twice, or lock the mailbox.
            reached = True
            smtp.login(os.environ["REPORTIT_SMTP_USER"], os.environ["REPORTIT_SMTP_PASSWORD"])
            smtp.send_message(notice(kind, **facts))
        return True
    except (OSError, ValueError, smtplib.SMTPException, sqlite3.Error) as exc:
        logger.warning("Note to the owner failed (%s).", type(exc).__name__)
        if not reached:
            try:
                db.release_notice(kind)
            except sqlite3.Error:
                pass    # tomorrow's note still goes
        return False


def tell_owner(kind: str, **facts) -> None:
    """send_notice() without holding up the scan that noticed."""
    if configured():
        threading.Thread(target=send_notice, args=(kind,), kwargs=facts, daemon=True).start()


def report_wrong() -> bool:
    """One email a day with the number of new "this was wrong" answers."""
    count, newest = db.wrong_since_report()
    if not count or not send_notice("wrong", count=count):
        return False
    db.mark_wrong_reported(newest)
    return True


def start_reports() -> threading.Event:
    """Look for something to report every hour, until the event is set."""
    stop = threading.Event()

    def loop():
        while not stop.wait(_REPORT_SECONDS):
            try:
                db.purge_stale()    # on a quiet day nobody signs in to do it
                report_wrong()
            except sqlite3.Error as exc:
                logger.warning("Daily count failed (%s).", type(exc).__name__)

    if configured():
        threading.Thread(target=loop, daemon=True).start()
    return stop


# --------------------------------------------------------------------------
# Sign-in codes and links (see email_signin.py)
#
# Plain text only: no HTML, no images, no tracking. Calm wording, because a
# sign-in email that sounds urgent is exactly what a phishing email looks like.
# The code is in the subject too, so a phone's notification shows it.
# --------------------------------------------------------------------------

SIGNIN_SUBJECT = "Your CatPhish sign-in code: {code}"


def signin_message(to: str, code: str, link: str, minutes: int) -> EmailMessage:
    from email.utils import formatdate, make_msgid

    sender = os.environ.get("REPORTIT_SMTP_FROM") or os.environ["REPORTIT_SMTP_USER"]
    msg = EmailMessage()
    msg["From"] = f"CatPhish <{sender}>"
    msg["To"] = to
    msg["Subject"] = SIGNIN_SUBJECT.format(code=code)
    msg["Date"] = formatdate(usegmt=True)
    msg["Message-ID"] = make_msgid(domain=sender.rpartition("@")[2] or None)
    # Out-of-office and other robots shouldn't answer a sign-in link.
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(
        "Hi,\n\n"
        "Here is the code you asked for to sign in to CatPhish:\n\n"
        f"    {code}\n\n"
        "Type it on the CatPhish sign-in page, in the same browser where you\n"
        "asked for it.\n\n"
        "Or, to sign in on the device you are reading this on, open this link:\n\n"
        f"{link}\n\n"
        f"The code and the link work once, and using one cancels the other.\n"
        f"Both expire in {minutes} minutes.\n\n"
        "CatPhish never asks for this code by phone, text or email, so don't\n"
        "share it. If you didn't ask for this, ignore it.\n\n"
        "CatPhish\n")
    return msg


def send_signin_link(to: str, code: str, link: str, minutes: int) -> str:
    """Send one sign-in code and link now. Returns "sent", "rejected" (the mail server
    refused this message or recipient) or "failed" (it couldn't be reached or
    refused our login, so nothing about this message was tried). Logs only the
    kind of failure: never the address, the code or the link."""
    return _send_now("Sign-in email", lambda: signin_message(to, code, link, minutes))


def _send_now(what: str, write) -> str:
    """Send the email that write() gives. See send_signin_link."""
    if not configured():
        return "failed"
    try:
        with smtplib.SMTP_SSL(os.environ.get("REPORTIT_SMTP_HOST") or "smtp.gmail.com",
                              int(os.environ.get("REPORTIT_SMTP_PORT") or 465),
                              timeout=TIMEOUT,
                              context=ssl.create_default_context()) as smtp:
            smtp.login(os.environ["REPORTIT_SMTP_USER"], os.environ["REPORTIT_SMTP_PASSWORD"])
            smtp.send_message(write())
        return "sent"
    except smtplib.SMTPAuthenticationError:
        logger.error("%s: the mail server refused our login. "
                     "Check REPORTIT_SMTP_PASSWORD.", what)
        return "failed"
    except (smtplib.SMTPServerDisconnected, smtplib.SMTPConnectError) as exc:
        logger.warning("%s failed (%s).", what, type(exc).__name__)
        return "failed"
    # Before OSError: every SMTPException is an OSError too.
    except (ValueError, smtplib.SMTPException) as exc:
        logger.warning("%s refused (%s).", what, type(exc).__name__)
        return "rejected"
    except OSError as exc:  # no connection, timeout, TLS
        logger.warning("%s failed (%s).", what, type(exc).__name__)
        return "failed"


# --------------------------------------------------------------------------
# Answers to emails people send us to check (see mail_in.py, mail_answer.py)
# --------------------------------------------------------------------------

ANSWER_MARK = "X-CatPhish-Answer"
_MESSAGE_ID = re.compile(r"<[!-;=?-~]{1,300}>")


def answer_message(to: str, subject: str, answers: str, text: str, page: str,
                   once: str = "") -> EmailMessage:
    """An answer in the same conversation as the email with the id `answers`.
    `once` is the same for every try at sending it, so it never goes twice."""
    from email.utils import formatdate, make_msgid

    sender = (os.environ.get("REPORTIT_FORWARD_FROM") or os.environ.get("REPORTIT_SMTP_FROM")
              or os.environ["REPORTIT_SMTP_USER"])
    msg = EmailMessage()
    msg["From"] = f"CatPhish <{sender}>"
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = formatdate(usegmt=True)
    msg["Message-ID"] = make_msgid(domain=sender.rpartition("@")[2] or None)
    if _MESSAGE_ID.fullmatch(answers):
        msg["In-Reply-To"] = answers
        msg["References"] = answers
    # Robots shouldn't answer this, and we don't answer it either.
    msg["Auto-Submitted"] = "auto-replied"
    msg["X-Auto-Response-Suppress"] = "All"
    msg[ANSWER_MARK] = "1"
    if once:
        msg["Resend-Idempotency-Key"] = once
    msg.set_content(text)
    msg.add_alternative(page, subtype="html")
    return msg


ANSWER_RETRY_SECONDS = 30


def send_answer(to: str, subject: str, answers: str, text: str, page: str, once: str = "") -> str:
    """Send one answer, with a second try when the mail server can't be
    reached. Returns the same as send_signin_link."""
    message = answer_message(to, subject, answers, text, page, once)
    what = "An answer to a forwarded email"
    went = _send_now(what, lambda: message)
    if went == "failed" and once:
        time.sleep(ANSWER_RETRY_SECONDS)
        went = _send_now(what, lambda: message)
    return went

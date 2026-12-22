"""Emails support tickets to the site owner's support inbox.

The ticket is always saved first (see db.open_ticket), so a mail problem never
loses one: it stays in the owner's /stats queue and is sent on a later try.
Nothing here emails the person who wrote in, and the recipient is never taken
from a request.
"""
from __future__ import annotations

import logging
import os
import smtplib
import ssl
import threading
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import format_datetime

from . import db

logger = logging.getLogger(__name__)
TIMEOUT = 20
RETRY_SECONDS = 600
_sending = threading.Lock()
_retry: threading.Timer | None = None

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
        pending = db.unsent_tickets()
        if not pending:
            return 0
        try:
            with smtplib.SMTP_SSL(os.environ.get("REPORTIT_SMTP_HOST") or "smtp.gmail.com",
                                  int(os.environ.get("REPORTIT_SMTP_PORT") or 465),
                                  timeout=TIMEOUT,
                                  # smtplib skips certificate checks without this.
                                  context=ssl.create_default_context()) as smtp:
                smtp.login(os.environ["REPORTIT_SMTP_USER"], os.environ["REPORTIT_SMTP_PASSWORD"])
                for ticket in pending:
                    try:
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
                    db.mark_ticket_emailed(ticket["id"])
                    sent += 1
        except smtplib.SMTPAuthenticationError:
            # Retrying a bad password only gets the mailbox locked.
            logger.error("Support email sign-in was refused. Check REPORTIT_SMTP_PASSWORD.")
        except (OSError, ValueError, smtplib.SMTPException) as exc:
            logger.warning("Support email failed (%s), will retry.", type(exc).__name__)
            _retry_later()
    return sent


def _retry_later() -> None:
    global _retry
    if _retry is not None and _retry.is_alive():
        return
    _retry = threading.Timer(RETRY_SECONDS, deliver_pending)
    _retry.daemon = True
    _retry.start()


def deliver_in_background() -> None:
    if configured():
        threading.Thread(target=deliver_pending, daemon=True).start()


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
    if not configured():
        return "failed"
    try:
        with smtplib.SMTP_SSL(os.environ.get("REPORTIT_SMTP_HOST") or "smtp.gmail.com",
                              int(os.environ.get("REPORTIT_SMTP_PORT") or 465),
                              timeout=TIMEOUT,
                              context=ssl.create_default_context()) as smtp:
            smtp.login(os.environ["REPORTIT_SMTP_USER"], os.environ["REPORTIT_SMTP_PASSWORD"])
            smtp.send_message(signin_message(to, code, link, minutes))
        return "sent"
    except smtplib.SMTPAuthenticationError:
        logger.error("Sign-in email: the mail server refused our login. "
                     "Check REPORTIT_SMTP_PASSWORD.")
        return "failed"
    except (smtplib.SMTPServerDisconnected, smtplib.SMTPConnectError) as exc:
        logger.warning("Sign-in email failed (%s).", type(exc).__name__)
        return "failed"
    # Before OSError: every SMTPException is an OSError too.
    except (ValueError, smtplib.SMTPException) as exc:
        logger.warning("Sign-in email refused (%s).", type(exc).__name__)
        return "rejected"
    except OSError as exc:  # no connection, timeout, TLS
        logger.warning("Sign-in email failed (%s).", type(exc).__name__)
        return "failed"

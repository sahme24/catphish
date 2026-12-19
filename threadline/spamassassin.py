"""SpamAssassin's opinion of an email.

SpamAssassin is a long-standing open-source mail filter: a few thousand
hand-written rules, each worth some points, about the headers, the words and
the links of an email. It runs on this server as spamd (started by
deploy/start.sh) and is reached through its small client, spamc.

It only runs on the whole email as it arrived, headers and all: forwarded to
our address, an .eml file, a pasted "Show original", or the extension
fetching the original from Gmail. Then every local rule runs, and a spam
score counts in full.

With only part of an email (the extension's sender, subject, start of the
text and links, or a paste without mail headers) it doesn't run. Its header
rules fire on what is missing, which is what made it flag nearly every
ordinary message in the lab, and its word and link rules alone never reached
even 1 point on a scam in our tests (base_models.py has the numbers).

Nothing leaves the server: spamd runs with --local and deploy/spamassassin.cf
turns off DNS block lists, Razor, Pyzor, DCC, Bayes and auto-learning. The copy
it reads has attachments emptied, is held in memory only, and spamd's log goes
nowhere.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from email import message_from_bytes
from email.policy import compat32
from pathlib import Path

from .parser import _find_source

SPAMC = "spamc"
SPAMD_PATH = Path("/tmp/spamd.sock")
TIMEOUT = 5              # seconds; spamd answers in well under one for a normal email
MAX_BYTES = 400_000      # after attachments are emptied
SPAM_AT = 5.0            # SpamAssassin's own default line for spam
# Where it counts for us. From 5 to 7 points it mostly flagged old ordinary
# mail in our tests and caught no scam that 7 didn't (docs/base-models.md).
COUNT_AT = 7.0

# Header names only a whole email has. Mail programs add them in transit, so
# a person typing a message or the extension's short form never has them.
_IN_TRANSIT = ("received", "message-id", "date")
_RULE_LINE = r"^\s*(-?\d+(?:\.\d+)?)\s+([A-Z0-9_]+)\s+(.*)$"


def available() -> bool:
    return shutil.which(SPAMC) is not None and SPAMD_PATH.exists()


def _source(raw: bytes) -> bytes:
    """The email itself, without anything pasted above its headers."""
    return _find_source(raw)[1]


def whole_email(raw: bytes) -> bool:
    """True when the headers show the email as a mail server delivered it."""
    head = _source(raw)[:65_536]
    message = message_from_bytes(head.split(b"\n\n", 1)[0].split(b"\r\n\r\n", 1)[0],
                                 policy=compat32)
    return all(message.get(name) for name in _IN_TRANSIT)


def for_spamassassin(raw: bytes) -> bytes:
    """What SpamAssassin needs: headers and the readable parts. Attachments
    are emptied (their names and types stay), and the result is cut to size."""
    message = message_from_bytes(_source(raw), policy=compat32)
    for part in message.walk():
        if part.is_multipart():
            continue
        disposition = (part.get("Content-Disposition") or "").lower()
        if part.get_content_maintype() != "text" or disposition.startswith("attachment"):
            part.set_payload("")
    data = message.as_bytes()
    return data[:MAX_BYTES]


def _parse(report: str) -> dict:
    """spamc -R prints "score/required", a preview of the message, then a
    table of rule hits under a line of dashes. Only the table is read, so the
    message's own words can never pass for a rule."""
    first, _, rest = report.partition("\n")
    score = float(first.split("/", 1)[0])
    table = re.split(r"(?m)^---- -+.*$", rest, maxsplit=1)
    hits = []
    for line in (table[1] if len(table) == 2 else "").splitlines():
        if found := re.match(_RULE_LINE, line):
            hits.append({"rule": found.group(2), "points": float(found.group(1)),
                         "about": found.group(3).strip()})
    return {"score": score, "hits": hits}


def check(raw: bytes) -> dict | None:
    """{"whole", "score", "hits"} for this email, or None when SpamAssassin
    isn't running here. "score" is None when it didn't run (only part of an
    email) or didn't answer."""
    if not available():
        return None
    whole = whole_email(raw)
    if not whole:
        return {"whole": False, "score": None, "hits": []}
    try:
        done = subprocess.run(
            # -u: a fixed name, so spamc never needs the server's user list.
            [SPAMC, "-U", str(SPAMD_PATH), "-u", "catphish", "-x", "-R", "-t", str(TIMEOUT),
             "-s", str(MAX_BYTES + 1024)],
            input=for_spamassassin(raw), capture_output=True, timeout=TIMEOUT + 1)
        result = _parse(done.stdout.decode("utf-8", "replace"))
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"whole": True, "score": None, "hits": []}
    result["whole"] = True
    return result

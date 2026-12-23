"""The email inside a forwarded one.

People pass a suspicious email to a relative, or to us, and ask if it is real.
The sender is then the person who asks, so checks that compare the sender with
the words have to use the address the email first came from. Mail programs show
it at the top of what they pass on, in the reader's own language.
"""

from __future__ import annotations

import re
from dataclasses import replace

from .parser import ParsedEmail

# How mail programs mark a subject they passed on.
_SUBJECT = re.compile(r"^\s*(?:fwd?|enc|tr|wg|rv|vs|vb|vl|doorst|pd|ynt|i)\s*:\s*", re.I)
_LINE = r"[ \t>*_]{0,8}(?:%s)[ \t*_]{0,4}:[ \t*_]{0,8}([^\n]{0,400})"
_FROM = re.compile("^" + _LINE % "from|de|von|da|van|från|fra|od", re.I | re.M)
_TITLE = re.compile("^" + _LINE % "subject|assunto|objet|betreff|oggetto|asunto|onderwerp|ämne|emne|temat", re.I | re.M)
_OTHER = re.compile("^" + _LINE % (
    "sent|date|to|cc|enviado(?: el| em)?|data|para|envoyé|à|gesendet|datum|an|inviato|a|fecha|verzonden|aan|"
    "skickat|till|sendt|til|wysłano|do"), re.I | re.M)
_ADDRESS = re.compile(r"[<(\[]?\s?(?:mailto:)?([\w.+'-]{1,64}@(?:[\w-]{1,63}\.){1,6}[a-z]{2,24})\s?[>)\]]?", re.I)
# How far down the passed-on part may start: people write a line or two above it.
_NOTE = 1500


def first_sent(email: ParsedEmail) -> ParsedEmail | None:
    """The email somebody passed on, as it was before that, or None if this
    isn't a forward or doesn't show who it came from."""
    parts = note_and_first_sent(email)
    return parts[1] if parts else None


def note_and_first_sent(email: ParsedEmail) -> tuple[ParsedEmail, ParsedEmail] | None:
    """What the person who passed it on wrote above it, and the email itself as
    it was before that. Anyone can type those lines, so the note is still an
    email from its own sender, and nothing proves the other one."""
    marked = _SUBJECT.match(email.subject)
    top = email.body_seen[:_NOTE + 3000]
    start = _FROM.search(top)
    if not start or start.start() > _NOTE:
        return None
    if not marked and not re.search(r"forwarded message|message transféré|mensagem encaminhada|weitergeleitete", top[:start.start()], re.I):
        return None
    # The lines under "From:" that belong to it. A mail program may leave a gap between them.
    after = top[start.end():start.end() + 1500]
    title = _TITLE.search(after)
    if not title or not _OTHER.search(after[:title.start()]):
        return None
    address = _ADDRESS.search(start.group(1))
    name = start.group(1)[:address.start()] if address else start.group(1)
    end = start.end() + title.end()
    rest = email.body_seen[end:]
    # Gmail puts "To:" under the subject.
    if to := re.match(r"\s{0,4}[ \t>*]{0,8}(?:to|para|à|an|a)[ \t*]{0,4}:[^\n]{0,400}\n", rest, re.I):
        rest = rest[to.end():]
    subject = title.group(1).strip(" \t*_")
    # The subject of a forward is the other person's, unless it was changed.
    own_subject = "" if subject and subject in email.subject else email.subject
    note = replace(email, subject=own_subject, body_seen=top[:start.start()])
    return note, replace(
        email, from_display=name.strip(" \t\"'*<>_"), from_addr=address.group(1).lower() if address else "",
        reply_to="", return_path="", to_addr="", subject=subject, body_seen=rest,
        spf="unknown", dkim="unknown", dmarc="unknown", proven_domains=(), forwarded=False, auth_earlier_pass=False)

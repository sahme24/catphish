"""The email behind the "Check this email" button in Outlook (outlook-addin/),
when Outlook gives the pane its pieces and not the email itself.

The pane sends the pieces as Outlook gave them: the block of headers, the page
(HTML) and the words. The email is put together again here, and the parser that
reads every other email also decides what is a header in that block. Nothing is
cut here either: that parser decides how much is read. So a scam can't be one
email here and another one on the website.
"""

from __future__ import annotations

import json
import re
from email.header import Header
from hashlib import sha256

from .parser import _TOP_RE, _WORDS_KEPT, _find_source, _person, parse_email, read_message
from .scanner import scan

# How the parts of the email were packed. We pack them again.
_PACKING = ("mime-version", "content-type", "content-transfer-encoding", "content-disposition")
_MAX_NAME = 512     # letters of a name or a subject that we write into a header


def put_together(body: bytes) -> bytes | None:
    """The email in what the pane sent, or None when there is nothing to read in it."""
    try:
        given = json.loads(body)
        text, page, headers, name, address, subject = (       # half an emoji can't be written
            str(given.get(key) or "").encode("utf-8", "replace").decode() for key in ("text", "html", "headers", "name", "address", "subject"))
    except (ValueError, AttributeError, RecursionError):
        return None
    if not (text + page).strip():
        return None
    lines = _headers(headers)
    has = {line.partition(b":")[0].lower() for line in lines}
    if b"from" not in has and (sender := _sender(name, address)):
        lines.append(b"From: " + sender)
    if b"subject" not in has and (about := _coded(_one_line(subject)[:_MAX_NAME])):
        lines.append(b"Subject: " + about)
    parts = [(kind, part) for kind, part in ((b"text/plain", text), (b"text/html", page)) if part.strip()]
    usual = _written(lines, parts)
    # The parser reads the parts in their order, up to a limit. Outlook doesn't say which came first
    # in the email. When that changes what is read, the answer is the more serious of the two. (A
    # letter counts as read three times at most, so a shorter email never comes near the limit.)
    if len(parts) == 2 and 3 * (len(text) + len(page)) > _WORDS_KEPT and (email := parse_email(usual)).cut:
        other = _written(lines, parts[::-1])
        again = parse_email(other)
        if (email.body_text, email.pages) != (again.body_text, again.pages):
            return max(usual, other, key=_seriousness)
    return usual


def _written(lines: list[bytes], parts: list[tuple[bytes, str]]) -> bytes:
    line = b"catphish-" + sha256("".join(part for _, part in parts).encode()).hexdigest()[:16].encode()     # in no email's words
    lines = [*lines, b"MIME-Version: 1.0", b'Content-Type: multipart/alternative; boundary="%s"' % line, b""]
    for kind, part in parts:
        lines += [b"--" + line, b"Content-Type: " + kind + b"; charset=UTF-8", b"Content-Transfer-Encoding: 8bit", b"", part.encode()]
    return b"\r\n".join([*lines, b"--" + line + b"--", b""])


def _seriousness(raw: bytes) -> tuple:
    case = scan(raw, offline=True)
    return case.score, len(case.urls)


def _headers(block: str) -> list[bytes]:
    """The headers our parser finds in the email they came from, each as it was written. The
    lines among them that it doesn't take for headers count as words, so they stay too."""
    source = _find_source(block.encode())[1]
    message = read_message(source[:_TOP_RE.match(source).end()])
    found = [f"{name}: {value}" for name, value in message.raw_items() if name.lower() not in _PACKING]
    found += [line.rstrip("\r\n") for line in message.policy.words]
    return [line.encode("ascii", "surrogateescape") for line in found]


def _one_line(text: str) -> str:
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+", " ", text).strip()


def _coded(text: str) -> bytes:
    """Text for a header. Anything but plain letters and signs is written in code, so a name or a
    subject can't add a header of its own."""
    if text.isascii() and "=?" not in text:
        return text.encode()
    return Header(text, "utf-8").encode(linesep="\r\n").encode()


def _sender(name: str, address: str) -> bytes:
    """Who sent it, for From. The parser must read the address that Outlook gave, or none: it
    never comes from the name, whatever is in there."""
    address = re.sub(r"[\s<>]+", "", (address.splitlines() or [""])[0])
    given = _address(b"<%s>" % address.encode())
    if not given:       # such as /O=EXCHANGELABS/CN=..., for someone in the same company
        address = ""
    # In quotes, or in code, nothing in a name can pass for the address.
    name = _one_line(name.replace('"', "").replace("\\", ""))[:_MAX_NAME]
    for shown in (name, name.replace("@", " at "), ""):
        shown = b"" if shown in ("", address) else b'"%s"' % shown.encode() if _coded(shown) == shown.encode() else _coded(shown)
        sender = b" ".join(filter(None, (shown, address and b"<%s>" % address.encode())))
        if _address(sender) == given:
            break
    return sender


def _address(sender: bytes) -> str:
    return _person(read_message(b"From: " + sender + b"\r\n\r\n"), "from")[1]

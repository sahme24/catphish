"""The email behind the "Check this email" button in Outlook (outlook-addin/),
when Outlook gives the pane its pieces and not the email itself.

The pane sends the pieces as Outlook gave them: the block of headers, the page
(HTML) and the words. The email is put together again here, and the parser that
reads every other email also decides what is a header in that block. So a scam
can't be one email here and another one on the website.
"""

from __future__ import annotations

import json
import re
from base64 import encodebytes
from email.header import Header

from .parser import _TOP_RE, _WORDS_KEPT, _find_source, read_message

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
    lines += [b"MIME-Version: 1.0", b'Content-Type: multipart/alternative; boundary="catphish-words"', b""]
    # The page is what shows, and the words are the same ones once more. An email is only read up to
    # a limit, and each letter may count three times, so long words must leave the page its room.
    if page.strip():
        text = text[:max(0, _WORDS_KEPT - len(page)) // 3]
    for kind, part in ((b"text/plain", text), (b"text/html", page)):
        if part.strip():
            lines += [b"--catphish-words", b"Content-Type: " + kind + b"; charset=UTF-8", b"Content-Transfer-Encoding: base64", b"",
                      encodebytes(part.encode()).replace(b"\n", b"\r\n").removesuffix(b"\r\n")]
    return b"\r\n".join([*lines, b"--catphish-words--", b""])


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
    address = re.sub(r"[\s<>]+", "", _one_line(address))
    # In quotes, or in code, nothing in a name can pass for the address.
    name = _one_line(name.replace('"', "").replace("\\", ""))[:_MAX_NAME]
    shown = b"" if name in ("", address) else b'"%s"' % name.encode() if _coded(name) == name.encode() else _coded(name)
    return b" ".join(filter(None, (shown, address and b"<%s>" % address.encode())))

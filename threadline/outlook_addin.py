"""The email behind the "Check this email" button in Outlook (outlook-addin/),
when Outlook gives the pane its pieces and not the email itself.

The pane sends the pieces as Outlook gave them: the block of headers, and the page
(HTML) or, when there is none, the words. An email in Outlook has one body, and the
page holds all of it. The email is put together again here, for the parser that
reads every other email. That parser also decides what is a header in the block and
how much is read, so a scam can't be one email here and another one on the website.
"""

from __future__ import annotations

import json
import re
from email.header import Header
from hashlib import sha256

from .parser import _find_source, _person, read_message

_MAX_NAME = 512     # letters of a name or a subject that we write into a header
# The lines that Python takes for the headers of an email. Any other line ends them.
_HEADERS_RE = re.compile(rb"(?:(?:[!-9;-~]*+[ \t]*+:|[ \t]|From )[^\r\n]*+(?:\r\n?|\n|\Z))*+")
# A line of the words that could pass for the start of another part of the email. Then its first
# letter is written in code (quoted-printable), and "=" where it would be read as code. Other
# words stay as they are, because how much of an email is read depends on its length.
_PART_LINE_RE = re.compile(rb"(?:^|(?<=\r))content-", re.M | re.I)
_CODE_RE = re.compile(_PART_LINE_RE.pattern.replace(b"content-", b"c(?=ontent-)") + rb"|(?:=(?=[0-9a-f]{2}|=|[ \t]*+(?:[\r\n]|\Z)))++", re.M | re.I)
# A line that some versions of Outlook write above the headers. It isn't in the email.
_OUTLOOKS_OWN_RE = re.compile(rb"\s*Microsoft Mail Internet Headers Version [\d.]+[ \t]*\r?\n")
_TYPE_RE = re.compile(rb"(?:^|(?<=\r))content-type[ \t]*+:", re.M | re.I)
_NAME_RE = re.compile(rb"(?:^|(?<=\r))([!-9;-~]++)[ \t]*+:", re.M)


def has_words(body: bytes) -> bool:
    """Whether there is an email to read in what the pane sent."""
    given = _given(body)
    return bool(given and (given["html"] + given["text"]).strip())


def put_together(body: bytes) -> bytes | None:
    """The email in what the pane sent, or None when there is nothing to read in it."""
    given = _given(body)
    if not given or not (given["html"] + given["text"]).strip():
        return None
    kind, words = (b"text/html", given["html"]) if given["html"].strip() else (b"text/plain", given["text"])
    top, rest = _headers(given["headers"].encode())
    kind, coding, words = _body(kind + b"; charset=UTF-8", words.encode(), top, rest)
    packing = {b"content-type": b"Content-Type: " + kind,
               b"content-transfer-encoding": b"Content-Transfer-Encoding: " + coding,
               b"content-disposition": b"Content-Disposition: inline"}
    has = {name.lower() for name in _NAME_RE.findall(top)}
    told = has | {name.lower() for name in _NAME_RE.findall(rest)}
    lines = []
    if b"from" not in told and (sender := _sender(given["name"], given["address"])):
        lines.append(b"From: " + sender)
    if b"subject" not in told and (about := _coded(_one_line(given["subject"])[:_MAX_NAME])):
        lines.append(b"Subject: " + about)
    if b"mime-version" not in has:
        lines.append(b"MIME-Version: 1.0")
    lines += [packing[name] for name in (b"content-type", b"content-transfer-encoding") if name not in has]

    def packed(found):
        """What says how the email was packed stays where it stands, under another name and with the
        lines that belong to it. What holds now goes in its place."""
        name = found[1].lower()
        if name not in packing:
            return found[0]
        now = b"" if name in done else packing[name] + b"\r\n"
        done.add(name)
        return now + b"X-" + found[0]

    done = set()
    return _NAME_RE.sub(packed, top) + b"".join(line + b"\r\n" for line in lines) + (rest or b"\r\n") + words


def _given(body: bytes) -> dict[str, str] | None:
    try:
        given = json.loads(body)
        return {key: str(given.get(key) or "").encode("utf-8", "replace").decode()       # half an emoji can't be written
                for key in ("headers", "name", "address", "subject", "html", "text")}
    except (ValueError, AttributeError, RecursionError):
        return None


def _headers(block: bytes) -> tuple[bytes, bytes]:
    """The headers our parser finds in the email they came from, as they were written and in
    their own order, with the lines around them that it takes for words. And the rest: a line that
    can't be a header ends them, and it and all that follows are the first words of the email."""
    if own := _OUTLOOKS_OWN_RE.match(block):
        block = block[own.end():]
    source = _find_source(block)[1]
    end = _HEADERS_RE.match(source).end()
    if not end:         # no headers at all
        return b"", b"\r\n" + block + b"\r\n\r\n" if block.strip() else b""
    top, rest = block[:-len(source)] + source[:end], source[end:]
    if not top.endswith((b"\r", b"\n")):
        top += b"\r\n"
    return top, rest + b"\r\n\r\n" if rest.strip() else b""


def _body(kind: bytes, words: bytes, top: bytes, rest: bytes) -> tuple[bytes, bytes, bytes]:
    """The words the way they stand in an email: its kind, how it is coded, and what follows the
    headers. After a rest they get the place they had in the email they came from."""
    coding = b"8bit"
    if _PART_LINE_RE.search(words):
        words, coding = _CODE_RE.sub(lambda found: b"=%02X" % found[0][0] * len(found[0]), words), b"quoted-printable"
    if not rest:
        return kind, coding, words
    first, later = _type(top), _type(rest)
    page = kind.startswith(b"text/html")
    if not (first + later).count("multipart/") and (not page or "text/html" in (first, later)):
        return kind if first == "text/html" else b"text/plain; charset=UTF-8", coding, words
    line = b"catphish-" + sha256(top + rest + words).hexdigest()[:16].encode()      # in no email's words
    words = (b"--%s\r\nContent-Type: %s\r\nContent-Transfer-Encoding: %s\r\n\r\n%s\r\n--%s--\r\n" % (line, kind, coding, words, line))
    return b"multipart/mixed; boundary=" + line if first.startswith("multipart/") else b"text/plain; charset=UTF-8", b"8bit", words


def _type(lines: bytes) -> str:
    """What these lines say an email holds."""
    said = _TYPE_RE.search(lines)
    return read_message(_HEADERS_RE.match(lines, said.start())[0]).get_content_type() if said else ""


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

"""The email behind the "Check this email" button in Outlook (outlook-addin/),
when Outlook gives the pane its pieces and not the email itself.

The pane sends the pieces as Outlook gave them: the block of headers, and the page
(HTML) or, when there is none, the words. An email in Outlook has one body, and the
page holds all of it. The email is put together again here, for the parser that
reads every other email. That parser also decides what is a header in the block and
how much is read, so a scam can't be one email here and another one on the website.
For the same reason the headers stay as they are, and the words are written the way
those headers say: in their letters, their coding and their boundary.
"""

from __future__ import annotations

import base64
import json
import re
from binascii import b2a_qp
from email.header import Header
from email.message import EmailMessage

from .parser import _PAGES, _coding, _find_source, _letters, _person, read_message

_MAX_NAME = 512     # letters of a name or a subject that we write into a header
# The line around the words when the headers don't name one. A broken email can have its letters
# read as base64, and nobody can know the ones the sender used. These change an answer the least.
_OUR_BOUNDARY = "notes"
# The lines that Python takes for the headers of an email. Any other line ends them.
_HEADERS_RE = re.compile(rb"(?:(?:[!-9;-~]*+[ \t]*+:|[ \t]|From )[^\r\n]*+(?:\r\n?|\n|\Z))*+")
# A line that could pass for the start of another part of the email. The parser takes the white
# space off the start of the words before it looks there.
_PART_LINE_RE = re.compile(r"(?:\A|(?<=[\r\n]))content-[\w-]*+[ \t]*+:", re.I)
# The same, but not one that only says "text/plain" or "text/html": that makes no file of the words below it.
_FILE_LINE_RE = re.compile(
    r"(?:\A|(?<=[\r\n]))(?!content-type:[ \t]*+text/(?:plain|html)[ \t]*+(?:\Z|(?:\r\n?+|\n)(?![ \t])))content-[\w-]*+[ \t]*+:", re.I)
# A line that some versions of Outlook write above the headers. It isn't in the email.
_OUTLOOKS_OWN_RE = re.compile(rb"\s*Microsoft Mail Internet Headers Version [\d.]+[ \t]*\r?\n")
# What says how an email was packed, with the lines that belong to it. And the same for one made of parts.
_PACKING_RE = re.compile(rb"(?:^|(?<=\r))content-(type|transfer-encoding|disposition)[ \t]*+:[^\r\n]*+(?:(?:\r\n?|\n)[ \t][^\r\n]*+)*+", re.M | re.I)
_PARTS_RE = re.compile(rb"(?:^|(?<=\r))content-type[ \t]*+:[\W_]*+multipart\b[^\r\n]*+(?:(?:\r\n?|\n)[ \t][^\r\n]*+)*+", re.M | re.I)
# A last line of the headers that Python gives to the words.
_LAST_LINE_RE = re.compile(rb"(?:^|(?<=\r))From [^\r\n]*+[\r\n]*+\Z", re.M)
_NAME_RE = re.compile(rb"(?:^|(?<=\r))([!-9;-~]++)[ \t]*+:", re.M)


def has_words(body: bytes) -> bool:
    """Whether there is an email to read in what the pane sent."""
    given = _given(body)
    return bool(given and (given["html"] + given["text"]).strip())


def put_together(body: bytes) -> bytes:
    """The email in what the pane sent, or nothing when there is nothing to read in it."""
    given = _given(body)
    if not given or not (given["html"] + given["text"]).strip():
        return b""
    page = bool(given["html"].strip())
    words = given["html"] if page else given["text"]
    above, top, rest = _headers(given["headers"].encode())
    told = {name.lower() for name in _NAME_RE.findall(above + top + rest)}
    lines = []
    if b"from" not in told and (sender := _sender(given["name"], given["address"])):
        lines.append(b"From: " + sender)
    if b"subject" not in told and (about := _coded(_one_line(given["subject"])[:_MAX_NAME])):
        lines.append(b"Subject: " + about)
    if not top:
        lines.append(b"MIME-Version: 1.0")

    firsts = {found[1].lower(): found[0] for found in reversed(list(_PACKING_RE.finditer(top)))}       # the first line of a name counts
    said = read_message(b"\r\n".join(firsts.values()) + b"\r\n\r\n")
    kind, coding = b"text/html" if page else b"text/plain", said.get("Content-Transfer-Encoding", "")
    parts = said if said.get_content_maintype() == "multipart" else (
        read_message(named[0] + b"\r\n\r\n") if (named := _PARTS_RE.search(rest)) else None)
    reads_page = said.get_content_type() in _PAGES
    # When nothing says how the words were written, they may have been in code. When there are headers
    # and they say nothing about it, the email had the words as they are.
    safe = _safe_coding(words, readable=bool(top)) if not (rest or coding or "Content-Type" in said) else "8bit"
    now = []        # what we say about the words ourselves, in place of what the headers say
    if parts:
        # Each part says how its own words are written, and Outlook doesn't give that. In a part of its own,
        # a line that makes no file of them can still turn plain words into a page, and many senders write
        # a part in base64. Below a broken line, the parser can read them as written, with the lines above.
        words = _as_part(kind, words, parts, coding, readable=coding == "quoted-printable" or bool(rest))
    elif (reads_page != page and not (page and (above.strip() or rest))     # among other words, a page is only words too
          and not (rest and coding == "base64")     # and these words are read in code with the lines above them, as what the headers say
          or not (top or rest) or safe != "8bit" or (written := _in_letters(words, said, coding)) is None):
        now = [b"Content-Type: " + kind + b"; charset=UTF-8", b"Content-Disposition: inline"]
        if not coding:
            coding = safe
            now.append(b"Content-Transfer-Encoding: " + coding.encode())
        words = _in_code(words.encode(), coding)
    else:
        words = _in_code(written, coding)
    if now and (first := _PACKING_RE.search(top)):      # ours goes above theirs, to be the first
        top = top[:first.start()] + b"\r\n".join([*now, top[first.start():]])
    else:
        lines += now
    end = last.start() if (last := _LAST_LINE_RE.search(top)) else len(top)
    return b"".join([above, top[:end], *(line + b"\r\n" for line in lines), top[end:], rest or b"\r\n", words])


def _in_letters(words: str, said: EmailMessage, coding: str) -> bytes | None:
    """The words in the letters that these headers name, or None when they can't be written in them."""
    name = str(said.get_content_charset() or "us-ascii").strip().lower()
    for letters in ("utf-8", _coding(name)):        # the first is how the parser reads a name it doesn't know
        try:
            written = words.encode(letters or "utf-8")
        except (LookupError, ValueError):
            continue
        if _letters(written, name) == words and (coding == "base64" or b"\0" not in written or "\0" in words):
            return written
    return None


def _in_code(words: bytes, coding: str) -> bytes:
    if coding == "quoted-printable":
        # It knows \r\n or \n, not both. A lone \r stays: as another line end it would move the places
        # where long lines are cut, and the parser reads some words with those cuts in them.
        return b2a_qp(re.sub(rb"\r?\n", b"\r\n", words) if b"\r\n" in words else words)
    return base64.encodebytes(words) if coding == "base64" else words


def _safe_coding(words: str, boundary: str = "", readable: bool = False) -> str:
    """How to write words when no header says it: as they are, unless a line of them could pass
    for a part of the email. `readable`: the email had them as they are or in quoted-printable. The
    parser read the words below a line that makes no file of them as another part there too, so that
    line may stay. In base64 it read nothing there, and a page read in plain words finds other things."""
    lines = _FILE_LINE_RE if readable else _PART_LINE_RE
    return "base64" if lines.search(words.lstrip()) or boundary and f"--{boundary}" in words else "8bit"


def _as_part(kind: bytes, words: str, parts: EmailMessage, said: str, readable: bool) -> bytes:
    """The words as the one part of an email whose headers say that it is made of parts."""
    boundary = (parts.get_boundary("").splitlines() or [""])[0].rstrip() or _OUR_BOUNDARY
    coding = _safe_coding(words, boundary, readable)
    if coding == "8bit":        # named only when the headers name one: a broken email can have this line read as words
        coding = said if said in ("base64", "quoted-printable", "8bit", "7bit") else ""
    line = b"--" + boundary.encode("utf-8", "surrogateescape")
    return b"\r\n".join([line, b"Content-Type: " + kind + b"; charset=UTF-8", *[b"Content-Transfer-Encoding: " + coding.encode()] * bool(coding),
                         b"", _in_code(words.encode(), coding), line + b"--", b""])


def _given(body: bytes) -> dict[str, str] | None:
    try:
        given = json.loads(body)
        return {key: value.encode("utf-8", "replace").decode() if isinstance(value := given.get(key), str) else ""   # half an emoji can't be written
                for key in ("headers", "name", "address", "subject", "html", "text")}
    except (ValueError, AttributeError, RecursionError):
        return None


def _headers(block: bytes) -> tuple[bytes, bytes, bytes]:
    """The words above the headers, the headers, and the rest, all as they were written. Our parser
    decides where the headers start, in the email they came from too. A line that can't be a header
    ends them, and it and all that follows are the first words of the email."""
    if own := _OUTLOOKS_OWN_RE.match(block):
        block = block[own.end():]
    source = _find_source(block)[1]
    end = _HEADERS_RE.match(source).end()
    if not end:         # no headers at all
        return b"", b"", b"\r\n" + _ended(block) + b"\r\n" if block.strip() else b""
    rest = source[end:]
    return block[:-len(source)], _ended(source[:end]), _ended(rest) + b"\r\n" if rest.strip() else b""


def _ended(lines: bytes) -> bytes:
    return lines if lines.endswith((b"\r", b"\n")) else lines + b"\r\n"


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

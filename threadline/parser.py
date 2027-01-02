"""Raw email parsing: headers, auth results, sender IP, body, attachments."""

from __future__ import annotations

import base64
import codecs
import encodings
import encodings.aliases
import functools
import hashlib
import ipaddress
import json
import pkgutil
import re
import unicodedata
import secrets
import sys
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from email.feedparser import FeedParser
from email.parser import BytesHeaderParser
from email.message import EmailMessage
from email.policy import EmailPolicy, compat32
from urllib.parse import unquote_to_bytes

import idna

from . import htmltext
from .attachments import riskiest
from .models import tidy
from .names_in import LinksIn


# Every part takes time, and every line is compared with each part it stands in.
# The deepest of 17,000 real emails has 5 levels.
_MAX_PARTS = 10_000
_MAX_DEEP = 50
_MAX_COMPARED = 10_000_000
_MAX_REOPENED = 5
# Letters read a second time in a whole email: parts found inside text, and words that read
# another way too. Of 17,000 real emails, 32 have such parts, and one of those has more than
# 231,000 letters in them.
_MAX_READ_AGAIN = 300_000
# The most words an email we take can hold: more means some were read twice.
_MAX_READ = 1_500_000
# Reading headers, and comparing lines with the parts they stand in, takes time too. Past what
# real emails need (_WORK_FREE), it leaves less room for the words: twice the headers' length
# counts as letters read, at least _PART_READ for each part (a tiny part takes as long as about
# 30 letters of a page full of tags), and one for every _COMPARED_READ lines compared. The words
# always keep _WORDS_KEPT of room, so padded headers can't hide them.
_PART_READ = 200
_COMPARED_READ = 10
_WORK_FREE = 100_000
_WORDS_KEPT = 500_000
# Each part of an email takes at least this much room, besides its text.
_PART_ROOM = 450
# Lines Python leaves out among the headers, kept to be read.
_MAX_LEFT_OUT = 10_000
# Longer headers are cut, but not the ones that say who sent it or how to read it.
_MAX_HEADER = 10_000
_MAX_BOUNDARY = 1000
# Pieces of values of details, such as a file's name, read in a whole email. Real emails give
# one or two values in a part, in one piece. Past this only the first and the last value of a
# detail are read: mail programs show one of those.
_MAX_SAID = 5000
# Pieces of one value (name*0=, name*1=...). A file's name needs a few.
_MAX_PIECES = 100

# A word that says which letter coding it's in: =?coding?b?text?=
_CODED_RE = re.compile(r"=\?([^?]*)\?([bq])\?([^?]*)\?=", re.I)
# What's in quotes, where \" is only a letter.
_QUOTED = r'"(?:[^"\\]++|\\.)*+'
# A note in round brackets can stand anywhere in a header, but not in quotes.
_NOTE_RE = re.compile(rf'{_QUOTED}"|\\["\\()]|\(')
_IN_NOTE_RE = re.compile(r"\\.|[()]")
# What a part is, such as text/html.
_KIND_RE = re.compile(r"[\W_]*+([\w!#$&^.+-]++)(?:\s*+/[\W_]*+([\w!#$&^.+-]++))?")
# A whole email. Mail programs show the other messages, such as a delivery report, as
# they were sent. Python would take their lines for headers.
_MESSAGES = ("rfc822", "global", "news", "partial")
# The details after it: the ones we don't use, or one that we do. Each goes up to
# the next semicolon that isn't in quotes.
_NAME = r"\s*+(boundary|charset|delsp|filename|name)\s*+(?:\*\s*+(\d++)\s*+)?+(\*?+)\s*+="
_TEXT = rf'(?:[^;"\\]++|\\["\\]?+|{_QUOTED}"?)*+'
_DETAIL_RE = re.compile(rf"(?:;(?!{_NAME}){_TEXT})++|;{_NAME}({_TEXT})", re.I)
_OPEN_QUOTE_RE = re.compile(rf'(?:[^"\\]++|\\["\\]?+|{_QUOTED}")*+"')
# How much of a detail counts: what's in quotes, or one word. Boundaries such as
# ----=_Part_1 are often sent without the quotes they need. Some mail programs
# show the whole of a file's name, also when there's more to it.
_VALUE_RE = re.compile(rf'\s*+({_QUOTED}|[^\s"(),/:;<=>?@[\\\]]*)')
_BOUNDARY_RE = re.compile(rf'\s*+({_QUOTED}|[^\s"]*)')
_WHOLE_RE = re.compile(r"\s*+(.*)", re.S)


# The names Python could know a letter coding by.
_ALIASES = encodings.aliases.aliases
_CODING_FILES = frozenset(m.name for m in pkgutil.iter_modules(encodings.__path__)) | frozenset(_ALIASES.values())
# The first two are for web addresses, and Python needs minutes for a long text in them.
# The other two are Python's own way to write letters in code: no mail program knows them.
_NOT_FOR_MAIL = {"punycode", "idna", "unicode-escape", "raw-unicode-escape"}


def _coding(coding: str) -> str | None:
    """Python's name for a letter coding that a message can be read in, or None."""
    name = "_".join(re.findall(r"[0-9A-Za-z.]+", coding)).lower()     # as Python reads one
    # Looking up a name Python doesn't know takes long, and Python 3.12 keeps each one for good.
    if name in _ALIASES or name.replace(".", "_") in _ALIASES or name in _CODING_FILES:
        return _python_coding(name)
    return None


@functools.lru_cache(maxsize=1024)
def _python_coding(name: str) -> str | None:
    try:
        name = codecs.lookup(name).name
        b"a".decode(name, "replace")      # not one that turns bytes into other bytes, such as base64
    except Exception:
        return None
    return None if name in _NOT_FOR_MAIL else name


def _letters(data: bytes, coding: str) -> str:
    """The text in these bytes. Mail programs show a message whose letter
    coding is missing or made up, so it has to be read here too, not skipped."""
    if coding not in ("us-ascii", "ascii") and (name := _coding(coding)):
        try:
            return data.decode(name, "replace")
        except Exception:       # a coding that can't be used here
            pass
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


# Plain letters, as most of a web page is written.
_PLAIN_LETTERS = b'<a href="http://x.example/a?b=c&d">Go @ x_y-1, 2.</a>\n'


# Codings that turn the letters after a sign such as "~{" (HZ) or "+" (UTF-7) into other ones, and
# UTF-32, which reads four bytes as one letter. Browsers don't know them.
_SWITCHING = {"hz", "iso2022_kr", "iso2022_jp_1", "iso2022_jp_2", "iso2022_jp_2004", "iso2022_jp_3", "iso2022_jp_ext",
              "utf-7", "utf-32", "utf-32-le", "utf-32-be"}


def _changes_letters(coding: str) -> bool:
    """Whether a coding reads plain letters as other ones, one for each byte, as EBCDIC does, or
    after a sign. Browsers and many mail programs don't know such a coding, and show the bytes
    as they are."""
    return bool(name := _coding(coding)) and _changes_these(name)


@functools.lru_cache(maxsize=1024)
def _changes_these(name: str) -> bool:
    if name in _SWITCHING:
        return True
    letters = _PLAIN_LETTERS.decode(name, "replace")
    return len(letters) == len(_PLAIN_LETTERS) and letters != _PLAIN_LETTERS.decode()


def _one_ending(text: str) -> str:
    """The same text, where every line ends the same way."""
    return re.sub(r"\r\n?", "\n", text)


def _as_written(text: str) -> str:
    """Python keeps letters outside plain English as single bytes."""
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


@functools.cache
def _odd_letters() -> re.Pattern:
    """Letters no one types: control signs, ones with no meaning yet, private and invisible ones,
    and broken ones. Plain letters read two bytes at a time, as UTF-16 does, are full of them, and
    so is UTF-16 read the plain way. The marks that say which way words run are usual: programs
    put them in Arabic and Hebrew, and around numbers."""
    usual = {*"\t\n\r\x0c\u00ad\u061c\u2060\ufeff",
             *map(chr, (*range(0x200b, 0x2010), *range(0x202a, 0x202f), *range(0x2066, 0x206a)))}
    spans: list[list[int]] = []
    for n in range(0x10000):
        if chr(n) not in usual and unicodedata.category(chr(n)) in ("Cc", "Cf", "Cn", "Co", "Cs"):
            if spans and spans[-1][1] == n - 1:
                spans[-1][1] = n
            else:
                spans.append([n, n])
    return re.compile("[" + "".join(f"\\u{a:04x}-\\u{b:04x}" for a, b in spans) + "\\ufffd]")


def _few_odd(text: str) -> bool:
    """Whether at most one letter in a hundred is one no one types."""
    return _odd_letters().subn("", text)[1] <= len(text) // 100


def _broken(text: str) -> bool:
    """Whether more than one letter in a hundred is one no one types, and three at least: a program
    can put in one or two."""
    return _odd_letters().subn("", text)[1] > max(2, len(text) // 100)


def _readable(header: str) -> str:
    """A header the way mail programs show it, with its coded words in letters."""
    def word(match):
        coding, way, text = match.groups()
        try:
            data = (base64.b64decode(text + "===") if way in "bB"
                    else re.sub(rb"=([\da-f]{2})", lambda code: bytes.fromhex(code[1].decode()),
                                text.replace("_", " ").encode("utf-8", "replace"), flags=re.I))
        except ValueError:
            return text
        return _letters(data, coding.split("*")[0].lower())

    header = _CODED_RE.sub(word, re.sub(r"\?=\s+=\?", "?==?", header))
    return re.sub(r"[\r\n]+", " ", tidy(header))


def _without_notes(text: str, fill: str = "") -> str:
    """A header without its notes in round brackets, which can hold other ones."""
    notes, opened, at = [], [], 0
    while mark := (_IN_NOTE_RE if opened else _NOTE_RE).search(text, at):
        at = mark.end()
        if mark[0] == "(":
            opened.append(mark.start())
        elif mark[0] == ")":
            start = opened.pop()
            while notes and notes[-1][0] > start:
                notes.pop()
            notes.append((start, at))
    kept, at = [], 0
    for start, end in notes:
        kept += text[at:start], fill * (end - start)
        at = end
    return "".join(kept) + text[at:]


def _details(header: str, wanted: str) -> list[tuple]:
    """What a header says for a name, such as "boundary", in pieces: a long one is
    sent as name*0*=coding'language'text; name*1=more. Python's own way takes far
    longer the more there is in it."""
    whole, numbered = [], []
    if wanted not in header.lower():
        return []
    # Some leave out the first semicolon.
    header = ";" + re.sub(r"^\s*+([^\s;=]++)\s++(?!=)", r"\1;", header)
    for detail in _DETAIL_RE.finditer(header):
        name, number, coded, value = detail.groups()[-4:]
        # An empty one says nothing: mail programs read the others.
        if name and name.lower() == wanted and value.strip(' \t"'):
            if number:
                number = number.lstrip("0") or "0"
                numbered.append(((len(number), number), (coded, value)))
            elif not (coded and value.count("'") > 1 and not value.split("'", 2)[2].strip(' \t"')):
                whole.append(((coded, value),))
    if not (whole or numbered) and _OPEN_QUOTE_RE.match(header):
        return _details(header[1:].replace('"', ""), wanted)      # a quote that never ends hides what follows
    said = list(dict.fromkeys(whole))       # mail programs don't agree on which one counts
    if numbered:
        # Mail programs don't agree on a piece that's given twice, or out of order.
        first, last = {}, {}
        for number, piece in numbered:
            first.setdefault(number, piece)
            last[number] = piece
        said += dict.fromkeys((tuple(piece for _, piece in sorted(first.items())),
                               tuple(piece for _, piece in sorted(last.items())),
                               tuple(piece for _, piece in numbered)))
    return said


def _reading(pieces: tuple, rule: re.Pattern) -> str:
    """What these pieces of a detail say."""
    coding, data = "", []
    for coded, value in pieces:
        value = rule.match(value)[1]
        if '"' in value:
            value = re.sub(r'\\(.)|"', r"\1", value)
        if coded and not data and value.count("'") > 1:
            coding, _, value = value.split("'", 2)
        data.append(unquote_to_bytes(value) if coded else value.encode())
    return _letters(b"".join(data), coding.lower())


class _TooMany(Exception):
    """Python stops reading here."""


class _NoNotes(list):
    """Python keeps a note of every broken line in a part, and 750,000 of them take 300 MB.
    Nothing here reads them."""

    def append(self, item):
        pass


class _Part(EmailMessage):
    """An email, or one part of it. Python makes every part with this class and
    asks it what kind it is, so no part can get past the limits."""

    def __init__(self, policy):
        super().__init__(policy)
        self.deep, self.kind, self.details = policy.deep, "", {}
        self.written = ""       # the text before any decoding
        self.defects = _NoNotes()
        policy.parts.append(self)
        if len(policy.parts) > _MAX_PARTS:
            raise _TooMany

    def attach(self, part):
        super().attach(part)
        part.deep = self.deep + 1

    def set_payload(self, payload, charset=None):
        self.written = payload if isinstance(payload, str) else ""
        if self.written and self.get("Content-Transfer-Encoding") == "quoted-printable":
            # A "=" at the end of a line means it goes on. Python doesn't see it when spaces
            # follow, and after "=\r" it leaves out everything up to the next \n.
            payload = re.sub(r"=[ \t]*+(?:\r\n?|\n)", "=\n", payload)
        super().set_payload(payload, charset)

    def get_content_type(self):
        # Asked once for every part inside this one, so it's kept.
        if not self.kind:
            said = self.get("Content-Type")
            kind = _KIND_RE.match(_readable((said or "").partition(";")[0]))
            if said is None:
                self.kind = self.get_default_type()
            elif kind and kind[2]:
                self.kind = f"{kind[1]}/{kind[2]}".lower()
            else:
                self.kind = "multipart/mixed" if kind and kind[1].lower() == "multipart" else "text/plain"
            main, _, sub = self.kind.partition("/")
            if main == "message" and sub not in _MESSAGES:
                self.kind = "text/plain"
            if self.deep >= self.policy.deepest and self.kind.startswith(("multipart/", "message/")):
                self.policy.used["cut"] += 1
                self.kind = "text/plain"
        return self.kind

    def sent(self, header):
        """A header as it was sent, on one line."""
        said = next((value for name, value in self.raw_items() if name.lower() == header), "")
        return _as_written(re.sub(r"[\r\n]+", "", said))

    def _said(self, text: str, name: str) -> list[tuple]:
        """What a header says for a name, in values of one or more pieces. Reading each piece
        takes time, so an email gets _MAX_SAID in all, and then only the first and the last
        value, which mail programs show. A value gets _MAX_PIECES: its start and its end, which
        holds the kind of file."""
        said, used = _details(text, name), self.policy.used
        if any(len(pieces) > _MAX_PIECES for pieces in said):
            used["cut"] += 1
            half = _MAX_PIECES // 2
            said = [pieces[:half] + pieces[-half:] if len(pieces) > _MAX_PIECES else pieces for pieces in said]
        read = sum(map(len, said))
        if len(said) > 2 and used["said"] + read > _MAX_SAID:
            used["cut"] += 1
            said = [said[0], said[-1]]
            read = len(said[0]) + len(said[-1])
        used["said"] += read
        return said

    def get_param(self, param, failobj=None, header="content-type", unquote=True):
        if param not in self.details:
            said = self._said(self.get(header, ""), param)
            rule = _BOUNDARY_RE if param == "boundary" else _VALUE_RE
            readings = filter(None, (_reading(pieces, rule) for pieces in said))
            if param == "charset":
                # Python skips a coding it doesn't know, and so do mail programs: some take the first
                # one, some the last.
                readings = sorted(readings, key=lambda coding: _coding(coding) is None)
            self.details[param] = next(iter(readings), None)
        return failobj if self.details[param] is None else self.details[param]

    def get_boundary(self, failobj=None):
        # Python takes the brackets off a boundary such as <b>, and then finds no parts.
        # And a very long one takes it seconds. Real ones have up to 70 characters.
        return self.get_param("boundary", "")[:_MAX_BOUNDARY].rstrip() or failobj

    def file_names(self):
        """Every way to read the name of this file. Mail programs don't agree on
        one that's given twice, or written in an odd way."""
        said = []
        for header, name in ("content-disposition", "filename"), ("content-type", "name"):
            for text in (self.get(header, ""), self.sent(header)):
                said += self._said(text, name)
        found = [_reading(pieces, rule) for pieces in dict.fromkeys(said) for rule in (_WHOLE_RE, _VALUE_RE)]
        return list(dict.fromkeys(filter(None, (_readable(name).strip(' "\t') for name in dict.fromkeys(found)))))

    def get_filename(self, failobj=None):
        if "file" not in self.details:
            self.details["file"] = riskiest(self.file_names())
        return self.details["file"] or failobj


class _Limits(EmailPolicy):
    """The standard email rules, but Python's grammar for headers stays out: it
    takes minutes for some, and gives up on others that mail programs show.
    `used` counts what had to be cut. `seen` keeps each header once it's read,
    because Python asks for it again at every use. `words` holds the lines that
    Python leaves out."""

    message_factory = _Part
    used: Counter | None = None
    seen: dict | None = None
    parts: list | None = None
    words: list | None = None
    deep: int = 0
    deepest: int = _MAX_DEEP
    most_read: int = _MAX_READ

    def header_fetch_parse(self, name, value):
        key = name.lower(), value
        if key not in self.seen:
            self.seen[key] = self._read(*key)
        return self.seen[key]

    def _read(self, name, value):
        value = _as_written(re.sub(r"[\r\n]+", "", value))
        if name.startswith("content-"):
            value = _without_notes(value)
            if name == "content-transfer-encoding":
                value = (re.findall(r"[\w-]+", _readable(value).lower()) or [""])[0]
            return value
        self.used["cut"] += len(value) > _MAX_HEADER
        return _readable(value[:_MAX_HEADER])


class _Reader(FeedParser):
    def _parse_headers(self, lines):
        """Among the headers Python leaves out lines such as "From Monday, ..." or
        ": ...", with what belongs to them. It gives the last one to the text,
        unless it's the first too."""
        left_out = True
        for number, line in enumerate(lines, 1):
            if line[0] not in " \t":
                left_out = line[0] == ":" or line.startswith("From ") and not 1 < number == len(lines)
            if left_out and line not in self.policy.words:
                if len(self.policy.words) < _MAX_LEFT_OUT:
                    self.policy.words[line] = None
                else:
                    self.policy.used["cut"] += 1
        super()._parse_headers(lines)


def _lines(text: str) -> int:
    return 1 + text.count("\n") + text.count("\r")


def _depth(parts: list, policy: _Limits) -> int:
    """How many parts deep one reading went."""
    return 1 + max((part.deep for part in parts), default=policy.deep) - policy.deep


def _room(policy: _Limits, text: str) -> int:
    """How many parts deep one more reading of this text may go: Python compares every line
    with each part it stands in, and all readings of an email together compare at most
    _MAX_COMPARED lines."""
    return (_MAX_COMPARED - policy.used["compared"]) // _lines(text)


def _parse_once(text: str, policy: _Limits) -> EmailMessage:
    first = len(policy.parts)
    reader = _Reader(policy=policy)
    try:
        reader.feed(text)
        email = reader.close()
    except _TooMany:
        policy.used["cut"] += 1
        for part in policy.parts[first:]:
            if not part.is_multipart():
                part.set_payload(part.written)      # the last ones have none yet
        email = policy.parts[first]
    policy.used["compared"] += _lines(text) * _depth(policy.parts[first:], policy)
    return email


# The line above a part, and the part's headers.
_PART_RE = re.compile(r"^--(.*)\n(?:(?!--)(?:[!-9;-~]++:|[ \t]).*\n)*?content-[\w-]++:", re.M | re.I)
# The line after the last part.
_END_RE = re.compile(r"^--(.+)--[ \t]*$", re.M)


def _parse(text: str, policy: _Limits) -> EmailMessage:
    """When the line after the last part comes before them all, Python leaves out
    what follows. So that line then has to look like any other line between two parts."""
    def between(line):
        if line[1] not in empty:
            return line[0]
        # Without an empty line, the first words would be taken for headers.
        return f"--{line[1]}" if _PART_RE.match(text, line.start()) else f"--{line[1]}\n"

    first = len(policy.parts)
    while True:
        email = _parse_once(text, policy)
        empty = {part.get_boundary() for part in email.walk()
                 if not part.is_multipart() and part.get_content_maintype() == "multipart"}
        text = _one_ending(text) if empty else text
        deep = _depth(policy.parts[first:], policy)
        if not empty or (again := _END_RE.sub(between, text)) == text or not _may_read_again(again, policy, deep):
            return email
        text = again
        policy = policy.clone(deepest=min(policy.deepest, policy.deep + _room(policy, text)))
        del policy.parts[first:]


def _again(text: str, policy: _Limits) -> str:
    """What may still be read of these words, the second way to read them."""
    room = max(0, _MAX_READ_AGAIN - policy.used["read again"])
    if len(text) > room:
        policy.used["cut"] += 1
        text = text[:room]
    policy.used["read again"] += len(text)
    return text


def _may_read_again(text: str, policy: _Limits, deep: int = 1) -> bool:
    """Whether this text may be read once more, at least this many parts deep."""
    used = policy.used
    used["reopened"] += 1
    used["read again"] += len(text)
    over = used["reopened"] > _MAX_REOPENED or used["read again"] > _MAX_READ_AGAIN or _room(policy, text) < deep
    used["cut"] += over
    return not over


# "Subject : Hi" is a header for mail programs. Python ends the headers there, at the top
# of an email and at the top of a part.
_TOP_RE = re.compile(rb"(?:[^\r\n]++(?:\r\n?|\n))*+")
_PART_TOP_RE = re.compile(
    rb"(?:^|(?<=\r))--[^\r\n]*+[\r\n]++(?:(?!--|content-)(?:[!-9;-~]++[ \t]*+:|[ \t])[^\r\n]*+(?:\r\n?|\n))*+"
    rb"content-[\w-]*+[ \t]*+:" + _TOP_RE.pattern, re.M | re.I)
_SPACED_RE = re.compile(rb"(?:^|(?<=\r))([!-9;-~]++)[ \t]++:", re.M)


def read_message(raw: bytes) -> EmailMessage:
    """The message. Its policy.used["cut"] says whether it was too much to read in full."""
    top = _TOP_RE.match(raw).end()
    raw = _SPACED_RE.sub(rb"\1:", raw[:top]) + _PART_TOP_RE.sub(lambda lines: _SPACED_RE.sub(rb"\1:", lines[0]), raw[top:])
    lines = 1 + raw.count(b"\n") + raw.count(b"\r")
    deepest = max(1, min(_MAX_DEEP, _MAX_COMPARED // lines))
    limits = _Limits(used=Counter(), seen={}, parts=[], words={}, deepest=deepest, most_read=max(_MAX_READ, len(raw)))
    return _parse(raw.decode("ascii", "surrogateescape"), limits)


@dataclass
class ParsedEmail:
    from_display: str
    from_addr: str
    reply_to: str
    return_path: str
    subject: str
    date: str
    sender_ip: str            # best-guess originating public IP, "" if unknown
    spf: str                  # pass | fail | softfail | none | unknown
    dkim: str
    dmarc: str
    spf_detail: str
    dkim_detail: str
    dmarc_detail: str
    body_text: str
    pages: tuple[str, ...]           # the HTML parts, each read on its own
    body_seen: str = ""              # what shows on screen: the HTML if there is any
    body_hidden: str = ""            # text the HTML hides from the reader
    body_also: str = ""              # what some mail programs show in place of body_seen
    forwarded: bool = False          # another mailbox passed it on, and that broke its sign-in checks
    auth_earlier_pass: bool = False  # they passed there
    proven_domains: tuple[str, ...] = ()  # domains a passing sign-in check names
    checked_by: str = ""              # the server that wrote those checks, "" if not shown
    to_addr: str = ""                # who it was sent to, "" if not shown
    delivered_to: str = ""           # the mailbox it arrived in, "" if not shown
    cut: bool = False                # too long or too tangled to read in full
    attachments: list[dict] = field(default_factory=list)
    attachment_blobs: list[dict] = field(default_factory=list)
    images: list[dict] = field(default_factory=list)  # {filename, data} for OCR
    raw: bytes = b""


_CLIENT_IP_RE = re.compile(r"(?<![^\s;])client-ip[=\s]+([0-9a-f.:]+)", re.I)
_SENDER_IP_RE = re.compile(r"sender IP(?: is)?\s+([0-9a-f.:]+)", re.I)
_PERMITTED_IP_RE = re.compile(r"\bdesignates\s+([0-9a-f.:]+)\s+as\s+permitted\b", re.I)
_RECEIVED_IP_RE = re.compile(r"[\[\(]([0-9]{1,3}(?:\.[0-9]{1,3}){3})[\]\)]")
_MAX_RESULTS = 5000     # characters in one line of sign-in results


def _is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast)


def _raw_lines(msg: EmailMessage, *headers: str) -> Iterator[tuple[str, str]]:
    """These headers as they stand, each in one line. Words in coded letters are the sender's, and
    could turn into results."""
    for name, value in msg.raw_items():
        if name.lower() in headers:
            line = _as_written(re.sub(r"[\r\n]+", "", str(value)))
            msg.policy.used["cut"] += len(line) > _MAX_HEADER
            if len(line) > _MAX_RESULTS:
                # The sender's signatures can make it this long. No check may end up half read, and no failure lost.
                failed = {said[1].lower(): said[0] for said in _FAILED_RE.finditer(line)}
                line = line[:_MAX_RESULTS].rpartition(";")[0] + "".join(failed.values())
            yield name.lower(), line


_QUOTES_RE = re.compile(rf'\\.|{_QUOTED}"')
_ONE_WORD_RE = re.compile(r'"([^\s;()"\\]++)"')
_SIGNS = {"spf", "dkim", "dmarc"}
_CHECK_RE = re.compile(r"\s*+(spf|dkim|dmarc|arc|compauth)\s*+=\s*+([a-z]++)", re.I)
_FAILED = ("fail", "softfail", "permerror")
_FAILED_RE = re.compile(rf"(?:^|;)\s*+(spf|dkim|dmarc)\s*+=\s*+({'|'.join(_FAILED)})\b[^;]{{0,300}}+", re.I)
_FOR_RE = re.compile(r"(?<!\S)(header\.(?:d|i|from)|smtp\.mailfrom)\s*+=\s*+([^\s;]++)", re.I)


def _unquoted(line: str) -> str:
    """Quoted text can hold words the sender chose, such as an address that spells out "dkim=pass".
    Only single words stay."""
    return _QUOTES_RE.sub(lambda said: said[0] if said[0][0] != '"' else word[1] if (word := _ONE_WORD_RE.fullmatch(said[0])) else "?", line)


def _checks(line: str) -> list[tuple[str, str, str]]:
    """The checks in one line of sign-in results: which one, how it went, and all it says. Each has
    a part of its own, and starts it. After half a note or half a quote nobody can tell whose words it holds."""
    plain = _without_notes(_unquoted(line), " ") if line.count("(") < 100 else ""       # no mailbox writes that many notes
    checks = [(said[1].lower(), said[2].lower(), part) for part in re.split(r'[("]', plain, maxsplit=1)[0].split(";")
              if (said := _CHECK_RE.match(part))]
    # Nobody adds a failure to their own email, so one counts wherever it stands.
    seen = {check for check, _, _ in checks}
    return checks + [(check.lower(), outcome.lower(), "") for check, outcome in _FAILED_RE.findall(line)
                     if check.lower() == "dmarc" or check.lower() not in seen]


def _site(value: str) -> str:
    """The domain in a value, spelled as computers do: bücher.example is xn--bcher-kva.example."""
    site = value.rpartition("@")[2].strip("<>.,").lower()
    if site.isascii() or len(site) > 253:       # no domain is longer
        return site
    for spelled in (lambda: idna.encode(site, uts46=True), lambda: site.encode("idna")):    # the older way knows ❤.example
        try:
            return spelled().decode()
        except UnicodeError:
            continue
    return site


def _is_part_of(site: str, other: str) -> bool:
    """True if they are the same, or one belongs to the other: mail.shop.example and shop.example."""
    return site == other or "." in site and other.endswith("." + site) or "." in other and site.endswith("." + other)


def _server(line: str) -> str:
    """The server that wrote a line of results. Microsoft can leave its name out."""
    first = (line.split(";")[0].split() or [""])[0].lower()
    return "" if "=" in first else first


def _results_of(line: str) -> str:
    """Whose results a line holds: the end of the server's name."""
    return ".".join(_server(line).split(".")[-2:])


def _own_results(msg: EmailMessage) -> list[str]:
    """The sign-in results of the mailbox an email arrived in, the newest first. Only these count:
    what stands below the line that says how the email came in was in it before, and the sender may
    have written it. Some mailboxes write a line for each check, and the sender's own can stand
    right below. So each check counts once, and nothing after a line that holds several."""
    own, seen, top, read = [], set(), True, 0
    for name, line in _raw_lines(msg, "received", "authentication-results", "arc-authentication-results"):
        if name == "arc-authentication-results":
            if top:         # above all else, where only the mailbox can write: Zoho puts its results there
                return [re.sub(r"\s*i\s*=\s*\d+\s*;", "", line, count=1)]
            continue
        top = False
        if own and (name == "received" or _results_of(line) != _results_of(own[0])):
            break
        if name == "received":
            continue
        checks = {check for check, _, _ in _checks(line)}
        if not checks & seen:
            own.append(line)
            seen |= checks
        read += 1
        if len(checks & _SIGNS) > 1 or read == 20 or _results_of(line) == "google.com":
            break
    return own


def _auth_results(msg: EmailMessage, own: list[str], sender: str) -> dict[str, str]:
    """The mailbox's Authentication-Results / Received-SPF headers in one view."""
    results = {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown"}
    details = {"spf": "", "dkim": "", "dmarc": ""}

    for header in own:
        for check, outcome, part in _checks(header):
            if check not in results:
                continue
            if check == "dmarc" and outcome == "pass" and not _for_the_sender(part, sender):
                outcome = "fail"        # it passed for another address than the one people see
            if results[check] in ("unknown", "none") or check == "dmarc" and results[check] == "pass" and outcome in _FAILED:
                results[check] = outcome
                details[check] = header.strip()

    received_spf = msg.get("Received-SPF", "").strip()
    if received_spf and results["spf"] == "unknown":
        results["spf"] = received_spf.split()[0].strip(";").lower()
        details["spf"] = received_spf
    elif received_spf and not details["spf"]:
        details["spf"] = received_spf

    return {**results, **{f"{k}_detail": v for k, v in details.items()}}


def _named(part: str) -> list[tuple[str, str]]:
    """The domains a check was about: where it says so, and which."""
    return [(what.lower(), site) for what, value in _FOR_RE.findall(part) if re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+", site := _site(value))]


def _for_the_sender(part: str, sender: str) -> bool:
    """True unless a check names another address than the one in "From"."""
    named = [site for what, site in _named(part) if what == "header.from"]
    return not named or not sender or any(_is_part_of(site, sender) for site in named)


def _proven_in(line: str) -> list[str]:
    """The domains that SPF, DKIM or DMARC passed for, in one line of results."""
    checks = _checks(line)
    counts = _SIGNS - {check for check, outcome, _ in checks if check == "dmarc" and outcome in _FAILED}
    return [site for check, outcome, part in checks if outcome == "pass" and check in counts for _, site in _named(part)]


# These mailboxes split their results over several lines, and always write all of them.
_IN_SEVERAL_LINES = ("icloud.com", "protonmail.ch", "messagingengine.com")


def _surely_own(own: list[str]) -> list[str]:
    """The lines nobody but the mailbox can have written: the newest one, mostly."""
    return own if own and _results_of(own[0]) in _IN_SEVERAL_LINES else own[:1]


def _proven_domains(own: list[str]) -> tuple[str, ...]:
    """The domains that SPF, DKIM or DMARC passed for."""
    return tuple(dict.fromkeys(site for line in _surely_own(own) for site in _proven_in(line)))


# ---- emails that another mailbox passed on ----------------------------------
# An address of yours can pass its mail on to your mailbox. That can break the sign-in checks of an
# honest email. An email that only says it was passed on proves nothing, because its sender can write
# that too. It counts when the mailbox it arrived in vouches for the service that passed it on, and
# that service saw the sender's checks pass.

# They seal what they saw when an email came in.
_SEALERS = ("google.com", "microsoft.com", "pphosted.com")
# Microsoft's own words for "a service we trust passed it on".
_TRUSTED_SEAL_RE = re.compile(r"\s*compauth\s*=\s*pass\s+reason\s*=\s*130\b", re.I)
# Gmail looks up the name of the server that hands it an email, and puts a dot behind it.
_HANDED_TO_GMAIL_RE = re.compile(r"from \S+ \(([a-z0-9.-]{1,253})\. \[[0-9a-f.:]+\]\) by mx\.google\.com ", re.I)
# From one of Outlook's own machines to another. An email from anywhere else shows that address here,
# and one written in Outlook itself didn't come by mail.
_OUTLOOK = r"[a-z0-9.-]{1,200}\.(?:outlook\.com|outlook\.office365\.com|exchangelabs\.com)"
_OUTLOOK_HOP_RE = re.compile(
    rf"from {_OUTLOOK} \(\[?(?:2603:10[9a-d]6:|2a01:111:e400:|::1\b|fe80:|10\.)[0-9a-f:.%]{{0,60}}\]?\) "
    rf"by {_OUTLOOK} \([^()]{{0,80}}\) with Microsoft SMTP Server\b", re.I)


def _saw_it_pass(line: str, sender: str) -> bool:
    """True if these results prove the address in "From"."""
    return any(_is_part_of(site, sender) for site in _proven_in(line))


def _sealed(msg: EmailMessage, own: list[str], sender: str) -> str:
    """What the first service noted, if only services we know, or the mailbox itself, passed it on and
    the mailbox found their seals unbroken."""
    if not any((check, outcome) == ("arc", "pass") for line in _surely_own(own) for check, outcome, _ in _checks(line)):
        return ""
    by = [dict(tag.strip().partition("=")[::2] for tag in seal.split(";")).get("d", "").strip().lower()
          for _, seal in _raw_lines(msg, "arc-seal")]
    first = [line for _, line in _raw_lines(msg, "arc-authentication-results") if re.match(r"\s*i\s*=\s*1\s*;", line)]
    server = _server(own[0])
    known = by and all(any(site == s or site.endswith("." + s) for s in _SEALERS) or "." in site and server.endswith("." + site)
                       for site in by)
    return first[0] if known and len(first) == 1 and _saw_it_pass(first[0], sender) else ""


def _outlook_to_gmail(msg: EmailMessage, sender: str) -> str:
    """Outlook.com puts no seal on what it passes on. Gmail notes that Microsoft's server handed the
    email over, and below that come Microsoft's own lines, with what it saw. "" if that isn't so."""
    handed = hops = 0
    for name, line in _raw_lines(msg, "received", "authentication-results"):
        line = " ".join(line.split())
        if name == "received" and not handed:
            found = _HANDED_TO_GMAIL_RE.match(line)
            if found and found[1].lower().endswith(".outbound.protection.outlook.com"):
                handed = 1
            elif not line.lower().startswith("by 2002:a05:"):       # Gmail's own machines
                return ""
        elif name == "received":
            if not _OUTLOOK_HOP_RE.match(line):
                return ""
            hops += 1
        elif hops:
            return line if _saw_it_pass(line, sender) else ""
    return ""


def _passed_on(msg: EmailMessage, own: list[str], sender: str) -> tuple[bool, str]:
    """Whether another mailbox passed this email on after the sender's checks had passed there,
    and what it noted then, when that is still in the email."""
    noted = _sealed(msg, own, sender) or _outlook_to_gmail(msg, sender)
    return bool(noted or any(_TRUSTED_SEAL_RE.match(part) for line in own[:1] for _, _, part in _checks(line))), noted


def _sender_ip(msg: EmailMessage, own: list[str], noted: str) -> str:
    """Best-guess originating public IP.

    For an email that was passed on, the mailbox before this one noted
    where it really came from (`noted`), and that comes first. Otherwise a
    forwarded message's reputation check ends up looking at whichever
    mailbox provider relayed it last (often a shared ESP IP used by millions
    of other tenants), which says nothing about who actually sent it.
    Then what our own mailbox noted, then the earliest Received hop that
    carries a public address.
    """
    for header in (noted, *[line for _, line in _raw_lines(msg, "received-spf")][:1], *own):
        # The address the sender chose can spell out one of these too: it's in quotes then, or stands before "designates".
        said = _unquoted(header)
        found = _CLIENT_IP_RE.findall(_without_notes(said, " "))[:1] or _SENDER_IP_RE.findall(said)[:1] or _PERMITTED_IP_RE.findall(said)[-1:]
        if found and _is_public_ip(found[0]):
            return found[0]

    originating = msg.get("X-Originating-IP", "").strip("[] ")
    if _is_public_ip(originating):
        return originating

    for received in reversed(msg.get_all("Received", [])):
        for ip in _RECEIVED_IP_RE.findall(received):
            if _is_public_ip(ip):
                return ip
    return ""


# Words in quotes or in coded letters are a name, not the address.
_ASIDE_RE = re.compile(rf'{_QUOTED}"|\\.|=\?[^?]*\?[bq]\?[^?]*\?=', re.I)
# An address: in <>, where a list of servers on the way can come first
# (<@a.example,@b.example:c@d.example>), or a word with an "@".
_LABEL = r'''[^\s"(),.:;<>@[\\\]]++'''
_ADDRESS_RE = re.compile(
    rf'''(?:<(?:\s*+@[^<>:]*+:)?+([^<>@]*+(?:@[^<>@]*+)*?)|(?<![^\s<>"(),;])([^\s<>"(),;@]++(?:@[^\s<>"(),;@]++)*?)\s*+)'''
    rf'''@[\s.]*+(\[[^][<>]*+]?|{_LABEL}(?:\s*+\.[\s.]*+{_LABEL})*+)(?!\s*+@)''')


def _person(msg: EmailMessage, header: str) -> tuple[str, str]:
    """The name and the address in From, Reply-To or Return-Path. Python finds
    no address when there's a comma in the name ("Smith, John <john@...>")."""
    said = msg.sent(header)
    plain = _ASIDE_RE.sub(lambda aside: ":" * len(aside[0]), _without_notes(said, " "))
    if not (found := list(_ADDRESS_RE.finditer(plain))):
        # The only one may stand in quotes, in a note or in coded letters.
        said = _readable(said)
        plain = re.sub('["()]', " ", said)
        found = list(_ADDRESS_RE.finditer(plain))
    name, address = said, ""
    if found:
        # In a list it's the last one: scams put yours or a well-known one first.
        first = len(found) - 1
        while first and not re.search("[,;]", plain[found[first - 1].end():found[first].start()]):
            first -= 1
        one = min(found[first:], key=lambda one: one[1] is None)
        start, mailbox = one.start(), one.span(1)
        if one[1] is None:
            # All of "jane . smith@a.example" is the address, but not of "Acme Inc. jane@a.example".
            if not re.search(r'[^\s.]\s++[^\s.]|[<>"(),:;@]', plain[:one.end(2)]):
                start = len(plain) - len(plain.lstrip())
            mailbox = start, one.end(2)
        rest = said[one.end():]
        name = f"{said[:start]} {rest if one[1] is None else rest.partition('>')[2]}"
        mailbox, domain = (_without_notes(said[slice(*span)]) for span in (mailbox, one.span(3)))
        if not re.fullmatch(rf'\s*+{_QUOTED}"\s*+', mailbox):      # "x y"@evil.example
            mailbox = re.sub(r'[\s"]', "", mailbox).rpartition(":")[2]     # mailto:x@evil.example
        address = f"{mailbox.strip()}@{''.join(domain.split())}"[-_MAX_HEADER:].lower()
    name = " ".join(name.split()).strip(" ,;")
    msg.policy.used["cut"] += len(name) > _MAX_HEADER
    # A note is a name too: jane@a.example (Jane)
    name = re.sub(r"^\(([^()]*)\)?$", r"\1", name[:_MAX_HEADER])
    name = " ".join(_readable(re.sub(r'\\(["\\()])|"', r"\1", name)).split())
    return name.removesuffix("<>").strip(" ,;"), address


_ANY_ADDRESS_RE = re.compile(r"""(?<![^\s<>"'(),;:])[^\s<>"'(),;:@]{1,64}@[^\s<>"'(),;:@]{1,255}""")


def _recipient(msg: EmailMessage) -> str:
    """The address in To, or "" when it names several people: then it doesn't
    say which one is you. Hundreds of people there is ordinary, so a long list
    doesn't count as an email we couldn't read in full."""
    cut = msg.policy.used["cut"]
    address = _person(msg, "to")[1]
    said = msg.sent("to")[:_MAX_HEADER].lower()
    msg.policy.used["cut"] = cut
    return address if len(set(_ANY_ADDRESS_RE.findall(said))) < 2 else ""


# The signs after which a coding that switches reads other letters: HZ's, and ISO-2022's.
_SWITCH_RE = re.compile(r"~[{}]|[\x0e\x0f\x1b]")


def _written(part: EmailMessage) -> list[str]:
    """A part's text as written, when it says it's in base64: that turns plain words into other
    bytes. Python leaves them as they are in the other ways of sending."""
    return [_as_written(part.written)] if part.get("Content-Transfer-Encoding") == "base64" else []


def _part_texts(part: EmailMessage) -> tuple[list[str], bool]:
    """The words of a part as its coding says (empty if it says none), and a second reading when
    mail programs may show them another way. Each is read on its own: a tag left open in one
    would hide the other. Also whether the second one holds words: it does when the part said its
    words are in some code, and they aren't. Letters of a coding that switches, read as they
    are, can look like "Ho1d" or "cvv" by chance, so only their links count, unless the coded
    reading is broken."""
    try:
        data = part.get_payload(decode=True) or b""
    except Exception:
        data = b""
    coding = str(part.get_content_charset() or "us-ascii").strip().lower()
    texts, words, other = [_letters(data, coding)], False, ""
    for plain in (*_written(part), _letters(data, "utf-8")):
        linked = "://" in plain and "://" not in texts[0]
        # Words have a space every few letters, more than twice as many as the coded reading.
        if not linked and plain.count(" ") <= max(2 * texts[0].count(" "), len(plain) // 20):
            continue
        # Read the plain way, they're letters someone could type. Read the coded way, they're
        # letters, and many are broken. Real UTF-16 is the other way round, and can make "wiIl"
        # by chance. The line end mail adds after it isn't its letters.
        coded = _letters(data.rstrip(b"\r\n"), coding).strip().removesuffix("\ufffd")
        words = _few_odd(plain) and _broken(coded)
        if words or linked:
            other = plain
            break
    if _changes_letters(coding):
        if not other and (plain := _letters(data, "utf-8")) != texts[0]:
            other = plain       # read as they are, for their links
        # After "~{" (HZ) or an escape (ISO-2022), letters are pairs of plain bytes, such as "J@"
        # for 世. A link ends where they start.
        other = _SWITCH_RE.sub(" ", other)
    if other:
        texts.append(_again(other, part.policy))
    if part.get_param("delsp", "").lower() == "yes":
        # Long lines were cut in two, also in a link. "-- " is the line above a signature.
        texts = [re.sub(r"(?m)(?<!^--) \r?\n ?", "", text) for text in texts]
    return texts, words


# What the top of an email says. Only its source has the second kind: they're
# not on screen.
_PLAIN_HEADERS = {b"from", b"to", b"subject", b"date", b"reply-to", b"sender", b"cc"}
_SOURCE_HEADERS = {b"received", b"delivered-to", b"return-path", b"message-id", b"mime-version",
                   b"content-type", b"content-transfer-encoding", b"content-disposition", b"dkim-signature", b"received-spf",
                   b"authentication-results", b"arc-seal", b"x-received"}
# The other names that can only be headers. A line such as "Urgent: ..." could be words.
_OTHER_HEADER_RE = re.compile(
    r"(?:x|arc|resent|content|dkim|domainkey|authentication-results|ironport|bimi)-.*|"
    r"list-(?:id|unsubscribe|unsubscribe-post|subscribe|post|help|archive|owner)|"
    r"thread-(?:topic|index)|(?:errors|in-reply|envelope|mail-followup|mail-reply|disposition-notification|"
    r"return-receipt)-to|references|bcc|precedence|importance|priority|sensitivity|feedback-id|user-agent|"
    r"organization|mailing-list|accept-language|auto-submitted|delivery-date|cfbl-address|msip_labels|archived-at|"
    r"original-recipient", re.I)
_EMPTY_RE = re.compile(rb"(?:\s+|\xef\xbb\xbf)*")      # empty lines, and the mark some files start with
_LINE_RE = re.compile(rb"(?:^|(?<=\r)(?!\n))(?:([!-9;-~]+)[ \t]*:|[: \t]|>?From )?", re.M)
# Python skips a first line that starts with "From ". A mailbox file has one above
# each email: "From a@b.example Thu Dec 17 10:00:00 2026". Any other holds words.
_FROM_RE = re.compile(rb">?From [^\r\n]*(?:\r\n?|\n)")
_MAILBOX_RE = re.compile(rb">?From \S+ +(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),? [\w ]{0,12}\d\d?:\d\d[\w:+() -]{0,30}\s+")
# Gmail's own lines, like "SPF: PASS with IP 192.0.2.1 Learn more". Nobody is shouting there.
_GMAIL_RE = re.compile(rb"^(?:SPF|DKIM|DMARC):?\s+'?[A-Z]+'?(?: with (?:IP|domain) \S+)?(?:\s+Learn more)?\s*$", re.M)
_MAX_ABOVE = 200_000
_HEADERS_READ = 65_536      # the top of a paste, to see if Python finds headers there


def _find_source(raw: bytes) -> tuple[bytes, bytes]:
    """What was pasted, split into the words above the email and the email.
    People copy more than the source: an empty line, their own note, or the top
    of Gmail's "Show original" page. Python would find no headers then, and
    leave the message coded. Others paste only the words."""
    text = raw[_EMPTY_RE.match(raw).end():]
    first = (_FROM_RE.match(text) or [b""])[0]
    text = text[len(first):]
    first = b"" if _MAILBOX_RE.fullmatch(first) else first
    start, names, top = 0, set(), True      # top: only headers so far
    end = (len(text) if len(text) <= _MAX_ABOVE
           else max(text.rfind(b"\n", 0, _MAX_ABOVE), text.rfind(b"\r", 0, _MAX_ABOVE), 0) or _MAX_ABOVE)
    if text[end - 1:end + 1] == b"\r\n":
        end -= 1        # before the line break, not inside it: a lone "\r" there would start an empty line
    for line in _LINE_RE.finditer(text, 0, end):
        if name := (line[1] or b"").lower():
            start = start if names else line.start()
            names.add(name)
            if (top and name in _PLAIN_HEADERS | _SOURCE_HEADERS
                    or b"from" in names and len(names & _SOURCE_HEADERS) > 1):
                return first + _GMAIL_RE.sub(b"", text[:start]), text[start:]
        elif not line[0]:
            names, top = set(), False
    if top and len(text) > _MAX_ABOVE:
        return first, text
    # With an empty line first, "Reminder: your parcel..." isn't a header.
    return b"", b"\n" + first + text


def _lines_taken_for_headers(msg: EmailMessage) -> str:
    """The lines that can be words, such as "Link: ...": above the first real
    header, or anywhere in an email that was copied from the screen. And the ones
    that Python left out."""
    items = [(name, name.lower().encode(), value) for name, value in msg.raw_items()]
    source, top, lines = any(key in _SOURCE_HEADERS for _, key, _ in items), True, []
    for name, key, value in items:
        plain = key in _PLAIN_HEADERS
        known = plain or key in _SOURCE_HEADERS or bool(_OTHER_HEADER_RE.fullmatch(name))
        if plain and "://" in value and not source or not known and (top or not source):
            lines.append(f"{name}:{'' if value.startswith('//') else ' '}{value}")
        top = top and not known
    lines += (line.rstrip("\r\n") for line in dict.fromkeys(msg.policy.words)
              if not _MAILBOX_RE.fullmatch(line.encode("utf-8", "surrogateescape")))
    return _as_written("\n".join(lines))


def _open_parts(msg: EmailMessage) -> list[EmailMessage]:
    """The email, and the parts in it that Python took for text. A line between
    two parts only has to start with the boundary (RFC 2046), but Python wants
    the whole line to match. Scams name the boundary in an odd way too, or use
    one twice."""
    emails = [msg]
    ours = secrets.token_hex()      # a boundary that no email can have

    def as_part(text):
        # The line above this text is gone. When that was a boundary, the text starts with headers.
        text = f"--{ours}\n{_one_ending(text).lstrip()}\n"
        return text if _PART_RE.match(text) else text.replace("\n", "\n\n", 1)

    for email in emails:
        for part in email.walk():
            opened = part.is_multipart()
            empty = not opened and part.get_content_maintype() == "multipart"
            boundary = part.get_boundary() if empty else None
            texts = (part.preamble, part.epilogue) if opened else (part.written,)
            written = "".join(as_part(text) for text in texts if text)
            found = _PART_RE.search(written)
            if not (found or boundary and f"--{boundary}" in written):
                continue
            if not empty:
                written = written[found.start():]       # the words above it are read already
            if not boundary or f"--{boundary}" not in written:
                boundary = found[1][:_MAX_BOUNDARY].rstrip()
            body = re.sub(f"^--{re.escape(boundary)}.*", f"--{ours}", written, flags=re.M)
            body = f"Content-Type: multipart/mixed; boundary={ours}\n\n{body}"
            if not _may_read_again(body, msg.policy):
                return emails
            deepest = min(part.policy.deepest, part.deep + _room(msg.policy, body))
            again = _parse(body, part.policy.clone(deep=part.deep, deepest=deepest))
            if not empty:
                emails.append(again)
            elif again.is_multipart():
                part.set_payload(again.get_payload())
    return emails


_PAGES = ("text/html", "application/xhtml+xml")
# What an invitation says. Its long lines go on in the next one, after a space.
_EVENT_RE = re.compile(r"^(?:SUMMARY|DESCRIPTION|LOCATION|COMMENT)\b[^:\n]*+:(.+)", re.M | re.I)
# A link, an address or a phone number.
_CONTACT_RE = re.compile(r"://|@|\d[\d ().-]{5,}\d")


def _invitation(text: str) -> tuple[str, str]:
    """All of an invitation (text/calendar), and the words a calendar shows."""
    def plain(text):
        return re.sub(r"\\(.)", lambda code: "\n" if code[1] in "nN" else code[1], text)

    text = re.sub(r"\n[ \t]", "", _one_ending(text))
    return plain(text), plain("\n".join(_EVENT_RE.findall(text))) or plain(text)


def _within(text: str, policy: _Limits, times: int = 1) -> str | None:
    """What may still be read of this text: an email holds no more letters than it's long, and
    we take none over _MAX_READ, so more means the same words are read again. Each letter
    counts as many times as it's read. None when there's no room left."""
    room = (policy.most_read - policy.used["read"]) // times
    if len(text) > room:
        policy.used["cut"] += 1
        if room <= 0:
            return None
        text = text[:room]
    policy.used["read"] += len(text) * times
    return text


def _shown(part: EmailMessage) -> bool:
    """Whether mail programs show a part that isn't made of parts as words or a page."""
    if part.get_content_type() == "text/x-amp-html":
        return False        # the page once more, which Gmail shows only for senders it knows
    # They show a part that has a name too, unless it's called an attachment.
    file = part.get_filename() and "attachment" in (part.get_content_disposition() or "")
    # A multipart without any parts is only text.
    return not file and (part.get_content_type() in _PAGES or part.get_content_maintype() in ("text", "multipart"))


# A page and a picture written in letters. Mail programs never show them as words.
_NOT_WORDS = ("text/x-amp-html", "image/svg+xml")


def _data(text: str) -> bool:
    """Whether text is a file of data (JSON, lines of JSON, XML, a calendar or a card): it has
    spaces and links, but they're no one's words."""
    text = text.strip()
    if text.startswith(("<?xml", "BEGIN:VCALENDAR", "BEGIN:VCARD")) or (text[:1] == "<" and "xmlns" in text[:500]):
        return True
    if text[:1] not in ("{", "["):
        return False
    try:
        json.loads(text)
    except (ValueError, RecursionError):
        try:
            for line in filter(str.strip, text.splitlines()):
                json.loads(line)
        except (ValueError, RecursionError):
            return False
    return True


def _no_headers(raw: bytes) -> bool:
    """Whether Python finds no headers at the top of what was pasted, such as after an empty line,
    a lone \\r or a byte order mark. Mail programs then read it all as words."""
    return not BytesHeaderParser(policy=compat32).parsebytes(raw[:_HEADERS_READ]).keys()


def _held(part: EmailMessage, alone: Callable[..., bool]) -> list[tuple[str, str]]:
    """What a part that doesn't show may hold, and where it goes. Its own reading and its text as
    written in base64 show when they're words. Another reading that holds words is checked on its
    own, as for a part that shows. Another one with spaces is read for its links. So is a link
    alone, when `alone` says so: a file of data has no spaces either. A real picture has no
    spaces, or bytes no one types."""
    readings, words = _part_texts(part)
    # Its text as written, such as quoted-printable with "=3D" in its links, is how it was pasted.
    written = [] if part.get("Content-Transfer-Encoding") == "base64" else [_as_written(part.written)]
    as_written = [(text, "links") for text in written if "://" in text and _few_odd(text)]
    if any(_data(text) for text in readings):
        return [(text, "links") for text in readings if "://" in text and alone(text, data=True)] + [
            (text, place) for text, place in as_written if alone(text, data=True)]
    held = [(text, "shows") for text in (*_written(part), readings[0])]
    held += [(text, "also" if words else "links") for text in readings[1:]]
    found = []
    for text, place in held:
        if not _few_odd(text):
            continue
        if place != "links" and " " in text.strip():
            found.append((text, place))
        elif "://" in text and (" " in text.strip() or alone(text)):
            found.append((text, "links"))
    return found + [(text, place) for text, place in as_written if alone(text)]


def _read_parts(part: EmailMessage, texts: list, pages: list, hidden: list, also: list,
                links: list) -> tuple[bool, str]:
    """Read every part a mail program puts on screen into the five lists: a
    scam can stand in the second part, or in a message inside this one. Returns
    whether a page (HTML) shows something, and all the words that show."""
    if part.is_multipart():
        shown = [_read_parts(p, texts, pages, hidden, also, links) for p in part.get_payload()]
        if part.get_content_type() == "multipart/alternative":
            # The same words more than once, best version last. The plain ones
            # before the page aren't on screen.
            shown = shown[next((n for n, (page, _) in enumerate(shown) if page), 0):]
        for words in (part.preamble, part.epilogue):
            # Mail programs don't show what stands around the parts. But someone
            # may have pasted words that only look like an email.
            if words and _CONTACT_RE.search(words) and (words := _within(_as_written(words), part.policy)):
                texts.append(words)
                shown.append((False, words))
        return any(page for page, _ in shown), "\n\n".join(words for _, words in shown if words)
    if not _shown(part):
        return False, ""
    page = part.get_content_type() in _PAGES
    # The words show as the part's coding says. Its other reading is read for links, apart from
    # them: it can't show, in place of them or when nothing else does. When it holds words, they're
    # checked on their own too, so that reading counts twice.
    shows, shown = False, ""
    readings, more = _part_texts(part)
    for n, text in enumerate(readings):
        if not text:
            continue
        content = _within(text, part.policy, 1 + (n and more))
        if content is None:
            break
        if n and not more:
            (pages if page else links).append(content)
            continue
        if page:
            pages.append(content)
            words, unseen = htmltext.read(content)
            if not n:
                hidden.append(unseen)
                shows = bool(words)
        else:
            content, words = _invitation(content) if part.get_content_type() == "text/calendar" else (content, content)
            (links if n else texts).append(content)
        if not n:
            shown = words if words.strip() else ""
        else:
            also.append(words)
    return shows, shown


_MAX_ATTACHMENT_BLOBS = 10
_MAX_ATTACHMENT_BYTES = 10_000_000


def _extract_attachments(parts: list[EmailMessage]) -> tuple[list[dict], list[dict]]:
    meta: list[dict] = []
    blobs: list[dict] = []
    for part in parts:
        filename = part.get_filename()
        if not filename:
            if (part.is_multipart() or part.get_content_type() in _PAGES
                    or part.get_content_maintype() in ("text", "image", "multipart")
                    or part.get_content_subtype().endswith(("signature", "encrypted"))):
                continue
            filename = "file without a name"
        payload = part.get_payload(decode=True) or b""
        if not payload and not part.get_filename():
            continue
        digest = hashlib.sha256(payload).hexdigest()
        entry = {
            "filename": filename,
            "content_type": part.get_content_type(),
            "size": len(payload),
            "sha256": digest,
        }
        meta.append(entry)
        if len(blobs) < _MAX_ATTACHMENT_BLOBS and len(payload) <= _MAX_ATTACHMENT_BYTES:
            blobs.append({**entry, "data": payload})
    return meta, blobs


def _images(parts: list[EmailMessage]) -> list[dict]:
    """Attached AND inline images (inline ones usually have no filename)."""
    out = []
    for part in parts:
        if part.get_content_maintype() != "image":
            continue
        payload = part.get_payload(decode=True) or b""
        if not payload or len(payload) > 8_000_000:
            continue
        out.append({"filename": part.get_filename() or "inline image",
                    "data": payload})
    return out


def parse_email(raw: bytes | str) -> ParsedEmail:
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="replace")
    above, source = _find_source(raw)
    msg = read_message(source)
    emails = _open_parts(msg)
    parts = [part for email in emails for part in email.walk()]
    # An email can't add thousands of parts, very long headers or very deep parts to the most
    # words we read.
    work = msg.policy.used["compared"] // _COMPARED_READ + sum(
        max(_PART_READ, 2 * sum(len(name) + len(value) for name, value in part.raw_items())) for part in parts)
    msg.policy.used["read"] += min(max(0, work - _WORK_FREE), msg.policy.most_read - _WORDS_KEPT)

    from_display, from_addr = _person(msg, "from")
    own, sender = _own_results(msg), _site(from_addr)
    auth = _auth_results(msg, own, sender)
    passed_on, noted = False, ""
    if any(auth[check] in _FAILED for check in ("spf", "dkim", "dmarc")):
        passed_on, noted = _passed_on(msg, own, sender)
    texts, pages, hidden, also, links = [], [], [], [], []
    seen = "\n\n".join(filter(None, (_read_parts(email, texts, pages, hidden, also, links)[1] for email in emails)))
    if not (seen + "".join(pages)).strip():
        # A part can say it's a picture and hold words. A link alone counts when someone's words
        # stand above the email, or when Python finds no headers at the top of the paste, so mail
        # programs read it all as words, and the link is there as written. A file of data's links count only as
        # written.
        pasted = raw.decode("utf-8", "replace") if above.strip() or _no_headers(raw) else ""
        words_above = bool(above.strip())
        # Thousands of parts would each search the whole paste. Their links are found in pieces of
        # it, which take no more than a part of the room the paste and its parts take already.
        paste = LinksIn(pasted, 2 * (sys.getsizeof(pasted) + (len(source) if source is not raw else 0) + sum(
            _PART_ROOM + len(getattr(part, "written", "")) for part in parts)) // 5) if pasted else None

        def alone(text: str, data: bool = False) -> bool:
            return bool(pasted) and (words_above and not data or text.strip() in paste)

        into = {"shows": (texts,), "also": (also, links), "links": (links,)}
        for text, place in dict.fromkeys(held for part in parts if (part is msg or not part.get_filename())
                                         and not part.is_multipart() and not _shown(part)
                                         and part.get_content_type() not in _NOT_WORDS for held in _held(part, alone)):
            if kept := _within(text, msg.policy, len(into[place])):
                for found in into[place]:
                    found.append(kept)
        seen = "\n\n".join(text for text in texts if text.strip())
    if extra := _within(f"{above.decode('utf-8', 'replace')}\n{_lines_taken_for_headers(msg)}".strip(), msg.policy):
        texts.append(extra)
        seen = f"{seen}\n\n{extra}".strip()
    unseen = "\n".join(filter(None, hidden))
    att_meta, att_blobs = _extract_attachments(parts)

    return ParsedEmail(**tidy(dict(
        from_display=from_display,
        from_addr=from_addr,
        to_addr=_recipient(msg),
        delivered_to=_person(msg, "delivered-to")[1],
        reply_to=_person(msg, "reply-to")[1],
        return_path=_person(msg, "return-path")[1],
        subject=msg.get("Subject", ""),
        date=msg.get("Date", ""),
        sender_ip=_sender_ip(msg, own, noted),
        spf=auth["spf"],
        dkim=auth["dkim"],
        dmarc=auth["dmarc"],
        spf_detail=auth["spf_detail"],
        dkim_detail=auth["dkim_detail"],
        dmarc_detail=auth["dmarc_detail"],
        body_text="\n\n".join(texts + links),
        pages=tuple(pages),
        body_seen=seen or unseen,
        body_hidden=unseen,
        body_also="\n\n".join(filter(None, also)),
        forwarded=passed_on,
        auth_earlier_pass=passed_on,
        proven_domains=_proven_domains(own),
        checked_by=_server(own[0]) if own else "",
        attachments=att_meta,
        attachment_blobs=att_blobs,
        images=_images(parts),
        raw=raw,
        cut=msg.policy.used["cut"] > 0,
    )))

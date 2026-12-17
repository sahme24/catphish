"""Raw email parsing: headers, auth results, sender IP, body, attachments."""

from __future__ import annotations

import base64
import codecs
import hashlib
import ipaddress
import quopri
import re
from collections import Counter
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.parser import BytesParser
from email.policy import EmailPolicy
from urllib.parse import unquote_to_bytes

from . import htmltext
from .models import tidy


# Every part takes time, and every line is compared with each part it stands in.
# The deepest of 17,000 real emails has 5 levels.
_MAX_PARTS = 10_000
_MAX_DEEP = 50
_MAX_COMPARED = 10_000_000
_MAX_REOPENED = 5
# Longer headers are cut, but not the ones that say who sent it or how to read it.
_MAX_HEADER = 10_000

# A word that says which letter coding it's in: =?coding?b?text?=
_CODED_RE = re.compile(r"=\?([^?]*)\?([bq])\?([^?]*)\?=", re.I)
# What a part is, such as text/html. Then one more detail about it, up to the
# next semicolon that isn't in quotes, and the names of the details we use.
_KIND_RE = re.compile(r"[\W_]*+([\w!#$&^.+-]++)\s*+/\s*+([\w!#$&^.+-]++)")
_DETAIL_RE = re.compile(r''';((?:[^;"\\]++|\\"?+|"(?:[^"\\]++|\\"?+)*+"?)*+)''')
_DETAIL_NAME_RE = re.compile(r"\s*(boundary|charset|filename|name)(?:\*(\d{1,4}))?(\*?)\s*", re.I)


def _letters(data: bytes, coding: str) -> str:
    """The text in these bytes. Mail programs show a message whose letter
    coding is missing or made up, so it has to be read here too, not skipped."""
    try:
        # These two are for web addresses, and Python needs minutes for a long text in them.
        if coding not in ("us-ascii", "ascii") and codecs.lookup(coding).name not in ("punycode", "idna"):
            return data.decode(coding, "replace")
    except Exception:       # a coding that doesn't exist, or can't be used here
        pass
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


def _as_written(text: str) -> str:
    """Python keeps letters outside plain English as single bytes."""
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def _readable(header: str) -> str:
    """A header the way mail programs show it, with its coded words in letters."""
    def word(match):
        coding, way, text = match.groups()
        try:
            data = (base64.b64decode(text + "===") if way in "bB"
                    else quopri.decodestring(text.encode("utf-8", "replace"), header=True))
        except ValueError:
            return text
        return _letters(data, coding.split("*")[0].lower())

    header = _CODED_RE.sub(word, re.sub(r"\?=\s+=\?", "?==?", header))
    return re.sub(r"[\r\n]+", " ", tidy(header))


def _details(header: str) -> dict[str, str]:
    """The boundary, letter coding and file name in a header. Python's own way
    takes far longer the more there is in it, and stops at a space in a name."""
    found = {}
    # Some leave out the first semicolon.
    header = ";" + re.sub(r"^\s*+([^\s;=]++)\s++(?!=)", r"\1;", header)
    # The second time without quotes, for what stands after one that never ends.
    for text in (header, header.replace('"', "")):
        names = {}
        for detail in _DETAIL_RE.finditer(text):
            name, _, value = detail[1].partition("=")
            if said := _DETAIL_NAME_RE.fullmatch(name):
                # A long name comes in numbered pieces: name*0*=coding'language'text; name*1=more
                names.setdefault(said[1].lower(), {}).setdefault(int(said[2] or 0), (said[3], value.strip()))
        found = {name: _detail(name, pieces) for name, pieces in names.items()} | found
    return found


def _detail(name: str, pieces: dict[int, tuple[str, str]]) -> str:
    coding, data = "", []
    for _, (coded, value) in sorted(pieces.items()):
        if name not in ("filename", "name"):        # one word, or what's in quotes
            value = value[1:].partition('"')[0] if value.startswith('"') else re.match(r'[^\s"]*', value)[0]
        elif '"' in value:
            value = re.sub(r'\\(["\\])|"', r"\1", value)
        else:
            value = re.sub(r"(?<=.)\([^()]*\)$", "", value)      # a note after the name
        if coded and not data and value.count("'") > 1:
            coding, _, value = value.split("'", 2)
        data.append(unquote_to_bytes(value) if coded else value.encode())
    text = _letters(b"".join(data), coding.lower())
    return text if name == "boundary" else text.strip()


class _TooMany(Exception):
    """Python stops reading here."""


class _Part(EmailMessage):
    """An email, or one part of it. Python makes every part with this class and
    asks it what kind it is, so no part can get past the limits."""

    def __init__(self, policy):
        super().__init__(policy)
        self.deep, self.kind, self.details = policy.deep, "", {}
        self.written = ""       # the text before any decoding
        policy.parts.append(self)
        if len(policy.parts) > _MAX_PARTS:
            raise _TooMany

    def attach(self, part):
        super().attach(part)
        part.deep = self.deep + 1

    def set_payload(self, payload, charset=None):
        super().set_payload(payload, charset)
        self.written = payload if isinstance(payload, str) else ""

    def get_content_type(self):
        # Asked once for every part inside this one, so it's kept.
        if not self.kind:
            said = self.get("Content-Type")
            kind = _KIND_RE.match(said or "")
            self.kind = (self.get_default_type() if said is None
                         else f"{kind[1]}/{kind[2]}".lower() if kind else "text/plain")
            if self.deep >= self.policy.deepest and self.kind.startswith(("multipart/", "message/")):
                self.policy.used["cut"] += 1
                self.kind = "text/plain"
        return self.kind

    def get_param(self, param, failobj=None, header="content-type", unquote=True):
        if header not in self.details:
            self.details[header] = _details(self.get(header, ""))
        return self.details[header].get(param, failobj)

    def get_filename(self, failobj=None):
        return self.get_param("filename", "", "content-disposition") or self.get_param("name", "") or failobj


class _Limits(EmailPolicy):
    """The standard email rules, but Python's grammar for headers stays out: it
    takes minutes for some, and gives up on others that mail programs show.
    `used` counts what had to be cut. `seen` keeps each header once it's read,
    because Python asks for it again at every use."""

    message_factory = _Part
    used: Counter | None = None
    seen: dict | None = None
    parts: list | None = None
    deep: int = 0
    deepest: int = _MAX_DEEP

    def header_fetch_parse(self, name, value):
        key = name.lower(), value
        if key not in self.seen:
            self.seen[key] = self._read(*key)
        return self.seen[key]

    def _read(self, name, value):
        value = _as_written(re.sub(r"[\r\n]+", "", value))
        if name == "content-transfer-encoding":
            return (re.findall(r"[\w-]+", _readable(value)) or [""])[0]
        if name.startswith("content-"):
            return _readable(value)
        self.used["cut"] += len(value) > _MAX_HEADER
        return _readable(value[:_MAX_HEADER])


def _parse(raw: bytes, policy: _Limits) -> EmailMessage:
    first = len(policy.parts)
    try:
        return BytesParser(policy=policy).parsebytes(raw)
    except _TooMany:
        policy.used["cut"] += 1
    for part in policy.parts[first:]:
        if not part.is_multipart():
            part.set_payload(part.written)      # the last ones have none yet
    return policy.parts[first]


def read_message(raw: bytes) -> EmailMessage:
    """The message. Its policy.used["cut"] says whether it was too much to read in full."""
    lines = 1 + raw.count(b"\n") + raw.count(b"\r")
    deepest = max(1, min(_MAX_DEEP, _MAX_COMPARED // lines))
    return _parse(raw, _Limits(used=Counter(), seen={}, parts=[], deepest=deepest))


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
    forwarded: bool = False          # Resent-*/X-Forwarded-* headers present
    auth_earlier_pass: bool = False  # an earlier hop saw SPF+DKIM pass
    proven_domains: tuple[str, ...] = ()  # domains a passing sign-in check names
    cut: bool = False                # too long or too tangled to read in full
    attachments: list[dict] = field(default_factory=list)
    attachment_blobs: list[dict] = field(default_factory=list)
    images: list[dict] = field(default_factory=list)  # {filename, data} for OCR
    raw: bytes = b""


_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)
_CLIENT_IP_RE = re.compile(r"client-ip[=\s]+([0-9a-f.:]+)", re.I)
_SENDER_IP_RE = re.compile(r"sender IP(?: is)?\s+([0-9a-f.:]+)", re.I)
_RECEIVED_IP_RE = re.compile(r"[\[\(]([0-9]{1,3}(?:\.[0-9]{1,3}){3})[\]\)]")


def _is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast)


def _auth_results(msg: EmailMessage) -> dict[str, str]:
    """Combine Authentication-Results / Received-SPF headers into one view."""
    results = {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown"}
    details = {"spf": "", "dkim": "", "dmarc": ""}

    for header in msg.get_all("Authentication-Results", []):
        for mech, outcome in _AUTH_RE.findall(header):
            mech = mech.lower()
            if results.get(mech) in ("unknown", "none"):
                results[mech] = outcome.lower()
                details[mech] = header.strip()

    received_spf = msg.get("Received-SPF", "").strip()
    if received_spf and results["spf"] == "unknown":
        results["spf"] = received_spf.split()[0].strip(";").lower()
        details["spf"] = received_spf
    elif received_spf and not details["spf"]:
        details["spf"] = received_spf

    return {**results, **{f"{k}_detail": v for k, v in details.items()}}


# Comments and quoted text can hold words the sender chose, such as an address
# that spells out "dkim=pass".
_FREE_TEXT_RE = re.compile(r'\([^()]*\)|"[^"]*"')
_PASSED_RE = re.compile(r"\s*(?:spf|dkim|dmarc)\s*=\s*pass\b", re.I)
_PROVEN_RE = re.compile(r"\b(?:header\.(?:d|i|from)|smtp\.mailfrom)\s*=\s*(?:[^\s;@]*@)?"
                        r"([a-z0-9.-]+)", re.I)


def _proven_domains(msg: EmailMessage) -> tuple[str, ...]:
    """The domains that SPF, DKIM or DMARC passed for. Only the newest header
    counts: the mailbox wrote that one, and the sender may have written the
    older ones."""
    newest = str(msg.get("Authentication-Results", ""))[:5000]
    found = []
    for part in _FREE_TEXT_RE.sub(" ", newest).split(";"):
        if _PASSED_RE.match(part):
            found += [d.lower().strip(".") for d in _PROVEN_RE.findall(part)]
    return tuple(dict.fromkeys(found))


def _earlier_hop_pass(msg: EmailMessage) -> bool:
    """True if ANY Authentication-Results header records SPF and DKIM both
    passing. That's the signature of a message that authenticated fine at an
    earlier hop and only 'failed' because it was forwarded afterwards."""
    for header in msg.get_all("Authentication-Results", []):
        hop = {m.lower(): r.lower() for m, r in _AUTH_RE.findall(header)}
        if hop.get("spf") == "pass" and hop.get("dkim") == "pass":
            return True
    return False


def _is_forwarded(msg: EmailMessage) -> bool:
    return any(msg.get(h) for h in
               ("Resent-From", "Resent-To", "Resent-Message-ID",
                "X-Forwarded-For", "X-Forwarded-Encrypted"))


def _sender_ip(msg: EmailMessage) -> str:
    """Best-guess originating public IP.

    If an earlier hop recorded a clean SPF+DKIM pass (the message was
    forwarded afterwards), that hop's IP is the true origin and is
    preferred over any later one. Otherwise a forwarded message's
    reputation check ends up looking at whichever mailbox provider
    relayed it last (often a shared ESP IP used by millions of other
    tenants), which says nothing about who actually sent it.
    Preference order: authenticated-origin hop, then explicit client-ip /
    "sender IP" annotations, then the earliest Received hop that carries
    a public address.
    """
    for header in msg.get_all("Authentication-Results", []):
        hop = {m.lower(): r.lower() for m, r in _AUTH_RE.findall(header)}
        if hop.get("spf") == "pass" and hop.get("dkim") == "pass":
            m = _CLIENT_IP_RE.search(header) or _SENDER_IP_RE.search(header)
            if m and _is_public_ip(m.group(1)):
                return m.group(1)

    for header in msg.get_all("Received-SPF", []) + msg.get_all("Authentication-Results", []):
        m = _CLIENT_IP_RE.search(header) or _SENDER_IP_RE.search(header)
        if m and _is_public_ip(m.group(1)):
            return m.group(1)

    originating = msg.get("X-Originating-IP", "").strip("[] ")
    if _is_public_ip(originating):
        return originating

    for received in reversed(msg.get_all("Received", [])):
        for ip in _RECEIVED_IP_RE.findall(received):
            if _is_public_ip(ip):
                return ip
    return ""


# Words in quotes, in round brackets or in coded letters are a name, not the address.
_ASIDE_RE = re.compile(r'"[^"]*+"|\([^()]*+\)|=\?[^?]*\?[bq]\?[^?]*\?=', re.I)
_ESCAPED_RE = re.compile(r'\\["\\()]')
_LAST_RE = re.compile(r"<[^<>]*+>(?=[\s,;]*+$)")
_BRACKETS_RE = re.compile(r"<[^<>]*+>?")
_WORD_RE = re.compile(r'[^\s<>"(),;]++')


def _person(msg: EmailMessage, header: str) -> tuple[str, str]:
    """The name and the address in From, Reply-To or Return-Path. Python finds
    no address when there's a comma in the name ("Smith, John <john@...>"), and
    the wrong one when the name looks like an address itself."""
    said = next((value for name, value in msg.raw_items() if name.lower() == header), "")
    said = _as_written(re.sub(r"[\r\n]+", "", said))
    if not _LAST_RE.search(said):
        said = said[:_MAX_HEADER]
    shown = _readable(said)
    plain = _ASIDE_RE.sub(lambda aside: "_" * len(aside[0]), _ESCAPED_RE.sub("__", said[:_MAX_HEADER]))
    name, address = said, ""
    for text, seen, pattern in ((said, said, _LAST_RE), (said, plain, _BRACKETS_RE), (said, plain, _WORD_RE),
                                (shown, shown, _BRACKETS_RE), (shown, shown, _WORD_RE)):
        if found := [match.span() for match in pattern.finditer(seen) if "@" in match[0]]:
            start, end = found[-1]
            name, address = f"{text[:start]} {text[end:]}", text[start:end].strip("<> ")
            break
    name = " ".join(_readable(re.sub(r'\\(["\\])|"', r"\1", name[:_MAX_HEADER])).split()).strip(" ,;")
    return re.sub(r"^\((.*)\)$", r"\1", name), re.sub(r'^"([^"]*)"$', r"\1", address).lower()


def _part_text(part: EmailMessage) -> str:
    text = _letters(part.get_payload(decode=True) or b"", str(part.get_content_charset() or "us-ascii").lower())
    if part.written.count(" ") > 2 * text.count(" "):
        text += "\n" + _as_written(part.written)      # it said it's coded, and these are plain words
    return text


# What the top of an email says. Only its source has the second kind: they're
# not on screen.
_PLAIN_HEADERS = {b"from", b"to", b"subject", b"date", b"reply-to", b"sender", b"cc"}
_SOURCE_HEADERS = {b"received", b"delivered-to", b"return-path", b"message-id", b"mime-version",
                   b"content-type", b"content-transfer-encoding", b"dkim-signature", b"received-spf",
                   b"authentication-results", b"arc-seal", b"x-received"}
# The other names that can only be headers. A line such as "Urgent: ..." could be words.
_OTHER_HEADER_RE = re.compile(
    r"(?:x|arc|resent|content|dkim|domainkey|authentication-results|ironport|bimi)-.*|"
    r"list-(?:id|unsubscribe|unsubscribe-post|subscribe|post|help|archive|owner)|"
    r"thread-(?:topic|index)|(?:errors|in-reply|envelope|mail-followup|mail-reply|disposition-notification|"
    r"return-receipt)-to|references|bcc|precedence|importance|priority|sensitivity|feedback-id|user-agent|"
    r"organization|mailing-list|accept-language|auto-submitted|delivery-date|cfbl-address|msip_labels", re.I)
_EMPTY_RE = re.compile(rb"(?:\s+|\xef\xbb\xbf)*")      # empty lines, and the mark some files start with
_LINE_RE = re.compile(rb"^(?:([!-9;-~]+)[ \t]*:|[ \t]+)?", re.M)
# The line a mailbox file puts above each email: "From a@b.example Thu Dec 17 10:00:00 2026"
_MAILBOX_RE = re.compile(rb">?From \S+ +(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),? [\w ]{0,12}\d\d?:\d\d[\w:+ -]{0,30}\r?\n")
# Gmail's own lines, like "SPF: PASS with IP 192.0.2.1 Learn more". Nobody is shouting there.
_GMAIL_RE = re.compile(rb"^(?:SPF|DKIM|DMARC):?\s+'?[A-Z]+'?(?: with (?:IP|domain) \S+)?(?:\s+Learn more)?\s*$", re.M)
_MAX_ABOVE = 200_000


def _find_source(raw: bytes) -> tuple[bytes, bytes]:
    """What was pasted, split into the words above the email and the email.
    People copy more than the source: an empty line, their own note, or the top
    of Gmail's "Show original" page. Python would find no headers then, and
    leave the message coded. Others paste only the words."""
    text = raw[_EMPTY_RE.match(raw).end():]
    if b"\n" not in text:
        text = text.replace(b"\r", b"\n")
    mailbox = _MAILBOX_RE.match(text)
    text = text[mailbox.end():] if mailbox else text
    start, names, top = 0, set(), True      # top: only headers so far
    end = len(text) if len(text) <= _MAX_ABOVE else max(0, text.rfind(b"\n", 0, _MAX_ABOVE)) or _MAX_ABOVE
    for line in _LINE_RE.finditer(text, 0, end):
        if name := (line[1] or b"").lower():
            start = start if names else line.start()
            names.add(name)
            if (top and name in _PLAIN_HEADERS | _SOURCE_HEADERS
                    or b"from" in names and len(names & _SOURCE_HEADERS) > 1):
                return _GMAIL_RE.sub(b"", text[:start]), text[start:]
        elif not line[0]:
            names, top = set(), False
    if top and len(text) > _MAX_ABOVE:
        return b"", text
    # With an empty line first, "Reminder: your parcel..." isn't a header.
    return b"", b"\n" + text


def _lines_taken_for_headers(msg: EmailMessage) -> str:
    """The lines that can be words, such as "Link: ...": above the first real
    header, or anywhere in an email that was copied from the screen."""
    items = [(name, name.lower().encode(), value) for name, value in msg.raw_items()]
    source, top, lines = any(key in _SOURCE_HEADERS for _, key, _ in items), True, []
    for name, key, value in items:
        plain = key in _PLAIN_HEADERS
        known = plain or key in _SOURCE_HEADERS or bool(_OTHER_HEADER_RE.fullmatch(name))
        if plain and "://" in value and not source or not known and (top or not source):
            lines.append(f"{name}:{'' if value.startswith('//') else ' '}{value}")
        top = top and not known
    return _as_written("\n".join(lines))


def _open_parts(msg: EmailMessage) -> None:
    """A line between two parts only has to start with the boundary (RFC 2046).
    Python wants the whole line to match, and then finds no parts at all."""
    used = msg.policy.used
    for part in msg.walk():
        boundary = part.get_boundary() if part.get_content_maintype() == "multipart" else None
        if not boundary or part.is_multipart() or f"--{boundary}" not in part.written:
            continue
        used["reopened"] += 1
        if used["reopened"] > _MAX_REOPENED:
            used["cut"] += 1
            continue
        body = re.sub(f"^--{re.escape(boundary)}.*", "--part", part.written, flags=re.M)
        body = "Content-Type: multipart/mixed; boundary=part\n\n" + body
        again = _parse(body.encode("utf-8", "surrogateescape"), part.policy.clone(deep=part.deep))
        if again.is_multipart():
            part.set_payload(again.get_payload())


_PAGES = ("text/html", "application/xhtml+xml")
# A link, an address or a phone number.
_CONTACT_RE = re.compile(r"://|@|\d[\d ().-]{5,}\d")


def _read_parts(part: EmailMessage, texts: list, pages: list, hidden: list) -> tuple[bool, str]:
    """Read every part a mail program puts on screen into the three lists: a
    scam can stand in the second part, or in a message inside this one. Returns
    whether a page (HTML) shows something, and all the words that show."""
    if part.is_multipart():
        shown = [_read_parts(p, texts, pages, hidden) for p in part.get_payload()]
        if part.get_content_type() == "multipart/alternative":
            # The same words more than once, best version last. The plain ones
            # before the page aren't on screen.
            shown = shown[next((n for n, (page, _) in enumerate(shown) if page), 0):]
        for words in (part.preamble, part.epilogue):
            # Mail programs don't show what stands around the parts. But someone
            # may have pasted words that only look like an email.
            if words and _CONTACT_RE.search(words):
                texts.append(_as_written(words))
                shown.append((False, texts[-1]))
        return any(page for page, _ in shown), "\n\n".join(words for _, words in shown if words)
    page = part.get_content_type() in _PAGES
    # Mail programs show a part that has a name too, unless it's called an attachment.
    file = part.get_filename() and "attachment" in (part.get_content_disposition() or "")
    # A multipart without any parts is only text.
    if file or not (page or part.get_content_maintype() in ("text", "multipart")):
        return False, ""
    try:
        content = _part_text(part)
    except Exception:
        return False, ""
    if page:
        pages.append(content)
        words, unseen = htmltext.read(content)
        hidden.append(unseen)
        return bool(words), words
    if part.get_content_type() == "text/plain" or part.get_content_maintype() == "multipart":
        texts.append(content)
        return False, content if content.strip() else ""
    return False, ""


_MAX_ATTACHMENT_BLOBS = 10
_MAX_ATTACHMENT_BYTES = 10_000_000


def _extract_attachments(msg: EmailMessage) -> tuple[list[dict], list[dict]]:
    meta: list[dict] = []
    blobs: list[dict] = []
    for part in msg.walk():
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


def _attachments(msg: EmailMessage) -> list[dict]:
    meta, _ = _extract_attachments(msg)
    return meta


def _images(msg: EmailMessage) -> list[dict]:
    """Attached AND inline images (inline ones usually have no filename)."""
    out = []
    for part in msg.walk():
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
    _open_parts(msg)

    from_display, from_addr = _person(msg, "from")
    auth = _auth_results(msg)
    texts, pages, hidden = [], [], []
    _, seen = _read_parts(msg, texts, pages, hidden)
    if not (seen + "".join(pages)).strip():
        # A part can say it's a picture and hold words. A real one has no spaces, or zero bytes.
        texts += [_as_written(part.written) for part in msg.walk() if (part is msg or not part.get_filename())
                  and " " in part.written.strip() and "\0" not in part.written]
        seen = "\n\n".join(texts)
    if extra := f"{above.decode('utf-8', 'replace')}\n{_lines_taken_for_headers(msg)}".strip():
        texts.append(extra)
        seen = f"{seen}\n\n{extra}".strip()
    unseen = "\n".join(filter(None, hidden))
    att_meta, att_blobs = _extract_attachments(msg)

    return ParsedEmail(**tidy(dict(
        from_display=from_display,
        from_addr=from_addr,
        reply_to=_person(msg, "reply-to")[1],
        return_path=_person(msg, "return-path")[1],
        subject=msg.get("Subject", ""),
        date=msg.get("Date", ""),
        sender_ip=_sender_ip(msg),
        spf=auth["spf"],
        dkim=auth["dkim"],
        dmarc=auth["dmarc"],
        spf_detail=auth["spf_detail"],
        dkim_detail=auth["dkim_detail"],
        dmarc_detail=auth["dmarc_detail"],
        body_text="\n\n".join(texts),
        pages=tuple(pages),
        body_seen=seen or unseen,
        body_hidden=unseen,
        forwarded=_is_forwarded(msg),
        auth_earlier_pass=_earlier_hop_pass(msg),
        proven_domains=_proven_domains(msg),
        attachments=att_meta,
        attachment_blobs=att_blobs,
        images=_images(msg),
        raw=raw,
        cut=msg.policy.used["cut"] > 0,
    )))

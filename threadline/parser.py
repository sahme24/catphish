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
from email.utils import parseaddr
from itertools import islice
from urllib.parse import quote, unquote_to_bytes

from . import htmltext
from .models import tidy


# Python reads addresses and file details with a full grammar, and that takes
# far longer as they grow: a few thousand quote marks take seconds. Real ones
# stay well under these limits.
_GRAMMAR = {"from", "sender", "reply-to", "return-path", "resent-from", "resent-to",
            "resent-message-id", "message-id", "mime-version", "content-type",
            "content-disposition", "content-transfer-encoding"}
_MAX_GRAMMAR = 2500         # a long file name in Japanese, encoded, comes close
_MAX_MARKS = 40             # quote marks and semicolons
_MAX_BRACKETS = 40          # nested ones also run Python out of stack
_MAX_OTHER = 10_000
_MAX_READ = 100_000         # all of them together. The most in a real email is 4,274
_MAX_HEADERS = 2000
_MAX_BROKEN = 50            # headers read a second time
# A part inside a part is slow too: every line is compared with each of them.
# The most in 17,000 real emails is 5.
_MAX_CONTAINERS = 50
_MAX_COMPARED = 2_000_000
_MAX_PARTS = 10_000

# Words and names that say which letter coding they're in: =?coding?b?text?=
# and filename*=coding'language'text
_CODED_WORD_RE = re.compile(r"=\?([^?]*)\?([bq])\?([^?]*)\?=", re.I)
_CODED_VALUE_RE = re.compile(r"""(\*\s*=\s*"?)([^\s"';]{0,60})'[^\s"';]{0,60}'([^\s";]*)""")


def _decoded(data: bytes, coding: str) -> bytes:
    """The same words in UTF-8, on one line."""
    try:
        words = data.decode(coding.split("*")[0], "replace")
    except Exception:       # a coding that doesn't exist, or can't be used here
        words = data.decode("utf-8", "replace")
    return re.sub(r"[\r\n]+", " ", tidy(words)).encode()


def _in_utf8(header: str) -> str:
    """The same header with every coded word and name in UTF-8."""
    def word(match):
        coding, way, text = match.groups()
        try:
            data = (base64.b64decode(text + "===") if way in "bB"
                    else quopri.decodestring(text.encode("utf-8", "replace"), header=True))
        except ValueError:
            data = b""
        return "=?utf-8?b?" + base64.b64encode(_decoded(data, coding)).decode() + "?="

    def value(match):
        start, coding, text = match.groups()
        return start + "utf-8''" + quote(_decoded(unquote_to_bytes(text), coding), safe="")

    return _CODED_VALUE_RE.sub(value, _CODED_WORD_RE.sub(word, tidy(header)))


class _Limits(EmailPolicy):
    """The standard email rules, with a limit on the headers this app reads.
    `used` counts what there was so far, and what had to be cut. `seen` keeps
    each header once it's read, because Python reads it again at every use."""

    used: Counter | None = None
    seen: dict | None = None

    def header_source_parse(self, sourcelines):
        name, value = super().header_source_parse(sourcelines)
        self.used["headers"] += 1
        if self.used["headers"] > _MAX_HEADERS:
            self.used["cut"] += 1
            return name, ""
        if name.lower() == "content-type" and str(self.header_fetch_parse(name, value)).lower().startswith(
                ("multipart/", "message/")):
            self.used["containers"] += 1
            if self.used["containers"] > _MAX_CONTAINERS:
                self.used["cut"] += 1
                return name, "text/plain"
        return name, value

    def header_fetch_parse(self, name, value):
        key = name, value
        if key not in self.seen:
            self.seen[key] = self._read(name, value)
        return self.seen[key]

    def _read(self, name, value):
        if name.lower() not in _GRAMMAR:
            short = value[:_MAX_OTHER]
        elif (len(value) > _MAX_GRAMMAR or value.count("(") > _MAX_BRACKETS
                or value.count('"') + value.count(";") > _MAX_MARKS):
            short = re.sub(r'["();]', " ", value[:_MAX_GRAMMAR])
        else:
            short = value
        self.used["read"] += len(short)
        if self.used["read"] > _MAX_READ:
            short = ""
        self.used["cut"] += short != value
        # Python gives up on some headers that mail programs show without
        # trouble, such as a sender's name with a line end in it.
        try:
            return super().header_fetch_parse(name, short)
        except Exception:
            self.used["broken"] += 1
        try:
            if self.used["broken"] <= _MAX_BROKEN:
                return super().header_fetch_parse(name, _in_utf8(short))
        except Exception:
            pass
        self.used["cut"] += 1
        return ""


_LINE_END_RE = re.compile(rb"\r\n?|\n")
_PART_RE = re.compile(rb"[\r\n]--")


def read_message(raw: bytes) -> EmailMessage:
    """The message. Its policy.used["cut"] says whether we left any of it out."""
    policy = _Limits(used=Counter(), seen={})
    lines = _MAX_COMPARED // min(_MAX_CONTAINERS, 1 + raw.lower().count(b"content-type:"))
    for each, most in (_LINE_END_RE, lines), (_PART_RE, _MAX_PARTS):
        if end := next(islice(each.finditer(raw), most, None), None):
            raw = raw[:end.start()]
            policy.used["cut"] += 1
    return BytesParser(policy=policy).parsebytes(raw)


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


def _part_text(part: EmailMessage) -> str:
    """The text of one part. Mail programs show a message whose letter coding
    is missing or made up, so it has to be read here too, not skipped."""
    charset = str(part.get_content_charset() or "us-ascii").lower()
    payload = part.get_payload(decode=True) or b""
    try:
        # Punycode is for web addresses, and Python needs minutes for a long text in it.
        if charset not in ("us-ascii", "ascii") and codecs.lookup(charset).name != "punycode":
            return payload.decode(charset, "replace")
    except Exception:       # a coding that doesn't exist, or can't be used here
        pass
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError:
        return payload.decode("cp1252", "replace")


# What the top of an email says. Only its source has the second kind: they're
# not on screen.
_PLAIN_HEADERS = {b"from", b"to", b"subject", b"date", b"reply-to", b"sender", b"cc"}
_SOURCE_HEADERS = {b"received", b"delivered-to", b"return-path", b"message-id", b"mime-version",
                   b"content-type", b"content-transfer-encoding", b"dkim-signature", b"received-spf",
                   b"authentication-results", b"arc-seal", b"x-received"}
_EMPTY_RE = re.compile(rb"(?:\s+|\xef\xbb\xbf)*")      # empty lines, and the mark some files start with
_LINE_RE = re.compile(rb"^(?:([!-9;-~]+)[ \t]*:|[ \t]+)?", re.M)
_MAILBOX_RE = re.compile(rb">?From ")                  # the line a mailbox file puts above each email
# Gmail's own lines, like "SPF: PASS with IP 192.0.2.1 Learn more". Nobody is shouting there.
_GMAIL_RE = re.compile(rb"^(?:SPF|DKIM|DMARC):?\s+'?[A-Z]+'?(?: with (?:IP|domain) \S+)?(?:\s+Learn more)?\s*$", re.M)
_MAX_ABOVE = 200_000


def _find_source(raw: bytes) -> tuple[bytes, bytes]:
    """What was pasted, split into the words above the email and the email.
    People copy more than the source: an empty line, their own note, or the top
    of Gmail's "Show original" page. Python would find no headers then, and
    leave the message coded. Others paste only the words."""
    text = raw[_EMPTY_RE.match(raw).end():]
    start, names, top = 0, set(), True      # top: only headers so far
    for line in _LINE_RE.finditer(text, 0, _MAX_ABOVE):
        name = (line[1] or b"").lower()
        known = name in _PLAIN_HEADERS | _SOURCE_HEADERS
        # A link or "Urgent: ..." right above the first header is a word.
        if name and (names or known or name.startswith((b"x-", b"arc-"))):
            start = start if names else line.start()
            names.add(name)
            if top and known or b"from" in names and len(names & _SOURCE_HEADERS) > 1:
                return _GMAIL_RE.sub(b"", text[:start]), text[start:]
        elif not line[0] and (line.start() or not _MAILBOX_RE.match(text)):
            names, top = set(), False
    if top and len(text) > _MAX_ABOVE:
        return b"", text
    # With an empty line first, "Reminder: your parcel..." isn't a header.
    return b"", b"\n" + text


def _lines_taken_for_headers(msg: EmailMessage) -> str:
    """In an email copied from the screen, a line such as "Link: ..." at the top
    is part of the message."""
    if any(name.lower().encode() in _SOURCE_HEADERS for name in msg.keys()):
        return ""
    lines = [f"{name}:{'' if value.startswith('//') else ' '}{value}" for name, value in msg.raw_items()
             if name.lower().encode() not in _PLAIN_HEADERS or "://" in value]
    return "\n".join(lines).encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def _open_parts(msg: EmailMessage) -> None:
    """A line between two parts only has to start with the boundary (RFC 2046).
    Python wants the whole line to match, and then finds no parts at all."""
    for part in msg.walk():
        boundary = part.get_boundary() if part.get_content_maintype() == "multipart" else None
        if not boundary or part.is_multipart():
            continue
        body, marks = re.subn(f"^--{re.escape(boundary)}.*", "--part", part.get_payload() or "", flags=re.M)
        if marks:
            body = "Content-Type: multipart/mixed; boundary=part\n\n" + body
            part.set_payload(BytesParser(policy=part.policy).parsebytes(
                body.encode("utf-8", "surrogateescape")).get_payload())


_PAGES = ("text/html", "application/xhtml+xml")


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
        return any(page for page, _ in shown), "\n\n".join(words for _, words in shown if words)
    page = part.get_content_type() in _PAGES
    # A multipart without any parts is only text.
    if not (page or part.get_content_maintype() in ("text", "multipart")) or part.get_filename():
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

    from_display, from_addr = parseaddr(str(msg.get("From", "")))
    _, reply_to = parseaddr(str(msg.get("Reply-To", "")))
    _, return_path = parseaddr(str(msg.get("Return-Path", "")))
    auth = _auth_results(msg)
    texts, pages, hidden = [], [], []
    _, seen = _read_parts(msg, texts, pages, hidden)
    if extra := f"{above.decode('utf-8', 'replace')}\n{_lines_taken_for_headers(msg)}".strip():
        texts.append(extra)
        seen = f"{seen}\n\n{extra}".strip()
    unseen = "\n".join(filter(None, hidden))
    att_meta, att_blobs = _extract_attachments(msg)

    return ParsedEmail(**tidy(dict(
        from_display=from_display,
        from_addr=from_addr.lower(),
        reply_to=reply_to.lower(),
        return_path=return_path.lower(),
        subject=str(msg.get("Subject", "")),
        date=str(msg.get("Date", "")),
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

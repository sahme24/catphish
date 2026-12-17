"""Raw email parsing: headers, auth results, sender IP, body, attachments."""

from __future__ import annotations

import codecs
import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.parser import BytesParser
from email.policy import EmailPolicy
from email.utils import parseaddr

from . import htmltext


# Python reads addresses and file details with a full grammar, and that takes
# far longer as they grow: a few thousand quote marks take seconds. Real ones
# stay well under these limits.
_GRAMMAR = {"from", "sender", "reply-to", "return-path", "resent-from", "resent-to",
            "resent-message-id", "message-id", "mime-version", "content-type",
            "content-disposition", "content-transfer-encoding"}
_MAX_GRAMMAR = 2500         # a long file name in Japanese, encoded, comes close
_MAX_GRAMMAR_TOTAL = 100_000  # all of them together
_MAX_MARKS = 40             # quote marks and semicolons
_MAX_BRACKETS = 40          # nested ones also run Python out of stack
_MAX_OTHER = 10_000


class _Limits(EmailPolicy):
    """The standard email rules, with a limit on the headers this app reads.
    `used` is [grammar characters so far, headers cut]. `seen` keeps each
    header once it's read, because Python reads it again at every use."""

    used: list | None = None
    seen: dict | None = None

    def header_source_parse(self, sourcelines):
        name, value = super().header_source_parse(sourcelines)
        key, size = name.lower(), len(value)
        if key in ("to", "cc", "bcc"):      # never read, and long ones are normal
            return name, value
        if key not in _GRAMMAR:
            if size > _MAX_OTHER:
                self.used[1] += 1
            return name, value[:_MAX_OTHER]
        self.used[0] += size
        if (size > _MAX_GRAMMAR or value.count("(") > _MAX_BRACKETS
                or value.count('"') + value.count(";") > _MAX_MARKS):
            self.used[1] += 1
            value = re.sub(r'["();]', " ", value[:_MAX_GRAMMAR])
        if self.used[0] > _MAX_GRAMMAR_TOTAL:
            self.used[1] += 1
            value = ""
        return name, value

    def header_fetch_parse(self, name, value):
        key = name, value
        if key not in self.seen:
            self.seen[key] = super().header_fetch_parse(name, value)
        return self.seen[key]


def read_message(raw: bytes) -> tuple[EmailMessage, bool]:
    """The message, and whether any of its headers had to be cut."""
    used = [0, 0]
    return BytesParser(policy=_Limits(used=used, seen={})).parsebytes(raw), used[1] > 0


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
    body_html: str
    body_seen: str = ""              # what shows on screen: the HTML if there is any
    body_hidden: str = ""            # text the HTML hides from the reader
    forwarded: bool = False          # Resent-*/X-Forwarded-* headers present
    auth_earlier_pass: bool = False  # an earlier hop saw SPF+DKIM pass
    proven_domains: tuple[str, ...] = ()  # domains a passing sign-in check names
    headers_cut: bool = False        # a header was too long to read in full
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
    try:
        # Punycode is for web addresses, and Python needs minutes for a long text in it.
        if charset not in ("us-ascii", "ascii") and codecs.lookup(charset).name != "punycode":
            return part.get_content()
    except Exception:       # a coding that doesn't exist, or a broken part
        pass
    payload = part.get_payload(decode=True) or b""
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError:
        return payload.decode("cp1252", "replace")


def _bodies(msg: EmailMessage) -> tuple[str, str]:
    text, html = "", ""
    for part in msg.walk():
        if part.get_content_maintype() != "text" or part.get_filename():
            continue
        try:
            content = _part_text(part)
        except Exception:
            continue
        if part.get_content_subtype() == "plain" and not text:
            text = content
        elif part.get_content_subtype() == "html" and not html:
            html = content
    return text, html


_MAX_ATTACHMENT_BLOBS = 10
_MAX_ATTACHMENT_BYTES = 10_000_000


def _extract_attachments(msg: EmailMessage) -> tuple[list[dict], list[dict]]:
    meta: list[dict] = []
    blobs: list[dict] = []
    for part in msg.walk():
        filename = part.get_filename()
        if not filename:
            continue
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
    msg, cut = read_message(raw)

    from_display, from_addr = parseaddr(str(msg.get("From", "")))
    _, reply_to = parseaddr(str(msg.get("Reply-To", "")))
    _, return_path = parseaddr(str(msg.get("Return-Path", "")))
    auth = _auth_results(msg)
    text, html = _bodies(msg)
    seen, hidden = htmltext.read(html) if html else ("", "")
    att_meta, att_blobs = _extract_attachments(msg)

    return ParsedEmail(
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
        body_text=text,
        body_html=html,
        # An HTML part can be all pictures, so fall back to the plain copy.
        body_seen=next((t for t in (seen, text, hidden) if t.strip()), ""),
        body_hidden=hidden,
        forwarded=_is_forwarded(msg),
        auth_earlier_pass=_earlier_hop_pass(msg),
        proven_domains=_proven_domains(msg),
        headers_cut=cut,
        attachments=att_meta,
        attachment_blobs=att_blobs,
        images=_images(msg),
        raw=raw,
    )

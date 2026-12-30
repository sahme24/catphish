"""Email checks ported from Sublime Security's open detection rules.

Source: https://github.com/sublime-security/sublime-rules (MIT licence,
Copyright (c) 2025 Sublime Security), detection-rules/ at commit fed3decb2f
(the full commit is in NOTICE). Each check below is our own Python rewrite of
one rule's logic. Only rules that need nothing Sublime hosts were taken: no
machine-learning models, no sender or organisation profiles, no beta lookups
and no lists we can't rebuild here. Where a rule leaned on a Sublime list of
free mail providers we use our own (auth.FREEMAIL).

Every check keeps the rule's id and name, so a finding can be traced back to
the rule it came from. Weights follow the rest of the scanner: a score of 20
flags a message, so only the rules that catch hidden code or a link broken up
to fool filters can flag a message alone. The others add up with other signs.
"""

from __future__ import annotations

import html
import re
import unicodedata
from dataclasses import dataclass
from typing import Callable
from urllib.parse import parse_qsl, urlsplit

from .auth import FREEMAIL
from .disguise import _OTHER_ALPHABETS
from .models import BAD, WARN, Finding
from .parser import ParsedEmail
from .urlscan import _registered_domain, _with_slashes

SOURCE = "sublime-security/sublime-rules"
SOURCE_COMMIT = "fed3decb2f"

# Weights. SUSPICIOUS starts at 20, so every tier but STRONG stays below it.
STRONG = 20   # hidden code or a link built to fool filters: enough alone
HIGH = 15     # rules Sublime rates high
MEDIUM = 10   # rules Sublime rates medium
LOW = 5       # weak alone, or a sign another check already counts
LOW_PLUS = 8  # a weak sign that another check may also count
MOST = 40     # the most all of these rules together can add

_MOST_HTML = 400_000  # characters of HTML looked at, so a huge page stays quick
_MOST_LINKS = 300     # links looked at
_MOST_BLOCKS = 50     # scripts or hidden blocks looked at


@dataclass(frozen=True)
class Rule:
    id: str          # the Sublime rule id
    name: str        # the Sublime rule name
    weight: int
    category: str    # where it shows in "What we checked": url, content, domain or attachment
    title: str       # plain words, shown to the person
    detail: str
    check: Callable[["_Mail"], bool]


class _Mail:
    """The parts of a message the rules read, worked out once."""

    def __init__(self, email: ParsedEmail) -> None:
        self.email = email
        self.subject = email.subject or ""
        self.text = email.body_seen or email.body_text or ""
        self.html = "\n".join(email.pages)[:_MOST_HTML]
        self.lower_html = self.html.lower()
        self.lower_text = self.text.lower()
        self.plain = email.body_text or ""
        self.sender = (email.from_addr or "").lower()
        self.local, _, self.domain = self.sender.rpartition("@")
        self.root = _registered_domain(self.domain)
        self.display = email.from_display or ""
        self.headers = _headers(email.raw)
        hrefs = [html.unescape(m.group(2)) for _, m in zip(range(_MOST_LINKS), re.finditer(
            r"""href\s*=\s*(["'])(.*?)\1""", self.html, re.I | re.S))]
        self.hrefs = [h.strip() for h in hrefs if h.strip()]
        written = re.findall(r"https?:[^\s<>\"']+", self.plain, re.I)[:_MOST_LINKS]
        self.links = [h for h in self.hrefs if re.match(r"(?:https?:|//)", h, re.I)]
        self.links += [u for u in written if u not in self.links]
        self.web = [_split(u) for u in self.links]
        self.web = [p for p in self.web if p is not None]
        self.attachments = [str(a.get("filename") or "") for a in email.attachments]

    def header(self, name: str) -> str:
        return (self.headers.get(name.lower()) or [""])[0]


def _headers(raw: bytes) -> dict[str, list[str]]:
    """The top headers, unfolded. Missing or odd headers just give nothing."""
    top = raw[:65536].replace(b"\r\n", b"\n").split(b"\n\n", 1)[0].decode("utf-8", "replace")
    found: dict[str, list[str]] = {}
    name = ""
    for line in top.split("\n"):
        if line[:1] in (" ", "\t") and name:
            found[name][-1] += " " + line.strip()
        elif ":" in line:
            name, value = line.split(":", 1)
            name = name.strip().lower()
            found.setdefault(name, []).append(value.strip())
        else:
            name = ""
    return found


def _split(url: str):
    try:
        parts = urlsplit(_with_slashes(url if not url.startswith("//") else "https:" + url))
        parts.port  # noqa: B018 (raises on a broken port)
        return parts
    except ValueError:
        return None


def _host(parts) -> str:
    try:
        return (parts.hostname or "").lower()
    except ValueError:
        return ""


def _any(*patterns: str, flags: int = re.I) -> Callable[[str], bool]:
    def test(text: str) -> bool:
        return any(re.search(p, text, flags) for p in patterns)
    return test


# These give the same answers as one long pattern would, and read the text once.

def _in_order(text: str, first: str, *parts: str) -> bool:
    """True if one line holds every part, each after the one before."""
    for line in re.finditer(rf"(?:{first})(.*)", text, re.I):
        rest = line[1]
        for part in parts:
            found = re.search(part, rest, re.I)
            if not found:
                break
            rest = rest[found.end():]
        else:
            return True
    return False


def _stretches(text: str, stop: str, first: str, second: str) -> int:
    """How many stretches between `stop` characters hold `first` and later `second`."""
    count = 0
    for part in text.split(stop):
        found = re.search(first, part, re.I)
        count += bool(found and re.search(second, part[found.end():], re.I))
    return count


def _without_tags(markup: str) -> str:
    end = markup.rfind(">") + 1     # a "<" after the last ">" opens no tag
    return re.sub(r"<[^>]*>", "", markup[:end]) + markup[end:]


def _confusables(text: str) -> str:
    return unicodedata.normalize("NFKC", text).translate(_OTHER_ALPHABETS)


def _freemail(domain: str) -> bool:
    return domain in FREEMAIL or _registered_domain(domain) in FREEMAIL


# --- Links ---------------------------------------------------------------------

def _redirect_redirect(m: _Mail) -> bool:
    return any("/redirect/redirect/" in p.path.lower() for p in m.web)


def _tilde_v(m: _Mail) -> bool:
    return any(len(re.findall(r"~V~[NPQRSfhjlm]+", p.path)) >= 3 for p in m.web)


def _html_binary_fragment(m: _Mail) -> bool:
    return any(p.path.endswith(".html") and re.search(r"-[a-z0-9]+[01]{5}$", p.fragment) for p in m.web)


def _hex_pairs(m: _Mail) -> bool:
    pairs = r"(?:[a-f0-9]{2}\.){12,}"
    return any(re.search(r".html/\?" + pairs, p.fragment)
               or any(re.search(pairs, k) for k, _ in parse_qsl(p.query, keep_blank_values=True))
               for p in m.web)


def _malformed_prefix(m: _Mail) -> bool:
    return any(":/\\" in h for h in m.hrefs) or bool(re.search(r"https?:\\\\\S+", m.plain, re.I))


def _mixed_case_https(m: _Mail) -> bool:
    return any("hTTPs://" in h for h in m.links)


def _ipv4_in_ipv6(m: _Mail) -> bool:
    return any(re.fullmatch(r"(?:0{0,4}:){0,5}:?ffff:(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{1,4}:[0-9a-f]{1,4})",
                            _host(p)) for p in m.web if ":" in _host(p))


def _numeric_ip(m: _Mail) -> bool:
    """A plain-http link to an address written as one big number or in octal."""
    for p in m.web:
        host = _host(p)
        if p.scheme.lower() != "http" or not re.fullmatch(r"[0-9.]+", host):
            continue
        parts = host.split(".")
        if (len(parts) == 1 and re.fullmatch(r"\d{8,10}", host)) or (
                len(parts) <= 4 and any(re.fullmatch(r"0[0-7]+", x) for x in parts)):
            return True
    return False


def _telegraph(m: _Mail) -> bool:
    return any(_registered_domain(_host(p)) in ("telegra.ph", "graph.org") for p in m.web)


def _pdf_as_html(m: _Mail) -> bool:
    names = [p.path.lower().rpartition("/")[2] for p in m.web]
    return any(name.endswith(".html") and ".pdf" in name[:-len(".html")] for name in names)


def _binary_path(m: _Mail) -> bool:
    return any(re.search(r"^/[0-9][A-Z][a-z0-9]+-[a-z0-9]+[01]{5}$", p.path) for p in m.web)


_NESTED = r"(?:https?(?:%253[Aa]|%3[Aa]|:))?(?:%252[Ff]|%2[Ff]|/)(?:%252[Ff]|%2[Ff]|/)"


def _many_sites_in_one_link(m: _Mail) -> bool:
    if not 0 < len(m.links) < 10:
        return False
    for p in m.web:
        if "unsubscribe" in p.geturl().lower():
            continue
        for value in re.findall(r"(?:^|&)[^=&]+=([^&]*)", p.query):
            if not re.match(_NESTED, value) or len(re.findall(_NESTED, value)) < 3:
                continue
            sites = {_registered_domain(d.lower()) for d in re.findall(_NESTED + r"([^/\s&%]+)", value, re.I)
                     if re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}", d, re.I)}
            if len(sites - {m.root}) >= 3:
                return True
    return False


def _fake_slashes(m: _Mail) -> bool:
    # Each word that ends in a fake slash is read once, from its first letter.
    words = re.findall(r"(?<![^\s⁄∕])[^\s⁄∕]++[⁄∕](?=[^\s⁄∕])", m.plain)
    return any(re.search(r"https?://[^⁄∕]", w, re.I) for w in words) or any(
        "⁄" in h or "∕" in h for h in m.links)


# --- The email's HTML ----------------------------------------------------------

def _atob_smuggling(m: _Mail) -> bool:
    return "atob" in m.lower_html and len(m.plain.strip()) < 200 and bool(
        re.search(r"document.{0,10}(?:write|insertAdjacentHTML).{0,10}atob", m.html, re.I))


def _obfuscated_redirect(m: _Mail) -> bool:
    lower = m.lower_html
    if "<script" not in lower or "location" not in lower or not any(
            sign in lower for sign in (".reverse(", "atob", "fromcharcode", "http://'", "https://'",
                                       'http://"', 'https://"')):
        return False
    scripts = re.finditer(r"<script[^>]*+(?:(>)(?:[^<]|<[^/])*|\Z)", m.html, re.I)
    for _, code in zip(range(_MOST_BLOCKS), (s.group() for s in scripts if s[1])):
        if len(code) >= 10000 or "location" not in code.lower():
            continue
        if not re.search(r"""location(?:\.href)?\s*(?:=|\.(?:replace|assign)\s*\()\s*"""
                         r"""(?:[^=\s"')]|["']https?://["']\s*\+)""", code, re.I):
            continue
        if (re.search(r"\.reverse\(\s*\)\s*\.join\(", code, re.I) or re.search(r"\batob\s*\(", code, re.I)
                or "String.fromCharCode" in code
                or re.search(r"""["']https?://["']\s*\+\s*[a-z_$]""", code, re.I)):
            # Not a newsletter moving itself from http to https.
            return "!=" not in lower or not re.search(
                r"(?:document\.url|location\.(?:href|protocol))[\s\S]{0,200}!=\s*[\"']https:", lower)
    return False


def _hidden_span_link(m: _Mail) -> bool:
    return "https:/<span" in m.lower_html and bool(re.search(
        r"https:/<span[^>]{0,300}display:\s*none[^>]{0,300}>[A-Z0-9]{6,}\s*</span>/", m.html, re.I))


def _anchors(markup: str) -> list[tuple[str, str]]:
    """The web address and the inside of each link. A tag with no address is passed over whole."""
    found = re.findall(r"""<a\b(?:(?>[^>]*?href\s*=\s*["']?(https?:[^"'\s>]*))[^>]*+>(.*?)(</a>|\Z)|[^>]*+)""",
                       markup, re.I | re.S)
    return [(href, inner) for href, inner, end in found if end]


def _split_scheme(m: _Mail) -> bool:
    if len(m.links) != 2:
        return False
    anchors = [(href, _without_tags(inner).strip()) for href, inner in _anchors(m.html)]
    lone_h = sum(text == "h" for _, text in anchors)
    rest = sum(text.startswith(("ttp://", "ttps://")) for _, text in anchors)
    return lone_h == 1 and rest == 1


def _lrm_base(m: _Mail) -> bool:
    return "\u200e/>" in m.html and bool(re.search(r"base.{0,100}\u200e/>", m.html))


def _bidi_override(m: _Mail) -> bool:
    if "bidi-override" not in m.lower_html and "<bdo" not in m.lower_html:
        return False
    count = _stretches(m.html, ">", r"unicode-bidi\s*:\s*bidi-override", "rtl")
    count += len(re.findall(r'<bdo dir="rtl">', m.html, re.I))
    return count >= 3 and not _stretches(m.html, "}", r"\.rating", ":hover")


def _zero_calc(m: _Mail) -> bool:
    if "calc(" not in m.lower_html:
        return False
    for n1, u1, n2, u2 in re.findall(
            r"calc\(\s*(\d+(?:\.\d+)?)(px|vw|vh|em|rem|%)\s*-\s*(\d+(?:\.\d+)?)(px|vw|vh|em|rem|%)\s*\)", m.html, re.I):
        if n1 == n2 and u1.lower() == u2.lower():
            return True
    return False


def _clipped(markup: str):
    """Where the inside of each div that is cut out of view starts. Other divs are passed over whole."""
    closed = markup[:markup.rfind(">") + 1]
    for div in re.finditer(r"""<div\b(?:[^>]*style\s*=\s*["'][^"']*clip-path:\s*inset\(\s*100%[^>]*(>)|[^>]*+)""",
                           closed, re.I):
        if div[1]:
            yield div.end()


def _clip_path(m: _Mail) -> bool:
    if "clip-path" not in m.lower_html:
        return False
    for _, start in zip(range(_MOST_BLOCKS), _clipped(m.html)):
        inner = m.html[start:start + 5000].split("</div>", 1)[0]
        if len(_without_tags(inner).strip()) > 150:
            return True
    return False


# --- Words ---------------------------------------------------------------------

def _variation_selectors(m: _Mail) -> bool:
    return bool(re.search("[A-Za-z0-9][\ufe00-\ufe0d]", m.subject))


def _tag_characters(m: _Mail) -> bool:
    for text in (m.subject, m.text):
        if len(re.findall("[\U000e0020-\U000e007e]", text)) > 10 and (
                re.search("[A-Za-z0-9][\U000e0020-\U000e007e]+[A-Za-z0-9]", text)
                or re.search("[\U000e0020-\U000e007e]{10,}", text)):
            return True
    return False


def _fake_safe_banner(m: _Mail) -> bool:
    return bool(re.search(r"This sender has been verified fro(?:m|rn) safe senders list", _confusables(m.text)))


_REMOTE_WORDS = ("zoho assist", "anydesk", "screenconnect", "teamviewer", "splashtop", "remote support",
                 "remote access")


def _remote_access_steps(m: _Mail) -> bool:
    lower = m.lower_text
    steps = ("allow the installation" in lower or "installation to finish" in lower
             or ("select " in lower and bool(re.search(r"select .{0,3}(?:yes|allow)", lower))))
    return (any(w in lower for w in _REMOTE_WORDS) and steps
            and ("important viewing note" in lower
                 or bool(re.search(r"has shared (?:a|an|the) [^.]{0,80}?(?:report|statement|document)", lower))))


def _police_case(m: _Mail) -> bool:
    subject = m.subject.lower()
    if "afp" not in subject and "australian federal police" not in subject:
        return False
    words = ("case", "investigation", "law enforcement", "management", "notice", "reference")
    return (sum(w in subject for w in words) >= 2
            and bool(re.search(r"investigation|correspondence", m.text, re.I))
            and bool(re.search(r"case (?:reference|type)", m.text, re.I)))


def _romance(m: _Mail) -> bool:
    if m.attachments:
        return False
    if not (not m.links or (len(m.links) == 1 and not _freemail(m.domain)
                            and all(_registered_domain(_host(p)) != m.root for p in m.web))):
        return False
    text = m.text
    first = (re.search(r"(?:Mr|Mrs|Ms|Miss|Dr|Prof|Sir|Lady|Rev)\.?[ \t]+", m.display, re.I)
             and re.search(r"[A-Za-z0-9._%+-]@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text)
             and any(d in text.lower() for d in FREEMAIL)
             and (_in_order(text, r"(?:I am|My name is) ", r" (?:from|staying in) ", r".\.")
                  or _in_order(text, r"years old|cm|kg", r"\.")
                  or _in_order(text, r"photo|pictures|sexy", r"\.")
                  or _in_order(text, r"(?:email|contact me|write to me|reply to me) at ", r"@", r"\.")))
    second = (_freemail(m.domain) and re.fullmatch(r"[A-Z][a-z]+ [A-Z][a-z]+", m.display.strip())
              and len(text.strip()) < 200
              and re.search(r"(?:I am|My name is) [^.!?]{1,30} from [^.!?]{1,50}[.!?,]", text, re.I)
              and re.search(r"(?:can I|please) (?:talk to|contact|meet|chat with) (?:you|me)", text, re.I))
    return bool(first or second)


def _address_harvesting(m: _Mail) -> bool:
    return (len(m.subject.strip()) <= 15 and _freemail(m.domain) and not m.attachments
            and len(m.hrefs) <= 1 and len(m.links) <= 1
            and bool(re.fullmatch(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", m.text.strip())))


# --- Sender and headers --------------------------------------------------------

def _punycode_sender(m: _Mail) -> bool:
    return "xn--" in m.domain


def _anonymousfox(m: _Mail) -> bool:
    values = m.headers.get("x-authenticated-sender", []) + m.headers.get("x-sender", [])
    return any(re.search(r"(?:anonymous|smtp)fox-", v, re.I) for v in values + [m.sender])


_QUOTED = _any(r"^[^\S\n]*>", r"\bwrote:\s*$", r"---\s*original message", r"^[^\S\n]*from:.*\n.*(?:sent|date):",
               flags=re.I | re.M)


def _fake_reply_wildcards(m: _Mail) -> bool:
    return (bool(m.header("in-reply-to")) and not re.match(r"\s*(?:re|fwd?|aw|sv|tr)\s*:", m.subject, re.I)
            and not _QUOTED(m.text) and m.local.count("*") >= 2)


def _mailer(m: _Mail) -> str:
    return m.header("x-mailer")


def _random_mailer(m: _Mail) -> bool:
    return bool(re.fullmatch(r"Mailer-[a-z0-9]{6,12}", _mailer(m), re.I))


def _bad_outlook_build(m: _Mail) -> bool:
    mailer = _mailer(m)
    return (mailer.lower().startswith("microsoft outlook, build")
            and not re.fullmatch(r"Microsoft (?:Office )?Outlook, Build \d{1,2}\.0\.\d{4,5}", mailer, re.I))


def _bad_ios_build(m: _Mail) -> bool:
    mailer = _mailer(m)
    return bool(re.search(r"(?:iPad|iPhone) Mail", mailer)) and not re.search(r"(?:iPad|iPhone) Mail \([0-9]{2}", mailer)


def _boss_on_freemail(m: _Mail) -> bool:
    return _freemail(m.domain) and bool(re.search(r"^c(?:hair|eo)\d+", m.local, re.I))


def _two_free_mailboxes(m: _Mail) -> bool:
    reply = (m.email.reply_to or "").lower().rpartition("@")[2]
    return (_freemail(m.domain) and _freemail(reply) and _registered_domain(reply) != m.root
            and _registered_domain(reply) != "googlegroups.com")


# --- Attachments ---------------------------------------------------------------

def _calendar_double_extension(m: _Mail) -> bool:
    return any(re.search(r"\.(?:pdf|docx?|xlsx?|pptx?|html?|zip|rar|7z|wav|mp3|mp4|m4a|ogg|eml|msg|txt|csv|rtf"
                         r"|jpe?g|png|svg)\.ics$", name, re.I) for name in m.attachments)


RULES: tuple[Rule, ...] = (
    # Links
    Rule("98e31dcf-f42c-5968-a6c7-0f664bb1217c", "Link: Observed malicious URL path /redirect/redirect/",
         HIGH, "url", "Link bounces through a double redirect",
         "A link passes through /redirect/redirect/, a path seen in phishing that hides where it ends up.",
         _redirect_redirect),
    Rule("c5f4af12-9328-5d83-9a6d-c2ea569ab709", "Link: Delimited encoded path parameters (~V~ scheme)",
         HIGH, "url", "Link address is scrambled",
         "A link's address is cut into coded pieces (~V~), a trick to stop filters reading it.", _tilde_v),
    Rule("dc5e3700-1f29-5fed-8378-38631e0ceea1", "Link: HTML file with suspicious binary fragment ending pattern",
         HIGH, "url", "Link matches a known phishing pattern",
         "A link to a web page ends in a coded tag of ones and zeros, a pattern phishing kits use.",
         _html_binary_fragment),
    Rule("51f51aa0-4e62-5140-8baa-014cd95f7a46", "Link: URL fragment with hexadecimal pattern obfuscation",
         HIGH, "url", "Link address is scrambled",
         "A link carries a long run of coded number pairs, used to hide where it goes.", _hex_pairs),
    Rule("4e659d28-53fa-51ca-888d-a7cab1e4bcad", "Malformed URL prefix",
         HIGH, "url", "Link is written oddly to slip past filters",
         "A link starts with a broken http prefix, which browsers still open but filters can miss.",
         _malformed_prefix),
    Rule("f3424a81-3843-5a3e-8fc8-126cf7037cfa", "Link: Mixed case HTTPS protocol",
         MEDIUM, "url", "Link is written oddly to slip past filters",
         "A link starts with hTTPs://, mixed capitals that real senders don't use.", _mixed_case_https),
    Rule("caacf30c-fd89-5869-a945-c660ff9bda40", "Link: IPv4-mapped IPv6 address obfuscation",
         MEDIUM, "url", "Link hides a bare internet address",
         "A link goes to a computer's number dressed up in a longer format, so it doesn't look like one.",
         _ipv4_in_ipv6),
    Rule("7d639d89-02ee-5729-8d6d-67a963fa5861", "Link: Numeric IP obfuscation in URL",
         LOW_PLUS, "url", "Link hides a bare internet address",
         "A link goes to a computer's number written in an unusual way, so it doesn't look like one.",
         _numeric_ip),
    Rule("a1ccdfa2-4945-545f-a90c-08f9ac1bf458", "Link: Telegraph-hosted content",
         LOW_PLUS, "url", "Link goes to a free page anyone can make",
         "A link goes to Telegraph, where anyone can post a page in seconds. Scammers use it for fake sign-in pages.",
         _telegraph),
    Rule("aa1a842d-ddd9-5e0e-8f17-bbcab4818195", "Link: PDF file disguised as HTML page",
         MEDIUM, "url", "Link poses as a PDF",
         "A link looks like a PDF file but opens a web page.", _pdf_as_html),
    Rule("e366f316-6e63-593f-aaeb-330ec90fb845", "Link: Suspicious URL path with binary character sequence",
         MEDIUM, "url", "Link matches a known phishing pattern",
         "A link's path ends in a coded tag of ones and zeros, a pattern phishing kits use.", _binary_path),
    Rule("92f9d241-ebd2-53b8-9c67-6f9ec3e263b8", "Link: Multiple HTTP protocols in single URL",
         MEDIUM, "url", "Link hides other links inside it",
         "One link carries three or more other sites inside it, a way to bounce you somewhere unexpected.",
         _many_sites_in_one_link),
    Rule("12069f5b-a774-53ba-8473-633291f71e84", "URL with Unicode U+2044 (⁄) or U+2215 (∕) characters",
         LOW, "url", "Link uses fake slashes",
         "A link uses a look-alike slash, so the site you see isn't the site it opens.", _fake_slashes),
    # The email's HTML
    Rule("0f86851f-3ec4-50b6-ba1a-cba096642d0e", "HTML smuggling with atob in message body",
         STRONG, "content", "Hidden code builds the email as you open it",
         "The email holds coded script that writes the real message only when it opens, so filters can't read it.",
         _atob_smuggling),
    Rule("82ae8c19-3c3d-5350-b038-980c92a9fba9", "Body: Obfuscated JavaScript redirect",
         STRONG, "url", "Hidden code sends you to another site",
         "The email holds script that works out a web address in secret and sends the reader there.",
         _obfuscated_redirect),
    Rule("9c7f6db1-2e4e-50db-ab74-eaa29822189e", "Link: URL fragmented by hidden spans",
         STRONG, "url", "Link is broken up with hidden letters",
         "A link shown in the email has invisible letters stuffed inside it, so filters read a different address.",
         _hidden_span_link),
    Rule("10375948-f8dd-542c-bd58-e258ef82076d", "Link: URL scheme obfuscation via split HTML anchors",
         STRONG, "url", "Link is broken up with hidden letters",
         "A link is split across two pieces (h + ttp://) so filters don't see it as one address.", _split_scheme),
    Rule("160cc681-dfb3-5820-aa03-37f0289bd0e2", "Outlook hyperlink bypass: left-to-right mark (LRM) in base HTML tag",
         MEDIUM, "url", "Links use a trick known to fool Outlook",
         "The email's link base hides an invisible mark, a known trick to make Outlook show the wrong address.",
         _lrm_base),
    Rule("f93940d2-0713-5a4c-8864-3d3441b5fd5a", "HTML: Bidirectional (BIDI) HTML override with right to left obfuscation",
         MEDIUM, "content", "Text is stored backwards",
         "Words are stored back to front and flipped on screen, so filters read nonsense while you read the message.",
         _bidi_override),
    Rule("a9bd4f3f-3c8e-5807-9779-337498fc05e5", "Body: CSS zero-value calc() obfuscation",
         MEDIUM, "content", "Text hidden with layout tricks",
         "The email's layout uses sizes that work out to zero, a way to hide text from the reader but not filters.",
         _zero_calc),
    Rule("ca09550e-7f33-535c-a178-3455faa5143b", "Body: CSS Hidden text via clip-path",
         MEDIUM, "content", "Text hidden with layout tricks",
         "A long block of text is cut out of view, a way to feed filters words you never see.", _clip_path),
    # Words
    Rule("39779945-7b08-5240-a9c6-bb55fb57c064", "Evasion: Variation selectors in subject line",
         MEDIUM, "content", "Invisible characters in the subject",
         "The subject has invisible characters tucked between letters, a trick to dodge filters.",
         _variation_selectors),
    Rule("45a895a6-b1ba-53d1-9116-7c3cf21c4e99", "Evasion: Suspicious use of Unicode tag characters",
         MEDIUM, "content", "Invisible characters in the text",
         "The message carries many invisible tag characters, a trick to dodge filters.", _tag_characters),
    Rule("179ee1ff-b9d3-572f-b7d9-466e58e81c75", "Fake warning banner using confusable characters",
         MEDIUM, "content", "Fake 'safe sender' banner",
         "The email claims the sender was checked and is safe. Mail programs don't say that in the message itself.",
         _fake_safe_banner),
    Rule("55912c58-3e02-5b38-8fee-fcbf8621bdc1",
         "Social engineering: Remote access tool install instructions disguised as document share",
         HIGH, "content", "Asks you to install remote-control software",
         "It walks you through installing a tool that lets a stranger control your computer, dressed up as a document.",
         _remote_access_steps),
    Rule("1f712b4c-597b-53a4-b9b8-fc3d77d9086e", "Impersonation: Australian Federal Police with criminal case language",
         HIGH, "content", "Poses as the police",
         "It claims to be about a police case. Police don't open cases by email.", _police_case),
    Rule("0243cdaa-b9c9-5df2-a309-debf06d909a7", "BEC/Fraud: Romance scam",
         MEDIUM, "content", "Reads like a romance scam opener",
         "A stranger introduces themselves and asks to chat, from a free mailbox. Romance scams start this way.",
         _romance),
    Rule("bb31efbc-e96d-5697-80ce-343881ee221f", "Reconnaissance: Email address harvesting attempt",
         MEDIUM, "content", "Probe to see if your address works",
         "A near-empty message from a free mailbox with only an email address in it. Scammers send these to "
         "find live addresses.", _address_harvesting),
    # Sender and headers
    Rule("bc3d8db5-dc83-5b77-bee4-9cf62f32b6de", "Punycode sender domain",
         HIGH, "domain", "Sender's address uses look-alike letters",
         "The sender's domain is written in foreign-alphabet code (xn--), which can make a fake look like a real name.",
         _punycode_sender),
    Rule("2506206e-b879-57fa-bcfd-95c66eb02db8", "AnonymousFox indicators",
         HIGH, "domain", "Sent from a hacked website",
         "The headers carry the mark of AnonymousFox, a tool that sends mail from hijacked websites.", _anonymousfox),
    Rule("89da670a-4b03-52f7-891c-48820bb2362a",
         "Headers: Fake in-reply-to with wildcard sender and missing thread context",
         HIGH, "domain", "Pretends to be a reply",
         "It's marked as a reply to an email you never sent, from an address full of * signs.",
         _fake_reply_wildcards),
    Rule("952eb868-38eb-50d1-a0c4-b07a8d3d3b1d", "Headers: Randomized mailer identifier string",
         MEDIUM, "domain", "Sent by a bulk-mail tool",
         "The program that sent it gives a random made-up name, as mass-mailing tools do.", _random_mailer),
    Rule("b3318772-815b-56b4-970b-4bb793f7a6f4", "Headers: Malformed Outlook mailer string",
         MEDIUM, "domain", "Pretends to be sent from Outlook",
         "It says Outlook sent it, but the version it gives isn't one Outlook writes.", _bad_outlook_build),
    Rule("e0b74072-3210-5511-9ad9-2c945ab28abb", "Headers: iOS/iPadOS mailer with invalid build number",
         MEDIUM, "domain", "Pretends to be sent from an iPhone",
         "It says an iPhone or iPad sent it, but the version it gives isn't one Apple writes.", _bad_ios_build),
    Rule("8e005a22-5946-5614-a77d-89cef4ee754a", "Impersonation: Executive using numbered local part",
         HIGH, "domain", "Poses as a boss from a free mailbox",
         "A free mailbox named like a company head (ceo or chair with a number). Bosses don't email from these.",
         _boss_on_freemail),
    Rule("fcd831d0-9e03-5c9a-aa2f-af37d3a8c156", "Free email provider sender with mismatched provider reply-to",
         LOW, "domain", "Replies go to a different free mailbox",
         "It's sent from one free mailbox, but your reply would go to another free mailbox.", _two_free_mailboxes),
    # Attachments
    Rule("57079e1d-299a-5c08-aa6f-05dda993efd8", "Attachment: Double extension calendar invite",
         MEDIUM, "attachment", "Calendar file poses as a document",
         "An attachment is named like a document but is really a calendar invite (.pdf.ics).",
         _calendar_double_extension),
)


def sublime_findings(email: ParsedEmail) -> list[Finding]:
    """One finding per rule that fires, at most MOST points in all."""
    try:
        mail = _Mail(email)
    except (ValueError, TypeError, AttributeError):
        return []
    findings, left = [], MOST
    for rule in RULES:
        try:
            fired = rule.check(mail)
        except (ValueError, TypeError, IndexError, re.error):
            fired = False
        if not fired:
            continue
        weight = min(rule.weight, left)
        left -= weight
        findings.append(Finding(
            BAD if rule.weight >= STRONG else WARN, rule.title,
            f"{rule.detail} (Rule from Sublime Security: {rule.name}.)",
            weight=weight, category=rule.category))
    return findings

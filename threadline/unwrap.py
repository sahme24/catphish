"""What to check in an email somebody sent us: the message they passed on.

People forward a suspicious email from Gmail, Apple Mail, Outlook or Yahoo, in
English or French, attach it as a file, or share a screenshot of a text. Each
program puts its own lines above the message it passes on. This module takes
those lines, and whatever the person wrote above them, away, and gives back the
message as it was. Nothing here is kept or logged.
"""

from __future__ import annotations

import base64
import html
import itertools
import re
import secrets
from dataclasses import dataclass, field
from email.header import Header
from email.utils import formataddr, parseaddr
from html.parser import HTMLParser

from . import htmltext
from .parser import _part_texts, _readable, _shown, read_message

EMAIL, TEXT, PICTURE = "email", "text", "picture"
SHORT = 300     # short words on their own are read as a text, as on the website


@dataclass
class Found:
    """What there is to check. `raw` is an email or words, `pictures` are
    screenshots that still have to be read."""
    kind: str = ""                  # EMAIL, TEXT, PICTURE or "" for nothing
    raw: bytes | str = b""
    pictures: list[bytes] = field(default_factory=list)
    more: int = 0                   # other attached emails we didn't take
    unread: str = ""                # a file we can't open: its kind
    has_pictures: bool = False      # a picture came along that we can't open
    ours: bool = False              # somebody's reply to one of our answers


# --------------------------------------------------------------------------
# The lines mail programs put above a message they pass on
# --------------------------------------------------------------------------

_LABELS = {
    "from": "from|de|expéditeur",
    "subject": "subject|objet|sujet",
    "date": "date|sent|envoyé(?: le)?|date d'envoi",
    "to": "to|à|a|pour|destinataire",
    "cc": "cc|copie(?: à)?|bcc|cci",
    "reply-to": "reply-to|répondre à",
    "other": "importance|priority|priorité|attachments?|pièces? jointes?|resent-from",
}
_WHICH = {name: re.compile(rf"[ \t>*_]{{0,12}}(?:{words})[ \t*_]{{0,4}}:[ \t*_]{{0,8}}(.*)", re.I)
          for name, words in _LABELS.items()}
_MARK = re.compile(
    r"forwarded message|begin forwarded|original message|message transféré|message transmis|"
    r"message réexpédié|message d'origine|message original|courriel transféré|e-mail transféré", re.I)
_SUBJECT_MARK = re.compile(r"^\s*(?:fwd?|tr|transf)\s*:", re.I)
_ADDRESS = re.compile(r"[\w.+'=&/-]{1,64}@(?:[\w-]{1,63}\.){1,8}[a-z]{2,24}", re.I)
# How far down the passed-on message may start, and how long its top lines are.
_NOTE = 6000
_TOP = 40
_LONGEST = 1000

# Our own answers carry this line, so one that comes back is known by it.
OURS = "This is an automatic answer from CatPhish"


def _which(line: str) -> tuple[str, str]:
    for name, rule in _WHICH.items():
        if len(line) <= _LONGEST * 4 and (match := rule.fullmatch(line)):
            return name, match[1].strip(" \t*_")
    return "", ""


def _block(text: str, marked: bool, wrapped: bool) -> tuple[dict, int] | None:
    """The lines at the top of a passed-on message, and where they end. `marked`
    says the subject already told us it was passed on. `wrapped` says a long
    line may go on in the next one, as in plain text."""
    at = 0
    lines = []
    for line in text.splitlines(keepends=True):
        lines.append((at, line.rstrip("\r\n")))
        at += len(line)
    for first, (start, line) in enumerate(lines):
        if start > _NOTE:
            return None
        if _which(line)[0] != "from":
            continue
        if not marked and not _MARK.search(text[:start]):
            continue
        said, end, last, blank = {}, 0, "", False
        for where, line in lines[first:first + _TOP]:
            name, value = _which(line)
            if name and name not in said:
                said[name], last, blank = value, name, False
            elif not line.strip(" \t>\u200b"):
                blank = True
                if "subject" in said and len(said) > 2:
                    # The rest of the top lines can still follow a gap.
                    continue
            elif last and not name and not said[last]:
                said[last] = line.strip(" \t>*_")       # a table, with the value in its own cell
            elif wrapped and last and not name and not blank:
                said[last] = f"{said[last]} {line.strip(' >')}".strip()
            else:
                break
            end = where + len(line)
        if "subject" in said and ("date" in said or "to" in said):
            return said, end
    return None


# --------------------------------------------------------------------------
# HTML: the same lines, and where they stand in the markup
# --------------------------------------------------------------------------

class _Lines(HTMLParser):
    """The words of a page, and for each the place in the markup it came from."""

    def __init__(self, markup: str):
        super().__init__(convert_charrefs=False)
        self.words: list[str] = []
        self.places: list[tuple[int, int]] = []     # (place in the words, place in the markup)
        self._length, self._skip = 0, ""
        self._starts = [0]
        for match in re.finditer("\n", markup):
            self._starts.append(match.end())

    def _here(self) -> int:
        line, column = self.getpos()
        return self._starts[line - 1] + column

    def _add(self, words: str, place: int):
        self.places.append((self._length, place))
        self.words.append(words)
        self._length += len(words)

    def handle_starttag(self, tag, attrs):
        if tag in htmltext._SKIP:
            self._skip = tag
        elif not self._skip and tag in htmltext._BLOCK:
            self._add("\n", self._here())

    def handle_startendtag(self, tag, attrs):
        if not self._skip and tag in htmltext._BLOCK:
            self._add("\n", self._here())

    def handle_endtag(self, tag):
        if self._skip:
            if tag == self._skip:
                self._skip = ""
        elif tag in htmltext._BLOCK:
            self._add("\n", self._here())

    def handle_data(self, data):
        if not self._skip:
            self._add(re.sub(r"[\r\n\t\u00a0]", " ", data), self._here())

    def _sign(self, code: str):
        if not self._skip:
            letter = html.unescape(htmltext.short_codes(code))
            self._add(re.sub(r"[\r\n\t\u00a0]", " ", letter)[:4], self._here())

    def handle_entityref(self, name):
        self._sign(f"&{name};")

    def handle_charref(self, name):
        self._sign(f"&#{name};")


# The top of the page is where a passed-on message starts.
_PAGE_TOP = 400_000
_STYLE = re.compile(r"<style\b[^>]*>.*?</style\s*>", re.I | re.S)
_QUOTE = re.compile(r"""<div\b[^>]*\bclass\s*=\s*["'][^"'>]*\bgmail_quote\b""", re.I)
_DIV = re.compile(r"<(/?)div\b", re.I)


def _page_lines(markup: str) -> _Lines:
    reader = _Lines(markup)
    try:
        reader.feed(markup)
        reader.close()
    except Exception:      # what was read before it gave up still counts
        pass
    return reader


def _from_page(markup: str, marked: bool) -> tuple[dict, str] | None:
    """The top lines and the passed-on message of an HTML email."""
    reader = _page_lines(markup[:_PAGE_TOP])
    words = "".join(reader.words)
    # Each block starts a new line, and so does the end of one.
    found = _block(words, marked, wrapped=False)
    if not found:
        return None
    said, end = found
    cut = next((place for at, place in reader.places if at >= end), len(markup))
    stop = _signature_below(markup, cut)
    return said, "".join(_STYLE.findall(markup[:cut])) + markup[cut:stop]


def _signature_below(markup: str, cut: int) -> int:
    """Gmail puts the person's own signature under what they pass on. Where
    that starts, or the end of the page when there is none."""
    quotes = [m.start() for m in _QUOTE.finditer(markup, 0, cut)]
    if not quotes:
        return len(markup)
    deep = 0
    for tag in _DIV.finditer(markup, quotes[0]):
        deep += -1 if tag[1] else 1
        if deep == 0:
            close = markup.find(">", tag.end()) + 1
            if close <= cut:
                break
            below = markup[close:]
            if "gmail_signature" in below and len(htmltext.read(below)[0]) < 800:
                return close
            break
    return len(markup)


# --------------------------------------------------------------------------
# Plain words
# --------------------------------------------------------------------------

_SENT_FROM = re.compile(
    r"\s*(?:sent from (?:my|yahoo|outlook|mail|gmail|samsung|a |an )|get outlook for|envoyé (?:de|depuis|à partir)|"
    r"télécharger outlook|obtenir outlook|obtenez outlook|sent with|sent via)[^\n]{0,80}\s*", re.I)
_HAS_CONTACT = re.compile(r"https?:|www\.|@|(?:\d[ ().-]{0,2}){7}", re.I)


def _without_signature(text: str) -> str:
    """Words without the person's signature under them. One with a link or a
    number in it stays: that could be the scam."""
    body, line, below = text.replace("\r\n", "\n").rpartition("\n-- \n")
    if line and below.count("\n") <= 8 and len(below) < 400 and not _HAS_CONTACT.search(below):
        text = body
    lines = text.rstrip().split("\n")
    while lines and (not lines[-1].strip() or _SENT_FROM.fullmatch(lines[-1])):
        lines.pop()
    return "\n".join(lines).strip()


# What people write to us around a message they paste: a hello, and a question.
_HELLO = (r"(?:hi|hello|hey|hiya|good (?:morning|afternoon|evening|day)|dear|bonjour|bonsoir|salut|allo)"
          r"(?: (?:there|all|team|everyone|catphish|cat|à tous))?")
_VERDICT = (r"(?:real|true|legit(?:imate)?|genuine|fake|safe|ok|okay|trustworthy|spam|phishing|fraud|"
            r"(?:a |an )?(?:real |possible )?(?:scam|fraud|con|trick|hoax)|"
            r"(?:a |an )?(?:real|genuine|fake|scam|legit) (?:message|email|text|one|thing))")
_THIS = r"(?:this|that|it|these|they|the (?:following|below|message|email|text))"
_ASKS = (
    rf"(?:is|was|are) {_THIS}(?: \w+){{0,3}} {_VERDICT}(?: or \w+(?: \w+)?)?",
    rf"(?=can|could|would|will|please|pls|kindly)(?:(?:can|could|would|will) you )?(?:please |pls |kindly )?(?:check|look at|look into|review|verify|scan) {_THIS}(?: \w+){{0,2}}",
    rf"(?:(?:can|could|would|will) you )?(?:please |pls )?(?:tell|let) me (?:know )?(?:if|whether) {_THIS}(?: \w+){{0,3}} {_VERDICT}",
    r"(?:what do you think|scam or (?:not|real|legit)|real or (?:not|fake|a scam|scam)|(?:is it )?a scam)(?: (?:of|about) (?:this|it))?",
    r"(?:i|i've|i have|my \w+|someone|somebody|just|we)(?: \w+){0,3} (?:got|received|sent me|had) (?:this|these)(?: \w+){0,4}",
    r"(?:est[- ]ce (?:que )?(?:c'est |ce |cela |ceci |ça )?|c'est |ceci est |est )(?:\w+ ){0,2}(?:arnaque|fraude|vrai|réel|sérieux|légitime|faux)",
    r"(?:pouvez[- ]vous|peux[- ]tu|pourriez[- ]vous|merci de)(?: (?:me|s'il vous plaît))? (?:vérifier|regarder|dire si)(?: \w+){0,4}",
    r"j'ai (?:\w+ )?reçu (?:ça|ceci|cela|ce|cet|cette)(?: \w+){0,4}",
)
_OWN_START = r"(?:(?:i|i've|i'm|my|someone|so|just|we|j'ai)\b[^.?!:\n]{0,60}[,;] ?)?"
_ASKING = re.compile(rf"(?:{_HELLO}[ ,]{{1,3}})?{_OWN_START}(?:{'|'.join(_ASKS)})(?: (?:please|pls|thanks|thank you|svp|merci))?", re.I)
_POLITE = re.compile(rf"(?:{_HELLO}|thanks|thank you|many thanks|thx|merci|cheers)(?: (?:so much|a lot|in advance|beaucoup|d'avance))?", re.I)
_SAYS = re.compile(r"\s*([^.?!:\n]{1,140})(?:[.?!:]+(?=\s|$)|\n|$)")
_BYE = re.compile(r"(?:thanks|thank you|many thanks|thx|regards|kind regards|best|best regards|cheers|merci|cordialement)[,.! ]*", re.I)


def _only(pattern: re.Pattern, said: str) -> bool:
    words = " ".join(said.replace("\u2019", "'").strip(" ,;-").split())
    return bool(pattern.fullmatch(words))


def _pasted(text: str, name: str) -> str:
    """What somebody pasted, without what they wrote to us around it. `name` is
    their own. A hello stays when no question follows: it can be the scam's."""
    text = text.replace("\u00a0", " ").strip()
    start = at = 0
    for _ in range(6):
        said = _SAYS.match(text, at)
        if not said:
            break
        if _only(_ASKING, said[1]):
            start = at = said.end()
        elif _only(_POLITE, said[1]):
            at = said.end()
            start = at if start else 0
        else:
            break
    lines = text[start:].strip().split("\n")
    mine = {name.casefold(), name.casefold().partition(" ")[0]} - {""}
    for _ in range(6):
        last = lines[-1].strip() if lines else "x"
        if last.casefold().strip(" ,.!-") in mine:
            lines.pop()
            while lines and (not lines[-1].strip() or _BYE.fullmatch(lines[-1].strip())):
                lines.pop()
        elif not last or _only(_ASKING, last.rstrip(".?! ")):
            lines.pop()
        else:
            break
    return "\n".join(lines).strip()


_LINK = re.compile(r"""<a\b[^<>]{0,500}?\bhref\s{0,5}=\s{0,5}["']?(https?://[^"'\s<>]{1,2000})[^<>]{0,1000}>(.{1,400}?)</a""",
                   re.I | re.S)


def _with_links(words: str, page: str) -> str:
    """The words, with the address of each link that only shows a name."""
    at = 0
    for link in itertools.islice(_LINK.finditer(page[:_PAGE_TOP]), 20):
        goes, shown = html.unescape(link[1]), " ".join(html.unescape(re.sub(r"<[^<>]*>", "", link[2])).split())
        place = words.find(shown, at) if shown else -1
        if place >= 0 and goes.rstrip("/") not in words:
            at = place + len(shown)
            words = f"{words[:at]} {goes}{words[at:]}"
            at += len(goes) + 1
    return words


def _from_words(text: str, marked: bool) -> tuple[dict, str] | None:
    text = text.replace("\r\n", "\n").replace("\u00a0", " ")
    found = _block(text, marked, wrapped=True)
    if not found:
        return None
    said, end = found
    rest = text[end:]
    # Apple Mail puts a ">" in front of every line it passes on.
    lines = [line for line in rest.split("\n") if line.strip()]
    if lines and all(line.startswith(">") for line in lines[:3]):
        rest = re.sub(r"(?m)^> ?", "", rest)
    return said, _without_signature(rest)


# --------------------------------------------------------------------------
# Putting the message together again
# --------------------------------------------------------------------------

def _line(name: str, value: str) -> str:
    value = " ".join(value.split())[:_LONGEST]
    if not value:
        return ""
    return f"{name}: {value}\r\n"


def _coded(value: str) -> str:
    value = " ".join(value.split())[:_LONGEST]
    return value if value.isascii() else Header(value, "utf-8", maxlinelen=10_000).encode()


def _person(value: str) -> str:
    """A From line in the form mail uses, from how a program showed it."""
    found = list(_ADDRESS.finditer(value))
    if not found:
        return _coded(value)
    name = re.sub(r"\[?mailto:\s*$", "", value[:found[0].start()], flags=re.I).strip(" \t\"'<([*_")
    return formataddr((" ".join(name.split())[:300], found[0][0].lower()))


def _b64(data: bytes) -> bytes:
    return base64.encodebytes(data).replace(b"\n", b"\r\n")


def _rebuilt(said: dict, page: str, words: str, files: list) -> bytes:
    """The passed-on message as an email of its own."""
    top = _line("From", _person(said.get("from", "")))
    top += _line("Subject", _coded(said.get("subject", "")))
    if to := _ADDRESS.findall(said.get("to", "")):
        top += _line("To", ", ".join(to[:20]))
    if reply := _ADDRESS.search(said.get("reply-to", "")):
        top += _line("Reply-To", reply[0])
    top += "MIME-Version: 1.0\r\n"
    parts = []
    if words or not page:
        parts.append(("text/plain; charset=utf-8", "", words.encode("utf-8", "replace")))
    if page:
        parts.append(("text/html; charset=utf-8", "", page.encode("utf-8", "replace")))
    parts += files
    edge = "=_catphish_" + base64.b16encode(secrets.token_bytes(12)).decode()
    out = [top.encode("ascii", "replace"),
           f'Content-Type: multipart/mixed; boundary="{edge}"\r\n\r\n'.encode()]
    for kind, disposition, data in parts:
        out.append(f"--{edge}\r\nContent-Type: {kind}\r\n{disposition}"
                   "Content-Transfer-Encoding: base64\r\n\r\n".encode("ascii", "replace"))
        out.append(_b64(data))
    out.append(f"--{edge}--\r\n".encode())
    return b"".join(out)


# --------------------------------------------------------------------------
# What came in
# --------------------------------------------------------------------------

_MOST_FILES = 20
_PICTURES = 3


def _files(parts: list) -> list:
    """The files of the email, to go along with the message they belong to."""
    kept = []
    for part in parts[:_MOST_FILES]:
        data = part.get_payload(decode=True) or b""
        kind = part.get_content_type()
        if not data or not re.fullmatch(r"[\w!#$&^.+-]{1,60}/[\w!#$&^.+-]{1,100}", kind):
            continue
        name = re.sub(r'[\r\n"\\]', "", _readable(part.get_filename() or ""))[:200]
        disposition = ""
        if name:
            coded = _coded(name)
            disposition = f'Content-Disposition: attachment; filename="{coded}"\r\n'
        kept.append((kind, disposition, data))
    return kept


_EMAIL_PART = re.compile(rb"^content-type:[ \t\r\n]*\"?message/rfc822", re.I | re.M)
_EMPTY_LINE = re.compile(rb"\r?\n[ \t]*\r?\n")


def _attached_emails(raw: bytes) -> list[bytes]:
    """Whole emails attached as a file, byte for byte as they were."""
    found, at = [], 0
    for kind in _EMAIL_PART.finditer(raw):
        edge = raw.rfind(b"\n--", 0, kind.start()) + 1
        if kind.start() < at or not edge:
            continue
        line = raw[edge:raw.find(b"\n", edge)].rstrip()
        if _EMPTY_LINE.search(raw, edge, kind.start()) or not (top := _EMPTY_LINE.search(raw, kind.start())):
            continue
        at = raw.find(b"\n" + line, top.end())
        at = len(raw) if at < 0 else at
        data = raw[top.end():at]
        if re.search(rb"^content-transfer-encoding:\s*base64", raw[edge:top.start()], re.I | re.M):
            # Some programs code the whole file, which the standard doesn't allow.
            try:
                data = base64.b64decode(data)
            except ValueError:
                data = b""
        if data.strip():
            found.append(data)
    return found


def _is_picture(part) -> bool:
    return part.get_content_maintype() == "image"


def _subject(message) -> str:
    return " ".join(_readable(str(message.get("Subject", "") or "")).split())


def find(raw: bytes, can_read) -> Found:
    """What to check in this email. `can_read(data)` says whether a picture is
    one we can open."""
    message = read_message(raw)
    parts = []

    def collect(part):
        if part.get_content_type() == "message/rfc822":
            parts.append(part)
        elif part.is_multipart():
            for inner in part.iter_parts():
                collect(inner)
        else:
            parts.append(part)

    collect(message)
    emails = _attached_emails(raw) if any(p.get_content_type() == "message/rfc822" for p in parts) else []
    emails += [data for part in parts if part.get_content_type() != "message/rfc822"
               and str(part.get_filename() or "").lower().endswith(".eml")
               and (data := (part.get_payload(decode=True) or b"").strip())]

    pages, words, files = [], [], []
    for part in parts:
        kind = part.get_content_type()
        if kind == "message/rfc822" or not _shown(part) or kind not in ("text/html", "text/plain"):
            files.append(part)
        else:
            (pages if kind == "text/html" else words).append(_part_texts(part)[0][0])
    page, text = "\n".join(pages), "\n\n".join(words)
    seen = htmltext.read(page[:_PAGE_TOP])[0] if page.strip() else text
    marked = bool(_SUBJECT_MARK.match(_subject(message)))
    files = [part for part in files if part.get_content_type() != "message/rfc822"]

    # An answer to our answer. A forward says so in its subject.
    reply = bool(message.get("In-Reply-To")) and not marked
    if reply and (OURS in seen or OURS in text):
        return Found(ours=True)

    if emails:
        return Found(EMAIL, emails[0], more=len(emails) - 1)

    inner = _from_page(page, marked) if page.strip() else None
    if inner:
        return Found(EMAIL, _rebuilt(inner[0], inner[1], "", _files(files)))
    inner = _from_words(text, marked) if text.strip() else None
    if inner:
        return Found(EMAIL, _rebuilt(inner[0], page if page.strip() else "", inner[1], _files(files)))
    own = _without_signature(seen)
    if marked and _enough(own):
        # Passed on by a program that shows no lines above it.
        subject = _SUBJECT_MARK.sub("", _subject(message)).strip()
        return Found(EMAIL, _rebuilt({"subject": subject}, page, "" if page.strip() else own, _files(files)))

    own = _pasted(_with_links(own, page), _own_name(message))
    images = [part.get_payload(decode=True) or b"" for part in files if _is_picture(part)]
    pictures = [data for data in images if can_read(data)][:_PICTURES]
    unread = next((_file_kind(part) for part in files if not _is_picture(part) and part.get_filename()), "")
    if pictures:
        return Found(PICTURE, own if _enough(own) else "", pictures=pictures, unread=unread, has_pictures=True)
    if _enough(own):
        return Found(TEXT, own, unread=unread, has_pictures=bool(images))
    # "Thanks!" under one of our answers needs no answer.
    return Found(unread=unread, has_pictures=bool(images), ours=reply and not images and not unread)


def _own_name(message) -> str:
    try:
        return " ".join(parseaddr(str(message.get("From") or ""))[0].split())
    except Exception:       # a From line no program could read
        return ""


def _file_kind(part) -> str:
    name = str(part.get_filename() or "").lower()
    return "outlook" if name.endswith(".msg") else "file"


def _enough(text: str) -> bool:
    """Whether there's a message here, and not only "Is this real?"."""
    return len(re.findall(r"\w+", text)) >= 5 or bool(_HAS_CONTACT.search(text))

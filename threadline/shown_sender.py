"""Who sent the email in a screenshot, when the picture shows the address too.

Many people open the sender's details before they take the picture. Then the name can be
compared with the address, the way a careful friend would: "It says MoonPay, but look where
it comes from." An address counts only when the lines around it are the ones a mail app
writes for a sender. The one it was sent to never counts, and neither does half an address.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import NamedTuple

from .auth import _MONEY_WORDS, _OFFICE_WORDS, _alarm, _claimed_brand, _words
from .imposters import _PERSONAL
from .models import BAD, WARN, Finding
from .parser import ParsedEmail
from .trick_names import ADDRESS_NAMES, EVERYDAY, MORE_NAMES, OWN_SITES, REAL
from .urlscan import BRANDS, NAME_ONLY, _levenshtein, _registered_domain, is_legit_brand_domain

_LINES = 34         # lines of the picture that can hold the sender's details
_ADDRESS = re.compile(r"(?P<who>[^\s<>()\[\]{}\",;:@|\u00bb\u2022]{1,64})@(?P<site>(?:[a-z0-9-]{1,63}\.){1,6}[a-z]{2,24})(?![\w@-]|\.[\w.])", re.I)
_MARK = r"[^\w<]{0,4}"
_FROM = re.compile(rf"{_MARK}(?:from|de|von)\b[\s:{{(]{{0,4}}(?P<rest>.*)", re.I)
# "To jordan@...", "To: You" and "to me", but not a subject such as "A note" or "To keep your seat".
_TO = re.compile(rf"{_MARK}(?:(?:to|[\u00e0a]|an|para)(?:\s*:|\W*$|\s*<|\s+\S{{1,64}}@)|to ?(?:me|you)\b|[\u00e0a] ?(?:moi|vous)\b|an mich\b|to [^@]{{1,60}}<)", re.I)
_OTHER = re.compile(rf"{_MARK}(?:cc|bcc|cci|date|datum|fecha|sent|envoy[\u00e9e]|subject|objet|reply-?to)\b", re.I)
_WHEN = re.compile(r"\b\d{1,2}[:.h]\d{2}\b|\b(?:mon|tues|wednes|thurs|fri|satur|sun)day\b|\b(?:lun|mar|mercre|jeu|vendre|same)di\b|\b20\d\d\b|\byesterday\b", re.I)
_DETAILS = re.compile(r"\b(?:standard encryption|(?:view )?security details|learn more|chiffrement standard|copy address)\b", re.I)
_CARD = re.compile(r"\bcopy address\b|\bcopier l.adresse\b", re.I)       # Apple's card about a sender
_CLOCK = re.compile(r"\W*(?:(?:mon|tue|wed|thu|fri|sat|sun)\w*\W+)?(?:\d{1,2}[:.h]\d{2}\W*(?:[ap]\.?m\.?)?|yesterday|\d{1,2}/\d{1,2}/\d{2,4})?[^\w@]*(?:\w{1,2}[^\w@]*){0,3}", re.I)


def _joined(lines: list[str]) -> list[str]:
    """The same lines, with an address that goes on in the next one put together."""
    out = list(lines)
    for at, line in enumerate(lines[:-1]):
        after = lines[at + 1]
        if "@" not in line or _ADDRESS.search(after):
            continue
        if re.fullmatch(r"(?:\.[a-z0-9-]{2,30}){1,3}[>)\W]{0,3}", after, re.I):        # "...@mail.example" and ".mx"
            out[at], out[at + 1] = line + after, ""
        elif re.search(r"@[\w.-]*\.-?$", line) and (end := re.search(r"(?:^|\s)([a-z]{2,12})$", after, re.I)):   # "...@mail.example.-" and "com"
            out[at], out[at + 1] = line.rstrip("-") + end.group(1), ""
    return [line for line in out if line]


def _last_address(line: str) -> re.Match | None:
    """A name can be written like an address as well. The real one stands behind it."""
    found = None
    for found in _ADDRESS.finditer(line):
        pass
    return found


_LABEL = re.compile(r"\b(?:inbox|bo[i\u00ee]te de r[e\u00e9]ception)\b", re.I)      # beside the subject, never beside a name


def _name(text: str) -> str:
    """The name without the marks around it. Two loose letters are an icon, not a name."""
    if _LABEL.search(text):
        return ""
    name = " ".join(re.sub(r"^\W+|[\s\-\u2010-\u2015<\u00ab\u00bb\u2022\u00b7>:({\[|~*.,]+$", "", text).split())[:80]
    return name if len(re.findall(r"\w", name)) > 2 else ""


class Shown(NamedTuple):
    """The sender a picture shows, and the words of the email without these lines."""
    name: str
    address: str
    letter: str


_NOBODY = Shown("", "", "")


def sender_in_picture(text: str) -> Shown:
    """Empty when the picture doesn't show an address, or it isn't clear whose it is."""
    text = text[:20_000]
    lines = _joined([line for raw in text.split("\n") if (line := " ".join(raw.split()))])
    top = lines[:_LINES]
    said = ""           # the name behind "From" when the address stands somewhere else
    for at, line in enumerate(top):
        start = _FROM.fullmatch(line)
        if start:
            said = said or _name(start["rest"].split("@")[0] if "@" not in start["rest"] else "")
            for to in range(at, min(at + 3, len(top))):
                part = start["rest"] if to == at else top[to]
                if to > at and (_TO.match(part) or _OTHER.match(part)):
                    break
                if found := _last_address(part):
                    below = next((rest for rest in top[to + 1:to + 4] if _TO.match(rest) or _OTHER.match(rest)), "")
                    between = _name(top[at + 1]) if to == at + 2 else ""
                    if below and between and ":" in below and ":" not in line:
                        # "To: You" belongs to another mail app than "From Dana": this line is a subject, "From our kitchen".
                        return Shown(between, found.group(), _letter(lines, at + 1, to))
                    if below:
                        return Shown(_name(part[:found.start()]) or (f"{said} {between}".strip() if to > at else ""), found.group(), _letter(lines, at, to))
                    break
            # On a computer From, To and Date can stand in a column of their own. What belongs to From comes first after them.
            if not start["rest"].strip():
                to = next((n for n in range(at + 1, min(at + 6, len(top))) if not _TO.match(top[n]) and not _OTHER.match(top[n])), at)
                if (found := _last_address(top[to])) and _name(top[to][:found.start()]):
                    return Shown(_name(top[to][:found.start()]), found.group(), _letter(lines, at, to))
            continue
        found = _last_address(line)
        if not found:
            continue
        if _TO.match(line) or _OTHER.match(line):
            return _NOBODY
        before, after = line[:found.start()], line[found.end():]
        to_above = any(_TO.match(one) for one in top[max(0, at - 3):at])
        below = top[at + 1:at + 4]
        if before.rstrip().endswith("<") and re.match(r"\s*>", after) and not to_above:       # "Name <address>"
            if any(_TO.match(one) or _WHEN.search(one) for one in below[:2]) or _WHEN.search(after):
                return Shown(_name(before), found.group(), _letter(lines, at, at))
        elif re.fullmatch(r"\W{0,4}(?:\w{1,2}\W{1,3})?", before) and _CLOCK.fullmatch(after):
            name = _name(top[at - 1]) if at else ""
            if name and (_ADDRESS.search(name) or _WHEN.fullmatch(name) or _TO.match(name)):
                name = ""
            if any(_CARD.search(one) for one in below) and said and _words(said) == _words(name) or \
                    not to_above and any(_TO.match(one) or _WHEN.search(one) for one in below):
                return Shown(name, found.group(), _letter(lines, at - 1 if name else at, at))
        return _NOBODY          # the first address isn't the sender's, so nothing after it is either
    return _NOBODY


def _letter(lines: list[str], first: int, last: int) -> str:
    """The subject above the sender's details and the message under them."""
    end = last + 1
    while end < min(last + 9, len(lines)) and (
            _TO.match(lines[end]) or _OTHER.match(lines[end]) or _DETAILS.search(lines[end]) or _ADDRESS.search(lines[end]) or
            len(lines[end]) < 50 and _WHEN.search(lines[end])):
        end += 1
    return "\n".join(lines[:first] + lines[end:])


# ---- does the name fit the address? -------------------------------------------

# Names without an entry in trick_names.
_MORE = {
    "moonpay": ("MoonPay", ("moonpay.com",)),
    "openai": ("OpenAI", ("openai.com", "chatgpt.com")),
}
_CALLED = {**{key: (REAL[key][0], *names) for key, names in MORE_NAMES.items() if key in REAL},
           "zelle": ("Zelle", "Zelle Pay"), "moonpay": ("MoonPay",), "openai": ("OpenAI", "ChatGPT")}


@lru_cache(maxsize=1)
def _table() -> tuple[tuple[re.Pattern, str], ...]:
    """How each company is written in a sender's name. The ones auth.py compares are left to it."""
    rows = []
    for key, names in _CALLED.items():
        if key in BRANDS or key in NAME_ONLY:
            continue
        spelled = {_words(name) for name in names} - {""}
        rows.append((re.compile(rf"\b(?:{'|'.join(sorted(map(re.escape, spelled), key=len, reverse=True))})\b"), key))
    return tuple(rows)


def _company(name: str) -> str:
    """The company a sender's whole name says it is, or ""."""
    plain = _words(name)
    for pattern, key in _table():
        rest, found = pattern.subn(" ", plain)
        words = set(rest.split())
        if found and words <= _OFFICE_WORDS and (key not in EVERYDAY or key == "zelle" or words & _MONEY_WORDS):
            return key
    return ""


def _real(key: str) -> tuple[str, tuple[str, ...]]:
    return _MORE.get(key) or REAL[key]


def _could_be(site: str, key: str, ends: tuple[str, ...]) -> bool:
    """True if the address can be the company's, or only looks different because a letter was read wrong."""
    own = _registered_domain(site)
    names = {key, *ADDRESS_NAMES.get(key, ()), *(end.split(".")[0] for end in ends)}
    return any(site == end or site.endswith("." + end) or _levenshtein(own, _registered_domain(end)) <= 2 for end in ends) or \
        own in OWN_SITES or any(name.replace("-", "") in site.replace("-", "") for name in names if len(name) > 2)


MISMATCH = "Sender name doesn't match the address"      # the same words as for a whole email, see outcome._SHOWN_SENDER


def _as_email(name: str, address: str, heading: str) -> ParsedEmail:
    return ParsedEmail(from_display=name, from_addr=address.lower(), reply_to="", return_path="", subject=heading, date="", sender_ip="",
                       spf="unknown", dkim="unknown", dmarc="unknown", spf_detail="", dkim_detail="", dmarc_detail="",
                       body_text=heading, pages=(), body_seen=heading)


def shown_sender_findings(name: str, address: str, letter: str) -> list[Finding]:
    """A company's name over an address that isn't the company's. `letter` is the subject and the message."""
    site = address.rsplit("@", 1)[-1].lower()
    if not site:
        return []
    # A phone breaks a subject into several lines, and a word into two: "Sign-" and "In".
    email = _as_email(name, address, re.sub(r"-\n", "-", "\n".join([line for line in letter.split("\n") if line.strip()][:8])).replace("\n", " "))
    brand, weight = _claimed_brand(email)
    if brand:
        ends = (BRANDS | NAME_ONLY)[brand]
        if any(_levenshtein(_registered_domain(site), end) <= 2 for end in ends):
            return []
        label = REAL[brand][0] if brand in REAL else brand.capitalize()
    else:
        key, weight = _company(name), 25
        if not key or is_legit_brand_domain(site) and site not in _PERSONAL:
            return []
        label, ends = _real(key)
        if site not in _PERSONAL and _could_be(site, key, ends):
            return []
    found = Finding(BAD if weight >= 25 else WARN, MISMATCH,
                    f'The sender is called "{name}", but the address in the picture ends in {site}, not {ends[0]}.',
                    weight=weight, category="domain")
    alarm = _alarm(email, label) if weight >= 25 else None
    return [f for f in (found, alarm) if f]

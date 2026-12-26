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

from .auth import _MONEY_WORDS, _OFFICE_WORDS, FREEMAIL, _alarm, _claimed_brand, _words
from .imposters import _PERSONAL
from .models import BAD, WARN, Finding
from .parser import ParsedEmail
from .stories import vouched_for
from .trick_names import ADDRESS_NAMES, EVERYDAY, MORE_NAMES, OWN_SITES, REAL
from .urlscan import BRANDS, NAME_ONLY, _levenshtein, _registered_domain

_LINES = 34         # lines of the picture that can hold the sender's details
_ADDRESS = re.compile(r"(?P<who>[^\s<>()\[\]{}\",;:@|\u00bb\u2022]{1,64})@(?P<site>(?:[a-z0-9-]{1,63}\.){1,6}[a-z]{2,24})(?![\w@-]|\.[\w.])", re.I)
_MARK = r"[^\w<]{0,4}"
_FROM = re.compile(rf"{_MARK}(?:from|de|von)\b[\s:{{(]{{0,4}}(?P<rest>.*)", re.I)
# "To jordan@...", "To Jordan Reyes jordan@...", "To: You" and "to me", but not a subject such as "A note" or "To keep your seat".
_TO = re.compile(rf"{_MARK}(?:(?:to|[\u00e0a]|an|para)(?:\s*:|\W*$|\s*<|\s+(?-i:(?:[A-Z\u00c0-\u00dd][\w.'\u2019-]{{0,20}} ){{0,4}})\S{{1,64}}@)|"
                 r"to ?(?:me|you)\b|[\u00e0a] ?(?:moi|vous)\b|an mich\b|to [^@]{1,60}<)", re.I)
_OTHER = re.compile(rf"{_MARK}(?:cc|bcc|cci|date|datum|fecha|sent|envoy[\u00e9e]|subject|objet|reply-?to)\b", re.I)
_WHEN = re.compile(r"\b\d{1,2}[:.h]\d{2}\b|\b(?:mon|tues|wednes|thurs|fri|satur|sun)day\b|\b(?:lun|mar|mercre|jeu|vendre|same)di\b|\b20\d\d\b|\byesterday\b", re.I)
# What the app itself writes under the sender. Only a whole line counts: "Your account is suspended today 5:00" is the email.
_ICONS = r"[^\w\n]{0,4}(?:\w{1,3}[^\w\n]{1,3}){0,2}"
_DETAILS = re.compile(rf"(?:{_ICONS}(?:(?:standard encryption|chiffrement standard)[^\w\n]*(?:tls)?|(?:view |afficher )?(?:security details|(?:les )?d[\u00e9e]tails de s[\u00e9e]curit[\u00e9e])|"
                      rf"learn more|copy address|(?:hide|show|view|see) (?:details|more)|(?:signed|mailed)[ -]by\b.{{0,60}})){{1,3}}{_ICONS}", re.I)
_MONTH = (r"(?:jan(?:uary|vier)?|f[e\u00e9]v(?:rier)?|feb(?:ruary)?|mar(?:ch|s)?|a[pv]r(?:il)?|ma[iy]|june?|juin|jul(?:y)?|juil(?:let)?|aug(?:ust)?|ao[u\u00fb]t|sep(?:t(?:ember|embre)?)?|"
          r"oct(?:ober|obre)?|nov(?:ember|embre)?|d[e\u00e9]c(?:ember|embre)?)")
_DATE_LINE = re.compile(rf"(?:\W{{0,3}}(?:(?:mon|tues?|wed(?:nes)?|thu(?:rs?)?|fri|sat(?:ur)?|sun)(?:day)?|(?:lun|mercre|jeu|vendre|same)(?:di)?|mardi|dimanche|{_MONTH}|today|yesterday|hier|aujourd.hui|at|on|le|"
                        r"\u00e0|[ap]\.? ?m\.?|\d{1,4}(?:st|nd|rd|th|h\d{0,2})?|h(?:ou)?rs?|hours? ago|min(?:ute)?s?|days?|ago)(?!\w)){1,12}\W{0,4}(?:\w{1,2}\W{0,3}){0,3}", re.I)
_OWN_LINE = re.compile(rf"\W{{0,4}}(?:[^@<\n]{{1,60}}<\s?)?{_ADDRESS.pattern}\W{{0,4}}", re.I)
# Outlook: "Wednesday 15 October, 11:20am". A chat writes "Wed, Oct 15 at 11:20" or "Wednesday" between two messages.
_FULL_DATE = re.compile(rf"\W{{0,4}}(?:mon|tues|wednes|thurs|fri|satur|sun)day\b(?=.{{0,40}}\b{_MONTH}\b).{{0,40}}\d[:.h]\d\d(?!\d)", re.I)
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
        # A friend can send you an address in a chat too, so it takes "To" or a whole date to make it the sender's.
        a_mail = any(_TO.match(one) for one in below) or any(_FULL_DATE.match(one) for one in below[:2])
        if before.rstrip().endswith("<") and re.match(r"\s*>", after) and not to_above:       # "Name <address>"
            if a_mail or _WHEN.search(after):
                return Shown(_name(before), found.group(), _letter(lines, at, at))
        elif re.fullmatch(r"\W{0,4}(?:\w{1,2}\W{1,3})?", before) and _CLOCK.fullmatch(after):
            name = _name(top[at - 1]) if at else ""
            if name and (_ADDRESS.search(name) or _WHEN.fullmatch(name) or _TO.match(name)):
                name = ""
            if any(_CARD.search(one) for one in below) and said and _words(said) == _words(name) or \
                    not to_above and a_mail:
                return Shown(name, found.group(), _letter(lines, at - 1 if name else at, at))
        return _NOBODY          # the first address isn't the sender's, so nothing after it is either
    return _NOBODY


_SUBJECT = re.compile(rf"{_MARK}(?:subject|objet|re)\b", re.I)


# "To: keep your account, verify it now." is the email, "To: Jordan, Dana and 3 others" is the app.
_SENTENCE = re.compile(r"(?i:\b(?:your|our|is|are|was|has|have|will|please|now|keep|verify|account|mail ?box|e-?mail|password|payment|locked|suspend\w*|blocked|limited|closed|disabled|expire[ds]?|full|"
                       r"final|notice|warning|urgent|alert|action|required|votre|vos|notre|est|sera|veuillez|compte|bo[i\u00ee]te|bloqu\w+|ferm[e\u00e9]\w*|avis)\b)|"
                       r"\b[a-z\u00e0-\u00ff]{3,}\b[^@]*?\b[a-z\u00e0-\u00ff]{3,}\b")
_NO_SENTENCE = re.compile(r"\b(?:you|and|more|others?|vous|autres?|inbox|hide|show|view|details|undisclosed|recipients)\b", re.I)


def _of_the_app(line: str) -> bool:
    """Whether the app wrote this whole line under the sender. One that stays by mistake does no harm."""
    if _SUBJECT.match(line):
        return False
    if label := _TO.match(line) or _OTHER.match(line):
        rest = _ADDRESS.sub(" ", line[label.start():] if "@" in label.group() else line[label.end():])
        rest = re.sub(rf"^{_MARK}(?:to|[\u00e0a]|an|para)\b", " ", rest, flags=re.I)
        return bool(_DATE_LINE.fullmatch(rest)) or not _SENTENCE.search(_NO_SENTENCE.sub(" ", rest))
    return bool(_DETAILS.fullmatch(line) or _DATE_LINE.fullmatch(line) or _OWN_LINE.fullmatch(line))


def _letter(lines: list[str], first: int, last: int) -> str:
    """The subject above the sender's details and the message under them."""
    end = last + 1
    while end < min(last + 9, len(lines)) and _of_the_app(lines[end]):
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
    """How each company is written in a sender's name."""
    rows = []
    for key, names in _CALLED.items():
        spelled = {_words(name) for name in names} - {""}
        rows.append((re.compile(rf"\b(?:{'|'.join(sorted(map(re.escape, spelled), key=len, reverse=True))})\b"), key))
    return tuple(rows)


# Scammers put the whole story into the name: "McAfee Protection Expired".
_STORY_WORDS = frozenset(
    "antivirus expired expires expiration expiry license licence membership plan plans plus premium protection renew renewal renewals "
    "subscription subscriptions suspended virus warning abonnement expire renouvellement".split())


# "Karen Holt via SharePoint": the service sends it, whatever stands before.
_VIA = re.compile(r"^.{1,60} (?:via|using|on) (?=(?:microsoft )?(?:share ?point|one ?drive)(?: online)?$)")
# Microsoft makes both and has no other sites for them, so a site with the word in its name isn't theirs.
_NOWHERE_ELSE = frozenset(("sharepoint", "onedrive"))


def _company(name: str) -> str:
    """The company a sender's whole name says it is, or ""."""
    plain = _VIA.sub("", _words(name))
    for pattern, key in _table():
        rest, found = pattern.subn(" ", plain)
        words = set(rest.split())
        if not found or not words <= _OFFICE_WORDS | _STORY_WORDS or not words & _STORY_WORDS and (key in BRANDS or key in NAME_ONLY):
            continue        # auth.py has compared the plain names of those two lists already
        if key not in EVERYDAY or key == "zelle" or words & (_MONEY_WORDS | _STORY_WORDS):
            return key
    return ""


def _real(key: str) -> tuple[str, tuple[str, ...]]:
    return _MORE.get(key) or REAL[key]


def _could_be(site: str, key: str, ends: tuple[str, ...]) -> bool:
    """True if the address can be the company's, or only looks different because a letter was read wrong."""
    own = _registered_domain(site)
    names = {key, *ADDRESS_NAMES.get(key, ()), *(end.split(".")[0] for end in ends)}
    return any(site == end or site.endswith("." + end) or _levenshtein(own, _registered_domain(end)) <= 2 for end in ends) or own in OWN_SITES or \
        key not in _NOWHERE_ELSE and any(name.replace("-", "") in site.replace("-", "") for name in names if len(name) > 2)


# Theirs too, but on no other list. The last one sends Intelcom's delivery notes.
_ALSO_THEIRS = ("postescanada.ca", "postescanada-canadapost.ca", "onedrive.com", "windows.com", "progressionlive.com")


def _nobody_else(site: str) -> bool:
    """A site where only the company itself has addresses, so a stranger can't write from there."""
    return site not in _PERSONAL and (vouched_for(site) or _registered_domain(site) in _ALSO_THEIRS)


def _with_its_customers(site: str, ends: tuple[str, ...]) -> bool:
    """Rogers and Videotron write from the site where their customers have mailboxes too. That is no wrong address."""
    return site not in FREEMAIL and any(_registered_domain(site).split(".")[0] == end.split(".")[0] for end in ends)


MISMATCH = "Sender name doesn't match the address"      # the same words as for a whole email, see outcome._SHOWN_SENDER


def _as_email(name: str, address: str, heading: str) -> ParsedEmail:
    return ParsedEmail(from_display=name, from_addr=address.lower(), reply_to="", return_path="", subject=heading, date="", sender_ip="",
                       spf="unknown", dkim="unknown", dmarc="unknown", spf_detail="", dkim_detail="", dmarc_detail="",
                       body_text=heading, pages=(), body_seen=heading)


def shown_sender_findings(name: str, address: str, letter: str) -> list[Finding]:
    """A company's name over an address that isn't the company's. `letter` is the subject and the message."""
    site = address.rsplit("@", 1)[-1].lower()
    if not site or _nobody_else(site):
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
        if not key:
            return []
        label, ends = _real(key)
        # Zelle has no address of its own for this: thousands of banks write in its name.
        if site not in _PERSONAL and (key == "zelle" or _could_be(site, key, ends)) or _with_its_customers(site, ends):
            return []
    found = Finding(BAD if weight >= 25 else WARN, MISMATCH, f'The sender is called "{name}", but anyone can get an address at {site}.' if site in ends else
                    f'The sender is called "{name}", but the address in the picture ends in {site}, not {ends[0]}.',
                    weight=weight, category="domain")
    alarm = _alarm(email, label) if weight >= 25 else None
    return [f for f in (found, alarm) if f]


def links_elsewhere(name: str, address: str, hosts: list[str]) -> list[Finding]:
    """An email in a company's name with links that all go to somebody else. A shop's email names its
    courier and its bank, so only the sender's own name counts here, not the companies in the text."""
    strange = [found for host in hosts if (found := next(iter(shown_sender_findings(name, "x@" + host, "")), None))]
    sites = sorted({_registered_domain(host) for host in hosts})
    if not hosts or len(strange) < len(hosts) or strange[0].weight < 25:
        return []
    # When the address ends in the same strange site, that has been counted already.
    known = bool(shown_sender_findings(name, address, "")) and sites == [_registered_domain(address.rsplit("@", 1)[-1].lower())]
    return [Finding(BAD, f'Brand lure: "{name[:40]}"',
                    f"The email says it is from {name[:40]}, but its link goes to {', '.join(sites[:3])}. "
                    "A company links to its own site. Don't use the link. Type the company's address yourself.", weight=5 if known else 30, category="domain")]

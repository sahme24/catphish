"""Who a text message came from: the sender at the top of a screenshot, and an
office here that writes from a number abroad.

A screenshot starts with the phone's own header: the clock, a back arrow, the
sender, "Text Message", the time. Only a line of that header that holds nothing
but a phone number or an email address counts. Whenever the picture leaves a
doubt, nothing is found.

What is found is used by the rules only. It is never put in the case, so it is
not saved, looked up or shown as the sender (see scan_sms).
"""

from __future__ import annotations

import re
import unicodedata

_TOP = 1500         # a phone's header is well within this
_LINES = 14
_LONGEST = 70       # characters in one line of a header

# ---- phone numbers ---------------------------------------------------------

# Country codes in use, without 1 (Canada, the US and their neighbours) and
# the codes that belong to no country, such as 800.
_COUNTRY = re.compile(r"7|2[07]|3[0-469]|4[013-9]|5[1-8]|6[0-6]|8[1246]|9[0-58]|"
                      r"(?:2[1-689]|3[578]|42|5[09]|6[789]|85)\d|88[06]|96[0-8]|97[0-79]|99[2-68]")
_ABROAD = re.compile(r"(?:\+|00|011[ .-]?)[ (]{0,2}([2-9](?:[ ().\-\u2010-\u2015]{0,3}\d){8,14})")
_LOCAL = re.compile(r"(?:\+? ?1[ .-]{0,2})?\(?[2-9]\d\d(?:\) ?|[ .-]{1,2})[2-9]\d\d[ .-]{1,2}\d{4}|\+1[2-9]\d{9}")


def _plain(number: str) -> str:
    """Without the unseen marks phones put around a number they copy."""
    shown = "".join(c for c in number[:100] if unicodedata.category(c) != "Cf")
    return " ".join(shown.split())


def from_abroad(number: str) -> bool:
    """True for a full phone number that starts with another country's code.
    One without a code says nothing, and +1 is ours."""
    found = _ABROAD.fullmatch(_plain(number))
    digits = re.sub(r"\D", "", found[1]) if found else ""
    return 10 <= len(digits) <= 15 and bool(_COUNTRY.match(digits))


# ---- the header of a screenshot --------------------------------------------

# What reading a picture makes of the arrows, icons and initials beside a
# sender. Never a sign that gives a number another meaning, such as $ or #.
_ODD = r"[^\w\s$\u00a3\u20ac\u00a5\u20b9#%+*=:/]"
_BESIDE = rf"(?:{_ODD}{{1,3}}|[A-Za-z]|[A-Z]{{2}}|[:+=]|SIM ?[12])"
_ARROW = r"[<\u2039\u2190\u00ab\u276e]"
_SENDER = re.compile(
    rf"(?P<before>(?:{_ARROW}-? ?\d{{1,3}} )?(?:{_BESIDE} ){{0,3}}{_ODD}{{0,2}}?)"
    rf"(?P<sender>\+ ?[2-9][\d ().\-\u2010-\u2015]{{8,22}}\d|{_LOCAL.pattern}|"
    r"[\w.+'-]{1,64}@(?:[\w-]{1,63}\.){1,5}[a-zA-Z]{2,24})"
    rf"{_ODD}{{0,2}}(?: {_BESIDE}){{0,4}}")
_HAS_ARROW = re.compile(_ARROW)
# The end of a header. What stands under one of these is the message.
_TIME = r"\d{1,2}[:.]\d\d(?: ?[ap]\.?m\.?)?"
_DAY = (r"(?:today|yesterday|(?:mon|tues?|wed(?:nes)?|thu(?:rs)?|fri|sat(?:ur)?|sun)(?:day)?|"
        r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]{0,6}\.?|\d{1,4}(?:st|nd|rd|th)?|at)")
_LABEL = re.compile(
    rf"\W{{0,3}}(?:(?:text message|i ?message|sms|mms|rcs)(?:\W{{1,3}}(?:text message|i ?message|sms|mms|rcs|today))?|"
    rf"(?:{_DAY}[ ,.\u00b7\u2022/-]{{1,3}}){{1,5}}{_TIME}|\d{{1,2}}[:.]\d\d ?[ap]\.?m\.?)\W{{0,3}}", re.I)
# The line with the clock, the signal and the battery.
_CLOCK = re.compile(r"\d{1,2}[:.]\d\d")
_SIGNAL = re.compile(r"\W{0,2}(?:lte\+?|[345]g\+?|volte|wi-?fi|\d{1,3}%)\W{0,2}", re.I)
_CARRIER = re.compile(r"rogers|telus|koodo|virgin|freedom|verizon|at&t|t-mobile", re.I)
_WORDS = frozenset("a an and are ask at be buy by call can come do for from get go got he her him hi his how i if in "
                   "is it its let me meet my need new no not of off ok on or our out pay pm rent see she so some text "
                   "that the then they this to up us was we when who will with yes you your".split()) - {"i", "a", "pm"}
# Buttons and small print of the phone's own.
_BUTTON = re.compile(rf"(?:{_ARROW}-? ?)?(?:messages?|back|edit|details|sim ?[12]|block(?: number)?|report spam|"
                     r"add (?:to )?contacts?|unknown(?: sender)?|not in (?:your )?contacts)", re.I)
_ICONS = re.compile(rf"(?:{_ARROW}-? ?\d{{1,3}}|(?:{_BESIDE}(?: |$)){{1,4}})")
_CHAT = frozenset(("HI", "OK", "NO", "YO"))
_AN_EMAIL = re.compile(r"^\W{0,3}(?:from|to|cc|subject|date|sent|reply-to|de|\u00e0|objet|envoy\u00e9) ?:|\bto me\b|"
                       r"\binbox\b|\breply all\b|\bunsubscribe\b", re.I | re.M)


def _status(line: str) -> bool:
    """True for the line with the clock, or the signal and battery."""
    parts = line.split()
    if not any(_CLOCK.fullmatch(p) or _SIGNAL.fullmatch(p) for p in parts):
        return False
    return len(parts) <= 10 and all(
        len(p) <= 4 and p.lower() not in _WORDS or _CLOCK.fullmatch(p) or _SIGNAL.fullmatch(p) or _CARRIER.fullmatch(p)
        for p in parts)


def _icons(line: str) -> bool:
    return bool(_ICONS.fullmatch(line)) and line not in _CHAT


def _split(text: str) -> tuple[str, str]:
    """(the sender in the header or "", what comes under the header)."""
    lines = [" ".join(line.split()) for line in text[:_TOP].split("\n")]
    lines = [line for line in lines if line][:_LINES + 1]
    sender, header, at, own_line = "", False, 0, -1
    while at < min(len(lines), _LINES):
        line = lines[at]
        if len(line) > _LONGEST:
            break
        if _LABEL.fullmatch(line):
            header, at = True, at + 1
            # The time can stand under "Text Message".
            while at < len(lines) and len(lines[at]) <= _LONGEST and _LABEL.fullmatch(lines[at]):
                at += 1
            own_line = -1
            break
        found, took = _SENDER.fullmatch(line), 1
        if not found and at + 1 < len(lines) and len(lines[at + 1]) <= _LONGEST and re.search(r"[+(]", line):
            found, took = _SENDER.fullmatch(f"{line} {lines[at + 1]}"), 2      # too long for one line
        if found and _is_sender(found["sender"]):
            if sender:
                return "", "\n".join(lines[at:])        # two numbers, and no way to tell which
            sender, own_line = found["sender"], at + took
            header = header or bool(_HAS_ARROW.search(found["before"]))
            at += took
        elif _status(line) or _BUTTON.fullmatch(line) or _HAS_ARROW.match(line) and _icons(line):
            # A time alone can be somebody's message, so it doesn't count yet.
            header, at = header or not _CLOCK.fullmatch(line), at + 1
        elif _icons(line):
            at += 1
        else:
            break
    rest = lines[at:]
    # Without a label between them, a line that goes on from the number is a
    # sentence that started with it.
    goes_on = own_line == at and bool(rest) and rest[0][:1].islower()
    if not header or goes_on or not any(re.search(r"[^\W\d_]{2}", line) for line in rest):
        sender = ""
    if "@" in sender and _AN_EMAIL.search(text[:_TOP]):
        sender = ""         # a picture of an email, which always has an address
    return sender, "\n".join([*rest, text[_TOP:]] if rest else [text])


def _is_sender(sender: str) -> bool:
    return "@" in sender or bool(_LOCAL.fullmatch(sender)) or from_abroad(sender)


def picture_sender(text: str) -> str:
    """The phone number or email address at the top of a screenshot's text, or
    "" when there is none or it isn't clear."""
    return _split(text)[0]


# ---- an office here that writes from abroad --------------------------------

_STATE = (r"(?:alabama|alaska|arizona|arkansas|california|colorado|connecticut|delaware|florida|hawaii|idaho|illinois|"
          r"indiana|iowa|kansas|kentucky|louisiana|maine|maryland|massachusetts|michigan|minnesota|mississippi|missouri|"
          r"montana|nebraska|nevada|new (?:hampshire|jersey|mexico|york)|(?:north|south) (?:carolina|dakota)|ohio|"
          r"oklahoma|oregon|pennsylvania|rhode island|tennessee|texas|utah|vermont|(?:west )?virginia|washington|"
          r"wisconsin|wyoming|ontario|qu[e\u00e9]bec|british columbia|alberta|manitoba|saskatchewan|nova scotia|"
          r"new brunswick|newfoundland)")
# Offices only Canada or the US has. A court or a toll road needs its state or
# province beside it, since other countries have those too.
_POST = r"(?:usps|u\.? ?s\.? postal service|united states postal service|canada ?post|postes ?canada)"
_OFFICE = (rf"(?:{_POST}|e-?z ?-?pass|sun ?pass|fas ?trak|txtag|peach ?pass|407 ?-?etr|"
           r"cra|canada revenue(?: agency)?|agence du revenu(?: du canada)?|revenu qu[e\u00e9]bec|"
           r"irs|internal revenue service|service ?canada|service ?ontario|service ?bc|cbsa|"
           r"canada border services(?: agency)?|(?:u\.?s\.? )?social security administration|"
           rf"(?:{_STATE} )?(?:dmv|department of motor vehicles)|"
           rf"{_STATE} (?:state )?(?:(?:superior|supreme|provincial|district|circuit|municipal|traffic) )?"
           r"(?:courts?|tolls?|toll ?way|turnpike|dot|department of [a-z]+|ministry of [a-z]+)|"
           rf"(?:superior|supreme|provincial|district|circuit|municipal|traffic) court of (?:the state of )?{_STATE})")
_MORE = (r"(?:final|last|urgent|official|important|services?|alerts?|notices?|notifications?|reminders?|team|customer|"
         r"support|delivery|tolls?|payments?|statement|message|msg|updates?|info|collections?|enforcement|security|"
         r"tracking|express|account|agency|department|center|centre|avis)")
_ASK = r"\b(?:pay|settle|update|confirm|verify|re-?schedule|claim|payer|payez|r[e\u00e9]gler|confirme[rz]|v[e\u00e9]rifiez)\b"
# It says who it is: "This is Officer Daniels from the CRA".
_INTRODUCES = re.compile(
    rf"\b(?:this is|we are) (?:(?:[\w.'-]{{1,20}} ){{1,3}}?(?:from|with|at) )?(?:the )?{_OFFICE}"
    r"(?= ?[.,:;!-]| (?:calling|contacting|writing|informing|notifying|regarding|with an?)\b)", re.I)
_SPEAKS = (
    # "USPS: ...", "[Canada Post] ...", "E-ZPass Final Notice. ..."
    re.compile(rf"^\W{{0,4}}(?:(?:from|alert|dear|msg|notice|urgent|important|final notice)\W{{1,3}})?(?:the )?{_OFFICE}"
               rf"(?:(?: {_MORE}){{0,4}} ?(?:[:\]|]| ?[-\u2013\u2014] )|(?: {_MORE}){{1,4}} ?[.!\n])", re.I | re.M),
    # "- Canada Post", "Have a nice day, USPS team"
    re.compile(rf"[-\u2013\u2014] ?(?:the |your )?{_OFFICE}(?: {_MORE}){{0,2}}\W{{0,3}}$", re.I | re.M),
    re.compile(r"\b(?:thank you|thanks|sincerely|regards|(?:nice|great|good|wonderful|lovely) day)[\s,.!-]{1,4}"
               rf"(?:from )?(?:the |your )?{_OFFICE}\b", re.I),
)
_NAMED = re.compile(rf"(?<!\bby )(?<!\bvia )(?<!\bthrough )(?<!\busing )\b{_OFFICE}\b", re.I)
_ASKS = re.compile(_ASK, re.I)
# Somebody who writes as a person, or about a scam, isn't posing as an office.
_A_PERSON = re.compile(
    r"\bi(?:'[a-z]{1,2}\b| [a-z]{2,})|\bmy (?!account|cra|service|ssa|usps|benefits)|\b(?:mine|mom|mum|dad|bro|lol|"
    r"ha(?:ha)+|je|moi|mes)\b|\bj'[a-z]|(?-i:\bme\b)|\b(?:scams?|fake|phishing)\b", re.I)


def poses_as_office(text: str, unknown_link: bool = False, from_picture: bool = False) -> bool:
    """True if a text is told as if a Canadian or US road, post or government
    office wrote it. Naming one isn't enough. `unknown_link` says it links to a
    site we can't vouch for."""
    message = _split(text)[1] if from_picture else text
    message = message[:2000].replace("\u2019", "'")
    message = "\n".join(" ".join(line.split()) for line in message.split("\n") if line.strip())
    flat = message.replace("\n", " ")
    if _INTRODUCES.search(flat):
        return True
    if _A_PERSON.search(flat):
        return False
    return any(told.search(message) for told in _SPEAKS) or \
        unknown_link and bool(_NAMED.search(flat) and _ASKS.search(flat))

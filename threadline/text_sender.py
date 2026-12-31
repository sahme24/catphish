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

# What reading a picture makes of the arrows, icons and the initial beside a
# sender. Never a sign that gives a number another meaning, such as $ or #.
_ODD = r"[^\w\s$\u00a3\u20ac\u00a5\u20b9#%+*=:/]"
_BESIDE = rf"(?:{_ODD}{{1,3}}|[A-Za-z]|[:+=]|SIM ?[12])"
_ARROW = r"[<\u2039\u2190\u00ab\u276e]"
_SENDER = re.compile(
    rf"(?P<before>(?:{_ARROW}-? ?\d{{1,3}} )?(?:{_BESIDE} ){{0,3}}{_ODD}{{0,2}}?)"
    rf"(?P<sender>\+ ?[2-9][\d ().\-\u2010-\u2015]{{8,22}}\d|{_LOCAL.pattern}|"
    r"[\w.+'-]{1,64}@(?:[\w-]{1,63}\.){1,5}[a-zA-Z]{2,24})"
    rf"{_ODD}{{0,2}}(?: {_BESIDE}){{0,4}}")
_HAS_ARROW = re.compile(_ARROW)
# The end of a header. What stands under one of these is the message.
_GAP = r"[ ,.\u00b7\u2022+*\u00ab\u00bb-]{1,3}"     # a dot between them is read as many things
_TIME = r"\d{1,2}[:.]\d\d(?: ?[ap]\.?m\.?)?"
_DAY = r"(?:today|yesterday|(?:mon|tues?|wed(?:nes)?|thu(?:rs)?|fri|sat(?:ur)?|sun)(?:day)?)"
_MONTH = (r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|"
          r"oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)")
_DATE = (rf"(?:{_MONTH}{_GAP}\d{{1,2}}|\d{{1,2}}{_GAP}{_MONTH}|\d{{1,2}}[/-]\d{{1,2}}(?:[/-](?:20)?\d\d)?|"
         r"20\d\d-\d\d-\d\d)")
_KIND = r"(?:text message|i ?message|sms|mms|rcs)"
_LABEL = re.compile(
    rf"\W{{0,3}}(?:{_KIND}(?:\W{{1,3}}{_KIND})?|\d{{1,2}}[:.]\d\d ?[ap]\.?m\.?|"
    rf"(?:{_DAY}{_GAP}(?:{_DATE}{_GAP})?|{_DATE}{_GAP})(?:20\d\d{_GAP})?(?:at )?{_TIME})\W{{0,3}}", re.I)
# The line with the clock, the signal and the battery. The bars and symbols in
# it are read as a few thin letters, such as "all" or "oil".
_CLOCK = re.compile(r"\d{1,2}[:.]\d\d")
_SIGNAL = re.compile(r"\W{0,2}(?:lte\+?|[345]g\+?|volte|wi-?fi|\d{1,3}%)\W{0,2}", re.I)
_CARRIER = re.compile(r"rogers|telus|koodo|virgin|freedom|verizon|at&t|t-mobile", re.I)
_BARS = re.compile(r"[^\w\s$#]{1,4}|\W?\d{1,2}\W?|\W?[a-z]{1,2}\W?|\W?(?=[a-z]{0,3}[il])[ilouarw]{3,4}\W?", re.I)
_WORDS = frozenset("an as at be by do go he hi id if in is it me my no of ok on or so td to up us we will".split())
# Buttons and small print of the phone's own.
_BUTTON = re.compile(rf"(?:{_ARROW}-? ?)?(?:messages?|back|edit|details|sim ?[12]|block(?: number)?|report spam|"
                     r"add (?:to )?contacts?|unknown(?: sender)?|not in (?:your )?contacts)", re.I)
_ICONS = re.compile(rf"(?:{_ARROW}-? ?\d{{1,3}}|(?:{_BESIDE}(?: |$)){{1,4}})")
# A header has few lines of each kind. More of them is a message made to look
# like one.
_MOST = {"status": 2, "button": 3, "icons": 4, "label": 3}
_AN_EMAIL = re.compile(r"^\W{0,3}(?:from|to|cc|subject|date|sent|reply-to|de|\u00e0|objet|envoy\u00e9) ?:|\bto me\b|"
                       r"\binbox\b|\breply all\b|\bunsubscribe\b", re.I | re.M)


def _status(line: str) -> bool:
    """True for the line with the clock, or the signal and battery."""
    parts = line.split()
    if not any(_CLOCK.fullmatch(p) or _SIGNAL.fullmatch(p) for p in parts):
        return False
    known = [bool(_CLOCK.fullmatch(p) or _SIGNAL.fullmatch(p) or _CARRIER.fullmatch(p) or p.lower() in ("am", "pm"))
             for p in parts]
    # The battery can lose its %, but more numbers than that say something.
    if sum(any(c.isdigit() for c in p) for k, p in zip(known, parts) if not k) > 1:
        return False
    return len(parts) <= 10 and sum(bool(_CLOCK.fullmatch(p)) for p in parts) <= 1 and all(
        k or _BARS.fullmatch(p) and p.strip("\"'.,()").lower() not in _WORDS for k, p in zip(known, parts))


def _kind(line: str) -> str:
    """Which line of a phone's header this is, or "" for any other line."""
    if len(line) > _LONGEST:
        return ""
    if _LABEL.fullmatch(line):
        return "label"
    if _status(line):
        return "status"
    if _BUTTON.fullmatch(line):
        return "button"
    return "icons" if _ICONS.fullmatch(line) else ""


# Without a sender, accept only a clock, optional signal and battery, then the app label.
# The general status parser also allows loose letters and numbers beside the clock.
_PHONE_CLOCK = re.compile(r"(?:[01]?\d|2[0-3]):[0-5]\d(?: (?:(?:all|oil|ll|lll) )?(?:[345]G|LTE|Wi-?Fi)\+?)?(?: \d{1,3}%)?", re.I)


def split_picture(text: str) -> tuple[str, str]:
    """(the sender at the top of a screenshot's text, the message under the
    header). An empty sender with a shortened message means the clock and
    messaging label were visible alone. Keep the whole text when in doubt.

    What is cut off holds nothing but lines a phone writes itself: whoever
    wrote the message must not be able to hide a part of it."""
    whole = ("", text)
    lines, start = [], 0        # (a line, where the next one starts)
    for raw in text[:_TOP].split("\n"):
        start += len(raw) + 1
        if line := " ".join(raw.split()):
            lines.append((line, start))
    lines = lines[:_LINES]
    sender, header, labelled, at, own_line, seen = "", False, False, 0, -1, dict.fromkeys(_MOST, 0)
    while at < len(lines):
        line = lines[at][0]
        kind = _kind(line)
        if labelled and kind != "label":
            break
        if not kind:
            found, took = _SENDER.fullmatch(line) if len(line) <= _LONGEST else None, 1
            if not found and at + 1 < len(lines) and re.search(r"[+(]", line):
                both = f"{line} {lines[at + 1][0]}"      # too long for one line
                found, took = _SENDER.fullmatch(both) if len(both) <= _LONGEST else None, 2
            if not found or not _is_sender(found["sender"]):
                break
            if sender:
                return whole        # two numbers, and no way to tell which
            sender, own_line = found["sender"], at + took
            header = header or bool(_HAS_ARROW.search(found["before"]))
            at += took
            continue
        seen[kind] += 1
        if seen[kind] > _MOST[kind]:
            return whole
        labelled = kind == "label"
        # A time or an initial alone can be somebody's message, so it doesn't count yet.
        header = header or kind in ("label", "button") or kind == "status" and not _CLOCK.fullmatch(line) or \
            bool(_HAS_ARROW.match(line))
        at += 1
    if not sender and len(lines) >= 3 and _PHONE_CLOCK.fullmatch(lines[0][0]) and lines[1][0] in ("Messages", "Text Message", "iMessage"):
        # Stop at the label. The next line may be a number the message asks you to call.
        return "", text[lines[1][1]:].strip()
    if not sender or not header or at >= len(lines) and len(text) <= _TOP:
        return whole
    message = text[lines[at - 1][1]:].strip()
    # Without a label between them, a line that goes on from the number is a
    # sentence that started with it.
    if own_line == at and message[:1].islower() or not re.search(r"[^\W\d_]{2}", message):
        return whole
    if "@" in sender and _AN_EMAIL.search(text[:_TOP]):
        return whole        # a picture of an email, which always has an address
    return sender, message


# ---- what a phone writes around and under a message -------------------------

# Whole lines the phone writes itself, never a part of somebody's sentence.
_NOTES = (
    r"the sender (?:and other recipients are|is) not in your contact list\.?",
    r"if you did not expect this message from an unknown sender, it may be spam\.?",
    r"this conversation from an unknown sender will be automatically deleted in \d{1,2} days\.?",
    r"this message is from an unsaved number\. beware of smishing and phishing\.?",
    "help block spam by confirming this message is spam", "not spam confirm spam", "saving this number will add a new contact",
    "(?:stop or )?report (?:junk|spam)(?: add contact)?", "(?:delete )?mark as (?:known|spam)", "block number",
    # The menu of a message held down, with its icons.
    r"(?:pin[^\n]{0,5}\s{1,3})?(?:mark as (?:un)?read[^\n]{0,5}\s{1,3})?hide alerts[^\n]{0,5}\s{1,3}delete[^\n]{0,5}",
    "tap to load preview", "unread", "mark as read reply",
)
_NOTE = "|".join(note.replace(" ", r"\s{1,3}") for note in _NOTES)
_BOX = r"(?:text ?message|i ?message|(?:sms|rcs|mms) message|type a message|write your response)(?:\W{1,3}(?:sms|mms|rcs))?"
_READY = r"(?:okay|ok|yes|yeah|no|thanks|thank you|sure|fine|good|done|all right|sounds good|i['\u2019]?m sorry)"
_AROUND = re.compile(
    rf"^[^\w\n]{{0,6}}(?=(?-i:[A-Z]))(?:{_NOTE}|"
    r"(?:texting|rcs chat) with [^\w\n]{0,3}\d[\d ().-]{2,18}(?: ?\([a-z/]{3,10}\))?|"
    rf"{_READY}(?:[^\w\n]{{1,4}}{_READY}){{1,3}})[^\w\n]{{0,6}}$", re.I | re.M)
# The empty box to type in, with the pictures beside it, is the last thing.
_EMPTY_BOX = re.compile(rf"^(?:[^\w\n]{{0,3}}\w?[^\w\n]{{1,3}})?(?=(?-i:[A-Z]|iM)){_BOX}(?:\W{{1,3}}\w{{0,2}}){{0,4}}$", re.I | re.M)


def words_of_sender(message: str) -> str:
    """The message in a screenshot without the lines the phone wrote itself:
    the times between messages, the notes about an unknown sender, buttons."""
    lines = [line.strip() for line in _AROUND.sub("", message).strip().split("\n")]

    def own(line: str, last: bool) -> bool:
        if not 0 < len(line) <= _LONGEST or line[0].islower() and not line.startswith("iM"):
            return False
        # "Text message me at 5" is somebody's, wherever it stands.
        return bool(_LABEL.fullmatch(line) or last and _EMPTY_BOX.fullmatch(line) and
                    _WORDS.isdisjoint(re.sub(_BOX, "", line.lower()).split()))

    return "\n".join(line for at, line in enumerate(lines, 1) if not own(line, at == len(lines))).strip() or message


def _is_sender(sender: str) -> bool:
    return "@" in sender or bool(_LOCAL.fullmatch(sender)) or from_abroad(sender)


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


def poses_as_office(text: str, unknown_link: bool = False) -> bool:
    """True if a text is told as if a Canadian or US road, post or government
    office wrote it. Naming one isn't enough. `unknown_link` says it links to a
    site we can't vouch for."""
    message = text[:2000].replace("\u2019", "'")
    message = "\n".join(" ".join(line.split()) for line in message.split("\n") if line.strip())
    flat = message.replace("\n", " ")
    if _INTRODUCES.search(flat):
        return True
    if _A_PERSON.search(flat):
        return False
    return any(told.search(message) for told in _SPEAKS) or \
        unknown_link and bool(_NAMED.search(flat) and _ASKS.search(flat))

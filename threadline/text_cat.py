"""Text the cat: the conversation, whichever messaging company carries it.

A person sends a screenshot or the words of a weird text or email, and gets the
answer as a text. This module decides what the cat says and when. It doesn't
know who carries the messages: a door (sendblue.py) hands it what arrived and a
Talk to answer with. The check itself is the website's own, handed in as well.

Promises kept here, and tested (tests/test_text_cat.py):
- The cat never sends a link. An address in an answer is written so that a
  phone doesn't turn it into one, and a phone number is left out.
- It never writes first, and never leaves a question without an answer.
- It never says that a message is safe.
- Nothing about a message is saved or logged. What WHY needs stays in memory
  for an hour at most.
"""

from __future__ import annotations

import asyncio
import logging
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Protocol
from weakref import WeakValueDictionary

from . import outcome, playbooks
from .urlscan import BARE_LINK_RE, URL_RE, bare_links, refang

logger = logging.getLogger(__name__)


# ---- every sentence the cat can say ----------------------------------------

HELLO = ("Hi, I'm CatPhish, the cat that checks weird messages. Got a text or email that feels "
         "wrong? Send me a screenshot of it, or copy its words to me.\n\n"
         "I'm automated and can be wrong. I never send links.")
SAVE_ME = "Save me as a contact, so you can find me again:"
HELP = ("Send me a screenshot or the words of a weird text or email, and I'll tell you what I see. I'm automated and can be wrong.\n"
        "Reply WHY for all the reasons, or STOP and I'll be quiet until you text START.")
LOOKING = "I'm looking at it."
WELCOME = "You're welcome! Send me the next odd one any time."
SEND_IT = "Send me a screenshot of the message, or copy all of its words to me. Then I can look at it."
ANSWERED = "My answer to the last one is just above. For another message, send me a screenshot of it."
TOO_SHORT = ("That's too short for me to check. Send me a screenshot of the whole message, or copy all "
             "of its words.")
SECRET = ("That looks like a password, a code or a card number. Please never send those to anybody, "
          "me included. I didn't check or keep it. Delete it from this chat too.")
NO_WHY = "I don't have that one any more. Send me the message again and I'll take another look."
WHY_HINT = "Reply WHY for all the reasons."

# What somebody sent that isn't a picture we can read.
VOICE = "I can't listen to voice messages. Send me a screenshot, or type the words."
VIDEO = "I can't watch videos. Pause it on the message, take a screenshot and send me that."
CONTACT = "I can't read a contact card. Send me a screenshot of the message instead."
PHOTO_TYPE = ("I can't open this kind of photo. Take a screenshot of the message and send me that. "
              "Screenshots always work.")
FILE = "I can't open files. Send me a screenshot of the message, or copy its words to me."

# When something went wrong. Each has its own sentence, and says what to do.
NO_WORDS = "I couldn't read any words in that picture. Send me a sharper one that shows the whole message."
UNREADABLE = "I couldn't open that picture. Cut it down to the message and send it again, or copy the words to me."
TOO_BIG = "That picture is too big for me. Cut it down to the message and send it again."
NO_PICTURE = "The picture didn't reach me. Please send it again."
TOO_LONG = "That's too many words for me at once. Send me only the message itself, or a screenshot of it."
BUSY = "I'm checking a lot of messages right now, so I didn't get to yours. Please send it again in a few minutes."
SLOW = "That took too long, so I have no answer for you. Please send it again in a few minutes."
TROUBLE = "Something went wrong on my side, so I didn't check it. Please send it again in a few minutes."
RESTART = "I had to stop halfway, so I have no answer for you. Please send it again in a few minutes."
UNTIL_THEN = "Until then, don't tap its links, and ask somebody you trust."
DAY_FULL = "That's all I can check for you today. Ask me again tomorrow. " + UNTIL_THEN
ALL_FULL = "I've checked all the messages I can today. Ask me again tomorrow. " + UNTIL_THEN
TO_BE_CAREFUL = "Still, to be careful"
FIRST_PICTURES = "I only looked at the first {n} pictures."

FIXED = (HELLO, SAVE_ME, HELP, LOOKING, WELCOME, SEND_IT, ANSWERED, TOO_SHORT, SECRET, NO_WHY,
         WHY_HINT, VOICE, VIDEO, CONTACT, PHOTO_TYPE, FILE, NO_WORDS, UNREADABLE,
         TOO_BIG, NO_PICTURE, TOO_LONG, BUSY, SLOW, TROUBLE, RESTART, DAY_FULL, ALL_FULL,
         TO_BE_CAREFUL, FIRST_PICTURES)


# ---- what a person can write to the cat ------------------------------------

def _bare(words: str) -> str:
    """Only the words: small letters, one space between them, no signs."""
    return " ".join(re.findall(r"\w+", words.lower()))


def _only(*words: str) -> re.Pattern:
    return re.compile("|".join(words))


# All of these are matched with _bare() words. First what phone companies
# treat as stop, in English and French.
_STOP = _only("stop", "stop ?all", "unsubscribe", "cancel", "end", "quit", "revoke", "opt ?out",
              "arr[eê]te?r?", "d[eé]sabonner", "stop (?:it|texting me|please)")
_START = _only("start", "unstop", "commencer")
_HELP = _only("help", "aide", "info", "menu", "help me",
              "(?:who|what) are you", "are you (?:a )?(?:real|bot|robot|human|person|real person|ai)",
              "what can you do", "how does (?:this|it) work", "qui es tu")
_WHY = _only("why", "why (?:is that|not|so|though)", "pourquoi", "reasons?", "(?:tell me )?more", "details?")
_THANKS = _only("(?:(?:ok|okay|great|perfect|good|super|awesome) )?(?:thanks?|thank (?:you|u)|thx|ty|tysm|cheers|merci)"
                "(?: (?:you|a lot|so much|very much|again|cat|catphish|kitty|beaucoup|for (?:the|your) help|for checking|"
                "bye|good ?night))*")
_THUMBS = re.compile(r"[\s👍🙏❤️🏻-🏿]+")
_HELLO = _only("(?:hi+|hello|hey+|hiya|good (?:morning|afternoon|evening)|bonjour|salut|allo)"
               "(?: (?:there|cat ?phish|cat|kitty|again))*")

# "Is this real?" is about a message, and is not one.
_ASKS = _only(
    "(?:(?:hi|hey|hello|ok|so|and|um+|please|pls|bonjour|salut) )*"
    "(?:is|are|was|does|do|can|could|should|would|what|check|look|think|thoughts|real|legit|scam|fake|"
    "safe|this|it s|its|i think|i got|just got|got this|my \\w+ got|same|here|et|est ce|c est|cela|ça|vrai|arnaque|"
    "peux tu|regarde)(?: .*)?")
_ABOUT_IT = re.compile(
    r"\b(?:real|legit\w*|scam\w*|fake|safe|true|spam|fraud\w*|phish\w*|genuine|trust\w*|check|look|think|thoughts|"
    r"this|it|that|vrai\w*|arnaque\w*|faux|fausse|fiable|fraude|ça|ceci|cela)\b", re.I)
_TO_THE_CAT = re.compile(r"\b(?:can|could|would|will|do) (?:you|u) (?=(?:please |pls )?(?:check|look|think|tell|see|help|know)\b)", re.I)
_NOT_ASKING = re.compile(r"\byour?\b|\bvotre\b|\d{3}|[$€£]", re.I)

# Somebody telling the cat what already happened to them.
_GAVE = re.compile(
    r"\b(?:i|we|my (?:mom|mum|dad|mother|father|wife|husband|grand\w+|son|daughter|parents?))"
    r"(?:'ve| have| has| had)?(?: \w+ly| just| already| kind of)*"
    r" (?:paid|clicked|tapped|opened (?:the|that|it)|fell for|got scammed|"
    r"(?:gave|sent|told|entered|typed|put in|filled in|shared|transferred|wired|e-?transferred|bought) "
    r"(?:them|him|her|it|in|over|my|our|the|a|some|money|gift|\$|[\d,.]+))|"
    r"\bi(?:'ve| have| was| got)? ?(?:been )?(?:scammed|hacked)\b|"
    r"\bj'ai (?:déjà |deja )?(?:payé|paye|cliqué|clique|donné|donne|envoyé|envoye|entré|entre)\b", re.I)
_GAVE_LONGEST = 280
# The start of a scam that people send us, not of their own story.
_TO_FAMILY = re.compile(r"(?:(?:hi|hey|hello|allo|salut|coucou) )?(?:mom|mum|mommy|mummy|dad|daddy|grandma|grandpa|nana|"
                        r"maman|papa|mamie|papi)\b")

_SECRET_WORDS = re.compile(
    r"\b(?:my|the|here(?:'s| is)(?: my| the)?|mon|ma|mes)\s+(?:\w+\s+){0,2}"
    r"(?:password|passcode|pass ?word|pin|cvv|cvc|sin|ssn|mot de passe|nip|(?:security |verification |login |bank )?code|"
    r"(?:credit |debit |bank )?card(?: number)?|num[eé]ro de carte)\s*(?:is|are|was|=|:|est)?\s*[:=]?\s*\S*\d", re.I)
_SECRET_IS = re.compile(r"^\W*(?:my |mon )?(?:\w+ ){0,2}(?:password|passcode|pin|mot de passe|nip)\s*(?:is|=|:|est)\s*\S+\W*$", re.I)
_LONG_NUMBER = re.compile(r"\d(?:[ -]?\d){12,18}")
# A message starts like one when somebody copies a whole email.
_EMAIL_HEADER = re.compile(
    r"^(?:from|subject|received|reply-to|return-path|delivered-to|message-id|mime-version|content-type|"
    r"authentication-results|dkim-signature)[ \t]*:", re.I | re.M)


def _has_link(words: str) -> bool:
    return bool(URL_RE.search(words) or bare_links(words))


def has_card_number(words: str) -> bool:
    for run in _LONG_NUMBER.findall(words):
        digits = [int(c) for c in reversed(run) if c.isdigit()]
        doubled = (d if i % 2 == 0 else d * 2 - 9 * (d > 4) for i, d in enumerate(digits))
        if sum(doubled) % 10 == 0:
            return True
    return False


def is_secret(words: str) -> bool:
    """A password, a code or a card number, sent as such. A text that came with
    a code in it is a message somebody received, so that gets checked."""
    words = words.strip()
    if has_card_number(words):
        return True
    if not re.search(r"\s", words):
        return bool(re.search(r"\d", words)) and len(words) >= 4 and not _has_link(words)
    if re.fullmatch(r"[\d\s-]{4,12}", words):
        return True
    return len(words) <= 120 and not _has_link(words) and bool(
        _SECRET_WORDS.search(words) or _SECRET_IS.match(words))


def only_asks(words: str) -> bool:
    """"Is this real?" and the like: a question about a message, not one."""
    words = words.strip()
    if re.fullmatch(r"[?!.\s]+", words):
        return True
    *before, last = words.split("\n")
    return (len(words) <= 90 and not _has_link(words) and not _NOT_ASKING.search(_TO_THE_CAT.sub("", words))
            and all(_HELLO.fullmatch(_bare(line)) for line in before) and bool(_ASKS.fullmatch(_bare(last))) and bool(_ABOUT_IT.search(words)))


def gave_something(words: str) -> bool:
    words = words.replace("’", "'")
    return (len(words) <= _GAVE_LONGEST and not _has_link(words) and bool(_GAVE.search(words))
            and not _TO_FAMILY.match(_bare(words)))


def is_email(words: str) -> bool:
    return bool(_EMAIL_HEADER.search(words))


# ---- how an answer is written ----------------------------------------------

_AN_EMAIL = re.compile(r"[\w.+%-]{1,64}@((?:[\w-]{1,63}(?:\.|\[\.\])){1,6}[a-z]{2,24})", re.I)
# Anything a phone could take for the name of a site: words with dots and no
# spaces between them. "e.g." and "3.50" are not.
_A_SITE = re.compile(r"(?<![\w.])((?:[^\W_][\w-]{0,62}\.)+[^\W\d_][\w-]{1,62})(?::\d{1,5})?(?:/\S*)?(?![\w])")
_A_NUMBER = re.compile(r"(?<![\w$€£.,])\+?\(?\d(?:[ ().\u2010-\u2015-]{0,3}\d){6,14}(?!\w)")
_DEFANGED = re.compile(r"\[\.\]|\(\.\)|\[dot\]", re.I)


def _spoken(host: str) -> str:
    return host.strip(".").replace(".", " (dot) ")


def _just_the_site(match: re.Match) -> str:
    """The name of the site a link goes to. Nobody needs the rest, and it can
    hold something private."""
    whole = match.group().rstrip(".,;:!?")
    end = match.group()[len(whole):]
    host = re.sub(r"^\w+(?::|\[:\])//", "", whole).split("/")[0].split("?")[0].split("#")[0].split("@")[-1].split(":")[0]
    return _spoken(host) + end if "." in host else "[link]" + end


def plain(text) -> str:
    """Words for a text message. Nothing in them can be tapped: a site is
    written with (dot), and an email address or a phone number is left out. No
    character is hidden or turns the text around."""
    text = "".join(c if c == "\n" or unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Co", "Cn") else " "
                   for c in str(text or ""))
    # Full-width letters and dots look like an address to a phone too.
    text = re.sub(r"[\uff01-\uff5e\u3002\uff61\u2024]", lambda m: unicodedata.normalize("NFKC", m.group()).replace("。", "."), text)
    text = _DEFANGED.sub(".", refang(text)).replace("Phishing.Database", "Phishing Database")    # a list, not a site
    text = URL_RE.sub(_just_the_site, text)
    text = re.sub(r"\b\w{2,12}://\S*", "[link]", text)
    text = _AN_EMAIL.sub("[email address]", text)
    text = BARE_LINK_RE.sub(lambda m: _spoken(m.group(1)), text)
    text = _A_SITE.sub(lambda m: _spoken(m.group(1)), text)
    text = _A_NUMBER.sub("[phone number]", text)
    text = text.replace("\u2014", ",").replace("\u2013", "-")
    return "\n".join(" ".join(line.split()) for line in text.split("\n")).strip()


def _first_sentence(text: str, limit: int = 170) -> str:
    """The first sentence, when it's short enough for one look."""
    text = " ".join(str(text or "").split())
    end = re.search(r"[.!?][\"”']?(?=\s+[A-Z\"“])", text)
    text = text[:end.end()] if end else text
    return text if len(text) <= limit else ""


def _signs(result: dict) -> list[dict]:
    """The warning signs, the heaviest first. Next to "Nothing found" a sign
    would say two things at once, so WHY names it with what we looked at."""
    if result["outcome"]["key"] == outcome.NOTHING_FOUND:
        return []
    return sorted((f for f in result.get("findings") or [] if f.get("severity") in ("bad", "warn")),
                  key=lambda f: -int(f.get("weight") or 0))


# Two of the website's reasons list the words they saw. In a short text the
# plain reason says more, and WHY still has the list.
_PLAINLY = {"Urgency and pressure language": "It tries to rush you.",
            "Asks for sensitive information": "It asks for private details, like a password or a card number."}


def _reason(sign: dict) -> str:
    if known := _PLAINLY.get(sign.get("title")):
        return known
    # What a link check says about an address is for experts. Its title isn't.
    words = "" if sign.get("category") == "url" else _first_sentence(sign.get("detail"))
    words = plain(words or sign.get("title"))
    return words if words[-1:] in ".!?" else words + "."


_MARKS = {"bad": "🚩 ", "warn": "⚠️ "}
_REASONS = 2
_LONGEST_WHY = 1500


def answer(result: dict) -> str:
    """The first text about a message: what it looks like, why, and what to do
    now, in the website's own words."""
    shown = result["outcome"]
    advice = shown["advice"].replace(" Some checks were skipped, and they're listed below.", "")
    reasons = [_reason(sign) for sign in _signs(result)[:_REASONS]]
    parts = [_MARKS.get(shown["tone"], "") + shown["label"] + "."]
    if reasons:
        parts.append("\n".join(dict.fromkeys(reasons)))
    parts.append(plain(advice))
    if tip := shown.get("tip"):
        parts.append(plain(f"{tip['title']} {tip['text']}"))
    parts.append(WHY_HINT)
    return "\n\n".join(parts)


def why(result: dict) -> str:
    """The second text: every reason, or what was looked at when there was
    none, and what not to do."""
    signs = _signs(result)
    if signs:
        lines = ["What I found:"] + [f"{n}. {f.get('title')}. {f.get('detail') or ''}" for n, f in enumerate(signs, 1)]
    else:
        lines = ["What I looked at:"] + [f"- {c['name']}: {c['detail']}" for c in result["checks"]
                                         if c["status"] != outcome.SKIPPED]
    if summary := (result.get("ai_opinion") or {}).get("summary"):
        lines += ["", "What our AI said:", summary]
    plan = result["action_plan"]
    lines += ["", (plan["headings"]["dont"] if signs else TO_BE_CAREFUL) + ":"] + ["- " + line for line in plan["dont"]]
    lines = [plain(line) for line in lines]
    while len("\n".join(lines)) > _LONGEST_WHY and len(signs) > 1:
        signs.pop()         # the lightest reasons go first, whole ones only
        del lines[1 + len(signs)]
    return "\n".join(lines)[:_LONGEST_WHY * 2]


def steps(scam_type: str) -> str:
    """What to do for somebody who already paid, clicked or gave something."""
    plan = playbooks.action_plan(scam_type, playbooks.MALICIOUS)
    lines = [f"{n}. {step}" for n, step in enumerate(plan["if_clicked"], 1)]
    return plain("\n".join(["I'm sorry that happened. Do this now:", *lines]))


# ---- what somebody sent ----------------------------------------------------

def attachment_kind(data: bytes) -> str:
    """"picture" for one we can read, or the sentence that says what to send
    instead. It goes by what is in the file, never by its name."""
    head = data[:64]
    if (head.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a"))
            or head[:4] == b"RIFF" and head[8:12] == b"WEBP"):
        return "picture"
    if head[4:8] == b"ftyp":
        brand = head[8:12].lower()
        if brand in (b"heic", b"heix", b"hevc", b"heim", b"heis", b"mif1", b"msf1", b"avif", b"avis"):
            return PHOTO_TYPE
        return VOICE if brand.startswith(b"m4a") else VIDEO
    if head.startswith((b"caff", b"#!AMR", b"ID3", b"OggS", b"\xff\xf1", b"\xff\xf9", b"\xff\xfb")) \
            or head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return VOICE
    if re.match(rb"\s*(?:\xef\xbb\xbf)?BEGIN:VCARD", data[:80], re.I):
        return CONTACT
    if head.startswith((b"BM", b"II*\x00", b"MM\x00*")):
        return PHOTO_TYPE
    return FILE


# ---- the conversation ------------------------------------------------------

class Problem(Exception):
    """Ends a question with the sentence that says why."""

    def __init__(self, words: str):
        super().__init__("the cat has no answer")
        self.words = words


class Talk(Protocol):
    """How the cat answers one person. Its door writes it."""
    async def say(self, words: str) -> None: ...
    async def card(self) -> None: ...
    async def typing(self) -> None: ...


Fetch = Callable[[], Awaitable[bytes]]     # gets one attachment, or raises Problem


class Book(Protocol):
    """What is kept about a person, under a scrambled name (text_desk.py)."""
    def standing(self, who: str) -> str: ...
    def note(self, who: str, standing: str) -> None: ...
    def room(self, who: str) -> str: ...
    def take(self, who: str) -> tuple[str, object]: ...
    def give_back(self, use: object) -> None: ...


class Checks(Protocol):
    """The website's own check, and the line people wait in for it."""
    def place(self, who: str, pictures: int): ...
    async def read(self, picture: bytes) -> str | None: ...
    async def check(self, words: str, kind: str, from_picture: bool) -> dict: ...


@dataclass
class Pace:
    """How long the cat waits, in seconds."""
    gather: float = 3.0         # for the rest of a question
    gather_most: float = 10.0
    looking: float = 8.0        # before it says it is looking
    longest: float = 150.0      # before it gives up, the line included
    remember: float = 3600.0    # what WHY needs
    dots: float = 45.0          # before the typing dots are shown again


async def _within(done: asyncio.Event, seconds: float) -> bool:
    try:
        async with asyncio.timeout(max(0.0, seconds)):
            return await done.wait()
    except TimeoutError:
        return False


MOST_PICTURES = 4
_MOST_WORDS = 20_000
# A phone that answers by itself could keep a chat going for ever.
_MOST_AN_HOUR = 60


@dataclass
class _Question:
    talk: Talk
    began: float
    last: float
    words: list[str] = field(default_factory=list)
    pictures: list[Fetch] = field(default_factory=list)


@dataclass
class _Person:
    asking: _Question | None = None
    job: asyncio.Task | None = None
    heard: list[float] = field(default_factory=list)
    why: str = ""
    scam_type: str = ""
    forget: asyncio.TimerHandle | None = None
    stopped: bool = False


class Cat:
    """Everybody the cat is talking to. One process and one event loop, so no
    lock. Nothing here is written down: a person's name is a scrambled one."""

    def __init__(self, checks: Checks, book: Book, pace: Pace | None = None):
        self.checks, self.book, self.pace = checks, book, pace or Pace()
        self._people: dict[str, _Person] = {}
        self._quiet: set[str] = set()       # said STOP, also when that couldn't be written down
        # Two messages that arrive together are heard one after the other.
        self._turns: WeakValueDictionary[str, asyncio.Lock] = WeakValueDictionary()

    async def hear(self, who: str, words: str, pictures: list[Fetch], talk: Talk) -> None:
        """One message from one person. Returns when it is answered, or once it
        is part of a question that is being answered."""
        turn = self._turns.setdefault(who, asyncio.Lock())
        async with turn:
            try:
                await self._hear(who, words, pictures, talk)
            except Exception as e:
                logger.warning("text the cat: a message wasn't handled: %s", type(e).__name__)
                if who not in self._quiet:
                    await talk.say(TROUBLE)

    async def _hear(self, who: str, words: str, pictures: list[Fetch], talk: Talk) -> None:
        words = (words or "").replace("\ufffc", " ").strip()     # stands for a picture in the text
        now = asyncio.get_running_loop().time()
        bare = _bare(words)
        if not pictures and _STOP.fullmatch(bare):
            self._quiet.add(who)
            self._drop(who)
            await asyncio.to_thread(self.book.note, who, "stopped")
            return
        started = not pictures and _START.fullmatch(bare)
        if who in self._quiet and not started or not (words or pictures):
            return
        standing = await asyncio.to_thread(self.book.standing, who)
        if standing == "stopped" and not started:
            self._quiet.add(who)
            return
        self._quiet.discard(who)
        person = self._people.setdefault(who, _Person())
        person.heard = [t for t in person.heard if now - t < 3600] + [now]
        if len(person.heard) > _MOST_AN_HOUR:
            logger.info("text the cat: one phone sends too much, not answering for now")
            return
        greeted = not pictures and _HELLO.fullmatch(bare)
        if standing != "met" or started or greeted:
            await talk.say(HELLO)
            if standing != "met" or started:
                await asyncio.to_thread(self.book.note, who, "met")
                await talk.card()
            if started or greeted:
                return
        if not pictures and (said := self._small_talk(person, words)):
            await talk.say(said)
            return
        self._add(who, person, words, pictures, talk, now)

    def _small_talk(self, person: _Person, words: str) -> str:
        """The answer to words that need no check, or ""."""
        bare = _bare(words)
        if _HELP.fullmatch(bare):
            return HELP
        if _WHY.fullmatch(bare):
            return person.why or ("" if person.asking or person.job else NO_WHY)
        if _THANKS.fullmatch(bare) or words and _THUMBS.fullmatch(words):
            return WELCOME
        if is_secret(words):
            return SECRET
        if gave_something(words):
            return steps(person.scam_type or playbooks.classify(words))
        return ""

    # -- one question, which can arrive in several messages --

    def _add(self, who, person, words, pictures, talk, now) -> None:
        if person.asking is None:
            person.asking = _Question(talk, now, now)
        question = person.asking
        question.last, question.talk = now, talk
        if words:
            question.words.append(words)
        question.pictures += pictures
        if person.job is None:
            person.job = asyncio.create_task(self._answer_all(who, person))

    def busy(self) -> list[asyncio.Task]:
        return [p.job for p in self._people.values() if p.job]

    def _drop(self, who: str) -> None:
        person = self._people.pop(who, None)
        if person:
            if person.forget:
                person.forget.cancel()
            person.asking, person.why = None, ""
            person.stopped = True
            if person.job:
                person.job.cancel()

    async def _answer_all(self, who: str, person: _Person) -> None:
        try:
            while person.asking:
                await self._answer(who, person)
        finally:
            person.job = None
            if not person.why:
                self._remember(who, person)

    async def _answer(self, who: str, person: _Person) -> None:
        clock, pace = asyncio.get_running_loop().time, self.pace
        first = person.asking
        talk, began = first.talk, first.began
        done = asyncio.Event()
        company = asyncio.create_task(self._keep_company(talk, began, done))
        try:
            # Several pictures, or a picture and then "is this real?", are one question.
            while (left := min(first.last + pace.gather, began + pace.gather_most) - clock()) > 0:
                await asyncio.sleep(left)
            question, person.asking = first, None
            async with asyncio.timeout(pace.longest):
                said = await self._look(who, person, question)
        except Problem as problem:
            said = [problem.words]
        except TimeoutError:
            said = [SLOW]
        except asyncio.CancelledError:
            person.asking = None
            company.cancel()
            if not person.stopped:      # the server is closing, and they still wait
                await talk.say(RESTART)
            raise
        except Exception as e:
            logger.warning("text the cat: a check failed: %s", type(e).__name__)
            said = [TROUBLE]
        finally:
            done.set()
        # So "I'm looking at it" never arrives after the answer.
        await asyncio.wait({company})
        for words in said:
            await talk.say(words)

    async def _keep_company(self, talk: Talk, began: float, done: asyncio.Event) -> None:
        """The typing dots while the cat works, and one line when it takes long."""
        patience = began + self.pace.looking - asyncio.get_running_loop().time()
        await talk.typing()
        if await _within(done, patience):
            return
        await talk.say(LOOKING)
        await talk.typing()
        while not await _within(done, self.pace.dots):
            await talk.typing()

    async def _look(self, who: str, person: _Person, question: _Question) -> list[str]:
        said, comments, messages, wants_why = [], [], [], False
        for words in question.words:
            if is_secret(words):
                said.append(SECRET)
            elif _WHY.fullmatch(_bare(words)):
                wants_why = True
            elif only_asks(words) or question.pictures and not (_has_link(words) or len(words) > 160):
                comments.append(words)      # about the picture, not a message
            else:
                messages.append(words)
        if question.pictures and any(gave_something(words) for words in comments):
            said.append(steps(person.scam_type or playbooks.classify(" ".join(comments))))
        if not (messages or question.pictures):
            if wants_why:
                return [*said, person.why or NO_WHY]
            return said or [ANSWERED if person.why else SEND_IT]
        words = "\n".join(messages)
        if not question.pictures and len(words.split()) < 2 and not _has_link(words):
            return [*said, TOO_SHORT]
        if len(words) > _MOST_WORDS:
            raise Problem(TOO_LONG)
        if full := await asyncio.to_thread(self.book.room, who):
            return [*said, full]
        for words_first in said:        # what to do now can't wait for a check
            await question.talk.say(words_first)
        result = await self._check(who, question.pictures, words)
        person.why, person.scam_type = why(result), result["action_plan"]["scam_type"]
        self._remember(who, person)
        extra = [FIRST_PICTURES.format(n=MOST_PICTURES)] if len(question.pictures) > MOST_PICTURES else []
        return ["\n\n".join([answer(result), *extra])]

    async def _check(self, who: str, pictures: list[Fetch], words: str) -> dict:
        async with self.checks.place(who, len(pictures[:MOST_PICTURES])) as enter:
            files = [await fetch() for fetch in pictures[:MOST_PICTURES]]
            kinds = [attachment_kind(data) for data in files]
            files = [data for data, kind in zip(files, kinds) if kind == "picture"]
            if not files and not words:
                raise Problem(kinds[0])
            await enter(sum(map(len, files)) + len(words))
            read = []
            while files:
                read.append(await self.checks.read(files.pop(0)))
            seen = "\n".join(text for text in read if text and text.strip())
            if not seen and not words:
                raise Problem(UNREADABLE if None in read else NO_WORDS)
            # Only now is there something to check, so only now does it count.
            full, use = await asyncio.to_thread(self.book.take, who)
            if full:
                raise Problem(full)
            try:
                if seen:
                    return await self.checks.check("\n".join(filter(None, (seen, words))), "sms", True)
                return await self.checks.check(words, "email" if is_email(words) else "sms", False)
            except Exception:
                await asyncio.to_thread(self.book.give_back, use)
                raise

    def _remember(self, who: str, person: _Person) -> None:
        """Keep what WHY needs, and the person's place here, for an hour."""
        if person.forget:
            person.forget.cancel()
        if self._people.get(who) is person:
            person.forget = asyncio.get_running_loop().call_later(self.pace.remember, self._forget, who, person)

    def _forget(self, who: str, person: _Person) -> None:
        person.why = person.scam_type = ""
        person.forget = None
        if self._people.get(who) is person and not person.job and not person.asking:
            del self._people[who]

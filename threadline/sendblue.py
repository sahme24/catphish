"""The door between the cat (text_cat.py) and Sendblue, the company that carries
the texts. Another company would get its own door and the same cat.

Off, with a plain 404, until every setting it needs is there (.env.example):
the two API keys, the secret their webhooks are signed with, our own number and
the phone numbers that may use it. Anybody else's text gets nothing at all.

Their documentation: https://docs.sendblue.com/getting-started/webhooks/
Nothing here logs a number, a word of a message or the address of a picture.
"""

from __future__ import annotations

import asyncio
import base64
import functools
import hashlib
import hmac
import json
import logging
import os
import re
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import requests
from fastapi import APIRouter, HTTPException, Request, Response

from . import db, text_cat
from .public_net import public_ip
from .text_desk import MOST_BYTES

logger = logging.getLogger(__name__)

API = "https://api.sendblue.com/api/"
WEBHOOK = "/api/text/sendblue"
CARD = "/api/text/{pass_}/CatPhish.vcf"
# Where their documentation shows files being kept. Anybody can keep files on
# that host, so the folder is part of it.
_MEDIA = "https://storage.googleapis.com/inbound-file-store/"

_BODY_BYTES = 64 * 1024
_BODY_SECONDS = 10
_OLDEST_SECONDS = 300       # a signed message, as they advise
_PICTURE_SECONDS = 20
_HANDLES = 2000             # enough for a day of the trial
_LOGO = Path(__file__).parent.parent / "static" / "icons" / "icon-192.png"

_SHORTEST_SECRET = 16
_REFUSED_EVERY = 60         # seconds between two lines in the log about requests nobody signed

# "Liked an image", 'Loved "see you"', and what a phone answers while its owner
# is driving. The whole text has to look like that. A scam can start like one.
_QUOTED = r"[\"“”«„].*[\"“”»]"
_THING = r"an? (?:image|photo|movie|video|attachment|audio message|contact|link|sticker)"
_CHOSE = r"une? (?:image|photo|vid[eé]o|pi[eè]ce jointe|message audio|contact|lien|autocollant)"
_REACTION = re.compile(
    rf"(?:(?:liked|loved|disliked|laughed at|emphasi[sz]ed|questioned) (?:{_QUOTED}|{_THING})"
    rf"|reacted \S{{1,20}} to (?:{_QUOTED}|{_THING})|removed an? [\w ]{{1,30}} from (?:{_QUOTED}|{_THING})"
    rf"|(?:a (?:aimé|adoré|ri de|mis l['’]accent sur|remis en question|réagi \S{{1,20}} à)|n['’]a pas aimé) (?:{_QUOTED}|{_CHOSE}))",
    re.I | re.S)
# What an iPhone sends while its owner is driving or busy, word for word.
_BUSY_PHONE = re.compile(
    r"\(?(?:i['’]m driving with [\w ]{2,40} turned on\. i['’]ll see your message when i get where i['’]m going"
    r"|i['’]m not receiving notifications\. if this is urgent, reply [\"“]?urgent[\"”]? to send a notification through "
    r"with your original message)\.?\)?", re.I)
# Other phones and other languages. These are a guess, so not when the text wants
# something, and only when the same words come back right after the cat's answer to them.
_BY_ITSELF = re.compile(
    r"\(?(?:(?:i['’]m driving|je (?:conduis|suis au volant))\b[^\d]{0,120}"
    r"|\[?auto(?:matic)?[- ]?(?:reply|response)\b[^\d]{0,120}\b(?:driving|away|busy|meeting|vacation|holiday|sleeping|later|soon)\b[^\d]{0,40})", re.I)
_WANTS = re.compile(r"\b(?:send|pay|gift|cards?|money|codes?|click|tap|parcels?|packages?|accounts?|bank|refund|envoye[zr]|paye[zr])\b|"
                    r"[$€£]|https?:|www\.", re.I)


_AT_ONCE = 60       # seconds in which a phone answers by itself


def _from_the_phone(content: str) -> bool:
    """A reaction, or an iPhone's own answer. Neither is for the cat. A reaction
    repeats what the cat said, and that never has a link or a number in it."""
    content = " ".join(content.split())
    return bool(_REACTION.fullmatch(content) and not text_cat.can_be_tapped(content) or _BUSY_PHONE.fullmatch(content))


def _like_a_phone(content: str) -> bool:
    content = " ".join(content.split())
    return bool(_BY_ITSELF.fullmatch(content) and not _WANTS.search(content))


def number(text) -> str:
    """A phone number as they write it, +16135550123, or the email address an
    iPhone can send from. "" for anything else, a short number included."""
    text = str(text or "").strip()
    if "@" in text:
        return text.lower()
    digits = re.sub(r"\D", "", text)
    if len(digits) == 10 and not text.startswith("+"):
        digits = "1" + digits
    return "+" + digits if 10 <= len(digits) <= 15 else ""


@dataclass(frozen=True)
class Settings:
    key_id: str
    key: str
    secret: str
    line: str
    allowed: frozenset
    media: tuple
    site: str

    def __repr__(self):     # never in a log by accident
        return "Settings(...)"


def settings() -> Settings | None:
    """What the server was given, or None while the trial is off."""
    def given(name: str) -> str:
        return os.environ.get("CATPHISH_TEXT_" + name, "").strip()

    allowed = frozenset(filter(None, map(number, re.split(r"[,;\n]", given("ALLOWED")))))
    line = number(given("NUMBER"))
    needed = (given("KEY_ID"), given("KEY_SECRET"), given("WEBHOOK_SECRET"))
    if not (all(needed) and line and allowed) or len(needed[2]) < _SHORTEST_SECRET:
        return None
    site = ""
    for name in ("REPORTIT_PUBLIC_URL", "OAUTH_REDIRECT_URL"):
        home = urlsplit(os.environ.get(name, ""))
        if home.scheme == "https" and home.netloc:
            site = f"https://{home.netloc}"
            break
    media = tuple(filter(None, re.split(r"[,\s]+", given("MEDIA")))) or (_MEDIA,)
    return Settings(*needed, line, allowed - {line}, media, site)


# ---- is it really them -----------------------------------------------------

def signed(secret: str, header: str, body: bytes, now: float | None = None) -> bool:
    """Whether they signed exactly this, a moment ago."""
    parts = dict(part.strip().split("=", 1) for part in (header or "").split(",") if "=" in part)
    at, given = parts.get("t", ""), parts.get("v1", "").lower()
    if not (secret and re.fullmatch(r"[0-9]{1,12}", at) and re.fullmatch(r"[0-9a-f]{64}", given)):
        return False
    if abs((time.time() if now is None else now) - int(at)) > _OLDEST_SECONDS:
        return False
    ours = hmac.new(secret.encode(), at.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(ours, given)


async def _body(request: Request) -> bytes:
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > _BODY_BYTES:
        raise HTTPException(413, "Too large.")
    data = bytearray()
    try:
        async with asyncio.timeout(_BODY_SECONDS):
            async for chunk in request.stream():
                data += chunk
                if len(data) > _BODY_BYTES:
                    raise HTTPException(413, "Too large.")
    except TimeoutError:
        raise HTTPException(408, "Too slow.") from None
    return bytes(data)


# ---- their pictures --------------------------------------------------------

def _is_theirs(url: str, places: tuple) -> bool:
    """Whether this is a file in one of their folders, and an ordinary address."""
    if not url or len(url) > 2000 or re.search(r"[\s\\\x00-\x1f@]|%2e|%2f|%5c|/\.", url, re.I) or not url.isascii():
        return False
    try:
        got = urlsplit(url)
        for place in places:
            ours = urlsplit(place)
            folder = ours.path.rstrip("/") + "/"
            if (ours.scheme == got.scheme == "https" and ours.hostname and got.hostname == ours.hostname
                    and got.port == ours.port and got.path.startswith(folder) and got.path != folder):
                return True
    except ValueError:
        pass
    return False


def _where(url: str) -> str:
    """The host and folder of a file, for the log. Never its name."""
    try:
        got = urlsplit(url)
        folder = got.path.split("/")[1] if got.path.count("/") > 1 else ""
    except ValueError:
        return "unreadable"
    return re.sub(r"[^\w./-]", "?", f"{got.hostname}/{folder}")[:120]


def fetch_picture(url: str, places: tuple) -> bytes:
    """One attachment. Only from their own folder, over https, never by way of
    another address, and never more than we can read."""
    if not _is_theirs(url, places):
        logger.warning("text the cat: a file from another place was refused: %s", _where(url))
        raise text_cat.Problem(text_cat.NO_PICTURE)
    until = time.monotonic() + _PICTURE_SECONDS
    try:
        public_ip(urlsplit(url).hostname, 443)      # refuses a private address
        with requests.Session() as session:
            session.trust_env = False
            session.verify = os.environ.get("REQUESTS_CA_BUNDLE") or True
            with session.get(url, stream=True, allow_redirects=False, timeout=(5, 10),
                             headers={"Accept-Encoding": "identity"}) as got:
                if got.status_code != 200:
                    raise requests.RequestException("not there")
                length = got.headers.get("content-length", "")
                if length.isdigit() and int(length) > MOST_BYTES:
                    raise text_cat.Problem(text_cat.TOO_BIG)
                data = bytearray()
                for chunk in got.iter_content(65536):
                    data += chunk
                    if len(data) > MOST_BYTES:
                        raise text_cat.Problem(text_cat.TOO_BIG)
                    if time.monotonic() > until:
                        raise requests.Timeout("too slow")
    except (requests.RequestException, OSError, ValueError) as e:
        logger.warning("text the cat: a picture didn't arrive: %s", type(e).__name__)
        raise text_cat.Problem(text_cat.NO_PICTURE) from None
    if not data:
        raise text_cat.Problem(text_cat.NO_PICTURE)
    return bytes(data)


# ---- answering -------------------------------------------------------------

def _post(ours: Settings, path: str, body: dict, tries: int, seconds: float) -> bool:
    """One request to them. Tried again only when they surely didn't take it."""
    for n in range(tries):
        if n:
            time.sleep(2 * n)
        try:
            with requests.Session() as session:
                session.trust_env = False
                session.verify = os.environ.get("REQUESTS_CA_BUNDLE") or True
                got = session.post(API + path, json=body, timeout=(5, seconds), allow_redirects=False,
                                   headers={"sb-api-key-id": ours.key_id, "sb-api-secret-key": ours.key})
        except requests.ConnectionError:
            continue
        except requests.RequestException as e:
            logger.warning("text the cat: %s gave no answer: %s", path, type(e).__name__)
            return False
        if got.status_code < 300:
            return True
        if got.status_code != 429 and got.status_code < 500:
            break
    else:
        got = None
    logger.warning("text the cat: %s failed: %s", path, _their_reason(got))
    return False


def _their_reason(got) -> str:
    """Their name for the rule that said no. Never their sentence, which could
    hold a number."""
    if got is None:
        return "not reached"
    try:
        name = str(got.json().get("error_key") or got.json().get("error_code") or "")
    except (ValueError, AttributeError):
        name = ""
    return f"{got.status_code} {name if re.fullmatch(r'[A-Z_0-9]{1,60}', name) else ''}".strip()


class _Talk:
    """The cat's side of one conversation. Texts leave one after the other."""

    def __init__(self, ours: Settings, to: str, turn: asyncio.Lock, spoke: dict[str, float]):
        self._ours, self._to, self._turn, self._spoke = ours, to, turn, spoke

    async def _send(self, **what) -> None:
        async with self._turn:
            await asyncio.shield(asyncio.to_thread(
                _post, self._ours, "send-message",
                {"number": self._to, "from_number": self._ours.line, **what}, 3, 20))
        self._spoke[self._to] = time.monotonic()

    async def say(self, words: str) -> None:
        await self._send(content=words)

    async def card(self) -> None:
        if not self._ours.site:
            logger.warning("text the cat: no contact card, the server doesn't know its own address")
            return
        await self._send(content=text_cat.SAVE_ME,
                         media_url=self._ours.site + CARD.format(pass_=card_pass(self._ours)))

    async def typing(self) -> None:
        await asyncio.to_thread(_post, self._ours, "send-typing-indicator",
                                {"number": self._to, "from_number": self._ours.line}, 1, 4)


# ---- the contact card ------------------------------------------------------

def card_pass(ours: Settings) -> str:
    """Part of the card's address, so nobody finds the number by guessing."""
    return hmac.new(ours.secret.encode(), b"contact card" + ours.line.encode(), hashlib.sha256).hexdigest()[:32]


@functools.lru_cache(maxsize=2)
def contact_card(line: str) -> bytes:
    logo = "PHOTO;ENCODING=b;TYPE=PNG:" + base64.b64encode(_LOGO.read_bytes()).decode()
    # Long lines go on in the next one, after a space.
    folded = "\r\n ".join(logo[at:at + 74] for at in range(0, len(logo), 74))
    return "\r\n".join(["BEGIN:VCARD", "VERSION:3.0", "N:;CatPhish;;;", "FN:CatPhish", "ORG:CatPhish",
                        "X-ABShowAs:COMPANY", f"TEL;TYPE=CELL,VOICE,pref:{line}", folded,
                        "END:VCARD", ""]).encode()


# ---- the door --------------------------------------------------------------

def scrambled(who: str) -> str:
    """The name a person is counted under. Their number can't be read from it."""
    return db.scramble(hashlib.sha256(f"catphish-text:{who}".encode()).hexdigest()[:32])


def door(checks: text_cat.Checks, book: text_cat.Book, pace: text_cat.Pace | None = None) -> APIRouter:
    """The two addresses they use: one for a text that came in, and one where
    they pick up the contact card."""
    router = APIRouter(include_in_schema=False)
    cat = text_cat.Cat(checks, book, pace)
    router.cat = cat
    router.working = working = set()
    router.refused = refused = {"said": float("-inf"), "since": 0}
    seen: OrderedDict[str, None] = OrderedDict()
    turns: dict[str, asyncio.Lock] = {}     # one for each number that's allowed
    spoke: dict[str, float] = {}            # when the cat last said something to it
    alike: dict[str, str] = {}              # its last text that a phone may have written, scrambled

    def is_new(handle: str) -> bool:
        if handle in seen:
            return False
        seen[handle] = None
        while len(seen) > _HANDLES:
            seen.popitem(last=False)
        return True

    def by_itself(who: str, words: str) -> bool:
        """The same answer from a phone again. Answering that could go on for ever.
        The first one is checked like any text: a scam can be written this way."""
        if not _like_a_phone(words):
            return False
        before, alike[who] = alike.get(who), hashlib.sha256(words.encode()).hexdigest()
        return before == alike[who] and time.monotonic() - spoke.get(who, float("-inf")) < _AT_ONCE

    @router.post(WEBHOOK)
    async def text_came_in(request: Request) -> dict:
        ours = settings()
        if ours is None:
            raise HTTPException(404, "Not Found")
        body = await _body(request)
        if not signed(ours.secret, request.headers.get("x-sendblue-signature", ""), body):
            refused["since"] += 1       # anybody can send these, so they can't fill the log
            if time.monotonic() - refused["said"] >= _REFUSED_EVERY:
                logger.warning("text the cat: %d requests without a good signature were refused", refused["since"])
                refused.update(said=time.monotonic(), since=0)
            raise HTTPException(401, "Not signed.")
        try:
            message = json.loads(body)
        except (ValueError, RecursionError):
            raise HTTPException(400, "Not readable.") from None
        if isinstance(message, dict) and (who := _asker(message, ours)) \
                and is_new(hashlib.sha256(_whole(message["message_handle"]).encode()).hexdigest()):
            urls = _attachments(message)
            words = _whole(message.get("content"))
            if not urls and by_itself(who, words):
                return {"ok": True}
            talk = _Talk(ours, who, turns.setdefault(who, asyncio.Lock()), spoke)
            fetches = [functools.partial(asyncio.to_thread, fetch_picture, url, ours.media) for url in urls]
            job = asyncio.create_task(cat.hear(scrambled(who), words, fetches, talk))
            working.add(job)
            job.add_done_callback(working.discard)
        # They hear the same whatever happens next, and at once: they send it
        # again when we take long.
        return {"ok": True}

    # Any other visit hears what every address hears that isn't there.
    @router.api_route(WEBHOOK, methods=["GET", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"])
    @router.api_route(CARD, methods=["HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
    async def nothing_here() -> None:
        raise HTTPException(404, "Not Found")

    @router.get(CARD)
    async def card(pass_: str) -> Response:
        ours = settings()
        if ours is None or not hmac.compare_digest(pass_.encode(), card_pass(ours).encode()):
            raise HTTPException(404, "Not Found")
        return Response(contact_card(ours.line), media_type="text/vcard",
                        headers={"X-Robots-Tag": "noindex"})

    return router


def _whole(text) -> str:
    """Words we can write down. Half of an emoji becomes a question mark."""
    return text.encode("utf-8", "replace").decode() if isinstance(text, str) else ""


def _attachments(message: dict) -> list[str]:
    urls = message.get("media_url")
    urls = urls if isinstance(urls, list) else [urls]
    return [url for url in urls if isinstance(url, str) and url.strip()][:10]


def _asker(message: dict, ours: Settings) -> str:
    """The number to answer, or "" when this isn't somebody we know who writes
    to the cat alone."""
    who = number(message.get("from_number"))
    people = message.get("participants")
    content = message.get("content") if isinstance(message.get("content"), str) else ""
    if (who not in ours.allowed
            or message.get("is_outbound") is not False
            or str(message.get("status") or "RECEIVED").upper() != "RECEIVED"
            or str(message.get("message_type") or "message").lower() != "message"
            or message.get("opted_out") is True
            or message.get("group_id") or isinstance(people, list) and len(people) > 2
            or number(message.get("sendblue_number") or message.get("to_number") or ours.line) != ours.line
            or not isinstance(message.get("message_handle"), str) or not message["message_handle"]
            or not _attachments(message) and _from_the_phone(content)):
        return ""
    return who

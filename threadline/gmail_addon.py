"""The "Check this email" button inside Gmail (gmail-addon/).

app.py owns the two addresses the button calls. This module answers three
questions for them: which Google account tapped the button, what the card in
Gmail shows, and which answers are still waiting to be picked up.

Google gives the script a signed identity token. It is good here when Google
signed it, Google issued it, it was made for our own button and it hasn't
expired. Nothing else in the request says who is asking. Of the token only the
account's number is used, and app.py scrambles it before it is counted.

The button in Outlook (outlook-addin/) shows the same answer, from answer().

Nothing here logs a token or a word of anyone's email.
"""

from __future__ import annotations

import asyncio
import re
import time
import unicodedata
from hashlib import blake2b
from os import urandom
from typing import Callable

import jwt

from . import outcome
from .ai import NOTE
from .inbound import defang_contacts
from .microsoft_signin import KeySet, SignInError, _fetch_json

# From https://accounts.google.com/.well-known/openid-configuration
CERTS_URL = "https://www.googleapis.com/oauth2/v3/certs"
ISSUERS = ("https://accounts.google.com", "accounts.google.com")
_LEEWAY_SECONDS = 60


def google_keys(fetch: Callable[[str], dict] = _fetch_json) -> KeySet:
    """Google's signing keys, cached the way Microsoft's are. Google doesn't
    write the issuer beside each key, so it's added here."""
    def with_issuer(url: str) -> dict:
        try:
            document = fetch(url)
        except Exception:
            document = fetch(url)       # once more: without keys every tap is refused for minutes
        return {"keys": [{**key, "issuer": ISSUERS[0]} for key in document.get("keys", [])]}
    return KeySet(CERTS_URL, fetch=with_issuer)


def account(token: str, *, client_id: str, keys: KeySet) -> str:
    """The number of the Google account this token was made for. Raises
    SignInError with a fixed reason, safe to log, for any token that isn't ours."""
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError:
        raise SignInError("malformed token") from None
    kid = header.get("kid")
    if header.get("alg") != "RS256" or not isinstance(kid, str) or not kid:
        raise SignInError("unexpected key or algorithm")
    key, _ = keys.get(kid)
    try:
        claims = jwt.decode(token, key.key, algorithms=["RS256"], audience=client_id,
                            issuer=ISSUERS, leeway=_LEEWAY_SECONDS,
                            options={"require": ["iss", "aud", "exp", "iat", "sub"]})
    except jwt.ExpiredSignatureError:
        raise SignInError("token expired") from None
    except jwt.InvalidAudienceError:
        raise SignInError("wrong audience") from None
    except jwt.InvalidIssuerError:
        raise SignInError("wrong issuer") from None
    except jwt.InvalidSignatureError:
        raise SignInError("bad signature") from None
    except jwt.PyJWTError:
        raise SignInError("invalid token") from None
    # A token shared between several apps names them all. Ours names only us.
    if claims["aud"] != client_id or claims.get("azp", client_id) != client_id:
        raise SignInError("made for another app")
    sub = claims["sub"]
    if not isinstance(sub, str) or not re.fullmatch(r"[0-9]{1,255}", sub):
        raise SignInError("no account number")
    return sub


# ---- what the card shows ---------------------------------------------------

_REASONS = 3
_DETAIL = 220
_AI = 1_200            # letters of what the AI review said
_LONGEST = 5_000        # letters of a name or a detail we look at: a card shows a few hundred
# The dots in a website's address without http, such as shop.example.
_ADDRESS_DOT = re.compile(r"(?<=[\w-])\.(?=[^\W\d_][\w-])")
_NUMBER_ADDRESS = re.compile(r"\b(\d{1,3})(?:\.|\[\.\])(\d{1,3})(?:\.|\[\.\])(\d{1,3})(?:\.|\[\.\])(\d{1,3})\b")
_A_LIST = "Phishing.Database"       # we name it, and it isn't a site
# Seven digits or more with nothing but a few signs between them can be a phone number.
_DIGITS = re.compile(r"\+?\(?\d(?:(?:\W|_){0,6}\d){6,}")
# Dates, times, sums, sizes and internet addresses, which we write ourselves.
_THOUSANDS = r"(?<![\d,])\d{1,3}(?:,\d{3}){1,6}"
_PART = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_NOT_A_PHONE = re.compile(r"(?<!\d)(?:19|20)\d\d-(?:0\d|1[0-2])-(?:[0-2]\d|3[01])(?!\d)|(?<![\d/])(?:[0-2]?\d|3[01])/(?:[0-2]?\d|3[01])/(?:19|20)\d\d(?![\d/])|"
                          r"(?<![\d:])(?:[01]?\d|2[0-4]):[0-5]\d(?::[0-5]\d)?(?![\d:])|"
                          r"[$€£] ?\d{1,3}(?:,\d{3}){1,6}(?:\.\d\d)?(?!\W{0,3}\d)|"
                          rf"{_THOUSANDS}(?:\.\d\d)?(?= ?(?:bytes|usd|cad|aud|eur|gbp|dollars|euros|pounds)\b)|"
                          rf"(?<![\d.])(?<!\[\.\]){_PART}(?:(?:\[\.\]|\.){_PART}){{3}}(?!\d|\.\d|\[\.\]\d)", re.I)
# Letters and dots of double width, and other dots, work like the usual ones.
_WIDE = re.compile(r"[\uff01-\uff5e\u3002\uff61\u2024]")


def _no_phone(found: re.Match) -> str:
    """A run of digits, or "[number]" when what's left of it without dates and the like can be called."""
    start, end = found.span()
    rest = list(found.group())
    for known in _NOT_A_PHONE.finditer(found.string, max(0, start - 9), end + 9):
        at = slice(max(known.start() - start, 0), max(known.end() - start, 0))
        rest[at] = " " * len(rest[at])
    return "[number]" if sum(c.isdigit() for c in rest) >= 7 else found.group()


def _line(text, limit: int = 600, ours: bool = False) -> str:
    """One line for the card. Nothing in it can be tapped as a link or an
    address, and no character is hidden or turns the text around. A phone number
    is left out, unless the words are `ours`: then it's one we give ourselves."""
    text = " ".join("".join(
        c if unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Co", "Cn") else " "
        for c in str(text or "")[:_LONGEST]).split())
    text = _WIDE.sub(lambda m: unicodedata.normalize("NFKC", m.group()).replace("\u3002", "."), text)
    text = re.sub(r"(?i)\bhttp(?=s?:)", "hxxp", defang_contacts(text))
    text = _ADDRESS_DOT.sub("[.]", _NUMBER_ADDRESS.sub(r"\1[.]\2[.]\3[.]\4", text))
    text = text.replace(_A_LIST.replace(".", "[.]"), _A_LIST)
    if not ours:
        text = _DIGITS.sub(_no_phone, text)
    if len(text) <= limit:
        return text
    # Stop at the end of a sentence when there is one.
    whole = text[:limit].rfind(". ")
    return text[:whole + 1] if whole > 0 else text[:limit - 3].rstrip() + "..."


def _ai_words(summary) -> str:
    """What the AI review said. Our note before its words has room of its own, so
    the words keep all of theirs."""
    text = str(summary or "")
    if text.startswith(NOTE):
        return f"{NOTE} {_line(text[len(NOTE):], _AI)}".rstrip()
    return _line(text, _AI)


def _reasons(result: dict) -> list[dict]:
    """The warning signs, the heaviest first. Without any, what the checks that
    ran have to say."""
    signs = sorted((f for f in result.get("findings") or [] if f.get("severity") in ("bad", "warn")),
                   key=lambda f: -int(f.get("weight") or 0))
    found = ([(f.get("title"), f.get("detail")) for f in signs]
             or [(c["name"], c["detail"]) for c in result["checks"] if c["status"] == outcome.DONE])
    return [{"title": _line(title), "detail": _line(detail, _DETAIL)}
            for title, detail in found[:_REASONS]]


def _of_the_words(check: dict) -> dict:
    """What a check may say when the button could only send the words of an
    email. It knew the files by name, and nothing saw all of it."""
    if check["name"] == "Attachments" and check["detail"].startswith("Nothing unusual in "):
        return {**check, "status": outcome.SKIPPED, "detail": "We only saw the names of the files, not what's in them."}
    return {**check, "detail": re.sub(r"the whole email(?:, headers included,)?", "only the words of this email", check["detail"])}


def answer(result: dict, words_only: bool = False) -> dict:
    """The part of a scan result the card shows, in the website's own words.
    None of the email itself is in it, apart from what a warning sign names.
    `words_only` says the button couldn't send the whole email."""
    if words_only:
        result = {**result, "checks": [_of_the_words(check) for check in result["checks"]]}
    shown, plan = result["outcome"], result["action_plan"]
    nothing = shown["key"] == outcome.NOTHING_FOUND
    return {
        "label": shown["label"],
        "tone": shown["tone"],
        "advice": _line(shown["advice"], ours=True),
        "warned": any(f.get("severity") in ("bad", "warn") for f in result.get("findings") or []),
        "reasons": _reasons(result),
        "next": [_line(result["verification_step"], ours=True)] if nothing
        else [_line(step, ours=True) for step in plan["next_steps"]],
        "ai": _ai_words((result.get("ai_opinion") or {}).get("summary")),
        "checks": [{"name": _line(c["name"]), "status": c["status"], "detail": _line(c["detail"])}
                   for c in result["checks"]],
        "plan": [{"heading": _line(plan["headings"][part]),
                  "lines": [_line(line, ours=True) for line in lines]}
                 for part, lines in (
                     ("dont", plan["dont"]), ("if_clicked", plan["if_clicked"]),
                     ("contacts", [f"{c['who']}: {c['how']}" for c in plan["contacts"]]))],
    }


# ---- answers waiting to be picked up ---------------------------------------

_LATER_S = 1.0


class Waiting:
    """Checks that are running, and answers for a few minutes after. Held in
    memory only. The email itself isn't here: a keyed fingerprint of it lets
    the same person ask about the same email again without a second check.

    One process and one event loop, so no lock."""

    def __init__(self, seconds: float = 900, most: int = 300,
                 clock: Callable[[], float] = time.monotonic):
        self.seconds, self.most, self._clock = seconds, most, clock
        self._jobs: dict[str, tuple[float, str, asyncio.Future]] = {}
        self._secret = urandom(32)

    def ticket(self, who: str, raw: bytes) -> str:
        """Names this person's check of this email. Can't be guessed."""
        return blake2b(who.encode() + b"\0" + raw, key=self._secret, digest_size=32).hexdigest()

    def put(self, ticket: str, who: str, job: asyncio.Future) -> None:
        self._tidy()
        while len(self._jobs) >= self.most:
            del self._jobs[next(iter(self._jobs))]
        self._jobs[ticket] = (self._clock(), who, job)
        # Also when nobody taps the button again.
        job.get_loop().call_later(self.seconds + _LATER_S, self._tidy)

    def get(self, ticket, who: str) -> asyncio.Future | None:
        """The check with this ticket, for the person it belongs to only."""
        self._tidy()
        _, owner, job = self._jobs.get(ticket if isinstance(ticket, str) else "", (0, "", None))
        return job if owner == who else None

    def forget(self, ticket: str) -> None:
        self._jobs.pop(ticket, None)

    def _tidy(self) -> None:
        now = self._clock()
        self._jobs = {t: j for t, j in self._jobs.items() if now - j[0] < self.seconds}

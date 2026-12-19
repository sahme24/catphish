"""Words written with look-alike letters, such as "parceI" with a capital i,
or with accent marks an English word never has, such as "bítcoin".

Scammers swap letters so spam filters miss the word while a person still reads
it. No real company does that, so it is a warning by itself. The other checks
then read the repaired text, so a disguised "acc0unt" counts like a plain one.
"""

from __future__ import annotations

import re
import unicodedata
from functools import lru_cache

from .content import detect_language, english_words
from .models import WARN, Finding

# Only these words are repaired. They are long or telling enough that a swapped
# letter isn't a product code, a name or a typo.
_WORDS = frozenset("""
account accounts activity address alert amazon apple authorization bank balance bitcoin blocked
bill billing block card claim click code complete confirm congratulations credit customer customs
deactivated debit declined delayed deliver delivered delivery deposit details disabled dispatch
email expire expired expires failed final follow free fund funds help held hold identity illegal
immediately information invalid invoice link locked login microsoft mobile netflix notice
notification online order package parcel password payment paypal please police postal post
prize profile refund reply required reschedule restricted schedule scheduled secure security
service services shipment shipping social status suspended tax toll transaction transfer unable
unlock unpaid unusual update urgent validate verification verify violation visit warehouse wallet
will your
""".split())

_OTHER_ALPHABETS = str.maketrans("аеорсухіѕј"
                                 "АВЕКМНОРСТХ"
                                 "οαΑΒΕΗΙΚΜΝΟΡΤ",
                                 "aeopcyxisj" "ABEKMHOPCTX" "oaABEHIKMNOPT")
_INVISIBLE = "​-‏‪-‮⁠-⁯﻿"
_INVISIBLE_RE = re.compile(f"[{_INVISIBLE}]")
# An unseen character in the middle of a Latin word. Arabic, Hindi and emoji
# need some of them, but there they never sit between two Latin letters.
_SPLIT_WORD_RE = re.compile(f"[A-Za-z][{_INVISIBLE}]+[a-z]")
_TOKEN_RE = re.compile(
    r"(?<![\w@./:|-])[^\W_]{1,20}(?:\|[^\W_]{1,20}){0,3}(?![\w@/|]|[.:-]\w)")
_SWAPS = (str.maketrans("0I1|", "olll"), str.maketrans("0I1|l", "oiiii"),
          str.maketrans("01|", "oii"))
_MAX_CHARS = 50_000

# Accent marks put on English letters so "bítcoin" and "ḁccount" slip past the
# word lists. Folding drops them, and a few letters with a stroke or hook that
# have no separate mark are mapped by hand.
_LATIN_WITH_MARKS = (r"[\u00c0-\u024f\u1e00-\u1eff\u2c60-\u2c7f\ua720-\ua7ff]"
                     r"[\u0300-\u036f]*|(?<=[A-Za-z])[\u0300-\u036f]+")
_STROKES = {"ı": "i", "ł": "l", "Ł": "L", "ø": "o", "Ø": "O", "đ": "d", "Đ": "D", "ħ": "h",
            "Ħ": "H", "ƀ": "b", "ŧ": "t", "Ŧ": "T", "ƶ": "z", "Ƶ": "Z", "ȼ": "c", "Ȼ": "C",
            "ɇ": "e", "Ɇ": "E", "ⱱ": "v", "ɨ": "i", "Ɨ": "I"}
# Real French words that fold to a word on the list. An English mail can name
# a "Crédit" bank or quote "détails" without disguising anything.
_REAL_ACCENTED = frozenset("""
crédit débit détails complète illégal expiré
""".split())
# Marks on this share of the letters of an English text is no language's
# spelling. French and German carry them on a few letters in a hundred.
_MARKED_SHARE = 0.2
_MOST_MARKED = 10


@lru_cache(maxsize=2048)
def _plain(letters: str) -> str | None:
    """These letters without their marks, or None if that isn't plain a to z."""
    if letters[0] in _STROKES:
        return _STROKES[letters[0]]
    base = "".join(c for c in unicodedata.normalize("NFD", letters) if not unicodedata.combining(c))
    return base if base.isascii() and (base.isalpha() or not base) else None


def _fold(text: str) -> tuple[str, int]:
    """(the text with marks taken off English letters, how many letters had them)."""
    marked = 0

    def plain(match: re.Match) -> str:
        nonlocal marked
        base = _plain(match.group())
        if base is None:
            return match.group()
        marked += 1
        return base

    return re.sub(_LATIN_WITH_MARKS, plain, text), marked


def _english(text: str, markers: int) -> bool:
    """Whether a folded text reads as English, with at least `markers` English words."""
    return detect_language(text) == "en" and english_words(text) >= markers


def _marked_words(text: str) -> list[str]:
    """English words from the list written with marks, as '"wórd" for "word"'."""
    found = []
    for match in re.finditer(r"(?:[^\W_]|[\u0300-\u036f])+", text):
        token = match.group()
        folded, marked = _fold(token)
        if not marked or token.lower() in _REAL_ACCENTED:
            continue
        word = folded.lower() if folded.lower() in _WORDS else _repair(folded)
        if word is not None:
            found.append(f'"{token}" for "{word}"')
    return found


def _unmark(text: str) -> tuple[str, list[str]]:
    """English text with its marks taken off when they are there to disguise it."""
    folded, marked = _fold(text)
    if not marked or not _english(folded, 0):
        return text, []
    found = _marked_words(text)
    letters = sum(ch.isalpha() for ch in folded)
    if marked >= _MOST_MARKED and marked >= _MARKED_SHARE * letters and _english(folded, 2):
        found.insert(0, "accent marks on most letters")
    return (folded, found) if found else (text, [])


def _repair(token: str) -> str | None:
    """The word this one is dressed up as, or None."""
    if not 4 <= len(token) <= 20 or token.lower() in _WORDS:
        return None
    for swap in _SWAPS:
        word = token.translate(_OTHER_ALPHABETS).translate(swap).lower()
        if word in _WORDS:
            return word
    return None


def reveal(text: str) -> tuple[str, list[str]]:
    """(the text with disguised words repaired, the disguised words found)."""
    head, rest = text[:_MAX_CHARS], text[_MAX_CHARS:]
    found: list[str] = []
    if len(_SPLIT_WORD_RE.findall(head)) >= 3:
        found.append("invisible characters inside words")
    head = _INVISIBLE_RE.sub("", head)
    head, marked = _unmark(head)
    found += marked

    def swap(match: re.Match) -> str:
        word = _repair(match.group())
        if word is None:
            return match.group()
        found.append(f'"{match.group()}" for "{word}"')
        return word

    return _TOKEN_RE.sub(swap, head) + rest, list(dict.fromkeys(found))


def disguise_findings(found: list[str]) -> list[Finding]:
    if not found:
        return []
    return [Finding(
        WARN, "Words disguised with look-alike letters",
        "Letters were swapped or hidden so filters miss the words: " + ", ".join(found[:3])
        + ". Real companies don't write like this.", weight=25, category="content")]

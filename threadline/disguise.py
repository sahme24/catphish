"""Words written with look-alike letters, such as "parceI" with a capital i.

Scammers swap letters so spam filters miss the word while a person still reads
it. No real company does that, so it is a warning by itself. The other checks
then read the repaired text, so a disguised "acc0unt" counts like a plain one.
"""

from __future__ import annotations

import re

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

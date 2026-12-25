"""Phone numbers that companies and offices print on their own websites.

A real link proves nothing about the number beside it. But the number on RBC's own contact
page is as good as RBC's own link: whoever calls it reaches the bank. So the checks for fake
stories read such a number as if the link stood there. Any other number counts as before.

`patterns/own_numbers.json` holds them by site, read from those sites in December 2026."""

from __future__ import annotations

import json
import re
from pathlib import Path

_SITE_OF = {number: site for site, numbers in json.loads(
    (Path(__file__).with_name("patterns") / "own_numbers.json").read_text(encoding="utf-8")).items() for number in numbers}

_KEYS = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "22233344455566677778889999")
# "1-800-GO-FEDEX". Not "1-800 callers", and not "bus 855 STOPS HERE".
_FREE = r"8(?:00|33|44|55|66|77|88)"
_IN_LETTERS = re.compile(rf"(?<![\w.])(1[ .-]?\(?{_FREE}\)?[ .-]{{0,2}}|\(?{_FREE}\)?-)(?=[A-Z\d-]{{0,8}}[A-Z])([A-Z\d](?:[ -]?[A-Z\d]){{6,9}})(?!\w)")
_NUMBER = re.compile(r"(?<![\w.,/$£€-])\+?\(?\d(?:[ ().\u00a0\u2010-\u2015/-]{0,3}\d){5,13}(?!\w)")
# How such a number is written for the story checks. `CALLS` finds it again.
_MARK = "www.{}/tel"
CALLS = r"\bwww\.[\w.-]{4,60}/tel\b"


def _dialled(match: re.Match) -> str:
    return match[1] + re.sub(r"[ -]", "", match[2])[:7].translate(_KEYS)


def in_digits(text: str) -> str:
    """The text with a number in letters written the way it is dialled."""
    return _IN_LETTERS.sub(_dialled, text)


def site_of(number: str) -> str:
    """The site this number stands on, or ""."""
    digits = re.sub(r"\D", "", number)
    if len(digits) == 11 and digits[0] == "1":
        digits = digits[1:]
    elif len(digits) in (11, 12) and digits[:2] in ("44", "61", "64", "33"):
        digits = "0" + digits[2:].lstrip("0")
    return _SITE_OF.get(digits, "")


def as_links(text: str) -> tuple[str, list[str]]:
    """The text with each of these numbers written as a link to its site, and those sites."""
    sites: list[str] = []

    def swap(match: re.Match) -> str:
        site = site_of(match[0])
        if not site:
            return match[0]
        sites.append(site)
        return _MARK.format(site)

    return _NUMBER.sub(swap, in_digits(text)), list(dict.fromkeys(sites))

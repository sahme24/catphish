"""Phone numbers that companies and offices print on their own websites.

A real link proves nothing about the number beside it. But the number on RBC's own contact
page is as good as RBC's own link: whoever calls it reaches the bank. So the checks for fake
stories read such a number as if the link stood there. Any other number counts as before.

`patterns/own_numbers.json` holds them by site, read from those sites in December 2026."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from .stories import vouched_for

_NUMBERS_OF = json.loads((Path(__file__).with_name("patterns") / "own_numbers.json").read_text(encoding="utf-8"))
_SITES_OF: dict[str, list[str]] = {}
for _site, _numbers in _NUMBERS_OF.items():
    for _number in _numbers:
        _SITES_OF.setdefault(_number, []).append(_site)

_KEYS = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "22233344455566677778889999")
# "1-800-GO-FEDEX". Not "1-800 callers", and not "bus 855 STOPS HERE".
_FREE = r"8(?:00|33|44|55|66|77|88)"
_IN_LETTERS = re.compile(rf"(?<![\w.])(1[ .-]?\(?{_FREE}\)?[ .-]{{0,2}}|\(?{_FREE}\)?-)(?=[A-Z\d-]{{0,8}}[A-Z])([A-Z\d](?:[ -]?[A-Z\d]){{6,9}})(?!\w)")
# Ten digits end a North American number: "1-800-472-6842 (1-800-472-6842)" is two of them.
_NUMBER = re.compile(r"(?<![\w.,/$£€-])(?:(?:\+?1[ .\u00a0\u2010-\u2015-]{0,3})?\(?[2-9]\d\d\)?[ .\u00a0\u2010-\u2015/-]{0,3}[2-9]\d\d[ .\u00a0\u2010-\u2015-]{0,3}\d{4}(?![\w-])|"
                     r"\+?\(?\d(?:[ ().\u00a0\u2010-\u2015/-]{0,3}\d){5,13}(?!\w))")
# How such a number is written for the story checks. `CALLS` finds it again.
_MARK = "www.{}/tel"
CALLS = r"\bwww\.[\w.-]{4,60}/tel\b"


# "You sent $60 to 613-555-0142", "the prepaid plan on 613-555-0142": who you paid, or your own line.
# "Send your payment to 613-555-0142" is another matter.
_ABOUT_THE_SUM = (r"(?: (?:of|for|with|via|by|in|was|is|has been|sent|made|usd|cad|gbp|aud|eur|interac|zelle|venmo|money|payment|e-?transfer|transfer|de|du|d'|par|pour|"
                  r"a \u00e9t\u00e9|[$\u00a3\u20ac]? ?\d[\d.,]{0,9}(?: ?[$\u00a3\u20ac])?(?: (?:usd|cad))?),?){0,6}?")
# "I need $2,000 today, e-transfer to 613-555-0142."
_NO_ORDER = "".join(f"(?<!{before})" for before in (", ", "\\. ", "! ", " and ", "please ", "pls ", " you ", "just ", "then ", " to ", "now "))
_NOT_TO_CALL = re.compile(rf"((?<!send )(?<!make )(?<!text )(?<!send your )(?<!make your )(?<!text your )(?<!send the )(?<!envoyez )(?<!votre )(?<!send a )(?<!send an )(?<!make a )(?<!make an )(?<!envoyez un )(?<!faites un )(?<!-)\b"
                          rf"(?:{_NO_ORDER}(?:e-?transfer|transfer|deposit)|payments?|(?:e-?transfer|transfer|deposit)s|refunds?|sent|paid|paiements?|virements?|envoy\u00e9)\b"
                          rf"{_ABOUT_THE_SUM} (?:to|\u00e0|au)|\bvotre (?:paiement|virement)\b{_ABOUT_THE_SUM} (?:\u00e0|au)|\b(?:plan|forfait) (?:on|sur|du)|\b(?:transfer|transfert|porting) (?:of|de|du))(\W{{0,3}}){_NUMBER.pattern}", re.I)


def without_payees(text: str) -> str:
    """The text without the number of somebody you paid. Nobody asks you to call it."""
    return _NOT_TO_CALL.sub(r"\1 them", text)


def _dialled(match: re.Match) -> str:
    return match[1] + re.sub(r"[ -]", "", match[2])[:7].translate(_KEYS)


def in_digits(text: str) -> str:
    """The text with a number in letters written the way it is dialled."""
    return _IN_LETTERS.sub(_dialled, text)


def _sites_of(number: str) -> list[str]:
    """The sites this number stands on. A crisis line stands on many."""
    digits = re.sub(r"\D", "", number)
    if len(digits) == 11 and digits[0] == "1":
        digits = digits[1:]
    elif len(digits) in (11, 12) and digits[:2] in ("44", "61", "64", "33"):
        digits = "0" + digits[2:].lstrip("0")
    return _SITES_OF.get(digits, [])


def site_of(number: str) -> str:
    """The site this number stands on, or ""."""
    return next(iter(_sites_of(number)), "")


def numbers_known(host: str) -> bool:
    """Whether we have read this site's numbers. Only then does a strange one say something."""
    while host and host not in _NUMBERS_OF:
        host = host.partition(".")[2]
    return bool(host)


def as_links(text: str) -> tuple[str, list[str]]:
    """The text with each of these numbers written as a link to its site, and those sites."""
    sites: list[str] = []
    names = set(re.findall(r"[^\W_]{2,}", text[:2000].lower()))

    @lru_cache(maxsize=None)
    def its_site(number: str) -> str:
        """The site of the company the text names, when several have this number."""
        known = _sites_of(number)
        if len(known) < 2:
            return known[0] if known else ""
        return max(known, key=lambda site: (vouched_for(site), max((len(name) for name in names if site.startswith(name)), default=0)))

    def swap(match: re.Match) -> str:
        site = its_site(match[0])
        if not site or not vouched_for(site):      # strangers put up pages on some of these sites
            return match[0]
        sites.append(site)
        return _MARK.format(site)

    return _NUMBER.sub(swap, in_digits(text)), list(dict.fromkeys(sites))

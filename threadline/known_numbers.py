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

from .stories import _MONEY_SUM, vouched_for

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


# "You sent $60 to 613-555-0142", "your transfer to 613-555-0142 was declined", "the prepaid plan on 613-555-0142": who you
# paid, or your own line. "Send your payment to 613-555-0142" is an order, so the text has to say what became of the money.
_ABOUT_THE_SUM = (r"(?: (?:of|for|with|via|by|in|was|is|has been|sent|made|usd|cad|gbp|aud|eur|interac|zelle|venmo|money|payment|e-?transfer|transfer|de|du|d'|par|pour|"
                  r"a \u00e9t\u00e9|[$\u00a3\u20ac]? ?\d[\d.,]{0,9}(?: ?[$\u00a3\u20ac])?(?: (?:usd|cad))?),?){0,6}?")
_THE_MONEY = r"\b(?:e-?transfers?|transfers?|deposits?|payments?|refunds?|paiements?|virements?)\b"
_BECAME = (r"(?:sent|deposited|accepted|completed?|processed|posted|refunded|returned|declined|cancell?ed|rejected|refused|blocked|stopped|held|on hold|pending|scheduled|successful|delivered|received|reversed|expired|"
           r"fail(?:ed|s)?|w[eo]nt? through|go through|on its way|arrived?|waiting|d[e\u00e9]pos[e\u00e9]e?|accept[e\u00e9]e?|annul[e\u00e9]e?|refus[e\u00e9]e?|effectu[e\u00e9]e?|envoy[e\u00e9]e?|trait[e\u00e9]e?|"
           r"re\u00e7ue?|en attente|pr[e\u00e9]vue?|rembours[e\u00e9]e?|bloqu[e\u00e9]e?|[e\u00e9]chou[e\u00e9]e?|expir[e\u00e9]e?|programm[e\u00e9]e?)\b")
_THEN = (r"(?=\)?,?(?: (?:for|of|de|pour) [$\u00a3\u20ac]? ?\d[\d.,]*(?: ?[$\u00a3\u20ac])?)?(?: (?:with|via|by|through|par|avec) [a-z-]{3,12})?,?(?: (?:from|on|de|le) (?:[^\W\d_]+ ?){1,3}\d{0,2})?"
         rf"(?: (?:was|were|is|are|has|have|been|being|now|just|also|still|already|not|be|will|did|could|cannot|can't|couldn't|didn't|wasn't|isn't|hasn't|a|\u00e9t\u00e9|est|sera|n'a|pas|pu|\u00eatre)){{0,5}} {_BECAME})")
_NOT_TO_CALL = re.compile(rf"(?:(?P<sent>(?<!must be )(?<!ould be )(?<! to be )(?<!can be )(?<!\u00eatre )\b(?:sent|paid|transferred|deposited|wired|envoy\u00e9|vir\u00e9|vers\u00e9)\b{_ABOUT_THE_SUM} (?:to|\u00e0|au)|"
                          rf"\b{_BECAME} (?:(?:your|a|an|the|votre|un|le) )?(?:{_MONEY_SUM} )?{_THE_MONEY}{_ABOUT_THE_SUM} (?:to|\u00e0|au)|"
                          rf"\b(?:plan|forfait) (?:on|sur|du)|\b(?:transfer|transfert|porting) (?:of|de|du))|(?P<money>{_THE_MONEY}{_ABOUT_THE_SUM} (?:to|\u00e0|au)))(?P<gap>\W{{0,3}})(?P<number>{_NUMBER.pattern})", re.I)
_WENT = re.compile(_THEN, re.I)
_WAS_SENT = re.compile(r"\b(?:was|has been|a \u00e9t\u00e9|sent|made)\b", re.I)
_TOLL_FREE = re.compile(rf"\+?1?\W{{0,3}}{_FREE}")


def _nobody_to_call(match: re.Match) -> str:
    # Nobody gets a transfer on a toll-free number.
    if _TOLL_FREE.match(match["number"]) or match["money"] and not (_WENT.match(match.string, match.end()) or _WAS_SENT.search(match["money"])):
        return match[0]
    return f"{match['sent'] or match['money']}{match['gap']} them"


def without_payees(text: str) -> str:
    """The text without the number of somebody you paid. Nobody asks you to call it."""
    return _NOT_TO_CALL.sub(_nobody_to_call, text)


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

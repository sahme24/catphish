"""What to circle on the picture of a scam page, and what to say about it.

For a link that was opened and judged a scam, the result can show the page with
its address and the boxes that ask for a card number, a password or a code
circled, each with one plain sentence. All of those sentences live here.

for_page() returns None, or
    {"address": "pay.claims.example",      only the host: a path can hold an email address
     "site": "claims.example",             always the end of `address`
     "marks": [{"on": "address", "text": "...", "strong": "..."},
               {"on": "card", "box": [left, top, width, height], "text": "...", "strong": "..."}],
     "share": True}                        whether "Warn your family" may offer a picture of it
with one to three marks, the address first and then the boxes from top to bottom.
`box` is in fractions of the picture, 0 to 1. `strong` is the part of `text` to
print in bold: it is in there exactly once, and left out when nothing fits.

Circling an honest shop's payment page would hurt a real business, so whenever
it isn't certain that this very page is the scam, the answer is None. That holds
too when the message itself was wrongly taken for a scam.

Nothing here changes a score or a result, and nothing here goes to the AI, into
the database or into a report. The browser worker never loads this file.
"""

from __future__ import annotations

import base64
import re
from typing import NamedTuple
from urllib.parse import unquote

from . import clickfix, copied_page, feeds, outcome
from .disguise import _OTHER_ALPHABETS, plain_letters
from .sms import LURE_BRANDS
from .stories import _COMPANIES, OPEN_SITES, TEXT_SITES
from .trick_names import (
    ADDRESS_NAMES, ALARM, BY_COUNTRY, CHECKOUT, EVERYDAY, EXACT, FAMILIES, MORE_NAMES, NOT_BY_ADDRESS, ON_HONEST_PAGES, OWN_SITES,
    PLAIN, REAL, SHARED, SIGN_IN, THEIR_OWN_TITLE, TITLE_NAMES, TOOLS,
)
from .urlscan import (
    _ALL_LEGIT, _BRAND_ASSETS, _CHEAPEST, _NO_GOVERNMENT, _SHARED_SITES, BRAND_PATTERNS, GOVERNMENT, REAL_SITES, SOCIAL_SITES,
    SUSPICIOUS_TLDS, _copied_start, _is_or_under, _poses_as_government, _registered_domain, _safe_urlparse, match_brand,
)

MAX_MARKS = 3

# For each kind of box (browser_rpc.TRAP_KINDS), what to say and what to print in
# bold. Each sentence is true on any page that has such a box.
BOXES = {
    "card": ("This box asks for your card number. Whoever made this page gets it.", "card number"),
    "cvv": ("This box asks for the code on the back of your card.", "code on the back"),
    "password": ("This box asks for your password. Whoever made this page can read it.", "password"),
    "code": ("This box asks for a one-time code. With it they can get into your account.", "one-time code"),
    "pin": ("This box asks for your PIN.", "PIN"),
    "sin": ("This box asks for your social insurance number. With it they can borrow money in your name.",
            "social insurance number"),
    "ssn": ("This box asks for your Social Security number. With it they can borrow money in your name.",
            "Social Security number"),
    "bank": ("This box asks for your bank account number.", "bank account number"),
    "phrase": ("This box asks for your recovery phrase. With it they can empty your wallet.", "recovery phrase"),
}
# What names a person in an address: an email address, or a number as long as a phone's or a booking's.
_SOMEBODY = re.compile(r"@|%40|\d(?:[-. _+()]{0,3}\d){6}|\d{3}/\d{3}/\d{4}")
_CODED = re.compile(r"[A-Za-z0-9_+-]{12,}")
NOT_THEIRS = "This isn’t {whose} address. The real one ends in {real}."
GOES_ON = "This address starts like {start}, but the site is really {site}."
WENT_ELSEWHERE = "The link said {shown}, but it goes here."


def _says_government(country: str) -> re.Pattern:
    gov = r"gov(?:t|ernment)?"
    return re.compile(rf"(?:^|[.-])(?:my|hm)?{gov}[.-]?(?:{country})(?=[.-])|"
                      rf"(?:^|[.-])(?:{country})[.-]?{gov}(?=[.-])")


# Governments whose name a page's address can borrow: "gov.uk-claims.example".
_GOVERNMENTS = tuple((_says_government(country), whose, real) for country, whose, real in (
    ("uk", "the UK government", ("gov.uk",)),
    ("ca|canada", "the Canadian government", ("canada.ca", "gc.ca")),
    ("au|aus|australia", "the Australian government", ("gov.au",)),
    ("nz", "the New Zealand government", ("govt.nz",)),
    ("ie|ireland", "the Irish government", ("gov.ie",)),
    ("sg", "the Singapore government", ("gov.sg",)),
    ("us|usa", "the US government", (".gov",)),
))
# The ends of addresses that only a government, an army or a school can have.
_OFFICIAL_END = re.compile(r"(?:^|\.)(?:gov|mil|edu|int|(?:gov|govt|gouv|gob|gub|mil|edu|ac|police|nhs)\.[a-z]{2}|gc\.ca)$")

# Sites that belong to who they say they are, or where so many honest people
# have a page or take payments that we can't tell whose this one is.
_KNOWN = frozenset(_ALL_LEGIT | _BRAND_ASSETS | REAL_SITES | SOCIAL_SITES).union(
    _COMPANIES, GOVERNMENT, TEXT_SITES, OPEN_SITES, OWN_SITES, copied_page.SIGN_IN_SERVICES,
    *LURE_BRANDS.values(), *(real for _, real in REAL.values()))
_BRAND_LABELS = frozenset(BRAND_PATTERNS) | frozenset(REAL) | {
    site.split(".")[0] for site in _ALL_LEGIT.union(*(real for _, real in REAL.values()))}

_HOST = re.compile(r"(?=.{1,253}$)[a-z0-9_-]+(?:\.[a-z0-9_-]+)+")
_NUMBERS = re.compile(r"[0-9.]+|[0-9a-f:.]*:[0-9a-f:.]*")
_SHOWN = re.compile(r"link text shows (\S+) but points to ")
_BAD_LEVELS = ("malicious", "suspicious")
# The volunteers' list isn't here: it can be wrong about a site.
_TRUSTED_LISTS = (feeds.CERT.key, feeds.PHISHING_DATABASE.key)
# Hardly any shop has these. Restaurants and support desks do have "rest" and
# "support", so not all of SUSPICIOUS_TLDS.
_THROWAWAY = frozenset(("top", "icu", "buzz", "click", "gq", "tk", "ml", "cf", "ga", "zip", "mov", "xin", "cfd", "sbs", "cyou", "bond"))
# Folders of a website that hold no pages, unless somebody broke in and put one there.
_BROKEN_INTO = re.compile(r"/(?:wp-(?:content|includes|admin/(?:css|js|images|includes|maint))|\.well-known)/", re.I)
_AGE = re.compile(r"(\S+) (?:was )?registered (\d+) (day|year)")
# A Greek or Russian letter inside a word with plain ones, and what it is meant to look like.
_MIXED = re.compile("[A-Za-z][\u0370-\u058f]|[\u0370-\u058f][A-Za-z]")
_LOOKS_LIKE = {**_OTHER_ALPHABETS, **str.maketrans(
    "\u0501\u04bb\u04cf\u051b\u051d\u0578\u0396\u03a7\u03a5\u0405\u0406\u0408\u03b5\u03b9\u03ba\u03bd\u03c4\u03c5\u03c7", "dhlqwnZXYSIJeikvtux")}
# A company's whole real address, with the site it is really on after it. A short
# one like "dhl.com" only counts with a hyphen: "dhl.com-parcel.example".
_WHOLE = re.compile(r"(?:^|\.)(" + "|".join(
    re.escape(real) + ("" if "." in real[4:] or len(real) > 8 or real.endswith(".gov") else "(?=-)")
    for real in sorted((real for _, sites in REAL.values() for real in sites), key=len, reverse=True))
    + r")(?=[.-])(?!\.[a-z]{2}$)")
# Services that show another site's pages under an address like that: a library's,
# an employer's, a translator's, and the ones that hold copies of a site.
_IN_BETWEEN = re.compile(r"proxy|\.(?:mcas\.ms|mcas-gov\.us|translate\.goog|edgekey\.net|edgesuite\.net|akadns\.net|cloudflare\.net)$")
_PARTS = ("cra", "turbotax", "quickbooks", "onedrive")     # of the one whose address it is
# What stands between the parts of a title. A hyphen only does with a space on one side.
_BETWEEN = re.compile("[|:\u00b7\u2022\u00bb\u00ab\u2013\u2014]|(?<=\\s)-+|(?<!-)-+(?=\\s)")
_LONGEST_WORD = max(map(len, PLAIN))
_RECENT = 180    # days
# Companies show their own programs there.
_CODE_SITES = frozenset(("github.io", "gitlab.io", "readthedocs.io"))


def _host(result: dict) -> str:
    """The host the page really had, or "" for anything that isn't one."""
    host = (_safe_urlparse(str(result.get("final_url") or "")).hostname or "").lower().rstrip(".")
    return host if _HOST.fullmatch(host) or _NUMBERS.fullmatch(host) else ""


def _site(host: str) -> str:
    return host if _NUMBERS.fullmatch(host) else _registered_domain(host)


def _site_of(url: str) -> str:
    return _site((_safe_urlparse(url).hostname or "").lower().rstrip("."))


def _on_a_list(links: list) -> set:
    """The sites among these links that are on a scam list we rely on."""
    listed = feeds.check([link for link in links if link])
    return {_site(host) for key in _TRUSTED_LISTS for host in listed.get(key, [])}


def _listed(url: str, site: str, final_url: str) -> bool:
    """Whether the page's own address is on such a list. The link counts too
    when it stayed on the same site."""
    return site in _on_a_list([final_url] + [url] * (_site_of(url) == site))


def _may_be_their_own(site: str) -> bool:
    """A company's exact name and nothing else: "brand.com.mx" or "brand.net" is
    as likely its real site as a fake, and we can't tell."""
    label, _, ending = site.partition(".")
    last = ending.rsplit(".", 1)[-1]
    return label.replace("-", "") in _BRAND_LABELS and last not in _NO_GOVERNMENT and last not in SUSPICIOUS_TLDS


def _days_old(case, site: str) -> int | None:
    """How long ago the site was registered, when the checks looked that up."""
    for finding in getattr(case, "findings", None) or []:
        match = _AGE.match(str(getattr(finding, "detail", "")))
        if match and match.group(1) == site:
            # "0 year(s)" is said from the 181st day on.
            return max(181, int(match.group(2)) * 365) if match.group(3) == "year" else int(match.group(2))
    return None


def _known(host: str) -> bool:
    own_ending = host.rsplit(".", 1)[-1]      # home.barclaycard, aws.amazon
    return (_is_or_under(host, _KNOWN) or bool(_OFFICIAL_END.search(host)) or bool(copied_page.brand_of(host))
            or len(own_ending) > 2 and own_ending in _BRAND_LABELS)


def _asks(result: dict) -> bool:
    return bool(result.get("has_password_field") or result.get("credential_fields"))


def _names(brand: str) -> tuple:
    return tuple(copied_page.DISPLAY_NAMES.get(brand, ())) + MORE_NAMES.get(brand, ())


def _named_in(text: str) -> list:
    """Every company this text names, not counting "pay with X"."""
    return [brand for brand in REAL if any(name in text and copied_page.says_name(text, name) for name in _names(brand))]


def _same(brand: str, other: str) -> bool:
    return brand == other or any(brand in family and other in family for family in FAMILIES)


def _among(brand: str, others: list) -> bool:
    """Whether one of the others is this company. Microsoft has several names here."""
    return any(_same(brand, other) for other in others)


def _from(case) -> tuple:
    """(the companies the message says it is from, every company it names)"""
    headers, text = getattr(case, "headers", None) or {}, str(getattr(case, "body_preview", "") or "")
    sender, subject, start = str(headers.get("from") or "")[:500], str(headers.get("subject") or "")[:500], text[:120]
    starts = [brand for brand in REAL if any(
        name in start and re.match(rf"\W*(?:from:? )?{re.escape(name)}[®™]?\s?[:\]|,.!-]", start) for name in _names(brand))]
    return _named_in(sender) + starts, _named_in(f"{sender} {subject} {text}")


class Title(NamedTuple):
    """Whose page it is by its title, when that names one company and says no more
    than what the page is for: "Netflix - Sign in", but not "PayPal checkout - Maple Bikes"."""
    brand: str = ""
    sure: bool = False              # False when others have that name too: "RBC Member Login" can be a church's
    words: frozenset = frozenset()  # the rest of it
    own: bool = False               # only that company calls a page that: "Sign in to your Microsoft account"
    disguised: bool = False         # its name is in letters that only look like the plain ones


def _as_seen(title: str) -> str:
    """The title the way a person reads it."""
    return " ".join(word.translate(_LOOKS_LIKE) if _MIXED.search(word) else word for word in plain_letters(title).split())


def _read_title(title: str) -> Title:
    rest = _as_seen(title)
    found: dict = {}
    names = ((name, brand) for brand in REAL for name in _names(brand) + TITLE_NAMES.get(brand, ()) if name.lower() in rest.lower())
    for name, brand in sorted(names, key=lambda pair: -len(pair[0])):
        # A short one is only a name in capitals. "Wells Fargo Center" is an arena, and
        # "Customer Service Canada" isn't Service Canada.
        rest, times = re.subn(rf"(?<![\w-])(?<!(?i:customer )){re.escape(name)}(?![\w-])(?!\s+(?i:cent(?:er|re))\b)", " ", rest,
                              flags=re.I if len(name) > 4 and name not in EXACT and name not in SHARED else 0)
        if times:
            found.setdefault(name, brand)
    words = frozenset(re.findall(r"[^\W\d_]+", rest.lower()))
    if not found or not words <= PLAIN:
        return Title()
    brand = next(iter(found.values()))
    if not all(_same(brand, other) for other in found.values()):
        return Title()
    return Title(brand, any(name not in SHARED or words & SHARED[name] for name in found), words,
                 any(name in THEIR_OWN_TITLE for name in found),
                 not any(name.lower() in title.lower() for name in found))


def _odd(result: dict, site: str, listed: bool, age: int | None) -> set:
    """What isn't normal for the site of an honest business, whatever its page says."""
    path = _safe_urlparse(str(result.get("final_url") or "")).path or ""
    signs = {"listed": listed, "ending": site.rsplit(".", 1)[-1] in _CHEAPEST, "broken into": bool(_BROKEN_INTO.search(path)),
             "anybody's": site in _SHARED_SITES, "new": age is not None and age <= 30,
             "form": not {"mailto:", "data:"}.isdisjoint(result.get("form_targets") or [])}
    return {sign for sign, there in signs.items() if there}


def _poses_by_title(title: Title, result: dict, traps: list, senders: list, odd: set) -> bool:
    """Whether a page with this title surely poses as that company. A shop has a
    page about its Instagram, a checkout named after PayPal and a hidden sign-in
    box, a school signs in to "Office 365", so those names need something more."""
    if not title.brand or not (_asks(result) or traps or (result.get("input_count") or 0) > 0):
        return False
    signs_in, from_them = bool(title.words & SIGN_IN or title.own), _among(title.brand, senders)
    if title.disguised:
        return True
    if not (traps or signs_in or from_them and _asks(result)):
        return False
    if odd & {"listed", "broken into"}:
        return True
    if not title.sure:
        return "ending" in odd
    if title.brand in TOOLS and not title.own:
        return bool(odd)
    if title.brand in ON_HONEST_PAGES:
        if title.words & CHECKOUT:
            return False
        # Honest shops are new too, or have their page where anybody can.
        return bool(signs_in or title.words & ALARM or odd - {"new", "anybody's"}
                    or from_them and any(trap["kind"] == "password" for trap in traps))
    return True


def _chosen(host: str, site: str) -> str:
    """The part of an address its owner chose: "pay.netflix-billing" of pay.netflix-billing.co.uk."""
    if _NUMBERS.fullmatch(host):
        return ""
    return host[:-len(site) - 1] if site in _SHARED_SITES else host[:len(host) - len(site) + site.index(".")]


def _starts_like(host: str, site: str) -> str:
    """The company whose real address this one starts with, and then goes on:
    m.facebook.com-check.harbor.example or netflix.com.harbor.example."""
    found = _WHOLE.search(host)
    if not found or site in _SHARED_SITES or _IN_BETWEEN.search(host) or host[found.start(1):] == site:
        return ""
    owners = [brand for brand, (_, sites) in REAL.items() if found.group(1) in sites]
    return next((brand for brand in owners if brand not in _PARTS), owners[0])


def _reads_as(letters: str, name: str = "") -> bool:
    """Whether these letters are only the name and words that say what a page is
    for, written as one: "netflixbilling". Without a name, only such words."""
    reached = [set() for _ in range(len(letters) + 1)]
    reached[0].add(not name)
    for at, named in enumerate(reached):
        for done in tuple(named):
            if not done and letters.startswith(name, at):
                reached[at + len(name)].add(True)
            for end in range(at + 3, min(at + _LONGEST_WORD, len(letters)) + 1):
                if letters[at:end] in PLAIN:
                    reached[end].add(done)
    return True in reached[-1]


def _spelled(brand: str) -> dict:
    """{how an address can have this company's name: the same as one word}:
    "canadapost" and "canada-post"."""
    words = re.findall(r"[a-z]+", REAL[brand][0].lower().removeprefix("the "))
    ways = {name: name for name in (brand, *ADDRESS_NAMES.get(brand, ()))}
    if len(words) > 1 and not re.search(r"\d", REAL[brand][0]):
        ways |= {"".join(words): "".join(words), "-".join(words): "".join(words)}
    return ways


def _named_by_address(host: str, site: str) -> dict:
    """{company: how the address has its name}: "only" when there is nothing else
    ("netflix24"), "posing" with words that say what a page is for ("netflix-billing",
    "canadapostdelivery24"), "part" of something else ("apple-orchard")."""
    chosen, found = _chosen(host, site), {}
    letters = re.sub(r"[^a-z]+", "", chosen)
    for brand in REAL:
        if brand in NOT_BY_ADDRESS:
            continue
        for spelled, name in _spelled(brand).items():
            if name not in letters or spelled not in chosen:
                continue
            pieces = [piece for piece in re.split(r"[^a-z]+", chosen.replace(spelled, name)) if piece]
            whole = [piece == name or brand not in EVERYDAY and name in piece and _reads_as(piece, name) for piece in pieces]
            if not any(whole):
                continue
            rest = [piece for names, piece in zip(whole, pieces, strict=True) if not names and len(piece) > 2]
            how = "part" if not all(map(_reads_as, rest)) else "posing" if rest or name not in pieces else "only"
            if found.get(brand, "part") == "part" or how == "posing":
                found[brand] = how
    return found


def _has_the_name(site: str) -> list:
    """Every company this site could belong to by its name, also when that is one
    word with something else: "amazonservices", "mytd"."""
    if site in _SHARED_SITES or _NUMBERS.fullmatch(site):
        return []
    pieces = re.findall(r"[a-z]+", site[:site.index(".")])
    return [brand for brand in REAL if any(
        name in "".join(pieces) if len(name) > 3 else any(piece.startswith(name) or piece.endswith(name) for piece in pieces)
        for name in _spelled(brand).values())]


def _claims(case, result: dict, traps: list, host: str, site: str, odd: set, age: int | None) -> list:
    """The companies this page surely pretends to be: by its title, because it asks
    for a password in the name the message came in, by its address, or because it
    shows that company's own pictures. The address isn't enough alone:
    "apple-orchard.ca" is an orchard."""
    if site in REAL_SITES:
        return []
    said_on_top = str(result.get("title") or "")[:300]
    title, asks, cheap = _read_title(said_on_top), _asks(result), "ending" in odd
    senders, message = _from(case)
    named = _named_in(_as_seen(said_on_top))
    logos = [str(item).partition(" ")[2] for item in result.get("brand_named") or [] if str(item).startswith("logo ")]
    said = message + named + logos + [title.brand]
    claims = [title.brand] if _poses_by_title(title, result, traps, senders, odd) else []
    if result.get("has_password_field"):
        # "Netflix | Watch anywhere, cancel anytime": one part of it is only the name.
        parts = [_read_title(part) for part in _BETWEEN.split(said_on_top)]
        claims += [part.brand for part in parts if part.sure and part.brand not in TOOLS | ON_HONEST_PAGES
                   and _among(part.brand, senders)]
    # Most companies have more addresses than anybody can list, all with their name
    # in them. A new one isn't likely to be theirs, nor one with something odd.
    in_site, theirs = _has_the_name(site), not odd and (age is None or age > _RECENT)
    for brand, how in _named_by_address(host, site).items():
        # A shop can have a page for each way to pay: paypal.harbor-shop.example.
        if brand in ON_HONEST_PAGES and brand not in in_site and site not in _SHARED_SITES:
            continue
        if how == "only" and site in _CODE_SITES:       # netflix.github.io is theirs
            continue
        if _among(brand, said):
            sure = cheap or how != "part" and not theirs
        else:
            sure = cheap and (how == "posing" or brand not in EVERYDAY and bool(asks or traps))
        if sure:
            claims.append(brand)
    # A name that is only similar can be somebody's own: "Integra" is a clinic, and
    # one can pay there by Interac.
    near = match_brand(site)
    if near and (near[2] or odd) and near[0] not in in_site and _among(
            near[0], [title.brand, *senders] if near[0] in ON_HONEST_PAGES else said):
        claims.append(near[0])
    copied = copied_page._copied_brand(result, "")[0]
    if copied and asks and copied not in TOOLS | ON_HONEST_PAGES and _among(copied, said):
        claims.append(copied)
    if theirs:
        claims = [brand for brand in claims if not _among(brand, in_site)]
    claims += [copied_page.brand_of(_copied_start(host, site)), _starts_like(host, site)]      # paypal.com-verify.top
    # With a 1 for an l it's no accident, but "app13" is app 13 and not Apple.
    claims += [brand for brand, pattern in BRAND_PATTERNS.items() if len(brand) > 4
               and (found := pattern.search(site)) and found.group() != brand and not found.group()[-2:].isdigit()]
    return [brand for brand in claims if brand]


def _sure(result: dict, traps: list, host: str, site: str, odd: set) -> bool:
    """Whether something else about this very page proves that it is the scam.
    What gets most pages flagged (the link went to another site, or there is a
    frame next to the form) fits an honest shop behind a short link just as well."""
    if site not in REAL_SITES and (_poses_as_government(site) or _copied_start(host, site)):
        return True
    asked = {trap["kind"] for trap in traps}
    # A camera at home asks for a password on a site without a name, but for nothing else.
    if _NUMBERS.fullmatch(host) and asked - {"password", "pin", "code"}:
        return True
    # A small wallet that is real has a box for that phrase too.
    if "phrase" in asked and odd - {"anybody's"}:
        return True
    return result.get("threat_level") in _BAD_LEVELS and (
        result.get("run_command") == clickfix.LIKELY
        or _asks(result) and (site.rsplit(".", 1)[-1] in _THROWAWAY or "data:" in (result.get("form_targets") or [])))


def _whose(name: str) -> str:
    return name + ("’" if name.endswith("s") else "’s")


def _pretends_to_be(claims: list, host: str) -> tuple | None:
    """(name, how its real address ends, what to print in bold of that) of who the
    page or its address pretends to be, when we know both."""
    brand = next((brand for brand in claims if brand in REAL), "")
    whose, real = REAL[brand] if brand else next(
        ((whose, real) for says, whose, real in _GOVERNMENTS if says.search(host)), ("", ()))
    if not real:
        return None
    if brand in BY_COUNTRY:      # somebody in England has another one than somebody in Canada
        return whose, f"{real[0]} or your country’s own, like {real[1]}", real[0]
    ending = real[0] if len(real) == 1 else ", ".join(real[:-1]) + " or " + real[-1]
    return whose, ending, ending


def _shown_site(case, url: str) -> str:
    """The site the message showed for this link, or "" when it showed none:
    "Click here" says nothing about where it goes."""
    info = next((u for u in case.urls if u.url == url), None)
    if info is None:
        return ""
    for flag in info.flags:
        if match := _SHOWN.match(flag):
            return match.group(1)
    if case.kind != "sms":
        return ""    # an email's link can be behind any words
    return _site_of(url)


def _mark(on: str, text: str, strong: str, box: list | None = None) -> dict:
    mark: dict = {"on": on, "text": text}
    if box is not None:
        mark["box"] = list(box)
    if text.count(strong) == 1:
        mark["strong"] = strong
    return mark


def _address_mark(case, result: dict, host: str, site: str, claims: list) -> list:
    fake = _pretends_to_be(claims, host)
    if fake:
        whose, real, strong = fake
        return [_mark("address", NOT_THEIRS.format(whose=_whose(whose), real=real), strong)]
    if start := _copied_start(host, site):
        return [_mark("address", GOES_ON.format(start=start, site=site), site)]
    shown = _shown_site(case, str(result.get("url") or ""))
    if shown and shown != site and (_HOST.fullmatch(shown) or _NUMBERS.fullmatch(shown)):
        return [_mark("address", WENT_ELSEWHERE.format(shown=shown), shown)]
    return []


def take(results) -> list:
    """Remove the boxes a visit found from its result and return them, so that
    nothing after this (the AI, the database, a report) ever sees them."""
    return [result.pop("traps", None) or [] for result in results]


def _unpacked(word: str) -> list:
    """What a packed piece of an address says, with or without a few letters
    set before or behind it ("id-", "_1")."""
    said = []
    for piece in {word, *re.split("[-_]", word), word.partition("-")[2], word.partition("_")[2], word.rpartition("-")[0], word.rpartition("_")[0]}:
        if len(piece) < 12:
            continue
        for unpack in (lambda: base64.urlsafe_b64decode(piece.replace("+", "-") + "==="), lambda: bytes.fromhex(piece)):
            try:
                said.append(unpack().decode())
            except ValueError:
                pass
    return said


def _names_somebody(url: str) -> bool:
    """Whether there is an email address or a long number in it, also a packed one."""
    host = _safe_urlparse(url).hostname or ""
    rest = unquote(url.partition("://")[2])
    if _NUMBERS.fullmatch(host):
        rest = rest.partition("/")[2]      # a site without a name
    return any(_SOMEBODY.search(words) for words in (rest, *(said for word in _CODED.findall(rest) for said in _unpacked(word))))


def _brings_words(url: str) -> bool:
    """Whether more than a short sign like "step=2" stands behind its "?" or "#"."""
    _, *behind = re.split("[?#]", url, maxsplit=1)
    # "email=" says nothing, but a packed word can end in "=" too.
    signs = [sign.rstrip("=") for sign in re.split("[?#&;]", "".join(behind)) if not re.fullmatch("[a-z_]*=", sign)]
    return any(len(unquote(sign.partition("=")[2] or sign)) > 3 for sign in signs)


def _names_nobody(result: dict) -> bool:
    """Whether the link brought nothing along that its page could print, such as
    the person's name or email address, on any stop of its way. A link that was
    only opened because the person asked for it looked personal to begin with."""
    link = str(result.get("url") or "")
    way = [str(url or "") for url in (*(hop.get("to") for hop in result.get("redirects") or []), result.get("final_url"))]
    return bool(link) and not (result.get("by_request") or "?" in link or "#" in link or any(map(_brings_words, way)) or any(map(_names_somebody, (link, *way))))


def for_page(case, result: dict, traps: list, ended: str, picture: bool = True) -> dict | None:
    """What to circle for one opened link, or None.

    case     the scanned message
    result   the visit's result
    traps    the boxes the visit found (take())
    ended    the result the person sees, an outcome.py key
    picture  whether the person gets the picture the boxes were measured on
    """
    if ended != outcome.LIKELY_SCAM:
        return None
    if any(result.get(key) for key in ("error", "bot_blocked", "unread", "personal")):
        return None
    host = _host(result)
    if not host or _known(host):
        return None
    site = _site(host)
    listed = _listed(str(result.get("url") or ""), site, str(result.get("final_url") or ""))
    age = _days_old(case, site)
    odd = _odd(result, site, listed, age)
    claims = _claims(case, result, traps, host, site, odd, age)
    if not listed and (_may_be_their_own(site) or not (claims or _sure(result, traps, host, site, odd))):
        return None
    marks = _address_mark(case, result, host, site, claims)
    for trap in sorted(traps if picture else [], key=lambda t: (t["box"][1], t["box"][0])):
        if len(marks) < MAX_MARKS and trap["kind"] in BOXES:
            marks.append(_mark(trap["kind"], *BOXES[trap["kind"]], trap["box"]))
    return {"address": host, "site": site, "marks": marks, "share": _names_nobody(result)} if marks else None

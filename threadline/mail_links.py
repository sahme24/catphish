"""The links in an email, without the warnings that only sloppy writing causes.

`urlscan.analyze_url` judges an address by itself, and that is what text messages
and the link checks use. An email says more: who sent it, where on the page an
address stands, and what is written on a link. Newsletters and shop emails are
full of links that look odd by themselves and that no trick is made of:

- an email address typed into the link box (http://office@riverclub.ca/)
- a link the template left empty (http://)
- a link pasted twice (https://www.shop.cahttps://www.shop.ca/sale)
- the click counter of the company that sends the newsletter
- a picture on a long address

Nothing here makes a link or a sender count as safe. Each of these shapes only
loses its own warning, and only when nothing else about the link is odd.
"""

from __future__ import annotations

import re
from urllib.parse import unquote

from .auth import FREEMAIL
from .models import UrlInfo
from .stories import _COMPANIES, _GOVERNMENT, TEXT_SITES
from .urlscan import (
    _ALL_LEGIT, _PICTURE_RE, _PLAIN, _WORDLIKE, BRANDS, NAME_ONLY, NESTED, PLAIN_HTTP,
    SHARED_HOSTS, SUSPICIOUS_TLDS, URL_RE, USERINFO, _deglyph, _domain, _other_site, _registered_domain, _safe_urlparse, analyze_url, collect_urls,
    is_shared_site, match_brand, refang, unwrap_safe_link,
)

# Ends a note about a link that only goes through a click counter.
COUNTER = "the click counter of a mailing service"

# Words in the names of banks, payment companies, couriers, governments and
# sign-in pages. Wide on purpose: a name with one of them keeps its warning.
_WEIGHTY = re.compile(
    r"(?<!food)bank|banqu|banco|caisse|credit|financ|invest|trust|mutual|insur|assur|fund|capital|"
    r"pay|paie|pago|cash|money|card(?![io])|loan|mortgage|refund|tax|impot|reven|(?<![a-z])irs|toll|billing|invoice|"
    r"coin|crypto|wallet|token|ledger|swap|defi|nft|claim|"
    r"post(?!er)|courier|parcel|colis|deliver|livrais|shipping|express|freight|"
    r"gov|gouv|federal|service|police|court(?!n)|customs|"
    r"login|logon|signin|sign-in|secur|verif|account|compte|update|password|unlock|https?|www")
_STATE = re.compile(r"(?:^|\.)(?:gov|govt|gob|gouv|gc|nic|mil)(?:\.|$)")


_PLAIN_HOST = re.compile(r"[a-z0-9.-]{1,253}")
_KNOWN = _ALL_LEGIT.union(_COMPANIES, _GOVERNMENT, TEXT_SITES, (
    "purolator.com", "venmo.com", "visa.com", "sofi.com", "chime.com", "robinhood.com", "remitly.com",
    "westernunion.com", "sezzle.com", "affirm.com", "aave.com", "opensea.io", "phantom.app", "etherscan.io"))
_COMPANY_NAMES = frozenset(site.split(".")[0] for site in _KNOWN | SHARED_HOSTS | FREEMAIL).union(
    BRANDS, NAME_ONLY, ("amex", "visa"))


def _weighty(host: str) -> bool:
    """True for a site people trust with money, parcels or papers, for a copy of
    one, and for a name written in odd letters."""
    if not _PLAIN_HOST.fullmatch(host) or "xn--" in host:
        return True
    labels, domain = host.split("."), _registered_domain(host)
    return bool(any(".".join(labels[i:]) in _KNOWN for i in range(len(labels))) or _STATE.search(host)
                or _WEIGHTY.search(domain) or _WEIGHTY.search(_deglyph(domain)) or match_brand(domain))


# An email address typed into the link box. The part before the @ then names a
# mailbox. In the trick it names a website, to pass for the place the link goes.
_MAIL_LINK = re.compile(
    r"https?://(?:mailto:)?([a-z0-9]+(?:[._-][a-z0-9]+){0,3})@((?:[a-z0-9-]{1,63}\.){1,5}[a-z]{2,24})/?", re.I)
_MAILBOXES = frozenset(
    "info office contact hello admin reception secretary treasurer president chair membership members "
    "events news newsletter editor press media bookings reservations sales orders enquiries inquiries "
    "careers jobs volunteer volunteers coach library webmaster support help team".split())
_ENDINGS = SUSPICIOUS_TLDS.union(_PLAIN, _WORDLIKE, (
    "app", "dev", "edu", "mil", "int", "pro", "vip", "win", "bid", "bet", "tel", "cat", "fun", "art", "bank", "world",
    "today", "life", "group", "global", "email", "website", "space", "cloud", "tech", "digital", "agency", "services"))


def _is_mail_link(url: str, sender: str) -> bool:
    """True if a link is an email address with http in front of it, and the
    name before the @ can't pass for a website or a company."""
    match = len(url) < 200 and _MAIL_LINK.fullmatch(url)
    if not match:
        return False
    name, host = match[1].lower(), match[2].lower()
    if name in _MAILBOXES:
        return True
    # Any other name has to be somebody at the sender's own address.
    if len(name) > 40 or _registered_domain(host) != _registered_domain(sender.rsplit("@", 1)[-1].lower()):
        return False
    parts = re.split(r"[._-]", name)
    if "." in name and (len(parts[-1]) < 3 or parts[-1] in _ENDINGS):
        return False
    return not any(
        _WEIGHTY.search(n) or any(part in _COMPANY_NAMES or match_brand(part + ".example") for part in [n, *parts])
        or any(len(company) > 4 and company in n for company in _COMPANY_NAMES)
        for n in (name, _deglyph(name)))


# A browser can't open any of these: there is no website in them. Not so with
# "https:///evil.example", which it reads as https://evil.example.
_EMPTY = re.compile(r"https?:[/:]*", re.I)

# Two links stuck together. A browser takes everything up to the next slash as
# the name of the site, so https://paypal.comhttps://evil.example asks for a site
# called "paypal.comhttps". No ending is called that, so neither site opens. A
# mail program that makes links out of plain text could still pick out the second.
_STUCK = re.compile(r"https?://([^\s/?#@:\\]{1,253}?)(?=https?://)", re.I)


def _unstick(url: str) -> list[str]:
    """The link, only once if the same site was pasted twice, then any other site stuck to it."""
    apart = []
    for _ in range(5):
        match = _STUCK.match(url)
        if not match:
            break
        rest = url[match.end():]
        again = _STUCK.match(rest)
        inside = again[1] if again else _safe_urlparse(rest).netloc
        if inside.lower().removeprefix("www.") != match[1].lower().removeprefix("www."):
            apart.append(url)
        url = rest
    return [*apart, url]


# Where the big mailing services send every click in a newsletter first. Only
# the names of their own sites: anyone can put "/ls/click" in an address. Sites
# where a customer can build a page as well are left out, except Mailchimp's.
_COUNTERS = frozenset((
    "list-manage.com", "mailchi.mp", "mandrillapp.com", "sendgrid.net", "rs6.net", "createsend.com", "createsend1.com",
    "klclick.com", "klclick1.com", "klclick2.com", "klclick3.com", "hubspotlinks.com", "hubspotemail.net", "mailgun.org",
    "awstrack.me", "exacttarget.com", "exct.net", "sendibt2.com", "sendibt3.com", "mjt.lu", "mlsend.com", "mlsend2.com",
    "convertkit-mail.com", "convertkit-mail2.com", "iterable.com", *(f"cmail{n}.com" for n in range(1, 31))))
# Some write the place they pass on to in the link itself.
_PASSES_ON = re.compile(r"https?://[^/]+(?:/L0/|/track/click/\d+/)([^/?#]{1,2000})", re.I)


def _only_counted(url: str, text: str) -> bool:
    """True if a link that shows one site and goes to another may just be a
    newsletter counting clicks. Scammers use the same services, so it still
    counts a little, and in full if it shows a bank, a courier or the like."""
    if _domain(url) not in _COUNTERS or "@" in text:
        return False
    shown = [(_safe_urlparse(unwrap_safe_link(refang(site))).hostname or "").lower() for site in URL_RE.findall(text)]
    if any(_weighty(host) for host in shown):
        return False
    place = _PASSES_ON.match(url)
    if not place:
        return True
    place = unquote(place[1])
    return _domain(place if "://" in place else "https://" + place) == _registered_domain(shown[0])


def _judge(url: str, texts: list[str], picture: bool, sender: str) -> UrlInfo:
    # Each text is looked at, so a harmless one can't cover for one that lies.
    once = dict.fromkeys(URL_RE.sub(lambda m: _unstick(refang(m[0]))[0], text) for text in texts)
    lies = [text for text in once if _other_site(url, text)]
    worst = next((text for text in lies if not _only_counted(url, text)), "")
    info = analyze_url(url, worst)
    # Phishing keeps its logos on storage anyone can rent, so there a long address still counts.
    if picture and _PICTURE_RE.search(_safe_urlparse(url).path) and not is_shared_site(info.domain):
        info.flags = [flag for flag in info.flags if flag != NESTED]
    if USERINFO in info.flags and not lies and set(info.flags) <= {USERINFO, PLAIN_HTTP} and _is_mail_link(url, sender):
        info.flags.remove(USERINFO)
    if lies and not worst:
        info.flags.append(f"link text shows {_other_site(url, lies[0])} but goes through {COUNTER}")
    return info


def read(body_text: str, pages: list[str], sender: str = "") -> list[UrlInfo]:
    """Every link in an email, judged. `sender` is the address it says it's from."""
    found, pictures = collect_urls(body_text, *pages)
    links: dict[str, UrlInfo] = {}
    empty: list[str] = []

    def add(url: str, texts: list[str], picture: bool) -> None:
        info = _judge(url, texts, picture, sender)
        if info.url in links:
            info.flags = list(dict.fromkeys(links[info.url].flags + info.flags))
        links[info.url] = info

    for url, texts in found.items():
        if _EMPTY.fullmatch(url):
            empty.append(url)
            continue
        link, *stuck = _unstick(url)
        add(link, texts, url in pictures)
        for other in stuck:
            add(other, [], False)
    # Next to an address we couldn't read, an empty one may be a piece of it.
    if any(not info.domain for info in links.values()):
        for url in empty:
            add(url, [], False)
    return list(links.values())


def is_weak(flags: list[str]) -> bool:
    """True if all there is about a link is what ordinary newsletters do too."""
    return bool(flags) and all(flag == PLAIN_HTTP or flag.endswith(COUNTER) for flag in flags)

"""The links in an email, without the warnings that only sloppy writing causes.

`urlscan.analyze_url` judges an address by itself, and that is what text messages
and the link checks use. An email says more: who sent it, where on the page an
address stands, and what is written on a link. Newsletters and shop emails are
full of links that look odd by themselves and that no trick is made of:

- an email address typed into the link box (http://office@riverclub.ca/)
- a link the template left empty (http://)
- a link pasted twice (https://www.shop.cahttps://www.shop.ca/sale)
- the click counter of the company that sends the newsletter. Some counters say
  where they go in the link itself, and then that site is judged instead
- a shop's link that shows the short link it passes on to
- a picture on a long address

Nothing here makes a link or a sender count as safe. Each of these shapes only
loses its own warning, and only where a scammer gains nothing by copying it: on
the sender's own site, or where the words on the link tell the truth.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qs

from .auth import FREEMAIL
from .excerpt import start_and_end
from .models import UrlInfo
from .stories import _COMPANIES, TEXT_SITES
from .urlscan import (
    _ALL_LEGIT, _PICTURE_RE, _PLAIN, _WORDLIKE, BRANDS, GOVERNMENT, NAME_ONLY, NESTED, PLAIN_HTTP, SHARED_HOSTS, SHORTENERS,
    SUSPICIOUS_TLDS, UNPARSEABLE, URL_RE, USERINFO, Way, _domain, _other_site, _registered_domain, _safe_urlparse,
    analyze_url, as_opened, bare_links, collect_urls, follow, is_shared_site, match_brand, refang,
)

# Ends a note about a link that only goes through a click counter.
COUNTER = "the click counter of a mailing service"


# An email address typed into the link box. The part before the @ then names a
# mailbox. In the trick it names a website, to pass for the place the link goes.
_MAIL_LINK = re.compile(
    r"https?://(?:mailto:)?(([a-z][a-z0-9]*(?:[._-][a-z0-9]+){0,3})@((?:[a-z0-9-]{1,63}\.){1,5}[a-z]{2,24}))/?", re.I)
_COMPANY_NAMES = frozenset(
    site.split(".")[0] for site in _ALL_LEGIT.union(_COMPANIES, GOVERNMENT, TEXT_SITES, SHARED_HOSTS, FREEMAIL)
).union(BRANDS, NAME_ONLY, ("www",)) - {"office"}
_ENDINGS = SUSPICIOUS_TLDS.union(_PLAIN, _WORDLIKE, (
    "app", "dev", "edu", "mil", "int", "pro", "vip", "win", "bid", "bet", "tel", "cat", "fun", "art", "bank", "world",
    "today", "life", "group", "global", "email", "website", "space", "cloud", "tech", "digital", "agency", "services"))


def _is_mail_link(url: str, texts: list[str], home: str, home_site: str) -> bool:
    """True if a link is an email address with http in front of it, at the
    sender's own site (`home`, on `home_site`) or shown as exactly that address.
    Not if the name before the @ is a website or a company."""
    match = _MAIL_LINK.fullmatch(url)
    if not match:
        return False
    address, name, host = (part.lower() for part in match.groups())
    site, shown = _registered_domain(host), {text.strip().lower().removeprefix("mailto:") for text in texts} - {""}
    # More in front of the site is where another site's name can be written.
    if host.removeprefix("www.") not in (site, home) or site != home_site and shown != {address}:
        return False
    parts = re.split(r"[._-]", name)
    if len(name) > 30 or "." in name and (len(parts[-1]) < 3 or parts[-1] in _ENDINGS):
        return False
    return not any(n in _COMPANY_NAMES or match_brand(n + ".example") for n in (name, *parts))


# Far more than any real email has.
MOST_LINKS = 1000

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


# Where the big mailing services send every click in a newsletter first. Only the
# names of their own sites: anyone can put "/ls/click" in an address. Sites where
# a customer can build a page as well are left out, such as mailchi.mp.
_COUNTERS = frozenset((
    "mandrillapp.com", "sendgrid.net", "rs6.net", "createsend1.com", "klclick.com", "klclick1.com", "klclick2.com",
    "klclick3.com", "hubspotlinks.com", "mailgun.org", "awstrack.me", "exct.net", "sendibt2.com", "sendibt3.com",
    "mjt.lu", "mlsend.com", "mlsend2.com", "convertkit-mail.com", "convertkit-mail2.com", "iterable.com",
    *(f"cmail{n}.com" for n in range(1, 31))))
# Mailchimp's name is on its customers' sign-up forms too.
_COUNTER_PAGE = re.compile(r"https?://[a-z0-9.-]{1,200}\.list-manage\.com/track/click\?", re.I)
# This one also names the site in the open, next to the part we may not be able to read.
_NAMED = re.compile(r"https?://mandrillapp\.com/track/click/\d+/([^/?#]{1,253})", re.I)


def _only_counted(end: str, text: str, home: str, home_site: str) -> bool:
    """True if a link to a click counter shows the sender's own site: `home`, or
    `home_site`, the site it is part of. Scammers use the same services, so it still
    counts a little, and in full if it shows any other site."""
    if "@" in text:
        return False
    named = _NAMED.match(end)
    shown = {(_safe_urlparse(refang(site)).hostname or "").lower() for site in [*URL_RE.findall(text), *bare_links(text)]}
    if named:
        shown.add(named[1].lower())
    # Only these two: in front of the sender's site, or next to it on a shared
    # ending such as uk.com, a scammer can write another name.
    return bool(shown) and {site.removeprefix("www.") for site in shown} <= {home, home_site}


def _same_shop(domain: str, home_site: str, home_label: str) -> bool:
    """The sender's own site, or the same name with another country's ending. `home_label`
    is the sender's site up to its first dot."""
    return domain == home_site or bool(home_site) and domain.partition(".")[0] == home_label and \
        domain.rsplit(".", 1)[-1] not in SUSPICIOUS_TLDS and not is_shared_site(domain)


def _short_link_shown(end: str, text: str, found: dict[str, list[str]]) -> bool:
    """True if a link shows the short link that it passes on to. The short link then
    has to be in the email as well, so it still counts."""
    shown = [refang(site.rstrip(".,;")) for site in URL_RE.findall(text)]
    if len(shown) != 1 or shown[0] not in found or _domain(shown[0]) not in SHORTENERS:
        return False
    try:
        given = parse_qs(_safe_urlparse(end).query, max_num_fields=50).values()
    except ValueError:
        return False
    return any(value.rstrip("/") == shown[0].rstrip("/") for values in given for value in values)


def read(body_text: str, pages: list[str], sender: str = "", proven: bool = False, only_shown: set[str] | None = None) -> list[UrlInfo]:
    """Every link in an email, judged. `sender` is the address it says it's from,
    `proven` whether a sign-in check showed that it really is. Of more than
    MOST_LINKS, the first and the last ones. The addresses of pictures, which nobody
    can click, are added to `only_shown`."""
    found, pictures = collect_urls(body_text, *pages)
    home = sender.rsplit("@", 1)[-1].lower()
    home = "" if home in FREEMAIL or is_shared_site(home) else home
    # Once, however long the sender's name and however many links there are.
    home_site = _registered_domain(home)
    home_label = home_site.partition(".")[0]
    links: list[UrlInfo] = []
    empty = [url for url in found if _EMPTY.fullmatch(url)]

    def judge(url: str, way: Way, texts: list[str]) -> UrlInfo:
        # Each text is looked at, so a harmless one can't cover for one that lies, until the
        # first one that decides.
        domain = _domain(way.end)
        once = dict.fromkeys(URL_RE.sub(lambda m: _unstick(refang(m[0]))[0], text) if "://" in text else "" for text in texts)
        first, worst, counted = "", "", False
        for text in once:
            if text and _other_site(domain, text, counters=True) and not (
                    home and (domain == home_site or proven and _same_shop(domain, home_site, home_label))
                    and _short_link_shown(way.end, text, found)):
                if not first:
                    first = text
                    counted = proven and home and (domain in _COUNTERS or _COUNTER_PAGE.match(way.end))
                if not (counted and _only_counted(way.end, text, home, home_site)):
                    worst = text
                    break
        info = analyze_url(url, worst, way)
        # Phishing keeps its logos on storage anyone can rent, so there a long address still counts.
        if NESTED in info.flags and url in pictures and _PICTURE_RE.search(_safe_urlparse(url).path) and not is_shared_site(info.domain):
            info.flags.remove(NESTED)
        if USERINFO in info.flags and set(info.flags) <= {USERINFO, PLAIN_HTTP} and _is_mail_link(way.steps[-1], texts, home, home_site):
            info.flags.remove(USERINFO)
        if first and not worst:
            info.flags.append(f"link text shows {_other_site(domain, first, counters=True)} but goes through {COUNTER}")
        return info

    for url in start_and_end([url for url in found if not _EMPTY.fullmatch(url)], MOST_LINKS):
        way, texts = follow(url, counters=True), found[url]
        first, *others = _unstick(way.steps[-1])
        info = judge(url, way if first == way.steps[-1] else way._replace(end=as_opened(first), steps=(*way.steps[:-1], first)), texts)
        for other in others:    # two sites stuck together: one link, and both are judged
            more = analyze_url(other)
            info.flags = list(dict.fromkeys(info.flags + more.flags))
            info.domain = more.domain or info.domain
        links.append(info)
        if only_shown is not None and url in pictures:
            only_shown.add(info.url)
    # Next to an address we couldn't read, an empty one may be a piece of it.
    if any(not info.domain or UNPARSEABLE in info.flags for info in links):
        links += [analyze_url(url) for url in start_and_end(empty, MOST_LINKS)]
    return links


def is_weak(flags: list[str]) -> bool:
    """True if all there is about a link is what ordinary newsletters do too."""
    return bool(flags) and all(flag == PLAIN_HTTP or flag.endswith(COUNTER) for flag in flags)

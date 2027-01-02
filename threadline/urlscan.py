"""URL extraction and offline domain heuristics (typosquats, bad TLDs, etc.)."""

from __future__ import annotations

import base64
import html
import ipaddress
import json
import re
import unicodedata
from collections import Counter
from functools import cache, lru_cache
from html.parser import HTMLParser
from pathlib import Path
from typing import NamedTuple
from urllib.parse import parse_qs, quote, unquote, urljoin, urlparse, urlsplit

import idna

from .htmltext import short_codes
from .models import UrlInfo

URL_RE = re.compile(r"""(?:hxxps?|https?):[/\\]{2}[^\s<>"'\)\]\u201c\u201d]+""", re.I)

# Brands most commonly impersonated, mapped to their legitimate apex domains.
# Each name is also looked for inside web addresses, so it has to be a
# distinctive one. Shorter and more ordinary names go in NAME_ONLY.
BRANDS: dict[str, tuple[str, ...]] = {
    "office365": ("microsoft.com", "office.com", "microsoftonline.com", "office365.com"),
    "microsoft": ("microsoft.com", "live.com", "outlook.com"),
    "outlook": ("outlook.com", "microsoft.com"),
    "paypal": ("paypal.com",),
    "google": ("google.com", "gmail.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.ca", "amazon.co.uk", "amazon.de", "amazon.fr",
               "amazon.it", "amazon.es", "amazon.nl", "amazon.se", "amazon.pl",
               "amazon.com.be", "amazon.com.au", "amazon.co.jp", "amazon.in",
               "amazon.com.mx", "amazon.com.br", "amazon.com.tr", "amazon.ae",
               "amazon.sa", "amazon.eg", "amazon.sg", "amazon.ie", "amazon.co.za",
               "amazonmusic.com", "primevideo.com"),
    "netflix": ("netflix.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "dropbox": ("dropbox.com", "dropboxmail.com"),
    "linkedin": ("linkedin.com",),
    "facebook": ("facebook.com", "facebookmail.com", "fb.com", "meta.com", "metamail.com"),
    "instagram": ("instagram.com", "instagr.am"),
    "interac": ("interac.ca",),
    "fedex": ("fedex.com",),
    "dhl": ("dhl.com", "dhl.ca"),
    "ups": ("ups.com",),
    "canadapost": ("canadapost.ca", "canadapost-postescanada.ca", "postescanada.ca", "postescanada-canadapost.ca"),
    "cra": ("canada.ca", "cra-arc.gc.ca"),
    "chase": ("chase.com",),
    "wellsfargo": ("wellsfargo.com",),
    "scotiabank": ("scotiabank.com", "scotiaitrade.com", "scotiafunds.com"),
    "coinbase": ("coinbase.com",),
    "407etr": ("407etr.com",),
    "trezor": ("trezor.io",),
    "metamask": ("metamask.io", "metamask.com", "consensys.io", "consensys.net", "consensys.com"),
    "binance": ("binance.com", "binance.us"),
    "ellipal": ("ellipal.com",),
    "hodlhodl": ("hodlhodl.com",),
    "itrustcapital": ("itrustcapital.com",),
    "turbotax": ("intuit.com", "turbotax.com"),
    "quickbooks": ("intuit.com", "quickbooks.com"),
    "geeksquad": ("geeksquad.com", "bestbuy.com"),
    "mercadopago": ("mercadopago.com", "mercadopago.com.br", "mercadopago.com.ar",
                    "mercadopago.com.mx", "mercadolibre.com", "mercadolivre.com.br"),
    "mercadolibre": ("mercadolibre.com", "mercadolibre.com.ar", "mercadolibre.com.mx",
                     "mercadopago.com"),
    "mercadolivre": ("mercadolivre.com.br", "mercadolivre.com", "mercadopago.com.br"),
    "nubank": ("nubank.com.br", "nu.com.mx"),
    "bradesco": ("bradesco.com.br", "bradescopj.com.br", "bradescovp.com.br"),
    "easybank": ("easybank.at",),
    "tfbank": ("tfbank.se", "tfbank.de", "tfbank.fi", "tfbank.no"),
}

# Names too short or too ordinary to look for inside a web address ("td", the
# fruit, the surname). Only a sender's whole name is compared (see auth.py).
NAME_ONLY: dict[str, tuple[str, ...]] = {
    "rbc": ("rbc.com", "rbcroyalbank.com", "royalbank.com", "royalbank.ca",
            "rbcdirectinvesting.com", "rbcbank.com", "rbcwealthmanagement.com",
            "rbcgam.com"),
    "td": ("td.com", "tdbank.com", "tdcanadatrust.com", "tdsecurities.com",
           "tdinsurance.com"),
    "bmo": ("bmo.com",),
    "cibc": ("cibc.com", "cibccm.com", "cibcrewards.com"),
    "nationalbank": ("nbc.ca", "bnc.ca", "nbdb.ca", "nbfwm.ca", "nbinvestments.ca"),
    "desjardins": ("desjardins.com", "desjardinsbank.com", "dsf-dfs.com",
                   "fiduciedesjardins.com"),
    "tangerine": ("tangerine.ca",),
    "simplii": ("simplii.com", "cibc.com"),
    "ledger": ("ledger.com",),
    "exodus": ("exodus.com", "exodus.io"),
    "kraken": ("kraken.com",),
    "leap": ("leapwallet.io",),
    "trustwallet": ("trustwallet.com",),
    "cryptocom": ("crypto.com",),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "zoom": ("zoom.us", "zoom.com"),
    "fidelity": ("fidelity.com", "fmr.com", "fidelity.ca", "fidelityinternational.com",
                 "fidelity.co.uk"),
    "intuit": ("intuit.com",),
    "spotify": ("spotify.com",),
    "icloud": ("apple.com", "icloud.com"),
    "ebay": ("ebay.com", "ebay.ca", "ebay.co.uk", "ebay.de", "ebay.fr", "ebay.it",
             "ebay.es", "ebay.com.au"),
    "usps": ("usps.com", "usps.gov"),
    "gls": ("gls-group.eu", "gls-group.com", "gls-us.com", "gls-pakete.de",
            "gls-italy.com", "gls-spain.es"),
    "mcafee": ("mcafee.com",),
    "norton": ("norton.com", "nortonlifelock.com", "lifelock.com"),
    "socialsecurity": ("ssa.gov",),
    "govbr": ("gov.br",),
    "gouvfr": ("gouv.fr",),
    # Password managers.
    "1password": ("1password.com", "1password.ca", "1password.eu", "agilebits.com"),
    "lastpass": ("lastpass.com", "logmein.com", "goto.com"),
    "bitwarden": ("bitwarden.com", "bitwarden.eu"),
    "dashlane": ("dashlane.com",),
    "nordpass": ("nordpass.com", "nordaccount.com", "nordsecurity.com"),
    "keeper": ("keepersecurity.com", "keeper.io"),
    "wetransfer": ("wetransfer.com",),
    "sharepoint": ("sharepointonline.com", "sharepoint.com", "microsoft.com"),
    "capitalone": ("capitalone.com", "capitalone.ca", "capitalone.co.uk"),
    "schwab": ("schwab.com",),
    "vanguard": ("vanguard.com", "vanguard.ca", "vanguard.co.uk", "vanguardinvestor.co.uk", "vanguard.com.au"),
}

# Endings a company runs itself, like store.google. Nobody else can get an address there.
OWN_ENDINGS = frozenset("amazon apple bradesco chase dhl fedex google microsoft netflix ups".split())
# Addresses a brand uses for its own pictures, fonts and statistics. Real mail
# from it is full of them, and nobody else can register or use one. They only stop
# a link being called an imitation: they never prove who sent a message.
_BRAND_ASSETS = {
    "images-amazon.com", "ssl-images-amazon.com", "media-amazon.com",
    "s-microsoft.com", "onedrive.com", "google-analytics.com", "paypal.me", *OWN_ENDINGS,
}
# Real sites that a company on the list above runs next to its main ones. Exact
# names that are known for certain, never a pattern: google.cam is not here. A link
# to one is no imitation. A sender's address is easy to forge, so an email from one
# has to be proven first (see auth.py). Google's country sites are added below.
REAL_SITES = {
    "apple.co", "apple.com.cn", "apple.news", "cdn-apple.com", "amazon.cn", "amazon.jobs", "amazon.science", "amazon.work",
    "cloud.microsoft", "microsoft365.com", "netflix.shop", "facebook.net",
    "dhl.de", "dhl.co.uk", "dhl.fr", "dhl.it", "dhl.es", "dhl.nl", "dhl.pl", "fedex.ca",
    "postescanada-canadapost.ca", "scotiabank.com.mx", "scotiabank.cl", "scotiabank.com.pe",
    "about.google", "blog.google",
    "jobs-ups.com", "ups-scs.com", "ups-mi.net", "dhl-usa.com", "dhl24.com.pl", "amazon-corp.com", "amazon-presse.de",
    "payments-amazon.com", "assoc-amazon.com", "assoc-amazon.co.uk", "assoc-amazon.fr", "assoc-amazon.jp",
    "associates-amazon.com", "thehub-amazon.com", "apple-studies.com", "paypal-ads.com", "paypal-corp.com", "paypal-mktg.com",
    "paypal-status.com", "paypal-survey.com", "facebook-hardware.com", "facebook-newsroom.com", "facebook-studio.com",
    "instagram-brand.com", "instagram-engineering.com", "instagram-help.com", "instagram-press.com", "instagram-press.net",
    "ca-cib.com",       # a bank, so canada.ca-cib.com copies nobody
}
# And their names in other countries, like paypal.de. Each was looked up in December
# 2026: the country's register, the site's certificate, its name servers or the
# company's own page says whose it is. A name nobody could prove isn't here.
REAL_SITES |= {f"{name}.{ending}" for name, endings in
               json.loads((Path(__file__).with_name("patterns") / "own_sites.json").read_text(encoding="utf-8")).items()
               for ending in endings.split()}
# Sites about a company, or that only share its letters: news, fans, a newspaper,
# a mover called Apple, makers of UPS batteries, the CRA of another country. They
# copy nobody, but no company vouches for them either.
_ABOUT_THEM = frozenset(
    "9to5google.com europe-v-facebook.org whats-on-netflix.com best-of-netflix.com netflix-codes.com nestflix.fun "
    "howto-outlook.com pres-outlook.org rmoutlook.com microsoft-news.com apple-history.com apple2history.org "
    "apple-hikkoshi.net lens-apple.jp so-ups.ru infosec-ups.com ups-mag.ru cra.org cra.cz cra.ir".split())
# Microsoft's mailboxes in other countries. An address there copies nobody, and
# anybody can have one, so it says nothing about who wrote.
_MAILBOXES = frozenset(f"outlook.{ending}" for ending in (
    "at be bg cl cn co co.cr co.id co.il co.nz co.th com.ar com.au com.br com.es com.gr com.pe com.py com.tr com.ua com.vn cz de dk "
    "fr hu ie in it jp kr lv mx my ph pk pt ro sa sg si sk").split())
# Places on them where anyone can put a page.
_ANYONES_PAGES = {"sway.cloud.microsoft", "forms.cloud.microsoft", "loop.cloud.microsoft"}
ANYONES_PAGE = "a page there can be made by anyone"

# Whole government suffixes. They prove a sender, but they are not one site:
# a borrowed page on some town's gov.br site is still worth a warning.
_SUFFIXES = {"gov.br", "gouv.fr"}

# A company name that is also an everyday word or a family name, with a trade or a
# place behind it: apple-orchard.ca, chase-plumbing.ca. Only words no fake site
# uses, so nothing like "music", "repair", "store" or "delivery".
OTHER_TRADE = (
    r"(?:apple|amazon|chase|ups)(?:[ -](?:and|orchards?|farms?|trees?|cider|valley|hills?|river|basin|rain ?forest|adventures?|tours|"
    r"plumbing|electric(?:al)?|heating|roofing|landscaping|excavating|carpentry|construction|masonry|paving|painting|flooring|fencing|"
    r"drywall|welding|towing|dental|dentistry|veterinary|chiropractic|physiotherapy|daycare|preschool|church|barbers?|barbershop|salon|"
    r"bakery|cafe|catering|restaurant|pizza|grill|brewery|winery|vineyards?|florist|nursery|kennels?|lodge|campground|hockey|soccer|yoga))+")
_OTHER_TRADE = re.compile(OTHER_TRADE)
# Or the word is only a part of the name: green-apple-books.com, pop-ups.ca, the town
# of Chevy Chase, a person called Chase Miller.
_PART_OF_A_NAME = re.compile(
    r"(?:^|-)(?:(?:start|pop|grown|push|pull|sit|meet|close|line|mash|touch|tune|clean|round|warm)-ups|"
    r"(?:big|green|golden|red|little|crab|candy|wild|sweet)-apple)(?=-|$)|"
    r"^(?=(?:[a-z]+-)*chase(?:-|$))(?=(?:[a-z]+-)*(?!chase(?:-|$))(?:the|[a-z]{4,})(?:-|$))[a-z]+(?:-[a-z]+)+$")
# Then it has no word about money, orders or signing in.
_ABOUT_AN_ACCOUNT = re.compile(
    r"acc[eo]|activit|alert|auth|bank|bill|block|business|card|care|cash|cent(?:er|re)|check|claim|client|confirm|connect|covid|"
    r"credit|custom|dash|data|debit|deliver|deposit|dispute|express|financ|find|fraud|fund|help|hold|https?|icloud|ident|info|"
    r"invest|iphone|issue|link|load|loan|lock|log-?(?:in|on)|mail|maint|member|messag|mobile|money|morgan|mortgag|music|noti[cf]|"
    r"offer|office|online|order|parcel|pass|pay|phone|portal|prevent|process|profile|promo|protect|recover|refund|remit|renew|"
    r"reply|report|request|reset|resolv|restor|restrict|review|reward|safe|saving|secur|serv|settle|ship|sign|statement|store|"
    r"support|survey|suspen|system|team|tech|ticket|token|track|transact|transfer|trust|unlock|updat|upgrad|urgent|user|valid|"
    r"verif|wallet|warn|zelle|(?:^|-)(?:apps?|code|com|fee|fix|id|key|llc|my|net|new|os|sms|ssl|tax|text|us|usa|view|web|wire)(?:-|$)")
_EVERYDAY_WORDS = ("apple", "chase", "ups")
# Only schools, armies and governments get these endings: ups.edu, cra.gov.qa.
_NOT_FOR_SALE = re.compile(r"\.(?:edu|mil|gov\.[a-z]{2})$")
# Everyday words and first names a letter or two from a company's name, so never a
# typo of it.
_OTHER_NAMES = {
    "apples", "applet", "balance", "case", "chaser", "chasse", "finance", "finanze", "phase", "tremor", "tresor", "trevor",
    # Real companies whose name a fake could use as well, so only their own address.
    "amaron.com", "amazona.de", "amazone.co.uk", "amazone.com", "amazone.de", "amazone.fr", "amazone.net", "appie.com",
    "appie.nl", "chbase.com", "chiase.org", "cinebase.com", "coinboss.com", "doc2sign.com", "ficbook.group", "ficbook.net",
    "goole.co.uk", "hodhodli.com", "imazon.org.br", "interact.eu", "interact.sh", "interax.io", "interfc.id", "interk.com.br",
    "interpc.pl", "interq.or.jp", "intrac.ee", "intraco.co.id", "isybank.com", "macrosoft.pl", "metamark.co.uk",
    "msoutlook.info", "nbank.de", "netclix.com", "netclix.net", "nurbank.kz", "office360s.com", "ontrac.com", "paypak.com.pk",
    "paypay.com", "paypay.ne.jp", "quirkbooks.com", "setflix.co.kr", "tbank.global", "tbank.hu", "tbank.ru", "treezor.com",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "icu", "click", "link", "cam", "rest", "buzz",
    "gq", "tk", "ml", "cf", "ga", "work", "support", "loan", "country",
}

# Web-infrastructure domains that appear in HTML boilerplate (DOCTYPEs,
# xmlns declarations, font CDNs). Never meaningful phishing indicators.
INFRA_DOMAINS = {"w3.org", "schema.org", "gstatic.com"}
# Only these of Google's. storage.googleapis.com and Firebase hold anyone's pages.
_INFRA_HOSTS = {"fonts.googleapis.com", "ajax.googleapis.com", "maps.googleapis.com", "chart.googleapis.com"}

PLAIN_HTTP = "unencrypted http link"
USERINFO = "contains userinfo '@', real destination hidden after the @"
NESTED = "deeply nested subdomains"
IP_ADDRESS = "links directly to an IP address"

# Names in a page's code, such as xmlns:m="http://schemas-microsoft.com/office/".
# They look like web addresses but nothing can open them. Only the declaration is
# left out: the same address in a link is still checked.
_NAMESPACE_RE = re.compile(r"""\bxmlns(?::[\w-]{1,40})?\s{0,5}=\s{0,5}(?:"[^"<>]{0,300}"|'[^'<>]{0,300}')""", re.I)
_PICTURE_RE = re.compile(r"\.(?:png|jpe?g|gif|webp|svg|bmp|ico|css|woff2?|ttf|eot)$", re.I)

# Letters, digits and percent signs drawn small, wide or fancy (\u2097, \uff41, \U0001d41a). A
# browser reads them as plain ones in a site's name, so there they only serve to
# hide it, also in one a link passes on to (site.com//other.com). Elsewhere they
# can be real: wikipedia.org/wiki/CO\u2082.
_FANCY_RE = re.compile("//[^/?#]*[\u2070-\u209c\ufe6a\uff05\uff10-\uff19\uff21-\uff3a\uff41-\uff5a\U0001d400-\U0001d7ff]")
# A Greek or Russian letter right next to a plain one in a site's name is there to
# look like it: no honest name mixes them.
_MIXED_NAME = re.compile("[a-z][\u0370-\u03ff\u0400-\u052f]|[\u0370-\u03ff\u0400-\u052f][a-z]")

# Microsoft's link wrapper: learn.microsoft.com/defender-office-365/safe-links-about
SAFE_LINKS = ".safelinks.protection.outlook.com"

# Pages of big companies that send you on to whatever address the link holds.
# Ordinary mail is full of them: Google Docs, Calendar and Alerts wrap every link.
# So they say nothing by themselves, and only the site behind them is judged.
# host without www: (its pages, where the address is)
_FORWARDERS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "youtube.com": (("/redirect",), ("q",)),
    "facebook.com": (("/l.php",), ("u",)),
    "l.facebook.com": (("", "/l.php"), ("u",)),
    "lm.facebook.com": (("", "/l.php"), ("u",)),
    "l.instagram.com": (("", "/l.php"), ("u",)),
    "bing.com": (("/ck/a",), ("u",)),
    "linkedin.com": (("/redir/redirect", "/redir/general-malware-page", "/safety/go"), ("url",)),
    "t.umblr.com": (("/redirect",), ("z",)),
    "steamcommunity.com": (("/linkfilter",), ("url", "u")),
    "duckduckgo.com": (("/l",), ("uddg",)),
    "slack-redir.net": (("/link",), ("url",)),
    "adclick.g.doubleclick.net": (("/pcs/click",), ("adurl",)),
}
# Google's country sites. Any other google.something is treated as a copy, also
# the few on endings that used to be given away for free.
_GOOGLE = frozenset("google." + ending for ending in (
    "com ad ae com.af com.ag al am co.ao com.ar as at com.au az ba com.bd be bf bg com.bh bi bj com.bn com.bo com.br "
    "bs bt co.bw by com.bz ca cat cd cg ch ci co.ck cl cm cn com.co co.cr com.cu cv com.cy cz de dj dk dm com.do dz "
    "com.ec ee com.eg es com.et fi com.fj fm fr ge gg com.gh com.gi gl gm gr com.gt gy com.hk hn hr ht hu co.id ie "
    "co.il im co.in iq is it je com.jm jo co.jp co.ke com.kh ki kg co.kr com.kw kz la com.lb li lk co.ls lt lu lv com.ly "
    "co.ma md me mg mk com.mm mn com.mt mu mv mw com.mx com.my co.mz com.na com.ng com.ni ne nl no com.np nr nu co.nz "
    "com.om com.pa com.pe com.pg com.ph com.pk pl pn com.pr ps pt com.py com.qa ro rs ru rw com.sa com.sb sc se com.sg sh "
    "si sk com.sl sm sn so sr st com.sv td tg co.th com.tj tl tm tn to com.tr tt com.tw co.tz com.ua co.ug co.uk com.uy "
    "co.uz com.vc co.ve co.vi com.vn vu ws co.za co.zm co.zw").split())
REAL_SITES |= _GOOGLE
_NOT_GOOGLES_OWN = {"sites", "script", "docs", "drive"}     # anyone can put a page there
_LONGEST_LINK = 16_000
_BARE_SITE = re.compile(r"(?:[a-z0-9-]{1,63}\.){1,8}[a-z]{2,24}(?=[:/?#]|$)", re.I)
_NOT_IN_WORDS = re.compile(r"[./:\\%@]")
HIDES_TARGET = "goes through a forwarding page that hides where it ends"
# Google's copies of news pages (google.com/amp/s/site.com/page) open any site too.
# Unlike the pages above, an honest sender hardly ever sends one, and phishing does.
UNPARSEABLE = "unparseable URL"
GOOGLE_COPY = "goes through a Google page that covers the real address"

# Whole links, plus wrapped ones written without https. A wrapper inside another
# link's address is part of that link, so it's never matched on its own.
_LINK_OR_WRAPPED_RE = re.compile(
    URL_RE.pattern + r"""|(?<![\w@./-])[a-z0-9-]+\.safelinks\.protection\.outlook\.com/"""
    r"""[^\s<>"'\)\]]*""", re.I)
# Never part of a link, so decoding one must not add them.
_NOT_IN_LINKS = re.compile(r"""[\s<>"'\\\x00-\x1f\x7f]""")

# The row of icons at the bottom of ordinary mail.
SOCIAL_SITES = frozenset((
    "facebook.com", "instagram.com", "linkedin.com", "pinterest.com", "threads.com",
    "threads.net", "tiktok.com", "twitter.com", "x.com", "youtube.com"))

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly",
    "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "share.google",
}

# Places anyone can put a page or a short link on. One bad page there says
# nothing about the rest, so the host itself never matches. A customer's own
# address (name.github.io) still can.
SHARED_HOSTS = SHORTENERS | SOCIAL_SITES | {
    # Documents, forms, files and bills
    "icloud.com", "docusign.com", "docusign.net", "paypal.com",
    "docs.google.com", "drive.google.com", "sites.google.com", "forms.gle", *_ANYONES_PAGES,
    "forms.office.com", "sharepoint.com", "onedrive.live.com", "1drv.ms",
    "dropbox.com", "box.com", "wetransfer.com", "we.tl", "mega.nz", "mediafire.com",
    "sendspace.com", "limewire.com", "scribd.com", "issuu.com", "pastebin.com",
    "docsend.com", "evernote.com", "notion.so", "notion.site", "canva.com", "canva.site",
    "figma.com", "figma.site", "prezi.com", "genial.ly", "airtable.com", "typeform.com",
    "jotform.com", "123formbuilder.com", "cognitoforms.com", "surveymonkey.com",
    "surveygizmo.com", "questionpro.com", "hsforms.com", "zohopublic.com",
    # Site builders and hosting
    "github.io", "github.com", "githubusercontent.com", "gitlab.io", "gitlab.com",
    "gitbook.io", "web.app", "firebaseapp.com", "appspot.com", "run.app",
    "googleapis.com", "storage.googleapis.com", "googleusercontent.com", "vercel.app",
    "netlify.app", "pages.dev", "workers.dev", "r2.dev", "trycloudflare.com",
    "cloudflare-ipfs.com", "cf-ipfs.com", "ipfs.io", "dweb.link", "arweave.net",
    "amazonaws.com", "s3.amazonaws.com", "cloudfront.net", "amplifyapp.com",
    "awsapprunner.com", "azurewebsites.net", "azureedge.net", "azurefd.net",
    "azurestaticapps.net", "windows.net", "web.core.windows.net", "blob.core.windows.net",
    "herokuapp.com", "onrender.com", "fly.dev", "railway.app", "surge.sh", "glitch.me",
    "repl.co", "replit.app", "replit.dev", "lovable.app", "base44.app", "edgeone.app",
    "edgeone.dev", "digitaloceanspaces.com", "ondigitalocean.app", "b-cdn.net",
    "webflow.io", "framer.app", "framer.website", "weebly.com", "weeblysite.com",
    "wixsite.com", "wix.com", "wixstudio.com", "filesusr.com", "squarespace.com",
    "square.site", "wordpress.com", "wpengine.com", "blogspot.com", "blogger.com",
    "tumblr.com", "medium.com", "substack.com", "telegra.ph", "teletype.in",
    "myshopify.com", "shopify.com", "godaddysites.com", "unbouncepages.com",
    "carrd.co", "strikingly.com", "webnode.page", "jimdosite.com", "webwave.dev",
    "000webhostapp.com", "pantheonsite.io", "ewp.live", "cprapid.com", "plesk.page",
    "nxcli.io", "cpanel.site", "kasserver.com", "dattaweb.com", "webcindario.com",
    "angelfire.com", "geocities.ws", "xsph.ru", "swtest.ru", "tmweb.ru", "myftp.biz",
    "duckdns.org", "ddns.net", "no-ip.org", "dynv6.net", "ngrok.io", "ngrok.app",
    "ngrok-free.app", "ngrok-free.dev", "eu.cc", "us.cc", "co.vu", "biz.id", "my.id",
    "web.id", "it.com",
    # Short links, QR codes and link pages
    "t.ly", "bl.ink", "short.io", "shorturl.com", "tiny.one", "s.id", "v.gd", "bit.do",
    "bitly.com", "bitly.ws", "cutt.us", "gg.gg", "lnkd.in", "fb.me", "fb.com", "wa.me", "t.me",
    "telegram.me", "telegram.org", "discord.gg", "discord.com", "qrco.de", "me-qr.com",
    "qrfy.io", "linkvertise.com", "linktr.ee", "bio.link", "lynk.id", "taplink.cc",
    "mez.ink", "msha.ke", "linklist.bio", "linkr.bio", "beacons.ai", "fanlink.to",
    "ffm.to", "onelink.me", "app.link", "page.link", "aka.ms", "youtu.be",
    # Mail services whose addresses end up inside real email
    "list-manage.com", "mailchimp.com", "sendgrid.net", "mandrillapp.com", "hubspot.com",
    "hubspotlinks.com", "klaviyo.com", "mailgun.org", "rs6.net", "constantcontact.com",
    "antispamcloud.com",
    # Big sites full of other people's pages
    "reddit.com", "whatsapp.com", "steamcommunity.com", "twitch.tv", "ebay.com", "etsy.com",
    "yahoo.com", "bing.com", "wikipedia.org", "archive.org",
    # A real bank that PhishDestroy had on its list in December 2026
    "maya.ph",
}

# Common visual substitutions attackers use ("0ffice", "paypa1", "rnicrosoft").
_HOMOGLYPHS = [("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("7", "t"),
               ("rn", "m"), ("vv", "w"), ("cl", "d")]

_SAME_LOOK, _SAME_SOUND = str.maketrans("iq", "lg"), str.maketrans("cqz", "kks", "aeiou-")

# Per-character alternatives for building "brand with substitutions" regexes.
_GLYPH_ALTS = {"o": "[o0]", "l": "[l1]", "i": "[il1]", "e": "[e3]", "s": "[s5]",
               "t": "[t7]", "a": "[a4]", "m": "(?:m|rn|nn)", "w": "(?:w|vv)",
               "d": "(?:d|cl)"}


def _brand_regex(brand: str) -> re.Pattern:
    body = "".join(_GLYPH_ALTS.get(c, re.escape(c)) for c in brand)
    # Letter boundaries so "ups" doesn't match inside "groups.com".
    return re.compile(rf"(?<![a-z]){body}(?![a-z])")


BRAND_PATTERNS = {brand: _brand_regex(brand) for brand in BRANDS}
_ALL_LEGIT = {d for names in (BRANDS, NAME_ONLY) for domains in names.values()
              for d in domains} - _SUFFIXES


def is_legit_brand_domain(domain: str) -> bool:
    """True for a commonly impersonated brand's real domain or a subdomain
    of one (login.microsoftonline.com). Used to keep real brand domains out
    of the instance's history-based scoring."""
    domain = (domain or "").lower().rstrip(".")
    return _is_or_under(domain, _ALL_LEGIT)


def is_own_site(host: str) -> bool:
    """True for a site only the company can put up a page on. Says nothing about
    who sent a message."""
    site = _registered_domain(host)
    own = site in REAL_SITES or host.rsplit(".", 1)[-1] in OWN_ENDINGS
    return own and not is_shared_site(host) and not (site in _GOOGLE and host.split(".")[0] in _NOT_GOOGLES_OWN)


def _is_or_under(domain: str, sites: frozenset[str] | set[str]) -> bool:
    """True for one of the sites or a subdomain of one."""
    labels = domain.split(".")
    return any(".".join(labels[i:]) in sites for i in range(max(0, len(labels) - 6), len(labels)))


def is_about_a_company(site: str) -> bool:
    """True for a news or fan site with a company's name in its own."""
    return site in _ABOUT_THEM


def match_brand(domain: str) -> tuple[str, str, bool] | None:
    """If `domain` imitates a known brand without being the real thing,
    return (brand, legit_domain, used_character_substitution)."""
    if _is_or_under(domain, _ALL_LEGIT) or _is_or_under(domain, _BRAND_ASSETS) or \
            domain in _ABOUT_THEM or domain in _MAILBOXES:
        return None
    label, _, ending = domain.rpartition(".")
    name = label.split(".")[0]
    if _OTHER_TRADE.fullmatch(name) or ending not in _CHEAPEST and _NOT_FOR_SALE.search(domain):
        return None
    only_a_part = (_PART_OF_A_NAME.search(name) and not _ABOUT_AN_ACCOUNT.search(name)
                   and ending not in _CHEAPEST)
    other = name in _OTHER_NAMES or domain in _OTHER_NAMES
    for brand, legit in BRANDS.items():
        if only_a_part and brand in _EVERYDAY_WORDS:
            continue
        m = BRAND_PATTERNS[brand].search(domain)
        if m:
            return brand, legit[0], m.group(0) != brand
        if not other and _similar(name, brand, ending in _CHEAPEST):
            return brand, legit[0], False
    return None


# So close to ordinary words and other companies that one other letter is
# another name: "phase", "sedex", "afbank".
_LIKE_OTHERS = frozenset(("apple", "chase", "fedex", "nubank", "tfbank"))


@lru_cache(maxsize=4096)    # a newsletter links to the same site many times
def _similar(name: str, brand: str, cheap: bool) -> bool:
    """Whether a name is nearly this company's, the way a fake one is. Two other
    letters make another company: Netwrix isn't Netflix, and Maybank isn't
    easybank. Only where hardly any honest company is, is that enough."""
    # One letter away from a name this short is a different name too: usps.com
    # isn't a fake UPS, and dol.gov isn't a fake DHL.
    if len(brand) < 5 or abs(len(name) - len(brand)) > 2:
        return False
    if cheap:
        return _levenshtein(name, brand) <= (1 if len(brand) <= 6 else 2)
    slip = _one_slip(name, brand)
    if brand in _LIKE_OTHERS:
        inside = len(name) != len(brand) and name[0] == brand[0] and name[-1] == brand[-1]     # "fdex", "appsle"
        return name[:-1] == brand or slip and (inside or _as_seen(name) == _as_seen(brand))
    if slip or len(brand) < 7:
        return slip
    # In a longer name two letters may be wrong: "netflixtv" holds all of it,
    # "netfliks" and "metemosk" sound like it, and "lnstaqramm" looks like it.
    return brand in name.replace("interact", "") \
        or len(_sound(brand)) > 3 and _sound(name) == _sound(brand) and _levenshtein(name, brand) <= 2 \
        or len(brand) > 7 and _one_slip(_as_seen(name), _as_seen(brand))


def _once(name: str) -> str:
    """Every letter once where it is typed twice: "faceboook" and "facebok"."""
    return "".join(letter for letter, before in zip(name, " " + name) if letter != before)


@lru_cache(maxsize=1024)    # the same few names come back all the time
def _as_seen(name: str) -> str:
    """Without what one doesn't notice in a name: "appie" and "instaqram"."""
    return _once(_deglyph(name).replace("-", "").translate(_SAME_LOOK))


@lru_cache(maxsize=1024)
def _sound(name: str) -> str:
    """Only what one hears, without the vowels."""
    return re.sub("ks|cs", "x", _once(name).replace("ph", "f")).translate(_SAME_SOUND)


def _one_slip(a: str, b: str) -> bool:
    """One letter added, left out or changed, or two neighbours swapped."""
    while a and b and a[0] == b[0]:
        a, b = a[1:], b[1:]
    return a[1:] == b[1:] or a[1:] == b or a == b[1:] or a[:2] == b[1::-1] and a[2:] == b[2:]


# Endings anybody can buy for next to nothing, and no government uses.
_NO_GOVERNMENT = frozenset(
    "cc info biz click top xyz icu vip cam rest buzz work support loan live life link online app club shop site store "
    "help one page pro world today win bond xin cfd sbs cyou lol ink fun ltd digital services center website space tech "
    "tk ml ga cf gq pw ws".split())
_GOV, _COUNTRY = r"gov(?:t|ernment)?", r"(?:us|usa|uk|au|aus|nz|ca|canada|ie|ireland|in|india|sg)"
# There the word alone is enough: "gov-tax.cc", "nswgovpay.info".
_SAYS_GOVERNMENT = re.compile(rf"(?:^|-)(?:my|new)?{_GOV}(?:-|$|{_COUNTRY}(?:-|$))|"
                              rf"(?:^|-)(?:{_COUNTRY}|nsw|vic|qld|ny)gov[a-z]{{0,12}}(?:-|$)")
# Towns and counties do use com and org, like denvergov.org. A country's name next to it is not theirs.
_GOVERNMENT_OF = re.compile(rf"(?:^|-)(?:my)?{_GOV}-?{_COUNTRY}(?:-|$)|(?:^|-){_COUNTRY}-?{_GOV}(?:-|$)")
# "tax-gov.uk" isn't "tax.gov.uk".
_HYPHEN_FOR_DOT = re.compile(r"-(?:gov\.(?:uk|au|ie|us|in|sg)|govt\.nz|gc\.ca)$")


def _poses_as_government(domain: str) -> bool:
    """True for an address that says it is a government's and isn't."""
    name, _, ending = domain.partition(".")
    return bool(ending in _NO_GOVERNMENT and _SAYS_GOVERNMENT.search(name)
                or ending in ("com", "net", "org", "co") and "-" in name and _GOVERNMENT_OF.search(name)
                or _HYPHEN_FOR_DOT.search(domain))


# Government sites. A name ending in one of these belongs to that government.
GOVERNMENT = ("gov", "gov.uk", "gov.au", "govt.nz", "gc.ca", "canada.ca", "ontario.ca",
              "gouv.qc.ca", "quebec.ca", "gov.bc.ca", "alberta.ca", "ottawa.ca",
              "toronto.ca", "montreal.ca", "gouv.fr")
_COUNTRIES = {site[-2:] for site in _GOOGLE if site[-3] == "."} | {"eu", "uk", "us"}
_OFFICIAL = re.compile(r"(?:^|\.)(?:(?:gov|govt|gc|gob|gouv|gub|go|gv|nic)\.(?:[a-z]{2}\.)?[a-z]{2}|nhs\.uk|europa\.eu)$|"
                       r"[^.]\.(?:co|com|org|net|ac)\.(?:uk|au|nz|za|sg|hk|jp|kr|tw|br|mx)$")
_ADDRESS = re.compile(r"\.(?:com|net|org|gov|ca|uk|eu|au|nz|fr|de|nl|ie|ch|scot|wales)$")
# Hardly any honest site has these, and nearly every fake toll or parcel site does.
_CHEAPEST = SUSPICIOUS_TLDS | {"xin", "cfd", "sbs", "cyou", "win", "bond", "vip", "cc", "lol"}
# Any site can have these in front of its name.
_ANY_SITES = frozenset(
    "www www1 www2 www3 ww m web mail email webmail e go my app apps api cdn img images static click link links shop "
    "store blog news help support docs portal login signin account accounts secure pay track tracking info status "
    "forum community jobs careers events dev test staging beta demo client clients en fr de es us ca uk eu".split())


def _copied_start(host: str, domain: str) -> str:
    """The address a site pretends to be: "gov.uk" for gov.uk-refund.top and
    "usps.com" for usps.com-parcel.xin. On a phone only that start is seen."""
    if len(host) > 253:      # no site has a longer name
        return ""
    if shared := domain in _SHARED_SITES:       # there the name in front is the site's own
        domain = ".".join(host.split(".")[-2 - domain.count("."):])
    before = host[:-len(domain) - 1].split(".")
    ending, hyphen, _ = domain.split(".")[0].partition("-")
    while before and before[0] in _ANY_SITES:
        del before[0]
    if not hyphen or not ending or not before or "" in before or domain in REAL_SITES:
        return ""
    start = ".".join([*before, ending])
    if (is_legit_brand_domain(start) or ending != "gov" and _is_or_under(start, GOVERNMENT)
            or ending in _COUNTRIES and _OFFICIAL.search(start)):
        return "" if shared and re.fullmatch(r"[a-z]+(?:-[a-z]+)+-\d", domain.split(".")[0]) else start    # ca-central-1
    # Any other address. A real site can have such a name in front too, like
    # abo.com-magazin.de, but not with an ending like these.
    return start if not shared and domain.rsplit(".", 1)[-1] in _CHEAPEST and _ADDRESS.search(start) else ""


def _defang_host(host: str) -> str:
    parts = host.rsplit(".", 1)
    return "[.]".join(parts) if len(parts) == 2 else host


# Links end where URL_RE ends them, and only their start is undone: a site can be
# called hxxp as well.
_DEFANGED = re.compile(r"""\A\s*+hxxp(?=s?(?::|\[:\]))|"""
                       r"""(?:hxxps?|https?)(?::|\[:\])[/\\]{2}(?:\[[.:]\]|[^\s<>"'\)\]\u201c\u201d])*+""")


def _defang(url: str, host: str) -> str:
    start = "hxxp" if url.startswith("http") else url[:4]
    return start + url[4:].replace(host, _defang_host(host), 1)


_ENDS_A_LINK = re.compile(r"""[\s<>"']""")
# Nobody opens or reads more of an address than this, after its site.
_MOST_SHOWN = 8192


def _in_one_piece(url: str) -> str:
    """The same address, to show, with nothing left in it that would end it early in a text."""
    if not _ENDS_A_LINK.search(url):
        return url
    # The end of a site's name says whose it is, so that is shown however long the name is.
    end = re.match(r"(?:[^:/\\?#]*:)?[/\\]*[^/\\?#]*", url).end()
    site, rest = url[:end], url[end:end + _MOST_SHOWN]
    if end > _MOST_SHOWN:
        site = site[:4000] + "..." + site[-1000:]
    for sign in set(_ENDS_A_LINK.findall(site + rest)):
        code = "%20" if sign.isspace() else quote(sign)
        site, rest = site.replace(sign, code), rest.replace(sign, code)
    shown = rest[:max(100, _MOST_SHOWN - len(site))]
    return site + shown + ("..." if len(shown) < len(rest) or end + _MOST_SHOWN < len(url) else "")


def refang(text: str) -> str:
    """A link, or all links in a text, the way they were before somebody made them
    safe to share."""
    if "hxxp" in text:
        text = _DEFANGED.sub(lambda m: m[0].replace("hxxp", "http", 1) if m[0].lstrip().startswith("hxxp") else m[0], text)
    return text.replace("[.]", ".").replace("[:]", ":")


# Endings that are also everyday words ("see you there.in a bit") or common
# file names count as a link only with a path, a hyphen or www.
_PLAIN = ("com", "net", "org", "info", "biz", "ca", "au", "fr", "de", "uk", "nz", "eu",
          "xyz", "icu", "vip", "cc", "tk", "ml", "ga", "cf", "pm", "ly", "gov")
_WORDLIKE = ("co", "me", "in", "is", "it", "to", "us", "so", "my", "id", "be", "at", "am",
             "do", "gs", "rs", "live", "link", "online", "app", "club", "shop", "top",
             "site", "store", "click", "support", "help", "one", "page", "pro", "io",
             "xin", "cfd", "sbs", "cyou")
_NAME = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
# "Follow the steps here: name.online", at the end of a line.
_POINTS_AT_LINK = re.compile(r"(?:[:>]|\b(?:visit|via|at|on|to|here|tap|click|open|use|using|see))[ \t]*$", re.I)
_ENDS_LINE = re.compile(r"[ \t]*(?:[.!][ \t]*)?(?:\n|$)")
BARE_LINK_RE = re.compile(
    rf"(?<![\w@./:-])({_NAME}(?:{'|'.join(_PLAIN + _WORDLIKE)}))(?![\w@-]|\.\w)(/[^\s<>\"')\]]*)?",
    re.I)


# How Amazon signs its emails and bills in Canada: "Amazon.com.ca ULC". It is only a
# name. Nobody can have a site with this ending.
_COMPANY_NAMES = frozenset(("amazon.com.ca",))


def _meant_as_link(text: str, match: re.Match) -> bool:
    """Whether "name.online" is an address, and not a missing space after a full
    stop. Its last part has to be more than two letters: "ok.so" is never one.
    And no name: "Talk to Dr.Xin"."""
    name, ending = match.group(1).lower().rsplit(".", 1)
    if len(ending) < 3 or ending == "xin":
        return False
    if re.search(r"\d", name) and len(re.findall(r"[a-z]", name)) >= 3:
        return True
    if not _ENDS_LINE.match(text, match.end()):
        return False
    before = text[max(0, match.start() - 40):match.start()].rsplit("\n", 1)[-1]
    return not before.strip() or bool(_POINTS_AT_LINK.search(before))


def bare_links(text: str) -> list[str]:
    """Web addresses with no http in front, as https links. Phones make these
    tappable, so scam texts often leave it out."""
    found = []
    text = URL_RE.sub(" ", text)
    for match in BARE_LINK_RE.finditer(text):
        name, path = match.group(1).lower(), match.group(2) or ""
        ending = name.rsplit(".", 1)[1]
        if ending in _WORDLIKE and not (path or "-" in name or name.startswith("www.") or _meant_as_link(text, match)):
            continue
        if name in _COMPANY_NAMES and not path:
            continue
        found.append(f"https://{name}{path}".rstrip(".,;:!?"))
    return list(dict.fromkeys(found))


def defang_text(text: str) -> str:
    """Defang every URL inside a free-text blob, e.g. a message excerpt
    quoted into a report, without touching anything else in the text."""
    def _defang_match(m: re.Match) -> str:
        url = m.group(0)
        link = refang(url)
        host = _safe_urlparse(link).hostname or ""
        if not host:
            return url
        if (opened := as_opened(link)) != link:
            url = opened
        return _defang(url, host)
    return URL_RE.sub(_defang_match, text)


def _deglyph(s: str) -> str:
    for fake, real in _HOMOGLYPHS:
        s = s.replace(fake, real)
    return s


def _levenshtein(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 3  # early out, we only care about distance <= 2
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        if min(cur) > 2:
            return 3
        prev = cur
    return prev[-1]


_NUMBER_HOST = re.compile(r"[0-9.]+")


def is_ip(host: str) -> bool:
    """True for a computer's number in place of a site's name: 192.168.10.20, or
    2001:db8::1 (an address in brackets loses them on the way here)."""
    if _NUMBER_HOST.fullmatch(host):
        return True
    if ":" not in host:     # most hosts, and the quick way out
        return False
    try:
        return ipaddress.ip_address(host).version == 6
    except ValueError:
        return False


def _registered_domain(host: str) -> str:
    """Crude eTLD+1, good enough without a public-suffix dependency. An IP
    address is one computer, so all of it is kept."""
    name = host.rstrip(".")
    if is_ip(name):
        return name
    parts = name.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "net", "org", "gc", "gov", "ac"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


class _HrefParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []  # (href, anchor text)
        self.pictures: list[str] = []   # shown on the page, not a link by themselves
        self.addresses: list[str] = []  # everything a tag opens or loads
        self.short: list[str] = []      # links that leave the https to the page they are on
        self.unclosed: list[str] = []   # where a click leads, with no words to go with it
        self._href: str | None = None
        self._hrefs: list[str] = []     # a tag can say it twice
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.leave_link()
        for name, value in attrs:
            if value and name in ("href", "src", "background", "action"):
                self.addresses.append(value)
                if tag in ("a", "area", "form") and name in ("href", "action"):
                    (self._hrefs if tag == "a" else self.unclosed).append(value)
                if name == "href" and tag in ("a", "area") and _SLASHES.match(_in_one_line(value)):
                    self.short.append(value)
            if value and (name == "background" or name == "src" and tag == "img"):
                self.pictures.append(value)
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def leave_link(self):
        self.unclosed += self._hrefs
        self._href, self._hrefs = None, []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href, self._hrefs = None, []


# What a browser reads as the start of an address.
_START = re.compile(r"(https?):[/\\]*|[/\\]{2,}", re.I)
_SLASHES = re.compile(r"[/\\]{2}")
_AT_THE_ENDS = "".join(map(chr, range(0x21)))
_WEB = re.compile(r"(h(?:tt|xx)ps?):[/\\]*", re.I)


def _in_one_line(link: str) -> str:
    """A link without what a browser drops from it: spaces around it and line breaks anywhere."""
    return link.strip(_AT_THE_ENDS).replace("\t", "").replace("\r", "").replace("\n", "")


_CODES = re.compile(r"(?:%[0-9a-f]{2})+", re.I)


def _decoded(text: str) -> str:
    """The same as unquote, which is slow where a link has thousands of codes."""
    if "%" not in text:
        return text
    return _CODES.sub(lambda m: bytes.fromhex(m[0].replace("%", "")).decode(errors="replace"), text)


def _values(query: str, names: tuple[str, ...], most: int) -> dict[str, list[str]]:
    """What parse_qs finds under these names. ValueError if there are more than `most` parts."""
    parts = query.split("&")
    if len(parts) > most:
        raise ValueError("too many parts")
    found: dict[str, list[str]] = {}
    for part in parts:
        name, _, value = part.partition("=")
        if value and (name := _decoded(name.replace("+", " "))) in names:
            found.setdefault(name, []).append(_decoded(value.replace("+", " ")))
    return found


# Nearly every link is already written the way it is opened.
_AS_IT_IS = re.compile(
    r"h(?:tt|xx)ps?://(?:[a-z0-9_-]*+\.)*+(?!0x|\d+(?![a-z0-9_-]))[a-z0-9_-]++(?::\d*+)?+"
    r"(?:/[^\\?#\t\r\n]*+)?+(?:[?#][^\t\r\n]*+)?+(?<![\x00-\x20])", re.I | re.A)
_NEVER_IN_A_NAME = re.compile(r"[\x00-\x1f#%/:<>?@\[\\\]^|\x7f]")
_NOT_A_CODE = re.compile("%(?![0-9a-f]{2})", re.I)
_PLAIN_MARKS = "".join(c for c in map(chr, range(0x21, 0x7f)) if c not in "[]")


def _before_the_words(rest: str) -> tuple[str, str, str]:
    """A link cut at its first ? or #: what stands before it, the sign and what follows."""
    cut = min((at for at in map(rest.find, "?#") if at >= 0), default=len(rest))
    return rest[:cut], rest[cut:cut + 1], rest[cut + 1:]


def _with_slashes(url: str) -> str:
    """A web link with its slashes where a browser puts them. Everything else is
    returned as it is."""
    if _AS_IT_IS.fullmatch(url):
        return url
    link = _in_one_line(url)
    start = _WEB.match(link)
    if not start:
        return url
    where, mark, more = _before_the_words(link[start.end():])
    return f"{start[1]}://" + where.replace("\\", "/") + mark + more if where else url


def _with_plain_login(link: str) -> str:
    """The part before the @ never changes where a link goes, so it mustn't stop
    us from reading it."""
    scheme, mark, rest = link.partition("://")
    cut = min((at for at in map(rest.find, "/?#") if at >= 0), default=len(rest))
    login, at, place = rest[:cut].rpartition("@")
    if not (mark and login):
        return link
    # No real one is this long, and a link that has one is never opened.
    return scheme + mark + quote(login[:2000], safe=_PLAIN_MARKS, errors="replace")[:2000] + at + place + rest[cut:]


@lru_cache(maxsize=8192)
def _plain_letter(letter: str) -> str | None:
    try:
        return idna.uts46_remap(letter, std3_rules=False)
    except idna.IDNAError:
        return None


def _plain_name(host: str) -> str:
    """A site's name in the letters a browser looks it up by, or "" if it can't be
    one or is longer than any name that can be looked up."""
    parts, size = [], 0
    for i in range(0, len(host), 50):       # in pieces, as one letter can turn into 18
        piece = host[i:i + 50]
        letters = {ord(letter): _plain_letter(letter) for letter in set(piece)}
        if None in letters.values():
            return ""
        parts.append(piece.translate(letters))
        size += len(parts[-1])
        if size > 800:      # each letter of a name can be written as a code of three
            return ""
    return unicodedata.normalize("NFC", "".join(parts))


def ascii_name(host: str) -> str:
    """The name that is looked up for a site: b\u00fccher.example is xn--bcher-kva.example.
    "" if nobody can open it."""
    return host if host.isascii() else _in_ascii(_plain_name(host))


def _in_ascii(name: str) -> str:
    parts = name.split(".")
    # No name and no part of one is longer than this, and it takes long to write one out.
    if len(name) > 254 or any(len(part) > 63 and not part.isascii() for part in parts):
        return ""
    return ".".join(part if part.isascii() else "xn--" + part.encode("punycode").decode() for part in parts)


def _ip_number(name: str) -> str:
    """The usual way to write a computer's number (127.0.0.1), or "" if it isn't one."""
    parts = name.removesuffix(".").lower().split(".")
    if len(parts) > 4:
        return ""
    numbers = []
    for part in parts:
        if re.fullmatch(r"0x[0-9a-f]*", part):
            numbers.append(int(part[2:] or "0", 16))
        elif re.fullmatch(r"0[0-7]*", part):
            numbers.append(int(part, 8))
        elif re.fullmatch(r"[1-9][0-9]{0,9}", part):
            numbers.append(int(part))
        else:
            return ""
    *first, last = numbers
    if any(n > 255 for n in first) or last >= 256 ** (4 - len(first)):
        return ""
    return str(ipaddress.IPv4Address(sum(n << 8 * (3 - i) for i, n in enumerate(first)) + last))


def _opened_name(host: str) -> str:
    """The site a browser would open for this name. One it can't open stays as it is."""
    if host.startswith("["):
        return host
    name = unquote(host).lower() if "%" in host or " " in host else host
    if not name.isascii():
        name = _plain_name(name)
        if "%" in name:     # some browsers read a wide percent sign too, after all the rest
            name = name.replace(" ", "%20")
            name = name if name.isascii() else _in_ascii(name)
            if _NOT_A_CODE.search(name) or not (name := unquote(name).lower()).isascii():
                return host
    if not name or _NEVER_IN_A_NAME.search(name):
        return host
    return _ip_number(name) or name.replace(" ", "%20")     # some browsers open one with a space in it


def as_opened(url: str) -> str:
    """The address a browser loads for a web link, however the link is written.
    Links written the usual way, and anything else, are returned unchanged."""
    if _AS_IT_IS.fullmatch(url):
        return url
    return (_read_again if len(url) <= 1000 else _read_long if len(url) <= _LONGEST_LINK else _read_huge)(url)


def _open(url: str) -> str:
    link = _with_plain_login(_with_slashes(url))
    start = re.match(r"(h(?:tt|xx)ps?://)([^/?#]+)", link, re.I)
    if not start:
        return url
    login, at, place = start[2].rpartition("@")
    # A number in brackets is read whole; anything else ends at its first colon.
    cut = place.index("]") + 1 if place.startswith("[") and "]" in place else len(place.partition(":")[0])
    name, port = _opened_name(place[:cut]), place[cut:]
    if len(name) > 2000:        # nothing can look this up, so the link leads nowhere
        return url
    return start[1] + login + at + name + port + link[start.end():]


# One link is read many times in a scan. Few of the long ones are kept, to save memory.
_read_again, _read_long, _read_huge = (lru_cache(maxsize=most)(_open) for most in (2048, 32, 2))


def leads_to(page: str, link: str) -> str:
    """The full address of a link or redirect on `page`. ValueError if nothing can open it."""
    link = _in_one_line(link)
    kind = re.match(r"([a-z][a-z0-9+.-]*):", link, re.I)
    if kind and kind[1].lower() not in ("http", "https"):
        return urljoin(page, link)
    own = urlparse(page).scheme
    where, mark, more = _before_the_words(link[kind.end():] if kind else link)
    where = where.replace("\\", "/")
    if mark:        # a space here isn't at the end of the link, so it counts
        there = where.rstrip(_AT_THE_ENDS)
        where = there + quote(where[len(there):])
    if where.startswith("//") or kind and kind[1].lower() != own:
        return urljoin(page, _with_plain_login(f"{kind[1] if kind else own}://{where.lstrip('/')}{mark}{more}"))
    if where and where[0] != "/":       # "https:next" on an https page too is the page next to it
        where = urlsplit(page).path.rpartition("/")[0] + "/" + where
    # The dot only says that no site's name follows these slashes.
    return urljoin(page, ("/." if where.startswith("//") else "") + where + mark + more)


def _safe_urlparse(url: str):
    """urlparse that reads an address as a browser does and never raises. Malformed
    input (stray '[', bad IPv6) comes straight from untrusted message bodies."""
    return (_parsed_again if len(url) <= 8192 else _parsed)(url)


def _parsed(url: str):
    try:
        parsed = urlparse(as_opened(url))
        parsed.hostname  # .hostname can also raise on bad netlocs
        return parsed
    except ValueError:
        return urlparse("")


_parsed_again = lru_cache(maxsize=64)(_parsed)      # often the same link twice in a row


def _has_a_site(url: str) -> bool:
    """Whether a site's name stands where it belongs in the address as written."""
    try:
        return bool(urlparse(url).hostname)
    except ValueError:
        return False


# Nobody writes these in an odd way, so most other addresses needn't be read.
_MAYBE_INFRA = (*sorted(INFRA_DOMAINS), "googleapis.com")


def _is_infra(url: str) -> bool:
    plain = url.casefold()
    if not any(name in plain for name in _MAYBE_INFRA):
        return False
    host = (_safe_urlparse(url).hostname or "").lower()
    return host in _INFRA_HOSTS or _registered_domain(host) in INFRA_DOMAINS


def _taken_out(start: str, rest: str, wrapper: str = "") -> str:
    """A link that stood in another one, with nothing left in it that would end it
    early. What says how it was written stays, so it gets the same warnings. One
    from an oddly written `wrapper` is never opened, whatever it holds."""
    if rest.isascii() and rest.isprintable() and not any(sign in rest for sign in " <>\"'\\"):
        return start + rest
    odd = bool(wrapper) and not _has_a_site(wrapper)
    where, mark, more = _before_the_words(rest)
    # A part shorter than this never gets shorter spaces, so all of those are done in one go.
    where = re.sub(r"[^\\]{456,}", lambda part: _quoted(part.group(), odd), where)
    for sign in _signs_in(where) - {"\\"}:
        where = where.replace(sign, quote(sign))
    return start + where + _quoted(mark + more, odd)


def _signs_in(text: str) -> set[str]:
    return set(filter(_NOT_IN_LINKS.match, set(text)))


def _quoted(text: str, odd: bool) -> str:
    signs = _signs_in(text)
    many = {sign: text.count(sign) for sign in signs}
    # A link of more than 4096 signs is never opened either, even with short spaces, so
    # there any space will do.
    unopened = odd or len(text) + 2 * sum(n for sign, n in many.items() if sign.isspace()) > 4096
    short = unopened and len(text) + 8 * sum(many.values()) > 4096
    for sign in signs:
        text = text.replace(sign, "%20" if short and sign.isspace() else quote(sign))
    return text


def _as_a_link(value: str) -> str:
    """A link that stands in another one, if somebody made it safe to share."""
    return re.sub(r"\A\s*hxxp(?=s?:)", "http", value)


def _web_address(value: str) -> str | None:
    """The web link a forwarding page was given. "" if nobody can read it, None if
    it isn't meant as one. It can be encoded more than once."""
    for _ in range(3):
        # A browser drops line breaks before it reads the link, and decodes it no further.
        if _START.match(_in_one_line(value := _as_a_link(value))):
            break
        value = _decoded(value)
    value = _in_one_line(_as_a_link(value))
    start = _START.match(value)
    if not start:
        return None
    scheme = start[1] or ""
    link = _taken_out((scheme.lower() or "https") + ":" + start[0][len(scheme):].removeprefix(":"), value[start.end():])
    return link if _safe_urlparse(link).hostname else ""


def _from_bing(value: str) -> str:
    return _plain_text(value[2:]) if value[:2] == "a1" else value


def _plain_text(code: str) -> str:
    try:
        return base64.urlsafe_b64decode(code + "=" * (-len(code) % 4)).decode()
    except ValueError:
        return ""


def _forwarded(url: str, parsed) -> tuple[str, bool]:
    """(where a forwarding page sends you, whether it hides that). The second is
    true for an address that names several sites or that nobody can read.
    ("", False) for every other link."""
    host = (parsed.hostname or "").rstrip(".")
    before, _, rest = host.partition(".")
    google = host in _GOOGLE or rest in _GOOGLE and before not in _NOT_GOOGLES_OWN
    pages, names = (("/url",), ("url", "q")) if google else \
        _FORWARDERS.get(host.removeprefix("www.").removeprefix("m."), ((), ()))
    if not pages or parsed.scheme not in ("http", "https") or parsed.username is not None:
        return "", False
    # No site reads past this much of its own part of an address.
    path = parsed.path[:_LONGEST_LINK]
    if "." in path or "%" in path:
        # Going up a folder, it opens another page than it seems to.
        if _goes_up(path):
            return "", True
        path = _decoded(path)
    path = path.rstrip("/")
    if google and path.startswith("/amp/"):
        site = parsed.path.lstrip("/").partition("/")[2] + ("?" + parsed.query if parsed.query else "")
        scheme = "https://" if site.startswith("s/") else "http://"
        name, slash, page = site.removeprefix("s/").partition("/")
        site = unquote(name) + slash + page
        return _web_address(scheme + site if _BARE_SITE.match(site) else site) or "", False
    if path not in pages:
        return "", False
    if len(url) > _LONGEST_LINK:
        return "", True
    try:
        given = _values(parsed.query, names, 200)
    except ValueError:
        return "", True
    values = [value.strip() for name in names for value in given.get(name, [])]
    if pages == ("/ck/a",):     # Bing's
        values = [_from_bing(value) for value in values]
    links = []
    for value in values:
        link = _web_address(value)
        # Without the https they work too.
        links.append(link if link is not None else f"https://{value}" if _BARE_SITE.match(value) else None)
    # We can't tell which of two values the page follows, so one that we can't read
    # hides the other. In Google's, "q" can also be the words of a search.
    unread = any(link is None and not (google and any(map(str.isalpha, value)) and not _NOT_IN_WORDS.search(value))
                 for link, value in zip(links, values))
    links = [link for link in links if link is not None]
    sites = {(_safe_urlparse(link).hostname or "").removeprefix("www.") for link in links}
    return (links[0], False) if len(sites) == 1 and not unread else ("", any(links))


def _goes_up(path: str) -> bool:
    return any(part.lower().replace("%2e", ".") == ".." for part in re.split(r"[/\\]", path))


# Click counters of mailing services that say in the link itself where they go:
# Amazon's and Postmark's as part of the path, Mailchimp's in a "p" of JSON.
# Mailjet's has it in base64 at the end, next to a number of its own, and we don't
# know which of the two it follows. So it only counts as a reason not to open one.
_IN_PATH = re.compile(r"https?://(?:[a-z0-9.-]{1,200}\.awstrack\.me/L0|(?:click|track)\.pstmrk\.it/[23]s)/([^/?#]{1,8000})/", re.I)
_IN_BASE64 = re.compile(r"https?://[a-z0-9-]{1,63}\.mjt\.lu/lnk/(?:[\w-]{1,200}/){2,5}(aHR0c[\w-]{1,8000}={0,2})(?:$|[?#])", re.I)
_IN_JSON = re.compile(r"https?://mandrillapp\.com/track/click/\d{1,20}/", re.I)
_OPEN_COUNTERS = ("awstrack.me", "pstmrk.it", "mjt.lu", "mandrillapp.com")


def _counted(url: str, parsed, unsure: bool) -> str:
    """The link a click counter passes on to, if it says so, or ""."""
    if not (parsed.hostname or "").endswith(_OPEN_COUNTERS) or _goes_up(parsed.path):
        return ""
    place = ""
    if found := _IN_PATH.match(url):
        place = _as_a_link(unquote(found[1]))
        place = place if _START.match(place) else "https://" + place
    elif found := unsure and _IN_BASE64.match(url):
        place = _plain_text(found[1])
    elif _IN_JSON.match(url):
        try:
            [code] = parse_qs(parsed.query, max_num_fields=50)["p"]
            place = json.loads(json.loads(_plain_text(code))["p"])["url"]
        except (ValueError, KeyError, TypeError, RecursionError):
            return ""
    return isinstance(place, str) and _web_address(place) or ""


class Way(NamedTuple):
    """Where a link goes, as far as the link itself says."""
    end: str                    # the last address we can read
    steps: tuple[str, ...]      # every address on the way, the link itself first
    hidden: bool                # a forwarder nobody can read stands at the end
    copy: bool                  # it goes through a Google copy of a page

    @property
    def odd(self) -> bool:
        """Whether an address on the way names no site as it is written, and only a
        browser makes something of it. No ordinary link does that, wherever it leads."""
        return not all(map(_has_a_site, self.steps))


def follow(url: str, counters: bool = False, unsure: bool = False) -> Way:
    """Read a link the way a browser would open it, without opening anything:
    through Outlook's wrapper, the forwarding pages of big companies and, with
    `counters`, the click counters of mailing services. `unsure` also reads a
    counter that may go somewhere else: never use that to clear a link.

    Only for judging a link. What is opened, looked up and shown stays the link
    that was sent. The steps are as they were written, the end as it is opened."""
    steps, copy = [url], False
    while True:
        url = as_opened(url)
        parsed = _safe_urlparse(url)
        after, hidden = _inside_safe_link(url, parsed), False
        if not after:
            after, hidden = _forwarded(url, parsed)
            copy = copy or bool(after) and unquote(parsed.path[:20]).startswith("/amp/")
        if not after and counters:
            after = _counted(url, parsed, unsure)
        if not after or len(steps) > 5:
            return Way(url, tuple(steps), hidden or bool(after), copy)
        steps.append(url := after)


def _inside_safe_link(url: str, parsed, last: bool = True) -> str:
    """The one real web link inside Microsoft's wrapper, or "". If it isn't the `last`
    one, and may be a wrapper too, what follows the ? in it stays as it is."""
    if not (parsed.hostname or "").endswith(SAFE_LINKS) or parsed.username is not None:
        return ""
    try:
        inside = _values(parsed.query, ("url",), 20).get("url", [])
    except ValueError:
        return ""
    if len(inside) != 1:
        return ""
    link = _as_a_link(_in_one_line(inside[0]))
    start = _WEB.match(link)
    if not start:
        return ""
    where, mark, more = (link, "", "") if last else link.partition("?")
    link = _taken_out(start[0], where[start.end():], url) + mark + more
    real = _safe_urlparse(link)
    return link if real.scheme in ("http", "https") and real.hostname else ""


def unwrap_safe_link(url: str, note: bool = False) -> str:
    """The real address inside a Microsoft Safe Links address.

    Outlook rewrites links to https://<place>.safelinks.protection.outlook.com/
    ?url=<real link>&data=<who it was sent to>. Judged as it stands, every
    wrapped link looks like Microsoft's own. Anything that isn't plainly one
    real web link inside Microsoft's wrapper is returned unchanged. With `note`, one
    from an oddly written wrapper starts so that in_an_odd_wrapper knows it."""
    odd, wrapper = False, ""
    for _ in range(5):    # a forwarded message can be wrapped more than once
        inside = "safelinks" in url.lower() and _inside_safe_link(url, _safe_urlparse(url), last=False)
        if not inside:
            break
        odd = odd or not (_AS_IT_IS.fullmatch(url) or _has_a_site(url))
        url, wrapper = inside, url
    if wrapper and "?" in url:
        where, mark, more = url.partition("?")
        url = _taken_out(where, mark + more, wrapper)
    if odd and (note or _has_a_site(url)):      # still an odd link (see Way), also without its wrapper
        start = _WEB.match(url)
        url = start[1] + (":\\\\\\" if note else ":\\\\") + url[start.end():]
    return url


def in_an_odd_wrapper(url: str) -> bool:
    """Whether a link stands in another one that is written oddly."""
    if re.match(r"https?:\\{3}(?!\\)", url, re.I):
        return True
    return not _has_a_site(url) and len(follow(url).steps) > 1


def unwrap_safe_links(text: str, note: bool = False) -> str:
    """The same for every wrapped link in a text, with or without its https, so
    the checks that read the words see where the links really go."""
    def real(match: re.Match) -> str:
        whole = match.group()
        link = whole.rstrip(".,;")
        wrapped = refang(link)
        if not _WEB.match(wrapped):
            wrapped = "https://" + wrapped
        found = unwrap_safe_link(wrapped, note)
        # Where it wouldn't be seen as a link, the wrapped one says more.
        return whole if found == wrapped or not URL_RE.match(found) else found + whole[len(link):]
    return _LINK_OR_WRAPPED_RE.sub(real, text)


def _domain(url: str) -> str:
    return _registered_domain((_safe_urlparse(url).hostname or "").lower())


def _other_site(domain: str, text: str, counters: bool = False) -> str:
    """The website a link's text names, if the link goes to another one than `domain`."""
    named = URL_RE.search(text)
    shown = named and _domain(follow(refang(named.group()), counters).end)
    return shown if shown and shown != domain else ""


def _find(text: str) -> list[str]:
    return [refang(match.rstrip(".,;")) for match in URL_RE.findall(unwrap_safe_links(text, note=True))]


_ONE_WORD = re.compile(r"(?:[\w-]*@)?(?:[a-z_-][\w-]*)?", re.I | re.A)
# Names and numbers that only work inside a network, at home or at work.
_AT_WORK = frozenset("local internal lan arpa home corp localdomain".split())
_INSIDE = re.compile(
    r"(?:10|127|192\.168|169\.254|172\.(?:1[6-9]|2[0-9]|3[01]))\.[0-9.]+|"
    r"[0:]+:0*1|(?:f[cd][0-9a-f]|fe[89ab])[0-9a-f]:[0-9a-f:.]+(?:%.*)?", re.I)


def _without_share_port(name: str) -> str:
    """The name of a shared folder without what Windows writes after it when it is
    reached over the web: files@SSL@8080 is files."""
    parts = name.split("@")
    while len(parts) > 1 and re.fullmatch(r"ssl|\d{1,5}", parts[-1], re.I | re.A):
        parts.pop()
    return "@".join(parts)


def _only_inside(site: str) -> bool:
    site = site.rstrip(".")
    ending = site.rpartition(".")[2]
    return bool(site.endswith(".home.arpa") if ending == "arpa" else ending in _AT_WORK or _INSIDE.fullmatch(site))


def _in_a_tag(href: str) -> str:
    """The web link a tag holds, or ""."""
    href = _in_one_line(href)
    if _SLASHES.match(href):    # webmail is on https, so that is what opens
        name = _without_share_port(re.match(r"[/\\]*([^/\\?#]*)", href)[1])
        # With no dot in it, it is a folder on a network at work: \\files\sales.
        if _ONE_WORD.fullmatch(name):
            return ""
        href = "https:" + href
        ending = name.rstrip(".").rpartition(".")[2].lower()
        if "." not in name or not ending.isalpha() or ending in _AT_WORK:
            if name.startswith("["):    # a number, which is read as it stands
                site = name[1:].partition("]")[0] if _has_a_site("https://" + name) else ""
            else:
                site = _safe_urlparse("https://" + name).hostname
            if not site or "." not in name + site and ":" not in site or "@" not in name and _only_inside(site):
                return ""
    return unwrap_safe_link(refang(href), note=True) if href.lower().startswith(("http", "hxxp")) else ""


# A message can hold tens of thousands of links, and only this many get read with
# care: links to click, of which a scan judges fewer than that, and all the others.
_WITH_CARE = (4000, 1000)


def _start_and_end(values: list[str], most: int) -> list[str]:
    """All of them or, of more than `most`, the first and the last: a scam is there."""
    return values if len(values) <= most else values[:most - most // 4] + values[-(most // 4):]


def _cut_short(link: str, seen: list[str]) -> bool:
    """Whether _find, which saw these, stopped halfway the name of the site a tag's link leads to."""
    if link == seen[0]:
        return False
    site = _safe_urlparse(link).hostname if link else ""
    return bool(site) and site != _safe_urlparse(seen[0]).hostname


def collect_urls(body_text: str, *pages: str) -> tuple[dict[str, list[str]], set[str]]:
    """Every web address in the text and the HTML parts with the words shown on
    its links ("" where it stands by itself), and the addresses that are only
    ever the picture on a page, so nobody can click them."""
    found: dict[str, dict[str, None]] = {}
    for url in _find(body_text or ""):
        found.setdefault(url, {})[""] = None
    clickable = set(found)
    pictures: set[str] = set()
    read = []
    for page in pages:
        page = short_codes(page)
        hp = _HrefParser()
        try:
            hp.feed(page)
        except Exception:
            pass
        hp.leave_link()
        read.append((page, hp))
    in_a_tag = cache(_in_a_tag)     # the same link is asked about more than once
    odd = [value for value in dict.fromkeys(value for _, hp in read for value in hp.addresses)
           if not URL_RE.fullmatch(value) and _WEB.match(_in_one_line(value))]
    leads = {value for _, hp in read for value in hp.unclosed}
    odd = [value for most, clicked in zip(_WITH_CARE, (True, False))
           for value in _start_and_end([value for value in odd if (value in leads) == clicked], most)]
    cut = {value: (in_a_tag(value), seen) for value in odd if (seen := _find(value)) and _cut_short(in_a_tag(value), seen)}
    for page, hp in read:
        for href, text in hp.links:
            if url := in_a_tag(href):
                clickable.add(url)
                found.setdefault(url, {})[text] = None
        shown = Counter()
        for src, times in Counter(hp.pictures).items():
            shown[cut[src][0] if src in cut else next(iter(_find(src)), "")] += times
        # A browser reads "www&#46;site.com" as www.site.com, so read it that way too.
        written = Counter(_find(html.unescape(_NAMESPACE_RE.sub(" ", page))))
        for value, times in Counter(hp.addresses).items():
            if value in cut:
                whole, seen = cut[value]
                for url in seen:
                    written[url] -= times
                written[whole] += times
        written.update(filter(None, map(in_a_tag, hp.short)))
        for url, times in written.items():
            if times <= 0:
                continue
            found.setdefault(url, {"": None})
            # Written anywhere else on the page, it may be a link after all.
            (pictures if times <= shown[url] else clickable).add(url)
    return ({url: list(texts) for url, texts in found.items() if not _is_infra(url)},
            pictures - clickable)


def extract_urls(body_text: str, *pages: str) -> list[tuple[str, str]]:
    """Return deduped (url, anchor_text) pairs from the text and the HTML parts.

    DOCTYPE/xmlns/font-CDN boilerplate (w3.org etc.) is dropped. It appears
    in virtually every HTML email and carries no signal.
    """
    pairs = []
    for url, texts in collect_urls(body_text, *pages)[0].items():
        # Of several texts on the same link, keep the one that lies.
        real = _domain(follow(url).end)
        lies = next((text for text in texts if _other_site(real, text)), None)
        pairs.append((url, lies or next(filter(None, reversed(texts)), "")))
    return pairs


def analyze_url(url: str, anchor_text: str = "", way: Way | None = None) -> UrlInfo:
    """Judge a link by the site it ends at, as far as the link says. The address
    itself stays the one a browser would load for the link that was sent: opening
    another one could answer an invitation or leave a mailing list. An odd one (see
    Way) stays as it was written, so nothing takes it for a link that can be opened."""
    way = way or follow(url)
    opened, sent, url, written = as_opened(url), url, way.end, way.steps[-1]
    if _has_a_site(sent):
        sent = opened
    flags: list[str] = [GOOGLE_COPY] if way.copy else []
    parsed = _safe_urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")      # "site.top." opens site.top
    domain = _registered_domain(host)

    if not host:
        return UrlInfo(url=sent, domain="", defanged=_in_one_piece(opened), flags=[UNPARSEABLE])

    if way.odd:
        flags.append(UNPARSEABLE)

    # IP-literal target
    if _NUMBER_HOST.fullmatch(host):
        flags.append(IP_ADDRESS)

    # Punycode / IDN
    if host.startswith("xn--") or ".xn--" in host:
        flags.append("punycode (internationalized) hostname, possible homoglyph attack")

    # Credentials-in-URL trick (https://paypal.com@evil.com/)
    if any("@" in link.split("://", 1)[-1].split("/", 1)[0] for link in (url, written)):
        flags.append(USERINFO)

    if way.hidden:
        flags.append(HIDES_TARGET)
    if host in _ANYONES_PAGES:
        flags.append(ANYONES_PAGE)

    # Suspicious TLD
    tld = host.rsplit(".", 1)[-1]
    # app.link opens a phone app and many shops use it. Amazon's own people sign in at amazon.work.
    if tld in SUSPICIOUS_TLDS and domain != "app.link" and domain not in REAL_SITES:
        flags.append(f"high-abuse TLD .{tld}")

    # Shortener
    if domain in SHORTENERS:
        flags.append("URL shortener, final destination hidden")

    # Excessive subdomain nesting. A company's own site has them too: every Teams
    # invitation holds a link to api.scheduler.teams.microsoft.com.
    if host.count(".") >= 4 and not is_legit_brand_domain(host):
        flags.append(NESTED)

    # Plain HTTP. A logo or a font isn't somewhere the message sends you.
    if parsed.scheme == "http" and "." in host and not _PICTURE_RE.search(parsed.path):
        flags.append(PLAIN_HTTP)

    if _FANCY_RE.search(_with_slashes(written)) or _MIXED_NAME.search(host):
        flags.append("address disguised with look-alike characters")

    # Brand impersonation: brand string appears in the domain (possibly
    # homoglyphed) but the registered domain isn't the brand's real one.
    match_result = None if domain in REAL_SITES else match_brand(domain)
    if match_result:
        brand, legit, substituted = match_result
        note = f'impersonates "{brand}" ({legit} is the real domain)'
        if substituted:
            note += ", uses character substitution"
        flags.append(note)
    elif start := _copied_start(host, domain):
        flags.append(f"impersonates {start}: the address goes on after it, and the site is really {domain}")
    elif _poses_as_government(domain):
        flags.append("impersonates a government site, whose own address ends in .gov, .gov.uk, .gov.au, .govt.nz or .ca")

    if shown := _other_site(domain, anchor_text):
        flags.append(f"link text shows {shown} but points to {domain}")

    host = (_safe_urlparse(opened).hostname or "").lower()
    return UrlInfo(url=sent, domain=domain, defanged=_in_one_piece(_defang(opened, host)), flags=flags, goes_to=url if url != sent else "")


_SHARED_SITES = frozenset(_registered_domain(host) for host in SHARED_HOSTS)


def is_shared_site(host: str) -> bool:
    """True for a website where anyone can put a page or a short link, so one
    page there says nothing about another."""
    return _registered_domain(host) in _SHARED_SITES

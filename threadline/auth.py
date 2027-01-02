"""Header-level findings: SPF/DKIM/DMARC, spoofing signals, reply-to games."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Iterable
from functools import lru_cache

from .content import _patterns
from .copied_page import display_name, named_brand
from .models import BAD, INFO, OK, WARN, Finding
from .parser import ParsedEmail
from .urlscan import (
    BRANDS, NAME_ONLY, REAL_SITES, _deglyph, _levenshtein, _registered_domain, is_legit_brand_domain, is_shared_site,
    match_brand,
)

FREEMAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "hotmail.ca",
    "live.com", "live.ca", "yahoo.com", "yahoo.ca", "aol.com", "proton.me",
    "protonmail.com", "icloud.com", "mail.com", "gmx.com",
}

# Names that are also ordinary words, surnames or part of other names: Craig,
# Interactive Brokers, Scotiabank Arena. They only count when the rest of the
# sender's name is office words, so "RBC Alerts" does and "RBC Canadian Open"
# doesn't. First the wording only that organisation would use, then wording it
# shares with other people, which needs a money word as well.
_NAMES: dict[str, tuple[str, str]] = {
    "rbc": ("rbc royal bank|royal bank of canada|banque royale du canada|rbc banque royale|rbc", ""),
    "td": ("td canada trust|canada trust|td bank", "td"),
    "scotiabank": ("scotia ?bank|banque scotia", ""),
    "bmo": ("bmo bank of montreal|bmo banque de montreal|bank of montreal|banque de montreal|bmo", ""),
    "cibc": ("cibc", ""),
    "nationalbank": ("national bank of canada|national bank canada|banque nationale du canada|"
                     "banque nationale", ""),
    "desjardins": ("mouvement desjardins|caisses? desjardins|accesd desjardins|desjardins accesd",
                   "desjardins"),
    "tangerine": ("tangerine bank|banque tangerine", "tangerine"),
    "simplii": ("simplii", ""),
    "interac": ("interac", ""),
    "cra": ("canada revenue agency|agence du revenu du canada|cra arc|arc cra", "cra"),
    "canadapost": ("canada ?post|postes ?canada", ""),
    "407etr": ("407 ?etr", ""),
    "ups": ("ups", ""),
    "outlook": ("^outlook", ""),
    "apple": ("apple (?:id|inc|pay|store|support|music|billing)", "apple"),
    "chase": ("jp ?morgan chase|chase bank|chase online", "chase"),
    # Ordinary words: The Ledger is a newspaper, STEAM a school subject.
    "ledger": ("ledger (?:live|wallet|nano|support|security|team|sas)|ledger com", "ledger"),
    "exodus": ("exodus (?:wallet|support|security|team|movement)|exodus (?:com|io)", "exodus"),
    "kraken": ("kraken (?:support|security|team|exchange|pro|wallet)|kraken com", "kraken"),
    "leap": ("leap wallet", ""),
    "trustwallet": ("trust ?wallet(?: app)?", ""),
    "cryptocom": ("crypto com(?: app| exchange| onchain| defi wallet)?", ""),
    "steam": ("steam (?:support|community|store|team|wallet|guard|account)|steampowered|"
              "steamcommunity|steam powered", "steam"),
    "zoom": ("zoom (?:video communications|video|meetings?|support|team|billing|workplace|phone|us)|"
             "zoom com", "zoom"),
    # Fidelity Bank and Fidelity National Title are other companies.
    "fidelity": ("fidelity investments|fidelity international|fidelity net ?benefits|netbenefits|"
                 "fidelity com", ""),
    # Not Intuitive Surgical.
    "intuit": ("intuit(?: turbotax| quickbooks| mint| credit karma)?", ""),
    # A person's name can be their iCloud address.
    "icloud": ("(?:apple )?(?:icloud|lcloud|lcioud|icioud)(?: storage| drive| mail| plus)?", ""),
    # Not Adebayo.
    "ebay": ("ebay(?: inc| uk| ca| de)?", ""),
    # Not Campus Psychology.
    "usps": ("usps|united states postal service|u ?s postal service", ""),
    # GLS Bank (gls.de) is a German bank, not the parcel company.
    "gls": ("gls(?! bank)", ""),
    # Surnames.
    "mcafee": ("mcafee (?:total protection|livesafe|antivirus|security|support|team|subscription|"
               "renewal)", "mcafee"),
    "norton": ("norton (?:360|lifelock|antivirus|security|support|team|subscription|renewal)|"
               "nortonlifelock|lifelock", "norton"),
    "socialsecurity": ("(?:u ?s |united states )?social security(?: administration)?|ssa gov", ""),
    # An office name of one or two words before the suffix: impots.gouv.fr,
    # Receita Federal gov.br. Not a person's address on it, such as
    # maria.souza@saude.gov.br, and no open-ended repeat for long names to choke.
    "govbr": ("(?:[a-z0-9]+ ){0,2}gov br", ""),
    "gouvfr": ("(?:[a-z0-9]+ ){0,2}gouv fr", ""),
    # Brands that sit inside longer words: Easy Banking, Menu Bank, a
    # QuickBooks consultant. Only the name itself counts.
    "easybank": ("easybank|easy bank", ""),
    "nubank": ("nubank|nu bank", ""),
    "quickbooks": ("(?:intuit )?quick ?books(?: online)?", ""),
    "turbotax": ("(?:intuit )?turbo ?tax", ""),
    # Only when Spotify is the sender: "Ticketmaster x Spotify" is a partner.
    "spotify": ("^spotify\\b.*", ""),
    "1password": ("1 ?password|agilebits", ""),
    "wetransfer": ("we ?transfer(?: files?)?", ""),
    "sharepoint": ("(?:e ?sign(?:ature)? )?(?:via )?share ?point(?: online)?", ""),
    # Not Capital One Shopping, which has its own address.
    "capitalone": ("capital ?one(?: bank)?", ""),
    # A surname.
    "schwab": ("charles schwab(?: co| corporation| bank)?", "schwab"),
    # Plenty of other companies are called Vanguard.
    "vanguard": ("vanguard (?:group|investments?|brokerage)", "vanguard"),
    # Keeper Security, the password manager.
    "keeper": ("keeper security|keeper password manager|keepersecurity", ""),
}
_MONEY_WORDS = set(
    "account accounts alert alerts alerte alertes bank banking banque bancaire billing card carte "
    "compte credit fraud fraude impot invoice locked login payment paiement receipt refund "
    "remboursement revenue secure securite security suspended tax verification verify".split())
_OFFICE_WORDS = _MONEY_WORDS | set(
    "a action admin agence agency and app assistance au avis bureau by ca canada canadian care center "
    "centre client clients com confirmation contact corp customer customers de debit delivery "
    "department dept des desk digital direct do du e en equipe express financial financiere for "
    "from group groupe help helpdesk important inc info information la le les ligne livraison llc "
    "ltd mail message messages mobile my no noreply not notice notification notifications notify "
    "of official online order orders our package parcel payments personal prevention reply required "
    "service services shipment shipping store support system team the to tracking transaction "
    "transactions transfer transfers transfert trust update updates urgent virement visa "
    "your".split())

# Wording found in account security alerts.
_ACCOUNT_ALARM = re.compile(
    r"\b(?:(?:new|added|created|removed) pass ?keys?|"
    r"pass ?keys? (?:was |were |has been |have been )?(?:added|created|removed|registered)|"
    r"new (?:device|sign[- ]?in|log[- ]?in|browser|location)|"
    r"(?:sign|log)[- ]?in (?:attempt|alert|activity|request|from)|"
    r"(?:unusual|suspicious|unrecogni[sz]ed|unknown) (?:sign[- ]?in|log[- ]?in|activity|access|device)|"
    r"verify (?:your )?(?:account|identity|email|login|sign[- ]?in)|"
    r"(?:reset|change|update|confirm) (?:your )?password|password (?:reset|expir\w*|change)|"
    r"two[- ]factor|2fa|security code|verification code|recovery (?:code|key)|"
    r"not you\b|was ?n[o']?t you|account (?:locked|suspended|on hold))", re.I)
_REPLY = re.compile(r"^\s*(?:re|fw|fwd|tr|wg|aw)\s*:", re.I)

# Kept as a public name for existing callers (OCR pressure check), but the
# single source of truth is now threadline/patterns/en.json.
URGENCY_PHRASES = tuple(_patterns("en").get("urgency", []))


def _fail(result: str) -> bool:
    return result in ("fail", "softfail", "permerror")


def belongs(domain: str, owners: tuple[str, ...]) -> bool:
    """True if mail from `domain` can only come from the owners of `owners`.
    Anyone can open a gmail.com or outlook.com mailbox, so those never do."""
    return domain not in FREEMAIL and any(
        domain == d or domain.endswith("." + d) for d in owners)


def from_brand(email: ParsedEmail, owners: tuple[str, ...]) -> bool:
    """True if the address is the brand's, or a passed sign-in check proves the
    brand sent it some other way, such as through a mailing service. One of its
    other real sites (dhl.de) counts only with such a proof."""
    sender = email.from_addr.rsplit("@", 1)[-1]
    if any(belongs(d, owners) for d in (sender, *email.proven_domains)):
        return True
    site = _registered_domain(sender.lower())
    return site in REAL_SITES and bool({owner.split(".")[0] for owner in owners} & set(re.split(r"[.-]", site))) \
        and vouched_sender(email)


# Names scammers misspell on purpose, long and odd enough that a word this close
# to one is not another name: Nettlix, Docu_Sign, or NeftIix with two letters swapped.
_MISSPELT = ("netflix", "paypal", "docusign", "coinbase", "wetransfer")
# Real names that close: a company and a first name.
_NOT_MISSPELT = {"paypay", "payal"}
_UNSEEN = re.compile("[\u00ad\u200b-\u200f\u2060-\u2064\ufeff]")


@lru_cache(maxsize=256)
def _seen(name: str) -> str:
    """The name without characters that don't show."""
    return _UNSEEN.sub("", name)


@lru_cache(maxsize=256)
def _misspelt(display: str) -> str:
    """The brand a sender's whole name is a misspelling of, or ""."""
    name = re.sub(r"[^a-z]", "", _seen(display)[:60].lower())
    if name in _NOT_MISSPELT:
        return ""
    name = name.replace("i", "l")
    for brand in _MISSPELT:
        real = brand.replace("i", "l")
        swapped = {real[:n] + real[n + 1] + real[n] + real[n + 2:] for n in range(1, len(real) - 1)}
        if name[:1] == real[0] and (name in swapped or _levenshtein(name, real) <= 1):
            return brand
    return ""


def _squeeze(name: str) -> str:
    return _deglyph(_seen(name).lower()).replace(" ", "").replace("-", "")


def _words(text: str) -> str:
    text = unicodedata.normalize("NFKD", text[:300]).casefold()
    return " ".join(re.findall(r"[a-z0-9]+", re.sub("[\u0300-\u036f]", "", text)))


def _claim_weight(brand: str, display: str, subject: str) -> int:
    """How strongly a sender's name says it is `brand`. 0 if it doesn't."""
    if _misspelt(display) == brand:
        return 25
    display = _seen(display)
    if brand not in _NAMES:
        return 25 if brand in _squeeze(display) else 0
    sure, shared = _NAMES[brand]
    plain = _words(display)
    # The second spelling undoes swaps such as R0yal for Royal.
    for name in (plain, plain.translate(str.maketrans("01357", "olest"))):
        for pattern in filter(None, (sure, shared)):
            rest, found = re.subn(rf"\b(?:{pattern})\b", " ", name)
            words = set(rest.split())
            if not found or not words <= _OFFICE_WORDS:
                continue
            if pattern == sure or words & _MONEY_WORDS:
                return 25
            # The name alone could be a person's. A money word in the subject
            # makes it odd, but not enough for a warning of its own.
            if _MONEY_WORDS & set(_words(subject).split()):
                return 10
    return 0


def _heading(email: ParsedEmail) -> str:
    """The subject and the first line of the body."""
    first = next((line.strip() for line in email.body_seen[:2000].splitlines() if line.strip()), "")
    return f"{email.subject[:200]}\n{first[:150]}"


def _vouched(email: ParsedEmail, domain: str) -> str:
    """Extra reason text for when the sender's mail checks pass."""
    if email.dmarc == "pass" or "pass" in (email.spf, email.dkim):
        return (f" Its mail checks (SPF, DKIM, DMARC) pass, but that only proves {domain} "
                "sent it, not who it says it is.")
    return ""


def _alarm(email: ParsedEmail, label: str) -> Finding | None:
    """A security alert about your account, under a name the sender has no right to."""
    found = _ACCOUNT_ALARM.search(_heading(email))
    if not found:
        return None
    return Finding(BAD, "Fake security alert",
                   f'It is an alert about your account (it says "{found.group(0).strip()}"), but '
                   f"{label} did not send it. Open the {label} site or app yourself instead of "
                   "using the links in this email.",
                   weight=20, category="content")


def _subject_claim(email: ParsedEmail, from_domain: str) -> list[Finding]:
    """An account alert whose subject or first line names a company that did not
    send it."""
    if email.forwarded or _REPLY.match(email.subject):
        return []
    if not set(_words(email.from_display).split()) <= _OFFICE_WORDS:
        return []
    heading = _heading(email)
    if not _ACCOUNT_ALARM.search(heading):
        return []
    brand = named_brand(heading)
    owners = (BRANDS | NAME_ONLY).get(brand)
    if not owners or from_brand(email, owners):
        return []
    label = display_name(brand)
    return [Finding(WARN, "Says it is about a company that didn't send it",
                    f"The subject is about your {label} account, but the email came from "
                    f"{from_domain}, which is not a {label} address." + _vouched(email, from_domain),
                    weight=10, category="domain")]


def _same_owner(one: str, other: str) -> bool:
    """True for two addresses of one site, such as news.shop.com and shop.com.
    DMARC compares them the same way. Not on hosts where anyone gets a name."""
    one, other = one.lower(), other.lower()
    site = _registered_domain(one)
    if one == other or site != _registered_domain(other) or is_shared_site(one):
        return one == other
    # Something as short as or.jp or on.ca may be an ending many people share.
    return len(site) > 6 or site in (one, other)


def _owned_by(domains: Iterable[str]) -> Callable[[str], bool]:
    """Tells for any address whether _same_owner holds with one of these domains. Each site is
    worked out once, not again for every pair, so a long list of either stays quick."""
    names = {domain.lower() for domain in domains}
    sites: dict[str, set[str]] = {}
    for name in names:
        sites.setdefault(_registered_domain(name), set()).add(name)

    def owned(one: str) -> bool:
        if not names:
            return False
        one = one.lower()
        if one in names:
            return True
        site = _registered_domain(one)
        if site not in sites or is_shared_site(one):
            return False
        return len(site) > 6 or site == one or site in sites[site]
    return owned


_GROUP_HEADER = re.compile(rb"^(list-post|list-id|mailing-list|x-mailing-list|x-beenthere|precedence|to|cc)[ \t]*:([^\n]*(?:\n[ \t][^\n]*)*)",
                           re.I | re.M)
_ADDRESS = re.compile(r"[\w.+=-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,6}")
_LIST_ID = re.compile(r"<([\w+=-]{1,64})\.((?:[\w-]{1,63}\.){1,6}[a-z]{2,24})>")


def _group_sites(email: ParsedEmail) -> set[str]:
    """The sites of the discussion group a message was sent to, such as a club's
    mailing list. The group passes messages on, so it is normal that replies and
    bounces go there and not to the person who wrote it. Anyone can write a group's
    name on an email, so once the mailbox has checked the sender, only a group
    that passed counts."""
    head = email.raw[:200_000].replace(b"\r\n", b"\n").split(b"\n\n", 1)[0]
    sent_to: set[str] = set()
    group: set[str] = set()
    for name, value in _GROUP_HEADER.findall(head):
        said = value[:5000].decode("utf-8", "replace").lower()
        if name.lower() in (b"to", b"cc"):
            sent_to.update(_ADDRESS.findall(said))
        elif name.lower() == b"precedence":
            group.update([email.reply_to.lower()] if "@" in email.reply_to and re.search(r"\b(?:list|bulk)\b", said) else [])
        else:
            # A group called <garden.club.example> gets its mail at garden@club.example.
            group.update(_ADDRESS.findall(said), (f"{a}@{b}" for a, b in _LIST_ID.findall(said)))
    if not group & sent_to:
        return set()
    # No group lives at a free mailbox or a site where anyone gets an address: there the
    # group's name on an email says nothing about who reads the replies.
    sites = {site for address in group if not _anyones(site := address.rsplit("@", 1)[-1])}
    if email.proven_domains or {email.spf, email.dkim, email.dmarc} != {"unknown"}:
        proven = _owned_by(email.proven_domains)
        own = _checked_by_group(email, sent_to - group)
        sites = {site for site in sites if proven(site) or own and _registered_domain(site) == own}
    return sites


def _checked_by_group(email: ParsedEmail, others: set[str]) -> str:
    """The site of the group's own server, when that is the one that checked the email: a
    group that keeps what it passes on checks the person who wrote, not itself. Then the
    group takes the bounces too, and nobody else the email went to gets mail there, or
    the server that checked it is theirs."""
    site = _registered_domain(email.checked_by.lower()) if "." in email.checked_by else ""
    bounces = _registered_domain(email.return_path.rsplit("@", 1)[-1].lower()) if "@" in email.return_path else ""
    if not site or bounces != site or _fail(email.spf):
        return ""
    if any(_registered_domain(address.rsplit("@", 1)[-1]) == site for address in (*others, email.delivered_to) if address):
        return ""
    return site


def _anyones(domain: str) -> bool:
    """True for a free mailbox or a site where anyone can get an address."""
    return domain.lower() in FREEMAIL or _registered_domain(domain.lower()) in FREEMAIL or is_shared_site(domain)


def group_mail(email: ParsedEmail) -> bool:
    """True for a message to a discussion group."""
    return bool(_group_sites(email))


def vouched_sender(email: ParsedEmail) -> bool:
    """True if a passed sign-in check proves the address in "From" is the one that sent it.
    Says nothing about who owns that address, and never true for a free mailbox. Only what the
    mailbox wrote itself counts: the sender can add a "dmarc=pass" of their own further down."""
    domain = email.from_addr.rsplit("@", 1)[-1].lower()
    if not domain or domain in FREEMAIL or email.dmarc == "fail":
        return False
    return _owned_by(email.proven_domains)(domain)


# Companies that send newsletters for others and first make a customer show that the
# address in "From" is theirs. The last two run the official shops of sports leagues.
_MAILERS = frozenset((
    "mcsv.net", "mcdlv.net", "rsgsv.net", "mailchimpapp.net", "mailchimp.com", "mandrillapp.com", "ccsend.com",
    "constantcontact.com", "sendgrid.net", "createsend.com", "createsend1.com", "cmail19.com", "cmail20.com", "acems1.com",
    "acemsa1.com", "acemsb1.com", "acemsc1.com", "hubspot.com", "hubspotemail.net", "klaviyomail.com", "brevosend.com",
    "sendinblue.com", "mlsend.com", "mlsend2.com", "getresponse.com", "getresponse-mail.com", "aweber.com", "amazonses.com",
    "mtasv.net", "sparkpostmail.com", "exacttarget.com", "exct.net", "salesforce.com", "mktomail.com", "responsys.net",
    "e2ma.net", "icontact.com", "icpbounce.com", "zcsend.net", "bmsend.com", "bmetrack.com", "convertkit-mail.com",
    "convertkit-mail2.com", "squarespace-mail.com", "shopifyemail.com", "listrak.com", "fanatics.com", "fanaticsretailgroup.com"))
_BULK_HEADER = re.compile(rb"^list-unsubscribe(-post)?[ \t]*:([^\n]*(?:\n[ \t][^\n]*)*)", re.I | re.M)
_WEB_ADDRESS = re.compile(rb"<https://[a-z0-9_-]+(?:\.[a-z0-9_-]+)+(?::\d+)?(?:[/?#][^<>]*)?>")
# The owner of the address asks mailboxes to turn away mail that fails the check.
_STRICT = re.compile(r"\b(?:p|action)\s*=\s*o?(?:reject|quarantine)\b", re.I)


def _unsubscribe_headers(email: ParsedEmail) -> dict[bytes, bytes]:
    head = email.raw[:200_000].replace(b"\r\n", b"\n").split(b"\n\n", 1)[0]
    return {name.lower(): value.lower() for name, value in _BULK_HEADER.findall(head)}


def _unsubscribe_button(email: ParsedEmail) -> bool:
    """True if mail programs can show their own unsubscribe button for it."""
    said = {name: b"".join(value.split()) for name, value in _unsubscribe_headers(email).items()}
    return bool(_WEB_ADDRESS.search(said.get(b"", b""))) and said.get(b"-post") == b"list-unsubscribe=one-click"


def through_mailing_service(email: ParsedEmail) -> bool:
    """True for a newsletter sent by a company that does this for others: it proves its own name
    and adds the one-click unsubscribe button. This only explains odd sign-in results. It never
    holds for an address that is somebody's to protect: a free mailbox, a company scammers often
    pose as, your own company, or a sender who asks for strict checks."""
    domain = email.from_addr.rsplit("@", 1)[-1].lower()
    if not domain or domain in FREEMAIL or is_legit_brand_domain(domain):
        return False
    if not any(_registered_domain(proven) in _MAILERS for proven in email.proven_domains):
        return False
    if _same_owner(domain, email.to_addr.rsplit("@", 1)[-1]) or email.dmarc != "pass" and _STRICT.search(email.dmarc_detail):
        return False
    return _unsubscribe_button(email)


# The most that sign-in and reply address signs add to such a mailing. With a little shouting
# and an old http link it stays below a warning, so the email itself has to give a reason.
_MAILING_AT_MOST = 10


def _ease_mailing(findings: list[Finding]) -> None:
    """A shop or a club that pays a company to send its newsletter often never sets up its own
    sign-in records, and lets that company take the replies. That gives two or three small signs
    of one and the same fact, so together they count once."""
    left = _MAILING_AT_MOST
    for finding in findings:
        if finding.category == "auth":
            if finding.weight and not left:
                finding.severity = INFO
            finding.weight = min(finding.weight, left)
            left -= finding.weight


def _claimed_brand(email: ParsedEmail) -> tuple[str, int]:
    """The company the sender's name claims without being it, and how sure that is."""
    for brand, owners in (BRANDS | NAME_ONLY).items():
        weight = _claim_weight(brand, email.from_display, email.subject)
        if weight and not from_brand(email, owners):
            return brand, weight
    return "", 0


def borrowed_name(email: ParsedEmail, from_domain: str) -> Finding | None:
    """The sender's name claims a company that did not send it."""
    brand, weight = _claimed_brand(email)
    if not brand or not from_domain:
        return None
    return Finding(
        BAD if weight == 25 else WARN, "Sender name doesn't match the address",
        f'The sender is called "{email.from_display}", but the email came from '
        f"{from_domain}, not {(BRANDS | NAME_ONLY)[brand][0]}." + _vouched(email, from_domain),
        weight=weight, category="domain")


def auth_findings(email: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []

    # --- SPF / DKIM / DMARC -------------------------------------------------
    failed = [m.upper() for m, r in
              (("spf", email.spf), ("dkim", email.dkim), ("dmarc", email.dmarc))
              if _fail(r)]
    passed = [m.upper() for m, r in
              (("spf", email.spf), ("dkim", email.dkim), ("dmarc", email.dmarc))
              if r == "pass"]

    vouched = vouched_sender(email)
    forwarded = email.forwarded or email.auth_earlier_pass
    if failed and vouched and email.dmarc == "pass":
        # DMARC needs only one of the other two, so the address is proven all the same.
        findings.append(Finding(INFO, "One sign-in check failed, but the sender is proven",
                                f"{' and '.join(failed)} failed, but DMARC passed. That happens "
                                "when an email is passed on or changed a little on its way.",
                                category="auth"))
    elif failed and forwarded:
        why = ("an earlier hop recorded SPF and DKIM passing for the same domain"
               if email.auth_earlier_pass else
               "the message carries Resent-/Forwarded headers")
        findings.append(Finding(INFO, "Authentication failed after forwarding",
                                f"{' and '.join(failed)} fail at the final hop, but "
                                f"{why}. This pattern matches a forwarded email, "
                                "not sender spoofing. Judge the links and content "
                                "on their own merits.", weight=5, category="auth"))
    elif len(failed) == 3:
        detail = "SPF, DKIM, and DMARC all fail."
        if email.sender_ip:
            detail += f" Sending IP {email.sender_ip} is not authorized for this domain."
        findings.append(Finding(BAD, "Sender authentication failed", detail,
                                weight=35, category="auth"))
    elif failed:
        findings.append(Finding(WARN, "Partial authentication failure",
                                f"{' and '.join(failed)} failed"
                                + (f"; {', '.join(passed)} passed." if passed else "."),
                                weight=15, category="auth"))
    elif len(passed) == 3:
        findings.append(Finding(OK, "Sender authentication passed",
                                "SPF, DKIM, and DMARC all pass.", category="auth"))
    else:
        findings.append(Finding(INFO, "Authentication results incomplete",
                                "One or more of SPF/DKIM/DMARC was not evaluated "
                                "in the headers provided.", category="auth"))

    from_domain = email.from_addr.split("@")[-1] if "@" in email.from_addr else ""
    reply_domain = email.reply_to.split("@")[-1] if "@" in email.reply_to else ""

    # --- Reply-To / Return-Path mismatch -----------------------------------
    # Constant Contact sends a small group's newsletter from an address that
    # spells out the group's own: jo-club.example@shared1.ccsend.com.
    lent = from_domain.lower().endswith(".ccsend.com") and email.from_addr.lower().split("@")[0].endswith(
        "-" + reply_domain.lower())
    # Others name the address after it: news@hillchoir.mailer.example.
    # Or the same person writes from two addresses: annalopez@news.example and annalopez@home.example.
    person = email.from_addr.lower().split("@")[0]
    lent = lent or len(person) > 5 and person == email.reply_to.lower().split("@")[0] and reply_domain not in FREEMAIL \
        and not set(re.findall(r"[a-z]+", person)) & _OFFICE_WORDS
    lent = lent or len(label := _registered_domain(reply_domain.lower()).split(".")[0]) > 5 and label in \
        from_domain.lower().split(".")[:-2]
    the_group = _owned_by(_group_sites(email) if reply_domain or email.return_path else ())

    if reply_domain and from_domain and not lent and not the_group(reply_domain) and not _same_owner(reply_domain, from_domain):
        if vouched and reply_domain.lower() not in FREEMAIL and b"" in _unsubscribe_headers(email):
            findings.append(Finding(INFO, "Replies go to another company",
                                    f"Replies go to @{reply_domain}, not @{from_domain}. The sender's "
                                    "address is proven and this is a mailing, where another company "
                                    "often takes the replies.", category="auth"))
        else:
            findings.append(Finding(WARN, "Reply-To mismatch",
                                    f"From is @{from_domain} but replies are routed to "
                                    f"@{reply_domain}.", weight=14, category="auth"))
    return_domain = email.return_path.split("@")[-1] if "@" in email.return_path else ""
    if return_domain and from_domain and return_domain != from_domain and not the_group(return_domain) \
            and not _same_owner(return_domain, reply_domain) and not _same_owner(return_domain, from_domain):
        if vouched or email.dmarc == "pass":
            # Every company that sends through a mailing service (Uber,
            # Amazon, banks' newsletters) has a bounce address on that
            # service's domain. A passed check for the From domain already proves
            # that it authorised this message, so the mismatch is normal here
            # and must not add risk. It stays visible as context.
            findings.append(Finding(INFO, "Return-Path on a mailing service",
                                    f"Bounces go to @{return_domain}, not "
                                    f"@{from_domain}. The sender's address is proven, so this is "
                                    "the sender's mailing service, which is normal "
                                    "for marketing and notification email.",
                                    weight=0, category="auth"))
        else:
            findings.append(Finding(WARN, "Return-Path mismatch",
                                    f"Bounce path @{return_domain} does not match the "
                                    f"From domain @{from_domain}.", weight=10, category="auth"))
    if through_mailing_service(email):
        _ease_mailing(findings)

    # --- Display name / sender domain impersonation ------------------------
    if from_domain:
        hit = match_brand(_registered_domain(from_domain))
        if hit and (from_brand(email, BRANDS[hit[0]]) or vouched and _registered_domain(from_domain) in REAL_SITES):
            hit = None
        if hit:
            brand, legit, substituted = hit
            detail = (f'{email.from_addr}: the sender domain imitates '
                      f'"{brand}" but is not {legit}.')
            if substituted:
                detail += ' Uses character substitution (e.g. zero for "o").'
            findings.append(Finding(BAD, "Domain impersonation", detail,
                                    weight=30, category="domain"))
        else:
            if borrowed := borrowed_name(email, from_domain):
                findings.append(borrowed)
                brand, weight = _claimed_brand(email)
                if weight == 25 and (alarm := _alarm(email, display_name(brand))):
                    findings.append(alarm)
            else:
                findings += _subject_claim(email, from_domain)

        if from_domain in FREEMAIL and any(
                w in _squeeze(email.from_display) for w in ("support", "helpdesk", "billing", "security",
                                       "it ", "admin", "service")):
            findings.append(Finding(WARN, "Corporate identity on freemail",
                                    f'Display name "{email.from_display}" claims an '
                                    f"official role but sends from @{from_domain}.",
                                    weight=15, category="domain"))

    # Urgency/pressure and the other content-language signals now live in
    # threadline/content.py (language-aware, config-driven); scanner.scan
    # calls it directly so this module stays header-focused.
    return findings

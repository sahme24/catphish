"""The stories scam texts tell.

Most scam texts are one of a few stories: a parcel that can't be delivered, a
payment you didn't make, a fine, a tax refund, a prize. The words alone prove
nothing, because real couriers and banks write about the same things. A story
that needs you to act, next to a link that isn't on an official site, is the
pattern. That earns a warning on its own, not a "likely scam".
"""

from __future__ import annotations

import re

from .models import WARN, Finding
from .urlscan import BRANDS

# Government sites. A name ending in one of these belongs to that government.
_GOVERNMENT = ("gov", "gov.uk", "gov.au", "govt.nz", "gc.ca", "canada.ca", "ontario.ca",
               "gouv.qc.ca", "quebec.ca", "gov.bc.ca", "alberta.ca", "ottawa.ca",
               "toronto.ca", "montreal.ca", "gouv.fr")

# Companies that really do text people links about parcels, bills and accounts.
_COMPANIES = ("amzn.to", "intelcom.ca", "canpar.com", "evri.com", "dpd.co.uk", "royalmail.com",
              "auspost.com.au", "anpost.com", "rogers.com", "bell.ca", "telus.com", "fido.ca",
              "koodomobile.com", "virginplus.ca", "freedommobile.ca", "desjardins.com",
              "tangerine.ca", "simplii.com", "eqbank.ca", "wealthsimple.com", "chase.com",
              "bankofamerica.com", "wellsfargo.com", "citi.com", "capitalone.com",
              "capitalone.ca", "usbank.com", "discover.com", "verizon.com", "att.com",
              "t-mobile.com", "commbank.com.au", "westpac.com.au", "nab.com.au", "anz.com.au",
              "uber.com", "doordash.com", "shopify.com", "shop.app", "stripe.com", "paypal.me")

def _any(*parts: str) -> re.Pattern:
    return re.compile("|".join(parts), re.I)


# story: (what it is about, what makes it need action, how to say it)
_STORIES = {
    "fine": (
        _any(r"\b(speeding|parking|traffic|driving|red[- ]light|toll)\b.{0,30}"
             r"\b(tickets?|violations?|infractions?|fines?|citations?|offen[cs]es?|penalt(y|ies)|"
             r"charges?|fees?|balance|invoice|notice)\b",
             r"\b(unpaid|outstanding|overdue)\b.{0,20}\b(tolls?|fines?|tickets?|penalty)\b",
             r"\b(photo|speed|traffic) (radar|camera)s?\b", r"\bpenalty (notice|charge)\b",
             r"\b(contraventions?|constat d'infraction|exc[eè]s de vitesse|p[eé]age)\b",
             r"\bamendes?\b"),
        _any(r"\b(pay|settle|unpaid|outstanding|overdue|past due|owed|owing)\b",
             r"\b(suspend(ed)?|enforcement|late fees?|issued|identified your vehicle)\b",
             r"\b(payer|payez|paiement|r[eé]gle[rz]|impay[eé]e?s?)\b"),
        "an unpaid fine, ticket or toll"),
    "parcel": (
        _any(r"\b(parcel|package|shipment|delivery|deliver(ed)?|courier|post(al)?|redeliver\w*)\b",
             r"\b(colis|livraison)\b"),
        _any(r"\b(held|on hold|waiting|pending|failed|missed|unsuccessful|redirected|returned)\b",
             r"\b(could|can|was|were|been|has|have)( ?not|n'?t)\b.{0,25}\b(deliver\w*|picked up|complete\w*)\b",
             r"\b(unable to|attempted to) deliver\b", r"\bno ?(one|body) (was )?(at )?home\b",
             r"\b(incomplete|incorrect|wrong|missing|update|confirm|correct|modify)\b.{0,40}"
             r"\baddress\b", r"\baddress\b.{0,20}\bdo(es)? ?(not|n'?t) match\b",
             r"\b(re-?schedule|redeliver\w*)\b",
             r"\b(pay|unpaid|outstanding|customs|delivery|shipping)\b.{0,20}"
             r"\b(fees?|payment|charges?|settlement)\b",
             r"\b(frais|en attente|interrompue?|impossible|suspendue?|adresse incompl[eè]te)\b"),
        "a parcel that needs something from you"),
    "account": (
        _any(r"\b(accounts?|transactions?|payments?|debit|transfer(red)?|banking|card|payid|"
             r"log ?in|sign ?in)\b", r"\b(compte|carte|virement|paiement)\b"),
        _any(r"\b(was ?n[o']?t|not|did ?n[o']?t)\b.{0,12}\b(you|authori[sz]ed?)\b",
             r"\bdid you (authori[sz]e|make|request)\b", r"\b(un|not )authori[sz]ed\b",
             r"\b(suspend\w*|locked|restricted|deactivated|deleted|blocked|limited)\b",
             r"\b(unusual|suspicious|wrong|new device)\b", r"\bon hold\b",
             r"\b(verify|verification|validate|confirm|review|update)\b",
             r"\b(suspendue?|bloqu[eé]e?|v[eé]rifi(er|ez)|confirme[rz]|inhabituelle?)\b"),
        "a problem with your account or a payment"),
    "refund": (
        _any(r"\b(tax|ato|hmrc|cra|irs|mygov|revenue|benefits?|department of labor|grant|rebate)\b",
             r"\b(imp[oô]ts?|remboursement|allocation)\b"),
        _any(r"\b(refund|claim|return|owed|funded|penalty|eligible|update|rebate)\b",
             r"\b(r[eé]clame[rz]|recevoir|en attente)\b"),
        "a tax bill, refund or benefit"),
    "prize": (
        _any(r"\b(w[o0]n|winner|prize|unclaimed|lottery|jackpot|beneficiary|bequest)\b",
             r"\b(gagn[eé]|gagnant|loterie)\b",
             r"\b(gift card|reward|voucher|cash)\b"),
        _any(r"\b(claim|collect|selected|guaranteed|congratulations|contact|call)\b",
             r"\b(r[eé]clame[rz]|f[eé]licitations)\b"),
        "a prize or money waiting for you"),
}

_PHONE = re.compile(r"(?<!\d)\+?\d(?:[ ()-]{0,2}\d){8,13}(?!\d)")


def _official(host: str) -> bool:
    real = _GOVERNMENT + _COMPANIES + tuple(d for domains in BRANDS.values() for d in domains)
    return any(host == d or host.endswith("." + d) for d in real)


def story_findings(text: str, hosts: list[str], official: tuple[str, ...] = ()) -> list[Finding]:
    """At most one warning. `hosts` are the sites the message links to, and
    `official` the extra domains the caller knows belong to real companies."""
    text = re.sub(r"\s+", " ", text)
    outside = sorted({h for h in hosts if h and not _official(h) and not any(
        h == d or h.endswith("." + d) for d in official)})
    for key, (about, act, said) in _STORIES.items():
        if not (about.search(text) and act.search(text)):
            continue
        if outside:
            return [Finding(
                WARN, "Common scam story with a link",
                f"It talks about {said} and links to {outside[0]}, which isn't a site we know "
                "to be official. Scam texts often work this way. Open the company's or "
                "government's own site or app yourself to check.",
                weight=25, category="content")]
        if key == "prize" and not hosts and _PHONE.search(text):
            return [Finding(
                WARN, "Common scam story with a number to call",
                f"It talks about {said} and gives a number to call. Real prizes don't ask you "
                "to call or pay to collect them.", weight=25, category="content")]
    return []

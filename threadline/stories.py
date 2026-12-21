"""The stories scam texts and emails tell.

Most scam texts are one of a few stories: a parcel that can't be delivered, a
payment you didn't make, a fine, a tax refund, a prize. The words alone prove
nothing, because real couriers and banks write about the same things. A story
that needs you to act, next to a link that isn't on an official site, is the
pattern. That earns a warning on its own, not a "likely scam".

Emails have two more: a receipt for something you never bought, and a supplier
whose bank details changed. Real companies send both, so each needs several
signs at once (see email_story_findings).
"""

from __future__ import annotations

import re
from itertools import islice

from .auth import _OFFICE_WORDS, FREEMAIL, belongs, from_brand
from .disguise import _OTHER_ALPHABETS
from .models import BAD, INFO, WARN, Finding
from .parser import ParsedEmail
from .urlscan import BRANDS, _registered_domain, is_shared_site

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
    "login": (
        _any(r"\blog ?in\b.{0,40}\b(pass\w*|pw|p\*+\w*)\s*:"),
        _any(r"\d{1,3}(,\d{3})+(\.\d\d)?\b"),
        "the login to somebody else's account full of money"),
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
        _any(r"\b(accounts?|acc?t|identity|log ?ins?|authori[sz]ation code|transactions?|payments?|debit|transfer(red)?|banking|card|payid|"
             r"log ?in|sign ?in|payee|access code)\b", r"\b(compte|carte|virement|paiement)\b"),
        _any(r"\b(was ?n[o']?t|not|did ?n[o']?t)\b.{0,12}\b(you|authori[sz]ed?)\b",
             r"\bdid you (authori[sz]e|make|request)\b", r"\b(un|not )authori[sz]ed\b",
             r"\b(suspend\w*|locked|restricted|de-?activated|deleted|block(ed)?|limited|disabled)\b",
             r"\b((do|did) ?(not|n'?t) recogni[sz]e|unrecogni[sz]ed|frozen|not you)\b",
             r"\b(unusual|suspicious|wrong|new device)\b", r"\bon hold\b",
             r"\b(verify|verification|validate|confirm|review|update)\b",
             r"\b(suspendue?|bloqu[eé]e?|v[eé]rifi(er|ez)|confirme[rz]|inhabituelle?)\b"),
        "a problem with your account or a payment"),
    "device": (
        _any(r"\b(iphone|ipad|find my|lost (phone|device)|appareil|dispositivo)\b"),
        _any(r"\b(found|located|turned on|localisée?|localizad[oa]|encontrad[oa])\b"),
        "a lost phone that was found"),
    "buyer": (
        _any(r"\b(buyer|acheteur|acheteuse|comprador|acquirente|käufer)\b"),
        _any(r"\b(has paid|paid for|payée?|pagado|pagato|bezahlt)\b"),
        "a buyer who already paid you"),
    "refund": (
        _any(r"\b(tax|ato|hmrc|cra|irs|mygov|cent(re|er)link|medicare|revenue|benefits?|department of labor|grant|rebate)\b",
             r"\b(overbill|overcharg|overpa)\w*",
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

# Stories that want a call instead of a click. Real banks and agencies do text
# people, but they can't be told apart by a text alone, so it is only a warning.
_CALL_STORIES = (
    (_any(r"\b(purchase|order|charge[ds]?|payment|transaction|transfer|subscription)\b"),
     _any(r"\bif (this|it) (was|is) ?(not|n'?t) you\b", r"\bnot you\?",
          r"\b(did|do) ?(not|n'?t) (make|place|authori[sz]e|request|recogni[sz]e)\b",
          r"\bto (cancel|dispute|stop)\b", r"\b(un|not )authori[sz]ed\b"),
     "a payment you may not know about"),
    (_any(r"\b(s\.?i\.?n\.?|social (insurance|security)|service canada|cra|irs|hmrc|revenue agency|"
          r"border services|immigration|police|court)\b"),
     _any(r"\b(suspend\w*|warrant|arrest\w*|legal action|lawsuit|deport\w*|blocked|fraud\w*)\b"),
     "trouble with the government or the police"),
)

_PHONE = re.compile(r"(?<!\d)\+?\d(?:[ ()-]{0,2}\d){8,13}(?!\d)")


def _official(host: str) -> bool:
    real = _GOVERNMENT + _COMPANIES + tuple(d for domains in BRANDS.values() for d in domains)
    return any(host == d or host.endswith("." + d) for d in real)


def _told(about: re.Pattern, act: re.Pattern, text: str, near: int) -> bool:
    """True if the text tells the story: what it is about, and what makes it
    need action. With `near`, the two must be at most that many characters
    apart, so a long newsletter can't put them together by chance."""
    if not near:
        return bool(about.search(text) and act.search(text))
    return any(act.search(text, max(0, hit.start() - near), hit.end() + near)
               for hit in islice(about.finditer(text), 500))


def story_findings(text: str, hosts: list[str], official: tuple[str, ...] = (),
                   near: int = 0) -> list[Finding]:
    """At most one warning. `hosts` are the sites the message links to, and
    `official` the extra domains the caller knows belong to real companies.
    `near` asks for the story's two halves to be close together (see _told)."""
    text = re.sub(r"\s+", " ", text)
    outside = sorted({h for h in hosts if h and not _official(h) and not any(
        h == d or h.endswith("." + d) for d in official)})
    for key, (about, act, said) in _STORIES.items():
        if not _told(about, act, text, near):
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
    if not hosts and _PHONE.search(text):
        for about, act, said in _CALL_STORIES:
            if about.search(text) and act.search(text):
                return [Finding(
                    WARN, "Common scam story with a number to call",
                    f"It talks about {said} and gives a number to call. Scammers answer numbers "
                    "like that. Call the number on your card or the official website instead.",
                    weight=20, category="content")]
    return []


# --- Emails ----------------------------------------------------------------

# Who a fake receipt says it is from, and the domains they really use.
_SELLERS = {
    "paypal": BRANDS["paypal"], "apple": BRANDS["apple"], "app store": BRANDS["apple"],
    "itunes": BRANDS["apple"], "google play": BRANDS["google"], "amazon": BRANDS["amazon"],
    "netflix": BRANDS["netflix"], "microsoft": BRANDS["microsoft"],
    "coinbase": BRANDS["coinbase"], "norton": ("norton.com", "nortonlifelock.com"),
    "mcafee": ("mcafee.com",), "geek squad": ("bestbuy.com", "bestbuy.ca", "geeksquad.com"),
    "best buy": ("bestbuy.com", "bestbuy.ca"),
}
_SELLER = "|".join(_SELLERS)
_ANY_SELLER = _any(rf"\b({_SELLER})\b")
_RECEIPT = r"(?:receipt|invoice|order|purchase|subscription|renewal|bill|statement|re[cç]u|facture)"
# A subject that says the receipt is the seller's own: "Your receipt from
# Apple", "PayPal invoice". A shop that only takes PayPal doesn't say that.
_ISSUED_BY = _any(rf"\b{_RECEIPT} (?:from|de|d') ?(?:the )?({_SELLER})\b",
                  rf"\b({_SELLER})(?:'s)? (?:account |payment )?{_RECEIPT}\b")
# What the fake receipts with a phone number are usually for.
_PROTECTION = _any(r"\banti-?virus\b", r"\b(norton|mcafee|geek squad|(windows|microsoft) defender)\b",
                   r"\b(pc|computer|device|desktop|laptop) (protection|security|support|care)\b",
                   r"\btech(nical)? support\b")

_MONEY = _any(r"(?:[$£€]|\b(?:usd|cad|gbp|eur|aud)\b) ?\d",
              r"\b\d[\d,]{0,9}(?:[.,]\d\d)? ?(?:[$£€]|(?:usd|cad|gbp|eur|aud|dollars)\b)")
# Said to you about your money, so "I was charged twice" in a friend's email
# doesn't count.
_DONE = r"(?:charged|debited|deducted|renewed|processed|completed|placed|approved)"
_CHARGED = _any(
    rf"\b(?:you|your (?:\w+ ){{1,5}}?)(?:have|has|had|was|were|will be|is|are)(?: \w+){{0,3}} {_DONE}\b",
    rf"\b(?:amount|payment|subscription|membership|plan|order|purchase|transaction|invoice|"
    rf"renewal)\b.{{0,40}}\b(?:has been|have been|was|were|will be|is)(?: \w+){{0,2}} {_DONE}\b",
    r"\bwe(?:'ve| have)?(?: \w+)? (?:charged|debited|renewed|processed)\b",
    r"\bauto(?:matic(?:ally)?)?[- ]?(?:renew\w*|debit\w*|pay)\b",
    r"\b(?:thank you|thanks) for (?:your )?(?:order|purchase|payment|renew\w*|subscri\w*)\b",
    r"\b(?:votre|le|la|un) .{0,40}\b(?:a été|sera)(?: \w+)? (?:débitée?|facturée?|prélevée?|renouvelée?|traitée?)\b",
    r"\bmerci (?:de|pour) votre (?:achat|commande|paiement|abonnement)\b")
# "If this wasn't you": the line that makes people call or click.
_NOT_YOU = _any(
    r"\b(?:if|in case) (?:you|this|it)\b.{0,20}(?:n't|\bnot|\bnever)\b.{0,30}\b(?:you|authori[sz]\w*|ma[dk]e|"
    r"plac\w+|recogni[sz]e|request\w*|order\w*|purchas\w+|approv\w+)\b",
    r"\bdid(?:n't| not) (?:authori[sz]e|make|place|request|recogni[sz]e) this\b",
    r"\b(?:un|not )authori[sz]ed\b", r"\bdispute\b",
    r"\bcancel (?:or \w+ )?(?:this|the|your) (?:\w+ )?(?:charge|payment|transaction|debit|renewal)\b",
    r"\bsi vous n'(?:avez|êtes) pas\b", r"\b(?:non autorisée?|contester)\b")
_CANCEL = _any(r"\bcancel\w*\b", r"\brefund\w*\b", r"\b(?:annul\w+|rembours\w+)\b")
# "Call me" is a person, not a fake help line.
_CALL = _any(r"\b(?:(?:call|contact|phone|ring|reach)(?! me\b)|dial|speak|help ?line|help ?desk|hot ?line|"
             r"toll[- ]?free|customer (?:care|service|support)|support)\b",
             r"\b(?:appel\w+|compos\w+|joindre|contact\w+|téléphon\w+)\b")
_EMAIL_PHONE = re.compile(r"(?<![\d.-])\+?\d(?:[ .()‐-―-]{0,3}\d){9,12}(?![\d-])")

_BANK = r"(?:bank(?:ing)?|wire|ach|remittance|payment)"
_DETAILS = r"(?:details|information|info|instructions|accounts?)"
_NEW_BANK = _any(
    r"\b(?:we|i)(?:'ve| have| had)?(?: just| recently| now)? (?:changed|switched|moved)(?: \w+){0,3} "
    rf"(?:banks?|{_BANK} {_DETAILS}|account (?:details|number|information))\b",
    rf"\b(?:our|my) (?:\w+ )?{_BANK} (?:\w+ )?{_DETAILS} (?:has|have|had|was|were|is|are)(?: \w+){{0,2}} "
    r"(?:changed|updated|different|new)\b",
    rf"\b(?:new|updated|revised|change (?:of|in|to)(?: our)?) (?:bank(?:ing)?|wire|ach|remittance) {_DETAILS}\b",
    r"\bnous avons (?:\w+ )?changé de (?:banque|compte)\b",
    r"\b(?:nouve(?:lles?|aux?)|changement de) (?:coordonnées bancaires|compte bancaire|rib)\b",
    r"\bnos coordonnées bancaires (?:ont|sont)\b")
_TO_PAY = r"(?:pay|remit|send|transfer|wire|deposit|settle|process|make|release)"
_PAY_INTO = _any(
    rf"\b(?:{_TO_PAY}|payments?|invoices?)\b.{{0,80}}\b(?:to|into|in|using|use|with)\b.{{0,30}}"
    r"\b(?:new|this|following|below|updated|attached|revised)\b.{0,25}\b(?:account|bank|details|"
    r"information|instructions)\b",
    r"\buse\b.{0,30}\b(?:new|this|following|below|updated|attached|revised)\b.{0,25}\b(?:account|bank|"
    r"details|information|instructions)\b.{0,60}\b(?:payments?|invoices?|transfers?)\b",
    r"\b(?:pay\w*|vir\w+|vers\w+|régl\w+|factures?)\b.{0,80}\b(?:nouveau|nouvelles|ce|suivant|ci-dessous)\b"
    r".{0,25}\b(?:compte|coordonnées|rib)\b")
# Hurry about the payment itself. "Effective immediately" and "as of today"
# are how real companies announce a change.
_NOW = (r"(?:(?<!effective )immediately|(?<!effective )(?<!from )(?<!as of )today|tonight|urgent(?:ly)?|"
        r"asap|right away|without delay|within (?:the )?(?:next )?\d+ hours?|(?:by|before) (?:the )?"
        r"(?:end of (?:the )?(?:day|business)|close of business|cob|eod))")
_HURRY = _any(
    rf"\b{_TO_PAY}\b[^.!?]{{0,90}}\b(?:{_NOW}|as soon as possible)\b",
    rf"\b{_NOW}\b[^.!?]{{0,40}}\b(?:pay|payment|remit|transfer|wire)\b",
    r"\b(?:pay\w*|vir\w+|vers\w+|régl\w+)\b[^.!?]{0,90}\b(?:aujourd'hui|immédiatement|d'urgence|"
    r"sans délai|dès que possible)",
    r"\burgente?\b[^.!?]{0,40}\b(?:paiement|virement)\b")
# Why the old account can't be used, or why you can't check by phone.
_EXCUSE = _any(
    r"\b(?:old|previous|current|usual|other|our) (?:\w+ )?accounts?\b.{0,40}\b(?:audit\w*|frozen|on hold|"
    r"under (?:review|investigation)|restricted)\b",
    r"\b(?:can't|cannot|can not|unable to|not able to) (?:talk|speak|(?:take|answer|receive) (?:\w+ )?calls?)\b",
    r"\b(?:only|just) (?:reach|contact|reply to) me (?:by|on|via) (?:this )?e-?mail\b")

# Where somebody else's message starts inside this one.
_PASSED_ON = _any(
    r"(?<!-)-{2,} ?(?:forwarded message|original message|message transféré|message d'origine) ?-{2,}",
    r"\bbegin forwarded message\b", r"\bon [\s\S]{5,160}?\bwrote:", r"\ble [\s\S]{5,160}?\ba écrit ?:")
_PASSED_ON_FROM = re.compile(r"[\w.+-]{1,64}@((?:[\w-]{1,63}\.){1,6}[a-z]{2,24})", re.I)


def _flat(text: str) -> str:
    return re.sub(r"\s+", " ", text.replace("\u2019", "'"))


def _parts(email: ParsedEmail) -> list[tuple[str, str, str]]:
    """(subject, text, sender's domain) for what the sender wrote, then for the
    message they passed on, if any. A receipt a friend forwards from Gmail is
    the shop's, so it's judged by the address it first came from, or by none
    ("") if that isn't shown."""
    subject, body = email.subject, email.body_seen
    domain = email.from_addr.rsplit("@", 1)[-1]
    start = _PASSED_ON.search(body)
    if not start:
        if re.match(r"\s*(?:fwd?|tr) ?:", subject, re.I):
            domain = ""
        return [(subject, _flat(f"{subject}\n{body}"), domain)]
    first = _PASSED_ON_FROM.search(body[start.start():start.end() + 400])
    return [("", _flat(body[:start.start()]), domain),
            (subject, _flat(body[start.start():]), first.group(1).lower() if first else "")]


def _named(text: str, hosts: list[str], domain: str) -> bool:
    """True if the message names its sender's own site or company anywhere."""
    site = _registered_domain(domain)
    name = re.sub(r"[^a-z0-9]", "", site.split(".")[0].lower())
    return name in re.sub(r"[^a-z0-9]", "", text.lower()) or \
        any(_registered_domain(h) == site for h in hosts)


def _ways_out(text: str) -> str:
    """The words around each phone number the message asks you to call."""
    around = []
    for phone in islice(_EMAIL_PHONE.finditer(text), 200):
        start, end = phone.span()
        if _CALL.search(text, max(0, start - 90), end + 30):
            around.append(text[max(0, start - 200):end + 120])
    return " | ".join(around)


def _receipt(email: ParsedEmail, hosts: list[str], posing: bool,
             subject: str, text: str, domain: str) -> Finding | None:
    if not (domain and _MONEY.search(text) and _CHARGED.search(text)):
        return None
    free = domain in FREEMAIL
    if free or not _named(text, hosts, domain):
        call = _ways_out(text)
        protection = _PROTECTION.search(text)
        if (_NOT_YOU.search(call) and (free or protection or _ANY_SELLER.search(text))) or \
                (_CANCEL.search(call) and protection):
            sender = "a free email account" if free else f"{domain}, which it never mentions"
            return Finding(
                WARN, "Receipt with a number to call",
                "It says you were charged and gives a number to call to cancel, but it came from "
                f"{sender}, and the number on a fake receipt reaches the scammer.",
                weight=25, category="content")
    issuer = _ISSUED_BY.search(subject)
    if issuer:
        seller = next(g for g in issuer.groups() if g).lower()
        posing = not (belongs(domain, _SELLERS[seller]) or from_brand(email, _SELLERS[seller]))
    if posing and _NOT_YOU.search(text):
        # With a borrowed sender name this is the second warning for one
        # mistake, so it adds less.
        return Finding(
            WARN, "Receipt from the wrong address",
            f"It looks like a receipt from a well-known company, but it came from {domain}, "
            "which isn't one of that company's addresses.",
            weight=25 if issuer else 15, category="content")
    return None


def _bank_change(text: str) -> Finding | None:
    if not (_NEW_BANK.search(text) and _PAY_INTO.search(text)):
        return None
    if _HURRY.search(text) or _EXCUSE.search(text):
        return Finding(
            WARN, "New bank details and pressure to pay",
            "It asks you to pay into a new account and hurries you or puts off a check, which is how "
            "scammers redirect a real bill.", weight=25, category="content")
    return Finding(
        INFO, "New bank details",
        "It asks you to pay into a new account, so call the company on a number you already have "
        "before you send money.", category="content")


# A free mailbox that calls itself a company, office or service. People use
# their own names.
_OFFICE = _any(r"\b(?:support|service|services|team|department|dept|office|desk|center|centre|"
               r"billing|payments?|accounts?|security|alerts?|notices?|notifications?|customer|"
               r"rewards?|refunds?|claims?|delivery|shipping|parcels?|post|tax|revenue|toll|"
               r"enforcement|admin|helpdesk|livraison|client|colis)\b")
_PICTURE = _any(r"\.(?:png|jpe?g|gif|webp|svg|bmp|ico)(?![a-z0-9])")


def picture(path: str) -> bool:
    """True if a link's path is a picture, such as a logo, not a page to visit."""
    return bool(_PICTURE.search(path))


# Trouble with your own mailbox. The first list is only ever about a mailbox or
# its password; the second is also in ordinary mail ("confirm your email
# address"), so it only counts when the sender poses as your email provider.
_BOX = (r"(?:mail ?box(?:es)?|web ?mail|e-?mail (?:account|server|service|storage|box|"
        r"licen[cs]e|hosting|system|quota)|mail (?:server|account|storage|quota)|c-?panel|roundcube)")
_BOX_ENDS = (r"(?:expir\w*|de-?activat\w*|suspen\w*|terminat\w*|clos(?:ed|ure|ing (?:soon|on|in|today))|shut ?down|block\w*|"
             r"disabled|delet\w*|re-?activat\w*|re-?validat\w*|re-?authenticat\w*|"
             r"out of date|(?:is|are|now|already|almost|nearly|[0-9]{1,3}%) full(?! of)|exceeded|low storage|quota)")
# Within one sentence. The dot in an address doesn't end it.
_SAME = r"(?:[^.!?]|[.!?](?=\S))"
_BOX_TROUBLE = _any(
    rf"\b{_BOX}\b{_SAME}{{0,70}}\b{_BOX_ENDS}\b", rf"\b{_BOX_ENDS}\b{_SAME}{{0,40}}\b{_BOX}\b",
    # "Check your inbox before the offer expires" is ordinary, so an inbox has to be the full one.
    r"\b(?:inbox|mail ?box)(?: storage)?(?: (?:is|are|now|already|almost|nearly|[0-9]{1,3}%)){0,3} (?:full(?! of)|over quota)\b",
    r"\bkeep (?:using )?(?:my |your |the )?(?:same|current|existing) password\b",
    r"\b(?:incoming|undelivered|pending|e-?mail|mail) (?:e-?mails?|messages?|mails?)?\b" + _SAME + r"{0,40}"
    r"\b(?:on hold|held|quarantined?|queued|rejected|(?:could|can)(?: ?not|n't) be delivered|stuck)\b")
# Things only whoever runs your mailbox would tell you.
_PROVIDER_NEWS = _any(
    r"\bpass ?word\b.{0,80}\bexpir\w*", r"\bexpir\w*.{0,60}\bpass ?word\b",
    r"\bundelivered[ -](?:e-?mails?|messages?)\b",
    r"\b(?:e-?mails?|messages?)\b.{0,60}\b(?:fail\w* to (?:be )?deliver\w*|pending delivery)\b",
    r"\be-?mail account\b.{0,30}\bverif\w*")
_BOX_NOTICE = _any(
    r"\b(?:verify|verification|validate|confirm|update|upgrade|re-?activate|release|retrieve|review)\b",
    r"\b(?:de-?activat\w*|suspen\w*|terminat\w*|clos(?:ed|ure)|block\w*|restrict\w*|delet\w*)\b",
    r"\b(?:voice ?mail|fax|scan(?:ned)?|payroll|salary|sign(?:ed|ature)?|invoices?|shared|on hold|pending)\b")


def _poses_as_yours(email: ParsedEmail) -> tuple[str, bool]:
    """Your own email domain, if the sender's name uses it but it isn't theirs:
    "shop.example Admin" writing to jo@shop.example from anywhere else. And
    whether the name gives all of it: "Shop HR" can be a company Shop pays."""
    own = _registered_domain(email.to_addr.rsplit("@", 1)[-1].lower()) if "@" in email.to_addr else ""
    if not own or from_brand(email, (own,)):
        return "", False
    sender = email.from_addr.rsplit("@", 1)[-1].lower()
    if sender == own or sender.endswith("." + own):
        return "", False
    name = email.from_display[:300].lower()
    if email.to_addr.lower() in name:       # some mail programs show your address there
        return "", False
    if re.search(rf"(?<![\w@-]){re.escape(own)}(?![\w-])", name):
        return own, True
    # The name without its ending, when everything else is office words.
    label = own.split(".")[0]
    words = re.findall(r"[a-z0-9]+", name)
    if len(label) >= 4 and label in words and len(words) > 1 and set(words) - {label} <= _OFFICE_WORDS | {
            "server", "administrator", "it", "hr", "webmail", "portal", "hosting", "human", "resources", "payroll",
            "benefit", "benefits", "scheme", "via", "delivery", "hosts", "e", "org", "net"}:
        return own, False
    return "", False


def _mailbox_story(email: ParsedEmail, hosts: list[str]) -> Finding | None:
    """A warning that your mailbox or its password is about to stop working,
    from someone who doesn't run it, with a link to somewhere else."""
    if email.forwarded or _PASSED_ON.search(email.body_seen[:20_000]):
        return None
    if any(from_brand(email, BRANDS[b]) for b in ("microsoft", "google", "apple")):
        return None
    local, _, sender = email.from_addr.lower().rpartition("@")
    if local == "postmaster" and sender in FREEMAIL:      # Outlook's own "undeliverable" notes
        return None
    sender = _registered_domain(sender)
    # Your own company's address: its mail may well be Microsoft's or Google's.
    yours = bool(email.to_addr) and sender == _registered_domain(email.to_addr.rsplit("@", 1)[-1].lower())
    if yours and email.dmarc == "pass":
        return None
    own, in_full = _poses_as_yours(email)
    outside = [h for h in hosts if h and _registered_domain(h) != sender and not (
        yours and not is_shared_site(h) and any(belongs(h, BRANDS[b]) for b in ("microsoft", "google")))]
    if not (hosts if own else outside) and not (own and email.attachments):
        return None
    text = _flat(f"{email.subject}\n{email.body_seen[:6000]}").translate(_OTHER_ALPHABETS)
    if own and (_BOX_TROUBLE.search(text) or _PROVIDER_NEWS.search(text) or in_full and _BOX_NOTICE.search(text)):
        return Finding(
            BAD, "Pretends to be your own email provider",
            f"The sender's name says {own}, which is where your own address is, but it came from "
            f"{sender}. Real notices about your mailbox come from {own} itself. Don't use the link.",
            weight=30, category="content")
    if email.to_addr and email.to_addr.lower() in text.lower() and _BOX_TROUBLE.search(text):
        return Finding(
            WARN, "Says your mailbox is about to stop working",
            "It warns about your mailbox or its password, but "
            + (f"nothing proves it came from {sender}" if yours else f"{sender} doesn't run your email")
            + f", and it wants you to use a link to {outside[0]}. This is how scammers steal email passwords.",
            weight=25, category="content")
    return None


# How close the two halves of a story must be in an email. Newsletters go on
# for pages and can put the words together by chance.
_STORY_NEAR = 150


def _scam_story(email: ParsedEmail, hosts: list[str], posing: bool, doubted: bool) -> Finding | None:
    """The common scam stories texts get (parcel, fine, refund, prize, account
    problem), told next to a link to some other site. Real shops, banks and
    newsletters write about the same things and link to trackers and partners,
    so on its own it only adds a little. It is a warning when there is a second
    sign: a borrowed name, failed sign-in checks or a company on a free mailbox."""
    domain = email.from_addr.rsplit("@", 1)[-1].lower()
    own = tuple(_registered_domain(d) for d in (domain, *email.proven_domains) if d)
    outside = [h for h in hosts if h and not any(h == d or h.endswith("." + d) for d in own)]
    if not outside:
        return None
    office = domain in FREEMAIL and bool(_OFFICE.search(email.from_display))
    sure = posing or doubted or office
    proven = email.dmarc == "pass" or bool(own) and any(
        _registered_domain(d) == own[0] for d in email.proven_domains)
    if proven and not sure:
        return None
    text = _flat(f"{email.subject}\n{email.body_seen}")
    story = story_findings(text, outside, near=_STORY_NEAR)
    if not story:
        return None
    detail = story[0].detail.replace("Scam texts often", "Scam emails often")
    if not sure:
        detail += " Real companies write about this too, so on its own it is only a small sign."
    return Finding(WARN, story[0].title, detail, weight=20 if sure else 10, category="content")


def email_story_findings(email: ParsedEmail, hosts: list[str], posing: bool,
                         doubted: bool = False, sends_to: list[str] | None = None) -> list[Finding]:
    """At most one finding for each story. `hosts` are the sites the email
    links to, and `sends_to` those of them that aren't pictures (all of them if
    not given). `posing` says the sender's name or address imitates a brand,
    and `doubted` that something else about the sender is wrong (failed
    sign-in checks, a mismatched name)."""
    found: dict[str, Finding] = {}
    for subject, text, domain in _parts(email):
        for finding in (_receipt(email, hosts, posing, subject, text, domain), _bank_change(text)):
            if finding:
                found.setdefault(finding.title, finding)
    if story := _scam_story(email, hosts if sends_to is None else sends_to, posing, doubted):
        found.setdefault(story.title, story)
    if mailbox := _mailbox_story(email, hosts if sends_to is None else sends_to):
        # One story, one warning: this is the closer description.
        found.pop("Common scam story with a link", None)
        found[mailbox.title] = mailbox
    return list(found.values())

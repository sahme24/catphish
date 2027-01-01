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
from .urlscan import (
    BRANDS, GOVERNMENT, _registered_domain, is_legit_brand_domain, is_own_site, is_shared_site, match_brand,
)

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
             r"\b(unpaid|outstanding|overdue)\b.{0,20}\b(tolls?|fines?|tickets?|penalt(y|ies))\b",
             r"\b(pay|settle|process|clear)\b.{0,20}\b(your|the|this|an?|all) (\w+ )?(fines?|penalt(y|ies))\b",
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
    # Whoever it says it is from: nobody is told of their own arrest by text.
    (_any(r"\bwarrants?\b.{0,30}\b(?:for|against|on|in|under|has|with|bears) (?:your (?:immediate )?(?:arrest|name|sin|ssn|social)|you)\b",
          r"\barrest (?:warrant|order)\b", r"\byour (?:immediate )?arrest\b(?! (?:in (?:19|20)\d\d|records?|reports?|history)\b)",
          r"\b(?<!attend )(?<!hearing )(?<!court )(?<!date )(?<!appear )you(?:'ll| will| may| might| could| can)? (?:\w+ ){0,3}(?:arrested|jailed|taken into custody)\b(?! in (?:19|20)\d\d)",
          r"\b(?:officers?|police|deput(?:y|ies)|agents?|sheriff)\b.{0,60}\b(?:arrest|detain) you\b",
          r"\b(?:avoid|prevent|stop) (?:being |getting )?(?:arrest\w*|jail\w*)\b"),
     _any(r"\b(?:call|phone|contact|ring|reach|dial)\b"),
     "an arrest"),
)

# With dots in it, a number needs a phone number's own shape (613.555.0142, 06.12.34.56.78),
# so a price, a date or a computer's address never counts.
_DOTTED = (r"(?<![\w.$£€¥-])(?<![$£€¥] )(?:\+1[ .-]?\(?[2-9]\d\d\)?[ .-]{0,2}[2-9]\d\d[ .-]\d{4}|"
           r"(?:1[ .-])?\([2-9]\d\d\)[ .-]?[2-9]\d\d[ .-]\d{4}|(?:1\.)?[2-9]\d\d\.[2-9]\d\d\.\d{4}|"
           r"(?:\+33[ .]?[1-9]|0[1-9])(?:\.\d\d){4})(?!\w|\.\d|-\w)")
_PHONE = re.compile(r"(?<!\d)\+?\d(?:[ ()-]{0,2}\d){8,13}(?!\d)|" + _DOTTED)
# Overdue books have fines too.
_LIBRARY = _any(r"\blibrary\b", r"\bbiblioth[eè]que\b")


def _official(host: str) -> bool:
    real = GOVERNMENT + _COMPANIES + tuple(d for domains in BRANDS.values() for d in domains)
    return any(host == d or host.endswith("." + d) for d in real)


def _told(about: re.Pattern, act: re.Pattern, text: str, near: int) -> bool:
    """True if the text tells the story: what it is about, and what makes it
    need action. With `near`, the two must be at most that many characters
    apart, so a long newsletter can't put them together by chance."""
    if not near:
        return bool(about.search(text) and act.search(text))
    return any(act.search(text, max(0, hit.start() - near), hit.end() + near)
               for hit in islice(about.finditer(text), 500))


_WON_IT = _any(r"\b(?:w[o0]n|winner|prize|unclaimed|lottery|jackpot|beneficiary|bequest|inheritance|compensation|atm card|millions?|gagn[e\u00e9]|gagnant|loterie|h[e\u00e9]ritage)\b",
               r"\b(?:cash|money|funds?|gift cards?|vouchers?|payout|cheque|check(?! (?:out|in|on|your|the|if|that|whether|for)\b))\b[^.!?]{0,40}\b(?:waiting|is yours|on hold|ready (?:to|for) (?:be )?(?:claim\w*|collect\w*|releas\w*|deliver\w*|send|sent|pick\w*))\b")

# Only in texts, because emails write about these in other ways.
_MORE_CALL_STORIES = (
    (_any(r"\b(?:purchase|order|charge[ds]?|payment|transaction|(?:e-?)?transfer|subscription)\b", r"[$\u00a3\u20ac] ?\d[\d.,]* (?:at|to|from) \w"),
     _any(r"\bdid you\b.{0,60}?[$\u00a3\u20ac] ?\d.{0,60}?\?.{0,3}\bif not\b", r"\bto (?:decline|reverse|refuse)\b",
          r"\b(?:did|have) ?(?:n'?t|not) (?:order|buy|bought|send|sent|approve|sign up)\b"),
     "a payment you may not know about"),
    (_any(r"\bjury (?:duty|service)\b"), _any(r"\bpay\b.{0,30}(?:\bfine|[$\u00a3\u20ac] ?\d)", r"\b(?:warrant|arrest\w*)\b"), "trouble with the government or the police"),
    (_any(r"\b(?:drugs|narcotics|illegal\w*|money laundering|crimes?|criminal|seized)\b"),
     _any(r"\b(?:in|under|with|to) your (?:name|address|identity|sin|ssn)\b"), "trouble with the government or the police"),
)
# "To stop these texts, reply STOP" is about the texts, not about a payment.
_NO_MORE_TEXTS = re.compile(r"\b(?:to|and) (?:stop|cancel|end|quit|opt[- ]?out(?: of| from)?|unsubscribe(?: from)?)(?: (?:receiving|getting|these|this|our|all|any|further|future|such|sms|text|"
                            r"marketing|promotional|more|automated|the)){0,4} (?:texts?|messages?|msgs?|sms|alerts?|reminders?|notifications?|updates?)\b|"
                            r"\b(?:reply|text|txt|send)\W{1,3}(?:stop|end|quit|unsubscribe)\b(?: (?:to|2) (?:opt[ -]?out|cancel|stop|end|quit|unsubscribe)\b(?! \w))?", re.I)
# "Three people were arrested. If you have video, call Detective Hill."
_OTHERS_HELD = _any(r"\b(?:(?:people|men|women|persons|suspects|teens|drivers|others) (?:were|have been|are)|(?:a|one|the|another) (?:man|woman|person|suspect|teen(?:ager)?|driver) (?:was|has been|is)) (?:\w+ )?(?:arrested|charged)\b")
# "Your order is ready. To cancel, call ...": no sum, and nobody says that it isn't yours.
_AN_ORDER = _any(r"\b(?:your|the|this) (?:\w+ ){0,3}order\b", r"\border (?:#|no\b|number|\d)")
_A_PAYMENT = _any(r"\b(?:purchase|charge[ds]?|payment|transaction|transfer|subscription|not you|unauthori[sz]ed|dispute|(?:did|do) ?(?:n'?t|not))\b", r"[$\u00a3\u20ac] ?\d")


def story_findings(text: str, hosts: list[str], official: tuple[str, ...] = (),
                   near: int = 0) -> list[Finding]:
    """At most one warning. `hosts` are the sites the message links to, and
    `official` the extra domains the caller knows belong to real companies.
    `near` asks for the story's two halves to be close together (see _told)."""
    text = re.sub(r"\s+", " ", text)
    outside = sorted({h for h in hosts if h and not _official(h) and not any(
        h == d or h.endswith("." + d) for d in official)})
    # A known site says nothing about a number next to it.
    no_link = not hosts or not near and not outside
    for key, (about, act, said) in _STORIES.items():
        # An email that says "cash" and "call us" somewhere is about no prize yet.
        if key == "prize" and near and not outside:
            about = _WON_IT
        if not _told(about, act, text, near) or key == "fine" and _LIBRARY.search(text) and (near or not _ROAD.search(text)) or \
                key == "prize" and not near and _you_play(text):
            continue
        if outside:
            return [Finding(
                WARN, "Common scam story with a link",
                f"It talks about {said} and links to {outside[0]}, which isn't a site we know "
                "to be official. Scam texts often work this way. Open the company's or "
                "government's own site or app yourself to check.",
                weight=25, category="content")]
        if key == "prize" and no_link and _PHONE.search(text):
            return [Finding(
                WARN, "Common scam story with a number to call",
                f"It talks about {said} and gives a number to call. Real prizes don't ask you "
                "to call or pay to collect them.", weight=25, category="content")]
    if no_link and _PHONE.search(text):
        calmer, stories = text, _CALL_STORIES
        if not near:
            stories += _MORE_CALL_STORIES
            # In a text: a booking you can cancel, a court reminder with a date, or advice about fraud.
            if _BOOKING.search(text) and (_calm(text) or not re.search(r"[$£€] ?\d", text)) or \
                    _DATED_HEARING.search(text) and not _COURT_PRESSES.search(text):
                return []
            calmer = _OTHERS_HELD.sub(" ", _NO_MORE_TEXTS.sub(" ", _FRAUD_ADVICE.sub("", text)))
            if _AN_ORDER.search(calmer) and not _A_PAYMENT.search(calmer):
                stories = stories[1:]       # the first one is about payments
        for about, act, said in stories:
            if about.search(calmer) and act.search(calmer):
                instead = "Call the number on your card or the official website instead." if "payment" in said else \
                    "Look up that office's number yourself and call it instead."
                return [Finding(
                    WARN, "Common scam story with a number to call",
                    f"It talks about {said} and gives a number to call. Scammers answer numbers "
                    f"like that. {instead}", weight=20, category="content")]
    return []


# --- Texts -----------------------------------------------------------------

# Scams told in a text with no link we can judge: the link was cut off, left out
# of the copy, or replaced by a number to call or a person to write to. Each
# needs a threat or an offer and, close by, the thing the scammer wants done.
_SERVICE = (r"(?:a/?c(?:count)?s?|ac+ounts?|cards?|sim(?: ?card)?|(?:mobile )?number|"
            r"(?:net ?|internet |online |mobile )?banking|wallet|kyc|documents?|profile|services?|membership|"
            r"access|line|apple ?id|(?:[a-z]+ )?id|contract\(?s?\)?|connection|apple pay|business manager|"
            r"credit union|linkt|e-?tag)")
_CUT = (r"(?:blo[ck]{1,3}(?:ed|s)?|suspend(?:ed)?|suspension|de-?activated?|terminated?|disabled?|restricted|"
        r"limited|locked|frozen?|freezed?|expired?|closed?|on hold|dis-?conn?ected?|(?<!to )stop(?:ped)?|red flagged|"
        r"compromised|banned|inoperative|(?<!to )cancel(?:l?ed)?|dormant)")
# A reminder of a visit that offers "To change or cancel, call us" leaves the choice to you. If the only
# card in it is one to bring along, and it has no link, no free number to call, no sum and no word of
# trouble, that is no threat to cut you off.
_A_VISIT = _any(r"\b(?:appointments?|appt|booking|reservation|exam|check-?up|consultation)\b",
                r"\b(?:your|the|a|next|this|upcoming) visits?\b",
                r"\bsee you (?:on |at |this |next )?(?:mon|tue|wed|thu|fri|sat|sun|today|tomorrow)")
_YOURS_TO_CANCEL = _any(r"\bto (?:\w+,? )?(?:change|changes|move|reschedule|rebook|modify|postpone|amend|update|confirm|manage)"
                        r"(?:,? or |/ ?)(cancel)\b")
_NOT_A_VISIT = _any(r"\b(?:charg\w*|debit\w*|bill(?:ed|ing)|fees?|pay|paid|payments?|due|overdue|unpaid|refund\w*|fines?|"
                    r"penalt\w*|verif\w*|declin\w*|renew\w*|fail\w*|expir\w*|invalid|suspen\w*|lock\w*|block\w*|frozen|"
                    r"freez\w*|hold|restrict\w*|disabl\w*|deactivat\w*|terminat\w*|fraud\w*|unusual|suspicious|security|"
                    r"alert|urgent\w*|immediately|attention|arrest\w*|legal|court|police|warrant\w*|officers?|sheriff|"
                    r"bailiff|unauthori[sz]ed|breach\w*|stolen|hack\w*|compromis\w*|payee|transfer\w*|"
                    r"inr|usd|cad|gbp|eur|aud|rs)\b",
                    r"\b\d+[.,]\d\d\b", r"https?://", r"\bwww\.", r"(?<![\w-])[\w-]{1,63}\.(?:com|ca|net|org|info|co|io|us|uk|xyz|top|site|"
                    r"online|link|click|example)\b", r"(?<!\d)(?:\+?1[ .-]?)?\(?8(?:00|33|44|55|66|77|88)\)?[ .-]?\d{3}[ .-]?\d{4}")
# The cards a clinic, a vet or a salon asks you to bring. Not a bank card: nobody needs it at a visit.
_TO_BRING = (r"(?:(?:\w+ )?(?:health|insurance|benefits?|vaccin\w*|immuni[sz]ation|loyalty|ohip|ramq|medical|dental|drug|"
             r"prescription|student|library) (?:insurance )?cards?|(?:photo )?ids?)")
_YOURS_TO_BRING = _any(rf"\bbring (?:along )?(?:your|the|a|any) {_TO_BRING}(?:,? (?:and|or) (?:your |a |any )?{_TO_BRING})?\b")
_A_SERVICE = _any(rf"\b{_SERVICE}\b")


def _cut_words(text: str) -> str:
    """What the check for a threat to cut you off reads: in a plain reminder of a visit, the "cancel" you
    are offered is blanked, keeping every other word where it was."""
    if not _A_VISIT.search(text) or _MONEY.search(text) or _NOT_A_VISIT.search(text):
        return text
    if _A_SERVICE.search(_YOURS_TO_BRING.sub(" ", text)):
        return text
    return _YOURS_TO_CANCEL.sub(lambda m: m.group()[:m.start(1) - m.start()] + "      " + m.group()[m.end(1) - m.start():], text)


_WAS_CUT = (r"(?:block(?:ed)?|suspend(?:ed)?|suspension|de-?activated?|terminated?|disabled|restricted|limited|locked|"
            r"frozen|expired?|closed?|on hold|dis-?connected|stop(?:ped)?|red flagged|compromised)")
# "Service Canada: our offices are closed on Monday" closes nothing of yours.
_IS = r"(?:has|have|had|is|are|was|were|been|will|would|to|get|be)"
_CUT_OFF = _any(rf"\b{_SERVICE}\b.{{0,45}}\b{_IS}\b.{{0,30}}\b{_CUT.replace('closed?|', '')}\b",
                rf"\b(?:(?:your|ur) (?:\w+ ){{0,3}}?{_SERVICE}|a/?c(?:count)?s?|ac+ounts?|cards?|profile|wallet)\b.{{0,45}}\b{_IS}\b.{{0,30}}\bclosed?\b(?! (?:on|until|for|this|between) )",
                r"\bhad to (?:stop|block|suspend|lock|freeze)\b.{0,20}\byour\b",
                rf"(?<!\bto )\b{_WAS_CUT}\b.{{0,20}}\byour .{{0,25}}\b{_SERVICE}\b",
                r"\byour (?:\w+ ){0,2}(?:electricity|power|gas|water|hydro|energy)\b.{0,60}\b(?:dis-?conn?ect\w*|"
                r"cut(?: ?off)?|shut ?off|terminated?)\b",
                r"\b(?:electricity|sim(?: ?card)?|kyc)\b.{0,40}\b(?:documents?|bill|kyc)\b.{0,30}\b(?:pending|"
                r"rejected|(?:not|wasn't|n't) updated?)\b",
                r"\bdis-?conn?ect\w*\b.{0,80}\bbill\b.{0,25}\bnot updated?\b",
                r"\b(?:unusual|suspicious) (?:\w+ )?activit(?:y|ies)\b.{0,60}\bverify\b",
                r"\bplaced? on (?:a )?hold\b.{0,60}\baccount\b",
                r"\baccount\b.{0,40}\b(?:on|has been) (?:a )?hold\b")
_DO_IT = _any(r"\b(?:send|text|give|provide|reply with|tell us) (?:us )?(?:your|the) (?:\w+ )?(?:pin|password|passcode|code)\b",
              r"\b(?:click|tap|press)\b.{0,25}\b(?:here|link|below|her)\b",
              r"\bvisit(?:ing)?\b(?! (?:any|our|your|the) (?:\w+ ){0,2}(?:branch|desk|office|store|warehouse)\b)", r"\blog ?[io]n\b",
              r"\bsign in\b", r"\bgo to\b",
              r"\b(?:call|contact|phone|dial|ring|reach|whats ?app)\b.{0,60}(?:\d[\d ()+-]{5}|"
              r"\b(?:immediately|now|customer|officer|us|office|support)\b)",
              r"\b(?:update|verify|validate|confirm|complete|submit|renew|re-?activate|restore|recover|"
              r"unlock)\w*\b.{0,35}\b(?:your|account|a/?c|details?|information|identity|kyc|pan|card|documents?|"
              r"now|immediately)\b", r"\b(?:make|complete) (?:the )?verification\b",
              r"\bpay (?:it |your bill |the bill )?(?:now|immediately|right away|at once)\b",
              r"\bverify (?:now|yourself|below)\b",
              r"\b(?:customer care|help ?line|office|officer|call|support)\b.{0,25}\d[\d ()+-]{5}")
# How to stop the texts says nothing about the rest, and "stop" is no threat there.
# "Reply YES, or NO to block the card": the bank asks you, it threatens nothing.
_OPT_OUT = _any(r"\b(?:reply|text|txt|send) stop\b", r"\b(?:reply|text|press|answer|respond)\b[^.!?]{0,60}\b(?:no|n|2)\W{0,2} (?:if [^.!?,]{0,25},? )?to (?:block|freeze|lock|stop|cancel|decline) (?:the|your|this|it)\b(?: card)?")
# "Verify your email to activate your account. The link will expire in 3 days": only the link ends there.
_LINK_ENDS = _any(r"\b(?:the|this|that|your|a) (?:[\w-]{1,15} ){0,2}(?:link|code|invitation|invite|url|button|token|offer|coupon|voucher|discount)s?\b(?: \w{1,12}){0,3}? "
                  r"(?:expires?|(?:is |are |be )?valid(?:(?: [\w-]{1,12}){1,5}? and (?:will |then |it )?expires?)?|(?:will|is|are|has|have|going|set|about)\b(?: \w{1,8}){0,3}? (?:expired?|expiring))\b")
_TOP_UP = _any(r"\b(?:recharge|top ?-?up|prepaid)\b")
_CALL_FAST = _any(r"\b(?:urgent(?:ly)?|immediately|asap|at once)\W{1,3}(?:call|ring|phone|contact)\b.{0,50}\d[\d ()+-]{6}",
                  r"\b(?:call|ring|phone|contact)\b(?: us| our)?\W{1,3}(?:urgently|immediately|asap|at once)\b.{0,50}\d[\d ()+-]{6}",
                  r"\b(?:call|ring|phone|contact)\b.{0,50}\d[\d ()+-]{6,}.{0,12}\b(?:urgently|immediately|asap|at once)\b")
_PAID = _any(r"\b(?:payments?|payee|transactions?|transfers?|purchases?|charged?|debit\w*|withdraw\w*|spent|card)\b",
             r"[$£€] ?\d")
_CARD_NUMBER = _any(r"\b(?:number|phone) on (?:the )?(?:back|your card)", r"\bback of your card\b")
# No name, and a threat that is about to come true.
_DEAR_CUT = _any(r"\bdear (?:\w+ ){0,2}(?:customer|user|client|consumer)\b.{0,60}\b(?:a/?c|ac+ounts?|card|sim|kyc|"
                 r"net ?banking|banking)\b.{0,20}\b(?:will|wil)\b.{0,12}"
                 rf"\b{_CUT}\b(?!.{{0,60}}\b(?:maintenance|request\w*|upgrade)\b)")
_ID_UPDATE = _any(r"\b(?:kyc|pan ?card|e-?kyc|aadh?aar)\b.{0,60}\b(?:updat\w*|expir\w*|pending|suspen\w*|block\w*|"
                  r"verif\w*|complete\w*|incomplete|link)\b",
                  r"\b(?:updat\w*|verif\w*|complete|submit|link)\b.{0,40}\b(?:kyc|pan ?card|e-?kyc|aadh?aar)\b")
_FAMILY = _any(r"\b(?:mum|mom|mam|mommy|mummy|dad|daddy|papa|maman)\b.{0,160}\b(?:new|temporary|different|"
               r"friend'?s|this) (?:phone|number|cell|mobile)\b",
               r"\b(?:mum|mom|mam|mommy|mummy|dad|daddy|papa)\b.{0,120}\b(?:(?:lost|broke\w*|dropped|smashed|"
               r"damaged) (?:my )?(?:phone|cell|mobile)|(?:phone|cell|mobile)(?:'s| is| has| got|"
               r" was)?(?: been)? (?:lost|broken?|smashed|damaged|stolen))\b")
_SWITCH = _any(r"\bwhats ?app\b", r"\bwa\.me\b", r"\b(?:text|message|msg|save|add|reply|contact|write)\b.{0,40}"
               r"\b(?:me|number|here|this)\b", r"\b(?:pay|money|transfer|bill|invoice)\b")
_JOB = _any(r"\b(?:part[- ]?time|online|remote|work(?:ing)? (?:from|at) home|flexible|freelance|side|simple|"
            r"easy)\b.{0,50}\b(?:jobs?|work|position|opportunity|tasks?|income)\b",
            r"\b(?:resume|cv|profile|application)\b.{0,50}\b(?:reviewed|approved|passed|recommended|selected|"
            r"shortlisted|noticed)\b", r"\b(?:complet\w*|do) (?:\w+ ){0,3}tasks?\b",
            r"\b(?:like|liked|subscribe)\b.{0,30}\b(?:youtube|videos?|channels?)\b",
            r"\b(?:recruit\w*|hiring|hr (?:manager|department|team))\b")
_DAY_PAY = _any(r"(?:[$£€₹]|\b(?:rs\.?|inr|usd|cad|aud|gbp|eur|rm|sgd)\b) ?\d[\d,.]*.{0,25}\b(?:(?:a|per|every|"
                r"each) (?:day|hour|task)|daily|hourly|day)\b", r"\b\d[\d,.]* ?/ ?-? ?day\b",
                r"\b\d[\d,.]* ?(?:[$£€₹]|(?:rs|inr|usd|cad|aud|gbp|eur|dollars|pounds|rupees)\b).{0,25}\b(?:(?:a|"
                r"per|every|each) (?:day|hour|task)|daily|/ ?day)\b",
                r"\b(?:daily|per day|a day|day'?s?)\b.{0,30}\b(?:salary|wage|income|pay|earn\w*|profit)\b.{0,30}\d",
                r"\b(?:earn|salary|wage|income|paid|get)\b.{0,30}\d[\d,.]*.{0,25}\b(?:daily|"
                r"(?:a|per|every|each) day)\b")
_JOB_ASK = _any(r"\bwhats ?app\b", r"\btelegram\b", r"\bwa\.me\b", r"\bt\.me\b",
                r"\b(?:contact|reply|add|text|message|click|join|apply)\b")
_BEQUEST = _any(r"\b(?:next of kin|inheritance|beneficiary|late (?:client|husband|father)|charity work|donat\w+|"
                r"compensation fund|business proposal|(?:lottery|promo) (?:draw|winner))\b.{0,160}\b(?:millions?|"
                r"\d{1,3}(?:,\d{3}){2}|\d+(?:\.\d+)?m)\b",
                r"\b(?:millions?|\d{1,3}(?:,\d{3}){2}|\d+(?:\.\d+)?m)\b.{0,160}\b(?:next of kin|inheritance|"
                r"beneficiary|charity work|donat\w+|compensation fund|business proposal)\b")
_TAX_BACK = _any(r"\b(?:hmrc|irs|cra|ato|income ?tax|tax)\b.{0,80}\b(?:refund|rebate|owed?|"
                 r"overpaid)\b.{0,120}\b(?:click|link|form|claim|visit|submit|follow)\b",
                 r"\b(?:error|mistake)\b.{0,40}\b(?:your )?tax\b.{0,40}\bcomplete\b.{0,40}\brefund\b",
                 r"\b(?:refund|rebate)\b.{0,60}\b(?:hmrc|irs|cra|ato|income ?tax)\b.{0,120}\b(?:click|link|form|"
                 r"claim|visit|submit|follow)\b")
_POINTS = _any(r"\b(?:rewards?|redeem|credit card|card|bonus|your)\b.{0,40}\b(?:points?|"
               r"coins)\b.{0,80}\b(?:expir\w*|redeem|convert)\b",
               r"\bworth\b.{0,30}\bexpir\w*\b.{0,60}\bpoints?\b",
               r"\bpoints? (?:are |is )?worth\b.{0,60}\b(?:expir\w*|redeem)\b")
_CLICK = _any(r"\b(?:click|tap|follow)\b.{0,30}\b(?:here|link|below|her)\b", r"\bredeem\b.{0,60}\bclick\b",
              r"\bvia (?:the )?link\b", r"\b(?:redeem|convert|cash)\b.{0,60}\b(?:here|https?)\b")
_CHANGED = _any(r"\b(?:recipient|payee|beneficiary|nominee|device|bank details|payment|transfer(?:red)?|"
                r"transaction|purchase|order|withdrawal|log ?-?in|logged|logon|signed|sign-?in|password|sim|"
                r"account|code|card|direct deposit|charged?|debited|request(?:ed)?)\b")
_NOT_ME = _any(r"\bif (?:this|it|you)\b.{0,12}(?:n't|\bnot\b).{0,20}\b(?:you|do this|make this|authori[sz]\w*|"
               r"request\w*)\b", r"\bnot you\b ?[?,]", r"\bif not,? (?:you|cancel|visit|click|tap|please)\b",
               r"\bwas ?n[o']?t you\b", r"\b(?:un|not )authori[sz]ed\b",
               r"\b(?:don't|do not|did not|didn't) recogni[sz]e\b",
               r"\bif you (?:did ?n[o']?t|did not|have not|haven't|don't|do not)\b",
               r"\bun(?:recogni[sz]ed|known|usual)\b", r"\bto cancel ?:",
               r"\bto (?:cancel|stop|decline|dispute)\b.{0,12}\b(?:payment|transaction|transfer|charge)\b",
               r"\b(?:cancel|decline) (?:this |the )?(?:request|payment|transaction|transfer|charge)\b",
               r"\bedit or cancel\b")
_BAD_ADDRESS = _any(r"\b(?:parcel|package|shipment|shipping|delivery|courier|"
                    r"post)\b.{0,120}\baddress\b.{0,60}\b(?:invalid|incomplete|incorrect|wrong|missing|unclear|"
                    r"damaged|unverified|unknown|not (?:detailed|clear|complete|valid))\b",
                    r"\b(?:invalid|incomplete|incorrect|wrong|missing|unclear|unverified|"
                    r"unknown)\b.{0,30}\baddress\b.{0,120}\b(?:parcel|package|shipment|delivery)\b")
_FIX_ADDRESS = _any(r"\b(?:update|change|correct|provide|fill in|confirm|check|modify|re-?activate|"
                    r"re-?enter)\b.{0,40}\b(?:address|information|details|it)\b", r"\b(?:check|update),? please\b")
_REFUND_LINK = _any(r"\b(?:eligible|entitled|owed?|due|pending|confirm|claim|receive|unclaimed|approved|overdue|"
                    r"issued|outstanding)\b.{0,50}\b(?:refund|rebate|reimbursement|tax return)\b",
                    r"\b(?:refund|rebate|reimbursement)\b.{0,60}\b(?:claim|accept|collect|deposit(?:ed)?|receive|"
                    r"proceed|waiting|pending)\b",
                    r"\b(?:overpaid|overcharged|overpayment|error)\b.{0,80}\b(?:refund|repayment|funds)\b",
                    r"\brefund\b.{0,60}\b(?:billing|arrived)\b", r"\b(?:has|have) been overcharged\b",
                    r"\bget (?:your|ur) (?:[$\u00a3\u20ac] ?\d[\d,.]* )?(?:\w+ ){0,3}(?:refund|rebate|reimbursement|payout)\b",
                    # A shop that recalls something puts it on its own site.
                    r"\brecall(?:s|ed)?\b.{0,260}\brefund\b", r"\brefund\b.{0,160}\brecall(?:s|ed)?\b")
# "ac2count", "BLo0ck", "b.a.n.k" and "par'cel": marks dropped inside a word to
# get past filters.
_SPLIT_WORD = re.compile(r"(?<=[a-z])[0-9'\"`*_.,-]{1,2}(?=[a-z])|(?<=\b[a-z]) (?=[a-z]\b)", re.I)

# A digit standing in for the letter it looks like, as in "B4NK".
_DIGIT_LETTER = re.compile(r"(?<=[a-z])[01345](?=[a-z])", re.I)

# The text points to a link that isn't in it: people leave the link out when
# they copy a message, or the phone cuts it off.
_LOST_LINK = _any(r"\b(?:visit|via|here|link|below|follow|website|https?|www)\b[^\w?]{0,8}$",
                  r"\w ?(?::|-?>|=)[^\w?]{0,8}$", r"\b(?:click|tap|press)\b(?: \w+){0,2} (?:here|link|below|url)\b",
                  r"\b(?:follow|via|use|using|visit|through|with|on|open) (?:the|this|our|"
                  r"your)(?: \w+){0,2} (?:link|url)\b", r"\blinks? below\b",
                  r"\b(?:claim|obtain|collect|redeem|get|review) (?:(?:it|them|your \w+) )?here\b")

_GO_THERE = _any(r"https?:", r"\bwww\.", r"\w\.[a-z]{2,6}/",
                 r"\b(?:visit|click|tap|link|via|follow|here|go to|log ?-?in|website)\b", r":\W{0,8}$")
_GO_VERB = _any(r"\b(?:visit|click|tap|follow|go to)\b")
# More stories. Each has what it is about, what is said about it close by, and
# the way it wants you to answer: a link we can't vouch for, or also a number,
# an email address or a chat app.
_MONEY_SUM = (r"(?:(?:[$£€₹]|\b(?:rs\.?|inr|usd|cad|aud|gbp|eur|rm|sgd|php|naira|ngn) ?)\d[\d,.]{0,15}|"
              r"\b\d[\d,.]{0,15} ?(?:[$£€₹]|(?:rs|inr|usd|cad|aud|gbp|eur|dollars|pounds|rupees|lakhs?|crores?)\b))")
_LINK, _REACH = "link", "reach"
_JOB_STORY, _PRIZE_STORY = "Job offer from a stranger", "Prize you didn't enter for"
_PARCEL_STORY = "Parcel with an unknown link"
# You bought it, bid for it or cashed it in already, or the courier comes to collect a return.
_DONE_DEAL = _any(r"\byou(?:'ve| have) successfully (?:claimed|purchased)\b", r"\bwon lot \d", r"\bout for pick ?up\b")
_TEXT_STORIES = (
    ("Business deal from a stranger", _REACH,
     _any(r"\b(?:business|profitable|investment) (?:deal|proposal|offer|transaction|partner(?:ship)?|opportunity)\b",
          r"\bnext of kin\b", r"\bunclaimed (?:funds?|money|estate)\b",
          r"\b(?:your|reliable|trustworthy) (?:\w+ )?partner(?:ship)?\b", r"\bcharity (?:purposes?|work)\b",
          r"\bprofitable business\b"),
     _any(r"\b(?:contact|reply|e-?mail|whats ?app|write|respond)\b"),
     "It offers you a private deal or a share of someone's money. The next step is a fee."),
    ("Easy loan from a stranger", _LINK,
     _any(r"\bloans?\b", r"\bcredit line\b"),
     _any(r"\b(?:withdraw|any credit|bad credit|blacklisted|guaranteed|no (?:paperwork|documents?|collateral)|"
          r"(?:in|within) (?:a|\d+) min\w*)\b"),
     "It offers a quick loan and its link isn't a lender's site we know. These often ask for a fee first, or take "
     "your ID and contacts."),
    ("Dating or escort offer", _REACH,
     _any(r"\b(?:friendship|(?<!speed[ -])dat+ing|escorts?)\b.{0,25}\b(?:services?|partner|club|call|chat\w*)\b",
          r"\bfeeling (?:alone|lonely)\b"),
     _any(r"."),
     "It offers dates or company from a stranger. These lead to upfront fees or blackmail."),
    ("Government message with an unknown link", _LINK,
     _any(r"\b(?:irs|hmrc|cra|ato|dvla|dmv|nhs|gov ?-?uk|my ?-?gov|service ?gov|medicare|cent(?:re|er)link|"
          r"service canada|inland revenue|income[ _-]?tax|revenue (?:agency|service|authority)|government(?!(?:[ -]issued)? (?:photo )?(?:ids?|identification)\b)|"
          r"department of (?:health|labou?r)|dept\.? of labou?r|unemployment|social security|ministry|customs|"
          r"immigration|sars|energy bills? support)\b"),
     _any(r"\b(?:refund|rebate|payment|reimbursement|relief|grant|eligible|entitled|granted|apply|claim|error|"
          r"missing|fail(?:ed|ure)|lawsuit|penalt\w+|fined?|update|verify|important|urgent|messages?|"
          r"notifications?|inbox|contact you|close contact|recalculat\w+|deposit|demand|discount\w*)\b"),
     "It says it's from the government, and its link isn't a government site we know. Open the government's own "
     "site yourself to check."),
    ("Health notice with an unknown link", _LINK,
     _any(r"\b(?:covid\w*|cov-?\s?19|omicron|corona ?virus|pcr|variant|vaccinated|tested positive|"
          r"test(?:ing)? kits?)\b"),
     _any(r"\bcontact with\b", r"\bin contact\b", r"\bexposed to\b",
          r"\b(?:eligible|apply|order|book|mandatory|fined?|relief|payment|claim|pass)\b"),
     "It's a notice about your health or a test, and its link isn't a health service site we know. Open your health "
     "service's own site yourself to check."),
    (_PRIZE_STORY, _REACH,
     _any(r"\b(?:you(?:'ve|'re| have| are| were|r)?|ur?|number|no\.?|mobile|mob|customer ?id\S*|phone|"
          r"application) (?:\w+ ){0,4}?(?:w[o0]n|winner|wins?|awarded|selected|chosen|picked|rewarded)\b",
          r"\b(?:lottery|jackpot|lucky (?:day|draw|winner)|prize|unclaimed|"
          r"(?:1st|2nd|3rd|4th|first|second|third) (?:place|prize)|(?:lucky )?winner|free gift|"
          r"(?:our|the|a) draw)\b", r"\bcongrat\w*\b(?!.{0,120}\b(?:loan|credit card|pre-?approved)\b)"),
     _any(r"\b(?:prize|gift|reward|voucher|cash|award|draw|bonus|lottery|iphone|samsung|car|lakhs?|crores?|million|"
          r"giveaway|funds?|points|camera|holiday|tv|television|laptop|macbook|ipad|airpods|play ?station|ps5|trip|cruise)\b", _MONEY_SUM),
     "It says you won or were picked for something you didn't enter. The next step is a fee or your bank details."),
    (_JOB_STORY, _REACH,
     _any(r"\b(?:jobs?|j0b|hiring|workers?|vacanc(?:y|ies)|interview|salary|wages?|work(?:ing)? (?:from|at) home|"
          r"work online|in our company|position|part[- ]?time|recruit\w*|resume|cv|applicant|joining|employment)\b"),
     _any(r"\b(?:shortlisted|selected|approved|passed|successful|match(?:ed|es)?|urgent(?:ly)?)\b",
          r"\b(?:salary|wages?|earn\w*|pay|income|get|getting)\b.{0,30}\d{3}"),
     "It offers you work you may not have asked for and wants you to go on in a chat or on a site we don't know. "
     "Look the company up yourself, and never pay or give ID to get a job."),
    ("Easy money offer", _REACH,
     _any(r"\b(?:invest\w*|trading|forex|crypto\w*|bitcoin|btc|usdt|stock (?:tips|market|group)|intraday|option|"
          r"commission)\b"),
     _any(r"\b(?:daily|guaranteed|risk[- ]free|double|sure ?shot|per day|earn|profits?|(?<!tax )returns?)\b.{0,60}(?:\d|"
          r"\b(?:join|group|whats ?app|telegram|now)\b)",
          r"\b(?:join|group)\b.{0,60}\b(?:whats ?app|telegram|free|vip)\b"),
     "It promises easy profit from an investment or trading group. These groups take the money you put in."),
    ("Stranger with an unknown link", _LINK,
     _any(r"\b(?:new|missed|unread|unheard|received|got|have|incoming|1|2|"
          r"3) (?:\w+ ){0,3}(?:voi\W?ce?\W{0,2}(?:e?-?mail|message|msg)|mms)\b", r"\bvoi\W?ce?[- ]message\b",
          r"\bmy (?:pics?|photo gallery)\b",
          r"\b(?:private|naked|you in(?: this)?|unbelievable|leaked) (?:\w+ )?(?:photos?|pictures?|pics?|video)\b",
          r"\b(?:still|item|house|property|stil) (?:\w+ ){0,3}available\b",
          r"\binterested (?:in|about) (?:your|this|the) (?:\w+ )?(?:post|ad|item|house|property|listing)\b",
          r"\b(?:item|house|property|post|prop) (?:\w+ ){0,3}(?:on|from) (?:your |the )?(?:fb|f ?\.?b|facebook|"
          r"marketplace)\b",
          r"\b(?:sexy|lonely|horny|hot (?:girls?|women|singles?)|meet (?:up|me)|(?<!speed[ -])dating|wanna chat|check me out)\b"),
     _any(r"."),
     "It uses a message, photo or a question from someone you don't know to get you to open a link. If you don't "
     "know the sender, don't open it."),
    ("Payment to sort out with an unknown link", _LINK,
     _any(r"\b(?:travel fee|violation|e-?challan|unpaid trip|payment|direct debit|bill(?:ing)?|invoice|balance|"
          r"charges?|toll|motorway|vehicle|subscription|postage|shipping|customs|duty|duties|depot fee)\b"),
     _any(r"\b(?:fail(?:ed|ure)|declined|rejected|overdue|over due|unable to|not able to|could ?n[o']t|"
          r"unsuccessful|unpaid|outstanding|without paying|litigation|unless|avoid|penalt\w+|fined?|cancell?ation|"
          r"returned)\b"),
     "It says a payment failed or is late, and its link isn't a site we know to be official. Check your bill in "
     "the company's own app."),
    ("Account problem with an unknown link", _LINK,
     _any(r"\b(?:accounts?|a/?c|card|wallet|log ?-?in|sign ?-?in|security|online banking|banking|identity|profile|"
          r"credentials?|bank details|personal (?:details|information|records)|contact details|"
          r"(?:mobile|phone) number|your information|(?:your|confirm|correct) details|membership|authentication|"
          r"selfie|terms (?:and|&|of) \w+|(?:phone|device)(?= (?:\w+ ){0,3}(?:compr\w*ised|infected|hacked))|"
          r"firmware|metamask|ledger|direct deposit|withdrawal)\b"),
     _any(r"\b(?:suspicious|unusual|unknown|irregular|attempts?|attempted|compromised|re-?sync|missing|vulnerab\w+|"
          r"locked|frozen|disabled|on hold|a hold|hold has|no longer verified|too many reports|otherwise|limited|"
          r"jammed|alarming|temporary lock|reported|abusive|infected|hacked|comprimised|unless|fraud|take action|"
          r"deadline|resume|id and|accept|deactivated|breach|unlock|restore|recover|re-?validat\w+|"
          r"(?:needs?|requires?|awaiting) (?:\w+ )?(?:validation|verification))\b",
          r"\b(?:verify|validate|confirm|update|upgrade|re-?activate|secure|authenticate|synchroni[sz]e|review|"
          r"amend|complete|submit)\b(?: \w+){0,2} \b(?:your|their|you|it|now|here|via|at|immediately|below|account|"
          r"details|identity|wallet|card)\b", r"\b(?:verify|secure) ?(?:here|now|at|via|below)?\W{0,4}$"),
     "It says something is wrong with an account or card, and its link isn't a site we know to be official. Open "
     "the company's own app to check."),
    ("Account problem with an unknown link", _LINK,
     _any(r"\b(?:cloud|storage|backup|drive)\b.{0,60}\b(?:overdue|expired?|full|unpaid|failed|past due|suspended|blocked|locked)\b"),
     _any(r"\b(?:(?:set|scheduled|going|about|due) to|will) (?:be )?(?:permanently )?(?:erased?|deleted?|removed?|wiped?|lost)\b"),
     "It says your files are about to be deleted, and its link isn't a site we know to be official. Open your phone's own "
     "settings to check your storage."),
    ("Payment to sort out with an unknown link", _LINK,
     _any(r"\bfines? on (?:record|file)\b", r"\byou (?:still )?have (?:a|an) (?:\w+ )?fine\b"),
     _any(r"\b(?:court|legal (?:proceedings?|action)|licen[cs]e|prosecut\w*|warrant)\b"),
     "It says you have a fine, and its link isn't a site we know to be official. Look up the court's or the city's number "
     "yourself and ask."),
    (_PARCEL_STORY, _LINK,
     _any(r"\b(?:parcel|package|packet|shipment|consignment|courier|post ?office|depot|item|"
          r"(?:re-?)?deliver(?:y|ed|ing)?)\b"),
     _any(r"\b(?:missed you|re-?schedul\w+|rearrange|unable|could ?n[o']t|cannot|can ?not|can't|failed|tried|"
          r"attempt\w*|held|stuck|returned?|sent back|address|missing|fees?|costs?|duty|duties|customs|"
          r"instructions|confirm|arrange|unpaid|no ?(?:one|body)|book|stopped|resolve|withheld|action required|"
          r"undelivered|unsuccessful\w*|pending delivery|update your|urgent|resolve the)\b"),
     "It says a parcel needs something from you, and its link isn't a courier's site we know. Track the parcel on "
     "the courier's own site instead."),
    ("Money on offer with an unknown link", _LINK,
     _any(_MONEY_SUM,
          r"\b(?:free (?:gift|data|\w+ data)|gift card|cash ?back|voucher|(?:little|nice) (?:gift|freebie))\b",
          r"\b(?:free|giving) .{0,20}\b(?:data|calls|internet|subscription)\b"),
     _any(r"\b(?:outage|compensat\w+|make up for|apologi\w+|goodwill|overcharg\w+|mistake|survey|"
          r"deposit(?:ed)? (?:your|the)|accept|claim|you(?:'re| are) (?:\w+ )?(?:entitled|eligible)|"
          r"can be credited|stimulus|relief|sent you|waiting|(?:here's a|with a|returning|sends? you|offer of)|"
          r"received (?:a|an|your) (?:\w+ )?(?:deposit|payment|transfer|reimbursement)|withdraw|activate offer|"
          r"register|download this app)\b"),
     "It offers you money and its link isn't a site we know to be official. Real refunds and credits arrive by "
     "themselves."),
)
# The company a text says it is from, written the way senders label themselves:
# the name first, then a colon, a dash or brackets.
_COMPANY = (r"(?:hsbc|lloyds|halifax|barclays|nat ?west|santander|nationwide|monzo|revolut|tsb|rbs|wells ?fargo|"
            r"bank ?of ?america|bofa|chase|citi(?:bank)?|capital ?one|us ?bank|pnc|navy ?federal|venmo|cash ?app|"
            r"zelle|paypal|westpac|comm ?bank|anz|nab|asb|bnz|kiwibank|rbc|td|bmo|cibc|scotiabank|tangerine|"
            r"desjardins|interac|dbs|posb|ocbc|uob|aib|royal ?mail|hermes|evri|dpd|au(?:s|st|stralia)? ?post|"
            r"an ?post|usps|fedex|ups|dhl|canada ?post|purolator|rogers|telus|fido|verizon|at&t|t-?mobile|vodafone|"
            r"ee|o2|optus|telstra|netflix|amazon|apple(?! tree)|facebook|instagram|whats ?app|microsoft|binance|coinbase|"
            r"metamask|ledger|trezor|luno|kucoin|okx|huobi|gcash|linkt|e-?flow|e-?z ?-?pass|walmart|costco|tesco|"
            r"argos)")
_LABEL = re.compile(rf"^\W{{0,4}}(?:(?:from|alert|dear|msg|frm|urgent|notice)\W{{1,3}})?({_COMPANY})(?: (?:alerts?|"
                    rf"notices?|security|support|bank|msg|free msg|group|uk|"
                    r"canada|team|updates?|online|warning|wireless|service|notification)){0,3}\W{0,2}[:\-\];,.>*!]",
                    re.I)
# Names we know, and the government's.
_KNOWN_NAME = _any(rf"\b{_COMPANY}\b", r"\b(?:" + "|".join(sorted(BRANDS)).replace("apple", "apple(?! tree)") + r")\b",
                   r"\b(?:cra|irs|hmrc|ato|dvla|dmv|nhs|cbsa|ssa|usps|gov|government|service (?:canada|ontario)|revenue|"
                   r"tax|police|rcmp|opp|court|customs|immigration|border|passports?|ministry|department|"
                   r"social security|medicare|centrelink|mygov|interac|visa|mastercard|google|outlook)\b")
_CONTACT = _any(r"(?<!\d)\+?\d(?:[ ()-]{0,2}\d){7,13}(?!\d)", _DOTTED, r"[\w.+-]{1,40}@[\w-]{1,40}\.\w", r"\bwhats ?app\b",
                r"\btelegram\b", r"\b(?:wa|t)\.me\b", r"\b(?:submit|send|fill)\b.{0,20}\bdetails?\b",
                r"\bcontact (?:us|me)\b", r"\bhelp ?line\b", r"\bregi?s?tration (?:charges?|fees?|charg\w+)\b",
                r"\b(?:send|text|txt|sms|reply)\b.{0,30}\bto:? ?\d{4,6}\b",
                r"\b(?:e-?mail|send|reply)\b.{0,60}\bto\W{0,4}$")
_CODE_ASK = _any(r"\b(?:send|forward|give|tell|read|share|text) (?:me|us|it|that|back)\b.{0,30}\b(?:verification|"
                 r"login|log-in|6[- ]digit|sms|security|instagram|facebook|"
                 r"whats ?app)?\b.{0,20}\bcode\b.{0,80}\b(?:mistake|accident\w*|instagram|facebook|whats ?app|"
                 r"sent (?:to )?you(?:r)?)\b",
                 r"\b(?:instagram|facebook|whats ?app)\b.{0,160}\bhelp me (?:to )?(?:receive|get|log ?in|recover)\b",
                 r"\b(?:mistake|accident\w*|instagram|facebook|whats ?app)\b.{0,100}\b(?:send|forward|give|tell|"
                 r"read) (?:me|us|it)\b.{0,30}\bcode\b")
_CODE_BACK = _any(r"\b(?:digit|verification|security|login|log-in|sms|sent you)\b.{0,60}\bcode\b.{0,120}\b(?:send|"
                  r"forward|pass|text|give|tell) (?:it|that|them|me)\b.{0,12}\b(?:to me|back|me|us|code)\b",
                  r"\brequest the code\b.{0,40}\b(?:text|send) it\b",
                  r"\bsent you\b.{0,30}\b(?:digits?|verification|security|log-?in|sms|activation|registration|"
                  r"confirmation)\b.{0,12}\bcode\b.{0,40}\bby mistake\b")
_WHO = (r"(?:(?:full |your )?names?|age|sex|gender|occu\w*|job|country|state|add(?:s|ress)?|"
        r"(?:mobile|mob|phone|tel)(?: ?(?:no|number)\b)?\.?|e-?mail(?: id)?|number)")
_WHO_LIST = re.compile(rf"\b{_WHO}\b(?:[ ,./&:;]{{1,4}}(?:and |your )?{_WHO}\b){{2,12}}", re.I)
_WHO_ODD = _any(r"\b(?:age|sex|gender|occu\w*)\b")
# A school or club that signs people up asks for a name and an age too.
_SIGN_UP = _any(r"\b(?:child(?:ren)?|kids?|sons?|daughters?|players?|campers?|students?|pupils?|roster|team|club|"
                r"coach|camp|class|lessons?|field trip|carpool)(?:'?s)?\b")
_FOR_MONEY = _any(r"\b(?:prize|won|winn?er|winning|claim|award\w*|lottery|draw|grants?|funds?|loans?|jobs?|salary|"
                  r"hiring|employ\w*|vacanc\w+|gift|reward|bank|account)\b", r"[$£€₹] ?\d")
_WHO_SEND = _any(r"\b(?:send|reply|text|txt|sms|submit|give|forward|e-?mail|mail|provide|contact|fill|whats ?app|"
                 r"need|requir\w+|call|write)\b")
_BANK_ASK = _any(r"\b(?:send|reply with|provide|submit|give|verify|forward)\b.{0,40}\b(?:bank|account|a/?c|routing|"
                 r"card) (?:account )?(?:details?|info\w*|no\b|numbers?)")
_BANK_WHY = _any(r"\b(?:refund|claim|prize|won|grant|funds?|award\w*|release|remittance|give ?away)\b")
_STUCK = _any(r"\b(?:wrong|lost my|forgot my|left my) (?:bank )?(?:card|wallet|purse)\b",
              r"\b(?:in|into) an accident\b", r"\bstranded\b", r"\bcard (?:isn't|is not|not|won't) work\w*\b")
_SEND_NOW = _any(r"\b(?:send|transfer|lend|deposit)\b.{0,60}\d.{0,140}\b(?:bsb|acc(?:ount)?|sort code|iban|a/c)\b")
_ERRAND = _any(r"\bgift ?cards?\b.{0,160}\b(?:scratch|codes?|reimburse\w*|irs|arrest\w*|warrant)\b",
               r"\b(?:can|could|would|will|need|want) you\b.{0,120}\bgift ?cards?\b.{0,160}\b(?:staff|clients?|employees?)\b",
               r"\bi(?:'d| would| do| really)? (?:need|want|like)\b.{0,80}\bgift ?cards?\b.{0,160}\b(?:staff|clients?|employees?)\b",
               r"\birs\b(?!.{0,30}\b(?:never|not|\w+n't) (?:\w+ ){0,2}(?:ask|accept|take|want|demand|request|require)).{0,200}\bgift ?cards?\b", r"\b(?:staffs?|employees?|clients?)\b.{0,200}\bstore run\b",
               r"\b(?:staffs?|employees?|clients?)\b.{0,200}\b(?:buy|purchas\w*|grab|need|surpris\w*|"
               r"get (?:me|us|them|some|a few|\d+))\b.{0,60}\bgift ?cards?\b",
               r"\bavailable (?:at the moment|right now)\b.{0,60}\b(?:task|errand)\b",
               r"\btask for you\b.{0,40}\bavailable\b")
# The code of a door or a game lets nobody into your account.
PLACE_CODE = (r"\bcodes? (?:is )?(?:for|to|on|of|off) (?:the|our|your|my|this|that|a) (?:[\w-]+ ){0,2}?(?:doors?|gates?|gym|pool|garage|building|lobby|cottage|cabin|"
              r"airbnb|flat|safe|lockers?|lock ?box|storage|bike|wi-?fi|router|modem|alarm|elevator|lift|washroom|bathroom|toilet|laundry|parking|car ?park|shed|clubhouse|"
              r"tickets?|show|concert|gig|match|game|class|meeting|quiz|kahoot)\b")
_PLACE_CODE = _any(PLACE_CODE)
_YOUR_CODE = _any(r"\b(?:verif\w+|security|log-?in|sign-?in|(?:6|six)[- ]digits?|whats ?app|instagram|facebook|bank\w*)\b")
# "The code for the tickets that I sent to your phone" is no ticket code, whatever they call it.
FROM_THEM = _any(r"\b(?:i|we)(?:'ve|'m|'re)?(?: (?:have|had|just|already|only|am|are|accident\w*|mistakenly))* (?:sent|send|sending|text|texted|texting)\b",
                 r"\bby (?:mistake|accident|error)\b", r"\b(?:accident\w*|mistakenly)\b", r"\b(?:to|on) (?:your|ur) (?:phone|number|cell|mobile)\b")
# Said at a counter or a door, where nobody far away can use it.
# "Tell me the code or your parcel stays at the desk" is somebody far away.
_IN_PERSON = _any(r"\b(?:give|show|tell|read)\b(?:(?! (?:so|or|then|and|before|until|otherwise)\b)[^.,!?]){0,60} at (?:the|our) (?:\w+ ){0,2}"
                  r"(?:counter|desk|door|till|store|gate|window|entrance)\b")
_MONEY_WAITS = _any(r"\b(?:collect|claim|release|receive|get|unlock|pay|cancel) (?:\w+ ){0,3}?(?:money|cash|refund\w*|funds?|prizes?|payments?|payout|winnings|rewards?|fines?)\b")
_REOPEN = _any(r"\b(?:reply|respond)\b.{0,25}\b(?:y|yes|1|ok)\b.{0,60}\b(?:exit|close|re-?open|open(?! (?:your|the) (?:\w+ ){0,2}(?:locker|gate|door)\b)|activate|"
               r"copy)\b.{0,60}\b(?:link|message|text|sms|safari|browser)\b")
_ROAD = _any(r"\b(?:tolls?(?![ -]?free)|expressway|motorway|parking|speeding|traffic|linkt|e-?z ?-?pass|sun ?pass|road)\b")
_ROAD_LATE = _any(r"\b(?:unpaid|overdue|outstanding|past due)\b")
_ROAD_THREAT = _any(r"\b(?:avoid|penalt\w+|blacklist\w*|suspen\w+|immediately|late fees?|fine charge|coming)\b")
_PAID_LINE = _any(r"\b\d+(?:\.\d+)? ?p(?:pm|ence)? ?(?:/|per )? ?(?:min\w*|msg\w*|message|text|call)?\b",
                  r"£\d+(?:\.\d+)? ?(?:/|per ?)(?:min|msg|wk|week)\w*", r"\b09\d{9}\b")
_PAID_LURE = _any(r"\b(?:win|won|winner|awarded|prize|claim|dating|sexy?|chat|fancies|secret\w*|fantas\w+|"
                  r"ringtones?|waiting|entry|rude)\b")

# Real sites that text people links, on top of the lists above. Only texts use this one.
TEXT_SITES = (
    "gov.sg", "gov.in", "nic.in", "gov.ie", "revenue.ie", "gov.za", "nhs.uk", "gov.ph", "gov.my", "europa.eu",
    "gov.scot", "gov.wales", "bank.in", "icicibank.com", "hdfcbank.com", "hdfcbk.io", "sbi.co.in", "onlinesbi.sbi",
    "axisbank.com", "kotak.com", "yesbank.in", "paytm.com", "hsbc.co.uk", "hsbc.com", "lloydsbank.co.uk",
    "lloydsbank.com", "halifax.co.uk", "barclays.co.uk", "natwest.com", "rbs.co.uk", "santander.co.uk",
    "santander.com", "nationwide.co.uk", "monzo.com", "revolut.com", "starlingbank.com", "tsb.co.uk",
    "metrobankonline.co.uk", "uk.virginmoney.com", "aib.ie", "bankofireland.com", "dbs.com.sg", "dbs.com", "ocbc.com",
    "uob.com.sg", "maybank2u.com.my", "cimb.com", "nedbank.co.za", "fnb.co.za", "absa.co.za", "standardbank.co.za",
    "capitecbank.co.za", "pnc.com", "navyfederal.org", "truist.com", "tdbank.com", "ally.com", "citibank.com",
    "asb.co.nz", "bnz.co.nz", "kiwibank.co.nz", "bendigobank.com.au", "ing.com.au", "stgeorge.com.au", "zellepay.com", "zelle.com",
    "wise.com", "klarna.com", "afterpay.com", "ledger.com", "kraken.com", "crypto.com", "okx.com", "kucoin.com",
    "luno.com", "gcash.com", "airtel.in", "jio.com", "myvi.in", "vodafone.co.uk", "vodafone.com", "ee.co.uk",
    "o2.co.uk", "three.co.uk", "bt.com", "sky.com", "giffgaff.com", "eir.ie", "telstra.com", "telstra.com.au",
    "optus.com.au", "singtel.com", "vodacom.co.za", "mtn.co.za", "telkom.co.za", "vzw.com", "t-mo.co", "xfinity.com",
    "myhermes.co.uk", "dpd.com", "dpd.ie", "gls-group.eu", "parcelforce.com", "yodel.co.uk", "inpost.co.uk",
    "ontrac.com", "lasership.com", "startrack.com.au", "nzpost.co.nz", "singpost.com", "aramex.com", "bluedart.com",
    "delhivery.com", "loomis-express.com", "a.co", "flipkart.com", "myntra.com", "walmart.com", "walmart.ca",
    "bestbuy.ca", "bestbuy.com", "costco.ca", "costco.com", "costcobusinesscentre.ca", "theupsstore.ca", "theupsstore.com", "tesco.com", "argos.co.uk", "shoppersdrugmart.ca",
    "walgreens.com", "cvs.com", "linkt.com.au", "eflow.ie", "e-zpassny.com", "hydroone.com", "hydroottawa.com",
    "enbridgegas.com", "ticketmaster.com", "ticketmaster.ca", "opentable.com", "opentable.ca", "spotify.com",
    "airbnb.com", "booking.com", "expedia.com", "lyft.com",
    "anz.com", "anz.co.nz", "rbcroyalbank.com", "anpost.ie", "dhl.de", "verizonwireless.com", "apple.co", "aka.ms",
    "amzn.to", "huobi.com", "htx.com",
    # Couriers, health services, provinces, insurers, transit and shops in Canada.
    "dhl", "uniuni.com", "dragonflyshipping.ca", "gls-canada.com", "nationex.com", "icscourier.ca", "fleetoptics.ca",
    "gobolt.com", "trexity.com", "tforcelogistics.com", "albertahealthservices.ca", "ahs.ca", "bccdc.ca",
    "healthlinkbc.ca", "fraserhealth.ca", "vch.ca", "islandhealth.ca", "interiorhealth.ca", "northernhealth.ca",
    "saskhealthauthority.ca", "sharedhealthmb.ca", "nshealth.ca", "horizonnb.ca", "ottawapublichealth.ca",
    "ontariohealth.ca", "lifelabs.com", "dynacare.ca", "novascotia.ca", "gnb.ca", "princeedwardisland.ca",
    "gov.nl.ca", "gov.mb.ca", "manitoba.ca", "saskatchewan.ca", "yukon.ca", "gov.nu.ca", "icbc.com", "prestocard.ca",
    "octranspo.com", "metrolinx.com", "gotransit.com", "viarail.ca", "ttc.ca", "translink.ca", "aircanada.com",
    "westjet.com", "flyporter.com", "mysunlife.ca", "sunlife.ca", "sunlife.com", "manulife.ca", "canadalife.com", "greenshield.ca",
    "rexall.ca", "instacart.ca", "instacart.com", "skipthedishes.com", "torontohydro.com", "alectrautilities.com",
    "bchydro.com", "hydroquebec.com", "fortisbc.com", "goodlifefitness.com", "cineplex.com", "costcotravel.ca",
    # Phone and internet companies people get texts from.
    "publicmobile.ca", "luckymobile.ca", "chatrwireless.com", "videotron.com", "fizz.ca", "shaw.ca", "sasktel.com",
    "eastlink.ca", "cogeco.ca", "teksavvy.com", "xplore.ca", "mintmobile.com", "cricketwireless.com", "visible.com",
    "boostmobile.com", "metrobyt-mobile.com", "usmobile.com", "consumercellular.com", "spectrum.com", "cox.com",
    "voxi.co.uk", "smarty.co.uk", "virginmedia.com", "talktalk.co.uk", "plus.net", "tescomobile.com", "lebara.co.uk",
    "amaysim.com.au", "spark.co.nz", "one.nz", "2degrees.nz", "skinny.co.nz",
    # Canadian cities. Ottawa, Toronto and Montreal are with the governments above.
    "mississauga.ca", "brampton.ca", "hamilton.ca", "london.ca", "guelph.ca", "kitchener.ca", "waterloo.ca",
    "calgary.ca", "edmonton.ca", "vancouver.ca", "surrey.ca", "winnipeg.ca", "regina.ca", "saskatoon.ca",
    "halifax.ca", "laval.ca", "gatineau.ca", "ville.quebec.qc.ca",
    # Companies and lotteries whose site isn't called what they call themselves.
    "sceneplus.ca", "postcodelottery.co.uk", "airbnb.ca", "airbnb.co.uk", "vrbo.com",
    "neofinancial.com", "tdinsurance.com", "medaviebc.ca", "easypark.ca", "easypark.com", "originenergy.com.au",
    "stwater.co.uk", "nationalgridus.com", "nationalgrid.com", "dickssportinggoods.com", "nsandi.com",
    "national-lottery.co.uk", "playnow.com", "bclc.com", "olg.ca", "alc.ca", "wclc.com", "lotoquebec.com",
    "princessmargaretlotto.com", "workbc.ca",
    # Power, gas and water companies.
    "coned.com", "pge.com", "sce.com", "sdge.com", "socalgas.com", "duke-energy.com", "fpl.com",
    "dominionenergy.com", "xcelenergy.com", "comed.com", "pseg.com", "eversource.com", "aep.com",
    "georgiapower.com", "entergy.com", "centerpointenergy.com", "dteenergy.com", "consumersenergy.com", "ladwp.com",
    "austinenergy.com", "peco.com", "pepco.com", "bge.com", "octopus.energy", "britishgas.co.uk", "edfenergy.com",
    "eonnext.com", "eonenergy.com", "ovoenergy.com", "scottishpower.co.uk", "thameswater.co.uk",
    "unitedutilities.com", "yorkshirewater.com", "anglianwater.co.uk", "southernwater.co.uk", "wessexwater.co.uk",
    "southwestwater.co.uk", "nwl.co.uk", "reliancehomecomfort.com", "enercare.ca",
    # More banks and insurers.
    "regions.com", "huntington.com", "key.com", "53.com", "mtb.com", "citizensbank.com", "usaa.com", "sofi.com",
    "chime.com", "synchrony.com", "creditkarma.com", "americanexpress.com", "vancity.com", "meridiancu.ca",
    "coastcapitalsavings.com", "laurentianbank.ca", "manulifebank.ca", "pcfinancial.ca", "koho.ca", "questrade.com",
    "firstdirect.com", "co-operativebank.co.uk", "tescobank.com", "sainsburysbank.co.uk", "aviva.co.uk",
    "axa.co.uk", "directline.com", "admiral.com", "lv.com", "hastingsdirect.com", "theaa.com", "rac.co.uk",
    "statefarm.com", "geico.com", "progressive.com", "allstate.com", "allstate.ca", "libertymutual.com",
    "farmers.com", "nationwide.com", "travelers.com", "aetna.com", "cigna.com", "uhc.com", "humana.com",
    "anthem.com", "intact.ca", "belairdirect.com", "aviva.ca", "cooperators.ca", "wawanesa.com", "sonnet.ca",
    "economical.com", "bluecross.ca", "ab.bluecross.ca", "pac.bluecross.ca", "caa.ca", "caasco.com",
    # Shops and restaurants.
    "target.com", "homedepot.com", "homedepot.ca", "lowes.com", "rona.ca", "canadiantire.ca", "sportchek.ca",
    "marks.com", "indigo.ca", "sephora.com", "sephora.ca", "ulta.com", "macys.com", "nordstrom.com", "kohls.com", "gap.com",
    "gapcanada.ca", "oldnavy.com", "nike.com", "adidas.ca", "adidas.com", "lululemon.com", "hm.com", "zara.com",
    "uniqlo.com", "wayfair.com", "wayfair.ca", "staples.com", "staples.ca", "loblaws.ca", "nofrills.ca",
    "realcanadiansuperstore.ca", "pcoptimum.ca", "metro.ca", "sobeys.com", "petsmart.com", "petsmart.ca",
    "petvalu.com", "petvalu.ca", "chewy.com", "leons.ca", "thebrick.com", "structube.com", "roots.com", "jdsports.co.uk",
    "decathlon.com", "kroger.com", "publix.com", "safeway.com", "wholefoodsmarket.com", "traderjoes.com",
    "lidl.co.uk", "boots.com", "superdrug.com", "specsavers.co.uk", "sainsburys.co.uk", "asda.com", "morrisons.com",
    "ocado.com", "waitrose.com", "johnlewis.com", "marksandspencer.com", "next.co.uk", "screwfix.com", "ikea.com",
    "currys.co.uk", "very.co.uk", "asos.com", "londondrugs.com", "jeancoutu.com", "pharmasave.com", "dominos.com",
    "dominos.ca", "dominos.co.uk", "pizzapizza.ca", "pizzahut.com", "pizzahut.ca", "timhortons.ca", "starbucks.com",
    "starbucks.ca", "mcdonalds.com", "chipotle.com", "subway.com", "hellofresh.ca", "hellofresh.com",
    "makegoodfood.ca", "chefsplate.com", "deliveroo.co.uk", "just-eat.co.uk", "ubereats.com", "grubhub.com",
    # Travel, parking and tolls.
    "thetrainline.com", "nationalrail.co.uk", "easyjet.com", "ryanair.com", "britishairways.com", "jet2.com",
    "tui.co.uk", "united.com", "delta.com", "aa.com", "southwest.com", "jetblue.com", "alaskaair.com",
    "airtransat.com", "flyflair.com", "flyfrontier.com", "suncountry.com", "amtrak.com", "greyhound.com",
    "flixbus.com", "marriott.com", "hilton.com", "ihg.com", "hyatt.com", "hotels.com", "enterprise.com",
    "enterprise.ca", "hertz.com", "avis.com", "budget.com", "communauto.com", "paybyphone.com", "parkmobile.io",
    "ringgo.co.uk", "justpark.com", "indigoneo.ca", "honkmobile.com", "greenp.com", "thetollroads.com",
    "bayareafastrak.org", "ntta.org", "txtag.org", "sunpass.com",
    # Health plans, benefits and work injury boards that states and provinces run on sites of their own.
    "wahealthplanfinder.org", "wahbexchange.org", "washingtonconnection.org", "coveredca.com", "pennie.com", "mnsure.org",
    "mahealthconnector.org", "accesshealthct.com", "connectforhealthco.com", "healthsourceri.com", "dchealthlink.com",
    "bewellnm.com", "nevadahealthlink.com", "yourhealthidaho.org", "benefitscal.com", "getcalfresh.org",
    "yourtexasbenefits.com", "ebtedge.com", "connectebt.com", "uimn.org", "myflfamilies.com", "myflorida.com", "state.pa.us",
    "ehealthsask.ca", "wsib.ca", "worksafebc.com", "wcb.ab.ca",
    # Universities and colleges. Only accredited American ones get a .edu name.
    "edu", "ac.uk", "utoronto.ca", "ubc.ca", "mcgill.ca", "uottawa.ca", "carleton.ca", "yorku.ca", "uwaterloo.ca",
    "queensu.ca", "uwo.ca", "mcmaster.ca", "torontomu.ca", "ualberta.ca", "ucalgary.ca", "sfu.ca", "uvic.ca",
    "concordia.ca", "umontreal.ca", "ulaval.ca", "uqam.ca", "usherbrooke.ca", "polymtl.ca", "dal.ca", "smu.ca",
    "acadiau.ca", "stfx.ca", "unb.ca", "mun.ca", "umanitoba.ca", "uwinnipeg.ca", "usask.ca", "uregina.ca", "uwindsor.ca",
    "uoguelph.ca", "brocku.ca", "trentu.ca", "lakeheadu.ca", "laurentian.ca", "ontariotechu.ca", "wlu.ca",
    "georgebrown.ca", "humber.ca", "centennialcollege.ca", "sheridancollege.ca", "algonquincollege.com", "bcit.ca",
    "sait.ca", "nait.ca", "mohawkcollege.ca", "conestogac.on.ca", "fanshawec.ca",
    # Charities.
    "redcross.ca", "redcross.org", "redcross.org.uk", "unicef.ca", "unicef.org", "unicef.org.uk", "cancer.ca",
    "cancer.org", "cancerresearchuk.org", "sickkidsfoundation.com", "unitedway.ca", "unitedway.org", "centraide.ca",
    "salvationarmy.ca", "salvationarmyusa.org", "salvationarmy.org.uk", "stjude.org", "macmillan.org.uk",
    "bhf.org.uk", "oxfam.org.uk", "oxfam.ca", "rspca.org.uk", "rnli.org", "blood.ca", "redcrossblood.org",
    "blood.co.uk", "terryfox.org", "heartandstroke.ca", "worldvision.ca", "foodbankscanada.ca", "dailybread.ca",
    "feedingamerica.org", "habitat.ca", "habitat.org", "wwf.ca", "wwf.org.uk", "ageuk.org.uk", "barnardos.org.uk",
    "savethechildren.org.uk", "savethechildren.ca", "shelter.org.uk", "mariecurie.org.uk", "nationaltrust.org.uk",
    "parkrun.org.uk",
    # Health, schools, recruiters, gyms and cinemas.
    "kp.org", "kaiserpermanente.org", "labcorp.com", "questdiagnostics.com", "zocdoc.com", "getmaple.ca",
    "mychart.com", "mychart.org", "uhn.ca", "sunnybrook.ca", "sickkids.ca", "cheo.on.ca", "ottawahospital.on.ca",
    "bupa.co.uk", "patientaccess.com", "tdsb.on.ca", "tcdsb.org", "peelschools.org", "ocdsb.ca", "yrdsb.ca",
    "dpcdsb.org", "hdsb.ca", "cbe.ab.ca", "epsb.ca", "vsb.bc.ca", "parentpay.com", "parentmail.co.uk",
    "roberthalf.com", "randstad.com", "randstad.co.uk", "adecco.com", "adecco.ca", "adecco.co.uk", "hays.com",
    "hays.co.uk", "manpower.com", "manpower.ca", "kellyservices.com", "michaelpage.co.uk", "michaelpage.ca",
    "aerotek.com", "puregym.com", "thegymgroup.com", "anytimefitness.com", "planetfitness.com", "davidlloyd.co.uk",
    "ymcagta.org", "landmarkcinemas.com", "odeon.co.uk", "myvue.com", "cineworld.co.uk", "amctheatres.com",
    "adt.com", "ring.com", "vivint.com", "minto.com", "capreit.ca", "servicemaster.ca", "rotorooter.com",
    "mrrooter.com", "mrrooter.ca",
    # Provinces, agencies, courts, police and elections in Canada.
    "revenuquebec.ca", "mpi.mb.ca", "sgi.sk.ca", "antifraudcentre-centreantifraude.ca", "bankofcanada.ca",
    "elections.ca", "parl.ca", "elections.on.ca", "electionsquebec.qc.ca", "ontarioparks.ca", "sepaq.com",
    "educaloi.qc.ca", "legalaid.on.ca", "tribunalsontario.ca", "ontariocourts.ca", "bcassessment.ca", "mpac.ca",
    "teranet.ca", "rcmp.ca", "snb.ca", "longueuil.quebec", "opp.ca", "ottawapolice.ca", "tps.ca", "vpd.ca", "calgarypolice.ca", "spvm.qc.ca", "worksafenb.ca",
    "wcb.mb.ca", "wcbsask.com", "publichealthontario.ca", "paytickets.ca",
    # Power, gas and water in Canada.
    "epcor.com", "enmax.com", "saskpower.com", "saskenergy.com", "hydro.mb.ca", "nspower.ca", "nbpower.com",
    "energir.com", "hydro.quebec", "edf.fr", "engie.fr", "maritimeelectric.com", "newfoundlandpower.com", "nlhydro.com", "directenergy.ca",
    "directenergy.com", "justenergy.com", "atco.com", "atcoenergy.com", "londonhydro.com", "utilitieskingston.com",
    "elexiconenergy.com", "burlingtonhydro.com", "enovapower.com", "grandbridgeenergy.com", "halifaxwater.ca",
    "superiorpropane.com", "enbridgegaz.com",
    # More couriers and post offices.
    "purolator.com", "postescanada.ca", "dpd.fr", "stallion.ca", "stallionexpress.ca", "chitchats.com", "sendle.com", "pitneybowes.com",
    "stamps.com", "laposte.fr", "colissimo.fr", "chronopost.fr", "mondialrelay.fr", "mondialrelay.com", "bpost.be",
    "postnl.nl", "correos.es", "poste.it", "post.ch", "postoffice.co.uk", "hermesworld.com",
    # Credit bureaus, credit unions, cards, brokers and money transfers.
    "equifax.ca", "equifax.com", "equifax.co.uk", "transunion.ca", "transunion.com", "transunion.co.uk",
    "experian.com", "experian.co.uk", "clearscore.com", "borrowell.com", "creditkarma.ca", "alterna.ca", "atb.com",
    "servus.ca", "conexus.ca", "affinitycu.ca", "firstontario.com", "duca.com", "libro.ca", "innovationcu.ca",
    "scu.mb.ca", "acu.ca", "accesscu.ca", "prospera.ca", "northerncu.com", "yncu.com", "uni.ca", "kawarthacu.com",
    "rogersbank.com", "brimfinancial.com", "mbna.ca", "etrade.com", "robinhood.com", "qtrade.ca", "marcus.com",
    "visa.ca", "visa.com", "mastercard.ca", "mastercard.com", "mastercard.us", "americanexpress.ca", "amex.ca",
    "dinersclub.com", "unionpayintl.com", "cdic.ca", "moneymart.ca", "fairstone.ca", "easyfinancial.com", "westernunion.com", "moneygram.com", "remitly.com",
    "payoneer.com", "bitbuy.ca", "shakepay.com", "ndax.io", "newton.co", "affirm.com", "sezzle.com", "hrblock.ca",
    "hrblock.com", "ufile.ca", "nelnet.com", "mohela.com", "id.me",
    # Banks and offices abroad.
    "barclays.com", "barclaycard.co.uk", "halifax-online.co.uk", "bankofscotland.co.uk", "virginmoney.com",
    "permanenttsb.ie", "creditunion.ie", "bankwest.com.au", "suncorp.com.au", "macquarie.com", "macquarie.com.au",
    "westpac.co.nz", "labanquepostale.fr", "credit-agricole.fr", "sg.fr", "lcl.fr", "boursobank.com",
    "caisse-epargne.fr", "banquepopulaire.fr", "creditmutuel.fr", "cic.fr", "ing.nl", "rabobank.nl", "abnamro.nl",
    "kbc.be", "belfius.be", "bbva.es", "caixabank.es", "postfinance.ch", "ameli.fr", "caf.fr", "service-public.fr",
    "francetravail.fr", "doctolib.fr", "citizensadvice.org.uk", "tvlicensing.co.uk",
    # Who to turn to with a complaint or a debt.
    "obsi.ca", "ccts-cprst.ca", "giocanada.org", "financial-ombudsman.org.uk", "stepchange.org",
    "nationaldebtline.org", "afca.org.au", "ndh.org.au",
    "reportfraud.police.uk", "actionfraud.police.uk",
    # Insurance, pharmacies and clinics.
    "manulife.com", "ctfs.com", "amazon.jobs", "banquelaurentienne.ca", "croixbleue.ca", "societegenerale.fr", "beneva.ca", "ia.ca", "equitable.ca", "empire.ca", "greenshield.com", "rbcinsurance.com", "telushealth.com",
    "dialogue.co", "teladoc.com", "teladochealth.com", "goodrx.com", "caremark.com", "express-scripts.com",
    "optum.com", "bcbs.com", "medibank.com.au", "bupa.com.au", "medicalert.ca", "biron.com", "well.ca",
    "familiprix.com", "uniprix.com", "brunet.ca", "pocketpills.com", "cognisantmd.com", "oceanmd.com", "clicsante.ca",
    "bonjour-sante.ca", "kidshelpphone.ca",
    # Television, music, games, phones and computers.
    "disneyplus.com", "crave.ca", "hulu.com", "hbomax.com", "paramountplus.com", "peacocktv.com", "dazn.com",
    "sling.com", "directv.com", "dish.com", "siriusxm.ca", "siriusxm.com", "audible.ca", "audible.com", "kobo.com",
    "pcmobile.ca", "bouyguestelecom.fr", "samsung.com", "dell.com", "dell.ca", "hp.com", "lenovo.com", "asus.com", "acer.com", "sony.ca", "sony.com",
    "lg.com", "canon.ca", "canon.com", "epson.ca", "epson.com", "brother.ca", "brother-usa.com", "playstation.com", "xbox.com", "nintendo.com",
    "epicgames.com", "ea.com", "ubisoft.com", "blizzard.com", "battle.net", "minecraft.net", "avast.com", "avg.com",
    "bitdefender.com", "kaspersky.com", "kaspersky.ca", "malwarebytes.com", "eset.com", "trendmicro.com",
    "webroot.com", "norton.com", "nortonlifelock.com", "mcafee.com", "nordvpn.com", "expressvpn.com", "godaddy.com", "namecheap.com", "adp.com", "adp.ca",
    "dayforce.com", "paychex.com", "garmin.com", "fitbit.com", "sonos.com", "roku.com", "netgear.com", "tp-link.com",
    "arlo.com", "wyze.com", "ecobee.com",
    # More shops and restaurants.
    "lcbo.com", "saq.com", "thebeerstore.ca", "bcliquorstores.com", "liquormarts.ca", "mynslc.com", "anbl.com",
    "sqdc.ca", "ocs.ca", "loto-quebec.com", "shein.com", "ssense.com", "simons.ca",
    "winners.ca", "homesense.ca", "marshalls.ca", "dollarama.com", "gianttiger.com", "memoryexpress.com",
    "canadacomputers.com", "altitude-sports.com", "mec.ca", "sail.ca", "footlocker.ca",
    "footlocker.com", "jdsports.ca", "aritzia.com", "reitmans.com", "ardene.com", "garageclothing.com",
    "bathandbodyworks.ca", "bathandbodyworks.com", "michaels.com", "mastermindtoys.com", "iga.ca", "iga.net", "pharmaprix.ca", "provigo.ca",
    "maxi.ca", "superc.ca", "foodbasics.ca", "freshco.com", "farmboy.ca", "longos.com", "voila.ca", "zehrs.ca",
    "fortinos.ca", "independentcitymarket.ca", "yourindependentgrocer.ca", "valumart.ca", "saveonfoods.com",
    "tntsupermarket.com", "bulkbarn.ca", "nespresso.com", "dysoncanada.ca", "dyson.com", "article.com",
    "sleepcountry.ca", "dormezvous.com", "endy.com", "princessauto.com", "homehardware.ca", "bmr.ca", "clearly.ca",
    "warbyparker.com", "lenscrafters.ca", "lenscrafters.com", "newlook.ca", "samsclub.com", "bjs.com",
    "dollartree.com", "dollargeneral.com", "acehardware.com", "harborfreight.com", "tractorsupply.com",
    "autozone.com", "victoriassecret.com", "tjx.com", "tjmaxx.com", "qvc.com", "hsn.com", "bedbathandbeyond.com",
    "overstock.com", "aldi.co.uk", "aldi.us", "iceland.co.uk", "coop.co.uk", "diy.com", "wickes.co.uk",
    "hollandandbarrett.com", "coles.com.au", "woolworths.com.au", "bunnings.com.au", "kmart.com.au", "jbhifi.com.au",
    "fnac.com", "darty.com", "carrefour.fr", "goodfood.ca",
    "harveys.ca", "swisschalet.com", "st-hubert.com", "aw.ca", "wendys.com", "burgerking.ca", "burgerking.com",
    "kfc.ca", "kfc.com", "popeyeschicken.ca", "marybrowns.com", "bostonpizza.com", "tacobell.ca", "tacobell.com",
    "secondcup.com", "7-eleven.ca", "7-eleven.com", "couche-tard.com", "circlek.com", "agl.com.au",
    "energyaustralia.com.au", "electricireland.ie", "bordgaisenergy.ie", "utilita.co.uk",
    # More travel, transit, tolls, parking, points and tickets.
    "expedia.ca", "kayak.com", "trip.com", "agoda.com", "sunwing.ca", "aircanadavacations.com",
    "westjetvacations.com", "flightcentre.ca", "airfrance.com", "airfrance.fr", "lufthansa.com", "klm.com",
    "emirates.com", "qatarairways.com", "turkishairlines.com", "icelandair.com", "aerlingus.com",
    "virginatlantic.com", "qantas.com", "jetstar.com", "virginaustralia.com", "airnewzealand.com",
    "airnewzealand.co.nz", "accor.com", "bestwestern.com", "choicehotels.com", "wyndhamhotels.com", "premierinn.com",
    "evo.ca", "bixi.com", "torontopearson.com", "admtl.com", "yvr.ca", "aeroplan.com", "airmiles.ca",
    "bluerewards.ca", "petro-canada.ca", "esso.ca", "shell.ca", "stm.info", "exo.quebec", "rtcquebec.ca",
    "rtl-longueuil.qc.ca", "stlaval.ca", "sto.ca", "yrt.ca", "grt.ca", "bctransit.com", "compasscard.ca",
    "calgarytransit.com", "orleansexpress.com", "megabus.com", "busbud.com", "sncf-connect.com", "eurostar.com",
    "nationalexpress.com", "ezpassnj.com", "ezpassva.com", "ezpassny.com", "paturnpike.com", "hctra.org",
    "peachpass.com", "expresstoll.com", "mygoodtogo.com", "ezdrivema.com", "getipass.com", "illinoistollway.com",
    "antai.fr", "impark.com", "hangtag.io", "evenko.ca", "stubhub.ca", "stubhub.com", "seatgeek.com", "vividseats.com", "axs.com",
    "livenation.com",
    # Libraries, schools, clubs and cars.
    "biblioottawalibrary.ca", "tpl.ca", "torontopubliclibrary.ca", "vpl.ca", "calgarylibrary.ca", "epl.ca", "hpl.ca",
    "banq.qc.ca", "schoolcashonline.com", "school-day.com", "powerschool.com", "aarp.org", "carp.ca", "bbb.org",
    "aaa.com", "ama.ab.ca", "bcaa.com", "caamanitoba.com", "caaneo.ca", "caaniagara.ca", "caaquebec.com", "caask.ca",
    "scouts.ca", "girlguides.ca", "hockeycanada.ca", "legion.ca",
    "which.co.uk", "moneysavingexpert.com", "carfax.ca", "carfax.com", "toyota.ca", "toyota.com", "honda.ca",
    "honda.com", "ford.ca", "ford.com", "gm.ca", "gm.com", "hyundaicanada.com", "hyundaiusa.com", "kia.ca", "kia.com",
    "nissan.ca", "mazda.ca", "vw.ca", "subaru.ca", "tesla.com", "bmw.ca", "mercedes-benz.ca", "mrlube.com",
    "kaltire.com",
    # Newspapers and broadcasters: people pass on their articles about scams.
    "cbc.ca", "radio-canada.ca", "ctvnews.ca", "globalnews.ca", "tvanouvelles.ca", "theglobeandmail.com",
    "thestar.com", "nationalpost.com", "ottawacitizen.com", "montrealgazette.com", "lapresse.ca", "ledevoir.com",
    "journaldemontreal.com", "tsn.ca", "sportsnet.ca", "bbc.co.uk", "bbc.com", "theguardian.com", "nytimes.com",
    "washingtonpost.com", "wsj.com", "usatoday.com",
)
# Real sites where anyone can put up a page, a chat or a request for money. A
# link there is nothing odd, but it doesn't vouch for what the text says.
OPEN_SITES = (
    "whatsapp.com", "youtube.com", "youtu.be", "tiktok.com", "photos.app.goo.gl", "maps.app.goo.gl",
    "docs.google.com", "drive.google.com", "sites.google.com", "cash.app", "venmo.com", "paypal.me", "ebay.com",
    "ebay.ca", "ebay.co.uk", "etsy.com", "kijiji.ca", "craigslist.org", "gumtree.com", "eventbrite.com",
    "eventbrite.ca", "zoom.us", "teams.microsoft.com", "meet.google.com", "calendly.com", "jane.app",
    "stripe.com", "square.link", "gofundme.com", "gofund.me", "forms.gle", "indeed.com", "indeed.ca", "linkedin.com",
    "ziprecruiter.com", "reed.co.uk", "totaljobs.com", "monster.com", "monster.ca", "glassdoor.com", "glassdoor.ca",
    "workopolis.com", "eluta.ca", "simplyhired.com", "careerbuilder.com", "greenhouse.io", "lever.co",
    "myworkday.com", "myworkdayjobs.com",
    # Shared files, forms, pages and social media of companies we know: a scammer can have one of these too.
    "forms.office.com", "forms.microsoft.com", "forms.cloud.microsoft", "customervoice.microsoft.com", "sway.office.com",
    "sway.cloud.microsoft", "sharepoint.com", "onedrive.live.com", "1drv.ms", "dropbox.com", "share.icloud.com",
    "script.google.com", "translate.google.com", "groups.google.com", "docusign.net", "docusign.com",
    "facebook.com", "fb.com", "fb.me", "m.me", "instagram.com",
    # Shops with strangers' stalls, and pages people put up to collect money or to find relatives.
    "wish.com", "aliexpress.com", "temu.com", "newegg.com", "newegg.ca", "cdiscount.com", "rakuten.com", "rakuten.ca", "canadahelps.org", "ancestry.ca", "ancestry.com",
)
# The part of a company's own address where its customers write: "community.sonos.com", "forum.avast.com".
_CUSTOMERS_WRITE = re.compile(r"(?:^|[.-])(?:\w*communit(?:y|ies)|communaute|\w*forums?|boards?|discuss(?:ions?)?|answers|wiki|groups|fundrais\w+|p2p|marketplace|classifieds)(?=[.-])")


# A draw you bought a ticket for, before anybody won.
_YOU_ENTERED = _any(r"\b(?:tickets?|entry|entries)\b.{0,50}\b(?:confirmed|received|purchased|(?:is|are) (?:in|ready))\b",
                    r"\b(?:thanks|thank you) for (?:entering|playing|buying|supporting)\b", r"\bcontest you entered\b",
                    r"\b(?:tickets?|entry|entries|lottery) (?:payment|subscription)\b")
_YOU_WON = _any(r"\byou(?:'ve| have| are|r (?:\w+ ){1,3}(?:has|was|is))? (?:\w+ )?(?:w[o0]n|selected|chosen|picked|awarded)\b",
                r"\bcongrat\w*\b", r"\bclaim\b")
_NOT_YOU_WON = _any(r"\b(?:i|we|he|she|they|(?:my|our) \w+)(?:'ve| have| has)?(?: just| finally)? w[o0]n\b", r"\bwe'?ll (?:call|text|announce|draw) the winners?\b")
_SOMEBODY_WON = _any(r"\bw[o0]n\b", r"\bwinner\b", r"\b(?:selected|chosen|picked|awarded)\b")
# "4 new jobs match your search" from a job board you signed up with offers you nothing.
_JOB_ALERT = _any(r"\bjobs? (?:that )?match(?:es)?\b")
# "Your interview for benefits": an office that looks at your file offers no work.
_YOUR_FILE = _any(r"\b(?:your|the) (?:\w+ ){0,2}(?:case|file|claim|benefits)\b.{0,60}\b(?:reviews?|interview|eligib\w+)\b",
                  r"\binterview\b.{0,60}\b(?:(?:your|for|of) (?:\w+ )?benefits|your (?:case|file|claim)|for a review)\b",
                  r"\b(?:selected|chosen) your (?:case|file|claim)\b", r"\b(?:ei|snap|medicaid|benefits?|disability) interview\b")
_CHAT_APP = _any(r"\bwhats ?app\b", r"\btelegram\b", r"\bwa\.me\b", r"\bt\.me\b", r"\bsignal app\b")
# An answer about a job you went after yourself.
_YOU_APPLIED = _any(r"\b(?:following|after|since|from|about|regarding) (?:your|our) (?:\w+ )?(?:interview|application|call|"
                    r"chat|conversation)\b", r"\byou(?:'ve| have)? applied\b",
                    r"\b(?:thanks|thank you) for (?:applying|interviewing|your (?:interest|application|time)|coming in)\b",
                    r"\byour application (?:for|to|with|at)\b")


# --- How an honest sender writes the same story -------------------------------
# Each of these excuses a text from one story, and the others still look at it.
_IN_A_RUSH = _any(r"\b(?:imm?edi\w*|urgent\w*|asap|right away|at once|now|today|tonight|final|last|kindly)\b",
                  r"\b\d{1,3} ?(?:hours?|hrs?|minutes?|mins?)\b")
# Words in a sender's name that say what it does, not who it is, and those of the
# banks and agencies that scammers pose as.
_POSED_AS = re.compile(r"\b(?:bank\w*|credit|union|cu|fcu|cards?|cardholder|accounts?|alerts?|notices?|support|services?|"
                       r"customers?|dear|your|will|security|fraud|verification|billing|payments?|info|urgent|important|warning|"
                       r"reminder|message|update|team|department|office|unit|enforcement|collections?|sim|kyc|wallet|"
                       r"toll|tolls|dmv|e-?z ?-?pass|refund|prize|winner|norton(?!'s)|mcafee|geek|anti-?virus|protection|"
                       r"subscriptions?|renewals?|orders?|purchases?|transactions?)\b", re.I)


_BANKS_OWN = _any(r"\b(?:banks?|debit|credit card|atm|sim|kyc|wallet|social insurance|social security)\b")


def _calm(text: str) -> bool:
    """True if a named school, clinic, shop or company writes, and nothing in
    the text hurries you. The caller checks that it has no unknown link."""
    found = _FROM.match(text)
    said = found[1] if found else ""
    return len(_WORD.findall(said)) >= 2 and not _POSED_AS.search(said) and not _KNOWN_NAME.search(said) and \
        not _IN_A_RUSH.search(text)


# Why it was cut off, in words you can check yourself. The scammer blames papers, an
# update or "unusual activity".
_KNOWN_CAUSE = _any(r"\b(?:wrong|incorrect|failed|too many) (?:\w+ )?(?:tries|attempts|pins?|passwords?|codes?)\b",
                    r"\b(?:you|we|he|she|they) (?:\w+ ){0,2}(?:reported|asked|told|moved|left|used)\b",
                    r"(?<![.!?] )\b(?:as requested|at your request)\b",
                    r"\b(?:repairs?|maintenance|so we can fix|summer|travel|spam|by mistake|(?:late|lost|over ?due) books?)\b",
                    r"\b(?:payment )?plan\b", r"\b(?:non-?|missed |late )payment\b",
                    r"\breply y(?:es)?\d?\b.{0,12}\b(?:if you|to unblock)\b")
# What it wants from you that the honest one never does: haste, a secret, your
# papers or money by phone.
_PRESSES_HARD = _any(r"\b(?:imm?edi\w*|urgent\w*|asap|at once|right (?:away|now)|kindly|kyc|whats ?app|gift cards?|customer care|officer)\b",
                     r"\b(?:in|within) (?:the next )?\d{1,3} ?min(?:ute)?s?\b",
                     r"\b(?:verify|validate|confirm|update|send|text|give|provide)\b (?:us )?your (?:\w+ ){0,2}(?:identity|account|"
                     r"card|pin|password|passcode|code|details|information|documents?)\b")
# Banks and utilities write these two as well, next to their own link.
_PRESSES = _any(_PRESSES_HARD.pattern, r"(?<!\ba )\b(?:call|contact|phone|ring|text)\b.{0,30}\b(?:now|today|tonight)\b",
                r"\bpay now\b")
_PROOF = _any(r"\b(?:verify|validate|confirm|re-?activate|kyc|restore)\b")
# Its own desk or app, and nothing else to follow.
_THEIR_PLACE = _any(r"\b(?:any|our|your|the) (?:\w+ ){0,2}(?:branch|desk|(?<!post )office|app|registrar)\b",
                    r"\bin (?:person|store|branch)\b", r"\bbring (?:\w+ )?id\b", r"\bpick it up\b")
# A counter you walk up to: "visit a store near you", "a customer service centre", "see us
# on your next visit". Only for a text with no link or number that names no other way to
# reach them and doesn't hurry you: "visit a branch or call us back" wants the call.
_DAY_VISIT = r"\b(?:on|at|during|before|by|until|after|since) (?:your|our|the|this|each|every) (?:next|last|first) visit\b"
_DAY_VISIT_END = re.compile(_DAY_VISIT + r"\W{0,8}$", re.I)
_DAY_VISIT_ANY = re.compile(_DAY_VISIT, re.I)
_WALK_IN = _any(r"\b(?:an?|any|our|your|the|its|nearest) (?:\w+ ){0,3}(?:branch|desk|(?<!post )office|store|warehouse|"
                r"cent(?:re|er)|counter|registrar)s?\b", _DAY_VISIT)
# What you go there for. A walk-in counts only with one of these: "get a bank draft" or
# "pick up gold bars" names none.
_DESK_ERRAND = _any(r"\b(?:bring|with|show) (?:\w+ ){0,2}(?:id|identification|passport|licen[cs]e)\b",
                    r"\bverify (?:your )?(?:id|identification)\b", r"\bre-?activat\w*", r"\breplacement\b",
                    r"\bpick (?:it|them) up\b", r"\bpick up (?:your|the) (?:new |replacement )?(?:\w+ )?card\b",
                    r"\border (?:a|your) new (?:\w+ )?card\b",
                    r"\bnew (?:debit|credit|bank|library|presto|compass|sim|health|transit) card\b",
                    r"\b(?:speak|talk) (?:to|with)\b", r"\bsee (?:us|the (?:counter|desk|staff|pharmacist|librarian|teller|team))\b",
                    r"\bcheck in\b", r"\bin person\b", r"\b(?:is|are) (?:now )?ready\b",
                    r"\b(?:during|at|on) (?:your|our) last visit\b")
# Money or anything of value handed over there isn't a counter notice: "wire $500",
# "buy prepaid cards", "get a bank draft", "a certified cheque", "gold bars".
_PAYS_THERE = _any(r"\b(?:wir(?:e|es|ed|ing)|(?:e-?)?transfer\w*|deposit\w*|withdr[ae]w\w*|remit\w*|pay\w*|"
                   r"atms?|kiosks?|prepaid|gift ?cards?|vouchers?|money|cash|funds?|fees?|owe[sd]?|owing|debts?|loans?|"
                   r"refunds?|bonds?|collateral|bail|drafts?|cheques?|money ?orders?|bitcoin|btc|crypto\w*|usdt|coins?|"
                   r"tokens?|gold|silver|bullion|interac|zelle|venmo|cash ?app|paypal|western union|moneygram|"
                   r"buy\w*|purchas\w*|load|reload|top ?-?up|dollars?|bucks)\b",
                   r"\b(?:get|bring|buy|send|mail|deposit|blank|sign|write|certified|cashier'?s?)\b (?:\w+ ){0,2}checks?\b",
                   r"\bsend\w*\b(?! stop\b)", _MONEY_SUM)
_REACHED = _any(r"\b(?:call\w*|ring|dial|contact|e-?mail|text|message|reply|respond|chat|dm)\b",
                r"\bphone (?:us|me|them|back|the|our|this|that)\b")
_ELSEWHERE = _any(r"\b(?:link|online|imm?edi\w*|urgent\w*|pins?|password|passcode|couriers?|cash|bitcoin|gift cards?)\b",
                  r"\b(?:call|text|phone|ring|dial|contact|reach)\b.{0,40}\d{3}",
                  r"\b(?:reply|respond|send|text|message) (?!stop\b)")
_NAMED_ROAD = _any(r"^\W{0,4}(?:city|town) of (?!new york|toronto)\w+",
                   r"^\W{0,4}(?:\w+ ){0,3}(?:bridge|university|college)\b.{0,20}:")
_IN_THE_FIELD = _any(r"\bapply (?:at|in) (?:the|our)? ?(?:\w+ )?(?:store|office|shop|desk|person)\b")
_BOOKING = _any(r"\bcancel (?:your|this|the) (?:booking|reservation|appointment|class|table|room|visit|stay|lesson)\b")
# "Your refund was deposited, see My Account" asks for nothing.
_PAID_OUT = _any(r"\b(?:refund|rebate|return)\b.{0,30}\b(?:was|were|has been|have been|is) (?:\w+ )?(?:deposited|mailed|sent|"
                 r"paid|issued)\b")
_CLAIM_IT = _any(r"\b(?:click|link|form|claim|submit|follow|accept|confirm|https?|www)\b")
_DATED_HEARING = _any(r"\b(?:hearing|jury (?:duty|service)|court date|trial)\b.{0,20}\b(?:on|starts?|begins?|is|from)\b.{0,16}\d",
                      r"\bcourt\b.{0,120}\b(?:court)?room \w?\d")
_COURT_PRESSES = _any(r"\b(?:your arrest|arrested|missed|failed|pay|fines?|bond|bail|final|avoid|immediat\w*|urgent\w*|has been issued|"
                      r"was issued|is a warrant)\b")
# "We will never text you about a warrant" is the police warning you of these texts. "We will never call
# again, your SIN is suspended" is not: advice ends at its own comma, and has no news and no number in it.
_NEVER_DO = r"(?:text|call|phone|contact|ask|e-?mail|demand|threaten)"
_TO_ITS_END = (r"(?:(?!\d{2,3}[ .-]?\d{2,3}[ .-]?\d{2}|\b(?:but|mais)\b|(?<!that )(?<!say )(?<!saying )(?<!you )(?<!claim )(?<!claiming )"
               r"\b(?:there(?:'s| is)|your \w+ (?:is|was|has)|you (?:have|are|owe))\b)[^.!?,;]){0,160}(?=[.!?,;](?!\d)| (?:but|mais)\b|\s*$)")
_FRAUD_ADVICE = _any(r"\b(?:beware of|report(?:ing)?|your) (?:\w+ )?fraud(?: report)?\b(?! (?:unit|case|department|alert))",
                     rf"\b(?:will|would|does|do) never {_NEVER_DO}\b(?:(?:,? (?:or|and)|,) {_NEVER_DO}\b)*(?! (?:you |u )?(?:again|twice|back|another|a second))" + _TO_ITS_END,
                     r"\b(?:appel|contact|demand|envo|\u00e9cri|ecri)\w* jamais\b(?! (?:plus|encore|deux fois))" + _TO_ITS_END)
_TAX_HELPER = _any(r"\bso (?:we|i) can file\b", r"\b(?:link|form) in (?:our|my) (?:e-?mail|portal|office)\b",
                   r"\bfile (?:it|your return) for you\b")
_PARENT_WRITES = _any(r"\b(?:it'?s|this is) (?:your )?(?:mum|mom|dad|mama|papa)\b")
_MONEY_TALK = _any(r"\b(?:pay|money|transfer|bill|invoice|send|whats ?app|rent)\b")
_RAISED = _any(r"\braised\b.{0,30}\d", r"\bso proud\b")
_USUAL_WAY = _any(r"\bsame account as\b", r"\busual account\b")
_CHIPPED_IN = _any(r"\bchip(?:ped|ping)? in\b")
_CLUB = _any(r"^\W{0,4}(?:\w+ ){1,3}seniors:",
             r"\bseniors?'? (?:cent(?:re|er)|club|lunch|dance|social|home|group|night)\b",
             r"\b(?:wide|over ?size\w*) load\b")
_FLIRTS = _any(r"\b(?:sexy|lonely|horny|hot|singles?|dating|wanna|check me out)\b")


def _cut_off_warning() -> list[Finding]:
    return [Finding(WARN, "Threat to cut you off",
                    "It says an account, card or service is blocked or about to be, and tells you to act on it "
                    "from this message. Don't use its link or number. Open the company's own app or call the "
                    "number on your card or bill.", weight=20, category="content")]


def _near(first: re.Pattern, second: re.Pattern, text: str, reach: int = 170) -> bool:
    return any(second.search(text, max(0, hit.start() - reach), hit.end() + reach)
               for hit in islice(first.finditer(text), 50))


def _elsewhere(what: re.Pattern, text: str) -> str:
    """The text without the sentences that say `what`: such a line excuses only itself."""
    return " ".join(part for part in sentences(text) if not what.search(part)) if what.search(text) else text


def _you_play(text: str) -> bool:
    """True if you entered or bought a ticket, and the text doesn't say you won."""
    return bool(_YOU_ENTERED.search(text) and not _SOMEBODY_WON.search(text) or
                _NOT_YOU_WON.search(text) and not _YOU_WON.search(text))


# A sentence ends at a full stop or a line break. People leave the stop out as well: "see you
# there Mom my phone broke" goes on with a capital after a word that can end a sentence.
_ENDS = re.compile(r"(?<=[.!?])\s+|(?<!\s)\s*\n\s*|(?<=[^\W_]) (?=(?!I\b)[A-Z\u00c0-\u00dd][^\W\d_]*(?:'[a-z]+)?(?: ?:| [a-z\d]))")
_GOES_ON = frozenset(
    "a an the my your our his her their this that these some any no of for from to at in on by with as like and or but "
    "if when than about is are was were be been has have had do did says say said saying tell told telling ask asked "
    "call calls called text texts texting named via per dear hi hey hello love through between into over under near mr "
    "mrs ms dr st new old friend son daughter brother sister de du des la le les un une et ou au aux sur pour par avec "
    "chez mon ma ton ta votre notre".split())
# A name in the middle of a sentence: "grandson Leo and I".
_A_NAME = re.compile(r"[^\W\d_]+ (?:and|or|is|has|was|will|can|et|ou|est|a|de|du)\b")
_CAPITALS = frozenset(("AM", "PM", "PIN", "NIP", "ID", "FYI", "OK"))


def _breaks(text: str) -> list[int]:
    """Where each new sentence of a text starts."""
    found = [0]
    for hit in _ENDS.finditer(text):
        if hit.group() == " " and text[hit.start() - 1] not in ".!?":
            word = text[max(0, hit.start() - 24):hit.start()].rsplit(None, 1)[-1]
            after = text[hit.end():hit.end() + 60]
            if word.lower() in _GOES_ON or "'" in word or word[-1].isdigit() and after[:3] in ("AM ", "PM ") or word[0].isupper() and word not in _CAPITALS or \
                    _A_NAME.match(after) or _KNOWN_NAME.match(after) and not _LABEL.match(after):
                continue
        found.append(hit.end())
    return found


def sentences(text: str) -> list[str]:
    starts = _breaks(text)
    return [text[a:b].strip() for a, b in zip(starts, starts[1:] + [len(text)])]


# ---- lines a phone broke -----------------------------------------------------

_STOPS = re.compile(r"[.!?:;\u2026][\"'\u201d\u2019)\]]*$")
# No sentence ends with these, and none that somebody writes on a new line starts with those.
_NOT_LAST = frozenset(
    "a an the my your our his her their this that these any for from to at in on by with as and or but if when than about "
    "is are was were be been being has have had do does did not never will would can could may might must should shall "
    "say says saying ask asks asking tell tells telling threaten need needs want wants get gets got you'll we'll "
    "of who which because until while per via another other "
    "de du des la le les un une et ou au aux sur pour par avec chez mon ma ton ta votre notre vos nos ce cette que qui est sont "
    "\u00e0 ne pas jamais vous nous".split())
_NOT_FIRST = frozenset(
    "and or but for to of by from with than that which who whom whose as if is are was were be been has have had will would can "
    "could may might must should not say says saying ask asks asking until unless because "
    "et ou mais pour par de du des que qui est sont a \u00e0 au aux avec si pas".split())
_PHONE_LINE = 64        # letters. Longer lines were typed, and end where somebody ended them.


def unwrap(text: str, by_phone: bool = False) -> list[str]:
    """The text with the lines put together that a phone broke because they were
    full. In a short text nobody can always tell a full line from one that ends
    there, so then a second reading keeps every line that could end. Not for a
    screenshot (`by_phone`), where the phone broke the lines."""
    full, sure, packed = [], [], 0
    for block in re.split(r"\n\s*\n", text.strip()):
        lines = [line.strip() for line in block.split("\n")]
        longest = max(map(len, lines))
        full.append(lines[0])
        sure.append(lines[0])
        for line, after in zip(lines, lines[1:]):
            first = after.split(None, 1)[0]
            ends = bool(_STOPS.search(line))
            goes_on = not ends and (line[-1] in ",(-/&+" or line.split()[-1].lower() in _NOT_LAST or
                                    first.islower() and first.strip(",.") in _NOT_FIRST)
            is_full = not ends and 20 <= longest <= _PHONE_LINE and len(line) + 1 + len(first) > 0.8 * longest
            packed += is_full
            full.append((" " if goes_on or is_full else "\n") + after)
            sure.append((" " if goes_on else "\n") + after)
        full.append("\n")
        sure.append("\n")
    readings = [full] if by_phone or packed > 1 else [full, sure]
    return list(dict.fromkeys("".join(parts).strip() for parts in readings))


# After "Re:" or "Book Club:", but not after "the text said:".
_LABEL_ENDS = re.compile(r"\b(\w{1,20}) ?[:;,]\s")
_SAID = frozenset("said says saying wrote writes reads read disait dit dis ecrit ecrivait".split())


def at_a_start(what: re.Pattern, text: str) -> bool:
    """True if a sentence of the text starts with `what`, which begins with "^". A greeting,
    a clock or a name in front doesn't hide it."""
    starts = _breaks(text) + [hit.end() for hit in islice(_LABEL_ENDS.finditer(text), 40) if hit.group(1).lower() not in _SAID]
    return any(what.search(text[start:]) for start in starts[:80])


_PIECE = 2000
_ENDS_READ = 4_000


def pieces(text: str, hosts: list[str]) -> list[tuple[str, list[str]]]:
    """A long text in overlapping pieces, each with the sites it links to. Small talk
    before or after a scam then hides nothing. No real text is longer than the start
    and the end that are read here."""
    if len(text) > 2 * _ENDS_READ:
        text = f"{text[:_ENDS_READ]}\n{text[-_ENDS_READ:]}"
    if len(text) <= _PIECE:
        return [(text, hosts)]
    lowered = text.lower()
    # A link that only shows where it goes after a detour belongs to every piece.
    unseen = [h for h in hosts if h not in lowered]
    found = []
    for start in range(0, len(text) - 400, 1600):
        piece = text[start:start + _PIECE]
        found.append((piece, unseen + [h for h in hosts if h in piece.lower()]))
    return found


def _on(host: str, sites: tuple[str, ...]) -> bool:
    return any(host == site or host.endswith("." + site) for site in sites)


def anyone_can_post(host: str) -> bool:
    """True for a real site where anyone can put up a page, also under its name
    in another country: facebook.de is facebook.com."""
    if _on(host, OPEN_SITES):
        return True
    site = _registered_domain(host)
    return (is_legit_brand_domain(host) or is_own_site(host)) and \
        _on(host[:len(host) - len(site)] + site.split(".")[0] + ".com", OPEN_SITES)


def is_a_forum(host: str) -> bool:
    """True for the part of a company's address where its customers write."""
    return bool(_CUSTOMERS_WRITE.search(host[:-len(_registered_domain(host)) or None]))


def vouched_for(host: str) -> bool:
    """True for a site of a company or government we know, where only they can
    put up a page."""
    return (_official(host) or is_legit_brand_domain(host) or is_own_site(host) or _on(host, TEXT_SITES)) and \
        not anyone_can_post(host) and not is_a_forum(host)


# GitHub and GitLab carry strangers' pages, but these are for your own account there. Not "login/oauth" and "login/device":
# they are GitHub's too, and hand your account to an app or to somebody else's computer.
_ACCOUNT_PAGE = re.compile(r"(?:https?://)?(?:www\.)?(?:github\.com/(?:(?:password_reset|settings|sessions)(?![\w.-])|login/?(?:[?#]|$)|users/[\w-]{1,39}/emails/)|"
                           r"gitlab\.com/users/(?:password|confirmation|sign_in|unlock)(?![\w.-]))", re.I)


def is_account_page(url: str) -> bool:
    """Whether a link goes to the page of your own account on a site where strangers can put up pages too."""
    return bool(_ACCOUNT_PAGE.match(url))


# Canada Post's own site, broken at its hyphen: "canadapost-" ends one line and "postescanada.ca" starts the next.
# The French address has the names the other way round. Their certificate names both, and each half.
_POST_LINK = re.compile(r"(?<!\S)((?:https?://)?(?:www\.)?(?:canadapost-(?=\s+postes)|postescanada-(?=\s+canadapost)))"
                        r"[ \t]*\r?\n[ \t]*((?:postescanada|canadapost)\.ca)(?=/|[.,;!?)]*(?:\s|$))", re.I)


def rejoin_post_link(text: str) -> str:
    """Puts Canada Post's own link back together when it runs over two lines.

    A phone that reads a screenshot sends the line breaks along, and half of
    "canadapost-postescanada.ca" looks like a fake. Only this address, which is
    theirs whole and in half: joining links in general would let a line break
    hide where a scam link goes."""
    return _POST_LINK.sub(r"\1\2", text)


# Who a text says it is from, up to the first colon or dash: "Oak Valley Water: ...".
_FROM = re.compile(r"\W{0,4}([^\s:][^:\n]{1,44}?) ?(?::|\]| [-\u2013\u2014] )")
_WORD = re.compile(r"[^\W_]+")
# Endings a company or club uses for its own site.
_OWN_ENDINGS = ("com", "ca", "org", "net", "edu", "co.uk", "org.uk", "ac.uk", "com.au", "org.au", "net.au",
                "edu.au", "co.nz", "org.nz", "ac.nz", "ie")
# A name made only of these could be anybody's.
_ANY_NAME = frozenset(
    "a an and the my your our new free my first best express fast quick easy online web app link site info page "
    "alert alerts notice notices update updates message messages msg text sms mail email support help helpdesk "
    "service services center centre customer customers client member members user team office official department "
    "dept agency security secure secured safe safety protect protection verify verification verified confirm "
    "account accounts access login signin sign log card cards credit debit bank banks banking banque pay payment "
    "payments bill bills billing invoice refund refunds rebate rebates claim claims claimed tax taxes return "
    "returns benefit benefits grant grants relief fund funds money cash loan loans parcel parcels package packages "
    "post postal mailbox delivery deliveries deliver courier couriers shipping shipment shipments ship track "
    "tracking tracker redelivery depot customs toll tolls road roads traffic parking ticket tickets fine fines "
    "court police legal law government gov federal national state provincial city county public health covid test "
    "prize prizes reward rewards gift gifts winner winners win lottery lotto bonus promo promotion job jobs career "
    "careers hr hiring recruit recruiting recruitment work remote crypto coin wallet trade trading invest "
    "investment investments profit market markets phone mobile wireless network internet device id identity code "
    "pass now today urgent important final canada canadian uk usa us america american australia".split())
# What fake senders are most often about. A name with one of these in it gets no
# credit for a matching site: anyone can register "gtatollservices.com".
_BAIT_NAME = frozenset(
    "toll tolls parking ticket tickets fine fines violation violations parcel parcels package packages delivery "
    "deliveries courier couriers customs redelivery shipping shipment refund refunds rebate rebates claim claims "
    "grant grants benefit benefits relief tax taxes lottery lotto prize prizes reward rewards winner winners "
    "sweepstakes crypto bitcoin coin coins wallet cash loan loans dating debt collection collections recovery job jobs hiring recruitment "
    "recruiting verify verification security alert alerts "
    "colis livraison livraisons remboursement remboursements amende amendes stationnement p\u00e9age p\u00e9ages douane douanes imp\u00f4t imp\u00f4ts loterie gagnant gagnants prix "
    "pr\u00eat pr\u00eats subvention subventions recrutement emploi emplois v\u00e9rification s\u00e9curit\u00e9 alerte alertes".split())
# "City of Ottawa", "The Oak Gym": words before the name.
_BEFORE_NAME = frozenset("the city town ville village county region municipality district university universite "
                         "college of de du la le les".split())
# What kind of place it is stands before its name or after it: "Gym Le Tremplin", "ironworks-gym.com".
_KIND_OF_PLACE = frozenset(
    "gym fitness club studio shop store boutique atelier clinic clinique dental pharmacy pharmacie salon garage restaurant cafe caf\u00e9 bakery boulangerie "
    "librairie bookshop books design theatre th\u00e9\u00e2tre church \u00e9glise paroisse school \u00e9cole garderie daycare hotel h\u00f4tel auberge farm ferme museum mus\u00e9e "
    "library association coop accounting law realty insurance assurances group cpa lawyers avocats notaire notaires dentistry vet physio yoga academy camp plumbing optical".split())


# The names of every site on the lists: "uniuni" for uniuni.com.
_LISTED_NAMES = frozenset(site.split(".")[0].replace("-", "") for site in _COMPANIES + TEXT_SITES + OPEN_SITES)


_SHORT_FORM = {"saint": "st", "sainte": "ste", "mount": "mt", "and": "n"}


def _called(words: list[str], name: str) -> bool:
    """True if `name` is these words run together, some left out: "calgarylibrary"
    for Calgary Public Library. The first real word has to be in it, and one that
    not everybody uses."""
    def rest(i: int, name: str, own: bool, started: bool) -> bool:
        if not name or name in _KIND_OF_PLACE:
            return own
        if i == len(words):
            return False
        word = words[i]
        if name.startswith(word) and rest(i + 1, name[len(word):], own or len(word) > 1 and
                                          word not in _ANY_NAME and word not in _BEFORE_NAME, True):
            return True
        if (short := _SHORT_FORM.get(word)) and name.startswith(short) and rest(i + 1, name[len(short):], own, True):
            return True
        return (started or word in _BEFORE_NAME or word in _KIND_OF_PLACE) and rest(i + 1, name, own, started)
    # "Steven Patel, CPA" at patel-accounting.com: a last name, and what he does.
    return rest(0, name, False, False) or len(words) > 1 and len(words[1]) > 3 and words[1] not in _ANY_NAME and \
        name.startswith(words[1]) and name[len(words[1]):] in _KIND_OF_PLACE


def names_itself(text: str, host: str) -> bool:
    """True if the site is called what the sender calls itself, as in "Oak
    Valley Water: your bill is late, oakvalleywater.ca". A company nobody told
    us about looks like that, and scammers borrow a well-known name and link
    somewhere else. It only means the link isn't odd, not that the text is true."""
    site = _registered_domain(host)
    name, _, ending = site.partition(".")
    if ending not in _OWN_ENDINGS or len(name) < 3 or is_shared_site(host) or match_brand(site) or \
            host.count(".") > ending.count(".") + 2 or _near(_ROAD, _ROAD_LATE, text[:2000], 80):
        return False
    found = _FROM.match(text)
    said = found[1] if found else ""
    # A name we know has its own list of sites, so there the list decides.
    if not said or _KNOWN_NAME.search(said):
        return False
    words = _WORD.findall(re.sub(r"(?<=\w)['\u2019.](?=\w)", "", said.replace("&", " and ").lower()))
    called = name.replace("-", "")
    # The real one is on a list, and this isn't it: "UniUni: ..., uniuni.net".
    if called in _LISTED_NAMES or not _BAIT_NAME.isdisjoint(words):
        return False
    return len(words) <= 8 and _called(words, called)


# Words that start a sentence and are also part of a site we know: "After 3 wrong tries" isn't Afterpay.
_EVERYDAY = _ANY_NAME | frozenset(
    "able after anytime base boost boots budget call care change child connect cost daily delta discover enter ever find good "
    "green group head hello home into just key line live look make media metro miss next open over park read real regions "
    "ring save share simple start store sure talk target them three time travel under very visible well west works world".split())
_SMALL_WORDS = frozenset("of and the de du des la le les et".split())
# Government sites are called after a place, and a place alone is in many texts by chance.
# These need the name of an office: "City of Ottawa", "Ontario Health".
_OFFICE_OF = (r"\b(?:service ?|(?:(?:city|town|region|municipality|province|government|gouvernement|ville|county) (?:of |de |du |d'|de l')(?:the )?)|"
              r"(?:revenue?|retraite|sant[eé]|services) )")
_ITS_OFFICE = (r" (?:(?:public|provincial|child|student|social|driver|photo|seniors?|energy|electricity|services) )?(?:health|works|police|courts?|library|"
               r"transit|transpo|parking|water|tax|taxation|revenue|licen[cs]e|registr\w+|recreation|parks|housing|benefits?|aid|support|card|"
               r"utilities|paramedics?|fire|by-?law|311|511)\b")
_PLACES = {site: _any(rf"{_OFFICE_OF}{place}\b", rf"\b{place}{_ITS_OFFICE}", *also) for site, place, *also in (
    ("ontario.ca", "ontario", r"\b(?:ohip|odsp|osap|ministry of)\b"), ("alberta.ca", "alberta", r"\b(?:aish|ministry of)\b"),
    *((site, r"qu[eé]bec", r"\b(?:ramq|saaq|cnesst|clic ?sant[eé]|minist[eè]re)\b") for site in ("quebec.ca", "gouv.qc.ca", "ville.quebec.qc.ca")),
    ("gov.bc.ca", r"(?:bc|b\.c\.|british columbia)", r"\b(?:msp|ministry of)\b"), ("montreal.ca", r"montr[eé]al"),
    ("novascotia.ca", "nova scotia"), ("princeedwardisland.ca", "(?:prince edward island|pei)"), ("gnb.ca", "(?:new brunswick|nb)"),
    ("gov.mb.ca", "manitoba"), ("gov.nl.ca", "(?:newfoundland|nl)"), ("gov.nu.ca", "nunavut"),
    *((f"{city}.ca", city) for city in ("ottawa toronto manitoba saskatchewan yukon mississauga brampton hamilton london guelph kitchener waterloo "
                                        "calgary edmonton vancouver surrey winnipeg regina saskatoon halifax laval gatineau").split()))}
# Names that say little about the address.
_ALSO_CALLED = tuple((sites, _any(said)) for sites, said in (
    (("canada.ca", "gc.ca"), r"\b(?:service canada|canada revenue|revenue canada|cbsa|immigration canada)\b"),
    (("gov",), r"\b(?:irs|social security|ssa|medicare|medicaid|dmv|mvd|department of|county)\b"),
    (("gov.uk",), r"\b(?:hmrc|hm revenue|dvla|dwp|council)\b"), (("nhs.uk",), r"\bnhs\b"),
    (("gov.au",), r"\b(?:ato|australian tax\w+|centrelink|medicare|mygov|services australia|service (?:nsw|victoria)|vicroads|council)\b"),
    (("govt.nz",), r"\b(?:ird|inland revenue|nzta|waka kotahi|work and income|council)\b"),
    (("bmo.com",), r"\b(?:bank of montreal|banque de montr[eé]al)\b"), (("nbc.ca",), r"\bbanque nationale\b"), (("rbc.com",), r"\bbanque royale\b"),
    (("commbank.com.au",), r"\bcommonwealth bank\b"), (("coned.com",), r"\bcon edison\b"), (("53.com",), r"\bfifth third\b"),
    (("mtb.com",), r"\bm&t\b"), (("stwater.co.uk",), r"\bsevern trent\b"), (("dal.ca",), r"\bdalhousie\b"), (("mun.ca",), r"\bmemorial university\b"),
    (("wlu.ca",), r"\blaurier\b"), (("uwo.ca",), r"\bwestern university\b"), (("ahs.ca",), r"\balberta health\b")))
_AN_ADDRESS = re.compile(r"(?<!\S)(?=\S*\w\w[.]\w\w)\S+")
_SHORT_NAMES = frozenset("td rbc bmo cibc bc ups dhl caa aaa ymca tui rac".split())
_KNOWN_SITES = GOVERNMENT + _COMPANIES + TEXT_SITES + tuple(site for sites in BRANDS.values() for site in sites)


def _names_in(text: str) -> tuple[set[str], set[str]]:
    """What the names in a text could be in an address: "Royal Bank of Canada" as "royal" or
    "royalbank", and by its first letters, "rbc". A name starts with a capital, if the text has any."""
    words = list(_WORD.finditer(text))
    said = [w.group() for w in words]
    sender = _FROM.match(text)
    sender = {w.lower() for w in _WORD.findall(sender[1])} if sender else set()
    big = [w[0].isupper() or w[0].isdigit() for w in said]
    # "YOUR CARD IS LOCKED" and "your card is locked" don't show which word is a name.
    helps = any(big) and not all(w.isupper() or not w[0].isalpha() for w in said)
    runs, first = set(), set()
    for i, word in enumerate(said):
        if helps and not big[i]:
            continue
        low, before = word.lower(), text[max(0, words[i].start() - 4):words[i].start()].rstrip(" ")
        # "Your Discover card", but not "Discover who called you".
        if low not in _EVERYDAY or low in sender or helps and before and before[-1].isalnum() and low not in _ANY_NAME:
            runs.add(low)
        runs.update("".join(said[i:i + more]).lower() for more in range(2, 7))
        if helps:       # as far as the name goes: "Royal Bank: your card" is "rb"
            letters = ""
            for w, is_big in zip(said[i:i + 9], big[i:i + 9]):
                if not is_big and w.lower() not in _SMALL_WORDS or len(letters) == 5:
                    break
                letters += w[0].lower() if is_big else ""
                first.add(letters)
    return runs, first


def _site_of(host: str) -> str:
    """The site on our lists this host belongs to."""
    return next((site for site in _KNOWN_SITES if _on(host, (site,))), _registered_domain(host))


def _about_its_site(text: str, hosts: list[str]) -> bool:
    """True if the text names the company behind a link in it. A scammer can add any
    official link, and one that has nothing to do with the text proves nothing."""
    text = _AN_ADDRESS.sub(" ", text[:2000])
    runs, first = _names_in(text)

    def named(host: str) -> bool:
        if place := next((said for site, said in _PLACES.items() if _on(host, (site,))), None):
            return bool(place.search(text))
        label = max(_site_of(host).split(".")[:-1], key=len, default="").replace("-", "")
        if label in runs or label in first and len(label) > 1 or \
                any(_on(host, tuple(sites)) and brand.replace(" ", "") in runs for brand, sites in BRANDS.items()):
            return True
        # "Enbridge" for enbridgegas.com, "Sun Life" for mysunlife.ca, "TD" for tdinsurance.com, "Royal Bank" for rbc.com.
        return any(label[:end] in runs for end in range(4, len(label))) or \
            any(label[start:end] in runs for start in range(1, len(label) - 4) for end in range(start + 5, len(label) + 1)) or \
            len(label) in (3, 4) and label[:-1] in first or \
            any(label.startswith(w) for w in _SHORT_NAMES & runs) or \
            any(_on(host, sites) and said.search(text) for sites, said in _ALSO_CALLED)
    return bool(hosts) and not any(anyone_can_post(h) for h in hosts) and any(named(h) for h in hosts[:20])


# What a scammer who only links to a real site still needs from you.
_WANTS_YOU = _any(_PHONE.pattern, r"[\w.+-]{1,40}@[\w-]{1,40}\.\w", r"\b(?:reply|respond|send|text|message|call|phone|ring|dial|contact|transfer|"
                  r"whats ?app|telegram|signal|gift ?cards?|codes?|pin|password|passcode)\b")


# A number, a chat app or somebody's free mailbox: none of that is on the site the link goes to.
_PAST_THE_SITE = _any(_PHONE.pattern, r"\b(?:whats ?app|telegram)\b",
                      r"[\w.+-]{1,40}@(?:gmail|googlemail|outlook|hotmail|live|msn|yahoo|ymail|aol|icloud|proton|protonmail|gmx|mail)\.[a-z]{2,3}\b")


def as_told(text: str, hosts: list[str], official: tuple[str, ...] = (),
            own: tuple[str, ...] = (), whole: bool = False) -> tuple[str, bool] | None:
    """A text message the way the story checks read it, and whether it sends you
    to a link we can't vouch for. None when it only links to the official sites
    of who it is about, and gives you no number or mailbox beside them. `whole`
    says no link got lost at the end: many ordinary emails end with "click here"."""
    plain = [h for h in hosts if anyone_can_post(h) or _on(h, own)]
    unknown = [h for h in hosts if not (h in plain or _official(h) and not is_a_forum(h) or _on(h, official))]
    # Long enough for any real text, short enough to stay quick.
    text = re.sub(r"\s+", " ", text[:20_000].replace("\u2019", "'"))[:_PIECE]
    if hosts and not unknown and not plain and (
            not _WANTS_YOU.search(text) or _about_its_site(text, hosts) and not _PAST_THE_SITE.search(_OPT_OUT.sub(" ", text))):
        return None
    return text, bool(unknown if hosts else not whole and _lost_link(text.rstrip()))


def _lost_link(text: str) -> bool:
    """A link cut off at the end. "See us at your next visit." ends on a day you come in:
    only the last few words are read again, so this stays quick on any length."""
    day = _DAY_VISIT_END.search(text, max(0, len(text) - 60))
    return bool(_LOST_LINK.search(text[:day.start()].rstrip() if day else text))


def text_story_findings(text: str, hosts: list[str], official: tuple[str, ...] = (),
                        own: tuple[str, ...] = (), whole: bool = False) -> list[Finding]:
    """At most one warning for a text message whose words tell a known scam, even
    if it has no link. A text that only links to official sites gets none.
    `own` are sites called what the sender calls itself (see names_itself)."""
    for piece, sites in pieces(text, hosts):
        if found := _text_story(piece, sites, official, own, whole):
            return found
    return []


# A clinic, a library or a gym tells you when its card has run out. The office that prints health cards writes a letter.
_CARD_RAN_OUT = _any(r"\b(?:health|ohip|library|member(?:ship)?|student|loyalty|gym|club|transit|presto|staff|photo|id|key) (?:id )?(?:cards?|pass)\b(?: (?:on|in) (?:file|our \w+))? "
                     r"(?:(?:has|have|is|was|will) )?(?:just |now |about to |already )?expir(?:e[ds]?|ing)\b")
_ITS_NAMES = r"(?:service ?ontario|ohip|ramq|msp|medicare|medicaid|nhs|health canada|ministry|government)"
_THE_OFFICE = _any(rf"^\W{{0,3}}(?:the )?(?:\w+ )?{_ITS_NAMES}\b", rf"\b{_ITS_NAMES}\b[^.!?:]{{0,20}}:")


def _text_story(text: str, hosts: list[str], official: tuple[str, ...], own: tuple[str, ...], whole: bool) -> list[Finding]:
    start = _OPT_OUT.sub("", text[:2000])
    not_the_office = not _THE_OFFICE.search(start)
    if not_the_office:
        start = _CARD_RAN_OUT.sub(" ", start)
    # A real link proves nothing about the number next to it.
    if hosts and _PHONE.search(start) and _PRESSES_HARD.search(start) and _near(_CUT_OFF, _DO_IT, _cut_words(start)):
        return _cut_off_warning()
    # The bank's real link next to the scammer's own phone number.
    if _NOT_ME.search(start) and _CALL_FAST.search(start) and _PAID.search(start) and not _CARD_NUMBER.search(start):
        return [Finding(WARN, "Hurries you to call a number about a payment",
                        "It reports a payment and hurries you to call the number in the text. Call the number on the "
                        "back of your card instead. The link can be real while the number isn't.",
                        weight=20, category="content")]
    read = as_told(text, hosts, official, own, whole)
    if read is None:
        return []
    text, sent = read

    def warn(title: str, detail: str, weight: int = 20) -> list[Finding]:
        return [Finding(WARN, title, detail, weight=weight, category="content")]

    text = _LINK_ENDS.sub(" ", _OPT_OUT.sub("", text))
    if not_the_office and not sent:
        text = _CARD_RAN_OUT.sub(" ", text)
    # A name in front is easy to type. No club or clinic blocks your bank card, though.
    calm = not sent and not (_PHONE.search(text) and _BANKS_OWN.search(text)) and _calm(text)
    # Scammers write these excuses too, so each counts only in a text that leads nowhere
    # risky: no link, no number, nothing to send back.
    leads = sent or any(anyone_can_post(h) or _on(h, own) for h in hosts)
    nowhere = not leads and not _CONTACT.search(text) and not _ELSEWHERE.search(text)
    at_desk = nowhere and bool(_THEIR_PLACE.search(text) or _WALK_IN.search(text) and _DESK_ERRAND.search(text) and not (
        _REACHED.search(text) or _IN_A_RUSH.search(_DAY_VISIT_ANY.sub(" ", text)) or _PRESSES.search(text) or
        _PAYS_THERE.search(text)))
    called = bool(_PHONE.search(text))
    # In an email, a gym whose only way out is its own site: "Your card has expired, you can update it here."
    at_its_own = whole and not called and bool(hosts) and all(_on(h, own) for h in hosts)
    told_why = at_desk or at_its_own or not sent and not _PRESSES.search(text) and (
        bool(_CARD_NUMBER.search(text)) or calm and not (called and _PROOF.search(text)) or
        bool(_KNOWN_CAUSE.search(text)) and (not called or bool(_THEIR_PLACE.search(text))))
    # Every link is on the sender's own site, or on one we know.
    at_home = bool(hosts) and not sent and not any(anyone_can_post(h) for h in hosts)

    for seen in dict.fromkeys((text, _SPLIT_WORD.sub("", text), _DIGIT_LETTER.sub(lambda m: "oleas"["01345".index(m.group())], text))):
        if not at_home and _near(_POINTS, _CLICK, seen):
            return warn("Points about to expire",
                        "It says your points are about to expire and gives a link to cash them in. Check your points "
                        "in the company's own app instead.")
        cut = _cut_words(seen)
        if not told_why and (
                _near(_CUT_OFF, _DO_IT, cut) or _near(_ID_UPDATE, _DO_IT, seen) or _DEAR_CUT.search(cut) or (sent and _CUT_OFF.search(cut) and not _TOP_UP.search(seen))):
            return _cut_off_warning()
        if not told_why and (_near(_BAD_ADDRESS, _DO_IT, seen) or _near(_BAD_ADDRESS, _FIX_ADDRESS, seen)):
            return warn("Parcel with a wrong address",
                        "It says a parcel can't reach you until you fix your address from this message. Track the "
                        "parcel on the courier's own site instead.")
        doubt = _NOT_ME.search(seen)
        if sent and doubt and not _CARD_NUMBER.search(seen) and (_GO_THERE.search(seen, doubt.start())
                               or _GO_VERB.search(seen, max(0, doubt.start() - 80), doubt.start())) and \
                _near(_CHANGED, _NOT_ME, seen):
            return warn("\"Wasn't you?\" with an unknown link",
                        "It reports a change or payment you may not know about, and its link isn't a site we know to "
                        "be official. Open the company's own app to check.")
        if _TAX_BACK.search(seen) and not at_home and (hosts or not _TAX_HELPER.search(seen)) and not (
                nowhere and _PAID_OUT.search(seen) and not _CLAIM_IT.search(seen)):
            return warn("Tax refund to claim",
                        "It says you have a tax refund and asks you to claim it from this message. Tax offices "
                        "don't do that. Sign in to the government's own site to check.")
        if sent and _REFUND_LINK.search(seen):
            return warn("Refund with an unknown link",
                        "It offers you a refund, and its link isn't a site we know to be official.")
        if _near(_FAMILY, _SWITCH, seen) and (_MONEY_TALK.search(seen) or not _PARENT_WRITES.search(seen)):
            return warn("Family member with a new number",
                        "It says it's your child or relative on a new or broken phone. Scammers send this to "
                        "strangers and ask for money next. Call the number you already have for them.", 25)
        if _near(_JOB, _DAY_PAY, seen) and _JOB_ASK.search(seen) and (
                sent or not _IN_THE_FIELD.search(seen) or _CHAT_APP.search(seen)):
            return warn("Job offer with easy daily pay",
                        "It offers easy work with daily pay from someone you didn't contact. These jobs often end "
                        "with you being asked to pay in money.", 25)
        if _BEQUEST.search(seen) and not _RAISED.search(seen):
            return warn("Large sum of money from a stranger",
                        "It offers you a share of a very large sum. Nobody gives money away by text, and the next "
                        "step is a fee.", 25)
        if (_CODE_ASK.search(seen) or _CODE_BACK.search(seen)) and \
                not (_IN_PERSON.search(seen) and not _MONEY_WAITS.search(seen)) and \
                not (_PLACE_CODE.search(seen) and not _YOUR_CODE.search(seen) and not FROM_THEM.search(seen)):
            return warn("Asks for a code sent to you",
                        "It asks you to pass on a code. That code can let them into your account. Never share one, even with "
                        "a friend: their account may have been taken over.", 25)
        sign_up = _SIGN_UP.search(seen) and not _FOR_MONEY.search(seen)
        if not sign_up and _WHO_ODD.search(seen) and any(_WHO_ODD.search(m.group()) and _WHO_SEND.search(
                seen, max(0, m.start() - 120), m.end() + 60) for m in islice(_WHO_LIST.finditer(seen), 20)) or \
                _near(_BANK_ASK, _BANK_WHY, seen):
            return warn("Asks for your personal details",
                        "It asks you to send personal or bank details in a message. A real prize, refund or job doesn't "
                        "work that way.", 25)
        if _near(_STUCK, _SEND_NOW, seen, 260) and not _USUAL_WAY.search(seen):
            return warn("Someone stuck who needs money",
                        "It says somebody you know is stuck and needs money sent to an account now. Call them on the "
                        "number you already have before you send anything.", 25)
        if _ERRAND.search(seen) and not _CHIPPED_IN.search(seen):
            return warn("Boss or agency asking for gift cards or a favour",
                        "It asks for gift cards or a quick errand, the way scammers do when they pose as a boss or an "
                        "agency. Check with the person another way.", 25)
        if _REOPEN.search(seen):
            return warn("Asks you to reply so its link works",
                        "Phones switch off links from unknown senders until you reply. A real company doesn't ask you to "
                        "get around that.", 25)
        if _near(_ROAD, _ROAD_LATE, seen, 80) and _ROAD_THREAT.search(seen) and \
                not (at_desk and not _PRESSES.search(seen)) and \
                (sent or not _NAMED_ROAD.search(seen) or _IN_A_RUSH.search(seen)):
            return warn("Unpaid toll or ticket",
                        "It says you owe a toll or ticket and hurries you to pay. Check on the toll company's or "
                        "city's own site instead.")
        if _near(_PAID_LURE, _PAID_LINE, seen) and _CONTACT.search(seen):
            return warn("Lure to an expensive number",
                        "It wants you to call or text a number that charges by the minute or message.")
        ways = {_LINK: sent, _REACH: leads or bool(_CONTACT.search(seen))}
        undone = _elsewhere(_DONE_DEAL, seen)
        for title, way, about, said, detail in _TEXT_STORIES:
            if title == _JOB_STORY and not sent and not _CHAT_APP.search(seen) and (
                    _YOU_APPLIED.search(seen) or _JOB_ALERT.search(seen) or _YOUR_FILE.search(seen) and not _MONEY.search(seen)) or \
                    title == _PRIZE_STORY and _you_play(seen) or \
                    title == "Dating or escort offer" and not sent and _CLUB.search(seen) or \
                    title == "Stranger with an unknown link" and _CLUB.search(seen) and not _FLIRTS.search(seen):
                continue
            if ways[way] and _near(about, said, undone if title in (_PRIZE_STORY, _PARCEL_STORY) else seen):
                return warn(title, detail)
        company = _LABEL.search(seen.strip())
        if sent and company and _GO_THERE.search(seen, company.end()):
            return warn("Well-known company, unknown link",
                        f"It says it's from {company.group(1)}, and its link isn't one of the sites we know that "
                        "company to use. Open the company's own app or type its address yourself.")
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
    r"\b(?:subscription|membership|plan|protection|policy) (?:auto-?)?(?:renewed|charged|debited)\b[^.!?]{0,20}(?:[$£€]|\b(?:usd|cad|gbp|eur)\b) ?\d",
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
    r"\b(?:pay\w*|vir\w+|vers\w+|r[éè]gl\w+)\b[^.!?]{0,90}\b(?:aujourd'hui|immédiatement|d'urgence|"
    r"sans délai|dès que possible)",
    r"\burgente?\b[^.!?]{0,40}\b(?:paiement|virement)\b")
# Why the old account can't be used, or why you can't check by phone.
_EXCUSE = _any(
    r"\b(?:old|previous|current|usual|other|our) (?:\w+ )?accounts?\b.{0,40}\b(?:audit\w*|frozen|on hold|"
    r"under (?:review|investigation)|restricted)\b",
    r"\b(?:can't|cannot|can not|unable to|not able to) (?:talk|speak|(?:take|answer|receive) (?:\w+ )?calls?)\b",
    r"\b(?:only|just) (?:reach|contact|reply to) me (?:by|on|via) (?:this )?e-?mail\b",
    r"\binutile d'appeler\b", r"\b(?:ne (?:peux|pouvons|puis) pas|impossible de) (?:prendre|répondre aux?|recevoir) (?:d'|les |des |aux )?appels?\b")

# Where somebody else's message starts inside this one. Anyone can type "Forwarded message", so
# it takes what a mail program puts there too: the lines with who wrote it and when.
_HEAD = r"[ \t>*_]{0,8}(?:from|sent|date|subject|to|de|envoyé|objet|à)[ \t*_]{0,4}:[^\n]{0,400}"
_HEADS = rf"(?=[^\n]{{0,8}}(?:\s{{0,8}}\n){{1,4}}{_HEAD}\n(?:[^\n]{{0,200}}\n){{0,3}}?{_HEAD})"
_WHEN = r"[^\d\n]{0,40}(?=\d)(?=[^\n]{0,60}?(?:\b(?:19|20)\d\d\b|\d ?[:h] ?\d\d))"
_PASSED_ON = _any(
    rf"(?<!-)-{{2,}} ?(?:forwarded message|original message|message transféré|message d'origine) ?-{{2,}}{_HEADS}",
    rf"\bbegin forwarded message\b{_HEADS}", rf"\bon {_WHEN}[\s\S]{{4,160}}?\bwrote:",
    rf"\ble {_WHEN}[\s\S]{{4,160}}?\ba écrit ?:")
_PASSED_ON_FROM = re.compile(r"[\w.+-]{1,64}@((?:[\w-]{1,63}\.){1,6}[a-z]{2,24})", re.I)


def _flat(text: str) -> str:
    return re.sub(r"\s+", " ", text.replace("\u2019", "'"))


def _parts(email: ParsedEmail) -> list[tuple[str, str, str]]:
    """(subject, text, sender's domain) for what the sender wrote, then for the
    message they passed on, if any. A receipt a friend forwards from Gmail is
    the shop's, so it's judged by the address it first came from. If that isn't
    shown, a note above it says that somebody passed it on: then by none ("")."""
    subject, body = email.subject, email.body_seen
    domain = email.from_addr.rsplit("@", 1)[-1]
    start = _PASSED_ON.search(body)
    # Somebody who answers an email writes something. A lone "Sam wrote:" on top is no answer.
    if start and start.group().endswith(":") and not body[:start.start()].strip():
        start = None
    if not start:
        if re.match(r"\s*(?:fwd?|tr) ?:", subject, re.I):
            domain = ""
        return [(subject, _flat(f"{subject}\n{body}"), domain)]
    # Nothing written above it and no address in it: then the words are the sender's own.
    unknown = "" if body[:start.start()].strip() else domain
    first = _PASSED_ON_FROM.search(body[start.start():start.end() + 400])
    return [(subject, _flat(body[:start.start()]), domain),
            (subject, _flat(body[start.start():]), first.group(1).lower() if first else unknown)]


def _named(text: str, hosts: list[str], domain: str) -> bool:
    """True if the message names its sender's own site or company anywhere."""
    site = _registered_domain(domain)
    name = re.sub(r"[^a-z0-9]", "", site.split(".")[0].lower())
    # "mail" is part of every "email", so a site with an everyday name has to be written in full.
    said = site in text.lower() if name in _ANY_NAME else name in re.sub(r"[^a-z0-9]", "", text.lower())
    return said or any(_registered_domain(h) == site for h in hosts)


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


# Fake "your mailbox is full" emails, in English, Spanish and French.
_A_BOX = r"(?<!my )(?:mail ?box|inbox|web ?mail|e-?mail (?:account|storage|box|quota)|mail (?:account|storage|quota))"
_FULL = (r"(?:full(?! of)|over (?:its |the |your )?(?:quota|limit)|out of (?:storage|space)|"
         r"(?:exceeded|reached|exceeds) (?:its|the|your)\b|(?:reached|at) (?:9[0-9]|100)(?:\.[0-9]{1,2})? ?%)")
_MAILBOX_FULL = _any(
    rf"\b{_A_BOX}\b(?: (?!was|were|had)[\w%.@-]{{1,40}}){{0,6}} {_FULL}",
    r"\b[0-9]{2,3} ?% of (?:your |the )?(?:[\w.]{1,12} ){0,2}(?:mail ?box|inbox|e-?mail|mail)\b",
    r"\b(?:exceeded|reached) (?:your|the) (?:[\w.]{1,12} ){0,2}(?:mail ?box|inbox|e-?mail|mail)\b",
    r"\b(?:mail ?box|inbox|e-?mail|mail) (?:storage |space )?(?:quota|limit|storage) (?:is |has been |was )?(?:exceeded|reached)\b",
    r"\bbuz[oó]n\b(?: [\w%.@-]{1,40}){0,6} llen[oa]\b",
    r"\bbo[iî]te (?:mail|e-?mail|aux lettres|de r[eé]ception|de messagerie)\b(?: [\w%.@-]{1,40}){0,6} (?:pleine|satur[eé]e)\b")
_MAILBOX_SIGN_IN = _any(
    r"\b(?:verify|validate|re-?validate|confirm|authenticate|re-?authenticate) "
    r"(?:[\w-]{1,20} ){0,5}(?:pass ?words?|passcode|log-?in|credentials|mail ?box|web ?mail|account|identity|ownership)\b",
    r"\b(?:enter|re-?enter|provide|submit) (?:[\w-]{1,20} ){0,5}(?:pass ?words?|passcode|credentials)\b",
    r"\bkeep (?:using )?(?:my |your |the )?(?:same|current|existing) password\b",
    r"\b(?:verifi(?:que|car|ca)|confirm(?:e|ar|a)|introdu(?:zca|cir)|valid(?:e|ar)) (?:[\w-]{1,20} ){0,3}(?:contraseña|cuenta)\b",
    r"\b(?:v[eé]rifi(?:ez|er)|confirme[rz]|valide[rz]|saisi(?:ssez|r)|entre[rz]) (?:[\w-]{1,20} ){0,3}(?:mot de passe|compte|identifiants)\b")
_MAILBOX_OPEN = _any(r"\b(?:sign|log)[ -]?in\b", r"\b(?:release|retrieve|recover) (?:[\w-]{1,20} ){0,4}(?:messages?|e-?mails?|them)\b",
                     r"\b(?:upgrade|increase|expand|get|add) (?:[\w-]{1,20} ){0,4}(?:storage|quota|space|mail ?box)\b")
# People also write about these emails.
_ABOUT_IT = _any(r"\b(?:phishing|scam(?:s|mers?)?|fake|fraud\w*|hame[cç]onnage|arnaques?|estafas?|claim(?:s|ing)?|pretend\w*|"
                 r"says?|said|saying|tell(?:s|ing) (?:me|you))\b")
_IN_CASE = re.compile(r"\b(?:if|when|whenever|once|before|si|quand|cuando)\b[^.!?]{0,20}$", re.I)
_NEVER = re.compile(r"(?:\b(?:never|not|ne|jamais|nunca|no)\b|n't\b)[^.!?]{0,40}$", re.I)
# Where Google and Microsoft mail is read.
_REAL_MAIL = ("outlook.office.com", "outlook.office365.com", "outlook.live.com", "mail.google.com", "one.google.com",
              "support.google.com", "support.microsoft.com")
# Words in names such as "IT Support" and "Webmail Team".
_NO_NAME = _OFFICE_WORDS | set(
    "administrator administrador email e it postmaster webmail mailbox inbox server sysadmin webmaster storage quota security "
    "technical tech host hosting cpanel roundcube domain manager alert alerts soporte correo messagerie".split())


def _asks(what: re.Pattern, text: str, start: int, end: int) -> bool:
    """True if this part of the text asks for it."""
    return any(not _NEVER.search(text[max(0, hit.start() - 50):hit.start()])
               for hit in what.finditer(text, max(0, start), end))


def _gives_no_name(email: ParsedEmail, text: str) -> bool:
    """True for "IT Support" when the email doesn't say whose."""
    name = set(re.findall(r"[^\W\d_]+", email.from_display[:300].lower()))
    if not name or not name <= _NO_NAME:
        return False
    label = _registered_domain(email.from_addr.rsplit("@", 1)[-1].lower()).split(".")[0]
    words = "".join(w for w in text.lower().split() if "/" not in w and "@" not in w)
    return re.sub(r"[^a-z0-9]", "", label) not in re.sub(r"[^a-z0-9]", "", words)


def _full_mailbox(email: ParsedEmail, hosts: list[str], text: str) -> Finding | None:
    """A fake "your mailbox is full" email. Real storage notices stay clean."""
    home = _registered_domain(email.to_addr.rsplit("@", 1)[-1].lower())
    if not any(h and h not in _REAL_MAIL and (_registered_domain(h) != home or is_shared_site(h)) for h in hosts):
        return None
    nameless = _gives_no_name(email, text)
    for hit in islice(_MAILBOX_FULL.finditer(text), 20):
        before = text[max(0, hit.start() - 120):hit.start()]
        if _IN_CASE.search(before) or _ABOUT_IT.search(before + text[hit.start():hit.end() + 12]):
            continue
        near = hit.start() - 250, hit.end() + 250
        if _asks(_MAILBOX_SIGN_IN, text, *near) or nameless and _asks(_MAILBOX_OPEN, text, *near):
            return Finding(
                WARN, "Full mailbox, and a link to sign in",
                "It says your mailbox is full and wants you to sign in or confirm your password through a "
                "link. Whoever runs your email doesn't need that. Open your email the way you always do and "
                "check your storage there.", weight=25, category="content")
    return None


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


_MAIL_HEADS = re.compile(rf"^{_HEAD}$|^[ \t>]{{0,8}}(?:on|le) [^\n]{{5,160}}(?:\n[^\n]{{0,80}})?(?:wrote|a écrit) ?:", re.I | re.M)


def _mailbox_story(email: ParsedEmail, hosts: list[str]) -> Finding | None:
    """A warning that your mailbox or its password is about to stop working,
    from someone who doesn't run it, with a link to somewhere else."""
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
    if not hosts and not (own and email.attachments):
        return None
    # People pass such emails on to ask about them, and scammers only pretend to. Either way the
    # words are here to be read, but the lines on top of the old message can name your address.
    body = email.body_seen
    if len(body) > 12_000:
        body = f"{body[:6000]}\n{body[-6000:]}"
    text = _flat(f"{email.subject}\n{_MAIL_HEADS.sub('', body)}").translate(_OTHER_ALPHABETS)
    if own and (_BOX_TROUBLE.search(text) or _PROVIDER_NEWS.search(text) or in_full and _BOX_NOTICE.search(text)):
        return Finding(
            BAD, "Pretends to be your own email provider",
            f"The sender's name says {own}, which is where your own address is, but it came from "
            f"{sender}. Real notices about your mailbox come from {own} itself. Don't use the link.",
            weight=30, category="content")
    if outside and email.to_addr and email.to_addr.lower() in text.lower() and _BOX_TROUBLE.search(text):
        return Finding(
            WARN, "Says your mailbox is about to stop working",
            "It warns about your mailbox or its password, but "
            + (f"nothing proves it came from {sender}" if yours else f"{sender} doesn't run your email")
            + f", and it wants you to use a link to {outside[0]}. This is how scammers steal email passwords.",
            weight=25, category="content")
    start = _PASSED_ON.search(body)
    if start and body[:start.start()].strip() and not _OFFICE.search(email.from_display):
        # A person asking about an email they got. What they wrote themselves counts.
        text = _flat(body[:start.start()])
    return _full_mailbox(email, hosts, text)


# How close the two halves of a story must be in an email. Newsletters go on
# for pages and can put the words together by chance.
STORY_NEAR = 150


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
    story = story_findings(text, outside, near=STORY_NEAR)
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

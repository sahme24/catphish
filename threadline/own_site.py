"""The site of a gym, a clinic or a club nobody has a list of, in a screenshot of an email.

They write about declined payments and late bills too, under their own name and with a link to a
site of that name, and then the link isn't odd. Whoever makes up an office makes up a site for it
as well, so the name excuses nothing when you lose something tonight, have to undo a charge you
know nothing about, hand over a secret, or pay before you get your money. A bank never gets the
excuse: even a small one has customers, and they are sent copies of its letters.
"""

from __future__ import annotations

import re

from .email_tricks import without_promises
from .stories import _any, names_itself, vouched_for

_LAST_LINES = 8     # where an email is signed
_MANY = 10          # links: more than a letter from a small office has

# Too long, or with a number or an address in it: that is no name.
_NO_NAME = re.compile(r"\d|@|https?:|\w\.\w|[!?]")
_A_BANK = _any(r"\b(?:(?<!food )(?<!blood )(?<!book )(?<!diaper )(?<!clothing )banks?|banking|banque(?! alimentaire| de sang)|credit union|caisse|financial|savings|trust|wallet|exchange|pay|payments?)\b")

_UNTIL_TONIGHT = (
    r"(?:tonight|tomorrow|demain|(?:by|before) (?:midnight|the end of (?:the day|today)|end of (?:the )?day)|"
    r"within (?:the next )?(?:\d{1,2}|a few|twelve|twenty[- ]four|forty[- ]eight) ?(?:hours?|hrs?|minutes?)|within the hour|"
    r"in the next (?:\d{1,2}|few) (?:hours?|minutes?)|ce soir|avant minuit|(?:d'ici|dans|sous) (?:les )?\d{1,2} (?:prochaines )?(?:heures?|minutes?))")
_OR_ELSE = (
    r"(?:(?:turned|shut|cut|switched) off|disconnect\w*|closed|closure|suspen\w+|locked|blocked|disabled?|deactivat\w+|terminat\w+|cancell?ed|deleted?|los[et]\w*|"
    r"charged|debited|arrest\w*|legal action|coup[e\u00e9]e?s?|d[e\u00e9]sactiv\w+|suspend\w*|ferm[e\u00e9]\w*|bloqu[e\u00e9]\w*|perd\w+|annul[e\u00e9]\w*)")
_SECRET = (r"(?:card numbers?|pin|cvv|cvc|security code|passwords?|passcode|sin|ssn|social (?:insurance|security) numbers?|online banking|"
           r"num[e\u00e9]ro de (?:la |votre )?carte|carte bancaire|nip|nas|mot de passe)")
_TOO_MUCH = _any(
    rf"\b{_UNTIL_TONIGHT}\b[^.!?]{{0,120}}\b{_OR_ELSE}\b", rf"\b{_OR_ELSE}\b[^.!?]{{0,120}}\b{_UNTIL_TONIGHT}\b",
    r"\b(?:did(?:n't| not)|have(?:n't| not)|not) (?:\w+ ){0,2}(?:authori[sz]e\w*|make|made|place\w*|request\w*|recogni[sz]e\w*|approve\w*|order\w*)\b[^.!?]{0,60}"
    r"\b(?:cancel|stop|dispute|refund|reverse)\b",
    r"\b(?:n'avez pas|n'\u00eates pas|pas) (?:\w+ ){0,2}(?:autoris|command|demand|reconn|effectu)\w*\b[^.!?]{0,60}\b(?:annul\w+|contest\w+|rembours\w+)\b",
    r"\b(?:enter|provide|give|confirm|verify|send|submit|type|include|reply with|inscrivez|entrez|saisissez|fournissez|envoyez|confirmez)\b[^.!?]{0,60}"
    rf"\b{_SECRET}\b",
    r"\b(?:claim|collect|unlock|release) (?:your |the |this )?(?:[\w$.,]+ ){0,2}(?:refunds?|money|funds?|grants?|payouts?|compensation|credits?|prizes?|rewards?|rebates?|cash|it)\b")
# "A processing fee is due before we send you the grant." A shop that tells you about customs has no money for you.
_FEE = _any(r"\b(?:refundable|processing|release|verification|clearance|handling|insurance|activation|administration|admin|transfer) (?:[\w$.,]+ ){0,2}(?:fees?|deposit|charges?|tax)\b",
            r"\brefundable \$?\d", r"\bfrais de (?:traitement|dossier|d[e\u00e9]douanement|lib[e\u00e9]ration|v[e\u00e9]rification|transfert)\b")
_YOUR_MONEY = _any(r"\b(?:pay ?outs?|funds|grants?|prizes?|winnings?|withdrawal|inheritance|compensation|settlement|loans?|refunds?|disburse\w*|bourse|subvention|h[e\u00e9]ritage|"
                   r"remboursement|pr[e\u00ea]ts?|gains?)\b", r"\breceive (?:the |your )?(?:[\w.,]+ ){0,2}\$\d")


def _asks_too_much(words: str) -> bool:
    words = without_promises(words.replace("\u2019", "'"))
    return bool(_TOO_MUCH.search(words) or _FEE.search(words) and _YOUR_MONEY.search(words))


def _names(name: str, message: str) -> list[str]:
    """Who writes: the name on top, "People & Culture (Kestrel)" for Kestrel, and the short lines at the end."""
    team = re.search(r"\(([^()]{2,40})(?:\)|$)", name)
    lines = [line for raw in message.split("\n") if (line := " ".join(raw.split()).strip(" ,.-|*"))]
    signed = [line for line in lines[1:][-_LAST_LINES:] if len(line) <= 45 and not _NO_NAME.search(line)]
    return list(dict.fromkeys(one for one in (name, team[1] if team else "", *signed) if one))


def own_sites(name: str, words: str, message: str, hosts: list[str]) -> tuple[str, ...]:
    """Those of the `hosts` that are called what the sender calls itself. `name` stands above the email, if it shows one,
    `message` has the line breaks that `words` have not."""
    if len(hosts) > _MANY or _A_BANK.search(name) or _asks_too_much(words):
        return ()
    names = _names(name, message)
    return tuple(h for h in hosts if h and not vouched_for(h) and any(names_itself(f"{one}: {words[:2000]}", h) for one in names))

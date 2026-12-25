"""What nobody honest asks for in an email, read out of a screenshot of one.

"Keep $400 and wire the rest." "Install AnyDesk so we can send your refund." "Verify your
email password to hear the message." One such request says more than any number of worried
words around it, so each of these stands alone. A bank's advice repeats them after "never",
and an article about scams quotes them: those are left alone.
"""

from __future__ import annotations

import re
from itertools import islice

from .models import WARN, Finding
from .stories import _ABOUT_IT, _EMAIL_PHONE, _MONEY, _any

_NOT_THIS = re.compile(r"(?:\b(?:never|not|no|nobody|without|jamais|ne|pas|refuse|if (?:some|any)(?:one|body)|anyone who|si quelqu'un)\b|n't\b)[^.!?]{0,60}$", re.I)
_SUM = rf"(?:{_MONEY.pattern})"


def _near(first: re.Pattern, second: re.Pattern, text: str, reach: int = 200) -> re.Match | None:
    """The first of `first` that is asked for, with one of `second` close to it."""
    for hit in islice(first.finditer(text), 40):
        before = text[max(0, hit.start() - 120):hit.start()]
        if second.search(text, max(0, hit.start() - reach), hit.end() + reach) and not (_NOT_THIS.search(before) or _ABOUT_IT.search(before)):
            return hit
    return None


def _found(title: str, detail: str, weight: int = 30) -> Finding:
    return Finding(WARN, title, detail, weight=weight, category="content")


# "Deposit the cheque, keep $400 for your time and wire the rest."
_KEEP_SOME = _any(rf"\b(?:keep|retain|deduct|gardez|conservez)\b[^.!?]{{0,40}}(?:{_SUM}|\b\d{{1,2}} ?%)")
_PASS_ON = _any(r"\b(?:send|wire|transfer|forward|return|refund|e-?transfer|mail|pay|envoyez|transf[e\u00e9]rez)\b[^.!?]{0,30}"
                r"\b(?:rest|remaind\w+|remaining|balance|difference|excess|overpayment|left ?over|surplus|reste|solde)\b",
                r"\b(?:use|spend) (?:the )?(?:rest|remaind\w+|remaining|balance)\b[^.!?]{0,60}\b(?:gift ?cards?|vendors?|equipment|suppl\w+)\b")
_A_CHEQUE = _any(r"\b(?:cheques?|checks?|money orders?|ch\u00e8ques?|deposit|payment)\b")

# "Verify your 24-word recovery phrase."
_SECRET_WORDS = (r"(?:(?:12|18|24|twelve|twenty[- ]four)[- ]?words?(?: (?:\w+ ){0,3}(?:phrase|key))?|(?:seed|secret|recovery|backup|mnemonic)(?: (?:recovery|secret|seed|backup|pass))?"
                 r" ?(?:phrase|words)|phrase (?:secr[e\u00e8]te )?de r[e\u00e9]cup[e\u00e9]ration)")
_GIVE_WORDS = _any(rf"\b(?:enter|verify|confirm|provide|submit|type|validate|share|send|give|synchroni[sz]e|sync|entrez|saisissez|confirmez|v[e\u00e9]rifiez)\b[^.!?]{{0,40}}\b{_SECRET_WORDS}\b")

# "Install AnyDesk so we can process your refund."
_TOOL = (r"(?:any ?desk|team ?viewer|ultra ?viewer|rust ?desk|alpemix|supremo|aweray|awe ?sun|screen ?connect|zoho assist|quick ?(?:assist|support)|log ?me ?in(?: rescue)?|"
         r"go ?to ?assist|hop ?to ?desk)")
_LET_US_IN = _any(rf"\b(?:download|install|open|run|get|use|launch|start|via|through|with|t[e\u00e9]l[e\u00e9]chargez|installez|ouvrez)\b[^.!?]{{0,30}}\b{_TOOL}\b")
_YOUR_MONEY = _any(r"\b(?:refunds?|bank(?:ing)? (?:account|app|details|login)|checking|chequing|credited|reimburse\w*|unauthori[sz]ed|remboursement|compte bancaire)\b")

# "Your modem is infected. Call within 2 hours."
_DEVICE = (r"(?:computers?|pc|laptop|devices?|modem|router|wi-?fi|network|phone|iphone|mac|ip(?: address)?|windows|system|ordinateur|appareil|t[e\u00e9]l[e\u00e9]phone|r[e\u00e9]seau)")
_IS_SICK = _any(rf"\b(?:your|this|votre|cet) (?:[\w.'-]{{1,20}} ){{0,3}}{_DEVICE}\b[^.!?]{{0,70}}\b(?:infect\w*|hacked|pirat[e\u00e9]\w*|compromised|compromis|spyware|malware|trojans?|virus\w*|ransomware|logiciels? malveillants?)\b")
_CALL_US = _any(rf"\b(?:call|contact|dial|phone|ring|reach|appelez|composez)\b[^.!?]{{0,80}}{_EMAIL_PHONE.pattern}")
_DROP_ALL = _any(r"\b(?:immediately|right (?:now|away)|at once|urgently|as soon as possible|imm[e\u00e9]diatement)\b", r"\b(?:with)?in (?:the next )?\w{1,8} (?:hours?|minutes?)\b",
                 r"\bdans les \w{1,8}(?: prochaines?)? (?:heures?|minutes?)\b", r"\b(?:do not|don't|ne) (?:restart|re-?boot|shut|turn|switch|close|unplug|ignore|fermez|red[e\u00e9]marrez|[e\u00e9]teignez)\b")

# "Submit your SSN, date of birth and bank details."
_HAND_OVER = _any(r"\b(?:submit|provide|send|enter|confirm|verify|reply with|give|supply|fill in|update|validate|fourni\w*|confirme[rz]|entre[rz]|saisi\w+|envoye[rz]|(?:re)?valide[rz]|v[e\u00e9]rifie[rz])\b")
_WHO_YOU_ARE = tuple(re.compile(part, re.I) for part in (
    r"\b(?:ssn|social (?:security|insurance)(?: numbers?)?|sin (?:number|card)|num[e\u00e9]ro d'assurance sociale|nas)\b",
    r"\b(?:(?:bank(?:ing)?|routing|checking|chequing) (?:\w+ ){0,2}(?:numbers?|details|info\w*)|"
    r"num[e\u00e9]ro de compte(?: bancaire)?|(?:coordonn[e\u00e9]es|informations) bancaires)\b",
    r"\b(?:(?:credit |debit |bank )?card (?:numbers?|details|info\w*)|num[e\u00e9]ro de (?:votre )?carte)\b",
    r"\b(?:cvv|cvc|pin(?: code| number)?|nip|online banking (?:password|login)|e-?mail (?:access|password)|mot de passe|acc[e\u00e8]s courriel)\b"))
_MORE_ABOUT_YOU = re.compile(r"\b(?:date of birth|birth ?date|dob|date de naissance|mother'?s maiden name|driver'?s? licen[cs]e|passport|permis de conduire|passeport)\b", re.I)

# "Verify your work email password to open the document."
_A_THING = _any(r"\b(?:files?|documents?|pdf|spreadsheet|voice ?mail|(?:voice|audio|vocal|secure|encrypted) messages?|message vocal\w*|fax|recording|invoice|letter|attachment|statement|contract|proposal|"
                r"enregistrement|fichier|facture|contrat|pi[e\u00e8]ce jointe|onedrive|sharepoint|docusign|dropbox)\b")
_OPEN_IT = (r"(?:view|open|access|read|download|listen|hear|play|unlock|review|retrieve|see|release|sign|[e\u00e9]couter|ouvrir|voir|lire|t[e\u00e9]l[e\u00e9]charger|consulter|d[e\u00e9]verrouiller|signer)")
_MAIL_PASS = (r"(?:(?:e-?mail|webmail|mail ?box|outlook) (?:account )?pass ?word|mot de passe (?:de (?:votre )?)?(?:courriel|messagerie|bo[i\u00ee]te|professionnel)\w*)")
_WORK_PASS = (r"(?:(?:e-?mail|work|corporate|company|business|office ?365|microsoft(?: ?365)?|domain) (?:[\w&-]+ ){0,3}(?:pass ?word|credentials))")
_PROVE = r"(?:verify|confirm|validate|authenticate|re-?enter|confirmez|v[e\u00e9]rifiez|validez)"
_TYPE = r"(?:enter|provide|type|use|using|with|entrez|saisissez|avec)"
_PASS_FOR_IT = _any(
    rf"\b{_PROVE}\b[^.!?]{{0,30}}\b(?:{_MAIL_PASS}|{_WORK_PASS})\b[^.!?]{{0,40}}\b{_OPEN_IT}\b",
    rf"\b(?:to|pour) {_OPEN_IT}\b[^.!?]{{0,60}}\b{_PROVE}\b[^.!?]{{0,30}}\b(?:{_MAIL_PASS}|{_WORK_PASS})\b",
    rf"\b{_TYPE}\b[^.!?]{{0,20}}\b{_MAIL_PASS}\b[^.!?]{{0,40}}\b{_OPEN_IT}\b", rf"\b(?:to|pour) {_OPEN_IT}\b[^.!?]{{0,60}}\b{_TYPE}\b[^.!?]{{0,20}}\b{_MAIL_PASS}\b")
_WORK_LOGIN = _any(r"\b(?:sign|log)(?:ging|ing)? ?in (?:\w+ )?(?:with|using) (?:your )?(?:work|corporate|company|business|employee|network) (?:[\w-]+ ){0,3}(?:pass ?word|credentials|log-?in)\b")
_OR_ELSE = _any(r"\b(?:otherwise|or (?:you(?:'ll| will) )?(?:lose|be (?:locked|suspended|blocked)))\b[^.!?]{0,80}\b(?:payroll|pay|paid|access|vpn|account|suspend\w*|pause\w*|lock\w*|block\w*)\b")

# "Pay the refundable insurance to release the buyer's money."
_PAY_FIRST = _any(rf"\b(?:pay|send|cover|transfer|payez|versez)\b[^.!?]{{0,30}}{_SUM}[^.!?]{{0,50}}\b(?:refundable|insurance|clearance|release|activation|unlock\w*|assurance|remboursable)\b")
_THEN_YOURS = _any(r"\b(?:release|unlock|lib[e\u00e9]rer|d[e\u00e9]bloquer)\b[^.!?]{0,30}\b(?:funds|money|payment|cash|winnings|prize|fonds|argent|paiement)\b",
                   r"\b(?:receive|get|collect|recevoir)\b[^.!?]{0,30}\b(?:funds|winnings|prize|fonds|gains)\b",
                   r"\b(?:buyer|acheteur)\b[^.!?]{0,40}\b(?:already )?(?:paid|pay[e\u00e9])\b")

# "Skip the site's fees and wire it to our manager."
_NO_FEES = _any(r"\b(?:avoid|skip|save(?: on)?|bypass|without|[e\u00e9]viter|sans)\b[^.!?]{0,30}\b(?:airbnb|vrbo|booking\.com|expedia|ebay|etsy|poshmark|marketplace|kijiji|platform)\b[^.!?]{0,20}\b(?:fees?|frais|commissions?)\b")
_BY_WIRE = _any(r"\b(?:wire|zelle|e-?transfer|interac|bank transfer|cash ?app|venmo|crypto|bitcoin|western union|money ?gram|virement)\b")

# "Settle the fine today or officers will come."
_ARREST = _any(r"\b(?:arrest warrants?|warrants? (?:for|against) (?:your|you)|you(?:'ll| will| may| could)? (?:be|get) arrested|your arrest|arrest you|mandat d'arr(?:[e\u00ea]t|estation)|votre arrestation)\b")
_PAY_OR_ELSE = _any(rf"\b(?:unless|until|or|to avoid|avoid|before|[a\u00e0] moins|pour [e\u00e9]viter|sinon)\b[^.!?]{{0,80}}\b(?:pay|settle|clear|r[e\u00e9]gle[rz]|paye[rz])\b[^.!?]{{0,80}}{_SUM}",
                    rf"\b(?:pay|settle|clear|r[e\u00e9]gle[rz]|paye[rz])\b[^.!?]{{0,80}}{_SUM}[^.!?]{{0,80}}\b(?:or|to avoid|avoid|before|sinon|pour [e\u00e9]viter)\b")

# "Could you send $1,800 in gift cards?", not "I'll send $25 in gift cards to the winner."
_IN_CARDS = _any(r"\b(?:(?:can|could|would|will) you|please|kindly|(?:need|want|ask\w*) you to|you (?:must|need to|have to|should)|pouvez-vous|pourriez-vous|peux-tu|veuillez)\b[^.!?]{0,30}"
                 rf"\b(?:send|wire|transfer|pay|envoyer|envoie|payer)\b[^.!?]{{0,60}}{_SUM}[^.!?]{{0,60}}\b(?:in|via|by|through|with|using|as|en)\b[^.!?]{{0,40}}\b(?:gift ?cards?|cartes?[- ]cadeaux?)\b")


def _hand_over(text: str) -> re.Match | None:
    """The place that asks for two things only a thief wants together."""
    for hit in islice(_HAND_OVER.finditer(text), 60):
        end = next((stop.start() for stop in re.finditer(r"[.!?](?:\s|$)", text[hit.end():hit.end() + 200])), 200)
        asked = text[hit.end():hit.end() + end]
        told = [bool(part.search(asked)) for part in _WHO_YOU_ARE]
        # Hotels and airlines do ask for a passport and a card.
        if sum(told) >= 2 or (told[0] or told[1] or told[3]) and _MORE_ABOUT_YOU.search(asked):
            before = text[max(0, hit.start() - 120):hit.start()]
            if not (_NOT_THIS.search(before) or _ABOUT_IT.search(before)):
                return hit
    return None


def email_asks(text: str, by_name: bool = False) -> list[Finding]:
    """Everything of this kind that an email asks for. `text` is the message in one line,
    and `by_name` says it greets somebody by name, as an employer does who needs your details."""
    found = []
    if _near(_KEEP_SOME, _PASS_ON, text) and _A_CHEQUE.search(text):
        found.append(_found(
            "A job that starts with a cheque",
            "It pays you too much and wants you to pass the rest on. The cheque or payment turns out to be fake days later, and the money "
            "you sent is gone. No real employer or buyer pays that way.", 35))
    if _near(_GIVE_WORDS, _GIVE_WORDS, text):
        found.append(_found(
            "Wants you to verify a crypto wallet",
            "It asks for the secret words of a crypto wallet. Whoever has those has your money, and no company ever needs them. "
            "Never type them into a page.", 45))
    if _near(_LET_US_IN, _YOUR_MONEY, text, 300) and _EMAIL_PHONE.search(text):
        found.append(_found(
            "Wants to get into your computer",
            "It wants you to install a program that lets them see and use your computer, and it talks about a refund or your bank. "
            "No company pays a refund that way. Don't call, and don't install it.", 45))
    if not by_name and _near(_IS_SICK, _CALL_US, text, 300) and _DROP_ALL.search(text):
        found.append(_found(
            "Says your device is infected",
            "It says your computer or your internet has a virus and gives a number to call. Nobody can see that from outside. Scammers "
            "answer that number and ask to get into your computer.", 35))
    if not by_name and _hand_over(text):
        found.append(_found(
            "Asks for your ID and bank details",
            "It wants things like your social insurance number, your bank details or your card number by email. With those together, somebody "
            "can take money or open accounts in your name. Don't send them.", 35))
    if _near(_PASS_FOR_IT, _A_THING, text, 250) or _near(_WORK_LOGIN, _OR_ELSE, text, 160):
        found.append(_found(
            "Wants your email password to show you something",
            "A real file or message opens in the app you already use. This one wants your email or work password first, which is how "
            "scammers get into mailboxes. Ask the sender another way.", 25))
    if _near(_PAY_FIRST, _THEN_YOURS, text, 250):
        found.append(_found(
            "Money that waits until you do something",
            "It says money is ready for you, but you have to pay something first. No buyer, bank or courier works that way. The money "
            "isn't there.", 35))
    if _near(_NO_FEES, _BY_WIRE, text, 200):
        found.append(_found(
            "Wants you to pay outside the site",
            "It wants the money sent directly instead of through the site you found it on. Then nobody can get it back for you if the "
            "place or the thing doesn't exist."))
    if _near(_ARREST, _PAY_OR_ELSE, text, 250):
        found.append(_found(
            "Threat of arrest or seizure",
            "It threatens you with arrest unless you pay. No police, court or tax office does that in an email. Don't pay or answer.", 45))
    if _near(_IN_CARDS, _IN_CARDS, text):
        found.append(_found(
            "Asks you to buy gift cards",
            "It asks you to send money as gift cards. Only scammers want to be paid that way, because it can't be traced or taken back.", 40))
    return found

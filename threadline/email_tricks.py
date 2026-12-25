"""What the usual scam emails say, read out of a screenshot of one.

Such a picture often shows no sender and no link, so only the words are left: your mailbox
is about to stop working, an account needs your details, a bill for something you never
bought, money that waits until you pay, "I hacked you", photos about to be deleted, a job
that starts with a cheque. Friends, shops and offices write about all of these things. So a
warning needs what only the scam says ("I hacked you", "not a business user"), or two of its
usual signs together and nobody greeted by name.
"""

from __future__ import annotations

import re
from itertools import islice

from .models import WARN, Finding
from .stories import _ABOUT_IT, _BOX_TROUBLE, _CHARGED, _EMAIL_PHONE, _MAILBOX_FULL, _MONEY, _any

_S = r"(?:[^.!?]|[.!?](?=\S))"      # within a sentence: the dot in an address doesn't end it
_NEAR = 220


def _both(first: re.Pattern, second: re.Pattern, text: str, reach: int = _NEAR) -> re.Match | None:
    """The first of `first` with one of `second` close to it."""
    return next((hit for hit in islice(first.finditer(text), 60)
                 if second.search(text, max(0, hit.start() - reach), hit.end() + reach)), None)


# "We won't send", "Never enter": what follows is said not to happen.
_NOT_THIS = re.compile(r"(?:\b(?:never|not|no|nobody|without|jamais|ne|pas)\b|n't\b)[^.!?]{0,60}$", re.I)


# ---- your mailbox ------------------------------------------------------------

_MAIL = r"(?:e-?mails?|messages?|mails)"
_BOX = (r"(?:mail ?box(?:es)?|web ?mail|e-?mail (?:account|server|service|storage|box|licen[cs]e|hosting|system|quota|version|portal|access|domain)|"
        r"mail (?:server|account|storage|quota|box)|c-?panel|roundcube|zimbra|outlook web(?: ?app)?|exchange server|office ?365(?: account)?|"
        r"microsoft(?: ?365)? account|imap)")
_HELD = (r"(?:on[- ]hold|quarantin\w*|held (?:back|by|on|in|for|up)|queued|restrain\w*|pending|blocked|stuck|delayed|suspended|withheld|rejected|"
         r"undelivered|unreceived|undeliverable|un ?approved|bounc\w*|fail\w*|stopped|not (?:been )?(?:delivered|synchroni[sz]ed)|"
         r"(?:could|can)(?: ?not|n't) be (?:delivered|sent|received))")
_WAITING = _any(
    rf"\b(?:some|your|these|important|new|more|incoming|outgoing|several|\(?\[?\d{{1,3}}\]?\)?|two|three|four|five|six|seven|eight|nine|ten)[ )\]]"
    rf"(?:[\w()\[\]-]{{1,14}} ){{0,3}}{_MAIL}\b{_S}{{0,50}}\b{_HELD}\b{_S}{{0,90}}\b(?:servers?|mail ?box|in ?box|storage|quota|error|portal|sync\w*|"
    r"bandwidth|validat\w*|authenticat\w*|deliver\w*)\b",
    rf"\b(?:you have|you've got|there are|your) (?:[\w()\[\]{{}}-]{{1,14}} ){{0,4}}(?:pending|undelivered|quarantined|blocked|held|unreceived|suspended|"
    rf"un ?approved|failed|undeliverable|on-?hold) (?:incoming |new |e-?mail |important )?{_MAIL}\b",
    rf"\b(?:stopped|unable|not able|fail\w*|problems?|errors?|issues?) (?:\w+ ){{0,2}}(?:receiv\w*|deliver\w*|synchroni[sz]\w*|with) (?:\w+ ){{0,3}}"
    rf"(?:incoming|outgoing) (?:\w+ )?{_MAIL}\b",
    rf"\b(?:stopped|prevent\w*|restrict\w*|block\w*|disrupt\w*|delay\w*|suspend\w*)\b{_S}{{0,40}}\b(?:incoming|outgoing|new incoming)"
    rf"(?: and (?:incoming|outgoing))? {_MAIL}\b",
    rf"\b(?:prevent\w*|stopped|delay\w*|block\w*|held|reject\w*)\b{_S}{{0,20}}\bdelivery of\b{_S}{{0,30}}\b{_MAIL}\b",
    r"\b(?:remove|release) (?:the |your |this |all )?(?:e-?mail|mail|messages?) hold\b", rf"\brelease (?:\w+ ){{0,2}}(?:pending|held|important|quarantined|blocked|undelivered) {_MAIL}\b",
    rf"\brelease {_MAIL} (?:placed |put |kept )?on[- ]hold\b")
_ENDS = (r"(?:de-?activat\w*|suspen\w*|terminat\w*|shut(?:ting)? ?down|block\w*|disabl\w*|delet\w*|clos(?:ed|ure|ing)|expir\w*|lock(?:ed|out)|"
         r"log(?:ged)? ?out|restrict\w*|limited|re-?validat\w*|re-?authenticat\w*|re-?activat\w*|out ?dated|low storage|used up|exceeded|lost|"
         r"interrupt\w*|disrupt\w*|barred|out of date|(?:flagged|marked) as (?:a )?spam\w*|black ?list\w*)")
_BOX_ENDS = _any(rf"\b(?:your|this|the) (?:[\w.@'-]{{1,40}} ){{0,3}}{_BOX}\b{_S}{{0,70}}\b(?:{_ENDS}|disconnect\w*)\b",
                 rf"\byour e-?mail (?:is|has been|will(?: be)?|was) (?:\w+ ){{0,3}}{_ENDS}\b",
                 rf"\b{_ENDS}\b{_S}{{0,40}}\b(?:your|this|the) (?:[\w.@'-]{{1,40}} ){{0,2}}{_BOX}\b")
_KEEP_IT = _any(
    r"\b(?:(?:re-?)?(?:confirm|verify|validate|activate|authenticate|configure)|update|upgrade|renew|restore|unlock|continue (?:using|to use|to access|with|same)|"
    r"keep (?:using|same|my|your|current|the same)|retain|avoid|prevent|stay|remain|cancel (?:the |this |de-?activation|request)|increase|free up|"
    r"add (?:more )?storage|use free|clean ?up|proceed|resolve|fix|rectify|log ?in|sign ?in|click|re-?set|accept)\b")
# "jose@shop.example has stopped receiving", "Access to jo@shop.example will be closed".
_ADDRESS_ENDS = _any(
    rf"(?<!to )(?<!\S)[\w.+'\"(<-]{{1,40}}@[\w-]{{1,40}}\.[a-z.]{{2,20}}\b['\u2019\")> ]{{0,4}} ?(?:e-?mail|mail ?box|account|password|has|have|is|will|storage|quota|are|was)\b"
    rf"{_S}{{0,60}}\b(?:{_ENDS}|full|pending|on hold|stopp?ed)\b")
_AN_ADDRESS = r"[\w.+'\"\u201c\u201d(<-]{1,40}@[\w-]{1,40}\.[a-z.]{2,20}"
_OWNER = _any(rf"\b(?:confirm|verify|validate|prove)\b{_S}{{0,30}}\bownership\b{_S}{{0,60}}(?:@|\be-?mail\b|\bmail ?box\b|\bdomain\b)",
              rf"\bto (?:continue|keep) (?:to )?(?:us(?:e|ing)|access(?:ing)?)\b{_S}{{0,40}}(?:\b(?:{_BOX}|e-?mail address|this e-?mail)\b|{_AN_ADDRESS}){_S}{{0,60}}"
              r"\b(?:must|need to|have to|will need to|please|kindly|verify|confirm)\b",
              r"\bdomain (?:owner(?:ship)? )?(?:validation|verification) (?:for|of)\b",
              rf"\b(?:confirm|verify|validate|prove)\b{_S}{{0,30}}\bownership\b{_S}{{0,60}}\b(?:ssl|certificate|hosting)\b",
              rf"\b(?:verify|confirm|validate|update)\b{_S}{{0,40}}{_AN_ADDRESS}{_S}{{0,40}}\bto (?:prevent|avoid|keep|continue)\b",
              rf"{_AN_ADDRESS}{_S}{{0,40}}\b(?:has|have) not (?:yet )?(?:accepted|been (?:verified|validated|confirmed|updated))\b")
# "Please validate your mailbox", "Your webmail account requires an update", "Email verification is required".
_BOX_NEEDS = _any(
    r"\b(?:re-?)?(?:validate|verify|confirm|authenticate|updated?|upgrade|re-?activate|secure) (?:your|the|this|ur) (?:[\w.@'-]{1,40} ){0,2}"
    r"(?:mail ?box|web ?mail(?: ?box| account)?|(?:e-?)?mail account)\b",
    rf"\b(?:mail ?box|web ?mail(?: ?box| account)?|(?:e-?)?mail account)\b{_S}{{0,60}}\b(?:requires?|needs?|must be|due for)\b{_S}{{0,20}}\b(?:updat\w*|validat\w*|verif\w*|upgrad\w*|"
    r"authenticat\w*|confirm\w*)\b",
    r"\byour e-?mail (?:requires?|needs?) (?:\w+ ){0,3}(?:updat\w*|(?:re-?)?validat\w*|verif\w*|upgrad\w*|re-?activat\w*)\b",
    rf"\b(?:virus\w*|malware)\b{_S}{{0,60}}\b(?:detected|found)\b{_S}{{0,30}}\b(?:e-?mail account|mail ?box|web ?mail)\b",
    r"\be-?mail (?:address |account )?(?:verification|validation|authentication) (?:is )?required\b", r"\brequired e-?mail (?:verification|validation)\b",
    rf"\b(?:block\w*|disconnect\w*|barred|restrict\w*|stopp?ed|prevent\w*|unable|(?:not|won'?t) be able|disabled|suspended)\b{_S}{{0,30}}\b(?:from |to )?"
    r"(?:send(?:ing)?|receiv(?:e|ing))(?: and | or |/| & )(?:send(?:ing)?|receiv(?:e|ing))\b",
    rf"\b(?:detected|found|there is|fix|resolve)\b{_S}{{0,20}}\b(?:an? )?(?:errors?|virus\w*|threats?)\b{_S}{{0,40}}\b(?:in|on) (?:your|the|this) (?:[\w.@'-]{{1,40}} ){{0,2}}{_BOX}\b")


_LOST_MAIL = _any(r"\bundelivered[ -](?:e-?mails?|messages?)\b", r"\b(?:e-?mails?|messages?)\b.{0,60}\b(?:fail\w* to (?:be )?deliver\w*|pending delivery)\b",
                  r"\be-?mail account\b.{0,30}\bverif\w*")
# A password does run out at some offices. They have you choose a new one, not verify the old one.
# "Your verification code is 4471. It expires in 10 minutes. Not you? Change your password." is neither.
_PASSWORD_ENDS = _any(r"\bpass ?word\b[^.!?]{0,80}\b(?:expir\w*|due)\b", r"\bexpir\w*[^.!?]{0,60}\bpass ?word\b")
_PROVE_IT = _any(r"\b(?:continue with |proceed (?:with|to) )?(?:verification|validation)\b(?! codes?\b)", r"\b(?:rectify|re-?validate)\b",
                 r"\b(?:verify|validate|confirm) (?:your |the |this )?(?:e-?mail |mail ?box |current |existing )?(?:account|mail ?box|e-?mail|pass ?word|identity)\b", r"\bretain\b")
# "Your message to sam@shop.example wasn't delivered": your mail program telling you about your own email.
_CAME_BACK = _any(r"\byour (?:message|e-?mail) (?:to\b|was(?:n't| not) (?:sent|delivered)|(?:could|can)(?: ?not|n't) be (?:sent|delivered))", r"\baddress not found\b")


# What a real "almost full" notice tells you to do, and what only the fake ones want.
_TIDY_UP = _any(r"\b(?:delete|remove|archive|empty|move|sort|supprime[rz]|archive[rz]|vide[rz]|d[e\u00e9]place[rz])\b[^.!?]{0,40}\b(?:(?:old|older|large|larger|big|unneeded|unwanted|"
                r"unused|extra|deleted|junk|project|anciens?|volumineux) (?:[\w-]+ ){0,2}(?:messages?|e-?mails?|items?|files?|attachments?|folders?|threads?|courriels?|fichiers?)|trash|junk folder|corbeille)\b")
_GOOGLE_SAYS = _any(r"\bstorage\b.{0,60}\bgoogle drive, gmail,? and google photos\b")
_THROUGH_IT = _any(r"\b(?:re-?)?(?:verif|validat|confirm|authenticat|activat)\w*\b", r"\b(?:click|tap|button|link|below|pass ?word|restore|retain|avoid|prevent|suspen\w*|de-?activat\w*|terminat\w*|cliquez|bouton)\b",
                   r"\b(?:increase|upgrade|add|extend|update)\b[^.!?]{0,30}\b(?:mail ?box|quota|storage|account|limit)\b")


def _tidy_up(text: str) -> bool:
    """A notice that tells you which mail to delete, and wants nothing done through the email."""
    return bool(_TIDY_UP.search(text) or _GOOGLE_SAYS.search(text)) and not _THROUGH_IT.search(text)


# The one in the hall, with a key.
_IN_THE_HALL = _any(r"\b(?:parcels?|packages?|lockers?|building|lobby|letter carrier|mail ?box key|canada post|postal|flyers|colis|concierge|cl[e\u00e9] de (?:la |votre )?bo[i\u00ee]te)\b")


def _mailbox(text: str) -> Finding | None:
    # "Keep using your current password" is told by itself, with the ways people say it without a trick.
    hit = next((hit for hit in islice(_BOX_TROUBLE.finditer(text), 20) if not hit.group().lower().startswith("keep")), None) or \
        next(filter(None, (rule.search(text) for rule in (_MAILBOX_FULL, _WAITING, _LOST_MAIL, _ADDRESS_ENDS, _OWNER, _BOX_NEEDS))), None) or \
        _both(_BOX_ENDS, _KEEP_IT, text, 150) or _both(_PASSWORD_ENDS, _PROVE_IT, text, 150)
    if not hit or _ABOUT_IT.search(text, max(0, hit.start() - 120), hit.end() + 12) or _CAME_BACK.search(text, max(0, hit.start() - 200), hit.end() + 200) or _tidy_up(text):
        return None
    if _IN_THE_HALL.search(text, max(0, hit.start() - 120), hit.end() + 120) and not _THROUGH_IT.search(text):
        return None
    return Finding(
        WARN, "Says something is wrong with your mailbox",
        "It says your mailbox, its password or messages waiting for you need something from you. That is how scammers get email "
        "passwords. Don't use the button. Open your email the way you always do and look there.", weight=25, category="content")


# ---- an account that needs your details ---------------------------------------

_ACCOUNT = r"(?:accounts?|banking|access|membership|subscription|wallet|assets|funds|apple ?id|id|profile|cards?|services?)"
_TROUBLE = _any(
    r"\b(?:trouble|problems?|issues?|difficult\w*) (?:with|processing|charging|validating|verifying|billing|authori[sz]ing) (?:your|the|a|ur) (?:\w+ ){0,3}"
    r"(?:billing|payments?|account|card|information|details|subscription|membership)\b",
    r"\b(?:billing|payment|account|personal) (?:information|details?|info)\b[^.!?]{0,40}\b(?:missing|incorrect|invalid|out ?dated|out of date|expired|incomplete|"
    r"(?:could|can)(?: ?not|n't) be|not (?:be )?(?:verified|validated|confirmed|up to date))\b",
    r"\b(?:missing|incorrect|invalid|out ?dated|expired) (?:\w+ ){0,3}(?:billing|payment|account|card|personal) (?:information|details?|info)\b",
    rf"\b(?:your|ur|the|this) (?:[\w.@'-]{{1,40}} ){{0,4}}{_ACCOUNT}\b[^.!?]{{0,60}}\b(?:suspen\w*|locked|on lock|restrict\w*|limited|on hold|disabled?|clos(?:ed|ure)|"
    r"block\w*|frozen|de-?activat\w*|terminat\w*|cancel\w*|cenceled|expire[ds]?|compromised|incomplete|needs? (?:verification|to be verified)|at risk)\b",
    r"\b(?:suspend(?:ed)?|suspension of|lock(?:ed)?|restrict(?:ed)?|limit(?:ed)?|disabled?|block(?:ed)?|frozen?|froze|de-?activated?|terminated?) (?:\w+ ){0,2}"
    rf"(?:your|ur) (?:[\w.'-]{{1,20}} ){{0,4}}{_ACCOUNT}\b",
    r"\b(?:un ?usual|suspicious|strange|odd|abnormal|un ?authori[sz]ed|fraudulent|unsafe|irregular|unrecogni[sz]ed) (?:or \w+ )?(?:\w+ ){0,3}"
    r"(?:activit(?:y|ies)|log-?ins?|sign-?ins?|access|transactions?|attempts?|behaviou?r|charges?|purchases?|payments?)\b",
    r"\bactivity in your account that seems\b",
    r"\b(?:unable to|(?:could|can)(?: ?not|n't)|failed to|did(?: not|n't)) (?:\w+ ){0,2}(?:debit|charge|authori[sz]e|process|renew|validate|verify|collect|bill) "
    r"(?:\w+ ){0,3}(?:payments?|card|account|subscription|membership|information|details)\b",
    r"\bpayments? (?:\w+ ){0,3}(?:failed|declined|denied|rejected|unsuccessful|(?:did|could|was)(?: ?not|n't) (?:go through|processed?|be processed|successful))\b")
_ASKS = _any(
    r"\b(?:re-?)?(?:verify|confirm|update|validate|authenticate|review|restore|activate|unlock|unblock|provide|check|complete|submit|fix|resolve|recover|secure) (?:and \w+ )?"
    r"(?:your |ur |the |all |this |of |my )?(?:[\w'-]{1,20} ){0,3}(?:accounts?|identity|information|info|details?|payments?|billing|card|wallet|log-?in|membership|access|"
    r"activit(?:y|ies)|verification|profile|id|credentials|ownership|e-?mail(?: address)?)\b",
    r"\b(?:click|tap)(?:ing)? (?:here|below|on|the)\b",
    r"\b(?:follow|visit|use|open|through|via) (?:the |this )?(?:following |attached |secure )?(?:link|button|url|attachment)\b", r"\b(?:sign|log)[ -]?(?:in|on)\b")
_NOBODY = _any(
    r"\b(?:dear|hi|hello|attention|greetings)[ ,:]{1,3}(?:our |valued |esteemed |beloved )?(?:customers?|clients?|members?|users?|sir|madam|card ?holders?|"
    r"tax ?payers?|account ?(?:holder|owner|user)|subscribers?|friend|beneficiary|consumer|\w+ (?:user|customer|member|client|team|owner))\b",
    r"\b(?:dear|hi|hello|attention|greetings)[ ,:]{1,3}[\w.+-]{1,40}@[\w.-]{2,40}",
    # The place for your name is still empty.
    r"(?:^|[.!?] ?|\b(?:[ap]m|inbox|you) )(?:dear|hello|hi) ,", r"\bdear ?[\[{(]", r"\b(?:dear|hello|hi) (?:first ?name|recipient|name)\b", r"\bour valued customer\b")


# "Hi Jordan," and "Dear Ms. Reyes,". Scammers buy lists with names too, so this never clears an email:
# it only decides where the rest is no more than any shop writes.
_A_NAME = re.compile(
    r"\b(?:[Dd]ear|DEAR|[Hh]i|HI|[Hh]ello|HELLO|[Hh]ey|[Bb]onjour|[Bb]onsoir|[Cc]h\u00e8re?|[Cc]her|[Hh]ola|[Ww]elcome(?: back| aboard)?|[Bb]ienvenue|[Gg]ood (?:morning|afternoon|evening)),? "
    r"(?:(?:Mr|Mrs|Ms|Miss|Mx|Dr|Mme|M)\.? )?(?P<name>[A-Z\u00c0-\u00dd][\w'\u2019-]{1,24})(?: [A-Z\u00c0-\u00dd][\w'\u2019.-]{0,24}){0,3} ?(?:[,!:\u2013-]|\. |$)")
_NO_NAME = frozenset((
    "customer customers client clients member members user users sir madam cardholder cardholders holder subscriber subscribers friend friends beneficiary "
    "consumer taxpayer taxpayers valued esteemed beloved our dear all there everyone team owner account email mail webmail mailbox recipient winner "
    "resident postal netflix paypal amazon apple google microsoft norton mcafee and this thank thanks we you your it the client's customer's name firstname "
    "monsieur madame messieurs mesdames cliente usuario admin administrator hosting domain web").split())


def _by_name(text: str) -> bool:
    """Whether it greets somebody by name."""
    hit = _A_NAME.search(text)
    return bool(hit) and hit["name"].lower() not in _NO_NAME and not re.search(r"\b(?:customer|client|user|member|holder)s?\b", hit.group(), re.I)


_UPDATE_IT = _any(
    r"\b(?:re-?)?(?:verify|confirm|update|validate|authenticate|restore|activate|unlock|unblock|provide|submit|recover|secure) (?:and \w+ )?"
    r"(?:your |ur |the |all |this |of |my )?(?:[\w'-]{1,20} ){0,3}(?:accounts?|identity|information|info|details?|payments?|billing|card|wallet|log-?in|membership|"
    r"access|activit(?:y|ies)|profile|id|credentials|ownership|e-?mail(?: address)?)\b",
    r"\b(?:follow|visit|use|open|through|via) (?:the |this )?(?:following |attached |secure )?(?:link|button|url|attachment)\b")


def nobody_greeted(text: str, pushes: bool = False) -> Finding | None:
    """ "Dear customer", or your address where your name should be. A small sign, unless the email also
    wants something confirmed, sends you to a link, or `pushes` you to be quick."""
    hit = _NOBODY.search(text)
    if not hit:
        return None
    said = hit.group().strip(" .!?")
    # Results are shared further than the picture is, so your own address isn't repeated.
    how = "It uses an email address where your name should be." if "@" in said else \
        "The place for your name is empty." if re.search(r"[,\[{(]$", said) else f'It says "{said[:40]}", not your name.'
    if pushes or _UPDATE_IT.search(text):
        return Finding(
            WARN, "Doesn't use your name", f"{how} It also wants something from you. A company you have an account with usually "
            "knows your name. Open its app, or type its address yourself, and look there.", weight=20, category="content")
    return Finding(
        WARN, "Doesn't use your name", f"{how} A company you have an account with usually knows your name. "
        "On its own that is only a small sign.", weight=10, category="content")


WANTS_DETAILS = "Wants you to confirm your details"


# "Hello," and nothing after it. Many ordinary emails start like that, and shops do write that a payment
# failed. So this one needs the words the fake ones use about your details.
_ONLY_HELLO = _any(r"(?:^|[.!?] ?|\b(?:[ap]m|inbox|you|me|(?:to ?)?me v) )(?:hello|hi|greetings|good (?:day|morning|afternoon))\s?[,!.:]")
_DETAILS_TROUBLE = _any(
    r"\b(?:trouble|problems?|issues?|difficult\w*) with (?:your|the) (?:\w+ ){0,2}(?:billing|payment|account)? ?(?:information|details|info)\b",
    r"\b(?:can(?:'t|not| not)|unable to|(?:could|did)(?: not|n't)) (?:debit|validate|verify|authori[sz]e) (?:your|the) (?:\w+ ){0,3}(?:card|information|details|billing|payments?)\b")


def _account(text: str) -> Finding | None:
    if not (_NOBODY.search(text) and _both(_TROUBLE, _ASKS, text, 250) or _ONLY_HELLO.search(text) and _both(_DETAILS_TROUBLE, _ASKS, text, 250)):
        return None
    return Finding(
        WARN, WANTS_DETAILS,
        "It says something is wrong with your account or your payment, wants you to fix it from this email, and doesn't use your name. "
        "Open the company's own app or type its address yourself. If something is wrong, you will see it there.", weight=25, category="content")


_CALL_US = _any(rf"\b(?:call|contact|dial|phone|ring|reach)\b[^.!?]{{0,60}}{_EMAIL_PHONE.pattern}")


def _trouble_line(text: str) -> Finding | None:
    if not _both(_TROUBLE, _CALL_US, text, 200) or _by_name(text):
        return None
    return Finding(
        WARN, "Something is wrong, and a number to call",
        "It says there is a problem with your account or a payment, and gives a number to call. Scammers answer numbers like that. "
        "Call the number on the back of your card, or the one on the company's own site.", weight=25, category="content")


# ---- a bill for something you never bought --------------------------------------

_BILL = _any(r"\b(?:invoice|receipt|order (?:no|id|number|summary|confirm\w*|details)|payment (?:confirmation|receipt|details|status|summary)|"
             r"transaction (?:id|details|summary|invoice)|renewal|auto-?renew\w*|billed to|bill to|items? ordered|amount (?:paid|due|charged|debited)|total(?: amount)?|"
             r"(?:will be|was|has been|have been) (?:taken|withdrawn|debited|deducted|charged))\b")
_A_SUM = _any(_MONEY.pattern, r"(?<![\d.])\d{2,4}\.\d\d(?!\d|\.\d)")
# What these bills are for, over and over. Phone companies sell "device protection" too.
_SOLD = _any(r"\b(?:norton(?: ?(?:lifelock|360|usa|antivirus|security))?|mc ?afee|geek ?(?:squad|tech|support|total)|(?:windows|microsoft) defender|web ?root|"
             r"(?:pc|computer) (?:care|protection|security|support)|bitcoins?|btc|ethereum)\b")
_UNDO = _any(r"\b(?:cancel\w*|refund\w*|dispute|did(?:n't| not)|not (?:you|authori[sz]\w+)|unauthori[sz]\w+|unexpected|fraud\w*)\b")
_NOT_ME = _any(r"\b(?:did(?:n't| not)|have(?:n't| not)|was(?:n't| not)|not|never) (?:\w+ ){0,2}(?:authori[sz]\w*|make|made|place\w*|request\w*|recogni[sz]\w*|initiat\w*|approve\w*|"
               r"order(?:ed)?|purchase\w*|by you)\b", r"\bdo(?:n't| not) recogni[sz]e\b", r"\b(?:unauthori[sz]ed|unrecogni[sz]ed|unexpected|suspicious|fraud\w*)\b")
# Who answers there, and how soon you should call.
_DESK = _any(r"\b(?:billing|refund|cancell?ation|dispute|fraud) (?:desk|department|dept|team|support|help ?line|line|cent(?:er|re))\b", r"\b(?:help|support) ?-?(?:line|desk)\b")
_SOON = _any(r"\b(?:with)?in (?:the )?(?:next |first )?(?:\d{1,2}|twelve|twenty[- ]four|forty[- ]eight)(?: ?(?:-|to) ?\d{1,2})? ?(?:hours?|hrs?)\b")
# The real Geek Squad belongs to Best Buy and says so.
_NO_SHOP = _any(r"\bgeek ?(?:squad|tech|support|total)\b")
_BEST_BUY = _any(r"\bbest ?buy\b")


def _bill(text: str) -> Finding | None:
    """Shops and hotels give a number to cancel too. They know your name, and don't say it may be fraud."""
    if not (_BILL.search(text) or _CHARGED.search(text)) or not _A_SUM.search(text) or not _both(_EMAIL_PHONE, _UNDO, text, 160):
        return None
    if _SOLD.search(text) or not _by_name(text) and (
            _NOBODY.search(text) or _both(_EMAIL_PHONE, _NOT_ME, text, 160) or _both(_EMAIL_PHONE, _DESK, text, 120)):
        return Finding(
            WARN, "A bill with a number to call",
            "It says you paid or will be charged, and gives a number to call if that isn't right. Scammers answer that number and ask "
            "for access to your computer or your bank. Look at your bank or card account first, and don't call.", weight=25, category="content")
    return None


def _sold(text: str) -> Finding | None:
    if (_BILL.search(text) or _CHARGED.search(text)) and _both(_SOLD, _A_SUM, text, 400) and not _by_name(text) and (
            any(sign.search(text) for sign in (_EMAIL_PHONE, _NOBODY, _NOT_ME, _SOON)) or _NO_SHOP.search(text) and not _BEST_BUY.search(text)):
        return Finding(
            WARN, "A bill for computer protection or crypto",
            "Bills like this one, for Norton, McAfee, Geek Squad or Bitcoin, are mostly fake. If you don't remember buying it, look at "
            "your bank or card account. Don't call, click or answer.", weight=25, category="content")
    return None


# ---- money that waits until you do something --------------------------------------

# What no payment service says about money that is there.
_MONEY_HELD = _any(
    r"\bnot a business (?:user|account)\b", r"\b(?:problem|issue|trouble|unable|not able|difficult\w*) (?:in |to |with )?credit(?:ing)? (?:your|the)\b",
    r"\blimited to receiv\w+ (?:personal )?payments?\b", r"\b(?:amount|payment|funds|money|transfer)\b[^.!?]{0,60}\b(?:above|over|exceeds?) your (?:account )?limit\b",
    r"\b(?:buyer|sender|payer) (?:needs?|has|have|must|should|is required) to (?:send|pay|add) (?:an? |you )?(?:additional|extra|another|more|(?:usd )?[$\u20ac\u00a3] ?\d)")
# An account for a business, or a second payment, is ordinary by itself: money has to be waiting for it.
_FIRST_THIS = _any(
    r"\b(?:upgrade|expand|convert|switch|change)\b[^.!?]{0,60}\baccount\b[^.!?]{0,30}\b(?:to|into) (?:a |an )?business\b", r"\bbusiness (?:account|user|profile) (?:which|limit)\b",
    r"\bsend (?:an )?(?:additional|extra)\b[^.!?]{0,30}(?:[$\u20ac\u00a3] ?\d|\b\d{2,4}\b)")
_WAITS = _any(r"\b(?:pending|on[- ]hold|held|withheld|not (?:yet )?(?:been )?(?:credited|released)|be (?:credited|released)|(?:deposit|receive|release|credit) (?:your|the) (?:funds|money|payment)|"
              r"until (?:the|you|this|your)|buyer|payer|refund (?:the|him|her|them|it))\b")
_MONEY_CAME = _any(r"\b(?:received|receive|credit\w*|sent (?:you|to)|payment|deposit\w*|transfer\w*|pending|funds)\b")


def _held_money(text: str) -> Finding | None:
    if not (_both(_MONEY_HELD, _A_SUM, text, 300) and _both(_MONEY_HELD, _MONEY_CAME, text, 200) or
            _both(_FIRST_THIS, _A_SUM, text, 300) and _both(_FIRST_THIS, _WAITS, text, 200)):
        return None
    return Finding(
        WARN, "Money that waits until you do something",
        "It says money for you can't be paid out until your account changes or somebody sends more. PayPal, Zelle, Venmo and banks "
        "don't work that way. No money was sent. Look in the app itself, and don't ship anything or pay anyone back.", weight=30, category="content")


# ---- "I hacked you" ----------------------------------------------------------------

# What they say they did. "I got the new computer set up, what's your password?" is a friend.
_YOUR_THINGS = r"(?:devices?|computers?|phone|laptop|system|accounts?|web ?cam|camera|e-?mail|mail ?box|browser|network|router|pc|machine)"
_HACKED = _any(
    r"\byou(?:'ve| have) been hacked\b",
    rf"\b(?:i|we)(?:'ve| have| had)? (?:\w+ ){{0,3}}(?:hacked|infected|compromised|cracked)\b[^.!?]{{0,60}}\b(?:you|your|{_YOUR_THINGS})\b",
    rf"\b(?:i|we)(?:'ve| have| had)? (?:\w+ ){{0,3}}(?:gained|got|had|have|obtained)(?: \w+){{0,2}} (?:access|control)\b[^.!?]{{0,30}}\byour (?:\w+ ){{0,2}}{_YOUR_THINGS}\b",
    r"\b(?:i|we)(?:'ve| have| had)? (?:\w+ ){0,3}installed (?:\w+ ){0,3}(?:trojan|malware|spyware|virus|rat|key ?logger|remote access)\b",
    r"\b(?:tracking|monitoring|watching|recording) (?:you\b|(?:all )?(?:of )?your (?:online |internet |browsing |every )?(?:activit\w+|move|screen))",
    rf"\byour (?:\w+ ){{0,2}}{_YOUR_THINGS} (?:is|was|has been|have been|are|were|got) (?:\w+ )?(?:hacked|infected|compromised) by (?:me|us|my|our)\b")
# And what they hold over you.
_HAS_YOURS = _any(
    r"\bi (?:now )?(?:own|have|got|copied|downloaded|saved|collected|extracted) (?:a copy of )?(?:all )?(?:of )?your (?:\w+ )?(?:photos|pictures|videos|files|contacts|data|passwords|secrets|"
    r"messages|browsing|address book|chats?)\b",
    r"\b(?:recorded|filmed|recording of|video of|footage of|images? of|screenshots? of) you\b", r"\b(?:web ?cam|your camera)\b",
    r"\bwithout you (?:noticing|knowing)\b", r"\b(?:my|this|the following|to the) (?:\w+ )?(?:bitcoin|btc|crypto\w*) (?:wallet|address)\b",
    r"\b(?:send|pay|transfer)\b[^.!?]{0,40}\b(?:bitcoins?|btc|crypto\w*)\b")


def _hacked(text: str) -> Finding | None:
    hit = _both(_HACKED, _HAS_YOURS, text, 400)
    # A warning about such emails repeats what they say.
    if not hit or _ABOUT_IT.search(text, max(0, hit.start() - 160), hit.end() + 12):
        return None
    return Finding(
        WARN, "Says it hacked you",
        "It claims to have been inside your computer or phone. This same email goes to millions of people, and it is almost never true. "
        "An old password in it comes from a leak at some website. Don't pay and don't answer. Change that password if you still use it.",
        weight=45, category="content")


# ---- photos about to be deleted -------------------------------------------------------

# Apple, Google and Microsoft write when your storage is full. These say your photos will be gone,
# or can't say whose cloud it is.
_THINGS_KEPT = r"(?:photos?|pictures|videos|files|data|documents|memories|back-?ups?|cloud data)"
_CLOUD_GONE = _any(
    rf"\b{_THINGS_KEPT}\b[^.!?]{{0,60}}\b(?:(?:will|may|can|could) be|(?:is|are) (?:being|about to be|scheduled (?:to be|for)|set to be|going to be|at)) (?:\w+ ){{0,2}}"
    r"(?:delet\w*|removed|erased|lost|wiped|risk)\b",
    rf"\b(?:protect|save|keep|prot[e\u00e9]ge[rz]|sauve[rz])\b[^.!?]{{0,40}}\b{_THINGS_KEPT}\b[^.!?]{{0,20}}\bfrom (?:\w+ )?(?:deletion|being (?:deleted|lost|removed|erased)|loss)\b",
    rf"\b(?:lose|losing|loss of|deletion of|removal of) (?:access to )?(?:all )?(?:of )?(?:your |the )?(?:\w+ ){{0,2}}{_THINGS_KEPT}\b",
    r"\b(?:cloud|storage|drive)(?: (?:storage|drive|account|plan|subscription|service))?\b[^.!?]{0,30}\b(?:has|have|is|was) (?:been |now |already )?(?:expired|blocked|suspended|deactivated|"
    r"disabled|terminated|locked)\b")
_CLOUD_FULL = _any(
    r"\b(?:cloud|storage|drive|espace|stockage)\b[^.!?]{0,60}\b(?:(?:is|are|may be|almost|nearly|now|already) (?:almost |nearly |now )?full|running out|out of space|ran out|"
    r"(?:limit|quota|capacity) (?:reached|exceeded)|at (?:full )?capacity|needs? (?:your )?attention|(?:presque )?plein|satur\w+|insuffisant)\b")
_A_CLOUD = _any(r"\b(?:i ?cloud|cloud|google (?:drive|one|photos)|one ?drive|stockage)\b")
_WHOSE_CLOUD = _any(r"\b(?:i ?cloud|google|one ?drive|microsoft|drop ?box|apple|samsung|amazon|adobe|proton|mega|pcloud|backblaze|carbonite)\b")
_ACT_NOW = _any(r"\b(?:urgent\w*|warning|final (?:notice|warning|reminder)|last (?:notice|warning|reminder|chance)|action (?:is )?(?:required|needed)|act now|take action|do something|immediate\w*|"
                r"critical|alert|your attention|payment (?:information|method|failed|declined|details)|update (?:your |my )?(?:payment|billing|card|plan|account|subscription)|"
                r"upgrade (?:now|your)|v[e\u00e9]rifiez|dernier avis|prevent|avoid)\b")
# A colleague writes "our cloud storage is almost full, please move the old videos".
_OUR_CLOUD = _any(r"\b(?:our|the (?:shared|team|family|company)|notre) (?:\w+ ){0,2}(?:cloud|drive|storage|stockage)\b", r"\bshared (?:folders?|drive|album)\b", r"\bdossiers partag[e\u00e9]s\b")


def _cloud(text: str) -> Finding | None:
    if not _A_CLOUD.search(text) or _by_name(text) or _OUR_CLOUD.search(text) or not (
            _both(_CLOUD_GONE, _ACT_NOW, text) or not _WHOSE_CLOUD.search(text) and _both(_CLOUD_FULL, _ACT_NOW, text)):
        return None
    return Finding(
        WARN, "Says your cloud storage is ending",
        "It says your photos or files will be lost unless you act on this email. Look at your storage in your phone's settings instead: "
        "the real one shows it there.", weight=25, category="content")


# ---- a job that starts with a cheque ------------------------------------------------------

# "Can you check the supplies they sent for the job?" is no cheque.
_PAPER = (r"(?:cheques?|(?:an?|the|this|that|your|my|his|her|first|certified|cashier'?s|bank|company|business|electronic|e-?|digital|mobile|paper) check(?![- ](?:in|out|up|list|box|mark|point)\b)|"
          r"(?<=send )checks|(?<=mail )checks|(?<=deposit )checks)")
_CHEQUE = _any(rf"\b(?:send|sent|(?:e-?)?mail(?:ed)?|issued?|arranged?|provide|give|given|receive|get|deposit|overnight(?:ed)?|deliver(?:ed)?|expect)\b[^.!?]{{0,60}}\b{_PAPER}\b",
               rf"\b{_PAPER}\b[^.!?]{{0,60}}\b(?:be|been|was|is) (?:\w+ )?(?:mailed|sent|issued|delivered|deposited|shipped)\b")
_SPENT = _any(r"\b(?:to|and|for|will|would|you|can|funds|money|it|used?)\b[^.!?]{0,40}\b(?:cover|purchas\w+|buy(?:ing)?|procure|order|acquire|pay for)\b[^.!?]{0,80}"
              r"\b(?:equipment|supplies|software|materials?|laptop|computer|phone|gift cards?|items|office|work ?station|vendors?|groceries|toys)\b", r"\berrands?\b")
_WORK = _any(r"\b(?:selected to work|work(?:ing)? (?:with|for) me|the (?:position|job|role)|hired|your (?:position|role|training|workstation|employment|first (?:task|assignment|day))|"
             r"remote (?:work\w*|job|position|role)|personal assistant|onboarding|private (?:coach|tutor)|lessons for|start of your)\b")


def _cheque(text: str) -> Finding | None:
    hit = _both(_CHEQUE, _SPENT, text, 250)
    if not hit or not _both(_CHEQUE, _WORK, text, 400) or _NOT_THIS.search(text, max(0, hit.start() - 60), hit.start()):
        return None
    return Finding(
        WARN, "A job that starts with a cheque",
        "It sends you a cheque to deposit or to buy things with. Such a cheque bounces days later, and the money you passed on is gone. "
        "No real employer pays that way.", weight=30, category="content")


# ---- a shared file called "Your account is locked" ------------------------------------------

_LOCKED = r"(?:limited|locked|restrict\w*|blocked|closed|disabled|suspend\w*|fraud\w*|suspicious|un ?recogni[sz]ed|un ?identified|un ?usual)"
_YOURS = r"(?:account|online|id|log-?in|access|billing|card)"
_AN_OFFICE = r"(?:(?:\w{0,12}bank|pay ?pal|amazon|apple|microsoft|netflix|support|security|customer (?:service|care))\b)"
_BY_AN_OFFICE = _any(rf"\b{_AN_OFFICE}(?:\W{{1,4}}\w[\w.'\u2019&@-]{{0,40}}){{0,4}}\W{{1,4}}shared (?:an item|a (?:file|document|folder))\b",
                     rf"\bshared with you\b.{{0,20}}[\"\u201c].{{0,160}}[\"\u201d].{{0,20}}\b{_AN_OFFICE}")
_SHARED_ALARM = _any(rf"\bshared (?:an item|a (?:file|document|folder)|with you)\b.{{0,120}}\b(?:{_LOCKED}\b.{{0,60}}\b{_YOURS}|{_YOURS}\b.{{0,60}}\b{_LOCKED})\b")


def _shared_file(text: str) -> Finding | None:
    if not _SHARED_ALARM.search(text) or not _BY_AN_OFFICE.search(text):
        return None
    return Finding(
        WARN, "An alarm hidden in a shared file",
        "Somebody shared a file with you, and its name says your account is locked or there was fraud. No bank tells you that in a shared "
        "file. Anyone can share a file with anyone. Don't open it. Call the number on the back of your card.", weight=45, category="content")


# ---- a crypto wallet ---------------------------------------------------------------------------

# "Ledger" and "wallet" are ordinary words, so it has to be your crypto wallet that isn't verified.
_A_WALLET = (r"(?:meta ?mask(?: wallet)?|(?:ledger|exodus|phantom|coinbase|crypto|web3|defi|bitcoin|atomic|electrum) ?wallet|ledger (?:live|nano|device|account)|trust ?wa[li1]{2}et|"
             r"trezor(?: wallet| suite)?|wallet ?connect)")
_PROVE_WALLET = _any(
    rf"\b(?:verify|validate|synchroni[sz]e|sync|re-?activate|authenticate|confirm|secure|update|restore|connect) (?:and \w+ )?(?:your |the |ur )(?:\w+ ){{0,2}}{_A_WALLET}\b",
    rf"\byour (?:\w+ ){{0,2}}{_A_WALLET}\b[^.!?]{{0,80}}\b(?:verif\w*|un ?verified|validated?|suspend\w*|restrict\w*|kyc|synchroni\w*|re-?activat\w*|paused|blocked|limited|on (?:hold|lock))\b",
    rf"\b{_A_WALLET} (?:verification|validation|suspension|kyc)\b")
_COIN = _any(r"\b(?:b ?t ?c|bitcoins?|usdt|ethereum|crypto\w*)\b")
_A_LOGIN = _any(r"\b(?:user ?(?:id|name)|login|account)\s?:\s?\S{3,30}.{0,30}\bpass ?word\s?:\s?\S{4,}")
_NEVER_HAD = _any(
    r"\byour (?:device|computer|phone|e-?mail|account)\b.{0,80}\b(?:earned|mined|credited|popped up|funded)\b.{0,80}(?:\b[\d.,]+ ?(?:btc|bitcoins?)\b|[$\u20ac\u00a3] ?\d{1,3}(?:,\d{3})+|\b\d{1,3}(?:,\d{3})+\b)")


# "Verify your 24-word recovery phrase." A caption can have 12 words too, so it has to be the phrase of a wallet.
_SECRET_WORDS = (r"(?:(?:seed|secret|recovery|mnemonic)(?: (?:recovery|secret|seed|backup|pass))? ?(?:phrase|words)|(?:12|18|24|twelve|twenty[- ]four)[- ]words? (?:\w+ ){0,2}(?:phrase|key)|"
                 r"phrase (?:secr[e\u00e8]te )?de r[e\u00e9]cup[e\u00e9]ration)")
_GIVE_WORDS = _any(rf"\b(?:enter|verify|confirm|provide|submit|type|validate|share|send|give|synchroni[sz]e|sync|entrez|saisissez|confirmez|v[e\u00e9]rifiez)\b[^.!?]{{0,40}}\b{_SECRET_WORDS}\b")
# The people who make the wallet say never to do it, right beside it.
_SAID_NEVER = _any(r"\b(?:never|nobody|no one|won't|will not|do not|don't|jamais|personne ne)\b[^.!?]{0,60}\b(?:ask\w*|share|enter|give|type|send|need|partage\w*|demand\w*|donne\w*)\b", r"\bon (?:your|the) (?:ledger|trezor|device|wallet) itself\b")


def _wallet(text: str) -> Finding | None:
    if _PROVE_WALLET.search(text):
        return Finding(
            WARN, "Wants you to verify a crypto wallet",
            "MetaMask, Ledger and other wallets have no accounts to verify or suspend. Emails like this want your secret words, and whoever "
            "has those has your money. Never type them into a page.", weight=30, category="content")
    asked = _GIVE_WORDS.search(text)
    if asked and not _SAID_NEVER.search(text, max(0, asked.start() - 200), asked.end() + 200) and not _ABOUT_IT.search(text, max(0, asked.start() - 120), asked.end() + 12):
        return Finding(
            WARN, "Wants you to verify a crypto wallet",
            "It asks for the secret words of a crypto wallet. Whoever has those has your money, and no company ever needs them. "
            "Never type them into a page.", weight=40, category="content")
    return None


# ---- your password, to see a file ---------------------------------------------------------------

_FILE = (r"(?:files?|documents?|pdf|spreadsheet|voice ?mail|(?:voice|audio|vocal|secure|encrypted) messages?|message vocal\w*|fax|recording|invoice|attachment|statement|contract|proposal|"
         r"enregistrement|fichier|facture|contrat|pi[e\u00e8]ce jointe)")
_OPEN_IT = (r"(?:view|open|access|read|download|listen|hear|play|unlock|review|retrieve|see|release|sign|[e\u00e9]couter|ouvrir|voir|lire|t[e\u00e9]l[e\u00e9]charger|consulter|d[e\u00e9]verrouiller|signer)")
_MAIL_PASS = (r"(?:(?:e-?mail|web ?mail|mail ?box|outlook|work|corporate|company|business|office ?365|microsoft(?: ?365)?|domain) (?:[\w&-]+ ){0,3}(?:pass ?word|credentials)|"
              r"mot de passe (?:de (?:votre )?)?(?:courriel|messagerie|bo[i\u00ee]te|professionnel)\w*)")
_PROVE = r"(?:verify|confirm|validate|authenticate|re-?enter|confirmez|v[e\u00e9]rifiez|validez)"
_PASS_FOR_IT = _any(rf"\b{_PROVE}\b[^.!?]{{0,30}}\b{_MAIL_PASS}\b[^.!?]{{0,40}}\b{_OPEN_IT}\b[^.!?]{{0,60}}\b{_FILE}\b",
                    rf"\b(?:to|pour) {_OPEN_IT}\b[^.!?]{{0,60}}\b{_FILE}\b[^.!?]{{0,40}}\b{_PROVE}\b[^.!?]{{0,30}}\b{_MAIL_PASS}\b")


def _pass_for_a_file(text: str) -> Finding | None:
    hit = _PASS_FOR_IT.search(text)
    if not hit or _NOT_THIS.search(text, max(0, hit.start() - 60), hit.start()) or _ABOUT_IT.search(text, max(0, hit.start() - 120), hit.end() + 12):
        return None
    return Finding(
        WARN, "Wants your email password to show you something",
        "A real file or message opens in the app you already use. This one wants your email or work password first, which is how "
        "scammers get into mailboxes. Ask the sender another way.", weight=25, category="content")


def _not_yours(text: str) -> Finding | None:
    if not _COIN.search(text) or not (_A_LOGIN.search(text) or _NEVER_HAD.search(text)):
        return None
    return Finding(
        WARN, "Crypto that isn't yours",
        "It hands you the login of somebody's crypto account, or says a fortune in crypto is waiting for you. The site is fake: it shows a "
        "big balance and then asks you to pay before you can take it out.", weight=45, category="content")


def email_tricks(text: str, by_email: bool = True, sure: bool = True) -> Finding | None:
    """The one that says most, or None. `text` is the message in one line. A text message is short and
    names few things, so there only the two stories count that nobody else tells. `sure` is False for
    a picture that may show either: banks do write "call this number" in a text."""
    rules = (_held_money, _not_yours)
    if by_email:
        rules += (_hacked, _shared_file, _cheque, _wallet, _account, _bill, _sold, _cloud, _mailbox, _pass_for_a_file)
    if by_email and sure:
        rules += (_trouble_line,)
    return max((f for rule in rules if (f := rule(text))), key=lambda f: f.weight, default=None)

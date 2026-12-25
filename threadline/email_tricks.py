"""What the usual scam emails say, read out of a screenshot of one.

Such a picture often shows no sender and no link, so only the words are left: your mailbox
is about to stop working, an account needs your details, a bill for something you never
bought, money that waits until you pay, "I hacked you", photos about to be deleted, a job
that starts with a cheque. Real companies write about most of these things too, so each one
needs at least two things that belong to the scam, said close together.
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
_PASSWORD_ENDS = _any(r"\bpass ?word\b.{0,80}\b(?:expir\w*|due)\b", r"\bexpir\w*.{0,60}\bpass ?word\b")
_PROVE_IT = _any(r"\b(?:continue with |proceed (?:with|to) )?(?:verification|validation)\b", r"\b(?:rectify|re-?validate)\b",
                 r"\b(?:verify|validate|confirm) (?:your |the |this )?(?:e-?mail |mail ?box |current |existing )?(?:account|mail ?box|e-?mail|pass ?word|identity)\b", r"\bretain\b")
# "Your message to sam@shop.example wasn't delivered": your mail program telling you about your own email.
_CAME_BACK = _any(r"\byour (?:message|e-?mail) (?:to\b|was(?:n't| not) (?:sent|delivered)|(?:could|can)(?: ?not|n't) be (?:sent|delivered))", r"\baddress not found\b")


def _mailbox(text: str) -> Finding | None:
    # "Keep using your current password" is told by itself, with the ways people say it without a trick.
    hit = next((hit for hit in islice(_BOX_TROUBLE.finditer(text), 20) if not hit.group().lower().startswith("keep")), None) or \
        next(filter(None, (rule.search(text) for rule in (_MAILBOX_FULL, _WAITING, _LOST_MAIL, _ADDRESS_ENDS, _OWNER, _BOX_NEEDS))), None) or \
        _both(_BOX_ENDS, _KEEP_IT, text, 150) or _both(_PASSWORD_ENDS, _PROVE_IT, text, 150)
    if not hit or _ABOUT_IT.search(text, max(0, hit.start() - 120), hit.end() + 12) or _CAME_BACK.search(text, max(0, hit.start() - 200), hit.end() + 200):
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


# "Hello," and nothing after it. Many ordinary emails start like that, so this one needs trouble with a payment.
_ONLY_HELLO = _any(r"(?:^|[.!?] ?|\b(?:[ap]m|inbox|you|me|(?:to ?)?me v) )(?:hello|hi|greetings|good (?:day|morning|afternoon))\s?[,!.:]")
_PAYMENT_TROUBLE = _any(
    r"\b(?:trouble|problems?|issues?) (?:with|processing|charging|validating|verifying|authori[sz]ing) (?:your|the) (?:\w+ ){0,3}(?:billing|payments?|card|information|"
    r"details|subscription|membership)\b", r"\b(?:payment|billing)\b.{0,40}\b(?:failed|declined|denied|rejected|unsuccessful)\b")


def _account(text: str) -> Finding | None:
    if not (_NOBODY.search(text) and _both(_TROUBLE, _ASKS, text, 250) or _ONLY_HELLO.search(text) and _both(_PAYMENT_TROUBLE, _ASKS, text, 250)):
        return None
    return Finding(
        WARN, WANTS_DETAILS,
        "It says something is wrong with your account or your payment, wants you to fix it from this email, and doesn't use your name. "
        "Open the company's own app or type its address yourself. If something is wrong, you will see it there.", weight=25, category="content")


_CALL_US = _any(rf"\b(?:call|contact|dial|phone|ring|reach)\b[^.!?]{{0,60}}{_EMAIL_PHONE.pattern}")


def _trouble_line(text: str) -> Finding | None:
    if not _both(_TROUBLE, _CALL_US, text, 200):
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
# What these bills are for, over and over.
_SOLD = _any(r"\b(?:norton(?: ?(?:lifelock|360|usa|antivirus|security))?|mc ?afee|geek ?(?:squad|tech|support|total)|(?:windows|microsoft) defender|web ?root|"
             r"(?:pc|computer|device) (?:care|protection|security|support)|bitcoins?|btc|ethereum)\b")
_UNDO = _any(r"\b(?:cancel\w*|refund\w*|dispute|did(?:n't| not)|not (?:you|authori[sz]\w+)|unauthori[sz]\w+|unexpected|fraud\w*)\b")


def _bill(text: str) -> Finding | None:
    if not (_BILL.search(text) or _CHARGED.search(text)) or not _A_SUM.search(text):
        return None
    if _both(_EMAIL_PHONE, _UNDO, text, 160):
        return Finding(
            WARN, "A bill with a number to call",
            "It says you paid or will be charged, and gives a number to call if that isn't right. Scammers answer that number and ask "
            "for access to your computer or your bank. Look at your bank or card account first, and don't call.", weight=25, category="content")
    return None


def _sold(text: str) -> Finding | None:
    if (_BILL.search(text) or _CHARGED.search(text)) and _both(_SOLD, _A_SUM, text, 400):
        return Finding(
            WARN, "A bill for computer protection or crypto",
            "Bills like this one, for Norton, McAfee, Geek Squad or Bitcoin, are mostly fake. If you don't remember buying it, look at "
            "your bank or card account. Don't call, click or answer.", weight=25, category="content")
    return None


# ---- money that waits until you do something --------------------------------------

_MONEY_HELD = _any(
    r"\bnot a business (?:user|account)\b", r"\bbusiness (?:account|user|profile) (?:which|limit|upgrade)\b",
    r"\b(?:upgrade|expand|convert|switch) (?:\w+ ){0,5}(?:to|into) (?:a |an )?business\b",
    r"\b(?:problem|issue|trouble|unable|not able|difficult\w*) (?:in |to |with )?credit(?:ing)? (?:your|the)\b",
    r"\blimited to receiv\w+ (?:personal )?payments?\b", r"\b(?:amount|payment|funds|money|transfer)\b[^.!?]{0,60}\b(?:above|over|exceeds?) your (?:account )?limit\b",
    r"\b(?:buyer|sender|payer) (?:needs?|has|have|must|should|is required) to (?:send|pay|add)\b",
    r"\bsend (?:an )?(?:additional|extra|another)\b[^.!?]{0,30}(?:[$\u20ac\u00a3] ?\d|\b\d{2,4}\b)")
_MONEY_CAME = _any(r"\b(?:received|receive|credit\w*|sent (?:you|to)|payment|deposit\w*|transfer\w*|pending|funds)\b")


def _held_money(text: str) -> Finding | None:
    if not _both(_MONEY_HELD, _A_SUM, text, 300) or not _both(_MONEY_HELD, _MONEY_CAME, text, 200):
        return None
    return Finding(
        WARN, "Money that waits until you do something",
        "It says money for you can't be paid out until your account changes or somebody sends more. PayPal, Zelle, Venmo and banks "
        "don't work that way. No money was sent. Look in the app itself, and don't ship anything or pay anyone back.", weight=30, category="content")


# ---- "I hacked you" ----------------------------------------------------------------

_HACKED = _any(
    r"\byou(?:'ve| have) been hacked\b",
    r"\b(?:i|we)(?:'ve| have| had)? (?:\w+ ){0,2}(?:hacked|infected|compromised|gained|got|installed|recorded|been (?:watching|monitoring|tracking))\b[^.!?]{0,80}"
    r"\b(?:access|devices?|computer|webcam|camera|trojan|malware|spyware|remote access)\b",
    r"\b(?:tracking|monitoring|watching) your (?:online |internet |browsing )?activit\w+", r"\binstalled a (?:remote access|trojan|rat\b|spyware|malware|virus)")
_HAS_YOURS = _any(
    r"\bi (?:now )?(?:own|have|got|copied|downloaded|saved) (?:all )?(?:of )?your (?:\w+ )?(?:photos|videos|files|contacts|data|passwords?|e-?mails?|browsing)\b",
    r"\b(?:full )?access to (?:all )?(?:of )?your (?:\w+ )?(?:devices?|computer|phone|accounts?|files|system|camera|webcam|e-?mails?)\b", r"\byour (?:e-?mail )?password\b",
    r"\bwithout you noticing\b", r"\b(?:my|this) (?:bitcoin|btc|crypto) (?:wallet|address)\b")


def _hacked(text: str) -> Finding | None:
    if not _both(_HACKED, _HAS_YOURS, text, 400):
        return None
    return Finding(
        WARN, "Says it hacked you",
        "It claims to have been inside your computer or phone. This same email goes to millions of people, and it is almost never true. "
        "An old password in it comes from a leak at some website. Don't pay and don't answer. Change that password if you still use it.",
        weight=45, category="content")


# ---- photos about to be deleted -------------------------------------------------------

_CLOUD_ENDS = _any(
    r"\b(?:i ?cloud|cloud|google (?:drive|one|photos)|photos?|videos|storage|drive|back-?ups?)\b[^.!?]{0,60}\b(?:(?:is|are|may be|almost|nearly|now|already) (?:almost |nearly |now )?full|"
    r"at (?:immediate |serious )?risk|(?:will be|scheduled (?:to be|for)|are being) (?:\w+ )?(?:delet\w*|removed|erased|lost|wiped)|running out|out of space|ran out|"
    r"(?:limit|quota|capacity) (?:reached|exceeded)|has (?:been )?(?:stopped|expired|blocked|suspended))\b",
    r"\b(?:lose|losing|loss of|deletion of) (?:\w+ ){0,3}(?:photos|files|videos|cloud data|back-?ups?)\b", r"\bstockage\b[^.!?]{0,50}\b(?:plein|satur\w+|insuffisant)\b")
_A_CLOUD = _any(r"\b(?:i ?cloud|cloud|google (?:drive|one|photos)|stockage)\b")
_ACT_NOW = _any(r"\b(?:upgrade|update|renew|review|verify|v[e\u00e9]rifiez|act|action|do something|payment|continue|keep|prevent|avoid|urgent|warning|alert|attention|final notice|critical)\b")


def _cloud(text: str) -> Finding | None:
    hit = _both(_CLOUD_ENDS, _ACT_NOW, text)
    if not hit or not _A_CLOUD.search(text):
        return None
    return Finding(
        WARN, "Says your cloud storage is ending",
        "It says your photos or files will be lost unless you act on this email. Look at your storage in your phone's settings instead: "
        "the real one shows it there.", weight=25, category="content")


# ---- a job that starts with a cheque ------------------------------------------------------

_CHEQUE = _any(r"\bche(?:ck|que)s?\b[^.!?]{0,120}\b(?:deposit\w*|cover|purchase|buy|equipment|supplies|software|errands?|funds|mail(?:ed)?|sent|fedex|ups|usps)\b")
_WORK = _any(r"\b(?:selected to work|work with me|the (?:position|job|role)|hired|your (?:position|role|training|workstation|employment)|remote (?:work\w*|job|position)|"
             r"personal assistant|office (?:supplies|equipment)|errands?|start of your|onboarding|private (?:coach|tutor)|lessons for)\b")


def _cheque(text: str) -> Finding | None:
    if not _both(_CHEQUE, _WORK, text, 400):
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

_WALLET = _any(r"\b(?:meta ?mask|ledger|trust ?wa[li1]{2}et|trezor|phantom wallet|exodus wallet|coinbase wallet|crypto ?wallet)\b")
_PROVE_WALLET = _any(r"\b(?:verif\w*|un ?verified|validat\w*|suspend\w*|restrict\w*|kyc|synchroni\w*|re-?activat\w*|paused)\b")
_COIN = _any(r"\b(?:b ?t ?c|bitcoins?|usdt|ethereum|crypto\w*)\b")
_A_LOGIN = _any(r"\b(?:user ?(?:id|name)|login|account)\s?:\s?\S{3,30}.{0,30}\bpass ?word\s?:\s?\S{4,}")
_NEVER_HAD = _any(
    r"\byour (?:device|computer|phone|e-?mail|account)\b.{0,80}\b(?:earned|mined|credited|popped up|funded)\b.{0,80}(?:\b[\d.,]+ ?(?:btc|bitcoins?)\b|[$\u20ac\u00a3] ?\d{1,3}(?:,\d{3})+|\b\d{1,3}(?:,\d{3})+\b)")


def _wallet(text: str) -> Finding | None:
    if _COIN.search(text) and (_A_LOGIN.search(text) or _NEVER_HAD.search(text)):
        return Finding(
            WARN, "Crypto that isn't yours",
            "It hands you the login of somebody's crypto account, or says a fortune in crypto is waiting for you. The site is fake: it shows a "
            "big balance and then asks you to pay before you can take it out.", weight=45, category="content")
    if _both(_WALLET, _PROVE_WALLET, text, 120):
        return Finding(
            WARN, "Wants you to verify a crypto wallet",
            "MetaMask, Ledger and other wallets have no accounts to verify or suspend. Emails like this want your secret words, and whoever "
            "has those has your money. Never type them into a page.", weight=30, category="content")
    return None


def email_tricks(text: str, by_email: bool = True) -> Finding | None:
    """The one that says most, or None. `text` is the message in one line. A text message can tell most of
    the same stories. But schools and offices do text about a password, banks about a payment and hotels
    about a deposit, with a number to call."""
    rules = (_hacked, _shared_file, _held_money, _cheque, _wallet, _account, _sold, _cloud)
    if by_email:
        rules = (_bill, *rules, _mailbox, _trouble_line)
    return max((f for rule in rules if (f := rule(text))), key=lambda f: f.weight, default=None)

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
from .stories import _BOX_TROUBLE, _CHARGED, _EMAIL_PHONE, _MAILBOX_FULL, _MONEY, _any, _flat, names_itself, sentences, unwrap, vouched_for
from .urlscan import _registered_domain
from .whose_number import _FREE_CALL

_S = r"(?:[^.!?]|[.!?](?=\S))"      # within a sentence: the dot in an address doesn't end it
_NEAR = 220


# A bank or an office that warns about such emails repeats what they say: "fake messages saying your mailbox is full".
# Somebody else has to say it, in the same sentence. "Due to recent phishing your mailbox will be closed" is no warning,
# and neither is "a scammer pretended to be you, your account is locked".
_LETTERS = r"(?:e-?mails?|messages?|texts?|text messages?|sms|calls?|letters?|notices?|invoices?|courriels?|appels?|textos?|lettres?|factures?)"
_FAKES = (rf"(?:(?:scam|phishing|fake|bogus|spoofed|fraudulent|false|faux|fausses?|frauduleu(?:x|ses?)) (?:[\w-]{{1,15}},? ){{0,3}}{_LETTERS}|{_LETTERS} (?:frauduleu(?:x|ses?)|d['\u2019]hame[c\u00e7]onnage)|"
          r"scammers?|fraudsters?|criminals?|thieves|impost[eo]rs?|scams|fraudeurs?|arnaqueurs?|escrocs?)")
_SAYS = (r"(?:claim(?:s|ed|ing)?|says?|said|saying|stat(?:es?|ing)|pretend(?:s|ed|ing)?|tell(?:s|ing)?|warn(?:s|ing)|threaten(?:s|ing)?|pr[e\u00e9]tend\w*|disent|disant|"
         r"affirm(?:ant|ent)|indiqu(?:ant|ent)|annon[c\u00e7](?:ant|ent))\b(?! (?:to be|as|from|he|she|they|[e\u00ea]tre|\u00e0) )")
_QUOTED = (rf"\b{_FAKES}\b[^.!?\"\u201c\u00ab]{{0,90}}[\"\u201c\u00ab][^\"\u201d\u00bb]{{3,160}}[\"\u201d\u00bb]",
           r"\b(?:fake|bogus|phishing|scam|fraudulent|faux|fausses?)(?: \w{1,15}){0,3}:? [\"\u201c\u00ab][^\"\u201d\u00bb]{3,160}[\"\u201d\u00bb]")
_TALE = _any(*_QUOTED, r"\b(?:subject lines?|(?:lignes? d['\u2019])?objets?)(?: \w{1,15}){0,3}:? [\"'\u2018\u201c\u00ab][^.!?\"\u201d\u00bb]{0,140}", rf"\b{_FAKES}\b[^.!?]{{0,90}}\b{_SAYS}[^.!?]{{0,100}}",
             r"\b(?:fake|bogus|phishing|scam|fraudulent|faux|fausses?)(?: \w{1,15}){0,3}:? [\"'\u2018\u201c\u00ab][^.!?\"\u201d\u00bb]{0,100}",
             rf"\b(?:any|these|such|those|one|another|other|some|beware of|watch (?:out )?for|ignore|delete|if you (?:get|got|see|receive|received) (?:an?|any)) (?:[\w-]{{1,15}} ){{0,3}}{_LETTERS} "
             # "If you get an email saying your mailbox is full, click below" is one of them after all.
             rf"(?:\w{{1,15}} ){{0,3}}{_SAYS}(?![^.!?]{{0,100}}[,;:] ?(?:please |kindly |simply |just |then )?(?:click|tap|press|log|sign|verify|confirm|validate|update|visit|use|follow|reply)\b)[^.!?]{{0,100}}")
_QUOTED = _any(*_QUOTED)
# A real warning wants none of this from you. "Call now to unlock it", "verify your account below" and "if this wasn't you" do.
_YOUR_TURN = _any(
    r"\b(?:click|tap|press|follow|cliquez|appuyez|suivez) (?:on |sur )?(?:here|below|(?:th(?:e|is)|our|le|ce) (?:\w+ )?(?:link|button|lien|bouton)|ici|ci-dessous|https?|www)\b"
    r"(?! (?:to|for|and|pour|et) (?:read|learn|see|find|report|watch|unsubscribe|more|get help|lire|savoir|voir|signaler)\b)",
    r"\b(?:un(?:lock|block|freeze)|restore|re-?activate|re-?open|reinstate|recover|regain|release|lift|settle) (?:it|them|this|that|yours?|access|the)\b",
    r"\b(?:keep|avoid|stop|cancel|fix|dispute|clear) (?:it|losing|closure|suspension|your|the (?:payment|transfer|charge|order))\b",
    r"\b(?:verify|confirm|validate|update) (?:it|yourself|here|below|now|your (?:[\w-]{1,15} ){0,3}(?:accounts?|identity|cards?|details|info\w*|mail ?box|e-?mail|address|pass ?word|payment|billing))\b",
    r"\b(?:if (?:this |it |that )?(?:was(?:n't| not)|is(?:n't| not)|not) you|si ce n'est pas vous)\b",
    r"\b(?:d[e\u00e9]bloqu|r[e\u00e9]activ|confirm|v[e\u00e9]rifi|valid|r[e\u00e9]cup[e\u00e9]r|rouvr|r[e\u00e9]gularis)(?:er|ez|ir)(?:-l[ea]s?)?\b")
_LEADS_ON = _any(r"\d(?:[ ().+-]{0,2}\d){6}", r"https?:|www\.|\w@\w|\w\.[a-z]{2,6}(?:/|\b(?!\.))", r"\b(?:reply|respond|write back|text (?:me|us|back)|whats ?app|telegram|r[e\u00e9]pond\w*)\b")
_THEY_ASK = re.compile(r"\b(?:ask|want|tell|told|urg|get|trick|pressur|invit|demand|try|demand|invit|incit)\w* (?:[\w']{1,12} ){0,3}(?:to|de|\u00e0) (?:[\w']{1,12} (?:and|or|et|ou) )?$", re.I)


def without_tales(text: str, by_phone: bool = False, short: bool = False) -> str:
    """The text without what it says that scammers write. The next sentence or line is its own again, and a message that
    then still wants you to click or to unlock something is no warning at all. `by_phone` is True for a screenshot,
    where the phone broke the lines. In a `short` text that gives you a number or a link only words in quotation marks
    are somebody else's."""
    tale = _QUOTED if short and _LEADS_ON.search(text) else _TALE
    if not tale.search(text):
        return text
    rest = "\n".join(tale.sub(" ", part) for part in sentences(unwrap(text, by_phone)[-1]))
    return text if _your_turn(rest) else rest


def _your_turn(text: str) -> bool:
    """Whether it wants you to click, to confirm or to unlock something, and doesn't only say who else would."""
    said = " ".join(text.split()).replace("\u2019", "'")
    return any(not _NOT_ASKED.search(said, max(0, hit.start() - 200), hit.start()) and not _THEY_ASK.search(said, max(0, hit.start() - 60), hit.start())
               for hit in islice(_YOUR_TURN.finditer(said), 20))


# What a newsletter about scams talks about. One or two of these are in many scams as well.
_ABOUT_SCAMS = (
    _any(r"\bscam(?:s|m\w+)?\b", r"\barnaqu\w+", r"\bescroqu\w+"), _any(r"\bphishing\b", r"\bhame[c\u00e7]onnage\b"),
    _any(r"\bfraud(?:s|ster\w*|ulent\w*)?\b", r"\bfraud(?:es?|eurs?|uleu\w+)\b"),
    _any(r"\b(?:fake|spoof\w*|bogus|hoax|impost[eo]rs?|impersonat\w+|voice[- ]clon\w+|faux|fausses?)\b"),
    _any(r"\b(?:victims?|reported cases|reports? of|advisory|bulletin|awareness|red flags|warning signs|how to (?:spot|avoid|recogni[sz]e)|tips|beware|"
         r"watch (?:out )?for|scam patterns?|victimes?|conseils|m[e\u00e9]fiez-vous|signes)\b"),
    _any(r"\b(?:report (?:it|them|phishing|this|these|any)|hang up|do(?:n't| not) (?:click|reply|share|call|open|pay)|never (?:share|give|send|click|trust|pay|ask|collect)|"
         r"signale[rz]|raccroche[rz]|ne (?:cliquez|partagez|donnez|r[e\u00e9]pondez)|jamais)\b"))
_ANY_ADDRESS = re.compile(r"[\w.+-]{1,64}@([\w-]{1,63}(?:\.[\w-]{1,63}){1,4})")
# "Forward suspicious emails to infosec@...": nobody can do much with those.
_FORWARD_THEM = re.compile(r"\b(?:forward|send|transf[e\u00e9]re[rz]) (?:us |any |all |these |the |such |tout |les )?(?:suspicious|phishing|scam|fake|strange|courriels? (?:suspects?|frauduleux))\b[^.!?]{0,60}$", re.I)
_FOR_VICTIMS = _any(
    r"\b(?:compensat|restitut|indemnis)\w+", r"\byou(?:'re| are| may be| have been| could be)? (?:entitled|eligible|owed|due)\b", r"\bclaim (?:your|the|it)\b",
    r"\b(?:recover|get back|refund|reimburse) (?:your|the|all|lost|any)\b", r"\byour (?:refund|money back|lost (?:funds|money))\b", r"\b(?:recovered|frozen) (?:funds|money)\b")


# It explains what they ask people for. What it asks you for itself is another matter.
_WANTS_MORE = _any(
    r"\b(?:reply|respond|answer|write back) (?:with|to (?:this|us|me))\b", r"\b(?:sign|log)[ -]?(?:in|on|up)\b(?! (?:links?|pages?|forms?|screens?|boxe?s?|attempts?|alerts?)\b)", r"\b(?:install|download|enrol\w*|register|upload|fill (?:in|out)|submit|scan)\b",
    r"\b(?:send|transfer|move|deposit|pay|buy|purchase|withdraw|provide|give|enter|confirm)\b (?:\w+ ){0,3}(?:your|us|me|them|it|money|funds|savings|coins?|crypto\w*|bitcoins?|cards?|cash|fee|details)\b",
    r"\b(?:must|mandatory|obligatoire|attached|attachment|ci-joint\w*|safe account|cold wallet|processing fee)\b", r"\b(?:bc1|0x)[0-9a-z]{20,}",
    r"\b(?:inscrivez|connectez|t[e\u00e9]l[e\u00e9]chargez|installez|remplissez|envoyez|payez|virez|fournissez|r[e\u00e9]pondez)\b")
_THEY_TELL = re.compile(r"\b(?:ask|want|tell|told|urg|trick|pressur|invit|demand|try|request|claim|pretend|instruct|insist|incit|demand)\w*\b", re.I)
# "... to add your card to a scammer's phone."
_FOR_THEM = re.compile(r"\b(?:scammer|fraudster|criminal|thief|crook|impostor)(?:'s|s')", re.I)


def _wants_more(text: str) -> bool:
    """Whether it wants you to send, install or sign up for something, and doesn't only say what scammers want."""
    return any(not _NOT_ASKED.search(part, 0, hit.start()) and not _THEY_TELL.search(part, 0, hit.start())
               for part in sentences(text) if not _FOR_THEM.search(part) for hit in islice(_WANTS_MORE.finditer(part), 10))


def about_scams(text: str, rest: str = "") -> bool:
    """Whether this is a newsletter that explains scams. It leads nowhere: no number or mailbox to turn to, nothing to
    answer or confirm, nothing wrong with your account, and no money for you. `rest` is the text without the words of
    scammers it repeats (see without_tales)."""
    text = _flat(text)
    rest = _flat(rest) if rest else text
    if sum(bool(sign.search(text)) for sign in _ABOUT_SCAMS) < 4 or not any(sign.search(text[:300]) for sign in _ABOUT_SCAMS[:4]):
        return False
    if any(not vouched_for(mail[1].lower()) and not _FORWARD_THEM.search(text, max(0, mail.start() - 120), mail.start()) for mail in islice(_ANY_ADDRESS.finditer(text), 50)):
        return False
    return not (_EMAIL_PHONE.search(text) or _your_turn(rest) or _wants_more(rest) or _FOR_VICTIMS.search(rest) or _TROUBLE.search(rest))


# "We will never ask for your SIN by email" and "do not send your card number" ask for nothing.
_PROMISE = _any(
    r"\b(?:never|nobody|no one) (?:\w+ ){0,3}?(?:ask|request|require|call|e-?mail|text|send|share|give|provide|disclose|reply|enter|tell|contact|demand)\w*\b[^.!?;:]{0,160}",
    r"\b(?:do not|don['\u2019]t) (?:\w+ )?(?:send|reply|respond|share|give|provide|e-?mail|text|enter|include|disclose)\b(?:[^.!?;:,]|,(?! ?(?:but|please|just|instead|simply|click|tap|verify|confirm|sign|log|use|visit|call|open)\b)){0,160}",
    r"\b(?:ne |n['\u2019])(?:\w+ ){0,3}?\w*(?:demand|envo|enverr|partag|communiqu|donn|r[e\u00e9]pond|transmett|divulgu)\w* (?:\w+ ){0,3}?(?:jamais|pas)\b[^.!?;:]{0,160}",
    r"\bne (?:\w+ ){0,2}jamais (?:\w+ ){0,2}(?:demander|envoyer|partager|communiquer|donner|transmettre|divulguer|r[e\u00e9]pondre)\b[^.!?;:]{0,160}")


def without_promises(text: str) -> str:
    """The words without \"we never ask for your SIN\". Whatever comes after them in the next sentence stays."""
    return _PROMISE.sub(" ", text)


# "Document No.: 198422014839" is no number to call.
_FILED_UNDER = re.compile(
    r"\b(?:document|order|invoice|account|reference|ref|case|ticket|tracking|claim|policy|confirmation|transaction|receipt|customer|client|member|contract|booking|reservation|"
    r"facture|commande|dossier|r[e\u00e9]f[e\u00e9]rence|suivi|contrat|transaction)(?: ?(?:id|no|number|num|nr|n\u00b0|num[e\u00e9]ro|#))?[ .:#]{0,4}\d{9,20}(?![\d-])", re.I)


def _both(first: re.Pattern, second: re.Pattern, text: str, reach: int = _NEAR) -> re.Match | None:
    """The first of `first` with one of `second` close to it."""
    return next((hit for hit in islice(first.finditer(text), 60)
                 if second.search(text, max(0, hit.start() - reach), hit.end() + reach)), None)


# "We won't send", "Never enter": what follows is said not to happen.
_NOT_THIS = re.compile(r"(?:\b(?:never|not|no|nobody|without|jamais|ne|pas)\b|n't\b)[^.!?]{0,60}$", re.I)


# "Please confirm it at the front desk": nothing to click, so nobody is after your password there.
_IN_PERSON = _any(r"\b(?:in person|(?:front|help|service|information|it|hr) desk|(?:in|to) room \d|at (?:the )?reception|(?:stop|drop|come) by)\b")
_ONLINE = _any(r"\b(?:click\w*|tap|button|links?|url|below|here|log ?-?in|sign ?-?in|web ?site|portal|page|attach\w*|reply|https?|www)\b", r"\w\.[a-z]{2,6}/")


def _at_a_desk(text: str) -> bool:
    return bool(_IN_PERSON.search(text)) and not _ONLINE.search(text)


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
# Yours, or a headline. A colleague writes about "the shared mailbox".
_BOITE = (r"(?:bo[i\u00ee]te (?:mail|e-?mail|courriel|de r[e\u00e9]ception|de messagerie|aux lettres [e\u00e9]lectronique)|messagerie|"
          r"compte (?:de )?(?:courriel|messagerie|e-?mail|mail|outlook|hotmail|gmail))")
_FINIT = r"(?:suspend|d[e\u00e9]sactiv|bloqu|verrouill|satur[e\u00e9]|pleine?\b|expir|limit[e\u00e9]|supprim|ferm[e\u00e9]e? (?:d[e\u00e9]finitivement|dans|sous|aujourd|ce soir|demain))\w*"
_BOX_ENDS = _any(rf"\b(?:your|this) (?:[\w.@'-]{{1,40}} ){{0,3}}{_BOX}\b{_S}{{0,70}}\b(?:{_ENDS}|disconnect\w*)\b",
                 rf"\byour e-?mail (?:is|has been|will(?: be)?|was) (?:\w+ ){{0,3}}{_ENDS}\b",
                 rf"\b{_ENDS}\b{_S}{{0,40}}\b(?:your|this) (?:[\w.@'-]{{1,40}} ){{0,2}}{_BOX}\b",
                 r"(?:^|[.!?:] ?)(?:mail ?box|web ?mail|e-?mail account) (?:is |has been )?(?:locked|blocked|disabled|restricted)\b",
                 r"\b(?:e-?mail|mail ?box|web ?mail) (?:account )?(?:de-?activation|termination|suspension|closure|shut ?down) (?:notice|warning|alert|request)\b",
                 rf"\bvotre (?:[\w.@'\u2019-]{{1,40}} ){{0,2}}{_BOITE}\b{_S}{{0,70}}\b{_FINIT}")
_KEEP_IT = _any(
    r"\b(?:(?:re-?)?(?:confirm|verify|validate|activate|authenticate|configure)|update(?! your (?:[\w'-]{1,20} ){0,2}(?:files|contacts|address book|bookmarks|calendars?|phone|computer))|"
    r"upgrade|renew|restore|unlock|continue (?:using|to use|to access|with|same)|"
    r"keep (?:using|same|my|your|current|the same)|retain|avoid|prevent|stay|remain|cancel (?:the |this |de-?activation|request)|increase|free up|"
    r"add (?:more )?storage|use free|clean ?up|proceed|resolve|fix|rectify|log ?in|sign ?in|click|re-?set|accept|"
    r"(?:v[e\u00e9]rifi|confirm|valid|r[e\u00e9]activ|cliqu|augment|conserv|[e\u00e9]vit|lib[e\u00e9]r|r[e\u00e9]cup[e\u00e9]r|d[e\u00e9]bloqu)(?:e[rz]|ant)|mett(?:ez|re) [\u00e0a] (?:jour|niveau)|"
    r"(?:connectez|identifiez)-vous)\b")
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
    r"\b(?:users?|staff|students|employees|members|customers|everyone) (?:must|need to|have to|should|are (?:required|asked|advised) to)\b[^.!?]{0,40}\b(?:re-?)?(?:validate|verify|confirm|authenticate|update|upgrade) "
    r"their (?:[\w.@'-]{1,40} ){0,2}(?:mail ?box|web ?mail|(?:e-?)?mail account)\b",
    rf"\b(?:mail ?box|web ?mail(?: ?box| account)?|(?:e-?)?mail account)\b{_S}{{0,60}}\b(?:requires?|needs?|must be|due for)\b{_S}{{0,20}}\b(?:updat\w*|validat\w*|verif\w*|upgrad\w*|"
    r"authenticat\w*|confirm\w*)\b",
    r"\byour e-?mail (?:requires?|needs?) (?:\w+ ){0,3}(?:updat\w*|(?:re-?)?validat\w*|verif\w*|upgrad\w*|re-?activat\w*)\b",
    rf"\b(?:virus\w*|malware)\b{_S}{{0,60}}\b(?:detected|found)\b{_S}{{0,30}}\b(?:e-?mail account|mail ?box|web ?mail)\b",
    r"\be-?mail (?:address |account )?(?:verification|validation|authentication) (?:is )?required\b", r"\brequired e-?mail (?:verification|validation)\b",
    rf"\b(?:block\w*|disconnect\w*|barred|restrict\w*|stopp?ed|prevent\w*|unable|(?:not|won'?t) be able|disabled|suspended)\b{_S}{{0,30}}\b(?:from |to )?"
    r"(?:send(?:ing)?|receiv(?:e|ing))(?: and | or |/| & )(?:send(?:ing)?|receiv(?:e|ing))\b",
    rf"\b(?:detected|found|there is|fix|resolve)\b{_S}{{0,20}}\b(?:an? )?(?:errors?|virus\w*|threats?)\b{_S}{{0,40}}\b(?:in|on) (?:your|the|this) (?:[\w.@'-]{{1,40}} ){{0,2}}{_BOX}\b")


_LOST_MAIL = _any(r"\bundelivered[ -](?:e-?mails?|messages?)\b", r"\b(?:e-?mails?|messages?)\b[^.,!?]{0,60}\b(?:fail\w* to (?:be )?deliver\w*|pending delivery)\b",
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
# "When it is full, you won't be able to send": that is still to come, and nobody has to hurry.
_ONCE_FULL = _any(r"\b(?:when|once|if|quand|lorsque|si)\b[^.!?]{0,60}\b(?:full|fills? up|runs? out|over (?:your |the )?(?:quota|limit)|out of (?:space|storage)|pleine?|satur[e\u00e9]e?)\b")
# An account that is really being closed: take your mail with you.
_TAKE_THEM = _any(r"\b(?:forward|download|move|export|copy|save|transfer|back ?up)\b (?:(?:any|all|the|your|of|important|old|personal) ){0,3}(?:them|it|everything|anything|messages?|e-?mails?|mail|contacts|files|photos?|pictures|"
                  r"videos|documents|albums?)\b[^.!?]{0,60}\b(?:before|by|until|to (?:another|a new|your (?:own|new|personal|home)|an external|a (?:usb|hard|personal)))\b",
                  r"\b(?:before|by|until)\b[^.!?]{0,30},? (?:please )?(?:forward|download|move|export|copy|save|back ?up)\b (?:(?:any|all|the|your|of|important|old|personal) ){0,3}(?:messages?|e-?mails?|mail|contacts|files|photos?|"
                  r"pictures|videos|documents|everything|anything)\b",
                  r"\b(?:t[e\u00e9]l[e\u00e9]charge[rz]|enregistre[rz]|sauvegarde[rz]|transf[e\u00e9]re[rz]|copie[rz])\b[^.!?]{0,60}\b(?:avant|d'ici|vers (?:un|une|votre))\b")
_THROUGH_IT = _any(r"\b(?:re-?)?(?:verif|validat|confirm|authenticat|activat)\w*\b", r"\b(?:click|tap|button|link|below|pass ?word(?! resets?\b)|restore|retain|avoid|prevent|suspen\w*|de-?activat\w*|terminat\w*|cliquez|bouton)\b",
                   r"\b(?:increase|upgrade|add|extend|update)\b[^.!?]{0,30}\b(?:mail ?box|quota|storage|account|limit)\b")


def _tidy_up(text: str) -> bool:
    """A notice that tells you which mail to delete or to take with you, and wants nothing done through the email."""
    if _THROUGH_IT.search(text):
        return False
    return bool(_TIDY_UP.search(text) or _GOOGLE_SAYS.search(text)) or bool(_ONCE_FULL.search(text) or _TAKE_THEM.search(text)) and _only_own_links(text)


_A_LINK = re.compile(r"(?:https?:[/\\]{2}|\bwww\.)([\w.-]{3,253})", re.I)


def _only_own_links(text: str) -> bool:
    """Whether every link written out goes to a known company, or to the one that writes."""
    return all(_their_own(link[1].lower().strip("."), text) for link in islice(_A_LINK.finditer(text), 40))


# The one in the hall, with a key.
_IN_THE_HALL = _any(r"\b(?:parcels?|packages?|lockers?|building|lobby|letter carrier|mail ?box key|canada post|postal|flyers|colis|concierge|cl[e\u00e9] de (?:la |votre )?bo[i\u00ee]te)\b")


# "My work mailbox is full", "our club mailbox", "the team's old mailbox", "I deleted the email account of ...".
_MY_BOX = re.compile(r"(?:\b(?:my|our|mon|notre|his|her|their|the (?:shared|support|team|office|old|new)) (?:[\w-]{1,20} ){0,3}|\w['\u2019]s (?:[\w-]{1,20} ){0,2}|"
                     r"\bi(?:'ve| have)? (?:\w{1,20} ){0,2}|\bif you (?:\w{1,20} ){0,3})$", re.I)
# "To update or terminate your subscription to this email service, visit ..." at the bottom of a newsletter.
_NEWSLETTER = re.compile(r"\b(?:un)?subscri(?:be|ption)", re.I)
# The fake ones always want something: a click, or something confirmed. "Maintenance delayed incoming emails this morning" doesn't.
_WANTS_IT = _any(r"\b(?:click|tap|button|links?|below|here|portal|attach\w*|log ?in|sign ?in|cliquez|bouton|lien|ici|ci-dessous)\b",
                 r"\b(?:(?:re-?)?(?:verif|validat|confirm|authenticat|activat)|rectif|resol|restor|releas|retriev|review|updat|upgrad|increas|extend|fix|keep|retain|avoid|prevent|cancel|renew|v[e\u00e9]rifi|"
                 r"lib[e\u00e9]r(?=e[rz])|r[e\u00e9]cup[e\u00e9]r(?=e[rz])|d[e\u00e9]bloqu(?=e[rz]))\w*\b",
                 r"\b(?:add|get|claim|free|more|extra)\b[^.!?]{0,20}\b(?:storage|space|quota)\b")


def _mailbox(text: str) -> Finding | None:
    if not _WANTS_IT.search(text) or _at_a_desk(text):
        return None
    # "Keep using your current password" is told by itself, with the ways people say it without a trick.
    def yours(rule: re.Pattern, also: re.Pattern | None = None) -> re.Match | None:
        return next((hit for hit in islice(rule.finditer(text), 40) if not hit.group().lower().startswith("keep") and
                     not _MY_BOX.search(text, max(0, hit.start() - 80), hit.start()) and not _NEWSLETTER.search(hit.group()) and
                     (not also or also.search(text, max(0, hit.start() - 150), hit.end() + 150))), None)

    hit = next(filter(None, map(yours, (_BOX_TROUBLE, _MAILBOX_FULL, _WAITING, _LOST_MAIL, _ADDRESS_ENDS, _OWNER, _BOX_NEEDS))), None) or \
        yours(_BOX_ENDS, _KEEP_IT) or _both(_PASSWORD_ENDS, _PROVE_IT, text, 150)
    if not hit or _CAME_BACK.search(text, max(0, hit.start() - 200), hit.end() + 200) or _tidy_up(text):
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
    r"\bpayments? (?:\w+ ){0,3}(?:failed|declined|denied|rejected|unsuccessful|(?:did|could|was)(?: ?not|n't) (?:go through|processed?|be processed|successful))\b",
    r"\b(?:votre|vos) (?:[\w'\u2019-]{1,20} ){0,3}(?:comptes?|cartes?|acc[e\u00e8]s|abonnement|profil|services?)\b[^.!?]{0,60}\b(?:suspend|bloqu|verrouill|restrei|limit|d[e\u00e9]sactiv|annul|expir|gel[e\u00e9])\w*",
    r"\b(?:activit[e\u00e9]|connexion|transaction|op[e\u00e9]ration)s? (?:inhabituelle|suspecte|non autoris[e\u00e9]e|frauduleuse)s?",
    r"\bpaiements? (?:\S{1,15} ){0,3}(?:refus|rejet|[e\u00e9]chou)\w*", r"\bn(?:'|\u2019)(?:avons|a) pas pu (?:\S{1,15} ){0,2}(?:trait|pr[e\u00e9]lev|valid|v[e\u00e9]rifi|d[e\u00e9]bit)\w*")
_ASKS = _any(
    r"\b(?:re-?)?(?:verify|confirm|update|validate|authenticate|review|restore|activate|unlock|unblock|provide|check|complete|submit|fix|resolve|recover|secure) (?:and \w+ )?"
    r"(?:your |ur |the |all |this |of |my )?(?:[\w'-]{1,20} ){0,3}(?:accounts?|identity|information|info|details?|payments?|billing|card|wallet|log-?in|membership|access|"
    r"activit(?:y|ies)|verification|profile|id|credentials|ownership|e-?mail(?: address)?)\b",
    r"\b(?:click|tap)(?:ing)? (?:here|below|on|the)\b",
    r"\b(?:follow|visit|use|open|through|via) (?:the |this )?(?:following |attached |secure )?(?:link|button|url|attachment)\b", r"\b(?:sign|log)[ -]?(?:in|on)\b",
    r"\b(?:(?:v[e\u00e9]rifi|confirm|valid|actualis|r[e\u00e9]activ|r[e\u00e9]tabli\w*|r[e\u00e9]gularis|d[e\u00e9]bloqu)(?:e[rz]|sse[rz]|r)?|mett(?:ez|re) [\u00e0a] jour) (?:vos|votre|ses|son|les|l['\u2019]) ?"
    r"(?:\S{1,20} ){0,2}(?:comptes?|identit[e\u00e9]|informations?|coordonn[e\u00e9]es|donn[e\u00e9]es|renseignements|cartes?|paiements?|facturation|acc[e\u00e8]s|identifiants?|profil)\b",
    r"\bclique[rz] (?:ici|sur|ci-dessous)\b", r"\b(?:connectez|identifiez)-vous\b")
_NOBODY = _any(
    r"\b(?:dear|hi|hello|attention|greetings)[ ,:]{1,3}(?:our |valued |esteemed |beloved )?(?:customers?|clients?|members?|users?|sir|madam|card ?(?:holders?|members?)|"
    r"tax ?payers?|account ?(?:holder|owner|user)|subscribers?|friend|beneficiary|consumer|\w+ (?:user|customer|member|client|team|owner))\b",
    r"\b(?:dear|hi|hello|attention|greetings)[ ,:]{1,3}[\w.+-]{1,40}@[\w.-]{2,40}",
    # The place for your name is still empty.
    r"(?:^|[.!?] ?|\b(?:[ap]m|inbox|you) )(?:dear|hello|hi) ,", r"\bdear ?[\[{(]", r"\b(?:dear|hello|hi) (?:first ?name|recipient|name)\b", r"\bour valued customer\b",
    r"\bch(?:er|[e\u00e8]re) ?(?:\(e\) |\(\u00e8re\) )?(?:client|cliente|utilisateur|utilisatrice|abonn[e\u00e9]e?|contribuable|titulaire|b[e\u00e9]n[e\u00e9]ficiaire|membre|monsieur|madame)\b")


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
    r"(?:your |ur |the |all |this |of |my )?(?:(?!our\b)[\w'-]{1,20} ){0,3}(?:accounts?|identity|information|info|details?|payments?|billing|card|wallet|log-?in|membership|"
    r"access|activit(?:y|ies)|profile|id|credentials|ownership|e-?mail(?: address)?)\b",
    r"\b(?:follow|visit|use|open|through|via) (?:the |this )?(?:following |attached |secure )?(?:link|button|url|attachment)\b")


_START_AGAIN = _any(r"\b(?:re-?start|re-?activate|re-?instate|resume|r[e\u00e9]activer) (?:your |my |the |votre |mon )?(?:membership|subscription|account|plan|services?|abonnement|compte)\b")


def wants_an_update(text: str) -> bool:
    """Whether it wants your account, your card or your details confirmed or updated."""
    return bool(_UPDATE_IT.search(text) or _START_AGAIN.search(text))


# Clubs, shops and classes write to all their members like that, and want things filled in.
_A_CLUB = re.compile(r"\b(?:members?|friends?|team|membres?)$", re.I)
_ONE_MEMBER = re.compile(r"\b(?:member|membre)$", re.I)
_BANKING = re.compile(r"\b(?:cards?|cartes?|accounts?|comptes?|bank\w*|banque\w*|transactions?|d[e\u00e9]bit\w*|cr[e\u00e9]dit\w*|visa|mastercard|loans?)\b", re.I)
_MEMBERSHIP = re.compile(r"\b(?:memberships?|adh[e\u00e9]sions?|abonnements?|subscriptions?)\b", re.I)


def _club(said: str, text: str) -> bool:
    """ "Dear members", "Hi team": a club writes like that. One "member" whose card or account it is, is the
    customer of a credit union, unless it is about the membership itself: the gym's card on file."""
    return bool(_A_CLUB.search(said)) and not (_ONE_MEMBER.search(said) and _BANKING.search(text) and not _MEMBERSHIP.search(text))


def _nameless(text: str, clubs: bool = False) -> bool:
    """Whether it greets a customer or a user, but nobody by name. "Dear members" only counts with `clubs`."""
    return any(clubs or not _A_CLUB.search(hit.group().strip(" .!?,")) for hit in islice(_NOBODY.finditer(text), 8))


def nobody_greeted(text: str, pushes: bool = False, known: bool = False, alone: bool = True) -> Finding | None:
    """ "Dear customer", or your address where your name should be. A small sign, unless the email also
    wants something confirmed, sends you to a link, or `pushes` you to be quick. Beside another warning that says
    so (not `alone`) it stays small. No sign at all when the number to call is `known` to be a company's own."""
    hit = _NOBODY.search(text)
    if known or not hit:
        return None
    said = hit.group().strip(" .!?")
    # Results are shared further than the picture is, so your own address isn't repeated.
    how = "It uses an email address where your name should be." if "@" in said else \
        "The place for your name is empty." if re.search(r"[,\[{(]$", said) else f'It says "{said[:40]}", not your name.'
    if alone and (pushes or _UPDATE_IT.search(text)) and not _club(said, text):
        return Finding(
            WARN, "Doesn't use your name", f"{how} It also wants something from you. A company you have an account with usually "
            "knows your name. Open its app, or type its address yourself, and look there.", weight=20, category="content")
    return Finding(
        WARN, "Doesn't use your name", f"{how} A company you have an account with usually knows your name. "
        "On its own that is only a small sign.", weight=5 if _club(said, text) else 10, category="content")


WANTS_DETAILS = "Wants you to confirm your details"


# "Hello," and nothing after it. Many ordinary emails start like that, and shops do write that a payment
# failed. So this one needs the words the fake ones use about your details.
_ONLY_HELLO = _any(r"(?:^|[.!?] ?|\b(?:[ap]m|inbox|you|me|(?:to ?)?me v) )(?:hello|hi|greetings|good (?:day|morning|afternoon))\s?[,!.:]")
_DETAILS_TROUBLE = _any(
    r"\b(?:trouble|problems?|issues?|difficult\w*) with (?:your|the) (?:\w+ ){0,2}(?:billing|payment|account)? ?(?:information|details|info)\b",
    r"\b(?:can(?:'t|not| not)|unable to|(?:could|did)(?: not|n't)) (?:debit|validate|verify|authori[sz]e) (?:your|the) (?:\w+ ){0,3}(?:card|information|details|billing|payments?)\b")


# Costco writes "Hello Member" when a card on file has run out.
_A_FEE = _any(r"\b(?:payments?|renew\w*|membership|subscription|dues|fees?|charge\w*|billing|paiements?|abonnement|adh[e\u00e9]sion|cotisation)\b")


# "Dear subscriber, your subscription expires on March 3." It says when, and that isn't today.
_RENEWAL = _any(r"\b(?:subscription|membership|abonnement|adh[e\u00e9]sion)\b[^.!?]{0,40}\b(?:expires?|(?:will|to|about to) expire|expiring|expirera)\b")
_THIS_MINUTE = re.compile(r"[^.!?]{0,20}\b(?:today|tonight|now|\d{1,2} ?h(?:ou)?rs?|aujourd'hui|ce soir|\d{1,2} ?heures?)\b", re.I)


def _in_trouble(text: str) -> bool:
    """Something is wrong with your account, and this email wants you to fix it."""
    for hit in islice(_TROUBLE.finditer(text), 60):
        if not _ASKS.search(text, max(0, hit.start() - 250), hit.end() + 250):
            continue
        if _RENEWAL.search(hit.group()) and not _THIS_MINUTE.match(text, hit.end()):
            continue
        if _nameless(text, clubs=not _A_FEE.search(hit.group())):
            return True
    return False


def _account(text: str) -> Finding | None:
    if not _in_trouble(text) and not (_ONLY_HELLO.search(text) and _both(_DETAILS_TROUBLE, _ASKS, text, 250)) or _at_a_desk(text):
        return None
    return Finding(
        WARN, WANTS_DETAILS,
        "It says something is wrong with your account or your payment, wants you to fix it from this email, and doesn't use your name. "
        "Open the company's own app or type its address yourself. If something is wrong, you will see it there.", weight=25, category="content")


_CALL_US = _any(rf"\b(?:call|contact|dial|phone|ring|reach|(?:speak|talk) (?:to|with))\b[^.!?]{{0,60}}{_EMAIL_PHONE.pattern}")


# What a real bank writes under its own number. A scammer wants you to call theirs.
_YOUR_OWN_CARD = _any(r"\b(?:number|phone) (?:printed |listed |shown )?(?:on|at) the (?:back|front) of (?:your|the) (?:[\w'-]{1,20} ){0,3}card\b", r"\bnum[e\u00e9]ro (?:\S{1,12} )?au (?:dos|verso) de (?:votre|la) carte\b")


# A gym, a pharmacy or a library writes that a payment failed or a card has run out, and gives its number. The fake ones
# say that somebody got in, or that your account is locked, and then they are the bank, PayPal or "Windows support".
_ODD = r"(?:un ?usual|suspicious|strange|abnormal|un ?authori[sz]ed|fraudulent|unrecogni[sz]ed) (?:or \w+ )?(?:\w+ ){0,3}"
_BREAK_IN = _any(rf"\b{_ODD}(?:activit(?:y|ies)|log-?ins?|sign-?ins?|access|attempts?)\b", r"\bactivity in your account that seems\b")
_INFECTED = _any(r"\byour (?:\w{1,12} ){0,2}(?:computer|pc|laptop|mac|device|network|ip address)\b[^.!?]{0,60}\b(?:virus\w*|(?<!not )infected|hacked|malware|trojan)\b")
_AT_RISK = _any(r"\b(?:computer|pc|laptop|device|network|files)\b[^.!?]{0,60}\b(?:at risk|blocked|locked|compromised)\b")
# A repair shop, a school or the desk at work writes about a computer it has seen. It has a local number and names no big company.
_SEEN_IT = _any(
    r"\b(?:we|i)(?:'ve| have)? (?:removed|cleaned|deleted|fixed|repaired)\b", r"\b(?:you )?(?:dropped (?:it )?off|left with us|brought in)\b", r"\bafter (?:collection|pick-?up)\b",
    r"\b(?:internal|school|campus|library|staff|university|college|company|it) (?:help ?desk|office|desk|service desk|department|team)\b")
_BIG_TECH = _any(r"\b(?:microsoft|windows|apple|google|norton|mc ?afee|geek ?squad|defender|certified)\b")
_RUSHED = _any(r"\b(?:immediately|right away|at once|as soon as possible|asap|urgent\w*|within \d{1,2} (?:hours?|minutes?)|(?:call|contact|dial|phone|ring)(?: (?:us|me|our \w{2,15}))? (?:now|today))\b")
_ALARM = _any(
    rf"\b{_ODD}(?:transactions?|charges?|purchases?|payments?)\b",
    rf"\b(?:your|ur|the|this) (?:[\w.@'-]{{1,40}} ){{0,4}}{_ACCOUNT}\b[^.!?]{{0,60}}\b(?:suspen\w*|locked|on lock|restrict\w*|limited|on hold|disabled?|block\w*|frozen|de-?activat\w*|compromised|at risk)\b",
    rf"\b(?:suspend(?:ed)?|suspension of|lock(?:ed)?|restrict(?:ed)?|limit(?:ed)?|disabled?|block(?:ed)?|frozen?|froze|de-?activated?) (?:\w+ ){{0,2}}(?:your|ur) (?:[\w.'-]{{1,20}} ){{0,4}}{_ACCOUNT}\b",
    r"\bdid(?:n't| not) (?:authori[sz]e|request|make|place|approve|set up|initiate)\b",
    # A hotel and a car rental hold a sum on your card. A fake bank "placed a hold on your card".
    r"\b(?:placed?|puts?) (?:a|an) (?:[\w-]{1,15} ){0,2}(?:hold|block|freeze|lock|restriction) on (?:your|ur|the) (?:[\w.'-]{1,20} ){0,4}(?:cards?|accounts?|visa|master ?card|banking|profile)\b",
    r"\b(?:blocked|stopped|held|paused|flagged) (?:a|an|this|the|your) (?:[\w-]{1,15} ){0,2}(?:purchase|charge|payment|transaction|transfer|withdrawal)\b",
    r"\byour (?:[\w.'-]{1,20} ){0,3}(?:visa|master ?card|amex)\b[^.!?]{0,60}\b(?:suspended|locked|restricted|on hold|disabled|blocked|frozen|de-?activated)\b",
    r"\b(?:bloqu[e\u00e9]|gel[e\u00e9]|verrouill[e\u00e9]|suspendu) votre (?:[\w'\u2019-]{1,20} ){0,2}(?:carte|compte)\b")
_THEY_SAY_THEY_ARE = _any(
    r"\b(?:bank\w*|scotia\w*|rbc|bmo|cibc|td (?:bank|visa|card|account|credit|debit|canada|easyweb)|tangerine|desjardins|simplii|capital one|chase (?:card|account|bank|credit|debit)|wells fargo|citi\w{0,5}|"
    r"credit union|caisse|visa|master ?card|amex|american express|(?:credit|debit) card|pay ?pal|amazon|apple|i ?cloud|microsoft|windows|google|netflix|norton|mc ?afee|geek ?squad|venmo|zelle|cash ?app|interac|"
    r"coinbase|binance|facebook|social (?:security|insurance)|(?:security|fraud|anti-?fraud|billing|refund|resolution|protection) (?:team|department|dept|desk|cent(?:er|re)|unit|line|specialist|officer)|call security|"
    r"technicians?|tech(?:nical)? support|support (?:team|desk|line|cent(?:er|re))|computer|network)\b")


def _computer_trouble(text: str) -> bool:
    big = _BIG_TECH.search(text) or any(_FREE_CALL.match(number[0]) for number in islice(_EMAIL_PHONE.finditer(text), 5))
    if not big and _SEEN_IT.search(text):
        return False
    return bool(_both(_INFECTED, _CALL_US, text, 200) and (big or _RUSHED.search(text)) or
                _both(_AT_RISK, _CALL_US, text, 200) and _THEY_SAY_THEY_ARE.search(text))


def _trouble_line(text: str) -> Finding | None:
    if not (_both(_BREAK_IN, _CALL_US, text, 200) or _both(_ALARM, _CALL_US, text, 200) and _THEY_SAY_THEY_ARE.search(text) or _computer_trouble(text)) or \
            _by_name(text) or _YOUR_OWN_CARD.search(text) or _COME_GET_IT.search(text):
        return None
    return Finding(
        WARN, "Something is wrong, and a number to call",
        "It says there is a problem with your account or a payment, and gives a number to call. Scammers answer numbers like that. "
        "Call the number on the back of your card, or the one on the company's own site.", weight=25, category="content")


# ---- a bill for something you never bought --------------------------------------

_BILL = _any(r"\b(?:invoice|receipt|order (?:no|id|number|summary|confirm\w*|details)|payment (?:confirmation|receipt|details|status|summary)|"
             r"transaction (?:id|details|summary|invoice)|renewal|auto-?renew\w*|billed to|bill to|items? ordered|amount (?:paid|due|charged|debited)|total(?: amount)?|"
             r"(?:will be|was|has been|have been) (?:taken|withdrawn|debited|deducted|charged))\b",
             r"\b(?:facture|re[c\u00e7]u|montant (?:total|d[e\u00e9]bit[e\u00e9]|factur[e\u00e9]|pr[e\u00e9]lev[e\u00e9])|(?:num[e\u00e9]ro|n\u00b0|confirmation) de (?:commande|pr[e\u00e9]l[e\u00e8]vement|paiement|transaction)|"
             r"commande confirm[e\u00e9]e|renouvellement automatique)\b",
             # "An outgoing wire of $3,850.00 was queued. If this was made in error, call ..."
             r"\b(?:wire|(?:e-?)?transfer|payment)\b[^!?]{0,60}\b(?:queued|scheduled|initiated|pending|in progress|on its way)\b")
_A_SUM = _any(_MONEY.pattern, r"(?<![\d.])\d{2,4}\.\d\d(?!\d|\.\d)", r"(?<![\d,])\d{2,4},\d\d ?(?:\$|\u20ac|eur|cad)")
_SUM = rf"(?:{_A_SUM.pattern})"
# What these bills are for, over and over. Phone companies sell "device protection" too.
_SOLD = _any(r"\b(?:norton(?: ?(?:lifelock|360|usa|antivirus|security))?|mc ?afee|geek ?(?:squad|tech|support|total)|(?:windows|microsoft) defender|web ?root|"
             r"(?:pc|computer) (?:care|protection|security|support)|bitcoins?|btc|ethereum)\b")
_UNDO = _any(r"\b(?:cancel\w*|refund\w*|dispute|did(?:n't| not)|not (?:you|authori[sz]\w+)|unauthori[sz]\w+|unexpected|fraud\w*|annul\w*|rembours\w*|contest(?:er|ez|ation)|antifraude)\b",
             r"\bn['\u2019](?:avez|[\u00eae]tes) pas\b")
_NOT_ME = _any(r"\b(?:did(?:n't| not)|have(?:n't| not)|was(?:n't| not)|not|never) (?:\w+ ){0,2}(?:authori[sz]\w*|make|made|place\w*|request\w*|recogni[sz]\w*|initiat\w*|approve\w*|"
               r"order(?:ed)?|purchase\w*|by you)\b", r"\bdo(?:n't| not) recogni[sz]e\b", r"\b(?:unauthori[sz]ed|unrecogni[sz]ed|unexpected|suspicious|fraud\w*)\b",
               r"\b(?:made|sent|placed|scheduled|set up|requested) (?:in error|by mistake)\b",
               r"\bn['\u2019]avez (?:\S{1,12} ){0,2}pas (?:\S{1,12} ){0,2}(?:autoris|effectu|pass|command|demand|reconn|fait)\w*", r"\bne reconnaissez pas\b", r"\bn['\u2019][\u00eae]tes pas [\u00e0a] l['\u2019]origine\b")
# Who answers there, and how soon you should call.
_DESK = _any(r"\b(?:billing|refund|cancell?ation|dispute|fraud) (?:desk|department|dept|team|support|help ?line|line|cent(?:er|re))\b", r"\b(?:help|support) ?-?(?:line|desk)\b")
_SOON = _any(r"\b(?:with)?in (?:the )?(?:next |first )?(?:\d{1,2}|twelve|twenty[- ]four|forty[- ]eight)(?: ?(?:-|to) ?\d{1,2})? ?(?:hours?|hrs?)\b")
# The real Geek Squad belongs to Best Buy and says so.
_NO_SHOP = _any(r"\bgeek ?(?:squad|tech|support|total)\b")
# Or Geek Squad's own number, which stands here as a link to its site.
_BEST_BUY = _any(r"\bbest ?buy\b", r"\bwww\.(?:geeksquad|bestbuy)\.\w{2,3}/tel\b")
# "Your laptop is ready for pickup": you left it there, so you know the shop.
_COME_GET_IT = _any(r"\bready (?:for (?:pick[ -]?up|collection)|to (?:be )?(?:pick(?:ed)?[ -]?up|collect(?:ed)?))\b", r"\bpr[e\u00eat]te? (?:pour (?:le ramassage|la cueillette)|[\u00e0a] (?:[\u00eae]tre )?(?:ramass\w+|r[e\u00e9]cup[e\u00e9]r\w+))")
# "To cancel before renewal, visit adobe.com/account." A fake bill sends you to its number.
_CANCEL_THERE = re.compile(r"\b(?:cancel|annuler)\b[^.!?]{0,60}?(?:https?://)?(?<![\w@.-])((?:[\w-]{1,40}\.){1,3}[a-z]{2,6})(?![\w@-])", re.I)


# A furnace plan, a storage unit or a dentist's bill that is still open. A fake bill was paid already, or will be paid by itself.
_STILL_OPEN = _any(r"\b(?:unpaid|past[- ]due|overdue|outstanding|(?:remains?|still|is|was|are|were) (?:due|owing)|due (?:on|by)|impay[e\u00e9]e?s?|en souffrance|solde d[u\u00fb])\b")
_ALREADY_TAKEN = _any(r"\b(?:charged|debited|deducted|withdrawn|taken|renewed|(?:will|to) renew|auto-?renew\w*|automatic\w*|billed to|paid|purchased?|processed|confirmed|completed|approved|"
                      r"d[e\u00e9]bit[e\u00e9]e?s?|pr[e\u00e9]lev[e\u00e9]e?s?|renouvel[e\u00e9]e?s?|pay[e\u00e9]e?s?)(?!\w)")


# "Unless we hear from you 30 days before." A fake bill gives you a day.
_LONG_AHEAD = _any(r"\b(?:hear from you|notify us|notice|notified|tell us|let us know|cancel\w*)\b[^.!?]{0,40}\b(?:[3-9]0|thirty|sixty|ninety) days? (?:before|prior|in advance|ahead)\b",
                   r"\b(?:[3-9]0|thirty|sixty|ninety) days? (?:before|prior to) (?:the |your |this |its |that )?(?:\w+ )?(?:renewal|expir\w+|end|term|agreement|contract|anniversary)\b",
                   r"\b(?:[3-9]0|trente|soixante) jours avant (?:le |la |l'|votre |son )?(?:renouvellement|[e\u00e9]ch[e\u00e9]ance|fin|expiration)\b")


def _their_own(host: str, text: str) -> bool:
    """Whether this is the site of the company that writes. The phone's own words may stand above its name."""
    name = re.search(rf"\b{re.escape(_registered_domain(host).partition('.')[0])}\b(?!\.)", text, re.I)
    return vouched_for(host) or names_itself(text[name.start() if name else 0:], host)


def _bill(text: str) -> Finding | None:
    """Shops and hotels give a number to cancel too. They know your name, and don't say it may be fraud."""
    if not (_BILL.search(text) or _CHARGED.search(text)) or not _A_SUM.search(text) or not _both(_EMAIL_PHONE, _UNDO, text, 160):
        return None
    there = _CANCEL_THERE.search(text)
    if not _SOLD.search(text) and (_STILL_OPEN.search(text) and not _ALREADY_TAKEN.search(text) or _LONG_AHEAD.search(text) and not _SOON.search(text)):
        return None
    if _SOLD.search(text) or not _by_name(text) and (
            _nameless(text) or _both(_EMAIL_PHONE, _NOT_ME, text, 160) or
            _both(_EMAIL_PHONE, _DESK, text, 120) and not (there and _their_own(there[1].lower(), text) and not _CALL_US.search(text))):
        return Finding(
            WARN, "A bill with a number to call",
            "It says you paid or will be charged, and gives a number to call if that isn't right. Scammers answer that number and ask "
            "for access to your computer or your bank. Look at your bank or card account first, and don't call.", weight=25, category="content")
    return None


def _sold(text: str) -> Finding | None:
    if _COME_GET_IT.search(text) and not _UNDO.search(text):
        return None
    if (_BILL.search(text) or _CHARGED.search(text)) and _both(_SOLD, _A_SUM, text, 400) and not _by_name(text) and (
            _nameless(text) or any(sign.search(text) for sign in (_EMAIL_PHONE, _NOT_ME, _SOON)) or _NO_SHOP.search(text) and not _BEST_BUY.search(text)):
        return Finding(
            WARN, "A bill for computer protection or crypto",
            "Bills like this one, for Norton, McAfee, Geek Squad or Bitcoin, are mostly fake. If you don't remember buying it, look at "
            "your bank or card account. Don't call, click or answer.", weight=25, category="content")
    return None


# ---- money that waits until you do something --------------------------------------

# A payment that came for you, with its sum. A price, or money somebody asks you for, is no such thing.
_PAID_YOU = _any(rf"\b(?:received|receiving|credit(?:ed|ing)|sent (?:to )?you|(?:payment|transfer|deposit|virement) (?:of|for|de))\b{_S}{{0,50}}{_SUM}",
                 rf"{_SUM}{_S}{{0,60}}\b(?:sent to you|to your (?:\w+ ){{0,2}}account|waiting|pending|on[- ]hold|held)\b")
# What no payment service says about money that is there.
_MONEY_HELD = _any(
    r"\bnot a business (?:user|account)\b", r"\blimited to receiv\w+ (?:personal )?payments?\b",
    r"\b(?:buyer|sender|payer) (?:(?:will )?needs?|has|have|must|should|is required) to (?:send|pay|add) (?:an? |you )?(?:additional|extra|another|more|(?:usd )?[$\u20ac\u00a3] ?\d)")
# An account for a business, or a second payment, is ordinary by itself: the first payment has to be waiting for it.
_FIRST_THIS = _any(
    r"\b(?:upgrade|expand|convert|switch|change)\b(?: \w+){0,3} your\b[^.!?]{0,30}\baccount\b[^.!?]{0,30}\b(?:to|into) (?:a |an )?business\b", r"\bbusiness (?:account|user|profile) (?:which|limit)\b",
    r"\b(?:upgrade|switch|convert)\b (?:\w+ ){0,3}to (?:a |an )?business (?:account|profile|user)\b",
    r"\bsend (?:an )?(?:additional|extra)\b[^.!?]{0,30}(?:[$\u20ac\u00a3] ?\d|\b\d{2,4}\b)")
_WAITS = _any(
    rf"\b(?:payments?|transfers?|deposits?|money|funds|amount|virement)\b{_S}{{0,60}}\b(?:pending|on[- ]hold|held|withheld|not (?:yet )?(?:been )?(?:credited|released)|be (?:credited|released)|(?:above|over|exceeds?) your (?:\w+ )?limit)\b",
    r"\b(?:release|credit|deposit) (?:you |your |the )?(?:full |total |whole )?(?:funds|money|payment|amount|sum|transfer|(?:usd )?[$\u20ac\u00a3] ?\d)", r"\brefund (?:the (?:buyer|payer|sender)|him|her|them)\b",
    r"\b(?:problem|issue|trouble|unable|not able|difficult\w*) (?:in |to |with )?credit(?:ing)? (?:your|the)\b")


def _held_money(text: str) -> Finding | None:
    if not _both(_MONEY_HELD, _PAID_YOU, text, 400) and not (_both(_FIRST_THIS, _WAITS, text, 250) and _both(_FIRST_THIS, _PAID_YOU, text, 400)):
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
    # "I've been hacked, don't open it" is a friend.
    rf"\b(?:i|we)(?:'ve| have| had)? (?:(?!(?:been|got|get|gotten|was|were|being)\b)\w+ ){{0,3}}(?:hacked|infected|compromised|cracked)\b[^.!?]{{0,60}}\b(?:you|your|{_YOUR_THINGS})\b",
    rf"\b(?:i|we)(?:'ve| have| had)? (?:\w+ ){{0,3}}(?:gained|got|had|have|obtained)(?: \w+){{0,2}} (?:access|control)\b[^.!?]{{0,30}}\byour (?:\w+ ){{0,2}}{_YOUR_THINGS}\b",
    r"\b(?:i|we)\b[^.!?]{0,90}\binstall(?:ed)? (?:\w+ ){0,3}(?:trojan|malware|spyware|virus|rat|key ?logger|remote (?:access|monitoring)|(?:monitoring|spy(?:ing)?|tracking) software)\b",
    rf"\b(?:i|we)\b[^.!?]{{0,90}}\b(?:broken?|break|hacked|hack) into your (?:\w+ ){{0,2}}{_YOUR_THINGS}\b",
    r"\bj['\u2019]ai (?:\S{1,15} ){0,3}(?:pirat[e\u00e9]|infect[e\u00e9]|hack[e\u00e9]|(?:eu |obtenu |pris )?acc[e\u00e8]s (?:complet )?[\u00e0a] (?:votre|ton) (?:ordinateur|appareil|t[e\u00e9]l[e\u00e9]phone|compte|messagerie|bo[i\u00ee]te|cam[e\u00e9]ra|web ?cam|syst[e\u00e8]me)|pris le contr[o\u00f4]le)(?!\w)",
    r"\bj['\u2019]ai (?:\S{1,15} ){0,2}install[e\u00e9] (?:\S{1,15} ){0,3}(?:logiciel (?:espion|malveillant)|programme (?:espion|malveillant)|virus|cheval de troie|malware|trojan)\b",
    r"\b(?:tracking|monitoring|watching|recording) (?:you\b|(?:all )?(?:of )?your (?:online |internet |browsing |every )?(?:activit\w+|move|screen))",
    rf"\byour (?:\w+ ){{0,2}}{_YOUR_THINGS} (?:is|was|has been|have been|are|were|got) (?:\w+ )?(?:hacked|infected|compromised) by (?:me|us|my|our)\b")
# "Think you have been hacked?", "what to do if you've been hacked".
_WONDERS = re.compile(r"\b(?:if|when|whether|once|after|in case|think|signs|how (?:\w+ ){1,3}(?:know|tell))(?: that| you think| you believe)? $", re.I)
# And what they hold over you. Your camera by itself is in the emails of schools, IT desks and alarm companies.
_HAS_YOURS = _any(
    r"\b(?:i|we) (?:now )?(?:own|have|got|copied|downloaded|uploaded|saved|collected|extracted) (?:a copy of )?(?:all )?(?:of )?your (?:\w+ )?(?:photos|pictures|videos|files|contacts|data|passwords|secrets|"
    r"messages|browsing|address book|chats?|information)\b",
    r"\b(?:recorded|filmed|recording of|videos? of|footage of|images? of|screenshots? of) you\b",
    r"\b(?:through|via|from|using|turn(?:ed)? on|activat\w+|switch(?:ed)? on|access(?:ed)?(?: to)?|control (?:of|over)|hacked|hijacked) (?:[\w,.()]+ ){0,6}(?:your|the|my) (?:\w+ and )?(?:web ?cam|camera)\b(?! (?:system|feeds?|app))",
    r"\baccess to (?:[\w,.()]+ ){0,6}web ?cam\b", r"\bweb ?cam (?:videos?|recordings?|footage)\b",
    r"\bwithout you (?:noticing|knowing)\b", r"\b(?:my|this|the following|to the) (?:\w+ )?(?:bitcoin|btc|crypto\w*) (?:wallet|address)\b",
    rf"\b(?:send|pay|transfer)\b{_S}{{0,40}}\b(?:bitcoins?|btc|crypto\w*)\b",
    r"\b(?:envoyez|payez|versez|transf[e\u00e9]rez|virez)\b[^.!?]{0,60}\b(?:bitcoins?|btc|crypto\w*)\b", r"\bvotre (?:web ?cam|cam[e\u00e9]ra)\b", r"\b(?:vid[e\u00e9]o|images?|enregistrement) de vous\b")


def _hacked(text: str) -> Finding | None:
    if not any(_HAS_YOURS.search(text, max(0, hit.start() - 400), hit.end() + 400) and not _WONDERS.search(text, max(0, hit.start() - 60), hit.start())
               for hit in islice(_HACKED.finditer(text), 60)):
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
    rf"\b(?:(?:your|ur|vos|votre)\b(?: \S{{1,20}}){{0,3}}|(?:all|tous|toutes)(?: of)?(?: the| les)?) {_THINGS_KEPT}\b[^.!?]{{0,60}}\b(?:(?:will|may|can|could) be|(?:is|are) (?:being|about to be|scheduled (?:to be|for)|set to be|going to be|at)) (?:\w+ ){{0,2}}"
    r"(?:delet\w*|removed|erased|lost|wiped|risk)\b",
    rf"\b(?:protect|save|keep|prot[e\u00e9]ge[rz]|sauve[rz])\b[^.!?]{{0,40}}\b{_THINGS_KEPT}\b[^.!?]{{0,20}}\bfrom (?:\w+ )?(?:deletion|being (?:deleted|lost|removed|erased)|loss)\b",
    rf"\b(?:lose|losing|loss of|deletion of|removal of) (?:access to )?(?:all )?(?:of )?(?:your |the )?(?:\w+ ){{0,2}}{_THINGS_KEPT}\b",
    rf"\b{_THINGS_KEPT}\b[^.!?]{{0,30}}\b(?:is|are|have been) (?:now |currently )?(?:queued|marked|flagged|slated|scheduled|set) for (?:permanent )?(?:removal|deletion)\b",
    r"\b(?:vos|toutes? vos|tous vos|les) (?:photos?|vid[e\u00e9]os?|fichiers?|donn[e\u00e9]es|documents?|souvenirs|sauvegardes?)\b[^.!?]{0,70}\b(?:seront|sera|vont [\u00eae]tre|risquent d['\u2019][\u00eae]tre) (?:\S{1,20} )?"
    r"(?:supprim|effac|perdu|d[e\u00e9]truit)\w*", r"\b(?:suppression|perte) (?:d[e\u00e9]finitive )?(?:de |des )(?:toutes )?(?:vos )?(?:photos|vid[e\u00e9]os|fichiers|donn[e\u00e9]es|sauvegardes)\b",
    r"\b(?:cloud|storage|drive)(?: (?:storage|drive|account|plan|subscription|service))?\b[^.!?]{0,30}\b(?:has|have|is|was) (?:been |now |already )?(?:expired|blocked|suspended|deactivated|"
    r"disabled|terminated|locked)\b")
_CLOUD_FULL = _any(
    r"\b(?:cloud|storage|drive|espace|stockage)\b[^.!?]{0,60}\b(?:(?:is|are|may be|almost|nearly|now|already) (?:almost |nearly |now )?full|running out|out of space|ran out|"
    r"(?:limit|quota|capacity) (?:reached|exceeded)|at (?:full )?capacity|needs? (?:your )?attention|(?:presque )?plein|satur\w+|insuffisant)\b")
_A_CLOUD = _any(r"\b(?:i ?cloud|cloud|google (?:drive|one|photos|storage)|one ?drive|stockage|infonuagique)\b")
_WHOSE_CLOUD = _any(r"\b(?:i ?cloud|google|one ?drive|microsoft|drop ?box|apple|samsung|amazon|adobe|proton|mega|pcloud|backblaze|carbonite)\b")
_ACT_NOW = _any(r"\b(?:urgent\w*|warning|final (?:notice|warning|reminder)|last (?:notice|warning|reminder|chance)|action (?:is )?(?:required|needed)|act now|take action|do something|immediate\w*|"
                r"critical|alert|your attention|payment (?:information|method|failed|declined|details)|update (?:your |my )?(?:payment|billing|card|plan|account|subscription)|"
                r"upgrade (?:now|your)|v[e\u00e9]rifiez|dernier avis|prevent|avoid|extend (?:your )?storage|confirm(?:ing)? your (?:[\w-]{1,20} ){0,3}(?:accounts?|cards?|payment|identity|id)|"
                r"d['\u2019]ici \d{1,2} ?(?:h|heures)|mise [\u00e0a] jour de votre (?:carte|paiement|mode)|(?:confirm|mett)\w* (?:[\u00e0a] jour )?votre (?:identifiant|carte|compte|mode))\b")
# Google and Microsoft do delete what nobody has used for years, and say so. They don't want a payment or your card for it that day.
_PAY_FOR_IT = _any(r"\b(?:payment|billing|cards?|subscription|renew\w*|upgrade|extend|claim|verify|today(?! (?:at )?\d)|tonight|tomorrow|now|within|\d{1,2} ?(?:h|hours?|hrs?)(?! ago)|paiement|facturation|carte|renouvel\w*|aujourd'hui|demain|"
                   r"\d{1,2} ?heures?|identifiant)\b")
# "Tell us what to remove": somebody you can talk to.
_ASK_US = _any(r"\b(?:tell us|let us know|give us a call|talk to us|dites-nous|faites-nous savoir)\b")
# A colleague writes "our cloud storage is almost full, please move the old videos".
_OUR_CLOUD = _any(r"\b(?:our|the (?:shared|team|family|company)|notre) (?:\w+ ){0,2}(?:cloud|drive|storage|stockage)\b", r"\bshared (?:folders?|drive|album)\b", r"\bdossiers partag[e\u00e9]s\b")


def _cloud(text: str) -> Finding | None:
    if not _A_CLOUD.search(text) or _by_name(text) or _OUR_CLOUD.search(text):
        return None
    gone, theirs = _both(_CLOUD_GONE, _ACT_NOW, text), _WHOSE_CLOUD.search(text)
    if not gone and (theirs or _ASK_US.search(text) or not _both(_CLOUD_FULL, _ACT_NOW, text)):
        return None
    if gone and (theirs or _TAKE_THEM.search(text)) and not _PAY_FOR_IT.search(text):
        return None
    return Finding(
        WARN, "Says your cloud storage is ending",
        "It says your photos or files will be lost unless you act on this email. Look at your storage in your phone's settings instead: "
        "the real one shows it there.", weight=25, category="content")


# ---- a job that starts with a cheque ------------------------------------------------------

# "Can you check the supplies they sent for the job?" is no cheque.
_PAPER = (r"(?:ch[e\u00e8]ques?|(?:an?|the|this|that|your|my|his|her|first|certified|cashier'?s|bank|company|business|electronic|e-?|digital|mobile|paper) check(?![- ](?:in|out|up|list|box|mark|point)\b)|"
          r"(?<=send )checks|(?<=mail )checks|(?<=deposit )checks)")
# They send it to you. "Please send a cheque for the materials" is a contractor, and "I'll give you a cheque on Saturday" somebody you meet.
_CHEQUE = _any(rf"\b(?:i|we|he|she|they|company|client|department|manager|hr|accountant|accounting|finance|sponsor|office|bank|team)(?:'\w{{1,2}})?(?: \w+){{0,5}} "
               rf"(?:send|sent|(?:e-?)?mail(?:ed)?|issued?|arranged?|provided?|overnight(?:ed)?|deliver(?:ed)?|courier(?:ed)?)\b{_S}{{0,60}}\b{_PAPER}\b",
               rf"\byou(?:'\w{{1,2}})?(?: \w+){{0,3}} (?:receive|get|expect|deposit|sent|mailed|issued)\b{_S}{{0,60}}\b{_PAPER}\b", rf"\b(?:deposit|cash|print) (?:\w+ ){{0,3}}{_PAPER}\b",
               rf"\b{_PAPER}\b[^.!?]{{0,60}}\b(?:be|been|was|is) (?:\w+ )?(?:mailed|sent|issued|delivered|deposited|shipped)\b",
               rf"\b(?:enverr\w+|envoy\w+|recevr\w+|recev\w+|exp[e\u00e9]di\w+)\b{_S}{{0,60}}\bch[e\u00e8]ques?\b")
_SPENT = _any(r"\b(?:to|and|for|will|would|you|can|funds|money|it|used?)\b[^.!?]{0,40}\b(?:cover|purchas\w+|buy(?:ing)?|procure|order|acquire|pay for)\b[^.!?]{0,80}"
              r"\b(?:equipment|supplies|software|materials?|laptop|computer|phone|gift cards?|items|office|work ?station|vendors?|groceries|toys)\b", r"\berrands?\b",
              r"\b(?:pay|send|wire|transfer|zelle|forward)\b[^.!?]{0,40}\bto (?:our|the|a|my) (?:[\w'-]{1,20} ){0,3}(?:vendors?|suppliers?|movers?|shippers?|agents?)\b",
              r"\bpay (?:our|the|a|my) (?:[\w'-]{1,20} ){0,3}(?:vendors?|suppliers?|movers?|shippers?|agents?)\b",
              r"\b(?:virez|transf[e\u00e9]rez|versez|payez)\b[^.!?]{0,60}\b(?:fournisseurs?|le reste|la diff[e\u00e9]rence|le solde)\b", r"\benvoyez (?:\d[\d ,]{0,9} ?\$|la diff[e\u00e9]rence|le solde|le reste (?:[\u00e0a]|par))(?!\w)")
_WORK = _any(r"\b(?:selected to work|work(?:ing)? (?:with|for) me|the position|job (?:offer|position|description)|hired|your (?:position|role|training|workstation|employment|first day)|"
             r"first (?:task|assignment)|as your (?:\w+ )?(?:pay|salary|wages?|commission)|(?:mystery|secret) shopp\w+|remote (?:work\w*|job|position|role)|personal assistant|onboarding|work[- ]from[- ]home|selected you for|"
             r"t[e\u00e9]l[e\u00e9]travail|votre (?:poste|embauche|profil)|notre poste|prime d['\u2019]embauche|premi[e\u00e8]re (?:t[a\u00e2]che|mission))\b")


# Put their cheque in your account and send a part of it on.
_YOU_DO = r"(?:^|[.!?,;:)] ?|\b(?:and|please|kindly|just|then|once|when|after|must|should|can|could|to|you) (?:you |you've |you have |we ask that you )?)"
_PUT_IT_IN = _any(rf"{_YOU_DO}(?:deposit|cash)\b(?: \S{{1,15}}){{0,3}}? (?:{_PAPER}|it|them)\b", r"\b(?:d[e\u00e9]pose[rz]|encaisse[rz])(?:-le)?\b(?: \S{1,15}){0,3}? ?(?:ch[e\u00e8]ques?|-le)\b")
_NO_PAPERS = r"(?! (?:of )?(?:the |your |my )?(?:\w+ )?(?:receipts?|forms?|paperwork|documents?|cop(?:y|ies)|invoices?|photos?|info\w*|pages|cheques?|checks))"
_PASS_ON = _any(
    rf"{_YOU_DO}(?:send|wire|transfer|forward|zelle|e-?transfer|return|refund)\b(?: \S{{1,15}}){{0,3}}? (?:remaining|remainder|rest|difference|balance|excess|overpayment|surplus|left ?over)\b{_NO_PAPERS}",
    rf"{_YOU_DO}(?:send|wire|transfer|forward|zelle|e-?transfer)\b{_S}{{0,20}}{_SUM}{_S}{{0,40}}\bto (?:my|our|the|an?) (?:[\w'-]{{1,20}} ){{0,3}}(?:movers?|vendors?|agents?|shippers?|suppliers?|drivers?|assistant)\b",
    r"\b(?:renvoye[rz]|envoye[rz]|vire[rz]|transf[e\u00e9]re[rz]|retourne[rz])\b[^.!?]{0,30}\b(?:la diff[e\u00e9]rence|le (?:reste|solde|surplus|restant))(?!\w)")


def _pass_on(text: str) -> Finding | None:
    hit = _both(_PUT_IT_IN, _PASS_ON, text, 300)
    if not hit or not re.search(_PAPER, text, re.I) or not _asked_of_you(_PASS_ON, text) or _NOT_THIS.search(text, max(0, hit.start() - 60), hit.start()):
        return None
    return Finding(
        WARN, "A cheque, and money you should send on",
        "It wants you to put a cheque in your bank and send part of the money to somebody. The bank shows the money at first. Days later the "
        "cheque bounces, and what you sent is gone. Don't send anything on, and don't hand over what you sell.", weight=30, category="content")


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
_A_WALLET = (r"(?:meta ?mask(?: wallet)?|(?:ledger|exodus|phantom|coinbase|crypto|web3|defi|bitcoin|atomic|electrum) ?wallet|ledger (?:live|nano|device)|trust ?wa[li1]{2}et|"
             r"trezor(?: wallet| suite)?|wallet ?connect)")
_CRYPTO = _any(rf"\b(?:{_A_WALLET}|wallets?|portefeuilles?|crypto\w*|coins?|tokens?|bitcoins?|ethereum|eth|usdt|nfts?|blockchain|seed phrase|ledger|exodus|phantom|coinbase|binance)\b")
_PROVE_WALLET = _any(
    rf"\b(?:verify|validate|(?:re-?)?synchroni[sz]e|(?:re-?)?sync|re-?activate|authenticate|confirm|secure|restore) (?:and \w+ )?(?:your |the |ur )(?:\w+ ){{0,2}}{_A_WALLET}\b",
    # The makers write "update your Ledger with the new firmware" and "connect your MetaMask wallet to Solana apps" too.
    rf"\b(?:update|connect) (?:and \w+ )?(?:your |the |ur )(?:\w+ ){{0,2}}{_A_WALLET}\b[^.!?]{{0,80}}\b(?:avoid|prevent|los(?:e|ing)|suspen\w*|restrict\w*|within|immediately|required|mandatory|verif\w*|validat\w*|claim|air ?drop|rewards?)\b",
    rf"\byour (?:\w+ ){{0,2}}{_A_WALLET}\b[^.!?]{{0,80}}\b(?:verif\w*|un ?verified|validated?|suspend\w*|restrict\w*|kyc|synchroni\w*|re-?activat\w*|paused|blocked|limited|on (?:hold|lock))\b",
    rf"\b{_A_WALLET} (?:verification|validation|suspension|kyc)\b")
_COIN = _any(r"\b(?:b ?t ?c|bitcoins?|usdt|ethereum|crypto\w*)\b")
_A_LOGIN = _any(r"\b(?:user ?(?:id|name)|login|account)\s?:\s?\S{3,30}.{0,30}\bpass ?word\s?:\s?\S{4,}")
_NEVER_HAD = _any(
    r"\byour (?:device|computer|phone|e-?mail|account)\b.{0,80}\b(?:earned|mined|credited|popped up|funded)\b.{0,80}(?:\b[\d.,]+ ?(?:btc|bitcoins?)\b|[$\u20ac\u00a3] ?\d{1,3}(?:,\d{3})+|\b\d{1,3}(?:,\d{3})+\b)")


# "Verify your 24-word recovery phrase." Other apps have a recovery phrase too, and a caption can have 12 words,
# so where it could be one of those it has to be about crypto.
_SECRET_WORDS = r"(?:(?:seed|secret|recovery|mnemonic)(?: (?:recovery|secret|seed|backup|pass))? ?(?:phrase|words)|(?:phrase|cl[e\u00e9]) (?:secr[e\u00e8]te )?de r[e\u00e9]cup[e\u00e9]ration)"
_WALLET_WORDS = (r"(?:(?:seed|mnemonic|secret)(?: (?:recovery|secret|seed|backup|pass))? ?(?:phrase|words)|"
                 r"(?:12|18|24|twelve|twenty[- ]four)[- ]words? (?:seed|secret|recovery|mnemonic|wallet|backup) (?:\w+ )?(?:phrase|key|words))")
_PROVE_THEM = r"(?:verify|confirm|validate|provide|submit|share|send|synchroni[sz]e|sync|confirmez|v[e\u00e9]rifiez|validez|envoyez)"
_GIVE_WORDS = _any(rf"\b{_PROVE_THEM}\b[^.!?]{{0,40}}\b{_SECRET_WORDS}\b", rf"\b(?:{_PROVE_THEM}|enter|type|give|entrez|saisissez)\b[^.!?]{{0,40}}\b{_WALLET_WORDS}\b")
_GIVE_SOME_WORDS = _any(rf"\b(?:{_PROVE_THEM}|enter|type|give|entrez|saisissez)\b[^.!?]{{0,40}}\b(?:{_SECRET_WORDS}|(?:12|18|24|twelve|twenty[- ]four)[- ]words? (?:phrase|key)|(?:private|recovery) keys?|cl[e\u00e9]s? priv[e\u00e9]es?)(?!\w)")
# "Never share", "we will never ask you to verify", "if anyone asks you to enter". Not "if you do not verify it".
_NOT_ASKED = re.compile(r"(?:\b(?:never|nobody|no one|jamais|personne|if (?:any|some)(?:one|body)|anyone who|whoever)\b[^.!?]{0,170}|"
                        r"(?<!if you )\b(?:(?:do|does|will|would|should|must|can) ?not|(?:do|does|wo|would|should|must|ca)n't)\b(?! (?:ignore|delay|wait|miss|lose|hesitate))[^.!?]{0,80})$", re.I)
_ON_ITSELF = re.compile(r"\bon (?:your|the) (?:ledger|trezor|device|wallet) itself\b", re.I)


def _sentence(text: str, hit: re.Match) -> str:
    before, after = text[max(0, hit.start() - 160):hit.start()], text[hit.end():hit.end() + 160]
    return re.split(r"[.!?]\s", before)[-1] + hit.group() + re.split(r"[.!?]\s", after, maxsplit=1)[0]


def _asked_of_you(rule: re.Pattern, text: str) -> bool:
    """Whether the email itself wants this. The people who make the wallet say never to do it, and so do warnings about such emails."""
    return any(not _NOT_ASKED.search(text, max(0, hit.start() - 200), hit.start()) and not _ON_ITSELF.search(_sentence(text, hit))
               for hit in islice(rule.finditer(text), 20))


def _wallet(text: str) -> Finding | None:
    if _asked_of_you(_PROVE_WALLET, text):
        return Finding(
            WARN, "Wants you to verify a crypto wallet",
            "MetaMask, Ledger and other wallets have no accounts to verify or suspend. Emails like this want your secret words, and whoever "
            "has those has your money. Never type them into a page.", weight=30, category="content")
    if _asked_of_you(_GIVE_WORDS, text) or _CRYPTO.search(text) and _asked_of_you(_GIVE_SOME_WORDS, text):
        return Finding(
            WARN, "Wants you to verify a crypto wallet",
            "It asks for the secret words of a crypto wallet. Whoever has those has your money, and no company ever needs them. "
            "Never type them into a page.", weight=40, category="content")
    return None


# ---- a prize for your address -------------------------------------------------------------------

_ADDRESS_WON = _any(r"\byour e-?mail(?: address| id)?\b[^.!?]{0,40}\b(?:drawn|won|winner|(?:selected|picked|chosen)\b[^.!?]{0,60}\b(?:winn\w+|prize|lucky|draw|award\w*))\b",
                    r"\bvotre (?:adresse )?(?:e-?mail|courriel)\b[^.!?]{0,40}\b(?:tir[e\u00e9]e?|gagn[e\u00e9]e?|gagnante?|remport[e\u00e9]e?|s[e\u00e9]lectionn[e\u00e9]e?)(?!\w)")
_FORTUNE = _any(r"(?:[$\u20ac\u00a3]|\b(?:usd?|gbp|eur|cad))\W{0,3}\d{1,3}(?:[, .]\d{3})+", r"\b\d{1,3}(?:[, .]\d{3})+(?:[.,]\d\d)? ?(?:[$\u20ac\u00a3]|(?:usd|gbp|eur|cad|dollars|euros|pounds)\b)", r"\bmillions?\b")


def _address_won(text: str) -> Finding | None:
    if not _both(_ADDRESS_WON, _FORTUNE, text, 300):
        return None
    return Finding(
        WARN, "Prize you didn't enter for",
        "It says your email address won a lot of money. No lottery draws email addresses. Next come fees to pay or your bank details "
        "to give, and the money never arrives. Don't reply.", weight=45, category="content")


def _not_yours(text: str) -> Finding | None:
    if not _COIN.search(text) or not (_A_LOGIN.search(text) or _NEVER_HAD.search(text)):
        return None
    return Finding(
        WARN, "Crypto that isn't yours",
        "It hands you the login of somebody's crypto account, or says a fortune in crypto is waiting for you. The site is fake: it shows a "
        "big balance and then asks you to pay before you can take it out.", weight=45, category="content")


# ---- money in gift cards or crypto ----------------------------------------------------------------

# Nobody can trace that money or get it back. Shops take it for an order, so "pay" only counts when somebody wants it for himself.
_AS_CARDS = (r"(?:in|with|by|via|through|as|using) (?:an? |some |the )?(?:(?:\w+ ){0,2}(?:(?:e-?)?gift ?cards?|(?:steam|itunes|apple|google play|razer(?: gold)?|vanilla|amazon) (?:gift )?cards|(?:steam|itunes|google play) card)|"
             r"bitcoins?|btc|usdt|usdc|tether|crypto\w*|ethereum|litecoin)")
_SEND_ME = r"(?:(?:send|wire|transfer|lend|e-?transfer|zelle|give)\b(?: (?:me|us|them|him|her|over))?|pay (?:me|us|him|her|them)\b)"
_PLEASE = (r"(?:\b(?:please|pls|plz|kindly|(?:can|could|would|will) (?:you|u)|you (?:must|should|have to|need to|will)|(?:i|we)(?:'m|'d| am| are| would| will)? (?:\w+ ){0,2}(?:need|want|ask(?:ing)?|beg(?:ging)?) (?:you |u )?to)"
           r"(?: (?:please|kindly|just|still|quickly|also|help me and))?)")
_IN_CARDS = _any(
    rf"{_PLEASE} {_SEND_ME}{_S}{{0,15}}?{_SUM}{_S}{{0,50}}?\b{_AS_CARDS}\b(?! (?:to|for) (?:a friend|anyone|friends))",
    # "Send $10 in USDC to a friend" is an advert, so without a "please" the money has to be for the writer.
    rf"(?:^|[.!?,;:)] ?|\b(?:and|then|just|so|or) |(?<=\w )(?=(?-i:Send|Pay|Wire|Transfer|Give)\b)){_SEND_ME}{_S}{{0,15}}?(?<!up to ){_SUM}{_S}{{0,50}}?\b{_AS_CARDS}\b(?! (?:to|for) (?:an?|any|anyone|friends?|family|your|someone|anywhere|others?)\b|"
    r" and (?:get|earn|save|receive|we)\b)",
    r"(?<!pour )\b(?:envoy(?:er|ez|e)|vir(?:er|ez|e)|transf[e\u00e9]r(?:er|ez|e)|pr[e\u00eat]t(?:er|ez|e)|vers(?:er|ez|e))\b" + rf"{_S}{{0,30}}?{_SUM}{_S}{{0,50}}?" +
    r"\b(?:en|par|avec) (?:des? |une? )?(?:cartes?[- ]cadeaux?|cartes (?:apple|steam|google play|amazon|itunes)|bitcoins?|crypto\w*|usdt)\b(?! et (?:recevez|obtenez))")


# A present for the children or a prize for the raffle. A scammer wants more, wants it himself or for a sad story, and needs the codes.
_FOR_WHOM = (r"(?:kids?|children|boys|girls|twins|sisters?|brothers?|mom|mum|dad|parents|grand\w{2,9}|cousins?|nieces?|nephews?|teachers?|coach\w{0,3}|winners?|raffle|draw|prize)\b")
_A_PRESENT = _any(rf"\$ ?\d{{1,2}}(?![\d,.]\d) in gift ?cards? (?:to|for) (?:the |your |our )(?:\w{{1,12}} )?{_FOR_WHOM}",
                  r"\$ ?\d{1,2}(?![\d,.]\d) in gift ?cards? for \w{2,15}['\u2019]s birthday\b",
                  r"(?<![\d,.])\d{1,2} ?\$ en cartes?[- ]cadeaux? (?:[\u00e0a] (?:ta|ton|tes|votre|vos)|aux|pour (?:les|le|la|ta|ton|tes|votre|vos)) (?:s(?:\u0153|oe)urs?|fr[\u00e8e]res?|enfants|parents|grands-parents|cousine?s?|ni[\u00e8e]ces?|neveux?|profs?|enseignante?s?|tirage|tombola)\b")
_NO_PRESENT = _any(r"\b(?:back|re-?imburs\w*|rembours\w*|scratch\w*|gratte\w*|codes?|pictures?|photos?|meeting|r[\u00e9e]union|travel\w*|voyage|hospital|h[\u00f4o]pital|orphan\w*|orphelin\w*|sick|malades?|patients?|cancer|veterans?|"
                   r"secret|surprise|can(?:'t|not) (?:talk|call)|asap|urgent\w*|now|today|aujourd'hui|immediately|vite)\b")


def _in_cards(text: str) -> Finding | None:
    if not _asked_of_you(_IN_CARDS, text) or _A_PRESENT.search(text) and not _NO_PRESENT.search(text):
        return None
    return Finding(
        WARN, "Wants money in gift cards or crypto",
        "It asks you to send a sum in gift cards or crypto. Nobody can trace that money or get it back, and that is why scammers want it. "
        "If it seems to come from somebody you know, call them on the number you already have. If it threatens you, don't pay and don't answer.",
        weight=30, category="content")


# ---- a voicemail that wants your password ------------------------------------------------------------

_NEW_MESSAGE = _any(
    r"\b(?:new|missed|unheard|unread|waiting|received|have|got|audio|incoming)\b[^.!?]{0,40}\b(?:voice ?mails?|voice (?:messages?|notes?)|audio (?:messages?|files?)|(?:e-?)?fax(?:es)?|scanned (?:documents?|files?))\b",
    r"\b(?:voice ?mails?|voice (?:messages?|notes?)|audio (?:messages?|files?)|(?:e-?)?fax(?:es)?|scanned (?:documents?|files?))\b[^.!?]{0,40}\b(?:left|received|waiting|unheard|for you|is ready|arrived|delivered)\b",
    r"\b(?:nouve(?:au|lle)|re[c\u00e7]u\w*|laiss[e\u00e9]e?|manqu[e\u00e9]e?)\b[^.!?]{0,60}\b(?:messages? (?:vocal|vocaux|audio)|bo[i\u00ee]te vocale|messagerie vocale|t[e\u00e9]l[e\u00e9]cop\w+|fax)(?!\w)",
    r"\b(?:messages? (?:vocal|vocaux|audio)|t[e\u00e9]l[e\u00e9]copies?|fax)\b[^.!?]{0,40}\b(?:re[c\u00e7]u\w*|en attente|laiss[e\u00e9]e?|non [e\u00e9]cout[e\u00e9]e?)(?!\w)")
_MAIL_LOGIN = _any(
    r"\b(?:confirm|verify|validate|enter|re-?enter|provide|use|with|using)\b[^.!?]{0,25}\b(?:e-?mail|webmail|mail ?box|office ?365|outlook)(?: (?:account|address))?(?:'s)? (?:and )?(?:log-?in|sign-?in|pass ?word|credentials)\b",
    r"\b(?:sign|log)(?:ging|ing)?[ -]?in\b[^.!?]{0,25}\be-?mail(?: address)? (?:and|&) (?:your |the )?pass ?word\b",
    r"\b(?:adresse )?(?:courriel|e-?mail|messagerie)\b[^.!?]{0,20}\bet (?:votre |ton |le )?mot de passe\b", r"\b(?:identifiants?|mot de passe) de (?:votre |ta )?(?:courriel|messagerie|bo[i\u00ee]te|e-?mail)\b")
_TO_HEAR_IT = _any(r"\b(?:to|and|or|then) (?:play|listen|hear|view|open|read|see|download|access|retrieve|get)\b(?! (?:to )?(?:your )?(?:voice ?mail (?:from|on)|the (?:phone )?app))",
                   r"\b(?:play|listen to|view|open|download|access) (?:the |your |this |it|voice|fax|message|audio|document)", r"\b(?:[e\u00e9]coute[rz]|consulte[rz]|ouvre[rz]|ouvrir|voir|t[e\u00e9]l[e\u00e9]charge[rz]|lire)\b")
# How to set up the phones at a new job.
_SET_UP = _any(r"\b(?:extension|set ?up|dial|choose a pin|new phone (?:system|number)|training|handbook)\b")


def _voicemail(text: str) -> Finding | None:
    if not _both(_NEW_MESSAGE, _MAIL_LOGIN, text, 300) or not _TO_HEAR_IT.search(text) or _SET_UP.search(text) or not _asked_of_you(_MAIL_LOGIN, text):
        return None
    return Finding(
        WARN, "Wants your email password to show you a message",
        "It says a voicemail or a fax is waiting, and that you need your email login to open it. That page keeps your password. "
        "Real voicemail and fax services attach the message or have a login of their own. Listen to your voicemail the way you always do.",
        weight=30, category="content")


# ---- a virus that a stranger found ---------------------------------------------------------------------

_BUG = r"(?:virus(?:es)?|spyware|malware|trojans?|ransomware|infected|infection|logiciels? (?:espions?|malveillants?)|infect[e\u00e9]e?s?)"
_YOUR_MACHINE = (r"(?:(?:your|ur) (?:\w+ ){0,2}?(?:computer|pc|laptop|device|i?phone|i ?pad|mac(?:book)?|tablet|android|windows|system|ip address)|"
                 r"votre (?:\w+ ){0,1}?(?:ordinateur|appareil|t[e\u00e9]l[e\u00e9]phone|cellulaire|tablette|syst[e\u00e8]me|pc|adresse ip))")
_HAS_A_BUG = _any(rf"\b{_YOUR_MACHINE}\b[^.!?]{{0,60}}\b{_BUG}(?!\w)", rf"\b{_BUG}\b[^.!?]{{0,40}}\b(?:found|detected|d[e\u00e9]tect[e\u00e9]e?s?|trouv[e\u00e9]e?s?)\b[^.!?]{{0,20}}\b{_YOUR_MACHINE}\b")
_CLEAN_IT = _any(r"\b(?:download|install|run|start|launch|get) (?:\S{1,15} ){0,4}?(?:cleaner|cleaning tool|clean-?up|scan|removal tool|antivirus|protection|fix|tool)\b",
                 r"\b(?:scan|clean|remove|delete|fix) (?:it|them|the (?:virus(?:es)?|threats?|malware)|your \w+) (?:now|here|today|immediately)\b",
                 r"\b(?:installe[rz]|t[e\u00e9]l[e\u00e9]charge[rz]|lance[rz]|supprime[rz]|nettoye[rz]) (?:\S{1,15} ){0,4}?(?:outil|nettoyage|analyse|antivirus|virus|appareil|logiciel)\b")
_AT_WORK = _any(r"\b(?:school|work|office|staff|campus|company|student|asset|help ?desk|service ?desk|ticket|bring (?:it|your)|[e\u00e9]cole|bureau|travail|apportez)\b")


def _virus(text: str) -> Finding | None:
    if not _both(_HAS_A_BUG, _CLEAN_IT, text, 300) or _AT_WORK.search(text) or _by_name(text) or _only_own_links(text) and _A_LINK.search(text):
        return None
    return Finding(
        WARN, "Says your device has a virus",
        "It says there is a virus on your computer or phone and gives you something to clean it with. Nobody can see that from an email. "
        "What it offers is often the virus. Don't install it. Use the protection you already have.", weight=30, category="content")


# ---- a job that costs money ------------------------------------------------------------------------------

_YOUR_NUMBER = _any(r"\b(?:social (?:insurance|security) (?:number|card)|s\.?i\.?n\.?|ssn|passport|photo id|driver'?s licen[cs]e|num[e\u00e9]ro d['\u2019]assurance sociale|nas|pi[e\u00e8]ce d['\u2019]identit[e\u00e9])\b")
_PAY_FOR_THE_JOB = _any(
    rf"\b(?:submit|pay|send|provide|transfer|make|need|requires?)\b{_S}{{0,120}}?{_SUM}{_S}{{0,30}}\b(?:screening|background(?: check)?|verification|onboarding|training|processing|registration|equipment|activation|security) (?:fee|deposit|payment|charge)\b",
    rf"\b(?:screening|background(?: check)?|verification|onboarding|training|processing|registration|equipment|activation|security) (?:fee|deposit|payment|charge) of {_SUM}",
    rf"\b(?:verse[rz]|paye[rz]|envoye[rz])\b{_S}{{0,60}}?{_SUM}{_S}{{0,40}}\b(?:frais|d[e\u00e9]p[o\u00f4]t) (?:de |d['\u2019])(?:v[e\u00e9]rification|dossier|formation|inscription|[e\u00e9]quipement)\b")
_FOR_WORK = _any(r"\b(?:hiring manager|your start date|pre-?employment|employment|(?:remote|new) (?:job|position|role|\w+ role)|the position|recruit\w+|onboarding|votre (?:embauche|poste|emploi)|date d['\u2019]entr[e\u00e9]e)\b")
_THEY_PAY = _any(r"\b(?:we (?:cover|pay|reimburse)|(?:is|are|will be) (?:reimbursed|covered)|pay you back|rembours[e\u00e9]s? (?:par|avec))\b")


def _job_fee(text: str) -> Finding | None:
    if not _asked_of_you(_PAY_FOR_THE_JOB, text) or not _YOUR_NUMBER.search(text) or not _FOR_WORK.search(text) or _THEY_PAY.search(text):
        return None
    return Finding(
        WARN, "A job that costs money first",
        "It wants a payment and your ID before you can start a job. Employers pay for their own checks. Look up the company yourself, "
        "call it, and don't send your ID or any money.", weight=30, category="content")


def email_tricks(text: str, by_email: bool = True, sure: bool = True, known: bool = False) -> Finding | None:
    """The one that says most, or None. `text` is the message in one line. A text message is short and
    names few things, so there only the stories count that nobody else tells. `sure` is False for a
    picture that may show either: banks do write "call this number" in a text. `known` says that the
    number to call is a known company's own, and a scammer needs you to call his."""
    text = _FILED_UNDER.sub(" ", text)
    rules = (_held_money, _not_yours, _in_cards, _pass_on)
    if by_email:
        rules += (_hacked, _shared_file, _address_won, _cheque, _wallet, _job_fee, _account, _cloud, _mailbox, _virus, _voicemail)
        if not known:
            rules += (_bill, _sold, _trouble_line) if sure else (_bill, _sold)
    return max((f for rule in rules if (f := rule(text))), key=lambda f: f.weight, default=None)

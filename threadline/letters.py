"""Scam emails that are just a letter: no link, no attachment, only a request.

Someone needs gift cards for a client, has a new bank account for their salary,
has a video of you, or pays far too well for easy work. The sender checks and
the link checks have little to go on there, so these read for the whole story:
what is asked, and the reason you can't check it another way.

News, newsletters and real colleagues use the same words. So one word is never
enough, long mailings don't count, and a request real colleagues make is left
alone when the email is proven to come from your own company.
"""

from __future__ import annotations

from .auth import FREEMAIL
from .disguise import reveal
from .models import BAD, WARN, Finding
from .parser import ParsedEmail
from .stories import _CHAT_APP, _any, _flat, _parts
from .urlscan import _registered_domain

_LETTER = 2500        # characters: a longer email is a newsletter or a report
_LONG_LETTER = 8000   # threats go on for longer
_NOTE = 700           # "Are you at your desk?" is only ever a few lines

_MAILING = _any(r"\bunsubscribe\b", r"\bview (?:this|it) in (?:your |a )?browser\b",
                r"\b(?:manage|update) (?:your )?(?:e-?mail )?preferences\b", r"\bopt[- ]?out\b")

# --- a threat to share a video ----------------------------------------------

_COIN_ADDRESS = r"\b(?:bc1[a-z0-9]{25,60}|[13][1-9a-km-z]{25,34}|0x[a-f0-9]{40})\b"
_COIN = _any(r"\b(?:bitcoins?|btc|litecoin|monero|usdt|ethereum|crypto(?:currency)?)\b", _COIN_ADDRESS)
_I_HAVE_YOU = _any(
    r"\b(?:i|we)(?:'ve| have| had| also|'m| am| was| were)?(?: \w+){0,3} (?:hacked|infected|cracked|installed|planted|"
    r"uploaded|recorded|filmed|captured|monitor\w*|watch\w*|copied|downloaded|collected)\b[^.!?]{0,80}\byour?\b",
    r"\b(?:i|we)(?:'ve| have)?(?: \w+){0,2} (?:access|control)\b[^.!?]{0,40}\byour?\b", r"\bi know your? (?:\w+ )?password\b",
    r"\byour (?:device|computer|phone|system|account|operating system)\b[^.!?]{0,40}\b(?:hacked|infected|under my control)\b")
_TELL_ALL = _any(
    r"\b(?:send|sent|share|post|publish|release|forward|distribute|leak|upload|expose|goes|go|spread|reach|see|receive|get)\b"
    r"[^.!?]{0,80}\b(?:contacts?|contact list|friends|family|relatives|colleagues|co-?workers|everyone|followers|"
    r"social (?:media|networks?)|the internet)\b",
    r"\b(?:contacts?|friends|family|relatives|colleagues|co-?workers|everyone)\b[^.!?]{0,60}\b(?:will|would|gets?|to) "
    r"(?:see|receive|get|watch|know)\b")
_PAY_ME = _any(
    r"\b(?:send|pay|transfer|deposit)\b[^.!?]{0,80}(?:[$£€] ?\d|\b\d[\d.,]* ?(?:usd|eur|gbp|cad|dollars|euros|btc|bitcoins?)\b)",
    r"\b(?:send|pay|transfer|deposit)\b[^.!?]{0,60}\b(?:bitcoins?|btc|crypto\w*)\b", _COIN_ADDRESS)
# People who warn about these emails quote them.
_WARNS_YOU = _any(r"\b(?:sextortion|phishing|scammers?|scam (?:e-?mails?|alert)|these scams?|this scam)\b")

# --- somebody who can't be called --------------------------------------------

_BUSY = _any(
    r"\b(?:in|into|at|entering|going into|heading into) (?:a |an |another |back[- ]to[- ]back |several |some )?(?:\w+ )?"
    r"(?:meetings?|conference(?: call)?|seminar)\b",
    r"\b(?:can(?:'t|not| not)|unable to|not able to|won't be able to) (?:talk|call|speak|(?:take|receive|answer|pick up)"
    r"(?: \w+)?(?: \w+)? calls?)\b", r"\bno (?:phone )?calls\b", r"\bdiscree?t\w*\b", r"\bconfidential\w*\b",
    r"\b(?:just|only|simply)\b[^.!?]{0,15}\b(?:reply|respond|write|e-?mail)\b[^.!?]{0,20}\b(?:e-?mail|here|back)\b",
    r"\b(?:send|give|drop|share|provide|what(?:'s| is)|forward)\b[^.!?]{0,25}\byour (?:\w+ )?(?:cell|mobile|phone|whats ?app)\b")

_CARDS = (r"(?:(?:e-?)?gift ?cards?|gift (?:vouchers?|certificates?)|(?:itunes|google play|steam|razer(?: gold)?|vanilla) "
          r"(?:gift )?cards?)")
_GET_CARDS = _any(
    rf"\b(?:can|could|would|will) (?:you|u)\b[^!?]{{0,160}}\b{_CARDS}\b",
    rf"\b(?:i(?:'d| would| do| also| still| urgently)? (?:need|want|like)|i(?:'m| am) (?:looking|trying|planning|hoping)|"
    rf"help me|need you|want you|like you)\b[^!?]{{0,160}}\b{_CARDS}\b")
_CARD_SIGNS = (
    # who they are said to be for
    _any(r"\b(?:clients?|customers?|staffs?|employees?|team|colleagues?|volunteers?|partners?|friend'?s|niece|nephew|"
         r"daughter|cancer|surprise)\b"),
    _any(r"\b(?:reimburse\w*|re-?fund you|pay(?:ing)? you back|pay back|repay|settle you|back to you)\b"),
    _any(r"\bscratch\w*\b", r"\b(?:pictures?|photos?|images?|snap\w*|copy|copies)\b[^.!?]{0,40}\b(?:cards?|codes?|back)\b",
         r"\b(?:send|e-?mail|text|read|forward|give)\b[^.!?]{0,40}\b(?:codes?|pins?|card numbers?)\b",
         r"\bback of (?:the |each |every )?cards?\b"),
    _any(r"\b(?:between us|keep (?:it|this) (?:quiet|secret|a secret|a surprise|private)|don't (?:tell|mention)|travel\w*|"
         r"out of town|hospital)\b"),
    _any(r"[$£€] ?\d{2,3}\b[^.!?]{0,20}\b(?:each|apiece|denominations?|face value)\b", r"\bdenominations?\b",
         r"\b\d{1,2} (?:pieces|pcs)\b"),
    _any(r"\b(?:asap|urgent\w*|right (?:now|away)|as soon as (?:possible|you can)|immediately|how soon)\b"),
)

_AROUND = _any(r"\bare you (?:available|free|busy|at your desk|in the office|at the office|at work|around|on campus)\b",
               r"\b(?:if|when|once) you(?:'re| are) (?:available|free|at your desk|less busy|not busy)\b",
               r"\b(?:have|got|spare)(?: me)? a (?:moment|minute|second|sec)\b",
               r"\bavailable (?:at the moment|right now|now|today)\b")
_TASK = _any(r"\b(?:quick|small|little|urgent|personal|important) (?:tasks?|favou?r|errands?|request|assignment)\b",
             r"\b(?:tasks?|favou?r|errands?|assignment|requests?|something)\b[^.!?]{0,25}\b(?:for me|for you|from you|done|handled?|complete)\b",
             r"\b(?:handle|complete|run|carry out|help me with|assist me with|do) (?:a|an|some|this|me a|one)\b[^.!?]{0,20}"
             r"\b(?:tasks?|errands?|favou?r|request|assignment|transfer|payment)\b",
             r"\b(?:process|make|send|set up|initiate)\b[^.!?]{0,30}\b(?:wire|bank transfer|transfer|payment)\b",
             r"\bneed (?:a|your) (?:\w+ )?(?:favou?r|help|assistance)\b")
# A friend says when. "Now" and "today" are the hurry in the scam.
_WHEN = _any(r"\b(?:mon|tues|wednes|thurs|fri|satur|sun)day\b", r"\b(?:weekend|tonight|tomorrow|next week)\b",
             r"\b\d{1,2}(?::\d\d)? ?(?:am|pm)\b", r"\b\d{1,2}:\d\d\b")

_WAGE = r"(?:direct ?deposits?|payroll|pay ?checks?|salary|wages|pay ?slips?)"
_MY_WAGE = _any(
    rf"\b(?:chang\w+|updat\w+|switch\w*|modify\w*|edit|amend|replace|redirect)\b[^.!?]{{0,60}}\bmy\b[^.!?]{{0,40}}\b{_WAGE}\b",
    rf"\bmy\b[^.!?]{{0,30}}\b{_WAGE}\b[^.!?]{{0,60}}\b(?:chang\w+|updat\w+|switch\w*|modif\w+|new (?:bank|account))\b",
    rf"\b(?:changed|switched|opened|got|have)\b[^.!?]{{0,25}}\b(?:banks?|bank accounts?|new (?:bank )?account)\b.{{0,160}}\bmy\b"
    rf".{{0,40}}\b{_WAGE}\b", rf"\b{_WAGE}\b.{{0,120}}\b(?:to|into|with) my new\b[^.!?]{{0,20}}\b(?:account|bank)\b")

# --- easy money ----------------------------------------------------------------

_WORK = _any(r"\b(?:jobs?|positions?|vacanc\w+|hiring|recruit\w*|employment|part[- ]?time|personal assistant|remote(?:ly)?|"
             r"work(?:ing)? from home|opening|mystery shopp\w+|secret shopp\w+|tasks?)\b")
_PER_DAY = _any(r"(?:[$£€] ?\d[\d,.]*|\b\d[\d,.]* ?(?:usd|cad|gbp|eur|dollars|pounds|euros)\b).{0,30}"
                r"(?:/ ?(?:day|week|wk)|\b(?:(?:a|per|every|each) (?:day|week|task)|daily|weekly)\b)",
                r"\b(?:daily|weekly)\b.{0,30}\b(?:salary|wages?|income|pay\w*|earn\w*|stipend)\b.{0,30}\d",
                r"\b(?:earn|make|get|paid)\b.{0,30}\d[\d,.]*.{0,25}\b(?:daily|weekly|(?:a|per|every|each) (?:day|week))\b")
_CHEQUE = _any(r"\b(?:checks?|cheques?|money orders?|bank drafts?)\b[^.!?]{0,120}\b(?:mail\w*|sen[dt]|issu\w+|deposit\w*|cash\w*|"
               r"receive|print)\b",
               r"\b(?:mail\w*|sen[dt]|issu\w+|deposit\w*|cash|receive|print)\b[^.!?]{0,60}\b(?:checks?|cheques?|money orders?)\b")
_SUPPLIES = _any(r"\b(?:equipment|suppl(?:y|ies)|software|home[- ]office|laptop|materials|stationery|vendor)\b")
_OTHER_ADDRESS = _any(r"\b(?:alternat\w+|personal|private|non[- ]?(?:school|edu\w*|university|college|work)) e-?mail\b")
_PROFIT = _any(r"\b(?:profits?|returns?|roi|earn\w*|made|withdr\w+)\b[^.!?]{0,60}(?:[$£€] ?\d|\d ?%)",
               r"(?:[$£€] ?\d[\d,.]*|\d ?%)[^.!?]{0,60}\b(?:profits?|returns?|roi|in (?:just )?(?:a|one|\d+) (?:days?|weeks?))\b")
_TRADER = _any(r"\b(?:invest\w*|trad(?:e|ing|er|ers)|forex|crypto\w*|bitcoin)\b")
_TRUST_ME = _any(r"\b(?:guarante\w+|account manager|expert|mentor|broker|no risk|risk[- ]free)\b")
_LOAN = _any(r"\bloans?\b[^.!?]{0,120}\b(?:\d(?:\.\d+)? ?%|interest rate|no credit check|without collateral|no collateral)",
             r"(?:\d ?%|\binterest rate|\bno credit check)\b[^.!?]{0,120}\bloans?\b")
_LOAN_FORM = _any(r"\b(?:amount needed|loan amount|amount required|loan duration|duration|monthly income)\b")

# --- deals with a stranger ------------------------------------------------------

_CARRIER = _any(r"\b(?:movers?|moving company|shippers?|ship(?:ping|ment) (?:agent|company|fee|cost)|pick-?up agent|hauler|"
                r"courier|delivery (?:company|fee|cost)|shipping)\b")
_LEFT_OVER = _any(r"\b(?:send|forward|transfer|wire|give|remit|pay|refund|zelle|e-?transfer)\b[^.!?]{0,60}\b(?:balance|rest|"
                  r"remaining|remainder|excess|extra|overage|difference|left ?over)\b",
                  r"\b(?:balance|rest|remaining|remainder|excess|extra|overage|difference)\b[^.!?]{0,60}\b(?:to|for) (?:the|my) "
                  r"(?:movers?|shippers?|agent|courier|driver)\b")
_HOME = _any(r"\b(?:apartment|house|condo|flat|studio|basement|bedrooms?|property|rental|rent|lease|tenant)\b")
_DEPOSIT = _any(r"\bdeposit\b", r"\bfirst (?:and last )?month'?s?\b", r"\brent in advance\b")
_AWAY = _any(r"\b(?:out of (?:the )?(?:town|state|country|province|city)|abroad|overseas|relocated|been transferred|"
             r"mission(?:ary)?|(?:moved|transferred|posted) to|not (?:in|around))\b")
_KEYS = _any(r"\bkeys?\b[^.!?]{0,80}\b(?:mail\w*|courier\w*|ship\w*|fed ?ex|dhl|ups|post\w*|deliver\w*|sen[dt])\b",
             r"\b(?:mail\w*|courier\w*|ship\w*|fed ?ex|dhl|ups|post|deliver\w*|sen[dt])\b[^.!?]{0,60}\bkeys?\b")
_PIANO = _any(r"\b(?:piano|yamaha|steinway|violin|instrument)\b")
_FREE = _any(r"\b(?:giv(?:e|ing)|gift(?:ing)?|donat\w+)\b[^.!?]{0,80}\b(?:away|out|to (?:a|any|someone|anyone)|free)\b",
             r"\b(?:for free|free of charge|at no cost|free to (?:a|any))\b", r"\bnew home\b")
_FAMILY_GONE = _any(r"\blate (?:husband|wife|dad|father|mom|mum|mother|uncle|aunt|spouse|son)\b", r"\bpassed away\b",
                    r"\bdownsiz\w+\b")
_ROBBED = _any(r"\b(?:mugged|robbed|attacked|stolen|stole|lost (?:my|our))\b")
_LOST_THINGS = _any(r"\b(?:passport|wallet|bags?|luggage|credit cards?|phone|cash)\b")
_ON_A_TRIP = _any(r"\b(?:trip|vacation|holiday|travel\w*|hotel|flight|embassy|abroad)\b")
_LEND = _any(r"\b(?:lend|loan|borrow|western union|money ?gram|wire|transfer|pay you back|refund you|hotel bills?)\b")


def _own_company(email: ParsedEmail, sender: str) -> bool:
    """Proven to come from the domain your own address is at."""
    yours = _registered_domain(email.to_addr.rsplit("@", 1)[-1].lower())
    return bool(yours) and sender not in FREEMAIL and _registered_domain(sender) == yours and any(
        _registered_domain(d) == yours for d in email.proven_domains)


def _warn(title: str, detail: str, weight: int = 25) -> list[Finding]:
    return [Finding(WARN, title, detail, weight=weight, category="content")]


def _threat(text: str) -> list[Finding]:
    if not all(p.search(text) for p in (_COIN, _PAY_ME, _TELL_ALL, _I_HAVE_YOU)):
        return []
    if _WARNS_YOU.search(text):
        return _warn("Quotes a blackmail scam",
                     "It has the words of a well-known blackmail scam. If it is a warning about one, that explains it. "
                     "If it threatens you, don't pay.", weight=20)
    return [Finding(
        BAD, "Blackmail that wants crypto",
        "It says somebody hacked or filmed you and wants crypto to keep quiet. The same letter goes to huge numbers of "
        "people, and there is almost never a video. Don't pay or answer. If it shows a password you still use, change it.",
        weight=45, category="content")]


def _from_a_boss(email: ParsedEmail, text: str, sender: str) -> list[Finding]:
    """Someone you know, they say, who needs a favour."""
    if _GET_CARDS.search(text) and sum(bool(p.search(text)) for p in (*_CARD_SIGNS, _BUSY)) >= 2:
        return _warn("Asks you to buy gift cards",
                     "Scammers write as a boss, a colleague or a friend who needs gift cards and will pay you back. Call "
                     "the person on a number you already have before you buy anything.", weight=30)
    if _MY_WAGE.search(text):
        return _warn("Asks to change where a salary goes",
                     "Scammers write this as an employee, to get the next salary. Talk to the person before anybody "
                     "changes the account.")
    if len(text) <= _NOTE and _AROUND.search(text) and _TASK.search(text) and _BUSY.search(text) and not _WHEN.search(text):
        return _warn("Vague favour from someone you can't call",
                     "It asks if you're free for a task and gives a reason not to call. Scammers who write as a boss start "
                     "like this, and gift cards or a transfer come next. Check with the person another way.", weight=20)
    return []


def _easy_money(text: str) -> list[Finding]:
    job = _WORK.search(text)
    if job and _PER_DAY.search(text) and _CHAT_APP.search(text):
        return _warn("Easy job on a chat app",
                     "It offers quick daily or weekly pay and wants to move to a chat app. Jobs like this end with you "
                     "paying in, or passing on stolen money.")
    if job and _CHEQUE.search(text) and _SUPPLIES.search(text):
        return _warn("Job that sends you a check first",
                     "It wants you to deposit a check and buy equipment with it. The check bounces days later and the "
                     "money you spent is yours.")
    if job and _PER_DAY.search(text) and _OTHER_ADDRESS.search(text):
        return _warn("Job offer that wants your other email address",
                     "Fake assistant jobs ask for a private address so your school or company can't see the rest. Check "
                     "the job with the person or office it names.")
    if _TRADER.search(text) and _PROFIT.search(text) and _TRUST_ME.search(text) and _CHAT_APP.search(text):
        return _warn("Investment tip on a chat app",
                     "It promises profits and wants you to write to somebody on a chat app. The profits are only shown on "
                     "a screen, and the money you put in is gone.")
    if _LOAN.search(text) and _LOAN_FORM.search(text):
        return _warn("Loan offer from a stranger",
                     "It offers a cheap loan and asks for your details in a reply. Next come fees to pay before a loan "
                     "that never arrives.")
    return []


def _deal(text: str) -> list[Finding]:
    if _CHEQUE.search(text) and _CARRIER.search(text) and _LEFT_OVER.search(text):
        return _warn("Pays too much and wants the rest passed on",
                     "It pays by check and wants you to send part of the money on. The check bounces days later and what "
                     "you sent is gone.")
    if _HOME.search(text) and _DEPOSIT.search(text) and _AWAY.search(text) and _KEYS.search(text):
        return _warn("Rental you can't visit",
                     "The owner is away and sends the keys once you pay. Fake rentals work like this. Don't pay for a "
                     "home before you or someone you trust has been inside with the owner.")
    if _PIANO.search(text) and _FREE.search(text) and _CARRIER.search(text) and _FAMILY_GONE.search(text):
        return _warn("Free piano, but you pay the movers",
                     "This story is sent to schools and churches everywhere. There is no piano, only a delivery fee.")
    if _ROBBED.search(text) and _LOST_THINGS.search(text) and _ON_A_TRIP.search(text) and _LEND.search(text):
        return _warn("Someone stuck who needs money",
                     "It says somebody you know was robbed on a trip. Scammers send this from accounts they broke into. "
                     "Call the person on a number you already have.")
    return []


def letter_findings(email: ParsedEmail) -> list[Finding]:
    """At most one warning."""
    for _, text, sender in _parts(email):
        if len(text) > _LONG_LETTER:
            continue
        text = _flat(reveal(text)[0])
        if found := _threat(text):
            return found
        if len(text) > _LETTER or _MAILING.search(text):
            continue
        found = _easy_money(text) or _deal(text)
        if not found and not _own_company(email, sender):
            found = _from_a_boss(email, text, sender)
        if found:
            return found
    return []

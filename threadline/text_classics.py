"""The oldest scams, in texts with little else to go on: blackmail, a child held for ransom, a
grandson in jail, a car warranty, a loan or a prize with a fee first.

Families, schools, garages and lenders write about the same things. So each check needs what only
the scammer says, or two of his signs together. A name in front is easy to type, so it excuses a
text only where an honest one couldn't be told apart otherwise. Read last, so there is one warning
at most."""

from __future__ import annotations

import re
from collections.abc import Iterable
from itertools import islice

from .models import WARN, Finding
from .stories import _KNOWN_NAME, _MONEY_SUM, _PRIZE_STORY, _any, at_a_start
from .text_calls import _CALL_IT, _CALL_ME, _CAR, _KEEP_QUIET, _KIN_WRITES, _PHONE_BROKE, _SECRET
from .text_tricks import _A_STORY, _FROM_ME, _HIDDEN_MONEY, _LAUGHS, _NO_STORY, _large
from .whose_number import _FREE_CALL, _FREE_MAILBOX, _PHONE, a_strange_number, who_signs

# Within one sentence. The point in "$950.00" ends none.
_IN = r"(?:[^.!?]|\.(?=\d))"
_PAY = r"(?:pay|send|transfer|e-?transfer|wire|deposit|give|zelle|settle)"
_SUM = rf"(?:{_MONEY_SUM}|\b\d[\d,.]{{0,12}} ?(?:dollar|euro|bucks|quid|grand)\b)"
# Friends sort out twenty dollars by themselves.
_A_RANSOM = _any(r"[$\u00a3\u20ac] ?\d{3,}|[$\u00a3\u20ac] ?\d{1,3}[, ]\d{3}", r"\b\d{3,6} ?(?:dollars?|bucks|usd|cad|euros?|pounds|quid|\$|\u20ac)(?!\w)", r"\b\d{1,3} ?(?:grand|k|thousand)\b",
                 r"\b(?:bitcoins?|btc|eth|usdt|crypto|gift ?cards?)\b")
_DEMAND = _any(rf"\b{_PAY}\b{_IN}{{0,30}}{_SUM}", rf"\b{_PAY}\b{_IN}{{0,20}}\b(?:bitcoins?|btc|crypto|usdt|gift ?cards?)\b",
               rf"{_SUM}(?: \w+){{0,4}}? (?:or|otherwise|and)\b", rf"\b(?:price|amount)\b{_IN}{{0,12}}{_SUM}", rf"(?:^|[.!?] ){_SUM}")


# "Somebody texted me 'pay $800 or ...'. It's a scam, right?" Not "you sent me".
_WAS_SENT_ONE = _any(r"(?<!\byou )\b(?:texted|sent|wrote|messaged)(?: me| us)?(?: (?:a|this) (?:text|message))?(?: saying)?\W{0,3}[\"\u201c]", r"\b(?:text|message|one)s?\b[^.!?]{0,25} (?:that|which) says?\b",
                     r"\b(?:it|this|that)(?:'?s| is) (?:just )?a (?:scam|hoax),? right\b", r"\bis (?:it|this|that) (?:a )?(?:scam|real|legit)\b[^.!]{0,12}\?")


def _in_a_film(text: str) -> bool:
    """Whether it is about a film or a book. "This is no movie" is about neither."""
    return not _FROM_ME.search(text) and any(not _NO_STORY.search(text, max(0, told.start() - 80), told.start()) for told in islice(_A_STORY.finditer(text), 10))


# --- "Pay me $500 or I send the video to your wife." --------------------------------------------
_PICTURES = r"(?:videos?|photos?|pictures?|pics?|nudes?|clips?|recordings?|screen ?shots?|images?|footage|films?|chats?|messages)"
_WHO_SEES = _any(r"\byour (?:\w+ )?(?:wife|husband|partner|spouse|girlfriend|boyfriend|family|friends?|parents?|mother|father|mom|mum|dad|brother|sister|boss|employer|co-?workers?|colleagues?|contacts?|followers|kids|children|"
                 r"school|classmates|neighbou?rs?)\b", r"\b(?:everyone|everybody|every one|online|on(?:to)? the (?:internet|web)|facebook|instagram|tik ?tok)\b", r"\bpublish\b", r"\b(?:post|leak|expose|upload) (?:all |every )?(?:of )?your\b")
_OR_ELSE = _any(r"\bor (?:else|i|we|they|it|all|everyone|everybody|your|the|this|these)\b", r"\bif (?:i|we) (?:don'?t|do not) (?:get|receive|see|have|hear)\b", r"\bafter that,? (?:i|we)\b", r"\botherwise\b", r"\bunless\b", r"\bstops (?:it|this|them|me|us)\b", r"\bif (?:not|you (?:don'?t|do not|won'?t|refuse|ignore))\b")
_ARE_SHOWN = _any(r"\b(?:send|sends|sent|post|posts|share|publish|leak|release|show|upload|forward|gets?|sees?|go|goes|receives?|tell|knows?|put)\b")
_I_SHOW = _any(rf"\b(?:or|otherwise),? (?:i|we)(?:'ll| will|'m going to| am going to| are going to)? (?:send|post|share|publish|leak|release|show|upload|forward)\b{_IN}{{0,30}}\b{_PICTURES}\b",
               r"\bor (?:i|we)(?:'ll| will)? (?:post|share|publish|leak|show) (?:them|it|those|these|everything|all)\b", r"\bor (?:i|we)(?:'ll| will)? (?:tell|show) (?:your|everyone|everybody)\b",
               rf"\b(?:after that|or),? (?:i|we)(?:'ll| will)? (?:post|share|publish|leak|show|put) (?:all )?your (?:\w+ )?{_PICTURES}\b",
               # "Or your parents get the bill" is a bill.
               rf"(?:\b(?:or|otherwise),?|\bif you (?:ignore|block|don'?t (?:pay|answer|reply))\b{_IN}{{0,30}}?) (?:everyone|everybody|(?:all )?your (?:\w+ )?[a-z-]{{3,12}})(?: will)? (?:sees?|gets?|receives?|knows?)\b(?! (?:the|a|an|another|this) (?:bill|invoice|reminder|letter|call|spot|place)\b)")
_HAS_THEM = _any(r"\b(?:hack\w*|got|have|full|total) (?:\w+ ){0,3}?(?:in ?to|access to)? ?your (?:phone|camera|webcam|computer|laptop|device|i ?cloud|account)\b", r"\bthrough your (?:web ?cam|camera)\b",
                 r"\b(?:recorded|filmed) your?\b", rf"\byour (?:\w+ (?:and )?)?(?:private|intimate|naked|nude|secret|explicit|dirty) (?:\w+ )?{_PICTURES}\b", r"\byour nudes\b", r"\bwhat you (?:did|do|were doing|watch\w*)\b",
                 rf"\b(?:i|we)(?:'ll| will)? (?:delete|erase|destroy) (?:the|your|all|every) (?:\w+ )?{_PICTURES}\b", rf"\b{_PICTURES} (?:that )?you sent (?:me|us|her|him)\b", r"\bkeep (?:it|this|them) (?:private|secret|quiet|between us)\b")
_WHAT = _any(rf"\b{_PICTURES}\b", r"\beverything\b", r"\bwhat you (?:did|do|were doing)\b", r"\brecorded (?:you|your)\b")


def _blackmails(text: str) -> bool:
    if not (_A_RANSOM.search(text) and _WHAT.search(text) and _OR_ELSE.search(text) and _ARE_SHOWN.search(text) and
            _WHO_SEES.search(text) and _DEMAND.search(text)) or _WAS_SENT_ONE.search(text):
        return False
    if _HIDDEN_MONEY.search(text) or _HAS_THEM.search(text):
        return True
    # "You owe me $100 or I show your brother the pictures, haha."
    return bool(_I_SHOW.search(text)) and (_large(text, 300) or not _LAUGHS.search(text))


# --- "We have your son." -------------------------------------------------------------------------
_PERSON = r"(?:son|daughter|child|kids?|children|wife|husband|mother|father|mom|mum|dad|brother|sister|grand(?:son|daughter|child|children|ma|pa|mother|father)|girlfriend|boyfriend|niece|nephew|parents|family|baby|boy|girl)"
_YOURS = rf"your (?:\w+ )?(?:{_PERSON}|dog|cat|puppy|pet)\b(?!['\u2019])"
_HELD = _any(rf"\b(?:i|we)(?:'ve| have| are| am|'re|'m)? (?:just )?(?:have|got|took|taken|hold|holding|kidnapped|grabbed)? ?{_YOURS}", rf"\b{_YOURS} (?:is|are) (?:\w+ )?(?:with (?:us|me)|in our hands)\b",
             rf"\b{_YOURS} (?:has|have|was|were|is|are) (?:been )?(?:kidnapped|abducted|taken)\b")
_HIM = r"(?:him|her|them|it)"
_IN_DANGER = _any(rf"\bnever see (?:{_HIM}|{_YOURS})\b", rf"\b(?:kill|hurt|harm|shoot) {_HIM}\b", r"\b(?:he|she|they) (?:dies?|will die|gets? hurt|is dead|are dead)\b",
                  r"\balive\b", r"\b(?:no|without) (?:the )?(?:cops|police)\b", r"\b(?:call|tell|contact|involve|go to|talk to) the (?:cops|police)\b", r"\btell (?:nobody|no one)\b", r"\b(?:kidnapped|abducted)\b",
                  rf"\blet {_HIM} go\b(?! (?:home|early|to|at|for|swim|play))", rf"\bwant {_HIM} back\b")
_BACK_ALIVE = _any(rf"\bif you (?:want|wish|hope)\b{_IN}{{0,30}}\b(?:your (?:\w+ )?{_PERSON}|him|her|them)\b{_IN}{{0,20}}\balive\b")
_NOTHING_HAPPENS = _any(rf"\bnothing (?:bad |else )?(?:will |is going to )?happens? to (?:you|(?:any(?:one|body) in )?your (?:\w+ )?{_PERSON})\b(?!['\u2019])",
                        rf"\bor (?:else )?something (?:bad |terrible )?(?:will |may |might |could |is going to )?happens? to (?:you|your (?:\w+ )?{_PERSON})\b(?!['\u2019])")
# An alarm company promises that too, by the month.
_SELLS_SAFETY = _any(r"\b(?:alarms?|insurance|insured?|coverage|monitoring|cameras?|detectors?|installation)\b")
_BY_THE_MONTH = _any(r"(?:\b(?:a|per|each|every) |/ ?)(?:month|mo|year)\b")


def _held_for_money(text: str) -> bool:
    if not (_A_RANSOM.search(text) and _DEMAND.search(text)) or _WAS_SENT_ONE.search(text) or _in_a_film(text):
        return False
    if _HELD.search(text) and _IN_DANGER.search(text) or _BACK_ALIVE.search(text):
        return True
    return bool(_NOTHING_HAPPENS.search(text)) and not (_SELLS_SAFETY.search(text) and _BY_THE_MONTH.search(text) and not _HIDDEN_MONEY.search(text))


# --- "Mom, they will lock me up unless I pay." ----------------------------------------------------
_ME_IN_JAIL = _any(r"\block(?:ing)? me up\b", r"\b(?:put|throw|keep|hold|send)(?:ing)? me (?:here|(?:in|to) (?:jail|prison|custody|a cell))\b", r"\b(?:police|cops|they)\b(?:'re)?(?: \w+){0,3} (?:holding|keeping|arrested|detained) me\b(?! (?:up|busy|late|waiting|posted|awake)\b)",
                   r"\bi(?:'m| am| was| got|'ve been| have been| stay| have to stay| will stay| go| will go) (?:\w+ )?(?:arrested|detained|(?:in|to) (?:jail|prison|custody))\b")
_TO_LET_ME_GO = _any(r"\b(?:police|cops|they)\b.{0,60}\bto let me (?:go|out)\b(?! (?:early|home|to|on|for|with)\b)")
_LAWYER = _any(r"\b(?:lawyer|attorney|solicitor|public defender|legal aid)\b")
_ANOTHER_PHONE = _any(r"\b(?:new|temporary|different|other|friend'?s|borrowed) (?:phone|number|cell|one)\b")


def _child_in_jail(text: str) -> bool:
    if not (_KIN_WRITES.search(text) and _A_RANSOM.search(text)):
        return False
    number = bool(_PHONE.search(text))
    if _ME_IN_JAIL.search(text) and (number or _LAWYER.search(text)):
        return True
    if _TO_LET_ME_GO.search(text) and number:
        return True
    return bool(_LAWYER.search(text) and _KEEP_QUIET.search(text)) and (number or bool(_PHONE_BROKE.search(text) or _ANOTHER_PHONE.search(text)))


# "New number because my phone is smashed." Not "the new number for the plumber".
_HI_MOM = (r"^\W{0,4}(?:(?:hi|hey|hello|hiya)\W{1,3})?(?:mu+m+y?|mo+m+y?|mam|mam+a|dad+y?|pap+a|pops?|nan|nana|gran(?:ny|dma|dpa|d)?|aunt(?:ie|y)?|uncle)\b(?!'s)")
_NEW_NUMBER = _any(_HI_MOM + r".{0,120}\b(?:new|temp\w*|different|another) (?:phone |mobile |cell )?(?:number|num|nr)\b(?! plate)(?! (?:for|of) (?!now\b|me\b|today\b|a (?:bit|while|few)\b))")
_PHONE_GONE = _any(_PHONE_BROKE.pattern, r"\b(?:phone|cell|mobile|screen)\b[^.!?]{0,25}\b(?:wet|drowned|fell|dropped|damaged|dead)\b")
_WANTS_IT_PAID = _any(rf"\b(?:pay\w*|transfer|send|cover|lend|e-?transfer)\b{_IN}{{0,40}}{_SUM}")


def _new_number_to_pay(text: str) -> bool:
    return bool(_PHONE_GONE.search(text) and _WANTS_IT_PAID.search(text) and _A_RANSOM.search(text)) and at_a_start(_NEW_NUMBER, text)


# --- "Your extended car warranty is about to expire." -------------------------------------------
_WARRANTY = _any(rf"\byour (?:(?:extended|original|factory|manufacturer'?s?|full|basic|current|new) )+{_CAR} (?:\w+ )?(?:warranty|service contract)\b")
_PLAIN_WARRANTY = _any(rf"\byour {_CAR} (?:\w+ )?(?:warranty|service contract)\b")
_RUNS_OUT = _any(r"\b(?:expir\w*|laps\w*|end(?:s|ed|ing)?|run(?:s|ning)? out|ran out|reach you|final|last|reactivat\w*|renew\w*)\b")


def _free_call(text: str) -> bool:
    """Whether it gives you a number where anybody could sit. A garage has a local one."""
    return any(_FREE_CALL.match(number[0]) for number in islice(_PHONE.finditer(text), 5))


def _warranty_call(text: str) -> bool:
    if not _RUNS_OUT.search(text) or not a_strange_number(text) or (signed := who_signs(text)) == "name":
        return False
    free_call = _free_call(text)
    return bool(_WARRANTY.search(text)) and (free_call or not signed) or free_call and bool(_PLAIN_WARRANTY.search(text))


# --- "Our members made 40% last month." ----------------------------------------------------------
_MARKETS = _any(r"\b(?:invest(?:ing|ments?)?|crypto\w*|bitcoins?|btc|forex|trading(?! (?:cards?|places)\b)|traders?|stocks?|investors? (?:circle|club|group|chat))\b")
_A_SHARE = r"(?:1[5-9]|[2-9]\d|[1-9]\d\d) ?(?:%|percent\b|per cent\b)(?! (?:off|of|more|less)\b)"
_SOON = r"\b(?:days?|weeks?|months?|daily|weekly|monthly)\b"
_GAINS = _any(rf"\b(?:made|make|earned?|earning|gained?|up|profits?|returns?|grew)\b{_IN}{{0,30}}?{_A_SHARE}{_IN}{{0,40}}{_SOON}", rf"{_SOON}{_IN}{{0,30}}\b(?:made|earned|gained|up)\b{_IN}{{0,20}}?{_A_SHARE}",
              rf"{_A_SHARE} (?:\w+ )?(?:profits?|returns?|gains?)\b{_IN}{{0,30}}{_SOON}", rf"{_SOON} (?:profits?|returns?|gains?)\b[^.!?]{{0,12}}{_A_SHARE}", rf"\bturn(?:ed|s|ing)? {_SUM} into {_SUM}", r"\b(?:doubled?|tripled?) (?:their|your|our) (?:money|investments?|deposits?|savings)\b",
              r"\b(?:\d{1,2} ?x|\d{1,2} times) (?:their|your|our) (?:money|investments?|deposits?)\b")
_JOIN_US = _any(r"\b(?:message|text|dm|write|contact|add|whats ?app|msg|call|ask)(?: to)? (?:me|us)\b", r"\bjoin\b")
_THEIR_CLUB = _any(r"\b(?:members?|group|club|students|clients|circle|community|followers|investors|traders)\b", r"\b(?:whats ?app|telegram|signal)\b")


def _sure_profit(text: str) -> bool:
    return bool(_MARKETS.search(text) and _GAINS.search(text) and _JOIN_US.search(text) and _THEIR_CLUB.search(text))


# --- "Your loan is approved. Pay the insurance fee." ---------------------------------------------
_LOAN = r"(?:loans?|line of credit|cash advance)"
_LOAN_READY = _any(rf"\b{_LOAN}\b{_IN}{{0,60}}\b(?:approved|ready|waiting|granted)\b", rf"\bapproved\b{_IN}{{0,30}}\b{_LOAN}\b")
_FOR_THE_LOAN = r"(?:insurance|processing|admin\w*|activation|guarantee|security|release|handling|verification|clearance|upfront|advance)"
_FEE_FIRST = _any(rf"{_SUM} (?:\w+ )?{_FOR_THE_LOAN} (?:fee|deposit|payment|charge|premium|cost)\b (?:is|must|has to|needs to)(?: be)? (?:required|needed|due|paid|sent)\b",
                  rf"\b(?:{_PAY}|need|require)\b{_IN}{{0,20}}{_SUM} (?:\w+ )?{_FOR_THE_LOAN} (?:(?:fee|deposit|payment|charge|premium|cost)\b|(?=(?:to|first|and|before|now|today)\b))",
                  rf"\b(?:{_PAY}|need|require)\b{_IN}{{0,20}}{_SUM} for (?:the |your )?{_FOR_THE_LOAN}\b", rf"\bfirst (?:month|payment|instal\w+)\b{_IN}{{0,20}}{_SUM}{_IN}{{0,30}}\b(?:in advance|up ?front|before)\b", rf"\b(?:{_PAY}|need|require)\b{_IN}{{0,20}}\b{_FOR_THE_LOAN} (?:fee|deposit|payment|charge|premium|cost)\b{_IN}{{0,12}}{_SUM}")
# A lender takes its fee off the loan, or you pay it at the desk.
_TO_A_STRANGER = _any(r"\b(?:e-?transfer|zelle|venmo|cash ?app|gift ?cards?|bitcoins?|btc|crypto|western union|moneygram)\b", _FREE_MAILBOX,
                      r"\bto (?:get|receive|release|unlock|have|access) (?:the|your|this) (?:\w+ )?(?:money|funds?|loan|cash|amount)\b", r"\bbefore (?:we|the|your|you|it)\b(?: \w+){0,3} (?:deposit|release|transfer|send|sent|money|funds?|pay|receive|get)\b")


def _fee_before_the_loan(text: str) -> bool:
    return bool(_LOAN_READY.search(text) and _FEE_FIRST.search(text) and (_TO_A_STRANGER.search(text) or a_strange_number(text)))


# --- "Officer Tremblay from Canada Revenue Agency." ----------------------------------------------
_TAX_OFFICE = (r"(?:canada revenue(?: agency)?|cra|irs|internal revenue(?: service)?|service canada|social security(?: administration)?|hmrc|revenu qu[e\u00e9]bec|(?:canada )?border services(?: agency)?|cbsa|ircc|"
               r"immigration(?: canada)?|federal tax(?:es)?|tax (?:office|department|agency))")
_RANK = r"(?:officer|agent|inspector|investigator|detective)"
_NAMED = (r" (?!(?:at|of|from|with|in|for|is|was|and|or|will|can|may|must|should|has|have|to|who|that|about|on|by|if|your|today|number|line|desk|appointment|visit|call(?:s|ed)?)\b)"
          r"[^\W\d_][\w'.-]{1,20}")
_ITS_OFFICER = _any(rf"\b{_RANK}(?:{_NAMED}){{1,2}}(?:,? badge\W{{1,3}}(?:no\.? ?|number )?\w{{2,10}})?\W{{1,3}}(?:(?:from|of|with|at|for|in) )?(?:the )?{_TAX_OFFICE}\b", rf"\b{_TAX_OFFICE} {_RANK}{_NAMED}")
_YOUR_CASE = _any(r"\b(?:case|files?|matter|badge|urgent\w*|attempt|collections?|warrant|return (?:my|this|our) call|immediate\w*)\b", r"\byour (?:\w+ )?(?:account|number|debt|taxes)\b")


def _officer_of_the_tax(text: str) -> bool:
    """The tax office writes letters. No officer of it texts you his number."""
    return bool(_ITS_OFFICER.search(text) and _YOUR_CASE.search(text)) and (
        a_strange_number(text) or bool(_CALL_ME.search(text) and _PHONE.search(text)))      # "call me about your file 514-..."


# --- "Ignore the last text, it was a scam. Your real agent is at ..." ----------------------------
_WAS_A_SCAM = _any(rf"\b(?:text|message|sms|call|e-?mail|code)\b{_IN}{{0,40}}\b(?:scam\w*|fraud\w*|fake|phishing|not from us)\b")
_THE_REAL = r"\b(?:real(?! estate)|actual|genuine|true|legitimate|official)\b(?: [\w&'-]+){0,4}?"
_REAL_AGENT = _any(rf"{_THE_REAL} (?:agents?|advis[eo]rs?|officers?|representatives?|specialists?|fraud (?:team|department|unit|desk)|security (?:team|department|unit|desk))\b")
_REAL_NUMBER = _any(rf"{_THE_REAL} (?:number|line|support|help ?desk|help ?line)\b")
_A_BANK = _any(r"\bbank\b", _KNOWN_NAME.pattern)


def _the_real_agent(text: str) -> bool:
    if not (_WAS_A_SCAM.search(text) and _A_BANK.search(text)) or not a_strange_number(text):
        return False
    # "I asked a real advisor at the branch. Call me at ..." gives you a friend's number.
    agent = _REAL_AGENT.search(text)
    number = agent and _PHONE.search(text, agent.end(), agent.end() + 80)
    return bool(number and not _CALL_ME.search(text, agent.end(), number.start()) or _REAL_NUMBER.search(text) and _free_call(text))


# --- "We need your card number and PIN. Reply with it now." --------------------------------------
_NEEDS_SECRET = _any(rf"\b(?:we|i) (?:just |only |also |still |now |will )?(?:need|require|want) your (?P<what>{_SECRET})")
_FOR_HOME = re.compile(r"(?:pass ?words?|(?<!bank )(?<!credit )(?<!debit )card (?:details?|info\w*))$", re.I)
_SEND_IT = re.compile(r".{0,90}?(?:[.!?,;:]|\b(?:and|please|then|now)) (?:please |just |now )?(?:reply|respond|answer|text|send|message)(?: back| us| me| here| to us| with| over){0,2} (?:it|them|both|that|those|these)\b", re.I | re.S)


def _secret_sent_back(text: str) -> bool:
    # People at home share a password. Nobody at home needs your PIN and your card number.
    return any(not _FOR_HOME.search(need["what"]) and _SEND_IT.match(text, need.end()) for need in islice(_NEEDS_SECRET.finditer(text), 5))


# --- "Your SIM was cloned." -----------------------------------------------------------------------
_LINE = r"(?:e-?sim|sim)(?: card)?|(?:phone |mobile |cell )?number|phone line"
_COPIED = r"(?:cloned|duplicated|hijacked|copied|taken over)\b(?! (?:wrong|down|to|from|on|onto|into|over)\b)"
_LINE_COPIED = _any(rf"\byour (?:{_LINE}) (?:(?:is|was|has|have|had|been|being|just|also|now|again) ){{1,4}}{_COPIED}(?! ?\?)", rf"\b{_COPIED} your (?:{_LINE})\b")
_ANSWER_THIS = _any(r"\b(?:reply|respond|answer|text(?: back)?|send)\W{1,4}(?:with\W{1,3})?(?:yes|y|ok|secure|lock|block|protect|confirm|\d{1,8})\b")


def _line_copied(text: str) -> bool:
    if not _LINE_COPIED.search(text):
        return False
    # "I think your number was cloned, call me" is a friend. Friends have no toll-free number.
    return bool(_ANSWER_THIS.search(text)) or a_strange_number(text) and bool(_CALL_IT.search(text)) and (_free_call(text) or not _CALL_ME.search(text))


# --- "Your car insurance was cancelled. Pay by midnight." ----------------------------------------
_NOT_INSURED = _any(rf"\byour (?:\w+ ){{0,3}}(?:insurance|coverage|policy)\b{_IN}{{0,40}}\b(?:cancell?ed|laps\w*|suspended|terminated|expired|inactive)\b")
_INSURANCE = _any(r"\binsurance\b")
_PAY_NOW = _any(r"\b(?:midnight|today|tonight|now|immediately|within \d+ hours?|in \d+ hours?)\b")
_TO_PAY = _any(rf"\b(?:pay|settle|reactivate|reinstate|restore)\b{_IN}{{0,40}}{_SUM}")


_LINKS = re.compile(r"(?<!\S)\S{1,200}\.[a-z]\S*", re.I)
_ANY_INSURER = frozenset("insurance insure insured cover coverage policy restore reinstate renew quick drive vehicle online today portal payment midnight missed cancelled example".split())


def _insurance_by_midnight(text: str, hosts: Iterable[str] = ()) -> bool:
    if not (_NOT_INSURED.search(text) and _INSURANCE.search(text) and _TO_PAY.search(text) and _PAY_NOW.search(text)):
        return False
    # "Tom, Larkfield Brokers" with a link to larkfieldbrokers.ca. A name in front of somebody else's link is only a name.
    names = {word for word in re.findall(r"[a-z]{5,}", _LINKS.sub(" ", text).lower())} - _ANY_INSURER
    return not any(name in host for host in islice(hosts, 5) for name in names)


# --- "You have won $25,000. Bring the $50 processing fee." ---------------------------------------
_WON = r"\b(?:won|winners? of)\b"
_WON_MONEY = _any(rf"{_WON}(?: \w+){{0,3}}? {_SUM}", rf"\byou(?:'re| are) (?:\w+ ){{0,3}}winner\b.{{0,20}}{_SUM}")
_WON_A_PRIZE = _any(rf"{_WON}{_IN}{{0,60}}\b(?:draw|raffle|lottery|lotto|sweepstakes?|giveaway|prize|jackpot)\b")
# The church mails the quilt for "shipping and handling".
_TO_GET_IT = r"(?:processing|(?<!shipping and )(?<!shipping & )handling|release|claim|clearance)"
_PRIZE_FEE = _any(rf"{_SUM} {_TO_GET_IT} (?:fee|charge|cost)\b", rf"{_SUM} (?:for|to cover) (?:the |our )?{_TO_GET_IT} (?:fee|charge|cost)\b", rf"{_SUM} for processing\b", rf"\b{_TO_GET_IT} (?:fee|charge|cost)\b{_IN}{{0,12}}{_SUM}")
_CASH_FEE = _any(rf"{_SUM} (?:(?:{_TO_GET_IT}|admin\w*|insurance|activation|verification|transfer|legal) (?:fee|charge|cost))\b", rf"{_SUM} (?:\w+ )?tax(?:es)? (?:must|has to|have to|needs? to|is due|first|before)\b", rf"\b{_PAY}\b{_IN}{{0,20}}{_SUM} (?:\w+ )?tax(?:es)?\b", rf"\b(?:(?:admin\w*|insurance|activation|verification|transfer|legal) (?:fee|charge|cost))\b (?:of|is|:) ?{_SUM}", rf"\b{_PAY}\b{_IN}{{0,20}}\btax(?:es)? of {_SUM}")
_BRING_IT = _any(rf"\b(?:{_PAY}|bring)\b{_IN}{{0,25}}{_SUM}")
_NOT_TO_PAY = _any(r"\b(?:taken off|taken from|kept back|waived|already paid)\b", r"(?<!not be )(?<!n't be )(?<!not )deducted\b")
# A few dollars to put the raffle prize in the mail.
_POSTAGE = _any(r"[$\u00a3\u20ac] ?\d{1,2}(?:\.\d\d)? (?:processing|handling) (?:fee|charge|cost)\b[^.!?]{0,40}\b(?:by (?:mail|post)|mail (?:it|them|you)|ship (?:it|them))\b")
# Who wins an auction pays for it.
_AUCTION = _any(r"\bwon (?:\w+ ){0,3}(?:bids?|auctions?|lot)\b")
_A_DRAW = _any(r"\b(?:draw|raffle|lottery|lotto|sweepstakes?|giveaway|jackpot)\b")


def _fee_for_the_prize(text: str) -> bool:
    if (_NOT_TO_PAY.search(text) or _POSTAGE.search(text)) and not _BRING_IT.search(text) or _AUCTION.search(text) and not _A_DRAW.search(text):
        return False
    return bool(_WON_MONEY.search(text) and (_CASH_FEE.search(text) or _PRIZE_FEE.search(text)) or _WON_A_PRIZE.search(text) and _PRIZE_FEE.search(text))


# --- "14 viruses were found. Renew today." --------------------------------------------------------
_BUGS = r"(?:virus(?:es)?|threats?|infections?|trojans?)"
_COUNTED = _any(rf"\b(?:found|detected|has|have)\b[^.!?]{{0,12}} \d{{1,4}} (?:\w+ )?{_BUGS}\b", rf"\b{_BUGS}\b[^.!?]{{0,20}}\b(?:found|detected)\b")
_UNPROTECTED = _any(r"\b(?:protection|anti-?virus|security|shield|subscription|defender)\b[^.!?]{0,30}\b(?:ended|expired|ran out|run out|lapsed|off|disabled|inactive)\b")
_DEVICE = _any(r"\b(?:computer|pc|laptop|mac|device|i ?phone|i ?pad|phone|tablet|anti-?virus|virus protection|subscription|scan|mcafee|norton|avast|windows|android)\b")
_CLEANED = _any(r"\b(?:removed|cleaned|clean again|gone|replaced)\b")
_RENEW = _any(r"\b(?:renew|restore|turn (?:it )?on|activate|re-?activate|upgrade)\b")


def _viruses_counted(text: str) -> bool:
    return bool(_COUNTED.search(text) and _UNPROTECTED.search(text) and _DEVICE.search(text)) and (not _CLEANED.search(text) or bool(_RENEW.search(text)))


# --- "Your withdrawal of 1.2 BTC is pending. Pay the tax." ---------------------------------------
_COINS = _any(r"\b(?:btc|bitcoins?|eth|ethereum|usdt|usdc|tether|litecoin|crypto\w*)\b")
_TAKING_OUT = _any(rf"\b(?:withdraw\w*|pay-?outs?|cash(?:ing)? ?out)\b{_IN}{{0,60}}\b(?:pending|on hold|held|frozen|waiting|ready|approved|locked|blocked|stopped)\b", r"\bwithdrawals? (?:needs?|requires?)\b", r"\b(?:waiting|ready) to be withdrawn\b", r"\bto withdraw\b",
                   r"\bcomplete (?:your|the) (?:withdrawal|payout)\b")
_PAY_TO_GET = _any(rf"\b{_PAY}\b{_IN}{{0,40}}\b(?:tax(?:es)?|fees?|charge|deposit)\b", rf"\b(?:needs?|requires?)\b{_IN}{{0,20}}\b(?:tax|fee|deposit)\b", rf"\b(?:tax|fee|deposit)\b{_IN}{{0,20}}\b(?:must|has to|needs to) be paid\b")
_ASKS_US = _any(r"\bi (?:can'?t|cannot)\b", r"\bmy (?:bitcoins?|crypto|withdrawal|coins)\b")


def _tax_on_coins(text: str) -> bool:
    return bool(_COINS.search(text) and _TAKING_OUT.search(text) and _PAY_TO_GET.search(text) and re.search(_SUM, text, re.I)) and not (_ASKS_US.search(text) and "?" in text)


# What it is, how to say it, how sure we are, whether it needs a link we can't vouch for, and how to tell.
_CLASSICS = (
    ("Threat to share private pictures",
     "It says it will show private pictures or a video of you unless you pay. Criminals send these same words to thousands of people, and mostly "
     "have nothing. Don't pay and don't answer: whoever pays is asked again. Keep the message, block the number, and tell the police or "
     "somebody you trust.", 45, False, _blackmails),
    ("Threat to you or your family",
     "It says somebody close to you is held or in danger unless you pay. Criminals send this to strangers and hope you panic. Call that person now, on "
     "the number you already have, or somebody who is near them. Don't pay. If you can't reach them, call the police.", 45, False, _held_for_money),
    ("Someone in trouble who needs money",
     "It says somebody close to you is in trouble with the law and needs money. Scammers use this on parents and grandparents. Don't "
     "answer, and don't call the lawyer in it. Call that person on the number you already have.", 25, False, _child_in_jail),
    ("Family member with a new number",
     "It says a phone is broken, writes from a new number and wants something paid. Scammers send these words to strangers. "
     "Call the old number before you answer or send anything.", 25, False, _new_number_to_pay),
    ("Offer you didn't ask for",
     "It talks about a car warranty and gives a number, but doesn't say which company it comes from. Calls like this end with somebody "
     "asking for your card. If you do have a warranty, use the number on your contract.", 20, False, _warranty_call),
    ("Promise of easy profit",
     "It promises a profit no honest investment makes in weeks. The first gains are only numbers on a screen, and you can't take your money "
     "out. Don't answer, and don't send any.", 25, False, _sure_profit),
    ("Loan that wants a fee first",
     "It says a loan is approved and wants money before you get it. Real lenders take their fee out of the loan. Once you pay, "
     "the loan never comes.", 25, False, _fee_before_the_loan),
    ("Someone posing as a government office",
     "It says it is an officer of the tax office or another government office and gives you a number. Those offices write letters or put it in your online "
     "account. Look up the office's number yourself and ask there.", 25, False, _officer_of_the_tax),
    ("Someone posing as your bank",
     "It calls another message a scam and then gives you a number of its own. That is a trick to look honest. Call the "
     "number on the back of your card.", 25, False, _the_real_agent),
    ("Asks for your PIN or a secret number",
     "It wants your card number, PIN or SIN in a message. No bank, shop or office asks for that. Don't send it. "
     "If you already did, call the number on the back of your card.", 25, False, _secret_sent_back),
    ("Says your SIM or number was copied",
     "It says somebody copied your SIM or your number and wants an answer or a call. Phone companies don't fix that by text. Call your "
     "phone company on the number on your bill, and never pass on a code.", 20, False, _line_copied),
    ("Cancelled insurance with an unknown link",
     "It says your insurance is gone unless you pay at once, and its link isn't a site we know. Insurers write you a letter first. Call your "
     "insurer or broker on the number on your policy.", 20, True, _insurance_by_midnight),
    (_PRIZE_STORY,
     "It says you won, and wants a fee before you get it. A real prize costs nothing. Don't pay, and don't go there with cash.", 25, False, _fee_for_the_prize),
    ("Fake computer help",
     "It counts viruses on your device and wants you to renew something. No text or website can see viruses on your phone or computer. Don't use the "
     "link. Open the protection you already have, or ask somebody you trust.", 25, True, _viruses_counted),
    ("Crypto payout that wants a fee first",
     "It says your crypto is ready and wants a tax or a fee before you get it. No real exchange asks for that. The money on the screen isn't there, "
     "and what you pay is gone.", 25, False, _tax_on_coins),
)


# "0.02 BTC" isn't the end of one sentence and the start of another (see stories.sentences).
_CUT_COIN = re.compile(r"(\d)\. (?=(?:BTC|ETH|USDT|USDC|CAD|USD|Bitcoins?)\b)")
_YOUR = re.compile(r"\bur\b", re.I)


def classic_findings(text: str, sent: bool = False, hosts: Iterable[str] = ()) -> list[Finding]:
    """At most one warning. `sent` says the text sends you to a link we can't vouch for (see stories.as_told),
    `hosts` are the sites it links to."""
    text = _YOUR.sub("your", _CUT_COIN.sub(r"\1 ", text[:4000]))
    for title, detail, weight, needs_link, told in _CLASSICS:
        if (sent or not needs_link) and (told(text, hosts) if told is _insurance_by_midnight else told(text)):
            return [Finding(WARN, title, detail, weight=weight, category="content")]
    return []

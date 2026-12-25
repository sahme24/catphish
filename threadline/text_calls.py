"""Scam texts that want your card number in the answer, or a call to the number they give.

They often add the company's real link to look honest. It proves nothing about the number
next to it, and what you send back never goes to that site. Read after the older checks, so
there is one warning at most."""

from __future__ import annotations

import re
from itertools import islice

from .known_numbers import CALLS
from .models import WARN, Finding
from .stories import _MONEY_SUM, _any
from .text_problems import _BIG_NAME, _NUMBER, _SAYS_NOT

# --- Your card number, PIN, password or SIN, sent back in a message --------------
# A clinic asks for your health card and a library for its own. Those open no bank account.
_OTHER_CARD = (r"(?!(?:health|library|member\w*|student|loyalty|points?|rewards?|gift|transit|presto|fuel|club|id|care|insurance|staff|time|store|"
               r"score|business|medical|medicare|ohip|benefits?|key|punch|trading|report|air ?miles|optimum|scene|costco|order|pick-?up|locker|door|gate|last)\b)")
_SECRET = (rf"(?:{_OTHER_CARD}[\w-]{{1,20}}(?:,|\W?s)? (?:and |& |or |your )?){{0,8}}?(?:card (?:numbers?|no\b|details?|info\w*)|cvv2?\b|cvc\b|"
           r"pin\b(?! (?:drop|location))|pass ?words?\b|social (?:insurance|security)\b|(?:sin|ssn)\b|(?:online )?bank(?:ing)? (?:account )?(?:details?|info\w*|log-?in|numbers?|password)|"
           r"(?:credit|debit|bank) card\b)")
# For what nobody may ask, it doesn't matter whose number it is.
_ANY_NUMBER = rf"(?:{_NUMBER}|{CALLS})"
_SEND = r"(?:text|send|message|sms|give|tell|whats ?app|e-?mail|forward|provide|submit)"
_BY_MESSAGE = (rf"(?:\bby (?:text|reply\w*|message|sms|e-?mail|whats ?app|return)\b|\bto (?:us|this (?:number|chat|text)|{_ANY_NUMBER})|\b(?:here|back)\b|"
               r"\bin (?:your|a) (?:reply|answer|text|message)\b|\bto [\w.+-]{1,40}@[\w-]{1,40}\.\w)")
_PHOTO = r"(?:photos?|pictures?|pics?|copy|copies|scans?|images?|screen ?shots?)"
_BANK_CARD = r"(?:credit|debit|bank|visa|master ?card|payment) cards?"
_WANTS_SECRET = _any(
    rf"\b(?:reply|respond|answer|write|text|message)(?: back)?(?: to)?(?: (?:this|us|our)(?: (?:text|message|sms|number))?| here| now| directly)?,? with (?:your|ur|the) {_SECRET}",
    rf"\b{_SEND} us(?: back)? (?:your|ur) {_SECRET}", rf"\b{_SEND}(?: back)? (?:your|ur) {_SECRET}[^.!?]{{0,40}}?{_BY_MESSAGE}",
    rf"\b(?:confirm|verify)(?:ing)? (?:your|ur) {_SECRET}[^.!?]{{0,40}}?\bby (?:text|reply\w*|message|sms|whats ?app)\b",
    rf"\b{_SEND}(?: us)? (?:a |an |the |clear )*{_PHOTO}\b[^.!?]{{0,30}}\b(?:your|ur) (?:\w+ )?{_BANK_CARD}\b",
    rf"\b{_PHOTO}\b[^.!?]{{0,40}}\b(?:front|back|both sides)\b(?:(?!\bmy\b)[^.!?]){{0,30}}\b{_BANK_CARD}\b")
# "... through the staff portal" goes to that portal.
_AT_THEIR_PLACE = re.compile(r"[^.!?]{0,40}\b(?:through|via|on|in|using|at|inside) (?:the|our|your) (?:\w+ ){0,2}(?:portal|app|site|website|account|form|page|branch|store|desk|office)\b", re.I)


def _wants_a_secret(text: str) -> bool:
    for found in islice(_WANTS_SECRET.finditer(text), 10):
        said = text[max(0, found.start() - 160):found.start()]
        if not _SAYS_NOT.search(said[max(map(said.rfind, ".!?")) + 1:]) and not _AT_THEIR_PLACE.match(text, found.end()):
            return True
    return False


# --- What the person who answers will ask for -------------------------------------
def _call_it(number: str) -> re.Pattern:
    return _any(rf"\b(?:call(?:s|ing)?|contact|dial|phone|ring|reach|speak (?:to|with)|talk to|whats ?app|text(?:ing)?)\b[^.!?]{{0,60}}?{number}",
                rf"\b(?:help|line|desk|support|refunds?|hot ?line|help ?line|toll[- ]free)\W{{1,3}}{number}", rf"{number}[^\d]{{1,200}}?\b(?:call|ring|dial|phone) (?:the|this) number\b")


_CALL_IT, _CALL_ANY = _call_it(_NUMBER), _call_it(_ANY_NUMBER)
_AT_ONCE = _any(r"\b(?:right (?:now|away)|immediate(?:ly)?|at once|straight ?away|asap|now)\b", r"\b(?:with)?in (?:the next )?(?:\d{1,3}|an?|one|two|a few|thirty|sixty) ?(?:min(?:ute)?s?|h(?:ou)?rs?)\b",
                r"\b(?:before|by) \d{1,2}(?::\d\d)? ?[ap]\.?m\b")
_TODAY = _any(r"\b(?:today|tonight|expires?|offer ends|last (?:day|chance)|waiting)\b")
# "Have your credit card ready" is fine for a campsite. Nobody needs it to give you money, or to let a parcel through.
_CARD_READY = _any(rf"\b(?:with|have|keep|provide|supply|give(?: us)?) (?:your|ur) (?:[\w-]{{1,15}},? (?:and |& |or )?(?:your )?){{0,3}}?(?:{_BANK_CARD}|card (?:numbers?|details|info\w*)|s\.?i\.?n\b|ssn\b|"
                   r"social (?:insurance|security)\b|bank(?:ing)? (?:\w+ )?(?:details|info\w*|numbers?)|routing (?:details|numbers?)|account numbers?)")
_TO_YOU = _any(r"\b(?:refund|rebate|payout|pay-out|owed|compensation|settlement|reimburse\w*|voucher|prize|you(?:'ve)? won|winner|cash ?back|inheritance|benefits?|grant|stimulus|credit is)\b")
_HELD_BACK = _any(r"\b(?:customs|clearance|border|seiz\w*|levy|returns? to (?:the )?sender|sent back|disconnect\w*|shut ?off|cut off|offline|warrant|arrest\w*|penalt(?:y|ies))\b")
_VOID_CHEQUE = _any(rf"\b{_PHOTO}\b[^.!?]{{0,20}}\bvoid(?:ed)? che(?:que|ck)\b")
# "Read us the 6-digit code." Not the one that is printed on your invoice.
_READ_IT_OUT = _any(r"\b(?:read(?: out| back)?(?: (?:them|him|her))?|(?:read|tell|give|repeat)(?: out| back)? (?:us|me|our (?:\w+ ){0,2}\w+|the (?:agent|advis[eo]r|officer|operator|team))) (?:the|your|that|any) (?:[\w-]{1,15} ){0,3}?"
                    r"(?:(?:one[- ]time|security|verification|\w+[- ]digit|log-?in|sign-?in|account|authori[sz]ation) (?:\w+ )?(?:codes?|pin|passcodes?)|codes? (?:that )?(?:we|you|i)(?: have|'ve|'ll| will)?(?: just)? (?:sent|send|text\w*|get|got|receive\w*))\b"
                    r"(?! (?:\w+ )?(?:on|in|at|under|from|for|of) (?:the|your|our) (?!text|message|phone|sms)| is\b|:? ?\d)", r"\bread(?: out)? (?:the|your) (?:[\w-]{1,15} ){0,3}?(?:codes?|pin|pass ?word|card number) to (?:our|the|an?) (?:\w+ )?(?:advis[eo]r|agent|team|officer|department|specialist)\b")
_PASS_READY = _any(r"\b(?:with|have|keep) (?:your|ur) (?:[\w-]{1,15} (?:and |& |or )?){0,3}?(?:pin|pass ?words?|passcode|cvv)\b[^.!?]{0,15}\b(?:ready|handy|in hand|nearby)\b")


def _not_told(rule: re.Pattern, text: str) -> bool:
    """Whether the text says this itself, and not what nobody does or what scammers do."""
    return any(not _SAYS_NOT.search(re.split(r"[.!?]", text[max(0, hit.start() - 160):hit.start()])[-1]) for hit in islice(rule.finditer(text), 10))


# The hotel that writes "Hi Dana" knows you. These texts go to thousands of people.
_HI_DANA = re.compile(r"^\W{0,3}(?:[Hh]i|[Hh]ello|[Hh]ey|[Dd]ear)? ?(?!(?:Dear|Customer|Client|User|Member|Sir|Madam|Friend|There|Everyone|All|Urgent|Alert|Final|Notice)\b)[A-Z][a-z]{1,14}(?:,| ?!|\.) ")


def _wants_it_on_the_call(text: str) -> bool:
    if not _CALL_ANY.search(text):
        return False
    if _not_told(_READ_IT_OUT, text):
        return True
    soon, paid = _AT_ONCE.search(text), _TO_YOU.search(text)
    held = _HELD_BACK.search(text)
    if _not_told(_PASS_READY, text) and (soon or paid or held or _ODD.search(text)):
        return True
    return bool((_not_told(_CARD_READY, text) or _VOID_CHEQUE.search(text)) and (paid and (soon or _TODAY.search(text)) or held and soon) and
                not _HI_DANA.match(text))


# --- An officer, a virus or a power cut that needs a call this minute --------------
_OFFICER = _any(rf"\b(?:call|ring|phone|contact|dial|speak (?:to|with)|reach) (?:(?:our|the|your|case|senior|special|federal|customs|revenue|tax) ){{0,2}}"
                rf"(?:agent|officer|inspector|detective|investigator|sergeant|marshal|bailiff)\b[^.!?]{{0,40}}?{_NUMBER}")
_THREAT = (r"(?:lev(?:y|ied)|bailiffs?|seiz\w*|seizure|enforcement|legal action|warrants?|(?:unpaid|back|owed) tax(?:es)?|arrest\w*|illegal|restricted items|contraband|prosecut\w*|lawsuit)")
# "Three people were arrested. If you have video, call Detective Hill" threatens nobody who reads it.
_PRESSED = _any(rf"\b(?:your?|yours)\b(?! (?:street|area|neighbou?rhood|building|block|community|road|town|city|video|help)\b)[^.!?]{{0,80}}\b{_THREAT}\b",
                rf"\b{_THREAT}\b[^.!?]{{0,80}}\b(?:your?|yours)\b(?! (?:street|area|neighbou?rhood|building|block|community|road|town|city|video|help|see|saw|have|know)\b)",
                rf"\b(?:avoid|halt|stop|prevent|escape|lift) (?:the |an? |being |further |any )?{_THREAT}\b", r"\b(?:we (?:will|'ll) charge you|clear your (?:name|record)|accounts? (?:\w+ )?fr(?:ee|o)ze\w*)\b")
_BUG = r"(?:virus(?:es)?|spyware|malware|trojans?|ransomware|infected|infection)"
_YOUR_DEVICE = r"your (?:\w+ ){0,2}?(?:i?phone|i?pad|ipad|computer|pc|mac(?:book)?|laptop|device|tablet|android|windows|system|i ?cloud|browser)"
_VIRUS = _any(rf"\b{_BUG}\b[^.!?]{{0,60}}\b{_YOUR_DEVICE}\b", rf"\b{_YOUR_DEVICE}\b[^.!?]{{0,60}}\b{_BUG}\b")
_CLEANED = _any(r"\b(?:removed|gone|cleaned|clean again|ready (?:for|to be) pick\w*|picked up)\b")
_THEIR_DESK = _any(r"\b(?:apple|microsoft|windows|icloud|google|android)\b", r"\btech(?:nical|nician)?s? (?:support|desk|team|department)\b", r"\bremote(?:ly)?\b")
_CUT_IN_MINUTES = _any(r"\b(?:shut(?:s|ting)?[- ]?(?:off|down)|cut(?:s|ting)?(?: off)?|disconnect\w*|go(?:es|ing)? off(?:line)?|turn(?:s|ed|ing)? off|switch(?:ed|ing)? off)\b[^.!?]{0,60}\b"
                       r"(?:(?:with)?in (?:the next )?(?:\d{1,3}|an?|one|two|thirty|sixty) ?(?:min(?:ute)?s?|h(?:ou)?rs?)|(?:at )?\d{1,2}(?::\d\d)? ?[ap]\.?m\.? today|today (?:at|by) \d)\b")
_NOT_PAID = _any(r"\b(?:unpaid|overdue|past due|arrears|rejected|bounced|missed payments?|last payment|outstanding|owing)\b")


def _officer_calls(text: str) -> bool:
    return bool(_OFFICER.search(text) and _not_told(_PRESSED, text))


def _virus_calls(text: str) -> bool:
    return bool(_CALL_IT.search(text) and _not_told(_VIRUS, text) and _THEIR_DESK.search(text) and not _CLEANED.search(text))


def _cut_in_minutes(text: str) -> bool:
    return bool(_CALL_IT.search(text) and _CUT_IN_MINUTES.search(text) and _NOT_PAID.search(text))


# --- A big company that texts you a number --------------------------------------
# They answer in their own app. "Not you? Call" has its check already (text_problems). These
# say that something is odd, or that a sum is on its way out.
_BIG = rf"(?:{_BIG_NAME}|norton|mcafee|avast|meta|ebay|tik ?tok)"
_FROM_BIG = _any(rf"^\W{{0,4}}(?:from |alert |urgent |notice )?{_BIG}(?: [\w&]+){{0,2}}\W{{0,2}}[:;-]",
                 rf"\byour {_BIG} (?:acc\w*|plan|subscription|wallet|order|membership|protection)\b", rf"\b{_BIG}(?: \w+)? (?:has |have |we |just )?(?:detected|found|blocked|noticed|stopped|flagged)\b",
                 r"\b(?:geek squad|norton|mcafee|lifelock|kaspersky|webroot|bitdefender)\b")
# "Invoice from adobe.com": then the call has to be the way to undo it.
_BILLED_BY = _any(rf"\b(?:invoice|receipt|order)\b[^.!?]{{0,40}}\b(?:from|at|on|for|by) (?:{_BIG}|adobe|spotify|disney|walmart|best ?buy)\b")
_UNDO_BY_PHONE = _any(rf"\b(?:cancel|dispute|stop|decline|reverse|refund|reject)\b[^.!?]{{0,60}}?\b(?:call|ring|phone|dial|contact)\b[^.!?]{{0,30}}?{_NUMBER}",
                      rf"\b(?:call|ring|phone|dial|contact)\b[^.!?]{{0,30}}?{_NUMBER}[^.!?]{{0,40}}?\b(?:to|and|or|for) (?:cancel|dispute|stop|decline|reverse|refund|reject|(?:get )?(?:a|your) (?:full )?refund)\b")
# Shops do text you a number for an order. They don't ask whether it was you.
_FROM_A_SHOP = _any(r"^\W{0,4}(?:best ?buy|walmart|costco|target|home depot|ikea|canadian tire)(?: [\w&]+){0,2}\W{0,2}[:;-]")
_ODD = _any(r"\b(?:unusual|suspicious|unrecogni[sz]ed|unknown|strange|unauthori[sz]ed)\b[^.!?]{0,30}\b(?:sign-?ins?|sign(?:ed)? in|log-?ins?|logged in|access\w*|activit(?:y|ies)|devices?|attempts?|charges?|purchases?)\b",
            r"\b(?:someone|somebody|a hacker|a stranger)\b[^.!?]{0,30}\b(?:has|have|had|got|knows|used|is using|tried|changed|opened|signed|logged)\b",
            r"\b(?:signed in|logged in|sign-?in|log-?in|opened|used)\b[^.!?]{0,30}\b(?:new|unknown|another|different) (?:\w+ )?(?:device|phone|iphone|android|computer|place|location|city|country)\b",
            r"\b(?:new|unknown|another|different) (?:device|phone|iphone|android|computer)\b[^.!?]{0,30}\b(?:signed in|logged in|sign-?in|log-?in|added|linked)\b",
            r"\b(?:account|page|profile|channel)\b[^.!?]{0,40}\b(?:will be|has been|was|is) (?:\w+ )?(?:deleted|removed|hacked|reported|infected|compromised|taken down)\b",
            r"\b(?:breaks?|broke|broken|breaking|violat\w*)\b[^.!?]{0,20}\b(?:rules|terms|policy|policies|standards|guidelines)\b")
_SUM = _any(_MONEY_SUM)
_ON_ITS_WAY = _any(r"\b(?:charged?|renew\w*|approved|debited|billed|taken|receipt|invoice|paid|payment|purchase|order\w*|shipped|subscription|transaction|pending)\b")
_UNDO = _any(r"\b(?:to|and|or) (?:cancel|dispute|stop|decline|reverse|refund|reject|block)\b", r"\b(?:for|get|claim|want) (?:a|your) (?:full )?refund\b",
             r"\b(?:refund|cancell?ation) (?:line|desk|team|department|support|help)\b", r"\bif not\b")
_NOT_MINE = _any(r"\b(?:did|have) ?(?:n'?t|not) (?:\w+ )?(?:make|made|place|order|buy|bought|ask|authori[sz]e|request|approve|sign up)\b", r"\bnot you\b", r"\b(?:was|is)(?:n'?t| not) you\b")


_CALL_ME = _any(r"\b(?:call|text|ring|phone) me\b", r"\b(?:do you|d'you) want me to\b")


def _number_for_big(text: str) -> bool:
    if _CALL_ME.search(text):
        return False
    big = bool(_FROM_BIG.search(text))
    a_sum = _SUM.search(text) and _ON_ITS_WAY.search(text)
    if a_sum and _BILLED_BY.search(text) and _UNDO_BY_PHONE.search(text):
        return True
    if not (big or _FROM_A_SHOP.search(text)) or not _CALL_IT.search(text):
        return False
    return bool(a_sum and _NOT_MINE.search(text) or big and (_ODD.search(text) or a_sum and _UNDO.search(text)))


_CALLS = (
    ("Asks for your PIN or a secret number",
     "It wants your card number, PIN, password or SIN in a message. No bank, shop or office asks for that. Don't send it. "
     "If you already did, call the number on the back of your card.", 25, _wants_a_secret),
    ("Asks for your PIN or a secret number",
     "It wants you to call and give your card, SIN or a code to whoever answers. No bank, shop or office needs those to pay you or to let a "
     "parcel through. Don't call. Look up the company's number yourself.", 25, _wants_it_on_the_call),
    ("Threat of arrest or seizure",
     "It threatens you with a tax debt, a seizure or a charge and gives you an officer's number. Real offices write you a letter. "
     "Look up the office's number yourself and ask there.", 20, _officer_calls),
    ("Fake computer help",
     "It says there is a virus and gives you a number. Apple, Microsoft and Google can't see your phone and never send messages like "
     "this. Whoever answers wants to get into your device or your bank account.", 25, _virus_calls),
    ("Threat to cut you off",
     "It says your power, water or phone goes off within minutes unless you call and pay. Real companies send letters first and give you "
     "days. Call the number on your last bill.", 20, _cut_in_minutes),
    ("Big company with a number to call",
     "It reports a charge or a sign-in and gives you a number to call. These companies don't text you one. "
     "The person who answers is the scammer. Open the company's own app to check.", 20, _number_for_big),
)


def call_findings(text: str) -> list[Finding]:
    """At most one warning. A real link in the text excuses nothing."""
    text = text[:4000]
    for title, detail, weight, told in _CALLS:
        if told(text):
            return [Finding(WARN, title, detail, weight=weight, category="content")]
    return []

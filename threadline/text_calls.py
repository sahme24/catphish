"""Scam texts that want your card number in the answer, or a call to the number they give.

They often add the company's real link to look honest. It proves nothing about the number
next to it, and what you send back never goes to that site. Read after the older checks, so
there is one warning at most."""

from __future__ import annotations

import re
from itertools import islice

from .known_numbers import CALLS
from .letters import _DEPOSIT, _HOME, _KEYS_COME, _OWNER_AWAY
from .models import WARN, Finding
from .stories import _MONEY_SUM, _any, vouched_for
from .text_problems import _BIG_NAME, _NUMBER, _SAYS_NOT
from .whose_number import _FREE_CALL, _FREE_MAILBOX, a_strange_number, below_the_header, not_their_number, who_signs, writes_elsewhere

# --- Your card number, PIN, password or SIN, sent back in a message --------------
# A clinic asks for your health card and a library for its own. Those open no bank account.
_OTHER_CARD = (r"(?!(?:wi-?fi|health|library|member\w*|student|loyalty|points?|rewards?|gift|transit|presto|fuel|club|id|care|insurance|staff|time|store|"
               r"score|business(?! bank)|medical|medicare|ohip|benefits?|key|punch|trading|report|air ?miles|optimum|scene|costco|order|pick-?up|locker|door|gate|last)\b)")
_SECRET = (rf"(?:{_OTHER_CARD}[\w-]{{1,20}}(?:,|\W?s)? (?:and |& |or |your )?){{0,8}}?(?:card (?:numbers?|no\b|details?|info\w*)|cvv2?\b|cvc\b|"
           r"pin\b(?! (?:drop|location)|[^.!?]{0,12}\b(?:so|and|when|if)\b[^.!?]{0,20}\b(?:find (?:the|you|it|us)|meet|pick you))|pass ?words?\b(?! (?:reset|manager|hint|change))|social (?:insurance|security)\b|(?:sin|ssn)\b|(?:online )?bank(?:ing)? (?:account )?(?:details?|info\w*|log-?in|numbers?|password)|"
           r"(?:credit|debit|bank) card\b)")
# For what nobody may ask, it doesn't matter whose number it is.
_ANY_NUMBER = rf"(?:{_NUMBER}|{CALLS})"
_SEND = r"(?:text|send|message|sms|give|tell|whats ?app|e-?mail|forward|provide|submit)"
_BY_MESSAGE = (rf"(?:\bby (?:text|reply\w*|message|sms|e-?mail|whats ?app|return)\b|\bto (?:us|this (?:number|chat|text)|{_ANY_NUMBER})|\b(?:here|back)\b|"
               r"\bin (?:your|a) (?:reply|answer|text|message)\b|\bto [\w.+-]{1,40}@[\w-]{1,40}\.\w)")
_PHOTO = r"(?:photos?|pictures?|pics?|copy|copies|scans?|images?|screen ?shots?)"
_BANK_CARD = r"(?:credit|debit|bank|visa|master ?card|payment) cards?\b(?! (?:readers?|terminals?|machines?|holders?|sleeves?|slots?)\b)"
# "Text me your Netflix password" is a friend. Nobody's friend needs the PIN of your card.
_BANK_SECRET = (r"(?:[\w-]{1,15},? (?:and |& |or )?(?:your )?){0,4}?(?:(?:card|debit|credit|bank|atm) pin\b|card (?:numbers?|details|info\w*),? (?:and|&|or) (?:your |the )?(?:pin|cvv|pass ?word)\b|cvv2?\b|cvc\b|"
                r"(?:pin,? (?:and|&|or) (?:your |the )?)?(?:online |mobile )?bank(?:ing)? (?:pass ?words?|pass ?codes?|pin|credentials|log-?in)\b)")
_WANTS_SECRET = _any(
    rf"\b(?:reply|respond|answer|write|text|message)(?: back)?(?: to)?(?: (?:this|us|our|me)(?: (?:text|message|sms|number|e-?mail|mail))?| here| now| directly)?,? with (?:your|ur|the) {_SECRET}",
    rf"\b{_SEND} us(?: back)? (?:your|ur) {_SECRET}", rf"\b{_SEND} me(?: back)? (?:your|ur) {_BANK_SECRET}", rf"\b{_SEND}(?: back)? (?:your|ur) {_SECRET}[^.!?]{{0,40}}?{_BY_MESSAGE}",
    rf"\b(?:we|i)(?:'ll| will)? (?:just |only |also |still |now )?(?:need|require|want) (?:your|ur) {_SECRET}(?:,? (?:right )?here\b(?! (?:at|in|on|with|by|for)\b)|"
    r"[^.!?]{0,30}?\b(?:by (?:text|reply\w*|message|sms|whats ?app|return)|in (?:your|a) (?:reply|answer|text|message)|to this (?:number|chat|text))\b)",
    rf"\b(?:confirm|verify)(?:ing)? (?:your|ur) {_SECRET}[^.!?]{{0,40}}?\bby (?:text|reply\w*|message|sms|whats ?app)\b",
    rf"\b{_SEND}(?: us)? (?:a |an |the |clear )*{_PHOTO}\b[^.!?]{{0,30}}\b(?:your|ur) (?:\w+ )?{_BANK_CARD}\b",
    rf"\b{_PHOTO}\b[^.!?]{{0,40}}\b(?:front|back|both sides)\b(?:(?!\bmy\b)[^.!?]){{0,30}}\b{_BANK_CARD}\b",
    rf"\bwhat(?:'s| is) (?:your|ur) {_SECRET}[^.!?]{{0,30}}\?.{{0,40}}\b(?:reply|respond|text|send|answer) (?:back|to|with|here|by)\b",
    rf"\b(?:enter|type|put|include|write|add) (?:your|ur) {_SECRET}[^.!?]{{0,30}}\bin (?:your|the|a) (?:reply|answer|response|message|text)\b")
# "... through the staff portal" goes to that portal.
_AT_THEIR_PLACE = re.compile(r"[^.!?]{0,40}\b(?:through|via|on|in|using|at|inside) (?:the|our|your) (?:\w+ ){0,2}(?:portal|app|site|website|account|form|page|branch|store|desk|office)\b", re.I)


# "We will send your new PIN by text": they send it to you. "To block it, reply with your PIN" is an order.
_THEY_DO = re.compile(r"\b(?:(?:we|i|they)(?:['\u2019]ll)?|(?:he|she|it)(?:['\u2019]ll| (?:will|can|may|has to)))(?: (?:will|just|now|also|can|may|then|soon|only|always|have to))* {1,2}$", re.I)


# "Do not reply to this email or send your SIN." After a comma it may want something after all: "Do not wait, send ..."
_NOT_THAT_EITHER = re.compile(r"\b(?:(?:do|please do|must|should) not|(?:do|must|should)n['\u2019]?t|never|ne) (?!(?:wait|delay|ignore|hesitate|miss|lose|attend|ignore|tarde)\w*\b)[^,;:.!?]{2,60} (?:or|nor|ou|ni) (?:\w+ ){0,2}$", re.I)


def _wants_a_secret(text: str) -> bool:
    for found in islice(_WANTS_SECRET.finditer(text), 10):
        said = text[max(0, found.start() - 160):found.start()]
        if _THEY_DO.search(said):
            continue
        sentence = said[max(map(said.rfind, ".!?")) + 1:]
        if not _SAYS_NOT.search(sentence) and not _NOT_THAT_EITHER.search(sentence) and not _AT_THEIR_PLACE.match(text, found.end()):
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
_CARD_READY = _any(rf"\b(?:with|have|keep|provide|supply|give(?: us)?) (?:your|ur) (?:{_OTHER_CARD}[\w-]{{1,15}},? (?:and |& |or )?(?:your )?){{0,3}}?(?:{_BANK_CARD}|card (?:numbers?|details|info\w*)|s\.?i\.?n\b|ssn\b|"
                   r"social (?:insurance|security)\b|bank(?:ing)? (?:\w+ )?(?:details|info\w*|numbers?)|routing (?:details|numbers?))")
_TO_YOU = _any(r"\b(?:refund|rebate|payout|pay-out|owed|compensation|settlement|reimburse\w*|voucher|prize|you(?:'ve)? won|winner|cash ?back|inheritance|benefits?|grant|stimulus|credit is)\b")
_HELD_BACK = _any(r"\b(?:customs|clearance|border|seiz\w*|levy|returns? to (?:the )?sender|sent back|disconnect\w*|shut ?off|cut off|offline|warrant|arrest\w*|penalt(?:y|ies))\b")
# To give you money, nobody needs the whole number of your card.
_WHOLE_CARD = _any(r"\b(?:with|give|tell|read|provide|have|confirm|need)\b[^.!?]{0,25}\b(?:your|the) (?:full|entire|complete|whole|16[- ]digit|long) (?:\w+ )?card number\b")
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
_HI_DANA = re.compile(r"^\W{0,3}(?:[Hh]i|[Hh]ello|[Hh]ey|[Dd]ear)? ?(?!(?:Dear|Customer|Client|User|Member|Sir|Madam|Friend|There|Everyone|All|Urgent|Alert|Final|Notice|Hi|Hello|Hey|Bonjour|Salut|Allo|Madame|Monsieur|Greetings|Attention|Important|Congratulations|Congrats|Sorry|Yes|No|Ok|Okay|Thanks|Merci)\b)[A-Z][a-z]{1,14}(?:,| ?!|\.) ")


# Nobody at a bank or an office may hear these. A voicemail box, a meeting and a door have a PIN of their own.
_MORE = r"(?:(?!(?:wi-?fi|meeting|door|gate|locker|voice ?mail|pick-?up|delivery)\b)[\w-]{1,15},? (?:and |& |or )?(?:your )?){0,4}?"
_PRIVATE = r"(?:pin\b(?! (?:drop|location))|pass ?words?\b|pass ?codes?\b|cvv2?\b|cvc\b)"
_SOMEONE = r"(?:agent|officer|representative|rep|advis[eo]r|operator|specialist|team|technician|manager|associate)"
_TELL_THEM = _any(
    rf"\b(?:give|tell|provide|supply|state|share|say|repeat|confirm|verify)(?: to)?(?: (?:us|me|him|her|them|(?:the|our|an?|your) (?:\w+ )?{_SOMEONE}))?(?: with)? (?:your|ur) {_MORE}{_PRIVATE}",
    rf"\bwith (?:your|ur) {_MORE}{_PRIVATE}(?! (?:reset|manager))", rf"\b(?:{_SOMEONE}|we|they|he|she) (?:\w+ )?(?:will|may|might|can|must|has to|have to|needs? to) (?:\w+ )?ask (?:you )?(?:for|to (?:confirm|verify|give)) (?:your |ur )?{_MORE}{_PRIVATE}",
    rf"\b(?:we|they|i) (?:will |just |only |also |still )?(?:need|require|want) (?:your|ur) {_MORE}{_PRIVATE}")
# On the phone, not at a cash machine or on a portal.
_KEYS = rf"(?:enter|key in|type(?: in)?|punch in) (?:your|ur) {_MORE}{_PRIVATE}"
_KEY_IN = _any(rf"\b(?:call|ring|dial|phone)\b[^.!?]{{0,30}}?{_NUMBER}[^.!?\d]{{0,40}}\b{_KEYS}", rf"\b{_KEYS}[^.!?]{{0,40}}\b(?:call(?:ing)?|ring|dial(?:l?ing)?|phon(?:e|ing))\b[^.!?]{{0,30}}?{_NUMBER}")
_SIN = r"(?:s\.?i\.?n\b|ssn\b|social (?:insurance|security)(?: (?:number|no\b\.?|#))?)"
_SIN_BY_PHONE = _any(rf"\b(?:give|tell|provide|supply|enter|key in|type|confirm|verify|have|with|state|need|ask (?:you )?for)\b(?: [\w-]{{1,15}}){{0,4}} (?:your|ur) (?:[\w-]{{1,15}},? (?:and |& |or )?(?:your )?){{0,3}}?{_SIN}",
                     rf"\b(?:have|with|provide|enter|confirm|verify) (?:your|ur) (?:[\w-]{{1,15}},? (?:and |& |or )?(?:your )?){{0,3}}?{_SIN}")
_OWN_PIN = _any(r"\b(?:voice ?mail|(?:hear|get|check) your messages?|mailbox|meetings?|conference|webinar|zoom|dial-?in|wi-?fi|router|buzzer|door|gate|locker|alarm|garage|appointment|clinic|volunteers?|accountant)\b")
_STRANGE_NUMBER = _any(_NUMBER)
_TOLL_FREE = _any(r"(?<![\d.-])(?:\+?1[ .-]?)?\(?8(?:00|33|44|55|66|77|88)\)?[ .-]{0,2}\d{3}[ .-]?\d{4}(?!\d)")


def _wants_it_on_the_call(text: str) -> bool:
    if not _CALL_ANY.search(text) and not (_TELL_THEM.search(text) or _KEY_IN.search(text)):
        return False
    if _not_told(_READ_IT_OUT, text):
        return True
    if not _OWN_PIN.search(text) and (
            re.search(_ANY_NUMBER, text) and _not_told(_TELL_THEM, text) or
            _STRANGE_NUMBER.search(text) and (_not_told(_KEY_IN, text) or _not_told(_SIN_BY_PHONE, text) and not _HI_DANA.match(text)) or
            _TOLL_FREE.search(text) and _not_told(_PASS_READY, text)):
        return True
    soon, paid = _AT_ONCE.search(text), _TO_YOU.search(text)
    held = _HELD_BACK.search(text)
    if paid and _STRANGE_NUMBER.search(text) and _not_told(_WHOLE_CARD, text):
        return True
    if _not_told(_PASS_READY, text) and (soon or paid or held or _ODD.search(text)):
        return True
    return bool((_not_told(_CARD_READY, text) or _VOID_CHEQUE.search(text)) and (paid and (soon or _TODAY.search(text)) or held and soon) and
                not _HI_DANA.match(text))


# --- An officer, a virus or a power cut that needs a call this minute --------------
_OFFICER = _any(rf"\b(?:call|ring|phone|contact|dial|speak (?:to|with)|reach) (?:(?:our|the|your|case|senior|special|federal|customs|revenue|tax) ){{0,2}}"
                rf"(?:agent|officer|inspector|detective|investigator|sergeant|marshal|bailiff)\b[^.!?]{{0,40}}?{_NUMBER}")
_THREAT = (r"(?:lev(?:y|ied)|bailiffs?|seiz\w*|seizure|enforcement|legal action|warrants?|(?:unpaid|back|owed) tax(?:es)?|arrest\w*|illegal (?:items?|goods|drugs?|substances?|contents?|package|parcel)|restricted items|contraband|prosecut\w*|lawsuit)")
# "Three people were arrested. If you have video, call Detective Hill" threatens nobody who reads it.
_PRESSED = _any(rf"\b(?:your?|yours)\b(?! (?:street|area|neighbou?rhood|building|block|community|road|town|city|video|help)\b)[^.!?]{{0,80}}\b{_THREAT}\b",
                rf"\b{_THREAT}\b[^.!?]{{0,80}}\b(?:your?|yours)\b(?! (?:street|area|neighbou?rhood|building|block|community|road|town|city|video|help|see|saw|have|know)\b)",
                rf"\b(?:avoid|halt|stop|prevent|escape|lift) (?:the |an? |being |further |any )?{_THREAT}\b", r"\b(?:we (?:will|'ll) charge you|clear your (?:name|record)|accounts? (?:\w+ )?fr(?:ee|o)ze\w*)\b")
_BUG = r"(?:virus(?:es)?|spyware|malware|trojans?|ransomware|infected|infection)"
_YOUR_DEVICE = r"your (?:\w+ ){0,2}?(?:i?phone|i?pad|ipad|computer|pc|mac(?:book)?|laptop|device|tablet|android|windows|system|i ?cloud|browser)"
_VIRUS = _any(rf"\b{_BUG}\b[^.!?]{{0,60}}\b{_YOUR_DEVICE}\b", rf"\b{_YOUR_DEVICE}\b[^.!?]{{0,60}}\b{_BUG}\b")
# "Dell Support: your computer is sending errors to our server." The office's own IT desk could say that, a computer's maker can't.
_SENDS_ERRORS = _any(rf"\b{_YOUR_DEVICE}\b[^.!?]{{0,20}}\bsending (?:\w+ )?(?:errors?|warnings?|signals?|reports?)\b[^.!?]{{0,15}}\bto (?:our|the|microsoft|windows)\b")
_MAKER = _any(r"\b(?:dell|hp|lenovo|acer|asus|toshiba|apple|microsoft|windows|geek squad)\b")
_CLEANED = _any(r"\b(?:removed|gone|cleaned|clean again|ready (?:for|to be) pick\w*|picked up)\b", r"\bapprove (?:the|our|a) (?:\$\d{1,3} )?(?:clean-?up|repair|fix|quote|estimate)\b")
_THEIR_DESK = _any(r"\b(?:apple|microsoft|windows|icloud|google|android)\b", r"\btech(?:nical|nician)?s? (?:support|desk|team|department)\b", r"\bremote(?:ly)?\b")
# The desk at work finds a virus too, and it has a local number. The maker never writes about one.
_MAKER_WRITES = _any(r"^\W{0,4}(?:(?:from|alert|urgent|warning|notice)\W{1,3})?(?:apple|microsoft|windows|google|android|i ?cloud|mac|i ?phone|samsung)\b(?: [\w-]+){0,3}?\W{0,2}[:;-]",
                     r"\b(?:apple|microsoft|windows|google|i ?cloud|android|mac|samsung)(?:'s)? (?:(?:certified|technical|tech|customer|live|online|device) )*(?:support|security|care|team|technicians?|engineers?|help ?(?:desk|line)|experts?|agents?)\b",
                     r"\b(?:call|contact|phone|ring|dial) (?:\w+ )?(?:apple|microsoft|windows|google|android)\b")
# "Alert: your PC is infected" from nobody at all. At work they say who they are, whose laptop it is, or where to bring it.
_FROM_WORK = _any(r"\b(?:work|(?<!microsoft )(?<!ms )office|school|campus|staff|employee|student|company|library|classroom)(?:'s)? (?:\w+ )?(?:laptop|computer|pc|mac|device|phone|account|network)s?\b", r"\b(?:bring|take) (?:it|the (?:\w+ )?(?:laptop|computer|pc|device)|your (?:\w+ )?(?:laptop|computer|pc|device)) (?:to|in|by|back|over|down|up)\b", r"\bdrop (?:it|your \w+) (?:off|by|at)\b", r"\b(?:floor|room|ticket|ext(?:ension|\.)?|building)\W{0,2}#?\d", r"\b(?:front desk|your (?:manager|teacher|ticket))\b")
_CUT_IN_MINUTES = _any(r"\b(?:shut(?:s|ting)?[- ]?(?:off|down)|cut(?:s|ting)?(?: off)?|disconnect\w*|go(?:es|ing)? off(?:line)?|turn(?:s|ed|ing)? off|switch(?:ed|ing)? off)\b[^.!?]{0,60}\b"
                       r"(?:(?:with)?in (?:the next )?(?:\d{1,3}|an?|one|two|thirty|sixty) ?(?:min(?:ute)?s?|h(?:ou)?rs?)|(?:at )?\d{1,2}(?::\d\d)? ?[ap]\.?m\.? today|today (?:at|by) \d)\b")
_NOT_PAID = _any(r"\b(?:unpaid|overdue|past due|arrears|rejected|bounced|missed payments?|last payment|outstanding|owing)\b")


# "Your stolen bike was recovered when we seized some property": they have something for you.
_GOOD_NEWS = _any(r"\b(?:recovered|to collect it|pick it up|returned to you|thank you for (?:your|the) (?:report|call|tip)|thanks for (?:your|the) (?:report|call|tip))\b")


def _officer_calls(text: str) -> bool:
    return bool(_OFFICER.search(text) and _not_told(_PRESSED, text) and not _GOOD_NEWS.search(text))


def _virus_calls(text: str) -> bool:
    if _CALL_ME.search(text) or not _CALL_IT.search(text) or _CLEANED.search(text):
        return False
    if _not_told(_SENDS_ERRORS, text) and _MAKER.search(text):
        return True
    if not _not_told(_VIRUS, text):
        return False
    free_call = any(_FREE_CALL.match(number[0]) for number in islice(_STRANGE_NUMBER.finditer(text), 5))
    signed = who_signs(text) == "name" or _FROM_WORK.search(text)
    return bool(_MAKER_WRITES.search(text) or _THEIR_DESK.search(text) and (free_call or not signed) or free_call and not signed)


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


# "INVOICE Apple Confirmation: ... Call 1(805)248-2820 for support with this order." No big company bills you by text.
_INVOICE_FROM = _any(rf"^\W{{0,4}}(?:invoice|receipt)\W{{1,3}}(?:from )?{_BIG}\b")
_FOR_HELP = _any(rf"\b(?:call|contact|dial|phone|ring)\b[^.!?]{{0,20}}?{_NUMBER}[^.!?]{{0,10}}\bfor (?:support|help|assistance|questions)\b", rf"\bfor (?:support|help|assistance)\b[^.!?]{{0,30}}?{_NUMBER}")
# "G-971113 is your verification code ...": Google's own codes come without a number to call.
_GOOGLE_CODE = _any(r"^\W{0,4}G-\d{4,8}\b")


def _number_for_big(text: str) -> bool:
    if _CALL_ME.search(text):
        return False
    if _GOOGLE_CODE.search(text) and _CALL_IT.search(text) or _INVOICE_FROM.search(text) and _SUM.search(text) and _FOR_HELP.search(text):
        return True
    big = bool(_FROM_BIG.search(text))
    a_sum = _SUM.search(text) and _ON_ITS_WAY.search(text)
    if a_sum and _BILLED_BY.search(text) and _UNDO_BY_PHONE.search(text):
        return True
    if not (big or _FROM_A_SHOP.search(text)) or not _CALL_IT.search(text):
        return False
    return bool(a_sum and _NOT_MINE.search(text) or big and (_ODD.search(text) or a_sum and _UNDO.search(text)))


# "You received a payment of $550. Reply YES to accept." Real money arrives without your YES.
_YOU_GOT_PAID = _any(r"\byou(?:'ve| have)? (?:just )?(?:received|got|been sent)\b[^.!?]{0,40}\b(?:payment|transfer|deposit|\d)")
_YES_TAKES_IT = _any(r"\b(?:reply|respond|answer|text|send)(?: back)?(?: with)?\W{1,4}(?:yes|y|1|accept)\b\W{0,3}(?:to|and) (?:accept|receive|claim|release|deposit|collect|obtain|get)\b(?! \$?\d+ ?%? off\b)")
_FOR_BUSINESS = _any(r"\b(?:payment|transfer|funds?|money)\b[^!?]{0,120}\b(?:withheld|held|pending|on hold|declined|can'?t|cannot)\b[^!?]{0,120}\b(?:not (?:a|an) (?:\w+ )?business|(?:upgrade|switch|convert)\w* to (?:a )?business|business account)\b")
_ONE_TIME_MONEY = _any(r"\b(?:one[- ]time|relief|infl\w+|stimulus|hardship|economic)\b[^.!?]{0,40}\b(?:payment|payout|cheque|check|deposit)\b", rf"{_MONEY_SUM} (?:relief|infl\w+|stimulus|hardship)\b")


def _money_for_a_yes(text: str) -> bool:
    return bool(_YOU_GOT_PAID.search(text) and _YES_TAKES_IT.search(text) or _YOU_GOT_PAID.search(text) and _FOR_BUSINESS.search(text) or
                _ONE_TIME_MONEY.search(text) and _SUM.search(text) and _YES_TAKES_IT.search(text) and not who_signs(text))


_KEEP_IT_SAFE = _any(r"\b(?:move|transfer|shift|put|send|wire|deposit)\w* (?:it|them|(?:all |both )?(?:of )?(?:your|the|this|his|her) (?:\w+ ){0,2}(?:money|funds?|savings|balance|cash|deposits?))(?: \w+){0,3} (?:to|into|in) "
                     r"(?:a|an|the|our|this|another|that) (?:\w+ )?(?:safe|secured?) account\b",
                     r"\b(?:transf[e\u00e9]r|d[e\u00e9]pla[c\u00e7]|vire|d[e\u00e9]pos|mett)\w*\b[^.!?]{0,60}\b(?:dans|vers|sur|[\u00e0a]) (?:un|le|notre|ce) compte (?:s[\u00fbu]r|s[e\u00e9]curis[e\u00e9]|prot[e\u00e9]g[e\u00e9])(?!\w)")


def _safe_account(text: str) -> bool:
    return _not_told(_KEEP_IT_SAFE, text)


# --- Money that goes to somebody new ----------------------------------------------
_PHONE_BROKE = _any(r"\b(?:phone|cell|mobile|screen|sim|fone)\b[^.!?]{0,40}\b(?:died|dead|broke\w*|smashed|cracked|lost|stolen|sink|toilet|water|laundry|washing machine|won'?t turn on|not working|is gone)\b",
                    r"\b(?:broke|lost|dropped|smashed|cracked) my (?:\w+ )?(?:phone|cell|mobile|fone)\b")
_REACH_ME_HERE = _any(rf"\b(?:text|whats ?app|message|msg|call|reach|add) me\b[^.!?]{{0,25}}?{_NUMBER}", rf"\b(?:new|temp\w*|other|different|spare) (?:number|phone|cell|sim)\b[^.!?]{{0,25}}?{_NUMBER}",
                      rf"\bthis is the (?:number|phone|one) (?:i'?m|i am) (?:using|on)\b[^!?]{{0,60}}?{_NUMBER}")
_PAY_FOR_ME = _any(r"\b(?:need|help|can|could|would|pls|please)\b[^.!?]{0,40}\b(?:pay\w*|send|transfer|cover|lend|loan|e-?transfer|zelle|venmo)\b[^.!?]{0,40}\b(?:bills?|rent|money|plumber|invoice|fee|deposit|landlord|someone|for me|til+|until|back|repairs?|repair (?:shop|man|guy))\b",
                   r"\b(?:bank(?:ing)?|money|card) (?:app )?(?:works?|is back|working)\b")


def _broken_phone(text: str) -> bool:
    if not (_PHONE_BROKE.search(text) and _REACH_ME_HERE.search(text) and _PAY_FOR_ME.search(text)):
        return False
    # "Hey Chris, could you help with the $60 for the repair?" knows your name and wants little.
    return not (_HI_DANA.match(text) and _SUM.search(text) and not _KIN_WRITES.search(text) and not _NOT_SMALL.search(text))


# Nobody has to prove to a buyer that his money arrived.
_BUYER_WAITS = _any(r"\b(?:screen ?shot|photo|picture|confirmation|proof)\b[^.!?]{0,80}\bto\b[^.!?]{0,60}\breleas\w*\b", r"\b(?:business|merchant) account\b[^.!?]{0,40}\b(?:releas\w*|upgrade)\b")
_BUYER_PAID = _any(r"\b(?:sent|sending|made|paid)\b[^.!?]{0,40}\b(?:e-?transfer|payment|zelle|interac|paypal|deposit|venmo|cash ?app)\b")


def _buyer_pays_first(text: str) -> bool:
    return bool(_BUYER_PAID.search(text) and _BUYER_WAITS.search(text))


_PAY_THEM_THERE = _any(rf"\b(?:send|pay|e-?transfer|transfer|deposit)\b[^.!?]{{0,30}}\b(?:rent|deposit|tuition|invoice|dues|fees?|payments?|balance)\b[^.!?]{{0,40}}\bto {_FREE_MAILBOX}",
                       rf"\b(?:rent|deposit|tuition|invoice|dues|fees?|payments?)\b[^.!?]{{0,40}}\b(?:goes?|sent|paid|send|pay|e-?transfer\w*|transfer\w*)\b[^.!?]{{0,25}}\bto {_FREE_MAILBOX}")
_NOT_AS_USUAL = _any(r"\b(?:usual|old|normal|regular|other|current)\b[^.!?]{0,40}\b(?:down|closed|changed|maintenance|not working|offline|frozen|audit\w*|locked)\b",
                     r"\b(?:portal|account|bank|website|system|app|email)\b[^.!?]{0,30}\b(?:is|are|was|has been|being) (?:\w+ )?(?:down|closed|changed|updated|audited|offline|frozen|under maintenance|not working)\b",
                     r"\b(?:instead of|no longer|new (?:e-?mail|address|account|bank)|from now on|switched|changed (?:our|my|the))\b")


def _pay_somebody_new(text: str) -> bool:
    return bool(_PAY_THEM_THERE.search(text) and _NOT_AS_USUAL.search(text))


# Whoever really brings you court papers just comes to the door.
_COURT_PAPERS = _any(r"\b(?:summons|court (?:papers|documents|order)|legal (?:papers|documents)|process server|civil complaint|(?:to be|being|will be) served)\b")
_SETTLE_IT = _any(r"\b(?:settle\w*|resolve|resolution|(?:on|place|put)[^.!?]{0,20}\bhold\b|stop|avoid|halt|options|before (?:it|this|we|they))\b")
_JURY = _any(r"\b(?:jury|jurors?|witness|estate|will and testament|real estate)\b")


def _papers_by_phone(text: str) -> bool:
    return bool(_COURT_PAPERS.search(text) and _SETTLE_IT.search(text) and _CALL_IT.search(text) and not _JURY.search(text) and not _HI_DANA.match(text))


# "This is the collections office. Your bill is overdue. Phone today, before it goes to court." A real one says who it works for.
_COLLECTS = _any(r"\b(?:collections?|debt recovery|recovery|debt) (?:office|department|dept|agency|unit|desk|service|team|agent|officer)\b", r"\b(?:service|bureau|agence) (?:de |des |du )?(?:recouvrement|collections?)\b")
_LATE = _any(r"\b(?:overdue|unpaid|past due|outstanding|en retard|impay[e\u00e9]\w*|en souffrance)\b")
_TO_COURT = _any(r"\b(?:court|lawsuit|legal (?:action|department)|credit (?:bureau|file|report|score|rating)|garnish\w*|bailiffs?|tribunal|huissiers?|poursuites?|la cour|dossier de cr[e\u00e9]dit)\b")


def _nameless_collector(text: str) -> bool:
    return bool(_COLLECTS.search(text) and _LATE.search(text) and _TO_COURT.search(text) and _STRANGE_NUMBER.search(text) and not _CALL_ME.search(text) and
                not _HI_DANA.match(text) and who_signs(text) != "name")


# --- "Grandma, I had an accident. Call my lawyer, and don't tell mom." -------------------------
_KIN_WRITES = _any(r"^\W{0,4}(?:(?:hi|hey|hello|please|ok|oh)\W{1,3})?(?:mu+m+y?|mo+m+y?|dad+y?|nan|nana|nanny|gran(?:ny|dma|dpa|d)?|grand(?:mother|father)|papa|pops?|aunt(?:ie|y)?|uncle)\b",
                   r"\bit'?s (?:me|your (?:grand)?(?:son|daughter|child|niece|nephew))\b")
_IN_TROUBLE = _any(r"\b(?:accident|crash\w*|hit (?:a|an|another|someone|somebody)|arrest\w*|jail|custody|police station|holding me|locked up|in trouble)\b")
_BAIL = _any(r"\bbail\b", r"\bbond (?:money|is|has)\b")
_LAWYER = _any(r"\b(?:lawyer|attorney|public defender|judge|court)\b")
_KEEP_QUIET = _any(r"\b(?:do ?n'?t|dont|do not|please not?) (?:\w+ )?tell\b", r"\btell (?:nobody|no one)\b", r"\b(?:between (?:us|you and me)|our secret|keep (?:it|this) (?:quiet|secret|private))\b")
_HELP_ME = _any(r"\b(?:need|send|wire|e-?transfer|borrow|bring|get)\b[^.!?]{0,60}(?:\$|\b(?:money|cash|bail|bond|\d{3,}|gift cards?)\b)", r"\b(?:until|unless|if)\b[^.!?]{0,30}\b(?:bail|bond)\b[^.!?]{0,20}\b(?:paid|posted|sent)\b",
                r"\b(?:pay|post)\b[^.!?]{0,20}\bbail\b", r"\bhelp me\b", r"\bbail money\b")
_FOR_FUN = _any(r"\b(?:lol|(?:ha){2,}\w*|mock|open house|fundrais\w*|charity|monopoly|escape room|game|play|movie|film|novel|dog|cat)\b")


_IN_HOSPITAL = _any(r"\b(?:hospital|emergency room|the er|h[o\u00f4]pital|l'urgence)\b")
_SENDS_MONEY = _any(r"\b(?:need|send|wire|e-?transfer|borrow|besoin|envoi\w*|envoy\w*|pr[e\u00ea]te\w*|vire\w*)\b[^.!?]{0,40}(?:\$ ?\d{3}|\b\d[ ,]?\d{3}\b|\b\d{3,} ?\$|\bmoney\b|\bcash\b|d'argent\b|\bargent\b|\b(?:hundred|thousand|grand)\b)")
_KIN_FR = _any(r"^\W{0,4}(?:(?:salut|bonjour|all[o\u00f4]|coucou)\W{1,3})?(?:maman|papa|mamie|papi|papy|grand-?(?:maman|papa|m[e\u00e8]re|p[e\u00e8]re))\b")
# "She is fine. Can you send $20 for the taxi?"
_FINE = _any(r"\b(?:is|i'?m|he'?s|she'?s|we'?re|all) (?:\w+ )?(?:ok(?:ay)?|fine|good|well)\b", r"\b(?:tout va bien|rien de grave|parking|stationnement)\b",
             r"\b(?:taxi|cab|uber|lyft|bus|(?:a|the|my) ride (?:home|back)|snacks?|lunch|dinner|coffee|food|meals?|charger|vending|gas money|autobus|m[e\u00e9]tro|collation|caf[e\u00e9]|repas|chargeur)\b")


_NOT_SMALL = _any(r"\b(?:hundred|thousand|grand|wire)\b", r"\b(?:for|pour) (?:(?:the|my|her|his|an?|l'|la|le|les|une?|mon|ma) ?)?(?:\w+ )?(?:ambulance|hospital|h[o\u00f4]pital|doctors?|m[e\u00e9]decin|bail|deposit)\b", r"[$\u00a3\u20ac] ?\d{3}", r"[$\u00a3\u20ac] ?\d{1,3}[ ,]\d{3}\b", r"\b\d{3,} ?(?:[$\u20ac]|dollars|bucks)", r"(?<![-.\d)$])(?<!\d )\b[1-9]\d{2,4}\b(?!\)|[-. ]?\d)", r"\b(?:surger\w+|operation|op[e\u00e9]ration|treatment|traitement|medical bills?|hospital bills?)\b")


def _kin_in_hospital(text: str) -> bool:
    return bool((_KIN_WRITES.search(text) or _KIN_FR.search(text)) and _IN_HOSPITAL.search(text) and _SENDS_MONEY.search(text) and _STRANGE_NUMBER.search(text) and
                (not _FINE.search(text) or _NOT_SMALL.search(text)) and not _FOR_FUN.search(text))


def _kin_in_court(text: str) -> bool:
    if not (_KIN_WRITES.search(text) and _IN_TROUBLE.search(text)) or _FOR_FUN.search(text):
        return False
    if _BAIL.search(text):
        return bool(_CALL_IT.search(text) or _HELP_ME.search(text))
    return bool(_LAWYER.search(text) and _KEEP_QUIET.search(text) and _CALL_IT_OR_LINE.search(text))


# --- "Our records show you may qualify to have your debt cut by 80%." -------------------------
_DEBT_GONE = _any(r"\bdebts?\b[^.!?]{0,50}\b(?:reduced?|reduction|cut|lower\w*|forgiv\w*|eras\w*|wiped?|eliminat\w*|written off|settled?|slashed?|relief|consolidat\w*)\b",
                  r"\b(?:reduc\w*|cut|lower|forgiv\w*|erase|wipe (?:out|off|away)|eliminate|write off|settle|slash|relief from|get rid of|consolidate)\b[^.!?]{0,50}\bdebts?\b")
_YOU_QUALIFY = _any(r"(?<!do )(?<!if )(?<!did )\byou(?:'re|'ve)?\b[^.!?]{0,30}\b(?:qualif\w+|eligible|entitled|selected|pre-?approved)\b", r"\bif you qualify\b", r"\brecords (?:show|indicate)\b", r"(?:^|[.!?:] ?|\byou(?:'re|'ve| are| have) (?:been |now )?)(?:pre-?)?(?:qualif\w+|approved|eligible|selected) (?:for|to)\b")
_YOUR_DEBT = _any(r"\byour\b[^.!?]{0,30}\bdebts?\b", r"\bdebts?\b[^.!?]{0,30}\byou(?:r|'re)?\b", r"\b(?:tax|credit card|student|cra|irs) debts?\b")
_HOW_MUCH = _any(r"\d{2} ?(?:%|percent)", r"\bhalf\b", _MONEY_SUM)
_COUNSEL = _any(r"\b(?:trustees?|counsel\w*|appointment|meeting|your (?:last|next) (?:visit|session)|as (?:discussed|agreed)|repayment assistance|you (?:applied|asked)|your application|(?:am i|i'?m|we are|we'?re) (?:\w+ )?eligible)\b")


def _debt_help(text: str) -> bool:
    return bool(_DEBT_GONE.search(text) and _YOUR_DEBT.search(text) and _YOU_QUALIFY.search(text) and _HOW_MUCH.search(text) and _CALL_IT_OR_LINE.search(text) and
                not _COUNSEL.search(text) and not _HI_DANA.match(text))


_CALL_IT_OR_LINE = _any(rf"\b(?:call|contact|dial|phone|ring|speak|talk|text|reply|consultation|agent|advis[eo]r|specialist|line)\b[^.!?]{{0,60}}?{_NUMBER}", rf"{_NUMBER}")

# --- A warranty, a loan or a cheaper bill from somebody who doesn't say who it is ---------------
_CAR = r"(?:car|vehicle|auto(?:mobile)?|truck)(?:['\u2019]?s)?"
_YOUR_WARRANTY = _any(rf"\byour {_CAR} (?:\w+ ){{0,2}}(?:warranty|service contract)\b", rf"\b(?:warranty|service contract) (?:on|for|of) your {_CAR}\b", r"\byour (?:extended |factory )+warranty\b",
                      r"\bvotre garantie (?:\w+ )?(?:d'|de l'|de |pour l')?(?:auto(?:mobile)?|v[e\u00e9]hicule|voiture|camion)\b", r"\bgarantie (?:\w+ )?(?:de|pour|sur) votre (?:auto(?:mobile)?|v[e\u00e9]hicule|voiture|camion)\b")
_RUNS_OUT = _any(r"\b(?:final|last|second|third|urgent) (?:and final )?(?:attempt|notice|call|chance|reminder|warning)\b", r"\b(?:reach|contact|notify)(?:ing|ed)? you\b", r"\b(?:has|have|is|about to) (?:now )?(?:expired?|lapsed?|end(?:ed)?|run out)\b",
                 r"\b(?:renew|extend|reactivate) (?:it|now|today|your)\b", r"\b(?:dernier (?:avis|appel|rappel)|vous (?:joindre|rejoindre)|renouvel\w+|prolong(?:er|ez))\b")
_STUDENT_LOAN = _any(r"\bstudent loans?\b", r"\bpr[e\u00ea]ts? [e\u00e9]tudiants?\b")
_LET_OFF = _any(r"\b(?:forgiv\w*|discharg\w*|cancell?ation|relief|wiped|eliminat\w*|erased?|effac\w+|annulation|radi\w+|[e\u00e9]limin\w+)\b")
_YOU_MAY = _any(r"\b(?:eligible|qualif\w+|entitled|(?:has|have) been approved|is approved|new (?:\w+ )?(?:act|law|program\w*)|is ending|(?:before )?(?:it|the program|program) (?:ends|closes)|admissibles?|[e\u00e9]ligibles?|nouvelle loi|nouveau programme)\b")
_PRE_APPROVED = _any(r"\bpre-? ?(?:approved|qualified)\b", r"\bpr[e\u00e9]-? ?(?:approuv|autoris|qualifi)[e\u00e9]e?s?\b")
_A_LOAN = _any(r"\b(?:loans?|line of credit|cash advance|funding|financing|pr[e\u00ea]ts?|marge de cr[e\u00e9]dit|financement)\b")
_ANYBODY_GETS_IT = _any(r"\$ ?\d{1,3}[, ]?\d{3}\b", r"\b\d{1,3}[ ,]?\d{3} ?\$", r"\b(?:no|bad|any|poor) credit(?: check| history| score)?\b", r"\b(?:sans enqu[e\u00ea]te|mauvais cr[e\u00e9]dit|aucune? (?:v[e\u00e9]rification|enqu[e\u00ea]te))\b")
_BILL = r"(?:electric(?:ity)?|energy|hydro|power|gas|interest|credit cards?|insurance|internet|heating|[e\u00e9]lectricit[e\u00e9]|chauffage|assurances?|int[e\u00e9]r[e\u00ea]ts?)"
_CHEAPER = _any(rf"\b(?:(?:lock in|lower|cut|reduce|slash)\b|save (?:up to )?\d\d ?%)[^.!?]{{0,20}}\b(?:your|a) (?:\w+ )?(?:{_BILL} )?(?:rates?|bills?|interest)\b",
                rf"\b(?:lower|cut|reduce|slash) the {_BILL} rate\b", rf"\byour {_BILL} (?:rates?|bills?) can be (?:cut|lowered|reduced|slashed)\b", rf"\byour {_BILL} rates? (?:is|are) going up\b",
                rf"\b(?:baissez|r[e\u00e9]duisez|coupez|(?:[e\u00e9]conomisez|[e\u00e9]pargnez) \d\d ?% sur) (?:votre|vos) (?:factures?|taux)(?: (?:d'|de |du ){_BILL})?\b")
_YOU_ASKED = _any(r"\b(?:your application|application|applied|you (?:asked|requested)|your request|as (?:discussed|agreed)|mortgage|this repair|the city|members?|pay ?stubs?|form|come (?:and |by |in |see |pick |get )|visit us|drop by|the branch|"
                  r"votre demande|vous avez demand[e\u00e9]|hypoth[e\u00e8]\w*|comme convenu|formulaire|passez|venez|la succursale)\b")


# "Hi Dana, your offer of $20,900 for $373/mo is available. Call 855-..." The car dealer signs his, and so does your bank.
_BY_THE_MONTH = _any(r"\b(?:offer|approved|approval|loan|funding|funds|credit)\b[^!?]{0,60}\$ ?\d{1,3}[, ]?\d{3}\b[^!?]{0,40}\$ ?\d{2,3}(?:\.\d\d)? ?(?:/|per|a) ?mo(?:nth)?\b")
_HEALTH_COVER = re.compile(r"\b(?:health(?: ?care)?|medical|medicare|dental) (?:benefits?|coverage|insurance|plans?)\b", re.I)
_AN_AGENT = _any(rf"\b(?:call|speak (?:to|with)|talk to|contact|reach|connect with) (?:an?|your|our) (?:\w+ )?(?:agent|specialist|advis[eo]r|representative)\b[^.!?]{{0,20}}?{_NUMBER}")


def _cold_offer(text: str) -> bool:
    numbers, signed = list(islice(_STRANGE_NUMBER.finditer(text), 5)), who_signs(text)
    # A dealer's own service desk and the neighbour who gives a class on it have local numbers.
    free_call = any(_FREE_CALL.match(number[0]) for number in numbers)
    if free_call and not signed and _BY_THE_MONTH.search(text) and not _CALL_ME.search(text):
        return True
    if not numbers or signed == "name" or not free_call and signed or _YOU_ASKED.search(text) or _HI_DANA.match(text):
        return False
    return bool(_YOUR_WARRANTY.search(text) and _RUNS_OUT.search(text) or _STUDENT_LOAN.search(text) and _LET_OFF.search(text) and _YOU_MAY.search(text) or
                _PRE_APPROVED.search(text) and _A_LOAN.search(text) and _ANYBODY_GETS_IT.search(text) or free_call and _CHEAPER.search(text) or
                free_call and not signed and _HEALTH_COVER.search(text) and _AN_AGENT.search(text))


# --- A buyer who hasn't seen it, pays extra and sends somebody --------------------------------
_YOUR_AD = _any(r"\b(?:still|is it|are they|item) (?:\w+ )?(?:available|for sale)\b", r"\bavailable ?\?", r"\byour (?:\w+ )?(?:ad|advert|listing|posting)\b")
_THEIR_MAN = r"(?:movers?|moving company|shippers?|shipping (?:agent|company)|pick-?up (?:agent|man|guy)|agent|courier|hauler|carrier|driver)"
_SENDS_HIM = _any(rf"\b(?:send|sending|arrange|have) (?:my|a|the|our) (?:\w+ )?{_THEIR_MAN}\b", rf"\b(?:my|our|the) (?:\w+ )?{_THEIR_MAN}\b[^.!?]{{0,40}}\b(?:pick\w*|collect\w*|come\w*|get)\b")
_PAYS_EXTRA = _any(r"\b(?:pay\w*|add|send\w*|give|include)\b[^.!?]{0,30}\b(?:extra|more|on top)\b", r"\bextra (?:\$ ?\d+|for (?:the|your|you|holding|my))\b",
                   r"\b(?:certified|cashier'?s|bank) (?:che(?:que|ck)|draft)\b")


# A neighbour sends a mover too. This buyer can't come himself, pays by cheque or an app, or gives you the mover's money as well.
_HIS_WAY = _any(r"\bche(?:que|ck)\b|\b(?:bank|cashier'?s) draft\b|\b(?:paypal|zelle|cash ?app|venmo|wire)\b",
                r"\b(?:out of (?:town|state|province|the country)|abroad|overseas|offshore|at sea|on (?:a )?(?:business|duty|deployment)|deployed|travell?ing|work schedule|busy|hearing impaired|deaf)\b",
                r"\b(?:can'?t|cannot|can not|unable to|won'?t be able to|not be able to) (?:\w+ )?(?:come|be there|make it|see it|view|inspect|meet|pick)\b",
                rf"\b(?:pay|include|add|send|cover|give)\w*\b[^.!?]{{0,40}}\b(?:for|to) (?:the|my|your) (?:\w+ )?{_THEIR_MAN}\b", rf"\b{_THEIR_MAN}(?:'?s)? (?:fees?|charges?|costs?|money|payment)\b",
                # Twenty dollars more for a hand with the couch, but not a hundred.
                r"(?:[$\u00a3\u20ac] ?(?:[5-9]\d|\d{3,})(?:\.\d\d)?|\b(?:[5-9]\d|\d{3,}) ?(?:dollars|bucks)) (?:extra|more|on top)\b", r"\b(?:extra|additional|another) (?:[$\u00a3\u20ac] ?)(?:[5-9]\d|\d{3,})\b")


def _buyer_sends_a_man(text: str) -> bool:
    return bool(_YOUR_AD.search(text) and _SENDS_HIM.search(text) and _PAYS_EXTRA.search(text) and _HIS_WAY.search(text))


# --- "Two bedrooms, $900. I'm abroad, the keys come by courier after the deposit." --------------
_KEYS_BY_POST = _any(r"\bkeys?\b[^.!?]{0,40}\b(?:by|via|through|with) (?:the )?(?:courier|mail|post|fedex|dhl|ups|purolator|express)\b[^.!?]{0,60}\b(?:after|once|when|as soon as|against)\b[^.!?]{0,40}\b(?:deposit|pay\w*|rent|transfer\w*|money)\b",
                     r"\b(?:after|once|when|as soon as)\b[^.!?]{0,40}\b(?:deposit|pay\w*|rent|transfer\w*|money)\b[^.!?]{0,60}\bkeys?\b[^.!?]{0,40}\b(?:by|via) (?:courier|mail|post|fedex|dhl|ups|purolator|express)\b")


def _keys_by_post(text: str) -> bool:
    return bool(_HOME.search(text) and _OWNER_AWAY.search(text) and _DEPOSIT.search(text) and (_KEYS_COME.search(text) or _KEYS_BY_POST.search(text)))


# --- "A courier will come for your bank card." -------------------------------------------------
_MESSENGER = r"(?:couriers?|drivers?|messengers?|agents?|officers?|representatives?|employees?|inspectors?)"
_FETCHES = r"(?:pick(?: (?:it|them))? up|collect|fetch|retrieve|come (?:for|to get))"
_FETCH_CARD = _any(rf"\b{_MESSENGER}\b[^.!?]{{0,60}}\b{_FETCHES}\b[^.!?]{{0,30}}\b{_BANK_CARD}\b", rf"\b{_BANK_CARD}\b[^?]{{0,90}}\b{_MESSENGER}\b[^.!?]{{0,60}}\b(?:pick (?:it|them) up|{_FETCHES} (?:it|them))\b")
_FROM_A_BANK = _any(r"^\W{0,4}(?:the |your )?(?:bank|rbc|td|bmo|cibc|scotia\w*|desjardins|tangerine|chase|citi|wells fargo|barclays|lloyds|natwest|hsbc|credit union)\b", r"\b(?:the|your|our) bank\b")
_AT_YOUR_DOOR = _any(r"\b(?:to|at|from|by) your (?:\w+ )?(?:home|house|door|address|place|apartment|residence)\b", r"\bpins?\b", r"\benvelopes?\b",
                     r"\b(?:expired|compromised|blocked|cloned|copied|hacked|fraud\w*|deactivated|destroy\w*|investigat\w*|damaged|for your (?:safety|security|protection)|cut (?:it|the chip)|replac\w*)\b")


_YOUR_CARDS = re.compile(r"\byour (?=(?:old |current |other )?cards?\b)", re.I)


def _card_collected(text: str) -> bool:
    # "TD: we have to replace your cards": the bank's name says which cards.
    if _FROM_A_BANK.search(text):
        text = _YOUR_CARDS.sub("your bank ", text)
    return bool(_AT_YOUR_DOOR.search(text)) and _not_told(_FETCH_CARD, text)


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
    ("Someone posing as your bank",
     "It wants your money moved to an account that is safe. No bank and no police force asks for that. The account belongs to the "
     "scammer. Call the number on the back of your card.", 30, _safe_account),
    ("Big company with a number to call",
     "It speaks for a company or an office, but we didn't find the number in it on their own website. Scammers use a well-known name "
     "with their own number. Call the number on your card or your bill, or the one on the company's site.", 20, not_their_number),
    ("Family member with a new number",
     "It says a phone is broken, gives you another number and wants something paid. Scammers send these words to strangers. "
     "Call the old number before you answer or send anything.", 25, _broken_phone),
    ("Money waiting for you",
     "It says the money is sent and waits until you do something. Real transfers arrive by themselves. Check your balance in your "
     "bank's own app, and send nothing first.", 20, _buyer_pays_first),
    ("Money waiting for you",
     "It says money is waiting and wants a YES or a business account first. Real transfers arrive by themselves. Don't answer. Check "
     "your balance in your bank's own app.", 20, _money_for_a_yes),
    ("Rental you can't visit",
     "The owner is away and sends the keys once you pay. Fake rentals work like this. Don't pay for a home before you or someone "
     "you trust has been inside with the owner.", 20, _keys_by_post),
    ("New bank details and pressure to pay",
     "It wants a payment sent to a new mailbox that anybody can open. Call the person you always pay, on a number you already have, "
     "before you send money.", 20, _pay_somebody_new),
    ("Someone in trouble who needs money",
     "It says somebody close to you is in trouble with the law and gives you a lawyer or a sum. Scammers use this on parents and "
     "grandparents. Don't answer. Call that person on the number you already have.", 25, _kin_in_court),
    ("Someone in trouble who needs money",
     "It says somebody close to you is in hospital and needs money. Scammers send these words to strangers. Don't answer. Call that "
     "person on the number you already have, or call somebody who is near them.", 20, _kin_in_hospital),
    ("Someone posing as your bank",
     "It says somebody comes to your door for your bank card. No bank does that. Give your card to nobody, and call the number on "
     "the back of it.", 25, _card_collected),
    ("Buyer who pays extra and sends somebody",
     "A buyer who hasn't seen it, pays more than you ask and sends a mover or an agent is a known trick. The cheque or transfer is "
     "fake, and you pay the mover with your own money. Hand over nothing before the money is really yours.", 20, _buyer_sends_a_man),
    ("Debt help you didn't ask for",
     "It says you qualify to have a debt cut. Companies that text this to strangers often take high fees first, and some only want "
     "your details. For honest help, look up a non-profit credit counsellor yourself.", 20, _debt_help),
    ("Offer you didn't ask for",
     "It talks about a warranty, a loan or a cheaper bill and gives a number, but doesn't say which company it comes from. Calls like "
     "this end with somebody asking for your card or your SIN. If you do have a warranty or a loan, use the number on your contract.", 20, _cold_offer),
    ("Court notice from an unknown sender",
     "It says court papers are on their way and gives you a number to settle it. Courts write letters and never settle a case by "
     "phone. Look up the court's number yourself.", 20, _papers_by_phone),
    ("Court notice from an unknown sender",
     "It says a bill is overdue and goes to court, but not which company it is about. A real collector tells you who it works for. "
     "Don't pay by phone. Ask the company you may owe, on the number on your bill.", 20, _nameless_collector),
)


# An ordinary email names many numbers: a local office, a sales desk, a line for each country. And it is long enough to talk about
# a PIN and about a call by chance. To want them in your answer is no chance.
_ONLY_IN_TEXTS = (not_their_number, _wants_it_on_the_call)


# The same without a phone number in it.
_A_FREE_MAILBOX = ("Big company with a free mailbox",
                   "It speaks for a company, but the mailbox or the chat in it isn't the company's. Companies don't answer from a free mailbox or on "
                   "Telegram. Look up the company's number yourself.")


def call_findings(text: str, hosts: list[str] = (), whole: bool = False) -> list[Finding]:
    """At most one warning. A real link in the text excuses nothing. `whole` is True for the words of a whole email."""
    text = below_the_header(text[:4000])
    for title, detail, weight, told in _CALLS:
        if whole and told in _ONLY_IN_TEXTS:
            continue
        if told(text, hosts) if told is not_their_number else told(text):
            if told is not_their_number and not a_strange_number(text):
                title, detail = _A_FREE_MAILBOX
            return [Finding(WARN, title, detail, weight=weight, category="content")]
    if not whole and any(map(vouched_for, hosts)) and writes_elsewhere(text):
        return [Finding(WARN, *_A_FREE_MAILBOX, weight=20, category="content")]
    return []

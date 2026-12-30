"""Scam emails that are just a letter: no link, no attachment, only a request.

Someone needs gift cards for a client, has a new bank account for their salary,
has a video of you, or pays far too well for easy work. The sender checks and
the link checks have little to go on there, so these read for the whole story:
what is asked, and the reason you can't check it another way.

Friends, shops and real colleagues use the same words. So a story needs all of
its parts, what a warning says about these scams isn't counted, and what colleagues
ask each other is left alone when the email is proven to come from your own company.
"""

from __future__ import annotations

import re
from dataclasses import replace
from functools import lru_cache

from .auth import FREEMAIL
from .disguise import reveal
from .models import BAD, WARN, Finding
from .parser import ParsedEmail
from .stories import _CHAT_APP, _any, _flat, _near, _parts
from .urlscan import _registered_domain

# Characters read at once: a longer email is read in pieces that overlap by half.
_LETTER = 2500
_LONG_LETTER = 8000   # threats go on for longer
_NOTE = 700           # "Are you at your desk?" is only ever a few lines

# The last line of a newsletter.
_MAILING = _any(r"\bunsubscribe\b", r"\bview (?:this|it) in (?:your |a )?browser\b",
                r"\b(?:manage|update) (?:your )?(?:e-?mail )?preferences\b", r"\bopt[- ]?out\b")
# The police, a bank or a colleague telling you about one of these.
_WARNS_YOU = _any(r"\b(?:fraud|scam|phishing) (?:warning|alert|awareness)\b",
                  r"(?<!you )\b(?:don't|do not|never) (?:pay(?: (?:it|them|anything|up))?|send (?:them |anyone |any )?"
                  r"(?:money|bitcoins?|gift ?cards?|codes?))(?=[.,;:!]| and\b| or\b|$)",
                  # "If you think it is a bluff" is the blackmailer.
                  r"(?:^|(?<=[.!?:;\"'\n])|(?<=[.!?:;\"'\n] ))(?:it|this|that)(?:'s| is) (?:just |only |all )?a (?:bluff|hoax|scam)\b",
                  r"\bthere (?:is|was) no (?:video|recording|footage)\b")
# Such a warning also repeats what the scammer says. "Scammers say they filmed you",
_RETOLD = _any(r"\b(?:scammers?|fraudsters?|criminals?|thieves|crooks|impostors?|imposters?|blackmailers?|extortionists?)\b",
               r"\b(?:police|victims?)\b[^.!?\n]{0,20}\b(?:say|warn|advise|report|describe|lost|are told)\b",
               r"\b(?:e-?mails?|messages?|letters?|texts?|senders?|callers?|they|he|she|it|someone|somebody)\b[^.!?\n]{0,30}"
               r"\b(?:says?|saying|claim(?:s|ing)?|threaten(?:s|ing)?|pretend(?:s|ing)?|demand(?:s|ing)?)\b")
# and: the email says "I filmed you".
_QUOTED = re.compile(r"(?::|\b(?:says?|said|saying|reads?|claims?|claiming|like|example|subject|wording)\b[^.!?\"\u201c\n]{0,30})"
                     r"\s?[\"\u201c][^\"\u201c\u201d]{1,1500}[\"\u201d]", re.I)
_STOPS = re.compile(r"[.!?\n]")
# A line that ends early is over. A longer one goes on below, where a mail program broke it.
_BREAK = "\ue000"     # stands for that end while the text is made one line
_LINE_END = re.compile(r"(?m)^(.{0,50})$\n|\n[^\S\n]*\n")
_SUM = r"(?:[$£€] ?\d|\b\d[\d,.]{0,9} ?(?:usd|cad|gbp|eur|dollars|euros|pounds)\b)"

# --- a threat to share a video ----------------------------------------------

_COIN = r"(?:bitcoins?|btc|litecoin|monero|usdt|ethereum|crypto(?:currency)?)"
_THREAT = (
    # someone got in,
    _any(r"\b(?:i|we)(?:'ve| have| had| also|'m| am| was| were)?(?: \w+){0,3} (?:hacked|infected|cracked|installed|planted|put|"
         r"uploaded|recorded|filmed|captured|monitor\w*|watch\w*|copied|downloaded|collected)\b[^.!?]{0,80}\byour?\b",
         r"\b(?:i|we)(?:'ve| have)?(?: \w+){0,2} (?:access|control)\b[^.!?]{0,40}\byour?\b", r"\bi know your? (?:\w+ )?password\b",
         r"\byour (?:device|computer|phone|system|account|operating system)\b[^.!?]{0,40}\b(?:hacked|infected|under my control)\b"),
    # saw something,
    _any(r"\b(?:webcam|camera|microphone|video|footage|record(?:ed|ings?)|screen ?shots?|malware|trojan|virus|spyware|hacked|password|"
         r"adult|porn\w*|masturbat\w*|intimate|nudes?|explicit)\b"),
    # and will show everybody,
    _any(r"\b(?:send|sent|share|post|publish|release|forward|distribute|leak|upload|expose|goes|go|spread|reach|see|receive|get)\b"
         r"[^.!?]{0,80}\b(?:contacts?|contact list|friends|family|relatives|colleagues|co-?workers|everyone|people you know|followers|"
         r"social (?:media|networks?)|the internet)\b",
         r"\b(?:contacts?|friends|family|relatives|colleagues|co-?workers|everyone|people you know)\b[^.!?]{0,60}\b(?:will|would|gets?|to) "
         r"(?:see|receive|get|watch|know)\b"),
    # unless you pay
    _any(r"\b(?:otherwise|unless|or (?:else|i|we|your|all|every\w+)|if you (?:don't|do not|ignore|refuse|fail|pay|want me))\b",
         r"\b(?:\d{1,3}|one|two|three|four|five|seven) ?(?:hours?|days?)\b",
         r"\b(?:i|we)(?:'ll| will) (?:delete|erase|destroy|publish|send|share|release|post)\b"),
    # in crypto.
    _any(rf"\b(?:send|pay|transfer|deposit)\b[^!?]{{0,100}}\b{_COIN}\b", rf"\b{_COIN} (?:wallet|address)\b",
         r"\b(?:bc1[a-z0-9]{25,60}|[13][1-9a-km-z]{25,34}|0x[a-f0-9]{40})\b"),
)

# Without one of these there is no such threat, and most mail has none.
_PAYS_IN = _any(rf"\b(?:{_COIN}|bc1|[13][1-9a-km-z]{{25}}|0x[a-f0-9]{{40}})")

# --- somebody who can't be called --------------------------------------------

_BUSY = _any(
    r"\b(?:in|into|at|entering) (?:a |an |another |back[- ]to[- ]back |several |some )?(?:\w+ )?(?:meetings?|conference(?: call)?|seminar)\b",
    r"\b(?:can(?:'t|not| not)|unable to|not able to|won't be able to) (?:talk|call|speak|(?:take|receive|answer|pick up)"
    r"(?: \w+){0,2} calls?)\b", r"\bno (?:phone )?calls\b", r"\bdiscree?t\w*\b", r"\bkeep (?:it|this)(?: \w+)? confidential\b",
    r"\b(?:just|only|simply)\b[^.!?]{0,15}\b(?:reply|respond|write|e-?mail)\b[^.!?]{0,20}\b(?:e-?mail|here|back)\b",
    r"\b(?:send|give|drop|share|provide|what(?:'s| is)|forward)\b[^.!?]{0,25}\byour (?:\w+ )?(?:cell|mobile|phone|whats ?app)\b")
_AROUND = _any(r"\bare you (?:available|free|busy|at your desk|in the office|at the office|at work|around|on campus)\b",
               r"\b(?:if|when|once) you(?:'re| are) (?:available|free|at your desk|less busy|not busy)\b",
               r"\b(?:have|got|spare)(?: me)? a (?:moment|minute|second|sec)\b",
               r"\bavailable (?:at the moment|right now|now|today)\b")

_CARDS = (r"(?:(?:e-?)?gift ?cards?|gift (?:vouchers?|certificates?)|(?:apple|amazon|itunes|google play|steam|razer(?: gold)?|vanilla) "
          r"(?:gift |wallet )?cards?)")
_NAMES_CARDS = _any(rf"\b{_CARDS}\b")
_GET_THEM = _any(
    r"\b(?:(?:can|could|would|will) (?:you|u)|(?:need|want(?:ed)?|like)(?: (?:you|u))?|please|kindly|help me)\b[^.!?]{0,60}"
    r"\b(?:buy|purchase|pick up|grab|get(?! (?:back|in|to)\b))\b",
    rf"\bi(?: \w+)? (?:need|want) (?:some|a few|several|the|an?|\d{{1,2}})\b(?: \w+){{0,3}} {_CARDS}\b")
_CARD_SIGNS = (
    # who they are said to be for
    _any(r"\b(?:clients?|customers?|staffs?|employees?|team|colleagues?|volunteers?|partners?|friend's|cancer|"
         r"(?:my|a|his|her) (?:\w+ )?(?:niece|nephew|daughter|cousin))\b"),
    _any(r"\b(?:reimburse\w*|re-?fund you|pay(?:ing)? you back|pay back|repay|settle you|back to you)\b"),
    _any(r"\bscratch\w*\b", r"\b(?:pictures?|photos?|images?|snap\w*|copy|copies)\b[^.!?]{0,40}\b(?:cards?|codes?|back)\b",
         r"\b(?:send|e-?mail|text|read|forward|give)\b[^.!?]{0,40}\b(?:codes?|pins?|card numbers?)\b",
         r"\bback of (?:the |each |every )?cards?\b"),
    _any(r"\b(?:between us|surprise|keep (?:it|this) (?:quiet|secret|a secret|private)|do(?:n'?t| not) (?:tell|mention))\b"),
    _any(r"\b(?:travel\w*|out of town|hospital|can(?:'t|not) (?:do|get|buy) (?:it|this|that))\b"),
    _any(r"\b\d{2,3}\b[^.!?]{0,20}\b(?:each|apiece|denominations?|face value)\b", r"\bdenominations?\b", r"\b\d{1,2} (?:pieces|pcs)\b"),
    _any(r"\b(?:asap|urgent\w*|right (?:now|away)|as soon as (?:possible|you can)|immediately|how soon)\b"),
    _AROUND, _BUSY)

_CHIP_IN = _any(r"\b(?:chip(?:ping|ped)?|pitch(?:ing|ed)?) in\b", r"\bwhip[- ]round\b", r"\bcollecting (?:money|cash|for)\b", r"\b(?:a|our|the) collection for\b",
               r"\byou(?:'d| would)? (?:want|like|wish) to contribute\b")

_TASK = _any(r"\b(?:quick|small|little|urgent|personal|important) (?:tasks?|favou?r|errands?|request|assignment)\b",
             r"\b(?:tasks?|favou?r|errands?|assignment|requests?|something)\b[^.!?]{0,25}\b(?:for me|for you|from you|done|handled?|complete)\b",
             r"\b(?:handle|complete|run|carry out|help me with|assist me with|do) (?:a|an|some|this|me a|one)\b[^.!?]{0,20}"
             r"\b(?:tasks?|errands?|favou?r|request|assignment|transfer|payment)\b",
             r"\b(?:process|make|send|set up|initiate)\b[^.!?]{0,30}\b(?:wire|bank transfer|transfer|payment)\b",
             r"\bneed (?:a|your) (?:\w+ )?(?:favou?r|help|assistance)\b", r"\bi have an? (?:\w+ )?(?:request|task|errand|favou?r)\b")
# A friend says when they need you, or what for.
_WHEN = (r"(?:(?:mon|tues|wednes|thurs|fri|satur|sun)day|weekend|tonight|tomorrow|(?:this|next) week|this evening|"
         r"\d{1,2}(?::\d\d)? ?(?:am|pm)|\d{1,2}:\d\d)")
_CONCRETE = _any(
    rf"\bare you (?:\w+ )?(?:available|free|busy|around)\b[^.!?]{{0,40}}\b{_WHEN}\b", r"\b(?:request|favou?r|help) about (?:your|the|our)\b",
    r"\b(?:help|hand) (?:with|on|moving|fixing) (?:the|your|our|my|these|those) (?!(?:\w+ )?(?:tasks?|errands?|favou?r|request|assignment|"
    r"transfer|payment|purchase|matter)\b)\w+",
    r"\b(?:can|could|would|will) you (?:please |kindly |also |just |quickly )?(?!(?:please|kindly|also|just|quickly|reply|respond|e-?mail|text|"
    r"write|get back|let me|send|give|drop|handle|help|assist|do|run|complete|carry|process|make|confirm|spare|be|take)\b)\w+")
# But no friend has to ask for your number, keep it quiet or have you wire money.
_NO_FRIEND = _any(r"\b(?:send|give|drop|share|provide|what(?:'s| is)|forward)\b[^.!?]{0,25}\byour (?:\w+ )?(?:cell|mobile|phone|whats ?app)\b",
                  r"\bdiscree?t\w*\b", r"\b(?:process|make|send|set up|initiate)\b[^.!?]{0,30}\b(?:wire|bank transfer|transfer)\b")

_WAGE = r"(?:direct ?deposits?|payroll|pay ?checks?|salary|wages)"
_MY_WAGE = _any(rf"\bmy (?:\w+ ){{0,6}}{_WAGE}\b")
_NEW_BANK = _any(
    r"\b(?:new|different|another) (?:\w+ ){0,2}(?:banks?|accounts?)\b", r"\b(?:changed|switched|moved|changing|switching) (?:my )?(?:\w+ )?banks?\b",
    r"\b(?:updat|chang|switch|modif|edit|amend|replac)\w*\b[^.!?]{0,40}\b(?:direct ?deposits?|bank(?:ing)? (?:account|details|info\w*)|"
    r"(?:payroll|salary|deposit) (?:account|details|info\w*))\b")
_ASKS = _any(r"\b(?:(?:can|could|would|will) (?:you|we|i|this|it|the change)|please|kindly|i(?:'d| would) like|i (?:want|need|wish)|need to)\b"
             r"[^.!?]{0,90}\b(?:updat|chang|switch|modif|edit|amend|replac|redirect|effective|set up|paid (?:in|on)?to)\w*",
             r"\bwhat (?:details|info\w*|is required|do you need)\b")

# --- easy money ----------------------------------------------------------------

_WORK = _any(r"\b(?:jobs?|positions?|vacanc\w+|hiring|recruit\w*|employment|part[- ]?time|personal assistant|remote(?:ly)?|"
             r"work(?:ing)? from home|opening|mystery shopp\w+|secret shopp\w+|tasks?)\b")
_PER_DAY = _any(r"(?:[$£€] ?\d[\d,.]{0,9}|\b\d[\d,.]{0,9} ?(?:usd|cad|gbp|eur|dollars|pounds|euros)\b).{0,30}"
                r"(?:/ ?(?:day|week|wk)|\b(?:(?:a|per|every|each) (?:day|week|task)|daily|weekly)\b)",
                r"\b(?:daily|weekly)\b.{0,30}\b(?:salary|wages?|income|pay\w*|earn\w*|stipend)\b.{0,30}\d",
                r"\b(?:earn|make|get|paid)\b.{0,30}\d[\d,.]{0,9}.{0,25}\b(?:daily|weekly|(?:a|per|every|each) (?:day|week))\b")
_ANY_PAY = _any(_SUM, r"\b(?:pay(?:s|ing|ment|out)?s?|paid|earn\w*|salary|wages?|income|commissions?|cash|money)\b")
_EASY = (
    _any(r"\b(?:remote(?:ly)?|online|from home|home[- ]based)\b"),
    _any(r"\b\d{1,2}(?: ?(?:-|to) ?\d{1,2})? ?(?:minutes?|mins?|hours?) (?:a|per|each|every|of)\b"),
    _any(r"\bno (?:\w+ )?experience\b", r"\bexperience (?:is )?not (?:needed|required)\b"),
    _any(r"\b(?:simple|easy) (?:\w+ )?(?:tasks?|work|jobs?)\b", r"\b(?:like and|rate|review\w*|boost\w*)\b[^.!?]{0,30}\b(?:products?|merchants?|apps?|"
         r"hotels?|ratings?)\b", r"\bproduct review\w*\b", r"\boptimi[sz]\w+\b[^.!?]{0,20}\b(?:orders?|tasks?)\b", r"\bdata entry\b"),
    _any(r"\bcommissions?\b", r"\bpaid (?:the )?(?:same day|daily|instantly)\b"),
    _any(r"\b(?:spare|free) time\b", r"\bflexible\b", r"\bon your (?:own )?phone\b"),
)
# "Your first cheque comes on the 15th" is a wage.
_PAPER = r"(?:(?<!pay )(?<!void )(?<!voided )(?<!first )(?<!next )(?<!last )(?<!final )(?:checks?|cheques?)|money orders?|bank drafts?)"
_CHECK_FOR_YOU = _any(
    rf"\b(?:i|we|he|she|they|you)(?:'ll)?\b[^.!?]{{0,40}}\b(?:mail|send|sent|issued?|receive|get|print|provide|deposit)\b[^.!?]{{0,40}}\b{_PAPER}\b",
    rf"\b{_PAPER}\b[^.!?]{{0,60}}\b(?:be (?:mailed|sent|issued|delivered)|deposit)\b", rf"\bdeposit (?:it|the {_PAPER})\b")
_SPEND_IT = _any(rf"\b{_PAPER}\b[^.!?]{{0,60}}\b(?:buy|purchase|order|get)\b[^.!?]{{0,60}}\b(?:equipment|software|office|laptop|"
                 r"stationery)\b", r"\b(?:from|to|with) (?:our|my|the|an?) (?:\w+ )?vendors?\b(?! (?:form|team|portal|number|id)\b)",
                 r"\b(?:secret|mystery) shopp\w+", r"\b(?:send|forward|transfer|use|wire|pay|zelle)\b[^.!?]{0,20}\b(?:the rest|remaining|remainder)\b")
# "Nobody should ask you to deposit a check": advice about the trick, not the trick. Only that sentence is left out.
_CHECK_ADVICE = _any(
    rf"\b(?:nobody|no one|no (?:real|honest|legit\w*|genuine|actual) (?:employer|company|recruiter|business|job)s?)\b(?: \w+){{0,3}}? "
    rf"(?:asks?|sends?|mails?|wants?|will|would|should|is going to)\b[^.!?]{{0,60}}\b{_PAPER}", rf"\bnever (?:deposit|cash|accept)\b[^.!?]{{0,30}}\b{_PAPER}")
_ASSISTANT = _any(r"\bassistants?\b", r"\berrands?\b")
_OTHER_ADDRESS = _any(r"\b(?:alternat\w+|personal|private|non[- ]?(?:school|edu\w*|university|college|work)) e-?mail\b")

_TRADER = _any(rf"\b(?:invest\w*|trad(?:e|ing|er|ers)|forex|{_COIN})\b")
_PROFIT = _any(rf"\b(?:profits?|returns?|roi|earn\w*|made|withdr\w+|deliver\w*)\b[^.!?]{{0,60}}(?:{_SUM}|\d ?%)",
               rf"(?:{_SUM}|\d ?%)[^.!?]{{0,60}}\b(?:profits?|returns?|roi|in (?:just )?(?:a|one|\d+) (?:days?|weeks?))\b")
_SURE = _any(r"\bguarante\w+ (?:\w+ ){0,2}(?:profits?|returns?|income|earnings|roi)\b",
             r"\b(?:profits?|returns?|income|earnings)(?: (?:is|are|were|fully|always))* guaranteed\b",
             r"\bmy (?:account|fund|trading) manager\b", r"\bmy (?:\w+ )?(?:trader|trading coach|(?:trading|forex|crypto|bitcoin) mentor)\b",
             rf"\bmy mentor\b[^.!?]{{0,60}}\b(?:trad(?:e|es|ing)|forex|{_COIN})\b", r"\bexpert trader\b")
_WRITE_TO = _any(r"\b(?:add|contact|text|message|write|reach|join|dm|inbox|chat|talk)\b[^.!?]{0,60}\b(?:whats ?app|telegram|signal)\b",
                 r"\b(?:contact|text|message|write to|dm|inbox) (?:me|him|her|them|us)\b")

_LOAN_OFFER = _any(r"\b(?:need|want|looking for|require) (?:a |an |any )?(?:\w+ )?loans?\b", r"\bloan offer\b", r"\bprivate lender\b",
                   r"\b(?:i|we) (?:\w+ )?(?:offer|give(?: out)?|provide|grant)\b[^.!?]{0,40}\bloans?\b")
_LOAN_RATE = _any(r"\d ?%", r"\binterest rate\b", r"\bno credit check\b", r"\bcollateral\b")
_LOAN_FORM = (
    _any(r"\b(?:full|your) names?\b"), _any(r"\b(?:amount (?:needed|required)|loan amount)\b"), _any(r"\bduration\b"), _any(r"\bmonthly income\b"),
    _any(r"\b(?:phone|telephone|mobile) (?:number|no)\b"), _any(r"\b(?:occupation|country|gender|marital status)\b"))
_FEE_FIRST = _any(r"\bfees?\b[^.!?]{0,30}\bbefore\b", r"\b(?:upfront|insurance|processing) fee\b")

# --- deals with a stranger ------------------------------------------------------

_SALE = _any(r"\bstill (?:available|for sale)\b", r"\basking price\b", r"\binterested in (?:buying |purchasing )?(?:your|the|it)\b", r"\bfor sale\b",
             r"\byour (?:ads?|advert\w*|listing|posting|item)\b", r"\bthe (?:advert\w*|ad|item|listing)\b", r"\bi(?:'ll| will) (?:take|buy) (?:it|your|the)\b")
_LEFT_OVER = _any(r"\b(?:send|forward|transfer|wire|give|remit|pay|zelle|e-?transfer)\b[^.!?]{0,60}\b(?:to|for) (?:the|my|our|his) (?:\w+ )?"
                  r"(?:movers?|moving company|shippers?|agent|courier|hauler)\b")
_MORE = _any(r"\b(?:balance|rest|remaining|remainder|excess|extra|overage|difference|left ?over|more than the)\b")
_PAID_BY = _any(rf"\b{_PAPER}\b", r"\bpaypal\b", r"\bwestern union\b", r"\bmoney ?gram\b")
_HOME = _any(r"\b(?:apartment|house|condo|flat|studio|basement|bedrooms?|property|unit|rental|rent|lease|tenant)\b")
_DEPOSIT = _any(r"\bdeposit\b", r"\bfirst (?:and last )?month'?s?\b", r"\brent in advance\b")
_OWNER_AWAY = _any(r"\b(?:i|we)(?:'m|'re|'ve| am| are| was| were| have)?\b[^.!?]{0,40}\b(?:out of (?:the )?(?:town|state|country|province|city)|abroad|"
                   r"overseas|relocated|transferred|mission(?:ary)?)\b")
_KEYS_COME = _any(
    # only after you paid
    r"\b(?:once|after|when|as soon as)\b[^.!?]{0,60}\b(?:pay\w*|paid|send|sent|deposit|transfer\w*|receive\w*)\b[^.!?]{0,90}\b(?:mail|courier|ship|send|"
    r"post|deliver|fed ?ex|overnight)\b[^.!?]{0,40}\bkeys?\b",
    r"\b(?:pay|send|transfer|wire)\b[^.!?]{0,60}\b(?:deposit|rent|month)\b[^.!?]{0,60}\b(?:i|we)(?:'ll| will)\b[^.!?]{0,15}\b(?:mail|courier|ship|send|"
    r"post|deliver|fed ?ex|overnight)\b[^.!?]{0,40}\bkeys?\b",
    r"\b(?:i|we)(?:'ll| will)\b[^.!?]{0,15}\b(?:mail|courier|ship|send|post|deliver|fed ?ex|overnight)\b[^.!?]{0,40}\bkeys?\b[^.!?]{0,60}\b(?:once|after|when|as soon as)\b"
    r"[^.!?]{0,40}\b(?:pay\w*|paid|send|sent|deposit|transfer\w*|receive\w*)\b")
_PIANO = _any(r"\b(?:piano|violin|cello|guitar|yamaha|steinway|instrument)\b")
_FREE = _any(r"\b(?:giv(?:e|ing)|gift(?:ing)?|donat\w+)\b[^.!?]{0,80}\b(?:away|out|to (?:a|any|someone|anyone)|free)\b",
             r"\b(?:for free|free of charge|at no cost|free to (?:a|any))\b")
_FAMILY_GONE = _any(r"\blate (?:husband|wife|dad|father|mom|mum|mother|uncle|aunt|spouse|son)\b", r"\bpassed away\b",
                    r"\bdownsiz\w+\b")
_THEIR_MOVERS = _any(r"\b(?:with|at) (?:a|the|my|our) (?:\w+ )?(?:movers?|moving company|storage|shipping company)\b",
                     r"\b(?:pay|paying|cover|responsible for|take care of)\b[^.!?]{0,40}\b(?:deliver\w*|shipping|movers?|moving|transport\w*)\b",
                     r"\b(?:contact|write|writing|arrange|reach)\b[^.!?]{0,90}\b(?:movers?|moving company|delivery)\b")
_COME_AND_SEE = _any(r"\b(?:come|stop|drop|pop)\b[^.!?]{0,25}\b(?:see|try|play|hear|look at|view) (?:it|him|her|the)\b", r"\bpick (?:it )?up\b", r"\bi can (?:drop|bring|deliver)\b",
                     r"\b(?:bring|hire|rent|arrange) (?:\w+ )?movers?\b")
_THINGS = r"(?:passport|wallet|purse|bags?|luggage|credit cards?|phone(?! \w*charger)|cash|everything)"
_ROBBED = _any(r"\b(?:i|we)\b[^.!?]{0,80}\b(?:mugged|robbed|attacked)\b", rf"\b(?:stole|took|snatched|lost) (?:my|our)\b[^.!?]{{0,30}}\b{_THINGS}\b",
               rf"\b(?:my|our) (?:\w+ ){{0,2}}{_THINGS}\b[^.!?]{{0,30}}\b(?:stolen|taken|snatched)\b")
_STILL_THERE = _any(r"\b(?:embassy|consulate|stranded|stuck)\b", r"\bhotel (?:bills?|manager)\b", r"\b(?:pay|settle|cover) (?:the|my|our) hotel\b",
                    r"\b(?:get|come|fly|travel|make it) (?:back )?home\b", r"\b(?:flight|ticket|bus|train) (?:home|back|leaves)\b",
                    r"\b(?:my|our|return) flight\b", r"\bi'?m (?:still |currently )?(?:in|at) (?:the )?\w+[^.!?]{0,40}\b(?:trip|vacation|holiday|conference)\b")
_IN_JAIL = _any(r"\b(?:arrested|in jail|for bail|bail money|police station)\b")
_SECRET = _any(r"\bdo(?:n'?t| not) (?:tell|mention)\b", r"\bbetween us\b", r"\bmy (?:lawyer|attorney)\b")
_NEEDS_MONEY = _any(
    rf"\b(?:(?:can|could|would|will) you|please|kindly|i need|help me)\b[^.!?]{{0,60}}(?:{_SUM}|\b(?:western union|money ?gram)\b)",
    r"\b(?:send|wire|lend|loan) (?:me |us )?(?:anything|whatever|any amount|some (?:money|cash)|money|cash)\b")


# Words each story can't be told without, at least one of every line. Looking for them
# first keeps a long email quick.
_CHECK = ("check", "cheque", "money order", "bank draft")
_NEEDS = {
    "threat": (("contact", "friend", "family", "relative", "colleague", "worker", "everyone", "people you know", "follower", "social", "internet"),
               ("cam", "microphone", "video", "footage", "record", "screen", "malware", "trojan", "virus", "spyware", "hacked", "password",
                "adult", "porn", "masturbat", "intimate", "nude", "explicit")),
    "job chat": (("whats", "telegram", "wa.me", "t.me", "signal app"),),
    "job check": (_CHECK, ("equipment", "software", "office", "laptop", "stationery", "vendor", "shopp", "the rest", "remain")),
    "job helper": (("assistant", "errand"), ("mail",)),
    "tip": (("guarante", "manager", "trader", "coach", "mentor"), ("invest", "trad", "forex", "bitcoin", "btc", "crypto", "usdt", "coin", "monero", "ethereum")),
    "loan": (("loan", "lender"), ("%", "rate", "credit check", "collateral")),
    "passes on": (("mover", "moving company", "shipper", "agent", "courier", "hauler"), (*_CHECK, "paypal", "western union", "money gram", "moneygram")),
    "rental": (("key",), ("deposit", "first ", "advance"), ("mail", "courier", "ship", "send", "post", "deliver")),
    "piano": (("piano", "violin", "cello", "guitar", "yamaha", "steinway", "instrument"), ("late ", "passed away", "downsiz")),
    "robbed": (("mugged", "robbed", "attacked", "stole", "took", "taken", "snatched", "lost"),),
    "jail": (("arrested", "jail", "bail", "police station"), ("tell", "mention", "between us", "lawyer", "attorney")),
    "cards": (("card", "voucher", "certificate"), ("gift", "apple", "amazon", "itunes", "google play", "steam", "razer", "vanilla")),
    "wage": (("deposit", "payroll", "check", "salary", "wages"), ("my",), ("new", "different", "another", "chang", "switch", "moved", "updat", "modif", "edit", "amend", "replac")),
    "favour": (("are you", "you are", "you're", "moment", "minute", "a sec", "available"),
               ("task", "favor", "favour", "errand", "request", "assignment", "something", "transfer", "payment", "wire", "help", "assist"),
               ("meeting", "conference", "seminar", "call", "talk", "speak", "discre", "confidential", "reply", "respond", "write", "mail", "phone",
                "cell", "mobile", "whats")),
}


def _own_company(email: ParsedEmail, sender: str) -> bool:
    """Proven to come from the domain your own address is at. The mailbox it was
    delivered to says which one that is. Without it To has to do, unless the
    sender only wrote to himself. Outlook shows no address for a colleague's
    message further down, so that one counts as the sender's."""
    sender = sender or email.from_addr.rsplit("@", 1)[-1]
    mailbox = email.delivered_to or (email.to_addr if email.to_addr.lower() != email.from_addr.lower() else "")
    yours = _registered_domain(mailbox.rsplit("@", 1)[-1].lower())
    return bool(yours) and _registered_domain(sender) == yours and _proven_site(email, sender)


def _proven_site(email: ParsedEmail, sender: str) -> bool:
    """Proven to come from a domain of the sender's own, not from Gmail."""
    return bool(email.proven_domains) and sender not in FREEMAIL and _among(sender, tuple(email.proven_domains))


@lru_cache(maxsize=4)
def _among(sender: str, proven: tuple[str, ...]) -> bool:
    """Whether the sender's site is one of these. The rules ask again for every piece of a long
    letter, so the answer is kept."""
    home = _registered_domain(sender)
    return any(_registered_domain(d) == home for d in proven)


def _has_own_site(email: ParsedEmail, sender: str) -> bool:
    """Written from a domain of the sender's own, as far as we can see: not Gmail, not
    a text without a sender, and not one whose sign-in checks say something else."""
    sender = sender or email.from_addr.rsplit("@", 1)[-1]
    return bool(sender) and sender not in FREEMAIL and (
        _proven_site(email, sender) or "fail" not in (email.spf, email.dkim, email.dmarc))


def _all(patterns, text: str) -> bool:
    return all(p.search(text) for p in patterns)


def _without(advice: re.Pattern, text: str) -> str:
    """The text without the sentences that warn about the trick."""
    return " ".join(part for part in re.split(r"(?<=[.!?])\s+|\n+", text) if not advice.search(part))


def _may_tell(story: str, low: str) -> bool:
    """Whether a text in small letters has the words this story needs."""
    return all(any(word in low for word in words) for words in _NEEDS[story])


def _count(patterns, text: str) -> int:
    return sum(bool(p.search(text)) for p in patterns)


def _warn(title: str, detail: str, weight: int = 25) -> list[Finding]:
    return [Finding(WARN, title, detail, weight=weight, category="content")]


def _in_pieces(check, text: str, size: int, ends: bool = True) -> list[Finding]:
    """What this check finds in one piece of the text."""
    return next(filter(None, map(check, _pieces(text, size, size // 2, ends))), [])


def _pieces(text: str, size: int, step: int, ends: bool = True) -> list[str]:
    """A long text in pieces of this size, and first its start and end put together: small
    talk can stand between the two halves of a letter."""
    joined = [f"{text[:size // 2]} {text[-size // 2:]}"] if ends and len(text) > size else []
    return joined + [text[at:at + size] for at in range(0, max(1, len(text) - size + step), step)]


def _without(what: re.Pattern, text: str) -> str:
    """The text without the sentences that hold this."""
    kept, at = [], 0
    for hit in what.finditer(text):
        if hit.start() < at:
            continue
        before = max(text.rfind(stop, at, hit.start()) for stop in ".!?\n")
        after = _STOPS.search(text, hit.end())
        kept.append(text[at:max(at, before + 1)])
        at = after.start() if after else len(text)
    return "".join(kept) + text[at:]


def _threat(text: str) -> list[Finding]:
    if not _may_tell("threat", text.lower()) or not _all((_PAYS_IN, *_THREAT), text):
        return []
    return [Finding(
        BAD, "Blackmail that wants crypto",
        "It says somebody hacked or filmed you and wants crypto to keep quiet. The same letter goes to huge numbers of "
        "people, and there is almost never a video. Don't pay or answer. If it shows a password you still use, change it.",
        weight=45, category="content")]


def _from_a_boss(email: ParsedEmail, text: str, sender: str) -> list[Finding]:
    """Someone you know, they say, who needs a favour."""
    low = text.lower()
    if _may_tell("cards", low) and _all((_GET_THEM, _NAMES_CARDS), text) and (
            _all((_GET_THEM, _NAMES_CARDS), ask := _without(_CHIP_IN, text)) and _count(_CARD_SIGNS, ask) >= 3):
        return _warn("Asks you to buy gift cards",
                     "Scammers write as a boss, a colleague or a friend who needs gift cards and will pay you back. Call "
                     "the person on a number you already have before you buy anything.", weight=30)
    if _may_tell("wage", low) and _near(_MY_WAGE, _NEW_BANK, text) and _ASKS.search(text):
        return _warn("Asks to change where a salary goes",
                     "Scammers write this as an employee, to get the next salary. Talk to the person before anybody "
                     "changes the account.")
    return []


def _favour(email: ParsedEmail, text: str, sender: str) -> list[Finding]:
    low = text.lower()
    if _may_tell("favour", low) and not _proven_site(email, sender) and _all((_AROUND, _TASK, _BUSY), text) and any(
            _all((_AROUND, _TASK, _BUSY), note) and (_NO_FRIEND.search(note) or not _CONCRETE.search(note)) for note in _pieces(text, _NOTE, _NOTE // 7, ends=False)):
        return _warn("Vague favour from someone you can't call",
                     "It asks if you're free for a task and gives a reason not to call. Scammers who write as a boss start "
                     "like this, and gift cards or a transfer come next. Check with the person another way.", weight=20)
    return []


def _easy_money(email: ParsedEmail, text: str, sender: str) -> list[Finding]:
    low = text.lower()
    if _may_tell("job chat", low) and _all((_CHAT_APP, _WORK, _ANY_PAY), text) and _count(_EASY, text) >= (2 if _PER_DAY.search(text) else 3):
        return _warn("Easy job on a chat app",
                     "It offers quick money for simple work and wants to move to a chat app. Jobs like this end with you "
                     "paying in, or passing on stolen money.")
    if _may_tell("job check", low) and _all((_WORK, _CHECK_FOR_YOU, _SPEND_IT), _without(_CHECK_ADVICE, text)):
        return _warn("Job that sends you a check first",
                     "It wants you to deposit a check and spend part of it. The check bounces days later, and you lose the "
                     "money you spent.")
    if _may_tell("job helper", low) and _all((_OTHER_ADDRESS, _ASSISTANT, _WORK, _PER_DAY), text):
        return _warn("Job offer that wants your other email address",
                     "Fake assistant jobs ask for a private address so your school or company can't see the rest. Check "
                     "the job with the person or office it names.")
    if _may_tell("tip", low) and not _proven_site(email, sender) and _all((_TRADER, _SURE, _PROFIT, _WRITE_TO), text):
        return _warn("Investment tip with sure profits",
                     "It promises profits and wants you to write to somebody. The profits are only shown on a screen, and "
                     "the money you put in is gone.")
    if _may_tell("loan", low) and not _proven_site(email, sender) and _all((_LOAN_OFFER, _LOAN_RATE), text) and (
            _FEE_FIRST.search(text) or _count(_LOAN_FORM, text) >= 2):
        return _warn("Loan offer from a stranger",
                     "It offers a cheap loan and asks for your details in a reply. Next come fees to pay before a loan "
                     "that never arrives.")
    return []


def _deal(text: str) -> list[Finding]:
    low = text.lower()
    if _may_tell("passes on", low) and _all((_PAID_BY, _MORE, _SALE, _LEFT_OVER), text):
        return _warn("Pays too much and wants the rest passed on",
                     "It pays more than the price and wants you to send part of it on. Their payment turns out to be fake "
                     "days later, and what you sent is gone.")
    if _may_tell("rental", low) and _all((_DEPOSIT, _HOME, _KEYS_COME, _OWNER_AWAY), text):
        return _warn("Rental you can't visit",
                     "The owner is away and sends the keys once you pay. Fake rentals work like this. Don't pay for a "
                     "home before you or someone you trust has been inside with the owner.")
    if _may_tell("piano", low) and _all((_PIANO, _FREE, _FAMILY_GONE, _THEIR_MOVERS), text) and not _near(_PIANO, _COME_AND_SEE, text, 600):
        return _warn("Free piano, but you pay the movers",
                     "This story is sent to schools and churches everywhere. In this scam there is no piano, only a delivery "
                     "fee.")
    if (_may_tell("jail", low) and _all((_IN_JAIL, _SECRET, _NEEDS_MONEY), text) or
            _may_tell("robbed", low) and _all((_ROBBED, _STILL_THERE, _NEEDS_MONEY), text)):
        return _warn("Someone in trouble who needs money",
                     "It says somebody you know was robbed or arrested and needs money fast. Scammers send this from "
                     "accounts they broke into. Call the person on a number you already have.")
    return []


def _read(email: ParsedEmail, text: str, sender: str) -> list[Finding]:
    """At most one warning about this text."""
    if threat := _in_pieces(_threat, text, _LONG_LETTER) if _all((_PAYS_IN, _THREAT[0]), text) else []:
        return threat
    # A newsletter tells many stories. But anybody can put its last line under a letter from Gmail.
    mailing = bool(_MAILING.search(text)) and _has_own_site(email, sender)
    if not mailing and (found := _in_pieces(lambda piece: _easy_money(email, piece, sender), text, _LETTER) or _in_pieces(_deal, text, _LETTER)):
        return found
    if _own_company(email, sender):
        return []
    # Colleagues who catch up in a long email ask whether you're free and can't talk in different places.
    return _in_pieces(lambda piece: _from_a_boss(email, piece, sender), text, _LETTER) or \
        ([] if mailing else _in_pieces(lambda piece: _favour(email, piece, sender), text, _LETTER, ends=False))


def letter_findings(email: ParsedEmail) -> list[Finding]:
    """At most one warning."""
    lines = replace(email, body_seen=_LINE_END.sub(lambda end: f"{end[1] or ''} {_BREAK} ", email.body_seen))
    parts = _parts(lines)
    if len(parts) > 1:      # a line that looks like a reply can stand in the middle of one letter
        parts.append(("", f"{parts[0][1][-_LETTER:]} {parts[1][1][:_LETTER]}", parts[0][2]))
    for _, text, sender in parts:
        text = reveal(text)[0]
        found = _read(email, text.replace(_BREAK + " ", ""), sender)
        if found and _WARNS_YOU.search(text := text.replace(_BREAK, "\n")):
            own = _without(_RETOLD, _without(_WARNS_YOU, _QUOTED.sub(" ", text)))
            # A warning can repeat such a letter word for word, so then it's no more than a doubt.
            # From your own company, it's their security training.
            found = [] if _own_company(email, sender) else [
                replace(f, severity=WARN, weight=min(f.weight, 30)) for f in _read(email, _flat(own), sender)]
        if found:
            return found
    return []

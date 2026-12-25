"""The oldest scams, in texts with little else to go on: blackmail, a child held for ransom, a
grandson in jail, a car warranty, a loan or a prize with a fee first.

Vets, camps, photographers, garages and lenders write about the same things, and friends joke about
them. So each check needs the threat or the demand itself, and leaves a text alone when an honest one
could say the same. Only a threat no honest text makes is "likely a scam" by itself. Read last, so
there is one warning at most."""

from __future__ import annotations

import re
from collections.abc import Iterable
from itertools import islice

from .models import WARN, Finding
from .stories import _MONEY_SUM, _PRIZE_STORY, _any, at_a_start
from .text_calls import _CALL_IT, _CALL_ME, _CAR, _KEEP_QUIET, _KIN_WRITES, _PHONE_BROKE, _SECRET
from .text_tricks import _A_STORY, _FROM_ME, _LAUGHS, _NO_STORY
from .whose_number import _FREE_CALL, _FREE_MAILBOX, _PHONE, a_strange_number, who_signs

# Within one sentence. The point in "$950.00" ends none.
_IN = r"(?:[^.!?]|\.(?=\d))"
_PAY = r"(?:pay|send|transfer|e-?transfer|wire|deposit|give|zelle|settle)"
_COIN = r"(?:bitcoins?|btc|eth|ethereum|usdt|usdc|tether|litecoin)"
_SUM = rf"(?:[$\u00a3\u20ac] ?\d[\d,.]{{0,8}}k\b|{_MONEY_SUM}|\b\d[\d,.]{{0,12}} ?(?:dollars?|euros?|bucks|quid|grand|thousand|k|nzd|chf|{_COIN})\b)"
# "Pay 4000 or", "send 600 to my landlord": a sum without a sign, right after the verb.
_BARE = r"\d{3,6}\b(?! ?(?:[%:/-]|\.\d|(?:st|nd|rd|th|am|pm|people|kids|words|photos?|pictures?|copies|points|km|minutes)\b))"
_PAY_SUM = rf"\b{_PAY}\b(?:{_IN}{{0,30}}?{_SUM}| (?:(?:me|us|him|her|them|the|a|another) )?{_BARE})"
_AMOUNT = re.compile(rf"(?P<signed>{_SUM})|\b{_PAY} (?:(?:me|us|him|her|them|the|a|another) )?(?P<bare>{_BARE})", re.I)
_DIGITS = re.compile(r"\d[\d,]*")
_HIDDEN = _any(rf"\b(?:{_COIN}|crypto\w*|gift ?cards?)\b")


def _amounts(text: str) -> list[int]:
    """Every sum in it. Coins count as a lot: nobody settles a pizza in them."""
    found = []
    for hit in islice(_AMOUNT.finditer(text), 20):
        said = hit["signed"] or hit["bare"]
        worth = int(_DIGITS.search(said)[0].replace(",", "")[:9] or 0)
        found.append(10_000 if _HIDDEN.search(said) else worth * 1000 if re.search(r"\d ?(?:k|grand|thousand)$", said, re.I) else worth)
    return found


def _asks(text: str, least: int) -> bool:
    return max(_amounts(text), default=0) >= least


_SMILES = _any(_LAUGHS.pattern, r"(?<![\w:])[:;=][-']?[)DPp3](?!\w)", r"\bxd\b", r"[\U0001f600-\U0001f60b\U0001f60e\U0001f61b-\U0001f61d\U0001f642\U0001f643\U0001f92a\U0001f973]")
_NO_JOKE = _any(r"\b(?:not|no|isn'?t|think|is this) (?:\w+ ){0,3}?jok(?:e|ing)\b")


def _jokes(text: str) -> bool:
    return bool(_SMILES.search(text)) and not _NO_JOKE.search(text)


# "Somebody texted me 'pay $800 or ...'. It's a scam, right?" Not "you sent me".
_WAS_SENT_ONE = _any(r"(?<!\byou )\b(?:texted|sent|wrote|messaged)(?: me| us)?(?: (?:a|this) (?:text|message))?(?: saying)?\W{0,3}[\"\u201c]", r"\b(?:text|message|one)s?\b[^.!?]{0,25} (?:that|which) says?\b",
                     r"\b(?:it|this|that)(?:'?s| is) (?:just )?a (?:scam|hoax),? right\b", r"\bis (?:it|this|that) (?:a )?(?:scam|real|legit)\b[^.!]{0,12}\?",
                     r"\b(?:is|are|was) (?:just )?(?:an? )?(?:old )?(?:fake|scam|hoax|phishing)\b", r"\b(?:someone|somebody|they) (?:has|have|hacked|got|stole|leaked|wants?|says?|claims?)\b[^.!?]{0,40}\b(?:my|i)\b", r"\bmy (?:\w+ )?(?:nudes|(?:private|intimate|naked) \w+)\b",
                     r"\bwhat (?:do|should|can) i do\b", r"\bwho (?:do|should|can) i (?:call|tell)\b", r"\b(?:please )?help me\b(?! (?:with|pay))")


def _in_a_film(text: str) -> bool:
    """Whether it is about a film or a book. "This is no movie" is about neither."""
    return not _FROM_ME.search(text) and any(not _NO_STORY.search(text, max(0, told.start() - 80), told.start()) for told in islice(_A_STORY.finditer(text), 10))


# --- "Pay me $500 or I send the video to your wife." --------------------------------------------
_PICTURES = r"(?:videos?|photos?|pictures?|pics?|nudes?|clips?|recordings?|screen ?shots?|images?|footage|films?|chats?|messages)"
_YOUR_PEOPLE = (r"your (?:\w+ )?(?:wife|husband|partner|spouse|girlfriend|boyfriend|family|friends?|parents?|mother|father|mom|mum|dad|brother|sister|boss|employer|co-?workers?|colleagues?|contacts?|followers|kids|children|school|"
                r"classmates|neighbou?rs?)")
_THEY_SEE = rf"(?:everyone|everybody|(?:all )?{_YOUR_PEOPLE})(?:,? (?:and|at|in|on) (?:\w+ ){{0,2}}?\w+)?(?: will)? (?:(?:sees?|knows?|watch(?:es)?|finds? out)\b|(?:gets?|receives?)\b(?= ?(?:[.,!?]|$)| (?:it|them|all|everything|tonight|today|(?:the|your|these|those) (?:\w+ ){{0,2}}?{_PICTURES})\b))"
_I_POST = rf"(?:i|we)(?:'ll| will|(?:'m| am|'re| are) going to)? (?:post|leak|publish|expose|share|upload|release|send|show|forward|put|tell)\b(?: [\w']+){{0,4}}? ?\b(?:{_PICTURES}|it|them|everything|{_YOUR_PEOPLE}|everyone|everybody)\b(?! back\b)"
_IT_GOES = (rf"(?:it|they|everything|all of it|(?:the|your|all|these|those) (?:\w+ ){{0,2}}?{_PICTURES})(?: (?:from|of) (?:\w+ ){{1,3}}?\w+)?(?: will)? (?:go(?:es)?|(?:gets?|is|are|be) (?:sent|posted|shared|leaked|published))\b(?: (?:out|straight))?"
            rf" (?:online|everywhere|viral|to (?:all |everyone\b|everybody\b|your\b)|with (?:all |everyone\b|your\b)|on (?:the|facebook|instagram|tik ?tok)\b)")
_SHOWN = rf"(?:{_THEY_SEE}|{_I_POST}|{_IT_GOES})"
_NOT_PAID = r"(?:\bif (?:you|i|we) (?:don'?t|do not|won'?t|refuse|ignore|block|haven'?t)\b|\bunless (?:you|i|we) (?:pay|send|get|transfer|receive|settle)\b)"
_EXPOSED = _any(rf"\b(?:or(?: else)?|otherwise|if not|after that|after)\b,? {_SHOWN}", rf"{_NOT_PAID}{_IN}{{0,60}}?[ ,]{_SHOWN}", rf"\b{_SHOWN}{_IN}{{0,25}}?(?:{_NOT_PAID}|\botherwise\b)", rf"{_SUM} stops (?:it|this|them|me)\b")
_WHO_SEES = _any(rf"\b{_YOUR_PEOPLE}\b", r"\b(?:everyone|everybody|online|everywhere|on(?:to)? the (?:internet|web)|facebook|instagram|tik ?tok|(?:publish|leak|post|upload) (?:\w+ ){0,3}?\w+)\b")
_WHAT = _any(rf"\b{_PICTURES}\b", r"\beverything\b", r"\bwhat you (?:did|do|were doing|watch\w*)\b", r"\brecorded your?\b")
# No photographer and no friend says these.
_INTIMATE = _any(rf"\b(?:private|intimate|naked|nude|explicit|dirty)\W{{1,2}}(?:\w+ )?{_PICTURES}\b", r"\bnudes\b", r"\b(?:through|on|from|into|hacked) (?:your |the )?(?:web ?cam|camera)\b", r"\bwhat you (?:did|do|were doing|watch)\b",
                 r"\bhacked (?:in ?to )?your\b", r"\bfull access to your\b", r"\b(?:my|our|for) silence\b")
_EVERYDAY = _any(r"\b(?:wedding|studio|albums?|gallery|prints?|invoice|balance|repairs?|session|archive|yearbook|recital|rights|usb|dvd|order(?:ed)?|deposit|collections|owe|rent|landlord|lease|insurance|dashcam|coach|team|league|"
                 r"asleep|sleep\w*|snor\w*|sing\w*|karaoke|danc\w*|costume|passed out|drunk|bab(?:y|ies)|high school|childhood|tattoo|haircut|bet|birthday|party|sunburn\w*|cry(?:ing)?|cried|prom|halloween|trip|vacation|hockey|"
                 r"dinner|pizza|beers?|dogs?|cats?|chicken|tickets?|our own|damage|fence|cabin|mine|review|cost|costs|cover|neighbou?r|court|class|group|flights?|car|edit)\b")


# "The $350", "the $600 for the fence": you both know what it is for.
_KNOWN_SUM = _any(rf"\b(?:the|your|last|other) {_SUM}")


def _blackmails(text: str) -> int:
    if not (_EXPOSED.search(text) and _WHAT.search(text) and _WHO_SEES.search(text)) or _WAS_SENT_ONE.search(text) or _jokes(text):
        return 0
    if (_INTIMATE.search(text) or _HIDDEN.search(text)) and _asks(text, 100):
        return 45
    return 25 if _asks(text, 500) and not _EVERYDAY.search(text) and not _KNOWN_SUM.search(text) else 0


# --- "We have your son." -------------------------------------------------------------------------
_PERSON = r"(?:son|daughter|child|kids?|children|wife|husband|mother|father|mom|mum|dad|brother|sister|grand(?:son|daughter|child|children|ma|pa|mother|father)|girlfriend|boyfriend|niece|nephew|parents|family|baby|boy|girl)"
_YOURS = rf"your (?:\w+ )?(?:{_PERSON}|dog|cat|puppy|pet)\b(?!['\u2019])"
_HELD = _any(rf"\b(?:i|we)(?: just)?(?: have| got| took| hold| kidnapped| grabbed|(?:'ve| have) (?:got|taken|kidnapped|grabbed)|(?:'re| are|'m| am) holding) {_YOURS}", rf"(?:^|[.!?] )got {_YOURS}",
             rf"\b{_YOURS} (?:is|are) (?:\w+ )?(?:with (?:us|me)|in our hands)\b", rf"\b{_YOURS} (?:has|have|was|were|is|are) (?:been )?(?:kidnapped|abducted|taken)\b")
_HIM = r"(?:him|her|them)"
_NEVER_AGAIN = _any(rf"\b(?:never|not|won'?t) (?:ever )?see (?:{_HIM}|it|{_YOURS}) (?:again|alive)\b", rf"\b(?:i|we|they)(?:'ll| will|(?:'re| are) going to)? (?:kill|hurt|harm|shoot) {_HIM}\b", r"\bkidnapped\b.{0,80}\btell (?:nobody|no one)\b")
_OR_DEAD = _any(r"\b(?:or|police|cops),? (?:he|she|they)(?:'ll| will)? (?:dies?|gets? (?:hurt|killed)|(?:is|are|be) dead)\b", rf"\b(?:want|see|get)\b{_IN}{{0,40}}\balive\b", r"\balive for now\b")
_HUSH = _any(r"\b(?:no|without) (?:the )?(?:cops|police)\b", r"\b(?:don'?t|do not|never|if you) (?:call|tell|contact|involve|go to|talk to) the (?:cops|police)\b", r"\btell (?:nobody|no one)\b", r"\b(?:kidnapped|abducted)\b",
             rf"\blet {_HIM} go\b(?! (?:home|early|to|at|for|swim|play))", rf"\bwant {_HIM} back(?= ?(?:[.!?]|$))", r"\bcomes? home safe\b")
_BACK_ALIVE = _any(rf"\bif you (?:want|wish|hope)\b{_IN}{{0,30}}\b(?:your (?:\w+ )?{_PERSON}|him|her)\b{_IN}{{0,20}}\b(?:back|home|again|returned) alive\b")
# Whoever looks after them says "we have your son" too, and "she will die without surgery".
_LOOKED_AFTER = _any(r"\b(?:vets?|veterinar\w+|animal|kennels?|boarding|groom\w*|surgery|operation|clinic|hospital|doctor|dr|nurse|er|ambulance|emergency|medicine|vaccin\w*|x-?rays?|camp|daycare|dentist\w*|shelter|sitter|registered|practice|"
                     r"lessons?|class|coach|team|group|field trip|(?<!from )school|bus|pharmacy|police station|(?:he|she|they)(?:'s| is|'re| are) (?:\w+ )?(?:fine|ok|okay|safe|awake|happy|great)|party|spa|golf|airport)\b")
_PAY_ME = rf"\b{_PAY}\b (?:(?:me|us) )?(?:{_SUM}|{_BARE}){_IN}{{0,30}}?\b"
_NOTHING_HAPPENS = _any(rf"(?:{_PAY_ME}|{_SUM} (?:by|before) \w+ )(?:and|so|then|that) nothing (?:bad |else )?(?:will |is going to )?happens? to (?:you (?:or|and) )?(?:any(?:one|body) in )?your (?:\w+ )?{_PERSON}\b(?!['\u2019])",
                        rf"{_PAY_ME}or (?:else )?something (?:bad |terrible )(?:will |is going to )?happens? to (?:you (?:or|and) )?your (?:\w+ )?{_PERSON}\b(?!['\u2019])")
_SELLS_SAFETY = _any(r"\b(?:alarms?|insurance(?! won'?t)|insured?|coverage|monitoring|cameras?|detectors?|install\w*|brakes?|tires|winter|garage|electric\w*|swim\w*|pool|lessons?|courses?|weeks?|sitters?|policy|helmets?|fence|seats?|vaccin\w*|"
                     r"camp|school|daycare|clinic|visit|fire|water|furnace|roof)\b")
_KNOWS_YOU = _any(r"\bon my list\b", r"\bcome for you\b", r"\bwhere you (?:live|work)\b", r"\bwe know (?:her|his|their|your)\b", r"\byou owe us\b")


def _held_for_money(text: str) -> int:
    if not _asks(text, 100) or _WAS_SENT_ONE.search(text) or _in_a_film(text) or _jokes(text):
        return 0
    cared_for = bool(_LOOKED_AFTER.search(text))
    if _HELD.search(text):
        if _NEVER_AGAIN.search(text) or _OR_DEAD.search(text) and not cared_for:
            return 45
        if _HUSH.search(text) and _asks(text, 1000) and not cared_for:
            return 25
    if _BACK_ALIVE.search(text) and not cared_for:
        return 45
    if _NOTHING_HAPPENS.search(text) and _asks(text, 500):
        return 45 if _KNOWS_YOU.search(text) else 0 if _SELLS_SAFETY.search(text) else 25
    return 0


# --- "Mom, they will lock me up unless I pay." ----------------------------------------------------
_ME_IN_JAIL = _any(r"\block(?:ing)? me up\b", r"\b(?:put|throw|keep|hold|send)(?:ing)? me (?:here|(?:in|to) (?:jail|prison|custody|a cell))\b", r"\b(?:police|cops|they)\b(?:'re)?(?: \w+){0,3} (?:holding|keeping|arrested|detained|have) me\b(?! (?:up|busy|late|waiting|posted|awake)\b)",
                   r"\bi(?:'m| am| was| got|'ve been| have been| stay| have to stay| will stay| go| will go) (?:\w+ )?(?:arrested|detained|(?:in|to) (?:jail|prison|custody))\b")
_BUYS_ME_OUT = _any(rf"\b(?:unless|until|if)\b{_IN}{{0,30}}{_SUM}", rf"{_SUM}{_IN}{{0,40}}\b(?:let me|get me out|or (?:i|they)|bail)\b", r"\bbail\b")
_LAWYER = _any(r"\b(?:lawyer|attorney|solicitor|public defender)\b")
_ANOTHER_PHONE = _any(r"\b(?:temporary|different|friend'?s|borrowed) (?:phone|number|cell|one)\b", r"\bon a friend'?s\b")
_NEEDS_SUM = _any(rf"\b(?:need|send|wire|e-?transfer|borrow|lend|pay|wants?|says|costs?|until)\b{_IN}{{0,40}}?{_SUM}", rf"\bneed {_BARE}", rf"{_SUM}{_IN}{{0,30}}\b(?:is paid|let me|bail)\b")
# A lawyer for the house, and a night in jail that is over.
_ALL_IS_WELL = _any(r"\b(?:divorce|speeding|parking|traffic|condo|house|closing|will\.|the will|estate|landlord|lease|contract|immigration|adoption|visa|patent|company|business|surprise|protest|airport|cheese|monopoly|already out|(?:i'?m|i am) (?:out|fine|ok|okay|home)|"
                    r"totally fine|all good|released|last (?:year|month)|years? ago|in (?:19|20)\d\d|my (?:desk|work|office) (?:number|line))\b")


def _child_in_jail(text: str) -> int:
    if not (_KIN_WRITES.search(text) and _NEEDS_SUM.search(text) and _asks(text, 300)) or _ALL_IS_WELL.search(text) or _jokes(text):
        return 0
    number = bool(_PHONE.search(text))
    if _ME_IN_JAIL.search(text) and (_LAWYER.search(text) or number and _BUYS_ME_OUT.search(text)):
        return 25
    # "I need $900 for a lawyer, don't tell Dad" may be true. On a broken or a borrowed phone it is the trick.
    if _LAWYER.search(text) and _KEEP_QUIET.search(text) and (_PHONE_BROKE.search(text) or _ANOTHER_PHONE.search(text) or number and not _CALL_ME.search(text)):
        return 25
    return 0


# "New number because my phone is smashed." Not "the new number for the plumber".
_HI_MOM = (r"^\W{0,4}(?:(?:hi|hey|hello|hiya)\W{1,3})?(?:mu+m+y?|mo+m+y?|mam|mam+a|dad+y?|pap+a|pops?|nan|nana|gran(?:ny|dma|dpa|d)?|aunt(?:ie|y)?|uncle)\b(?!'s)")
_NEW_NUMBER = _any(_HI_MOM + r".{0,120}\b(?:new|temp\w*|different|another) (?:phone |mobile |cell )?(?:number|num|nr)\b(?! plate)(?! (?:for|of) (?!now\b|me\b|today\b|a (?:bit|while|few)\b))")
_PHONE_GONE = _any(_PHONE_BROKE.pattern, r"\b(?:phone|cell|mobile|screen)\b[^.!?]{0,25}\b(?:wet|drowned|fell|dropped|damaged|dead)\b")
# "I have to pay $350 for the car, ugh" asks for nothing.
_PAY_IT_FOR_ME = _any(rf"\b(?:can|could|would|will) (?:you|u)\b{_IN}{{0,60}}?(?:{_SUM}|{_PAY} {_BARE})", rf"\b(?:please|pls|plz|need you to|want you to)\b{_IN}{{0,30}}?{_PAY_SUM}", rf"{_SUM}{_IN}{{0,60}}[.!?,;]? ?(?:can|could|would) (?:you|u) (?:help|cover|pay|do it|send|lend|transfer)\b")


def _new_number_to_pay(text: str) -> int:
    return 25 if _PHONE_GONE.search(text) and _PAY_IT_FOR_ME.search(text) and _asks(text, 100) and not _KNOWN_SUM.search(text) and not _jokes(text) and at_a_start(_NEW_NUMBER, text) else 0


# --- "Your extended car warranty is about to expire." -------------------------------------------
_WARRANTY = _any(rf"\b(?:your |the )?(?:(?:extended|original|factory|manufacturer'?s?|full|basic|current|new) )*{_CAR} (?:\w+ )?(?:warranty|service contract)\b")
_RUNS_OUT = _any(r"\b(?:expir\w*|laps\w*|end(?:s|ed|ing)?|run(?:s|ning)? out|ran out|reach you|final|last|reactivat\w*|renew\w*)\b")
# A dealer says who he is, or books you in, or knows the day.
_A_DEALER = _any(r"\b(?:honda|toyota|ford|kia|hyundai|mazda|nissan|subaru|bmw|chevrolet|chevy|gm|dodge|jeep|ram|vw|volkswagen|audi|mercedes|volvo|lexus|acura|tesla|mitsubishi|buick|cadillac|gmc|porsche|mini|fiat|dealer\w*|motors?|garage|auto (?:cent(?:er|re)|group|sales)|"
                 r"service (?:desk|team|cent(?:er|re)|advisor)|showroom|mechanic|inspections?|check-?up|free check|oil change|book(?:ed)?|appointment|visit|drop by|come (?:by|in))\b",
                 r"\b(?:next|last) (?:month|week|spring|fall|year)\b", r"\bin (?:\d+|a few|two|three) (?:days|weeks|months)\b", r"\b(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?) \d", r"\bkm\b", r"\bnothing to do\b", r"\bpapers\b", r"\b(?:repairs?|case|claim \w+|thanks for|lease|phone you|honey|letter)\b", _SUM)


_NOTICE = re.compile(r"^\W{0,4}(?:(?:final|last|second|urgent|important) )?(?:attention|notice|alert|reminder|warning)\W+", re.I)


def _free_call(text: str) -> bool:
    """Whether it gives you a number where anybody could sit. A garage has a local one."""
    return any(_FREE_CALL.match(number[0]) for number in islice(_PHONE.finditer(text), 5))


def _warranty_call(text: str) -> int:
    return 20 if _WARRANTY.search(text) and _RUNS_OUT.search(text) and not _A_DEALER.search(text) and a_strange_number(text) and _free_call(text) and who_signs(_NOTICE.sub("", text)) != "name" else 0


# --- "Our members made 40% last month." ----------------------------------------------------------
_MARKETS = _any(r"\b(?:invest(?:ing|ments?)?|crypto\w*|bitcoins?|btc|forex|trading(?! (?:cards?|places)\b)|traders?|stocks?|investors? (?:circle|club|group|chat))\b")
_A_SHARE = r"(?:[2-9]\d|[1-9]\d\d) ?(?:%|percent\b|per cent\b)(?! (?:off|of|more|less|faster|bonus\w*|raises?|in (?:sales|donations|savings))\b)"
_SOON = r"\b(?:(?:last|this|in (?:a|one|two|three|\d))? ?(?:days?|weeks?|month)|(?:a|per|each|every) (?:day|week|month)|daily|weekly|monthly)\b"
# Theirs, not the market's: "Nvidia is up 20%" is news.
_THEIR_GAIN = (r"\b(?:(?:(?:our|my|the|private|small|crypto|forex|trading|investment|signals?|stock) )*(?:members?|students|clients|traders|followers|group|club|circle|community)(?: (?:is|are|has|have))?|we|you(?:'ll| will| can)?)"
               r"(?: \w+)? (?:made|make|earned?|earning|gained?|up|returns?|grew|averages?|get)\b")
_GAINS = _any(rf"{_THEIR_GAIN}{_IN}{{0,30}}?{_A_SHARE}{_IN}{{0,40}}{_SOON}", rf"{_SOON},? {_THEIR_GAIN}{_IN}{{0,20}}?{_A_SHARE}",
              rf"{_A_SHARE} (?:\w+ )?(?:profits?|returns?|gains?)\b{_IN}{{0,20}}(?:{_SOON}|\bguaranteed\b)", rf"\b(?:daily|weekly|monthly) (?:profits?|returns?|gains?)\b[^.!?]{{0,12}}{_A_SHARE}", rf"\bturn(?:ed|s|ing)? {_SUM} into {_SUM}",
              r"\b(?:members?|students|clients|traders|followers|we) (?:doubled?|tripled?) (?:their|your|our) (?:money|investments?|deposits?|savings)\b", r"\bmade (?:\d{1,2} ?x|\d{1,2} times) (?:their|your|our) (?:money|investments?|deposits?)\b")
_WRITE_ME = _any(r"\b(?:message|text|dm|write|contact|add|whats ?app|msg)(?: to)? (?:me|us)\b", r"\b(?:on|via|in) (?:whats ?app|telegram|signal)\b")
# A club that meets, a class, a newsletter, an advisor with last year's numbers.
_NO_TIP = _any(r"\b(?:library|room|campus|class|course|meet(?:ing|s|up)?|minutes|webinar|newsletter|digest|recap|podcast|readers|letter|practice|play money|paper|game|contest|competition|challenge|round|watch ?list|charity|fundrais\w*|school|quarter|"
               r"(?:last|past) (?:year|12 months)|this year|in a year|portfolios?|review|book your|deposits this|revenue|sales|real estate|house|no way|scam|with care|be careful|mon|tues|wednes|thurs|fri|satur|sun)(?:days?)?\b")


def _sure_profit(text: str) -> int:
    return 25 if _MARKETS.search(text) and _GAINS.search(text) and _WRITE_ME.search(text) and not _NO_TIP.search(text) and "?" not in text[_GAINS.search(text).end():][:2] and not _jokes(text) else 0


# --- "Your loan is approved. Pay the insurance fee." ---------------------------------------------
_LOAN = r"(?:loans?|line of credit|cash advance)"
_LOAN_READY = _any(rf"\b{_LOAN}\b{_IN}{{0,60}}\b(?:approved|ready|waiting|granted)\b", rf"\bapproved\b{_IN}{{0,30}}\b{_LOAN}\b")
_FOR_THE_LOAN = r"(?:insurance|processing|admin\w*|activation|guarantee|security|release|handling|verification|clearance|upfront|advance)"
_A_FEE = r"(?:fee|deposit|payment|charge|premium|cost)"
_FEE_FIRST = _any(rf"{_SUM} (?:\w+ )?{_FOR_THE_LOAN} {_A_FEE}\b (?:is|must|has to|needs to)(?: be)? (?:required|needed|due|paid|sent)\b",
                  rf"\b(?:{_PAY}|need|require)\b{_IN}{{0,20}}(?:{_SUM}|\b{_BARE}) (?:\w+ )?{_FOR_THE_LOAN} (?:{_A_FEE}\b|(?=(?:to|first|and|before|now|today)\b))",
                  rf"\b(?:{_PAY}|need|require)\b{_IN}{{0,20}}{_SUM} for (?:the |your )?{_FOR_THE_LOAN}\b", rf"\bfirst (?:month|payment|instal\w+)\b{_IN}{{0,20}}{_SUM}{_IN}{{0,30}}\b(?:in advance|up ?front|before)\b", rf"\b(?:{_PAY}|need|require)\b{_IN}{{0,20}}\b{_FOR_THE_LOAN} {_A_FEE}\b{_IN}{{0,12}}{_SUM}")
_TO_A_STRANGER = _any(r"\b(?:e-?transfer|zelle|venmo|cash ?app|gift ?cards?|bitcoins?|btc|crypto|western union|moneygram|bank transfer)\b", _FREE_MAILBOX, rf"\b{_A_FEE}\b{_IN}{{0,12}} (?:to|at) \+?\d",
                      r"\bto (?:get|receive|release|unlock|have|access) (?:the|your|this) (?:\w+ )?(?:money|funds?|loan|cash|amount)\b", r"\bto (?:release|unlock) (?:it|funds?)\b", r"\b(?:before (?:we|the|your|you|it)|and we)\b(?: \w+){0,3} (?:deposit|release|transfer|send|sent|money|funds?|receive|get)\b")
# A lender takes its fee off the loan, or you pay it at the desk. A dealer, a lawyer or a shop has fees of its own.
_AT_THE_DESK = _any(r"\b(?:dealer\w*|car loan|motors?|honda|toyota|ford|kia|hyundai|mortgage|home loan|closing|signing|sign|notary|law|lawyer|branch|office|in person|desk|counter|secured|student|registrar\w*|school|college|library|projector|laptops?|equipment|"
                    r"hall|trailer|rentals?|credit union|pick-? ?up|statement|included|optional|taken off|deducted|back in|proof|before you (?:pick|move|come|ride)|bike|boat|truck|club|stall|co-?op|grant|keys?|treasurer|board|broker)\b", r"\b\d{1,5} \w+ (?:st|street|ave|avenue|rd|road|blvd)\b")


def _fee_before_the_loan(text: str) -> int:
    return 25 if _LOAN_READY.search(text) and _FEE_FIRST.search(text) and _TO_A_STRANGER.search(text) and not _AT_THE_DESK.search(text) and who_signs(text) != "name" else 0


# --- "Officer Tremblay from Canada Revenue Agency." ----------------------------------------------
_TAX_OFFICE = (r"(?:canada revenue(?: agency)?|cra|irs|internal revenue(?: service)?|service canada|social security(?: administration)?|hmrc|revenu qu[e\u00e9]bec|(?:canada )?border services(?: agency)?|cbsa|ircc|"
               r"immigration canada)")
_RANK = r"(?:officer|agent|inspector|investigator|detective)"
_NAMED = (r" (?!(?:at|of|from|with|in|for|is|was|and|or|will|can|may|must|should|has|have|to|who|that|about|on|by|if|your|today|number|line|desk|appointment|visit|call(?:s|ed)?)\b)"
          r"[^\W\d_][\w'.-]{1,20}")
# He says it about himself: at the start, or after "this is". "I spoke with Officer Patel" and "Officer Chen asked for" don't.
_ITS_ME = r"(?:^|[.!?\n] ?|\b(?:this is|i am|i'm|my name is|hello,?|hi,?) )(?:an? )?"
_ABOUT_HIM = r"(?!,? (?:\w+ )?(?:requested|asked|sent|called|said|says|told|approved|reviewed|confirmed|needs|wants|e-?mailed|accepted|closed|got|has|had|is|was|will|works?|can|of|recruit\w*|careers?|daycare|break)\b)"
_ITS_OFFICER = _any(rf"{_ITS_ME}{_RANK}(?:{_NAMED}){{1,2}}(?:,? badge\W{{1,3}}(?:no\.? ?|number )?\w{{2,10}})?\W{{1,3}}(?:(?:from|of|with|at|for|in) )?(?:the )?{_TAX_OFFICE}\b{_ABOUT_HIM}", rf"{_ITS_ME}{_TAX_OFFICE} {_RANK}{_NAMED}\b{_ABOUT_HIM}")
_YOUR_CASE = _any(r"\b(?:case|files?|matter|badge|urgent\w*|attempt|collections?|warrant|return (?:my|this|our) call|immediate\w*)\b", r"\byour (?:\w+ )?(?:account|number|debt|taxes)\b")


_JUST_WORK = _any(r"\b(?:recruit\w*|application|permit|parcel|witness|passport|interview|appointment)\b")


def _officer_of_the_tax(text: str) -> int:
    """The tax office writes letters. No officer of it texts you his number."""
    if not (_ITS_OFFICER.search(text) and _YOUR_CASE.search(text)) or _JUST_WORK.search(text) or _jokes(text):
        return 0
    return 25 if a_strange_number(text) or _free_call(text) or _CALL_ME.search(text) and _PHONE.search(text) else 0      # "call me about your file 514-..."


# --- "Ignore the last text, it was a scam. Your real agent is at ..." ----------------------------
_WAS_A_SCAM = _any(rf"\b(?:text|message|sms|call|e-?mail|code)\b{_IN}{{0,40}}\b(?:scam\w*|fraud\w*|fake|phishing|not from us)\b")
_THE_REAL = r"(?<!\bour )\b(?:real(?! estate)|actual|genuine|true|legitimate|official)\b(?: [\w&'-]+){0,4}?"
_REAL_AGENT = _any(rf"{_THE_REAL} (?:agents?|advis[eo]rs?|officers?|representatives?|specialists?|fraud (?:team|department|unit|desk)|security (?:team|department|unit|desk))\b")
_BANKS = (r"(?:bank|rbc|td|bmo|cibc|scotia(?:bank)?|tangerine|desjardins|simplii|national bank|laurentian|hsbc|chase|citi(?:bank)?|wells fargo|bofa|capital one|pnc|barclays|lloyds|natwest|halifax|santander|monzo|visa|master ?card|"
          r"amex|american express|paypal|interac)")
_A_BANK = _any(rf"\b{_BANKS}\b")
# "Your real advisor will call you. Our office: ..."
_NOT_HIS = _any(_CALL_ME.pattern, r"\b(?:our|will (?:call|phone|text|contact|write))\b")
# Somebody at home or at work who warns you.
_ON_YOUR_SIDE = _any(r"^\W{0,4}(?:(?:hi|hey|hello)\W{1,3})?(?:mu+m|mo+m|dad|grandma|grandpa|nana?|honey|babe)\b", r",? (?:mom|mum|dad|grandma|grandpa)[.!,]", r"\b(?:it|help ?desk|security team|admin)\b ?(?:alert|dept|department|services?)?:", r"\b(?:our|local|the|your) (?:[\w&'-]+ ){0,3}?branch\b", r"\bext\b", r"\bcredit union\b", r"\bi (?:found|checked|called|asked)\b")


def _the_real_agent(text: str) -> int:
    if not (_WAS_A_SCAM.search(text) and _A_BANK.search(text)) or _ON_YOUR_SIDE.search(text) or not a_strange_number(text):
        return 0
    # "I asked a real advisor at the branch. Call me at ..." gives you a friend's number.
    agent = _REAL_AGENT.search(text)
    number = agent and _PHONE.search(text, agent.end(), agent.end() + 80)
    return 25 if number and not _NOT_HIS.search(text, agent.end(), number.start()) else 0


# --- "We need your card number and PIN. Reply with it now." --------------------------------------
_NEEDS_SECRET = _any(rf"\b(?:we|i) (?:just |only |also |still |now |will )?(?:need|require|want) your (?P<what>{_SECRET})")
_SEND_IT = re.compile(r".{0,90}?(?:[.!?,;:]|\b(?:and|please|then|now)) (?:please |just |now )?(?:reply|respond|answer|text|send|message)(?: back| us| me| here| to us| with| over){0,2} (?:it|them|both|that|those|these)\b", re.I | re.S)
# A gym, a hotel and whoever pays you ask for numbers of their own.
_ASKED_BY_RIGHT = _any(r"\b(?:gym|parking|access|buzzer|garage|delivery|aeroplan|staff|badge|employee|door|lock|locker|(?<!social )insurance|repairs?|shop|technician|test|health|library|loyalty|member\w*|rooms?|hotel|inn|check-?in|reservation|booking|appointment|missed visit|on file|forms?|signed|"
                       r"payroll|hr|t4|first pay|onboarding|landlord|lease|tax return|portal|netflix|wi-?fi)\b")


# "To stop the transfer", "to close the case": nobody needs your PIN for that.
_TO_STOP_IT = _any(r"\bto (?:(?:help|immediately|quickly) )?(?:stop|block|protect|cancel|close|verify|secure|unlock|unblock|confirm|reactivate|restore|reverse|release|save|keep)\b", r"\b(?:your account is under attack|(?:is|was|got|been) (?:copied|cloned|hacked|stolen|compromised)|hacker|fraud\w*)\b")


def _secret_sent_back(text: str) -> int:
    if _ASKED_BY_RIGHT.search(text) or not _TO_STOP_IT.search(text):
        return 0
    return 25 if any(_SEND_IT.match(text, need.end()) for need in islice(_NEEDS_SECRET.finditer(text), 5)) else 0


# --- "Your SIM was cloned." -----------------------------------------------------------------------
_SIM = r"(?:(?:e-?sim|sim)(?: card)?)"
_LINE = r"(?:(?:phone |mobile |cell )?number|phone line)"
_WAS = r"(?:(?:is|was|has|have|had|got|been|being|just|also|now|again) ){1,4}"
_STOLEN = r"(?:cloned|hijacked|taken over(?! by (?:the|our|my|a new)\b)|(?:duplicated|copied) by (?:a |some|an? un|criminal|hacker|scammer|fraud))"
_COPIED = r"(?:cloned|duplicated|hijacked|copied|taken over)\b(?! (?:wrong|down|to|from|on|onto|into|over|in)\b)"
_LINE_COPIED = _any(rf"\byour {_SIM} {_WAS}{_COPIED}(?! ?\?)", rf"\byour {_LINE} {_WAS}{_STOLEN}(?! ?\?)", rf"\b(?:cloned|hijacked|duplicated|copied) your {_SIM}\b", rf"\b(?:cloned|hijacked) your {_LINE}\b", rf"^\W{{0,4}}(?:\w+ )?(?:alert|warning|notice)\W{{1,3}}{_LINE} (?:cloned|hijacked)\b")
_ON_A_LIST = _any(r"\b(?:directory|roster|list(?:ing)?|by mistake|spreadsheet|contacts|order|new (?:phone|system)|works|my|lab|demo|class|tests?|drill|training|read this)\b")
_PHONE_COMPANY = re.compile(r"\W{0,4}(?:rogers|bell|telus|fido|koodo|virgin|freedom|videotron|public mobile|verizon|at&t|t-?mobile|vodafone|o2|ee|three)\b[^:.!?]{0,20}:", re.I)
_ANSWER_THIS = _any(r"\b(?:reply|respond|answer|text(?: back)?|send)\W{1,4}(?:with\W{1,3})?(?:yes|y|ok|secure|lock|block|protect|confirm|\d{1,8})\b")


def _line_copied(text: str) -> int:
    if not _LINE_COPIED.search(text) or _ON_A_LIST.search(text) or _PHONE_COMPANY.match(text):
        return 0
    strange = a_strange_number(text)
    if _PHONE.search(text) and not strange:         # the phone company's own number
        return 0
    # "I think your number was cloned, call me" is a friend. Friends have no toll-free number.
    return 20 if _ANSWER_THIS.search(text) or strange and _CALL_IT.search(text) and (_free_call(text) or not _CALL_ME.search(text)) else 0


# --- "Your car insurance was cancelled. Pay by midnight." ----------------------------------------
_NOT_INSURED = _any(rf"\b(?:(?:car|auto|home|vehicle|truck) insurance|your (?:\w+ ){{0,3}}(?:insurance|coverage|policy))\b{_IN}{{0,40}}\b(?:cancell?ed|laps\w*|suspended|terminated|expired|inactive)\b")
_INSURANCE = _any(r"\binsurance\b")
_PAY_NOW = _any(r"\b(?:midnight|today|tonight|now|immediately|within \d+ hours?|in \d+ hours?)\b")
_TO_GET_IT_BACK = _any(r"\b(?:restor\w*|reinstat\w*|re-?activat\w*|(?:stay|be|get) covered|keep your|get it back|missed|failed|midnight|hours|illegal\w*|cancell?ed tonight)\b")
_TO_PAY = _any(rf"\b(?:pay|settle|reactivate|reinstate|restore)\b{_IN}{{0,40}}(?:{_SUM}|\bpay {_BARE})", rf"\bpay {_BARE}")
_LINKS = re.compile(r"(?<!\S)\S{1,200}\.[a-z]\S*", re.I)
# "CAA Insurance:", "Hill Mutual", "Tom, Larkfield Brokers". Whoever signs like that is let off, "AutoCover:" isn't.
_AN_INSURER = re.compile(r"\b(?!(?:Your|Car|Auto|Home|Vehicle|Truck|The|Our|My|Quick|Online|Cheap|Best|National|Notice|Alert|Final|Urgent)\b)[A-Z][\w&'-]+ (?:[A-Z][\w&'-]+ )?(?:[Ii]nsurance|[Mm]utual|[Bb]rokers?|[Aa]ssurances?)\b|\b[Yy]our broker\b|\b[Bb]roker [A-Z]|\b[A-Z][a-z]+(?:,| at| from) [A-Z][a-z]+\W*$")
_A_NEW_ONE = _any(r"\b(?:as you asked|better|cheaper|by mistake|no need to pay|found you|new (?:one|policy|insurer)|proof|rental|landlord|tenants?|condo)\b")
_LABEL = re.compile(r"^\W{0,3}([^:.!?]{2,30}):\s")


def _signed_by_an_insurer(text: str, hosts: Iterable[str]) -> bool:
    if _AN_INSURER.search(_LINKS.sub(" ", text)) or _A_NEW_ONE.search(text):
        return True
    label = _LABEL.match(text)
    names = {name for name in re.findall(r"[a-z0-9]{3,}", label[1].lower())} if label else set()
    return any(name in re.split(r"[.-]", host) or len(name) > 4 and name in host for host in islice(hosts, 5) for name in names - {"insurance", "auto", "car", "cover", "policy", "notice", "alert", "urgent", "final"})


def _insurance_by_midnight(text: str, hosts: Iterable[str] = ()) -> int:
    if not (_NOT_INSURED.search(text) and _INSURANCE.search(text) and _TO_PAY.search(text) and _PAY_NOW.search(text) and _TO_GET_IT_BACK.search(text)):
        return 0
    return 0 if _signed_by_an_insurer(text, hosts) else 20


# --- "You have won $25,000. Bring the $50 processing fee." ---------------------------------------
_WON = r"\b(?:won|winners? of)\b"
_WON_MONEY = _any(rf"{_WON}(?: \w+){{0,3}}? (?:{_SUM}|{_BARE})", rf"\byou(?:'re| are) (?:\w+ ){{0,3}}winner\b.{{0,20}}{_SUM}")
_WON_A_PRIZE = _any(rf"{_WON}{_IN}{{0,60}}\b(?:draw|raffle|lottery|lotto|sweepstakes?|giveaway|prize|jackpot)\b")
_TO_GET_IT = r"(?:processing|(?<!shipping and )(?<!shipping & )handling|release|claim|clearance)"
_ANY_FEE = rf"(?:{_TO_GET_IT}|admin\w*|insurance|activation|verification|transfer|legal)"
_COST = r"(?:fee|charge|cost)"
_FEE = re.compile(rf"(?:(?P<a>{_SUM}) (?:(?:for|to cover) (?:the |our )?)?{_ANY_FEE} {_COST}\b|\b(?:{_PAY}|bring) (?P<b>\d{{2,5}}) {_ANY_FEE} {_COST}\b|(?P<c>{_SUM}) for processing\b|\b{_ANY_FEE} {_COST}\b{_IN}{{0,12}}?(?P<d>{_SUM})|"
                  rf"(?P<e>{_SUM}) (?:\w+ )?tax(?:es)? (?:must|has to|have to|needs? to|is due|first|before)\b|\b{_PAY}\b{_IN}{{0,20}}?(?P<f>{_SUM}) (?:\w+ )?tax(?:es)?\b|\b{_PAY}\b{_IN}{{0,20}}?\btax(?:es)? of (?P<g>{_SUM}))", re.I)
_NOT_TO_PAY = re.compile(r"[^.!]{0,40}\b(?:taken off|took off|take off|taken from|kept back|waived|already paid|is paid|included|(?<!not be )(?<!n't be )(?<!not )deducted)\b", re.I)
# You must pay it to get the prize. "The $75 fee for the transcript goes to your school" is only a fee.
_BRING_IT = _any(rf"\b(?:{_PAY}|bring|cover|settle)\b(?! (?:back|you)\b)")
_TO_CLAIM = re.compile(rf"{_IN}{{0,30}}?\b(?:to (?:claim|collect|get|receive|release|unlock)|first|before (?:we|you)|(?:must|has to|have to|needs? to) be paid|(?:is|are) (?:needed|required|due (?:today|now|at pick-? ?up|first))|can'?t be deducted)\b", re.I)
# A small shop, a church and the radio charge a few dollars for the card reader.
_NEARBY = _any(r"\b(?:church|school|guild|legion|hockey|radio|store|shop|coffee|cafe|fair|gala|bingo|library|arena|checkout|ticketmaster|box office|check-?in|tickets?|marathon|race|permit|cleaning|installation|rotary|club|festival|team|class)\b")
# Who wins an auction pays for it.
_AUCTION = _any(r"\bwon (?:\w+ ){0,3}(?:bids?|auctions?|lot)\b")
_WON_AT_WORK = _any(r"\b(?:tender|bid|contract|scholarship|tuition|horse|small claims|toward|film|grant|we won|i won)\b")
_A_DRAW = _any(r"\b(?:draw|raffle|lottery|lotto|sweepstakes?|giveaway|jackpot)\b")


def _fee_for_the_prize(text: str) -> int:
    money = _WON_MONEY.search(text)
    if not (money or _WON_A_PRIZE.search(text)) or _WON_AT_WORK.search(text) or _AUCTION.search(text) and not _A_DRAW.search(text) or _jokes(text):
        return 0
    for fee in islice(_FEE.finditer(text), 5):
        said = next(part for part in fee.groups() if part)
        worth = 10_000 if _HIDDEN.search(said) else int(_DIGITS.search(said)[0].replace(",", "")[:9])
        if worth <= 30 or worth <= 60 and _NEARBY.search(text) or _NOT_TO_PAY.match(text, fee.end()) or not (_BRING_IT.search(fee[0]) or _TO_CLAIM.match(text, fee.end()) or _BRING_IT.search(text, max(0, fee.start() - 40), fee.start())):
            continue
        if money or re.search(_TO_GET_IT, fee[0], re.I):
            return 25
    return 0


# --- "14 viruses were found. Renew today." --------------------------------------------------------
_BUGS = r"(?:virus(?:es)?|threats?|infections?|trojans?)"
_COUNTED = _any(rf"\b(?:found|detected|has|have|with)\b[^.!?]{{0,12}} (?:[3-9]|[1-9]\d{{1,3}}) (?:\w+ )?{_BUGS}\b", rf"\b(?:[3-9]|[1-9]\d{{1,3}}) (?:\w+ )?{_BUGS}\b[^.!?]{{0,20}}\b(?:found|detected)\b", r"\bviruses were found\b")
_UNPROTECTED = _any(r"\b(?:protection|anti-?virus|security|shield|subscription|defender)\b[^.!?]{0,30}\b(?:ended|expired|ran out|run out|lapsed|off|disabled|inactive)\b")
_DEVICE = _any(r"\b(?:computer|pc|laptop|mac|device|i ?phone|i ?pad|phone|tablet|anti-?virus|virus protection|subscription|scan|mcafee|norton|avast|windows|android)\b")
_RENEW = _any(r"\b(?:renew|restore|turn (?:it )?on|activate|re-?activate|upgrade|update|click|download|install)\b")
# Whoever looks after the computers at work, and an app that signs with its own name.
_THEIR_JOB = _any(r"\b(?:work|office|staff|school|college|university|team|it|help ?desk|company|network|portal|quarantin\w*|blocked|log|report|testing|labs?|when you get home|ward|hospital|(?:dad|mom|mum)'?s|i'?ll|i put|i use)\b(?! (?:is|was|has|now|here|on|safe|today|back|again)\b)",
                  r"^\W{0,4}(?:norton|mcafee|malwarebytes|bitdefender|avast|avg|avira|kaspersky|eset|sophos|trend micro|webroot|f-?secure|lookout|total ?av|(?:windows |microsoft )?defender)\b[^:.!?]{0,20}:")


def _viruses_counted(text: str) -> int:
    if not (_COUNTED.search(text) and _UNPROTECTED.search(text) and _DEVICE.search(text)) or _THEIR_JOB.search(text):
        return 0
    return 25 if _RENEW.search(text) else 0


# --- "Your withdrawal of 1.2 BTC is pending. Pay the tax." ---------------------------------------
_COINS = _any(rf"\b(?:{_COIN}|crypto\w*)\b")
_TAKING_OUT = _any(rf"\b(?:withdraw\w*|pay-?outs?|cash(?:ing)? ?out|profit)\b{_IN}{{0,60}}\b(?:pending|on hold|held|frozen|waiting|ready|approved|locked|blocked|stopped)\b", r"\bwithdrawals? (?:needs?|requires?)\b", r"\b(?:waiting|ready) to be withdrawn\b", r"\bto withdraw\b(?! from)",
                   r"\bcomplete (?:your|the) (?:withdrawal|payout)\b")
_TAX = r"(?:tax(?:es)?|fees?|charge|deposit)"
_YOUR_COINS = _any(r"(?:^|[.!?:] ?|\byour\b(?: [\w.,]+){0,4} )(?:\w+ )?(?:withdrawal|payout|profit|cash-?out)\b", rf"\byour\b{_IN}{{0,40}}\b(?:{_COIN}|crypto\w*|wallet|balance|account)\b")
_PAY_TO_GET = _any(rf"{_SUM} (?:\w+ )?{_TAX} is (?:needed|required|due)\b", rf"\b{_PAY}\b{_IN}{{0,40}}?\b{_TAX}\b", rf"\b(?:needs?|requires?)\b{_IN}{{0,20}}\b(?:tax|fee|deposit)\b", rf"\b(?:tax|fee|deposit)\b{_IN}{{0,20}}\b(?:must|has to|needs to) be paid\b")
# An exchange charges a few dollars in its app. The tax on what you earned is due in April. And whoever asks whether it's normal isn't the scammer.
_NO_FEE = _any(rf"\b(?:not|never|no|don'?t|without)\b{_IN}{{0,25}}\b(?:{_PAY}|{_TAX})\b", r"\b(?:settings|in the app|capital gains?|next (?:april|year|spring)|this year|accounting|return|course|(?:tax|fee|deposit) (?:is|was|were|are) (?:already )?paid|already paid)\b", r"\bi (?:can'?t|cannot)\b", r"\bmy (?:\w+ )?(?:bitcoins?|crypto|withdrawal|coins|payout)\b", r"\bwe (?:still )?have to pay\b", r"\bi (?:must|have to|need to) pay\b", r"\b(?:do you want me|should i|you asked|want me to)\b", r"\?\W*$")


def _tax_on_coins(text: str) -> int:
    if not (_COINS.search(text) and _TAKING_OUT.search(text) and _PAY_TO_GET.search(text) and _YOUR_COINS.search(text)) or _WAS_SENT_ONE.search(text) or _NO_FEE.search(text):
        return 0
    return 25 if any(50 <= worth for worth in _amounts(_OF_COINS.sub(" ", text))) else 0


_OF_COINS = re.compile(rf"\b\d[\d,.]{{0,12}} ?{_COIN}\b", re.I)


# --- The same in French, where only the scammer says it ------------------------------------------
_SOMME = r"(?:\$ ?\d{3,6}|\b\d{3,6} ?(?:\$|\u20ac|(?:euros?|dollars?|cad)\b))"
_TES_PROCHES = r"(?:(?:ta|ton|tes|votre|vos) (?:femme|mari|famille|amis|parents|m[e\u00e8]re|p[e\u00e8]re|patron|coll[e\u00e8]gues|contacts|enfants|proches)|tout le monde|tous tes|tous vos)"
_JE_PUBLIE = _any(rf"\b(?:ou|sinon),? (?:je|on|nous)(?: \w+)?(?: l'| les? | la | )(?:envo[iy]\w+|publi\w+|montr\w+|partag\w+|diffus\w+)\b{_IN}{{0,50}}\b{_TES_PROCHES}")
_INTIME = _any(r"\b(?:photos?|vid[e\u00e9]os?|images?) (?:intimes?|priv[e\u00e9]e?s?|nue?s?)(?!\w)", rf"\b{_COIN}\b")
_NOUS_AVONS = _any(r"\b(?:nous (?:avons|d[e\u00e9]tenons)|on a|j'ai) (?:votre|ton|ta) (?:fils|fille|mari|femme|m[e\u00e8]re|p[e\u00e8]re|enfant|fr[e\u00e8]re|s[o\u0153]e?ur)\b")
_OU_IL_MEURT = _any(r"\b(?:il|elle) (?:meurt|mourra|va mourir)\b", r"\b(?:jamais|plus) (?:le |la )?(?:revoir|reverr\w+)\b", r"\b(?:le|la) (?:reverr\w+ (?:plus|jamais)|revoir vivante?)\b")
_VOTRE_SIM = _any(r"\bvotre (?:carte )?sim (?:a [e\u00e9]t[e\u00e9]|est|vient d'[e\u00ea]tre) (?:clon|copi|dupliqu|pirat)[e\u00e9]e?(?!\w)(?! ?\?| (?:sur|dans|vers)\b)")
_REPONDEZ = _any(r"\br[e\u00e9]pondez\W{1,4}(?:par\W{1,3}|avec\W{1,3})?(?:oui|ok|\d{1,8}|bloquer)\b")
_AGENT_DE_LARC = _any(rf"{_ITS_ME.replace('this is', 'ici').replace('i am', 'je suis')}(?:l')?(?:agent|inspecteur|inspectrice|enqu[e\u00ea]teur) {_NAMED[1:]}(?: [\w'-]+)?,? (?:de l'|de |du |pour )?(?:arc|agence du revenu(?: du canada)?|revenu (?:qu[e\u00e9]bec|canada))\b(?! a\b)")
_RAPPELEZ_MOI = _any(r"\b(?:r?appelez|contactez|joignez)[- ]moi\b")
_VOTRE_NIP = _any(r"\bbesoin de votre num[e\u00e9]ro de carte(?! d')(?: \w+)? et (?:de )?(?:votre |le )?(?:nip|cvv|code)\b", r"\bbesoin de votre (?:nip|cvv)\b")
_POUR_BLOQUER = _any(r"\b(?:bloquer|s[e\u00e9]curiser|prot[e\u00e9]ger|annuler|arr[e\u00ea]ter|fraude\w*|v[e\u00e9]rifier)\b")
_CHEZ_EUX = _any(r"\b(?:notaire|concessionnaire|succursale|signature|courtier|conseill[e\u00e8]re?|bureau)\b")
_RENVOYEZ = _any(r"\b(?:r[e\u00e9]pondez|envoyez|renvoyez)(?:[- ](?:nous|les?|moi))*\b")
_VOTRE_RETRAIT = _any(rf"\bretrait\b{_IN}{{0,30}}\b{_COIN}\b{_IN}{{0,30}}\b(?:attente|bloqu[e\u00e9]|gel[e\u00e9]|suspendu)")
_PAYEZ_LA_TAXE = _any(rf"\b(?:payez|versez|envoyez|r[e\u00e9]glez)\b{_IN}{{0,30}}\b(?:taxe|frais|imp[o\u00f4]t)\b{_IN}{{0,20}}{_SOMME}{_IN}{{0,20}}\b(?:pour|avant)\b")


_VOTRE_PRET = _any(rf"\bpr[e\u00ea]t\b{_IN}{{0,40}}\bapprouv")
_FRAIS_AVANT = _any(rf"\b(?:payez|versez|envoyez|r[e\u00e9]glez)\b{_IN}{{0,20}}\bfrais (?:d'assurance|de (?:dossier|traitement|garantie|d[e\u00e9]blocage))\b{_IN}{{0,12}}{_SOMME}{_IN}{{0,40}}\bavant (?:le (?:d[e\u00e9]p[o\u00f4]t|versement|virement)|de recevoir)")
_CETAIT_UNE_FRAUDE = _any(rf"\b(?:texto|message|sms|appel)\b{_IN}{{0,30}}\b(?:fraud\w*|arnaque|faux)\b")
_VRAI_CONSEILLER = _any(rf"(?<!un )\bvrai (?:conseiller|agent|repr[e\u00e9]sentant)\b{_IN}{{0,12}}\b{_BANKS}\b")
_PLUS_ASSURE = _any(rf"\bvotre assurance (?:auto|habitation|v[e\u00e9]hicule|maison)\b{_IN}{{0,20}}\b(?:annul|suspend)\w*")
_PAYEZ_VITE = _any(rf"\b(?:payez|r[e\u00e9]glez)\b{_IN}{{0,12}}{_SOMME}{_IN}{{0,12}}\b(?:avant minuit|aujourd'hui|ce soir|maintenant|imm[e\u00e9]diatement)")
_DES_VIRUS = _any(r"\b(?:[3-9]|[1-9]\d{1,2}) (?:virus|menaces) (?:ont [e\u00e9]t[e\u00e9]|sont) (?:d[e\u00e9]tect|trouv)")
_SANS_PROTECTION = _any(r"\b(?:antivirus|protection)\b(?: \w+){0,3} expir")


def _in_french(text: str, sent: bool) -> tuple[str, int] | None:
    text = re.sub(r"(?<=\d)[ \u00a0](?=\d{3}(?:\D|$))", "", text)
    if _jokes(text):
        return None
    asks = re.search(_SOMME, text, re.I)
    if asks and _JE_PUBLIE.search(text) and _INTIME.search(text):
        return "Threat to share private pictures", 45
    if asks and _NOUS_AVONS.search(text) and _OU_IL_MEURT.search(text):
        return "Threat to you or your family", 45
    if _AGENT_DE_LARC.search(text) and _RAPPELEZ_MOI.search(text) and a_strange_number(text):
        return "Someone posing as a government office", 25
    if _VOTRE_NIP.search(text) and _RENVOYEZ.search(text) and _POUR_BLOQUER.search(text):
        return "Asks for your PIN or a secret number", 25
    if _VOTRE_SIM.search(text) and _REPONDEZ.search(text):
        return "Says your SIM or number was copied", 20
    if _VOTRE_RETRAIT.search(text) and _PAYEZ_LA_TAXE.search(text):
        return "Crypto payout that wants a fee first", 25
    if _VOTRE_PRET.search(text) and _FRAIS_AVANT.search(text) and not _CHEZ_EUX.search(text):
        return "Loan that wants a fee first", 25
    if _CETAIT_UNE_FRAUDE.search(text) and _VRAI_CONSEILLER.search(text) and _free_call(text) and a_strange_number(text):
        return "Someone posing as your bank", 25
    if sent and not _LABEL.match(text) and not _CHEZ_EUX.search(text) and _PLUS_ASSURE.search(text) and _PAYEZ_VITE.search(text):
        return "Cancelled insurance with an unknown link", 20
    if sent and not _LABEL.match(text) and _DES_VIRUS.search(text) and _SANS_PROTECTION.search(text):
        return "Fake computer help", 25
    return None


# What it is, how to say it, whether it needs a link we can't vouch for, and how sure we are (0: not at all).
_CLASSICS = (
    ("Threat to share private pictures",
     "It says it will show private pictures or a video of you unless you pay. Criminals send these same words to thousands of people, and mostly "
     "have nothing. Don't pay and don't answer: whoever pays is asked again. Keep the message, block the number, and tell the police or "
     "somebody you trust.", False, _blackmails),
    ("Threat to you or your family",
     "It says somebody close to you is held or in danger unless you pay. Criminals send this to strangers and hope you panic. Call that person now, on "
     "the number you already have, or somebody who is near them. Don't pay. If you can't reach them, call the police.", False, _held_for_money),
    ("Someone in trouble who needs money",
     "It says somebody close to you is in trouble with the law and needs money. Scammers use this on parents and grandparents. Don't "
     "answer, and don't call the lawyer in it. Call that person on the number you already have.", False, _child_in_jail),
    ("Family member with a new number",
     "It says a phone is broken, writes from a new number and wants something paid. Scammers send these words to strangers. "
     "Call the old number before you answer or send anything.", False, _new_number_to_pay),
    ("Offer you didn't ask for",
     "It talks about a car warranty and gives a number, but doesn't say which company it comes from. Calls like this end with somebody "
     "asking for your card. If you do have a warranty, use the number on your contract.", False, _warranty_call),
    ("Promise of easy profit",
     "It promises a profit no honest investment makes in weeks. The first gains are only numbers on a screen, and you can't take your money "
     "out. Don't answer, and don't send any.", False, _sure_profit),
    ("Loan that wants a fee first",
     "It says a loan is approved and wants money before you get it. Real lenders take their fee out of the loan. Once you pay, "
     "the loan never comes.", False, _fee_before_the_loan),
    ("Someone posing as a government office",
     "It says it is an officer of the tax office or another government office and gives you a number. Those offices write letters or put it in your online "
     "account. Look up the office's number yourself and ask there.", False, _officer_of_the_tax),
    ("Someone posing as your bank",
     "It calls another message a scam and then gives you a number of its own. That is a trick to look honest. Call the "
     "number on the back of your card.", False, _the_real_agent),
    ("Asks for your PIN or a secret number",
     "It wants your card number, PIN or SIN in a message. No bank, shop or office asks for that. Don't send it. "
     "If you already did, call the number on the back of your card.", False, _secret_sent_back),
    ("Says your SIM or number was copied",
     "It says somebody copied your SIM or your number and wants an answer or a call. Phone companies don't fix that by text. Call your "
     "phone company on the number on your bill, and never pass on a code.", False, _line_copied),
    ("Cancelled insurance with an unknown link",
     "It says your insurance is gone unless you pay at once, and its link isn't a site we know. Insurers write you a letter first. Call your "
     "insurer or broker on the number on your policy.", True, _insurance_by_midnight),
    (_PRIZE_STORY,
     "It says you won, and wants a fee before you get it. A real prize costs nothing. Don't pay, and don't go there with cash.", False, _fee_for_the_prize),
    ("Fake computer help",
     "It counts viruses on your device and wants you to renew something. No text or website can see viruses on your phone or computer. Don't use the "
     "link. Open the protection you already have, or ask somebody you trust.", True, _viruses_counted),
    ("Crypto payout that wants a fee first",
     "It says your crypto is ready and wants a tax or a fee before you get it. No real exchange asks for that. The money on the screen isn't there, "
     "and what you pay is gone.", False, _tax_on_coins),
)


_ADVICE = {title: detail for title, detail, *_ in _CLASSICS}

# "0.02 BTC" isn't the end of one sentence and the start of another (see stories.sentences).
_CUT_COIN = re.compile(rf"(\d)\. (?=(?:{_COIN}|cad|usd|eur|gbp|aud|nzd|chf|inr)\b)", re.I)
_SHORT = {"ur": "your", "u": "you", "txt": "text", "num": "number", "vidoe": "video", "vid": "video", "wk": "week", "wks": "weeks", "warrnty": "warranty", "waranty": "warranty", "withdrwl": "withdrawal", "pls": "please"}
_SHORT_WORDS = re.compile(rf"\b(?:{'|'.join(_SHORT)})\b", re.I)


def classic_findings(text: str, sent: bool = False, hosts: Iterable[str] = ()) -> list[Finding]:
    """At most one warning. `sent` says the text sends you to a link we can't vouch for (see stories.as_told),
    `hosts` are the sites it links to."""
    text = _SHORT_WORDS.sub(lambda word: _SHORT[word[0].lower()], _CUT_COIN.sub(r"\1 ", text[:4000]))
    for title, detail, needs_link, told in _CLASSICS:
        if (sent or not needs_link) and (weight := told(text, hosts) if told is _insurance_by_midnight else told(text)):
            return [Finding(WARN, title, detail, weight=weight, category="content")]
    if found := _in_french(text, sent):
        return [Finding(WARN, found[0], _ADVICE[found[0]], weight=found[1], category="content")]
    return []

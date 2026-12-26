"""Three of the oldest scams, in texts with little else to go on: blackmail with private pictures,
somebody held for money, and a loan that wants a fee first.

Vets, camps, photographers and lenders write about the same things, and friends joke about them. So
each check needs the threat or the demand itself, and leaves a text alone when an honest one could
say the same. Only a threat no honest text makes is "likely a scam" by itself. Read last, so there
is one warning at most."""

from __future__ import annotations

import re
from itertools import islice

from .models import WARN, Finding
from .stories import _MONEY_SUM, _any
from .text_tricks import _A_STORY, _FROM_ME, _LAUGHS, _NO_STORY
from .whose_number import _FREE_MAILBOX, who_signs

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


_SMILES = _any(_LAUGHS.pattern, r"\b(?:kidding|messing|joking|teasing|mdr+)\b", r"(?<![\w:])[:;=][-']?[)DPp3](?!\w)", r"\bxd\b", r"[\U0001f600-\U0001f60b\U0001f60e\U0001f61b-\U0001f61d\U0001f642\U0001f643\U0001f92a\U0001f973]")
_NO_JOKE = _any(r"\b(?:not|no|isn'?t|think|is this) (?:\w+ ){0,3}?(?:joke|joking|kidding|messing|teasing)\b")


def _jokes(text: str) -> bool:
    return bool(_SMILES.search(text)) and not _NO_JOKE.search(text)


# "It says pay $800 or ...", "... Is this real?" Not "don't think this is a scam".
_PASSED_ON = _any(r"(?<!\byou )\b(?:texted|sent|wrote|messaged)(?: to)? (?:me|us)(?: (?:a|this) (?:text|message))?(?: saying\b|:)", r"(?<!\bsend a )\b(?:text|message|one)s?\b(?:[^.!?]{0,25} (?:that|which) says?| like)\b",
                  r"\b(?:it|they|(?:someone|somebody)\b[^.!?]{0,40}) says? pay\b", r"\bit says(?:\W*$| (?:they|i|that)\b)",
                  r"\b(?:it|this|that)(?:'?s| is) (?:just )?an? (?:scam|hoax),? right\W*\?\W*$", r"\bis (?:it|this|that)(?: \w+)? (?:an? )?(?:scam|hoax|fake|real|legit)\b[^.!?]{0,12}\?\W*$")
# The threat somebody got, between quotes in their own words.
_QUOTED = re.compile(r"[\"\u201c\u00ab][^\"\u201d\u00bb]{15,}[\"\u201d\u00bb]")
# "Scammers are calling parents claiming we have your son ...": a warning about the scam, up to the end of that sentence.
_SAYING = r"\b(?:claim(?:s|ing)?|say(?:s|ing)?|tell(?:s|ing)?|demand(?:s|ing)?|threaten(?:s|ing)?)\b"
_RETOLD = _any(rf"(?<!\bwe are )(?<!\bwe're )(?<!\bi am a )(?<!\bi'm a )\b(?:scammers?|fraudsters?|con artists?|phishing|(?:scam|fake|fraudulent) (?:calls?|texts?|e-?mails?|messages?)|(?:criminals|hackers|crooks|thieves)(?= (?:are|have|keep|who|now|call|text|e-?mail|claim|say|tell|demand|threaten)))\b{_IN}{{0,60}}?{_SAYING}{_IN}*",
               rf"(?<!\bmy )(?<!\bour )\b(?:calls|texts|e-?mails|messages|callers)\b{_IN}{{0,25}}?\b(?:claim|say|demand|threaten)ing\b{_IN}*",
               rf"(?<!\bsommes des )\b(?:arnaqueurs?|fraudeurs?|escrocs?|faux (?:appels?|textos?|courriels?|messages?)|hame[c\u00e7]onnage)\b{_IN}{{0,60}}?\b(?:dis(?:ant|ent)|pr[e\u00e9]tend(?:ant|ent)|affirm(?:ant|ent)|r[e\u00e9]clam(?:ant|ent)|demand(?:ant|ent)|mena(?:\u00e7ant|cent)|[e\u00e9]criv(?:ant|ent))\b{_IN}*")
_ON_STAGE = _any(r"\b(?:theat(?:re|er)|rehears\w+|scene \d+|your lines)\b")


def _in_a_film(text: str) -> bool:
    """Whether it is about a film, a play or a book. "This is no movie" is about none of them."""
    return bool(_ON_STAGE.search(text)) or not _FROM_ME.search(text) and any(not _NO_STORY.search(text, max(0, told.start() - 80), told.start()) for told in islice(_A_STORY.finditer(text), 10))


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
_EXPOSED = _any(rf"\b(?:or(?: else)?|otherwise|if not)\b,? {_SHOWN}", rf"{_NOT_PAID}{_IN}{{0,60}}?[ ,]{_SHOWN}", rf"\b{_SHOWN}{_IN}{{0,25}}?(?:{_NOT_PAID}|\botherwise\b)", rf"{_SUM} stops (?:it|this|them|me)\b")
_WHO_SEES = _any(rf"\b{_YOUR_PEOPLE}\b", r"\b(?:(?:everyone|everybody)(?! (?:on|in|from|at) the\b)|online|everywhere|on(?:to)? the (?:internet|web)|facebook|instagram|tik ?tok|(?:publish|leak|post|upload) (?:\w+ ){0,3}?\w+)\b")
_WHAT = _any(rf"\b{_PICTURES}\b", r"\beverything\b", r"\bwhat you (?:did|do|were doing|watch\w*)\b", r"\brecorded your?\b")
_PRIVATE = _any(rf"\b(?:private|intimate|naked|nude|explicit|dirty)\W{{1,2}}(?:\w+ )?{_PICTURES}\b", r"\bnudes\b", r"\b(?:through|on|from|into|hacked) (?:your |the )?web ?cam\b",
                r"\bhacked (?:in ?to )?(?:your|the camera)\b", r"\b(?:recorded|filmed) you\b[^.!?]{0,30}\bcamera\b")
# No photographer says these.
_INTIMATE = _any(_PRIVATE.pattern, r"\bwhat you (?:did|do|were doing|watch)\b", r"\bfull access to your\b", r"\b(?:my|our|for) silence\b")
_EVERYDAY = _any(r"\b(?:wedding|studio|albums?|gallery|prints?|invoice|balance|repairs?|session|archive|yearbook|recital|rights|usb|dvd|order(?:ed)?|deposit|collections|owe|rent|landlord|lease|insurance|dashcam|coach|team|league|"
                 r"asleep|sleep\w*|snor\w*|sing\w*|karaoke|danc\w*|costume|passed out|drunk|bab(?:y|ies)|high school|childhood|tattoo|haircut|bet|birthday|party|sunburn\w*|cry(?:ing)?|cried|prom|halloween|trip|vacation|hockey|"
                 r"dinner|pizza|beers?|wait(?:ing )?list|edited|permission|consent|dogs?|cats?|chicken|tickets?|our own|damage|fence|cabin|mine|review|cost|costs|cover|neighbou?r|court|class|group|flights?|car|edit)\b")


# "The $350", "the $600 for the fence": you both know what it is for.
_KNOWN_SUM = _any(rf"\b(?:the|your|last|other) {_SUM}")


def _blackmails(text: str) -> int:
    if not (_EXPOSED.search(text) and _WHAT.search(text) and _WHO_SEES.search(text)) or _PASSED_ON.search(text):
        return 0
    # A smile doesn't take back a big sum for naked pictures.
    if _jokes(text) and not (_PRIVATE.search(text) and _asks(text, 500) and not _EVERYDAY.search(text)):
        return 0
    if (_INTIMATE.search(text) or _HIDDEN.search(text)) and _asks(text, 100):
        return 45
    return 25 if _asks(text, 500) and not _EVERYDAY.search(text) and not _KNOWN_SUM.search(text) else 0


# --- "We have your son." -------------------------------------------------------------------------
_PERSON = r"(?:son|daughter|child|kids?|children|wife|husband|mother|father|mom|mum|dad|brother|sister|grand(?:son|daughter|child|children|ma|pa|mother|father)|girlfriend|boyfriend|niece|nephew|parents|family|baby|boy|girl)"
_YOURS = rf"your (?:\w+ )?{_PERSON}\b(?!['\u2019])"
_HELD = _any(rf"\b(?:i|we)(?: just)?(?: have| got| took| hold| kidnapped| grabbed|(?:'ve| have) (?:got|taken|kidnapped|grabbed)|(?:'re| are|'m| am) holding) {_YOURS}", rf"(?:^|[.!?] )got {_YOURS}",
             rf"\b{_YOURS} (?:is|are) (?:\w+ )?(?:with (?:us|me)|in our hands)\b", rf"\b{_YOURS} (?:has|have|was|were|is|are) (?:been )?(?:kidnapped|abducted|taken)\b")
_HIM = r"(?:him|her|them)"
# A pet is rarely stolen and often at the vet: that is a reason for care, never "likely a scam".
_HAS_YOUR_PET = _any(r"\b(?:i|we)(?:'ve| have)?(?: got| have| took)? your (?:\w+ )?(?:dog|cat|puppy|pet)\b(?!['\u2019])")
_NO_MORE_PET = _any(r"\bor you(?:'ll| will)? (?:never|not|won'?t) (?:ever )?see (?:him|her|it|your (?:\w+ )?(?:dog|cat|puppy|pet)) (?:again|alive)\b")
_PET_CARE = _any(r"\b(?:food|fed|feed\w*|walk(?:s|ed|ing)?|bath|trim|chip|fine|fee|bill|balance|reward|adoption)\b")
_NEVER_AGAIN = _any(rf"\b(?:never|not|won'?t) (?:ever )?see (?:{_HIM}|it|{_YOURS}) (?:again|alive)\b", rf"\b(?:i|we|they)(?:'ll| will|(?:'re| are) going to)? (?:kill|hurt|harm|shoot) {_HIM}\b", r"\bkidnapped\b.{0,80}\btell (?:nobody|no one)\b")
_OR_DEAD = _any(r"\b(?:or|police|cops),? (?:he|she|they)(?:'ll| will)? (?:dies?|gets? (?:hurt|killed)|(?:is|are|be) dead)\b", rf"\b(?:want|see|get)\b{_IN}{{0,40}}\balive\b", r"\balive for now\b")
_HUSH = _any(r"\b(?:no|without) (?:the )?(?:cops|police)\b", r"\b(?:don'?t|do not|never|if you) (?:call|tell|contact|involve|go to|talk to) the (?:cops|police)\b", r"\btell (?:nobody|no one)\b", r"\b(?:kidnapped|abducted)\b",
             rf"\blet {_HIM} go\b(?! (?:home|early|to|at|for|swim|play))", rf"\bwant {_HIM} back(?= ?(?:[.!?]|$))", r"\bcomes? home safe\b")
_BACK_ALIVE = _any(rf"\bif you (?:want|wish|hope)\b{_IN}{{0,30}}\b(?:your (?:\w+ )?{_PERSON}|him|her)\b{_IN}{{0,20}}\b(?:back|home|again|returned) alive\b")
# Whoever looks after them says "we have your son" too, and "she will die without surgery".
_LOOKED_AFTER = _any(r"\b(?:vets?|veterinar\w+|animal|kennels?|boarding|groom\w*|surgery|operation|clinic|hospital|doctor|dr|nurse|er|ambulance|emergency|treatments?|procedure|estimate|medicine|vaccin\w*|x-?rays?|camp|daycare|dentist\w*|shelter|sitter|registered|practice|"
                     r"lessons?|class|coach|team|group|field trip|(?<!from )school|bus|pharmacy|police station|(?:he|she|they)(?:'s| is|'re| are) (?:\w+ )?(?:fine|ok|okay|safe|awake|happy|great)|party|spa|golf|airport)\b")
_PAY_ME = rf"\b{_PAY}\b (?:(?:me|us) )?(?:{_SUM}|{_BARE}){_IN}{{0,30}}?\b"
_NOTHING_HAPPENS = _any(rf"(?:{_PAY_ME}|{_SUM} (?:by|before) \w+ )(?:and|so|then|that) nothing (?:bad |else )?(?:will |is going to )?happens? to (?:you (?:or|and) )?(?:any(?:one|body) in )?your (?:\w+ )?{_PERSON}\b(?!['\u2019])",
                        rf"{_PAY_ME}or (?:else )?something (?:bad |terrible )(?:will |is going to )?happens? to (?:you (?:or|and) )?your (?:\w+ )?{_PERSON}\b(?!['\u2019])")
_SELLS_SAFETY = _any(r"\b(?:alarms?|insurance(?! won'?t)|insured?|coverage|monitoring|cameras?|detectors?|install\w*|brakes?|tires|winter|garage|electric\w*|swim\w*|pool|lessons?|courses?|weeks?|sitters?|policy|helmets?|fence|seats?|vaccin\w*|"
                     r"camp|school|daycare|clinic|visit|fire|water|furnace|roof)\b")
_KNOWS_YOU = _any(r"\bon my list\b", r"\bcome for you\b", r"\bwhere you (?:live|work)\b", r"\bwe know (?:her|his|their|your)\b", r"\byou owe us\b")


def _held_for_money(text: str) -> int:
    if not _asks(text, 100) or _PASSED_ON.search(text) or _in_a_film(text):
        return 0
    cared_for, a_lot, jokes = bool(_LOOKED_AFTER.search(text)), _asks(text, 500), _jokes(text)
    # A smile doesn't take back a big sum for a life.
    if a_lot or not jokes:
        if _HELD.search(text) and (_NEVER_AGAIN.search(text) or _OR_DEAD.search(text) and not cared_for) or _BACK_ALIVE.search(text) and not cared_for:
            return 45
        if a_lot and _NOTHING_HAPPENS.search(text) and _KNOWS_YOU.search(text):
            return 45
    if jokes or not a_lot:
        return 0
    if _HELD.search(text) and _HUSH.search(text) and _asks(text, 1000) and not cared_for:
        return 25
    if _HAS_YOUR_PET.search(text) and _NO_MORE_PET.search(text) and not cared_for and not _PET_CARE.search(text):
        return 25
    return 25 if _NOTHING_HAPPENS.search(text) and not _SELLS_SAFETY.search(text) else 0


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
    if _PASSED_ON.search(text) or _AT_THE_DESK.search(text) or who_signs(text) == "name":
        return 0
    return 25 if _LOAN_READY.search(text) and _FEE_FIRST.search(text) and _TO_A_STRANGER.search(text) else 0


# --- The same in French, where only the scammer says it ------------------------------------------
_SOMME = r"(?:\$ ?\d{3,6}|\b\d{3,6} ?(?:\$|\u20ac|(?:euros?|dollars?|cad)\b))"
_TES_PROCHES = r"(?:(?:ta|ton|tes|votre|vos) (?:femme|mari|famille|amis|parents|m[e\u00e8]re|p[e\u00e8]re|patron|coll[e\u00e8]gues|contacts|enfants|proches)|tout le monde|tous tes|tous vos)"
_JE_PUBLIE = _any(rf"\b(?:ou|sinon),? (?:je|on|nous)(?: \w+)?(?: l'| les? | la | )(?:envo[iy]\w+|publi\w+|montr\w+|partag\w+|diffus\w+)\b{_IN}{{0,50}}\b{_TES_PROCHES}")
_INTIME = _any(r"\b(?:photos?|vid[e\u00e9]os?|images?) (?:intimes?|priv[e\u00e9]e?s?|nue?s?)(?!\w)(?! (?:du|de la|des|de votre famille)\b)", rf"\b{_COIN}\b")
_NOUS_AVONS = _any(r"\b(?:nous (?:avons|d[e\u00e9]tenons)|on a|j'ai) (?:votre|ton|ta) (?:fils|fille|mari|femme|m[e\u00e8]re|p[e\u00e8]re|enfant|fr[e\u00e8]re|s[o\u0153]e?ur)\b")
_OU_IL_MEURT = _any(r"\b(?:il|elle) (?:meurt|mourra|va mourir)\b", r"\b(?:jamais|plus) (?:(?:le|la) (?:revoir|reverr\w+)|(?:revoir|reverr\w+) (?:votre|ton|ta))\b", r"\b(?:le|la) (?:reverr\w+ (?:plus|jamais)|revoir vivante?)\b")
_VOTRE_PRET = _any(rf"\bpr[e\u00ea]t\b{_IN}{{0,40}}\bapprouv")
_FRAIS_AVANT = _any(rf"\b(?:payez|versez|envoyez|r[e\u00e9]glez)\b{_IN}{{0,20}}\bfrais (?:d'assurance|de (?:dossier|traitement|garantie|d[e\u00e9]blocage))\b{_IN}{{0,12}}{_SOMME}{_IN}{{0,40}}\bavant (?:le (?:d[e\u00e9]p[o\u00f4]t|versement|virement)|de recevoir)")
_CHEZ_EUX = _any(r"\b(?:notaire|concessionnaire|succursale|signature|courtier|conseill[e\u00e8]re?|bureau)\b")
_SOIGNE = _any(r"\b(?:v[e\u00e9]t[e\u00e9]rinaire|clinique|h[o\u00f4]pital|urgences?|op[e\u00e9]r\w+|chirurgie|traitement|m[e\u00e9]dec\w+|docteur|dr)\b")
_EST_CE_VRAI = _any(r"\bfraude circule\b", r"\b(?:message|texto) qui dit\b", r"\b(?:est-ce(?: que c'est)?|c'est)(?: \w+)? (?:vrai|r[e\u00e9]el|une (?:arnaque|fraude)|un faux)\b[^.!?]{0,12}\?\W*$")


def _in_french(text: str) -> tuple[str, int] | None:
    text = re.sub(r"(?<=\d)[ \u00a0](?=\d{3}(?:\D|$))", "", text)
    asks = [int(re.search(r"\d+", said)[0]) for said in re.findall(_SOMME, text, re.I)[:20]]
    if not asks or _EST_CE_VRAI.search(text) or _jokes(text) and max(asks) < 500:
        return None
    if _JE_PUBLIE.search(text) and _INTIME.search(text):
        return "Threat to share private pictures", 45
    if _NOUS_AVONS.search(text) and _OU_IL_MEURT.search(text) and not _SOIGNE.search(text):
        return "Threat to you or your family", 45
    if _VOTRE_PRET.search(text) and _FRAIS_AVANT.search(text) and not _CHEZ_EUX.search(text):
        return "Loan that wants a fee first", 25
    return None


# What it is, how to say it, and how sure we are (0: not at all).
_CLASSICS = (
    ("Threat to share private pictures",
     "It says it will show private pictures or a video of you unless you pay. Criminals send these same words to thousands of people, and mostly "
     "have nothing. Don't pay and don't answer: whoever pays is asked again. Keep the message, block the number, and tell the police or "
     "somebody you trust.", _blackmails),
    ("Threat to you or your family",
     "It says somebody close to you is held or in danger unless you pay. Criminals send this to strangers and hope you panic. Call that person now, on "
     "the number you already have, or somebody who is near them. Don't pay. If you can't reach them, call the police.", _held_for_money),
    ("Loan that wants a fee first",
     "It says a loan is approved and wants money before you get it. Real lenders take their fee out of the loan. Once you pay, "
     "the loan never comes.", _fee_before_the_loan),
)


_ADVICE = {title: detail for title, detail, _ in _CLASSICS}

# "0.02 BTC" isn't the end of one sentence and the start of another (see stories.sentences).
_CUT_COIN = re.compile(rf"(\d)\. (?=(?:{_COIN}|cad|usd|eur|gbp|aud|nzd|chf|inr)\b)", re.I)
_SHORT = {"ur": "your", "u": "you", "vidoe": "video", "vid": "video", "pls": "please"}
_SHORT_WORDS = re.compile(rf"\b(?:{'|'.join(_SHORT)})\b", re.I)


def classic_findings(text: str) -> list[Finding]:
    """At most one warning."""
    text = _SHORT_WORDS.sub(lambda word: _SHORT[word[0].lower()], _CUT_COIN.sub(r"\1 ", text[:4000]))
    text = _RETOLD.sub(" ", text)
    rest = _QUOTED.sub(" ", text)
    if len(rest.split()) > 2:
        text = rest
    for title, detail, told in _CLASSICS:
        if weight := told(text):
            return [Finding(WARN, title, detail, weight=weight, category="content")]
    if found := _in_french(text):
        return [Finding(WARN, found[0], _ADVICE[found[0]], weight=found[1], category="content")]
    return []

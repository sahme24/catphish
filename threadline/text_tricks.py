"""Scam texts that need no link. Somebody wants a code that came to your phone, money
"sent by mistake", gift cards or a vote, or says a rich person hands out money.

Friends, shops and banks write about the same things. So each check needs what only
the scammer asks for, next to how the text explains it. Read after the older checks,
so there is one warning at most."""

from __future__ import annotations

import re
from itertools import islice

from .models import WARN, Finding
from .stories import _MONEY_SUM, FROM_THEM, PLACE_CODE, _any, _near, sentences

# "I'll send it back" and "he's going to send it" ask you for nothing.
_NOT_I = "".join(rf"(?<!\b{who} )" for who in (
    "i'll", "i will", "i can", "i", "we'll", "we will", "we can", "we", "let me", "me to", "will", "will be", "to be", "gonna", "going to", "wants to",
    "supposed to", "forgot to", "able to", "not", "they", "he'll", "she'll", "they'll")) + r"(?<!n't )"
_GIVE = r"(?:text|send|read|give|tell|forward|pass|share|shoot|ping|pop|quote|paste|copy|dm|message|msg|screen ?shot)"

# --- A code that reached your phone, and somebody who wants to hear it.
_CODE = (r"(?:(?:pass|net)?codes?|otps?|(?<!drop a )(?<!drop the )(?<!location )pins?|(?<!last )(?:\d|four|five|six|eight)[ -]?(?:digits?|numbers|figures)|"
         r"(?<!last )(?<!last \d )(?<!last four )digits|(?:verif\w+|recovery|reset|log-?in|sign-?in|google voice) (?:numbers?|texts?|links?|messages?|msgs?|things?)|"
         r"verification(?= (?:went|came|is coming|was sent|got sent)\b))")
_A_CODE = _any(rf"\b{_CODE}\b")
_IT_CAME = _any(
    rf"\b(?:i'?ll|will|gonna|going to|let me|to|i can) (?:send|text) (?:you |u |over )?(?:a|an|the|one) (?:[\w-]+ ){{0,3}}?{_CODE}\b",
    r"\b(?:just|we|i|i've|we've|it|they|and) (?:just |have |already |now )?(?:sent|texted|issued)\b", r"\bsending\b",
    r"\b(?:sent|texted|issued|smsed|sends?|texts?|texting)(?! (?:me|us)\b) (?:\w+ ){0,3}?(?:to )?(?:you|u|ur|your)\b", r"\bwent to (?:your|ur) (?:number|phone|cell|mobile)\b",
    r"\b(?:you|u|you'll|ull|youll|you've)(?: \w+){0,2} (?:get|got|gets|receive|received)\b", r"\bdid (?:you|u) get\b",
    r"\b(?:it|code|link|text|digits) (?:[\w']+ )?(?:comes?|came|arrives?|arrived|lands?|landed|pops up)\b",
    r"\b(?:arriving|coming) (?:\w+ )?(?:shortly|now|through|thru|soon|(?:to|on) (?:your|ur) (?:phone|mobile|cell|number))\b", r"\bon (?:your|ur) (?:phone|mobile|cell)\b")
_BACK_TO_THEM = _any(
    rf"\b(?:reply|respond|answer|text|message|msg)\b(?: \w+){{0,4}},? (?:with|followed by|and|plus) (?:\w+[ -]){{0,3}}?{_CODE}\b",
    rf"{_NOT_I}\b{_GIVE} (?:[\w-]+ ){{0,4}}?(?:back|to (?:me|us))\b",
    rf"{_NOT_I}\b{_GIVE} (?:me|us)\b(?! (?:when|if|once|where|how|whether|about|after|before)\b)(?: [\w-]+){{0,4}}? (?:{_CODE}|screen ?shot|ss)\b",
    rf"{_NOT_I}\b{_GIVE} (?:me|us) (?:it|that|them)\b", rf"{_NOT_I}\b{_GIVE} (?:it|that|them) (?:over|here|across)\b",
    rf"{_NOT_I}\b{_GIVE} (?:me|us) (?:back )?what (?:you|u) (?:get|got|see|receive)\b",
    # "We will send your new PIN by mail": they send it to you.
    rf"(?<!\bwe )(?<!\bi )(?<!\bthey )(?<!['\u2019]ll )\b(?:can|could|would|will|pls|plz|please|just) (?:you |u )?{_GIVE} (?:the|that|ur|your|this) (?:[\w-]+ ){{0,3}}?{_CODE}\b(?! to (?!me|us|our))",
    r"\bto our (?:\w+ )?(?:agent|team|officer|advis[eo]r|representative|specialist)\b", r"\bsend (?:a |the )?(?:screen ?shot|ss)\b", r"\bscreen ?shot it\b",
    r"\bwhat(?:'s| is| does| are|s) (?:the code|the digits|they|the numbers?|it say)\b")
# A bank that wants its code back "to stop the payment".
_ANSWER_WITH_IT = _any(rf"\b(?:reply|respond|answer|text|message|msg|send)\b(?: [\w-]+){{0,4}}?,? (?:with|followed by|and|plus|back) (?:\w+[ -]){{0,3}}?{_CODE}\b")
_FOR_THE_BANK = _any(r"\b(?:bank\w*|cards?|payments?|transfers?|transactions?|purchases?|charges?|spend|fraud\w*|payee|debit|wire)\b")
_TO_STOP_IT = _any(r"\b(?:stop|cancel|block|reverse|secure|protect|refund|dispute|decline|freeze|remove|halt|lock)\b", r"\bfraud\w*\b",
                   r"\b(?:unauthori[sz]ed|suspicious|unusual)\b")
# Said by whoever sends you a real code.
_NEVER = _any(r"\b(?:never|nobody|no ?one|won'?t|will not|don'?t|do not|doesn'?t|if any ?(?:one|body)|not be asked|careful|"
              r"scam(?:mer)?s? (?:that|who|is|are|text))\b")
# The code of a door or a sale lets nobody into your account, and a family shares one television.
_HARMLESS = _any(
    r"\b(?:door|gate|wi-?fi|entry|entrance|lock ?box|padlock|garage|building|buzzer|alarm|access|parking|promo\w*|discount|coupon|voucher|class|"
    r"meeting|zoom|room|zip|post(?:al)?|area|dress|qr|bar|pick-?up|referral|locker|key|colou?r|dial(?:ling)?|country|source|tv|cheat|error|unit|"
    r"sort|student|school|router|tickets?|gym|pool|game|party|join|player|clan|safe|storage|bike ?lock|team(?: app)?|club) codes?\b", r"\bparking (?:app|meter|garage)\b", r"\bschool portal\b",
    PLACE_CODE,       # "the code for the front door", "the code on the router"
    r"\b(?:fortnite|roblox|minecraft|nintendo|pok[e\u00e9]mon|animal crossing|(?:on|the|my|your|ur) switch|kahoot|among us)\b",
    r"\b(?:netflix|disney|hulu|prime video|crave|hbo|paramount|spotify|roku|apple tv|youtube tv|plex|dazn|on the (?:\w+ )?(?:tv|telly|roku|fire ?stick))\b",
    r"\b(?:at|to|with) (?:the|our|your) (?:\w+ ){0,2}(?:counter|desk|door|till|store|gate|window|entrance|driver|courier|cashier|host|hostess|clinic|"
    r"delivery (?:person|agent|associate|guy))\b")
# "Did you get the booking code from the hotel? Send it to me" is your partner. "We sent you a booking code" is not.
_A_BOOKING = _any(r"\b(?:booking|reservation|collection) codes?\b")
# "I put you down as my recovery friend."
_MY_ACCOUNT = _any(r"\b(?:insta\w*|ig|facebook|fb|messenger|snap\w*|tik ?tok|telegram|whats ?app|twitter|discord|e-?mail|gmail|icloud|account|profile)\b")
_LET_ME_IN = _any(r"\b(?:recovery|trusted) (?:friend|contact|person|helper|buddy)s?\b", r"\bfriend code\b", r"\btop friends\b",
                  r"\b(?:picked|chose|listed|put|used) (?:you|u|ur|your)\b.{0,40}\b(?:recover\w*|log ?in|back in)\b")
_LINK_OR_CODE = _any(r"\b(?:codes?|links?|digits)\b")
_NEW_PHONE = _any(r"\b(?:changed|new|lost my) (?:phones?|mobiles?|cells?|numbers?|sim)\b", r"\bget back in(?:to)?\b(?! (?:the|town|shape|bed|line|time)\b)")
_A_NUMBER_COMES = _any(r"\b(?:a|the|some) (?:\w+ )?(?:numbers?|text|message|msg|sms)\b.{0,20}\b(?:ping|come|land|pop up|arrive|go) (?:\w+ )?(?:to|on|through to|in on) (?:you|u|your|ur)\b")
# "It wants a friend who gets the code so I can get back in. Can I add you?"
_LOCKED_OUT = _any(r"\bget (?:me )?back in(?:to)?\b", r"\b(?:log|sign|let me) (?:back )?in(?:to)?\b", r"\block(?:ed|s) (?:me )?out\b")
_THE_CODE_COMES = _any(r"\b(?:receive|get) (?:the|a|my) (?:\w+ )?(?:codes?|links?)\b")
_ADD_YOU = _any(r"\bcan i (?:please )?(?:add|put|pick|choose|use) (?:you|u)\b")
_LINK_TO_ME = _any(rf"{_NOT_I}\b{_GIVE} (?:me|us) (?:the|that|whatever) (?:\w+ )?link\b")

# --- Money "sent by mistake". What came may be fake or stolen, and what goes back is your own.
_WRONG = (r"(?:by (?:mistake|accident|error)|ac+ident?(?:al|ial)?l?e?y|mistakenly|in error|wrong (?:\w+ ){0,2}?(?:person|people|number|account|contact|profile|"
          r"digit|letter|tag|name|payid|handle|e-?mail|one|guy|girl|\w+ picture)|(?:letter|digit|number|name) wrong|wrongly|finger slipped|it went to you)")
_TWICE = r"(?:doubled|twice|too much)"
_TOO_MUCH = rf"(?:instead of|when we agreed|{_TWICE})"
_A_SUM = re.compile(r"(?:[$\u00a3\u20ac] ?|\b)(\d{1,3}(?:,\d{3}){1,3}|\d{1,7})(?:\.\d{1,2})?\b(?! ?(?:am|pm|th|st|nd|rd|:|%))", re.I)
_PAID = (r"(?<!\byou )(?<!\bu )(?<!\byou've )(?<!\byou only )(?:sent?|transfer\w*|e-?transfer\w*|paid|payed|payment|deposit\w*|wired|zell?ed|venmo(?:e)?d|"
         r"cash ?app(?:ed)?|pay ?id'?d|overpaid|autodeposit\w*|pushed|credited|landed)")
_PAID_WRONG = _any(rf"\b{_PAID}\b.{{0,80}}\b(?:{_WRONG}|{_TOO_MUCH})\b", rf"\b{_WRONG}\b.{{0,60}}\b{_PAID}\b",
                   rf"\bshould(?:'ve| have) received\b.{{0,60}}\b{_WRONG}\b")
_BY_MISTAKE, _PAID_TWICE = _any(_WRONG), _any(rf"\b{_TWICE}\b")
# "Dad, I sent you $200 instead of my savings" is a child.
_FAMILY = re.compile(r"\W{0,3}(?:(?:hi|hey|hello|oops|ok|sorry)\W{1,3})?(?:dad|daddy|mum|mom|mommy|mummy|nan|grandma|grandpa|babe|hun|honey|love)\b", re.I)
# "I paid for both of us by accident" is a friend at the till.
_SHARED = _any(r"\b(?:both|all) of us\b", r"\bfor (?:everyone|everybody|the (?:group|table))\b", r"\bthe (?:whole )?(?:bill|tab)\b", r"\byour (?:half|share|part)\b")
# A tax or benefit office may really have paid too much, and it takes the money back its own way.
_AN_OFFICE = _any(r"\b(?:cra|hmrc|irs|dwp|centrelink|service canada|services australia|social security|universal credit|(?:housing|child) benefit|tax credits?|student (?:loans?|aid))\b")
_BY_APP = _any(r"\b(?:zelle|venmo|cash ?app|e-?transfer|interac|pay ?id|paypal|gift ?cards?|crypto|bitcoin|western union|moneygram|wire)\b")
_GOODS = _any(r"\bwrong (?:size|item|colou?r|order|product|parcel|package|model|part|shade|style|shoes?|book|dress|shirt)\b", r"\b(?:return|shipping|prepaid|with the) label\b")
_SOME_MONEY = _any(_MONEY_SUM, r"\b\d{2,5} ?(?:dollars?|bucks|euros?|pounds|quid)\b",
                   r"\b(?:zelle|venmo|cash ?app|e-?transfer|interac|pay ?id|bizum|monzo|revolut)\b", r"\b(?:the|my|that) (?:money|funds|payment)\b",
                   r"\b(?:sent?|transfer\w*|paid|deposit\w*) (?:you |u )?\d{2,5}\b")
_MOVE = r"(?:send|transfer|give|pay|e-?transfer|zelle|venmo|cash ?app|paypal|wire|flick|ping|pop|shoot|bounce|chuck|forward)"
_RETURN_IT = _any(rf"{_NOT_I}\b{_MOVE}\b.{{0,50}}\bback\b",
                  rf"{_NOT_I}\b{_MOVE}\b.{{0,24}}\b(?:extra|difference|rest|overpayment|excess|balance|remainder)\b",
                  rf"{_NOT_I}\b(?:{_MOVE}|return)\b.{{0,60}}\bkeep\b.{{0,24}}(?:\d|\b(?:extra|rest|change)\b)",
                  rf"{_NOT_I}\b(?:return (?:it|that|this|(?:the|my) (?:money|funds|payment|amount|cash|rest|extra))|refund (?:me|it|that|my|the))\b",
                  rf"{_NOT_I}\breturn (?:\w+ )?{_MONEY_SUM}", rf"{_NOT_I}\breverse (?:it|this|that|(?:the|my) (?:\w+ )?(?:money|funds|payment|transfer|transaction))\b")

# --- Gift cards for somebody you can't call, or who wants it kept quiet.
_CARD = _any(r"\b(?:gift|steam|apple|google ?play|itunes|amazon|razer(?: gold)?|target|walmart|sephora|nordstrom|vanilla|xbox|play ?station|psn|ebay|visa|"
             r"prepaid|paysafe|neosurf|best ?buy|one ?4 ?all)(?: gift)? ?(?:cards?|vouchers?)\b",
             rf"{_MONEY_SUM}[\d,.]* (?:(?:worth )?of|in) (?:itunes|steam|google ?play|razer|paysafe)\b")
_SEVERAL = _any(r"\b(?:cards|vouchers)\b")
_BUY = _any(r"\b(?:can|could|would|will|want|need) (?:you|u|ya)\b", r"\bi(?:'d| would)? (?:need|want|like)\b", r"\bneed (?:you )?to\b", r"\band need\b",
            r"(?:^|[,.!?;:] ?|\b(?:pls|plz|please|just|and|so) )(?:grab|get|buy|pick up|purchase)\b")
_BACKS = _any(r"\b(?:send|text|give|share|forward|show|e-?mail|whats ?app|read|snap|pics?|pictures?|photos?|scratch\w*)\b.{0,40}\b(?:backs?|pins?|codes?|numbers)\b",
              r"\b(?:pics?|pictures?|photos?) of (?:the (?!receipt)|them|it|each|both)\b")
# Who the cards are for when nobody is lying.
_AN_OCCASION = _any(r"\b(?:teachers?|coach(?:es)?|bus drivers?|crossing guards?|day ?care|nursery|raffle|birthday|bday|b-?day|part(?:y|ies)|shower|wedding|secret santa|christmas|xmas|"
                    r"retirement|leaving do|graduation|(?:for|from) (?:the )?(?:kids?|girls|boys|mum|mom|dad|nan|gran\w*|both of us)|pta)\b")
_HUSH = _any(r"\b(?:don'?t|do not) (?:tell|let|mention|say)\b.{0,20}\b(?:any ?(?:one|body|thing)|the (?:others|team|staff|office))\b",
             r"\bbetween (?:us|you and (?:me|i))\b", r"\bconfidential\w*\b", r"\bkeep (?:it|this) (?:\w+ )?(?:quiet|secret|private|to yourself)\b", r"\bsay nothing\b")
_A_SURPRISE = _any(r"\b(?:don'?t|do not) (?:tell|let|mention|say)\b", r"\bsurprise\b")
_CANT_TALK = _any(r"\bin a (?:\w+ )?(?:meeting|conference)\b",
                  r"\b(?:can(?:'?t| ?not)|don'?t|couldn'?t) (?:really )?(?:talk|speak|call|ring|phone|take (?:\w+ )?calls?|pick up)\b",
                  r"\b(?:mic|speaker)\b.{0,16}\b(?:broken?|busted|stopped|not working|gone)\b", r"\b(?:dropped|lost|broke|cracked) my phone\b")

# --- "Vote for me" is how a friend's stolen account asks for yours.
_VOTE = _any(r"\bvot(?:e|es|ing)\b")
# The code or link comes to your phone first. "Send me the link and I'll vote" is a friend.
_SHOWN = rf"(?:{_CODE}|links?|screen ?shots?|ss)"
_A_LINK = _any(rf"\b{_SHOWN}\b")
_VOTE_ASK = _any(rf"{_NOT_I}\b{_GIVE} (?:it |that |me |us )?(?:back )?(?:to (?:me|us) )?(?:the|your|ur|that|a|whatever) (?:\w+ ){{0,2}}?{_SHOWN}\b"
                 r"(?! (?:(?:to|with) (?!me|us)|and i'?(?:ll|m)|so i can vote|(?:when|once|after) (?:you|u)))",
                 rf"\b{_SHOWN}\b.{{0,60}}{_NOT_I}\b{_GIVE} (?:it |that |them )?(?:back|to (?:me|us)|me|us)\b")
_VOTED = _any(r"\b(?:did|have) (?:you|u) voted?\b", r"\b(?:when|once|after) (?:you|u)(?:'ve| have|ve)? voted\b")
# No real vote needs your WhatsApp, or a code you hand to somebody else.
_CONTEST = _any(r"\b(?:vot(?:e|es|ing)|polls?|contests?|competitions?|finalists?)\b")
_CODE_TO_ME = _any(rf"{_NOT_I}\b{_GIVE} (?:me |us )?(?:back )?(?:to me )?(?:the|that) (?:[\w-]+ ){{0,2}}?(?:codes?|digits|numbers)\b(?!,? (?:so i\b|and i'?ll\b|for (?:the|your|this)\b))",
                   rf"{_NOT_I}\bsend me (?:a|the) (?:screen ?shot|ss)\b(?! (?:of|to|for|so|and)\b)",
                   rf"\b(?:get|receive) an? (?:\w+ )?(?:number|code|text) on (?:your|ur) (?:phone|mobile|cell)\b.{{0,40}}{_NOT_I}\b{_GIVE} (?:it (?:to )?me|me (?:it|that))\b")
_WITH_YOUR_ACCOUNT = _any(r"\b(?:sign|log) ?in (?:with|through|via|using) (?:your |ur )?(?:whats ?app|telegram)\b", r"\bcode (?:from|on|in) (?:your |ur )?(?:whats ?app|telegram)\b")

# --- Nobody rich hands out money by text. A charity thanks you for yours.
_LUCKY = _any(r"(?:[$\u00a3\u20ac] ?\d{1,3}(?:[,. ]\d{3}){1,4}|[$\u00a3\u20ac] ?\d{4,9}|\b\d{1,3}(?:[,.]\d{3}){1,4}|\b\d{1,4}(?:\.\d)? ?(?:k|m|mil|million|thousand))\b",
              r"\b(?:selected|chosen|picked|lucky|random\w*|strangers?|followers|individuals|winners?|beneficiar\w+|less privileged|widow|cancer|lottery|jackpot|powerball)\b")
_A_CHARITY = _any(r"\b(?:thanks|thank you|thx|ty|cheers) for (?:\w+ )?(?:donat|giv|gift)\w*\b", r"\bin lieu of\b", r"\b(?:tax )?receipts?\b", r"\b(?:food|coat|toy|blood|book) (?:drive|bank)\b",
                  r"\b(?:from|of) every sale\b", r"\b(?:shelter|hospice)\b", r"\b(?:like|want|wish|able) to (?:donate|give)\b")
_HANDOUT = _any(rf"\b(?:giv(?:e|es|ing) ?(?:away|out)?|gift(?:s|ing)|bless(?:es|ing)?|donat(?:e|es|ing)|hand(?:s|ing) out)\b.{{0,60}}(?:{_MONEY_SUM}|\b(?:money|cash)\b)")
_MY_AGENT = _any(r"\b(?:text|message|msg|contact|whats ?app|call|e-?mail|write(?: to)?|dm|reach(?: out to)?) (?:my (?:\w+ ){0,2}?(?:associate|agent|assistant|manager|"
                 r"attorney|lawyer|secretary|accountant|guy|pa|coordinator)|our (?:\w+ )?agent)\b",
                 r"\b(?:send|text|give|dm|message|reply with) (?:me |us )?(?:your|ur) (?:full )?(?:name|address|details|bank\w*|account)\b",
                 r"\b(?:reply|text|send|say)\W{1,3}(?:claim|yes|amen|blessed)\b")
# "You were picked for $50,000", and the widow who has nobody else.
_YOU_WERE_PICKED = _any(r"\b(?:you(?:'ve| have|'re| are)?(?: been)?|(?:your|ur) (?:\w+ )?number(?: was| is| has been)?) (?:selected|chosen|picked|entitled)\b")
_NO_HEIRS = _any(r"\b(?:widow(?:er)?|cancer|dying|terminal\w*|late (?:husband|wife)|no (?:children|kids|heirs?))\b", r"\bgod (?:led|told|sent|guided)\b")
_FORTUNE = _any(r"[$\u00a3\u20ac] ?\d{1,3}(?:[.,]\d{1,2})? ?(?:m|mil|million)\b", r"\b\d{1,3}(?:\.\d)? million\b", r"[$\u00a3\u20ac] ?\d{1,3}(?:,\d{3}){2}\b", r"[$\u00a3\u20ac] ?\d{3},\d{3}\b")
_TO_YOU = _any(r"\b(?:leave|donate|give|will|share|bequeath|hand)\b.{0,60}\b(?:to|with) (?:you|a (?:\w+ )?(?:person|soul|heart|stranger)|some ?(?:one|body))\b")
_TEN_THOUSAND = _any(r"[$\u00a3\u20ac] ?(?:\d{2,3}(?:,\d{3})+|\d{5,7}|\d{2,3} ?k)\b", r"\b\d{2,3},\d{3} (?:dollars|pounds|euros)\b")
# A school, a club or a draw picks people too.
_A_DRAW = _any(r"\b(?:scholarships?|bursar(?:y|ies)|grants?|raffles?|draws?|tickets?|appli(?:ed|cations?)|essay|school|college|university|rotary|club|enter(?:ed)?|entr(?:y|ies)|"
               r"no purchase|data rates|t&cs?|terms|jury|interview|position|job|role|salary)\b")


# --- An arrest told by text. The older check wants a phone number beside it.
_ARREST = _any(r"\bwarrants?\b.{0,30}\b(?:for|against|on|in|under|has|with|bears) (?:your (?:arrest|name|sin|ssn)|you)\b",
               r"\b(?:officers?|police|deput(?:y|ies)|agents?|sheriff)\b.{0,60}\b(?:arrest|detain) you\b",
               r"\b(?:will|'ll|going to|gonna|about to) (?:be |get )?arrested by (?:the )?(?:fbi|cia|interpol|rcmp|police|irs|homeland security)\b")
_ANSWER_US = _any(r"\bcall (?:me |us )?back\b", r"\b(?:on|via|through)\W{1,3}(?:whats ?app|telegram|signal)\b", r"\bpress \d\b", r"\bover the phone\b", r"\breply (?:to this|now|immediately|asap|within)\b")
_ABOUT_IT = _any(r"\b(?:legal aid|your lawyer|(?:court|your|a|next|the) (?:hearing|court date)|lol|joking|jk|haha|movie|episode|season|game|lawn|unpaid library)\b")


def _arrest_by_text(text: str) -> bool:
    return _near(_ARREST, _ANSWER_US, text, 160) and not _ABOUT_IT.search(text)


def _wants_your_code(text: str) -> bool:
    text = " ".join(said for said in sentences(text) if not _NEVER.search(said))
    if _HARMLESS.search(text) or _A_BOOKING.search(text) and not FROM_THEM.search(text):
        return False
    if _near(_A_CODE, _IT_CAME, text, 90) and _near(_A_CODE, _BACK_TO_THEM, text, 90):
        return True
    if _near(_ANSWER_WITH_IT, _TO_STOP_IT, text) and _FOR_THE_BANK.search(text):
        return True
    if _NEW_PHONE.search(text) and _near(_A_NUMBER_COMES, _BACK_TO_THEM, text, 60):
        return True
    if _MY_ACCOUNT.search(text) and _LOCKED_OUT.search(text) and _THE_CODE_COMES.search(text) and _ADD_YOU.search(text):
        return True
    return bool(_MY_ACCOUNT.search(text)) and _near(_LET_ME_IN, _LINK_OR_CODE, text) and (
        _near(_LINK_OR_CODE, _BACK_TO_THEM, text, 90) or bool(_LINK_TO_ME.search(text)))


def _large(text: str, least: int) -> bool:
    """No sum, or one that is worth a scammer's time. Friends sort out a pizza by themselves."""
    sums = [int(found[1].replace(",", "")) for found in _A_SUM.finditer(text)]
    return not sums or max(sums) >= least


def _money_back(text: str) -> bool:
    if _GOODS.search(text) or _AN_OFFICE.search(text) and not _BY_APP.search(text):
        return False
    return bool(_SOME_MONEY.search(text)) and not _SHARED.search(text) and not _FAMILY.match(text) and _near(_PAID_WRONG, _RETURN_IT, text) and \
        _large(text, 40 if _BY_MISTAKE.search(text) and not _PAID_TWICE.search(text) else 100)


def _cards_kept_quiet(text: str) -> bool:
    if not _near(_BUY, _CARD, text, 90):
        return False
    if _AN_OCCASION.search(text) and not (_BACKS.search(text) and _SEVERAL.search(text)):
        return False
    if _HUSH.search(text) or _CANT_TALK.search(text):
        return bool(_SEVERAL.search(text) or _BACKS.search(text))
    return bool(_A_SURPRISE.search(text) and _BACKS.search(text))


def _wants_your_vote(text: str) -> bool:
    text = " ".join(said for said in sentences(text) if not _NEVER.search(said))
    if _VOTED.search(text) or _HARMLESS.search(text):
        return False
    return _near(_VOTE, _VOTE_ASK, text, 200) and _near(_A_LINK, _IT_CAME, text, 90) or \
        _near(_CONTEST, _CODE_TO_ME, text, 200) or _near(_CONTEST, _WITH_YOUR_ACCOUNT, text, 200)


def _money_for_nothing(text: str) -> bool:
    if _A_CHARITY.search(text):
        return False
    if _near(_HANDOUT, _MY_AGENT, text, 260) and _LUCKY.search(text) and not (_A_DRAW.search(text) and not _TEN_THOUSAND.search(text)):
        return True
    if _near(_YOU_WERE_PICKED, _TEN_THOUSAND, text, 90) and _MY_AGENT.search(text) and not _A_DRAW.search(text):
        return True
    return bool(_NO_HEIRS.search(text) and _FORTUNE.search(text) and _TO_YOU.search(text))


# --- "You wasted my girls' time. Pay the fine, or I send my guys." These go to thousands of people.
_GANG = _any(r"\bcartels?\b", r"\b(?:brothel|mafia|hit ?man)\b", r"\be?scort (?:agency|house|service|business|site|girls?)\b", r"\b(?:my|our) e?scorts?\b",
             r"\bon behalf of the organi[sz]ation\b", r"\b(?:girls|women|escorts) (?:who |that )?work(?:ing)? for (?:me|us)\b",
             r"\b(?:my|our) (?:girl(?:s|'s|s')?|workers?)\b[^.!?]{0,30}\b(?:time|lose|lost|wast\w*|clients|games)\b",
             r"\b(?:wast\w*|lose|lost|playing|mess\w*)\b[^.!?]{0,40}\b(?:my|our) (?:girls?|workers?)\b")
_HARM = _any(r"\bkill (?:you|u)\b", r"\bblood(?:shed)?\b", r"\b(?:send|sending) (?:my|our) (?:\w+ )?(?:guys|men|people|boys)\b", r"\bmy (?:men|guys|boys)\b[^.!?]{0,20}\b(?:visit|come|find|go)\b",
             r"\b(?:find|go(?:ing)? (?:to|for|after)|com(?:e|ing) (?:for|to|after)|visit|know)\b[^.!?]{0,20}\b(?:your (?:address|house|home|door|family)|where you live|each one of your)\b",
             r"\bhandle (?:this|it) in person\b", r"\bagainst you and your family\b", r"\bhurt you\b", r"\bserious trouble\b")
_SETTLE = _any(r"\b(?:pay|paid|payment|fined?|compensation|money|cooperate|bitcoin)\b", r"[$\u00a3\u20ac] ?\d", r"\b(?:solve|resolve[ds]?)\b", r"\bcall me\b")
_FOR_HIRE = _any(r"\b(?:paid|hired|ordered|contracted|sent|offered)\b[^.!?]{0,25}\bto (?:kill|murder|eliminate|assassinate|execute) (?:you|u)\b", r"\b(?:contract|hit|price) on (?:you|your (?:head|life))\b")
_TO_BE_SPARED = _any(r"\b(?:pay|spared?|bitcoin|btc|money|e-?mail me|contact me|hours|hrs)\b", r"[$\u00a3\u20ac] ?\d")
_A_STORY = _any(r"\b(?:movies?|films?|episodes?|season \d|series|chapters?|novels?|book club|netflix|narcos)\b",
                # "There's a scam where they say a hitman was hired to kill you": somebody who warns you.
                r"\b(?:scams?|hoax)\b[^.!?]{0,20}\b(?:where they|going (?:a?round|about))\b", r"\bscammers?\b[^.!?]{0,30}\b(?:say|claim|text|send|pretend|threaten|call)\w*\b",
                r"\bfake (?:texts?|messages?|calls?|e-?mails?|threats?)\b[^.!?]{0,30}\b(?:going (?:a?round|about)|say\w*|claim\w*)\b")
# "This is not one of those scams going around", "don't think this is a movie": then it isn't about one.
_NO_STORY = re.compile(r"(?:\b(?:this|it|that)(?:(?:'s| is| was)? (?:not|no)|(?: is| was)?n'?t|(?:'s| is| was)? never)|\bain'?t|\bdon'?t (?:think|believe) (?:that )?(?:this|it|that)(?: is|'s)?|\bdo not (?:think|believe) (?:that )?(?:this|it|that)(?: is|'s)?|\bnot)"
                       r"(?: (?:just|only|some|another|one|of|those|these|the|a|an|any|like|from|in|your|no|kind|sort|usual|stupid|dumb|cheap|random))* {1,2}$", re.I)
# "This is no movie. I was paid to kill you" tells no story.
_FROM_ME = _any(r"\b(?:paid|hired|sent|ordered|contracted|offered) (?:me|us)\b", r"\bpay (?:me|us)\b", r"\b(?:my|our) (?:men|guys|boys|people|girl(?:s|'s|s')?|workers?|e?scorts?|boss|bosses|client)\b",
                r"\b(?:i|we)(?: \w+){0,2} (?:hired|paid|sent|ordered|contracted|offered) to\b", r"\b(?:i|we)(?:'ll|'m| am| are| will| can| could| know| have)(?: \w+){0,3} (?:kill|find|hurt|visit|watching|spare|where you|handle)\b")
# "Send $900 or my men visit your family tonight." Among friends it's twenty dollars and a "lol".
_YOURS = r"your (?:family|kids?|children|wife|husband|mothers?|mom|mum|parents|daughters?|sons?)\b(?!['\u2019])"
_MY_MEN = r"\b(?:my|our) (?:men|guys|boys|people)\b(?:(?!n't|n\u2019t|\bnot\b|\bcannot\b)[^.!?]){0,20}\b"
_HURTS = r"(?: (?!not\b|never\b)\w+)? (?:kill|hurt|harm|murder)\b[^.!?]{0,20}\b"
_YOUR_FAMILY = _any(rf"{_MY_MEN}(?:com(?:e|es|ing)|go|goes|going) after\b[^.!?]{{0,12}}\b{_YOURS}",
                    rf"\b(?:i|we)(?:'ll| will| am going to|'m going to| are going to| can){_HURTS}(?:{_YOURS}|you and your\b)",
                    rf"\b(?:my|our) (?:boss(?:es)?|client|crew|brothers?|friends?|men|guys|boys|people) (?:will|(?:is|are) going to|can|wants? to){_HURTS}(?:{_YOURS}|you and your\b)")
# A mover's men visit your parents too, but not as an "or else".
_YOUR_DOOR = _any(rf"{_MY_MEN}(?:visit|com(?:e|es|ing) (?:for|to)|go(?:es|ing)? to|find|get)\b[^.!?]{{0,12}}\b{_YOURS}")
_OTHERWISE = _any(r"\bor (?:else )?(?:my|our) (?:men|guys|boys|people)\b", r"\bif you (?:don'?t|do not|refuse to|won'?t) (?:pay|send|transfer|give)\b", r"\bor else\b",
                  r"\byou have (?:only )?\d{1,2} (?:hours?|hrs|minutes?|mins)\b")
_A_RANSOM = _any(r"[$\u00a3\u20ac] ?\d{3,}|[$\u00a3\u20ac] ?\d{1,3}[, ]\d{3}", r"\b\d{3,6} ?(?:dollars?|usd|cad|euros?|pounds)\b", r"\b(?:bitcoins?|btc|crypto|gift ?cards?)\b")
# Whoever wants this money in crypto or gift cards is no friend and no mover.
_HIDDEN_MONEY = _any(r"\b(?:bitcoins?|btc|crypto\w*|usdt|ethereum|gift ?cards?)\b")
_OR_WE = _any(r"\bor (?:i|we|they)(?:'ll| will|'re| are|'m| am) (?!not\b)")
_YOUR_HOUSE = _any(r"\b(?:i|we|they|my (?:men|guys|boys|people))(?:'ll| will|'re| are|'m| am)? (?:(?:come|comes|coming|go|going|show up|visit|visiting|drive|driving)|(?:be|send\w*) [^.!?]{0,20}?)(?: (?:over|up|right|straight|to|at|by|for|see))* your (?:family(?:['\u2019]?s)?|parents?['\u2019]?|kids?['\u2019]?|mother'?s|wife'?s|\w+ )? ?(?:house|home|place|door|address|school)\b")
_LAUGHS = _any(r"\b(?:lo+l|lmao|(?:ha){2,}h?|jk|just kidding)\b", r"[\U0001f602\U0001f923\U0001f606\U0001f61c]")
# "She is only 15 and you texted her. Call me before I go to the police."
_A_MINOR = _any(r"\b(?:daughter|son|child|kid|niece|sister|girl|boy)\b[^.!?]{0,60}\b(?:under-?age|a minor|1[2-7] ?(?:years?|yrs?|yo|y/o))\b",
                r"\b(?:she|he)(?:'s| is)(?: only| just)? (?:under-?age|a minor|1[2-7]\b)", r"\b(?:daughter|son|child|kid|niece|sister|girl|boy) (?:\w+ )?(?:is|who is|just turned) (?:only |just |barely )?1[2-7]\b")
_BLAMES_YOU = _any(r"\b(?:have|get|getting|see) you (?:arrested|locked up|charged|put away)\b", r"\bcharges against you\b", r"\bdealing with you\b", r"\byou had (?:her|him) send\b",
                   r"\byou (?:\w+ )?(?:sent|texted|messaged|contacted|talk(?:ed|ing) to|chatt(?:ed|ing) with)\b[^.!?]{0,20}\b(?:her|him|my (?:\w+ )?(?:daughter|son|child|kid))\b")
_THE_LAW = _any(r"\b(?:police|law enforcement|arrested|charges|courts?|detective|sheriff|locked up)\b")
_TALK_TO_ME = _any(r"\b(?:call|contact|text|message|answer|reach) (?:me|us)\b", r"\b(?:we|you) (?:need|have) to (?:talk|speak)\b")
# A worried parent writes "I want to talk before I call the police". The scammer gives you minutes, or a price.
_OR_ELSE_NOW = _any(r"\b(?:press(?:ing)? charges|charges against|arrest(?:ed)?|locked up|put away|warrant|unless|or else|immediately|asap|right (?:now|away)|dealing with you)\b",
                    r"\b(?:call|contact|text|message|answer|reach) (?:me|us)\b[^.!?]{0,20}\b(?:now|before (?:i|we))\b", r"\b(?:pay|money|settle|compensat\w*|lawyer)\b",
                    r"\b(?:going|taking|heading|driving|bringing|on my way|reporting|handing)\b[^.!?]{0,40}\b(?:police|sheriff|cops|station|detective|court)\b[^.!?]{0,25}\b(?:today|tonight|now|tomorrow|in (?:\d+|an?|a few) (?:min\w*|hours?))\b",
                    r"\b(?:i|we)(?:'ve| have)? (?:got |have |saved |kept )?(?:all |every )?(?:of )?(?:the|your) (?:\w+ )?(?:chats?|messages|texts|screen ?shots|pictures|photos|pics|videos)\b")


def _threatens_you(text: str) -> bool:
    if not _FROM_ME.search(text) and any(not _NO_STORY.search(text, max(0, told.start() - 80), told.start()) for told in islice(_A_STORY.finditer(text), 10)):
        return False
    hidden = _HIDDEN_MONEY.search(text)
    otherwise = _OTHERWISE.search(text) or hidden and _OR_WE.search(text)
    return bool(_FOR_HIRE.search(text) and _TO_BE_SPARED.search(text) or _GANG.search(text) and _HARM.search(text) and _SETTLE.search(text) or
                (_YOUR_FAMILY.search(text) or otherwise and (_YOUR_DOOR.search(text) or hidden and _YOUR_HOUSE.search(text))) and _A_RANSOM.search(text) and (hidden or not _LAUGHS.search(text)))


def _angry_parent(text: str) -> bool:
    return bool(_A_MINOR.search(text) and _BLAMES_YOU.search(text) and _THE_LAW.search(text) and _TALK_TO_ME.search(text) and _OR_ELSE_NOW.search(text))


# --- Pocket money from a stranger, a fake admin, a stolen phone, and an app that hides who writes.
_SUGAR = _any(r"\bsugar ?(?:bab(?:y|ies)|daddy|momm[ay]|mama|mummy|boy|girl)\b")
_ALLOWANCE = _any(r"\ballowance\b", r"\b(?:pay|cover|help with|take care of) (?:\w+ )?(?:your|ur) (?:\w+ )?bills\b", r"\bhelp with bills\b", r"\bspoil you\b")
_I_OFFER = _any(r"\b(?:i|i'm|im|i'll|i'd|we)\b")
# A joke among friends names no terms.
_ITS_TERMS = _any(r"\b(?:allowance|weekly|monthly|bi-?weekly|(?:per|a|every|each) (?:week|month))\b", r"[$\u00a3\u20ac] ?\d", r"\b(?:looking|search\w*) for\b|\bseeking\b|\bin need of\b",
                  # "I need a rich sugar daddy to pay for these groceries" is the joke.
                  r"\b(?:need|want) (?:a|an|one)\b(?!(?: \w+){0,2} sugar ?(?:daddy|momm|mama|mummy))", r"\b(?:do|would|will|can) you (?:\w+ )?(?:need|want) (?:a|an)\b", r"\b(?:be|become|as) (?:your|ur|my) (?:\w+ )?sugar\b")
_I_REPORTED = _any(r"\bi\b[^.!?]{0,20}\b(?:ac+ident?(?:al|ial)?l?e?y|mistakenly|by (?:accident|mistake))\b[^.!?]{0,12}\breport\w*\b[^.!?]{0,25}\b(?:accounts?|profile|steam|discord)\b",
                   r"\bi\b[^.!?]{0,20}\breported\b[^.!?]{0,30}\b(?:account|profile)\b[^.!?]{0,40}\b(?:by (?:accident|mistake)|accidentally|mistakenly)\b")
_PLAYED_ON = _any(r"\b(?:steam|discord|roblox|epic|valorant|play ?station|psn|xbox|instagram|facebook|tik ?tok)\b")
_ASK_THE_ADMIN = _any(r"\b(?:add|talk to|contact|message|explain|speak (?:to|with)|reach|help me)\b[^.!?]{0,40}\b(?:admin\w*|moderator|support|staff|agent)\b",
                      r"\b(?:admin\w*|moderator|support|agent)\b[^.!?]{0,30}\b(?:add|contact|message) (?:him|her|them)\b")
# "I meant to mute you. Can you tell the server moderator?" is a player who is sorry. The scammer says you lose the account.
_SLIPPED = _any(r"\b(?:meant|wanted|trying|tried|going) to (?:mute|block|hide|like|follow|reply|pin|share|copy|add)\b", r"\b(?:server|group|channel|guild|clan|parents)(?:'s|')? (?:mods?|moderators?|admins?|owner)\b")
_OR_LOSE_IT = _any(r"\b(?:bann?(?:ed)?|suspend\w*|terminat\w*|locked|disabled|deleted?|blocked|removed|lose (?:your|the|it))\b",
                   r"\badd (?:him|her|them|(?:the|this|my) (?:[\w-]+ ){0,2}(?:admin\w*|moderator|support|agent|friend))\b")
# Steam's own people don't talk to players who report each other.
_ITS_STAFF = _any(r"\b(?:steam|valve|discord|roblox|epic(?: games)?|riot|play ?station|psn|xbox|instagram|facebook|meta|tik ?tok)(?:'s)? (?:\w+ )?(?:admins?|administrators?|support|employees?|staff|agents?|managers?|officials?|representatives?)\b")
_HAS_YOUR_PHONE = _any(r"\b(?:bought|purchased|have|got|found|sold|buy)\b[^.!?]{0,60}\b(?:i ?phone|i ?pad|apple|mobile|android|device|phone)\b", r"\byour (?:\w+ ){0,3}(?:i ?phone|i ?pad|device|phone)\b[^.!?]{0,40}\b(?:sold|bought|auction\w*|dealer)\b")
_LET_IT_GO = _any(r"\b(?:remove|delete|erase|unlink|unlock)\b[^.!?]{0,40}\b(?:device|i ?phone|phone|it|apple id|i ?cloud|account)\b")
_OR_ELSE = _any(r"\b(?:leak\w*|expos\w*|black market|dark web|hackers?|auction\w*)\b")
_HIDDEN_APP = _any(r"\b(?:your|add|download|install|continue|conversation|private|safe|secure|move|chat(?:ting)?)\b[^.!?]{0,60}\bzangi\b", r"\bzangi\b[^.!?]{0,60}\b(?:number|id|private|safe|secure|download)\b")


def _sugar(text: str) -> bool:
    return bool(_SUGAR.search(text) and _ALLOWANCE.search(text) and _I_OFFER.search(text) and _ITS_TERMS.search(text))


def _reported_by_mistake(text: str) -> bool:
    return bool(_I_REPORTED.search(text) and _PLAYED_ON.search(text) and _ASK_THE_ADMIN.search(text) and
                (not _SLIPPED.search(text) or _OR_LOSE_IT.search(text) or _ITS_STAFF.search(text)))


def _lost_phone(text: str) -> bool:
    return bool(_HAS_YOUR_PHONE.search(text) and _LET_IT_GO.search(text) and _OR_ELSE.search(text))


_TRICKS = (
    ("Threat to you or your family",
     "It threatens to hurt you unless you pay or answer. Criminals send these same words to thousands of people, sometimes with an "
     "address or a name they found online. Don't pay and don't answer. Block the number, and call the police if you feel in danger.", 45, _threatens_you),
    ("Threat to you or your family",
     "It says you wrote to a child and threatens you with the police unless you call. Scammers pose as an angry parent and then ask "
     "for money. Don't call and don't pay. If you're unsure, ask the police yourself.", 25, _angry_parent),
    ("Asks for a code sent to you",
     "It asks you to pass on a code or link. That can let them into your account. Never share one, even with "
     "a friend: their account may have been taken over.", 25, _wants_your_code),
    ("Asks for your vote with a code or link",
     "Votes like this are a way to take over accounts. Never pass on a code or link you were sent, even to a "
     "friend: their account may have been taken over.", 20, _wants_your_vote),
    ("Money sent to you by mistake",
     "It says money reached you by mistake and asks for it back. That money can be fake or stolen, and what you "
     "send back is your own. Look in your bank's own app, and let the bank return it.", 20, _money_back),
    ("Boss or agency asking for gift cards or a favour",
     "It asks for gift cards or a quick errand, the way scammers do when they pose as a boss or an "
     "agency. Check with the person another way.", 25, _cards_kept_quiet),
    ("Large sum of money from a stranger",
     "It promises you a large sum of money. Nobody gives that away by text, and the next step is a fee. If it names a real "
     "office, look up its number yourself and ask.", 25,
     _money_for_nothing),
    ("Police or court threat",
     "It threatens you with an arrest and wants an answer right away. Police and courts don't do that by text. Look up "
     "the office's number yourself and ask.", 25, _arrest_by_text),
    ("Large sum of money from a stranger",
     "It offers you an allowance for your company. The first payment is fake, and then they want a fee, a gift card or part of it "
     "back. Don't answer, and never give your bank details.", 25, _sugar),
    ("Your account, reported by mistake",
     "It says your account was reported by mistake and sends you to an admin. Games and apps don't sort out reports in a chat. The "
     "admin is the scammer and wants your login or your money. Don't add them.", 25, _reported_by_mistake),
    ("Wants a lost phone taken off your account",
     "It wants you to remove your phone from your account. That lock keeps a stolen phone useless and your data safe. Leave it "
     "locked and marked as lost, and tell the police.", 25, _lost_phone),
    ("Stranger who keeps chatting",
     "It wants to move the chat to an app that hides who is writing. Scammers begin this way and talk about money later. You "
     "don't have to answer.", 20, lambda text: bool(_HIDDEN_APP.search(text))),
)


def trick_findings(text: str) -> list[Finding]:
    """At most one warning. None of these needs a link, so an official one excuses nothing."""
    text = text[:4000]
    for title, detail, weight, told in _TRICKS:
        if told(text):
            return [Finding(WARN, title, detail, weight=weight, category="content")]
    return []

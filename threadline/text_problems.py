"""Scam texts about a problem you have to fix: a blocked card, a power cut, a
parcel, a toll, a ticket, a warrant or a refund.

Read last, when no other text check found anything, so there is one warning at
most. Real banks, cities and power companies report the same problems, so the
problem never counts by itself. Each check asks for something the real sender
doesn't do, and says what that is. No kind word switches all the checks off:
a scammer could add it."""

from __future__ import annotations

import re
from itertools import islice

from .models import WARN, Finding
from .stories import _any, _near

# People often hide the last digits when they share a text.
_NUMBER = r"\+?\(?\d(?:[\d ().+-]{5,18}\d|[\d ().+-]{2,12}(?:x{3,4}|redacted)\b)"
_CALL = r"(?:call(?:ing)?|contact|dial|phone|ring|reach)"
_YOU = _any(r"\byour?\b")
_HURRY = r"(?:immedi\w*|urgent\w*|asap|at once|right away|now)"
_LOOSE = re.compile(r"[()\[\]{}*#~_\"|]+|(?<=[a-z])[.,](?=[a-z])", re.I)

# --- Blocked cards and accounts ----------------------------------------------
# A bank that blocked your card knows your name. This one doesn't, and wants you
# to call the number in the text.
_DEAR = _any(r"\b(?:dears?|hi+) ?\W?(?:\w+ ){0,4}(?:customer|user|client|consumer|member|holder|sir|madam)s?\b")
_THING = r"(?:cards?|atm|accounts?|a/?c|sim|kyc|wallet|(?:net|online|mobile) ?banking)"
_BLOCKED = _any(rf"\b{_THING}\b.{{0,50}}\b(?:block(?:ed)?|suspended|locked|disabled|frozen|de-?activated?|rejected)\b",
                rf"\b(?:blocked|suspended|locked|frozen) your .{{0,20}}\b{_THING}\b")
_CALL_ANY = _any(rf"\b(?:{_CALL}|customer care|help ?line)\b.{{0,40}}\d\d")
_BANK = _any(r"\b(?:bank\w*|atm|debit|credit|sim|kyc|a/?c|wallet)\b")
# Things you did, or a bill: then a company does write to a "customer" like this.
_YOU_KNOW_WHY = _any(r"\byou (?:reported|asked|requested)\b", r"\b(?:tries|attempts|wrong pin|overdue|payments?|bill)\b")

# --- Banks and wallets with a stranger's link --------------------------------
# A bank sends you to its own site to open a locked account.
_MONEY_NAME = _any(r"\b(?:bank ?of ?america|bofa|wells ?fargo|chase (?:bank|alert|card|account)|citi(?:bank)?|capital ?one|us ?bank|"
                   r"pnc|truist|navy ?federal|tangerine|desjardins|hsbc|barclays|lloyds|paypal|coinbase|binance|gcash|ledger|"
                   r"trezor|metamask|(?:visa|mastercard) (?:card|\d+)|(?:debit|credit|bank) card|bank account|wallet|my ?gov|your card)\b")
_OPEN_IT = _any(r"\b(?:locked|frozen|suspended|disabled|blocked)\b.{0,80}\b(?:unlock|restore|re-?activate|reconnect|resolve|"
                r"authenticate|verify(?= ?(?:here|your|now|to|it|&)))\b",
                r"\b(?:additional identification|face verification|awaiting re-?validation|losing (?:your )?(?:assets|funds|coins))\b",
                r"\b(?:alert|notification|security ?cent(?:er|re))\b.{0,40}\b(?:action is required|action required|critical notification|re-?activate)\b")

_MY_STORY = _any(r"\bi\b")

# --- Paying in gift cards, passing on a code -----------------------------------
# Nobody you owe money takes gift cards for it. A study that pays you in them does exist.
_IN_CARDS = (r"(?:in|with|by|using|via|through) (?:\w+ ){0,3}(?:e-?)?(?:gift ?(?:cards|vouchers|certificates)|(?:apple|itunes|steam|google play|vanilla|razer(?: gold)?) cards)\b")
_DEBT = r"(?:fees?|fines?|tax(?:es)?|debts?|bail|bond|penalt(?:y|ies)|tolls?|customs|dut(?:y|ies)|arrears|warrant)"
_OWED = _any(rf"\b{_DEBT}\b")
_CARDS_FOR_IT = _any(rf"\b(?:pay|settle|clear|cover)\b[^.!?]{{0,50}}\b{_DEBT}\b[^.!?]{{0,40}}\b{_IN_CARDS}",
                     rf"\bpay (?:\w+ ){{0,2}}[$£€₹]? ?\d[\d,.]*(?: \w+)? {_IN_CARDS}")
_PAID_IN_CARDS = _any(rf"\b(?:pay|paid|payable|settled?|cleared?|accepted)\b(?: (?:it|this|that|now|today|only|the (?:amount|money|total))){{0,2}} {_IN_CARDS}")
# "Send me the code": only one that says itself what it is and that it just came to your phone.
_THE_CODE = (r"(?:the|that|your) (?:\w+ ){0,2}(?:(?:\d|four|five|six|eight)[- ]?digits?|verification|security|log-?in|confirmation|"
             r"activation|one[- ]time|sms)(?: \w+){0,2} code\b")
_CAME = (r"(?:(?:we|i)(?: have|'ve)?(?: just)? (?:sent|texted|messaged|e-?mailed)|you(?: have|'ve)?(?: just)? (?:got|get|received?)|"
         r"(?:that )?(?:just |was |has been )?(?:came|arrived|sent|texted))")
_PASS_IT_ON = _any(rf"\b(?:send|forward|give|tell|read|share|text) (?:me|us)(?: back)? {_THE_CODE}[^.!?]{{0,20}}\b{_CAME}\b",
                   rf"\b(?:reply|respond|text|write) (?:back )?(?:to (?:me|us|this (?:text|message|number)) )?with {_THE_CODE}[^.!?]{{0,20}}\b{_CAME}\b")
# "We never ask you to ...", "No office wants you to ...", "Scammers tell people to ...", but not "Do not ignore this: ..."
_SAYS_NOT = _any(r"\b(?:never|not|nobody|no one|no (?:\w+ ){0,2}(?:offices?|officer|agency|government|bank|court|police|company|business)|"
                 r"\w+n't|avoid|scam\w*|fraud\w*|fakes?|callers?)(?: (?:ever|just|asks?|asked|asking|wants?|will|would|should|tells?|telling|have|"
                 r"has|needs?|requires?|requests?|be|you|anyone|anybody|people|us|them|to|says?|who|that|claims?|trying|gets?))*\W*$")
_WE_PAY = _any(r"\b(?:we|we'll|will|they)\b[^.!?]{0,12}$")

# --- Big companies with a number to call --------------------------------------
# They answer in their own app. None of them texts you a number for "support".
_BIG_NAME = (r"(?:paypal|coinbase|binance|kraken|gemini|crypto\.com|metamask|ledger|robinhood|google(?: play)?|gmail|apple|icloud|amazon|"
             r"microsoft|outlook|facebook|instagram|whats ?app|netflix|cash ?app|venmo|geek squad)")
_BIG_LABEL = _any(rf"^\W{{0,4}}{_BIG_NAME} \d{{4,8}}\b", rf"\b{_BIG_NAME}\W{{0,2}}[:;]")
_BIG_ACCOUNT = _any(rf"\byour {_BIG_NAME} (?:acc\w*|wallet|log ?-?in|password|verification|security|code|order|id|was|has)\b",
                      rf"\b{_BIG_NAME} (?:security|verification|log ?-?in|withdrawal) code\b", rf"\bsign ?-?in to your {_BIG_NAME}\b",
                      r"\b(?:at|from) (?:the )?(?:app store|google play|itunes)\b")
_EVENT = _any(r"\b(?:logged|log ?-?in|sign ?-?in|signed in|withdrawal|password|verification|code|otp|charged?|debited|paid)\b")
_IF_NOT_YOU = _any(r"\bnot (?:you|done by you|made by you|authori[sz]ed)\b", r"\b(?:was|is)(?:n't| not) (?:you|correct)\b",
                   r"\b(?:did|have)(?:n't| ?not) (?:you )?(?:do|make|authori[sz]e|place|ask\w*|request\w*|approve)\b",
                   r"\bto (?:cancel|dispute)\b(?! your)", r"\bis a mistake\b")
# "Oakville Schools IT: your Google password was changed" comes from whoever stands in front,
# for the accounts that a school or a workplace hands out.
_HANDED_OUT = _any(r"\b(?:google|gmail|microsoft|outlook|apple|icloud)\b")
_FROM_ELSEWHERE = re.compile(rf"\W{{0,4}}(?![^:]{{0,40}}\b(?:{_BIG_NAME}|\w*alert\w*|\w*secur\w*|support|help ?desk|notice|team|service|codes?|warning|"
                             r"message|verif\w*|accounts?|urgent|important|info|otp|customer|fraud|department)\b)[\w&'. -]{2,40}: ", re.I)
# "Call Lena at" or "call the school office" is somebody you know.
_CALL_THEM = _any(rf"\b{_CALL}\W{{1,3}}(?:(?:us|support|our (?:\w+ )?(?:team|support)|customer \w+)\W{{1,3}})?"
                  rf"(?:(?:now|immediately|at|on)\W{{1,3}}){{0,2}}{_NUMBER}")

# --- Power ---------------------------------------------------------------------
# A power company gives a date and takes weeks. This one cuts you off within the
# hour or tonight at nine over a bill, unless you call.
_POWER_CUT = _any(r"\byour (?:\w+ ){0,2}(?:elec\w{2,12}|electri city|power|hydro|gas)(?: (?!bill)\w+){0,2}? (?:will|gets?|shall|is going to) (?:be )?"
                  r"(?:cut|close[ds]?|suspended|terminated|shut ?off|d[il]s ?-?connect\w*)\b")
_NO_TIME = _any(r"\b(?:with)?in (?:the next )?(?:\d{1,2} ?(?:minutes?|mins?)|(?:1|one|an) hour)\b", r"\btonight\b", r"\bnot (?:been )?updated?\b")
_AT_NINE = _any(r"(?<!until )\b\d{1,2}(?:[:.]\d\d)? ?p\.?m\b")
_ANOTHER_DAY = _any(r"\b(?:jan|feb|mar|apr|may|june?|july?|aug|sept?|oct|nov|dec)[a-z]{0,6}\.? \d", r"\b(?:tomorrow|(?:mon|tues|wednes|thurs|fri|satur|sun)day)\b")
_OVER_A_BILL = _any(r"\b(?:unpaid|overdue|not updated?|to (?:stop|avoid|prevent) (?:it|this))\b")
_CALL_IN = _any(rf"\b{_CALL}\b(?! (?:me|them)\b)", r"\bcustomer care\b")

# --- Parcels -------------------------------------------------------------------
# A shop that needs your unit number gives its name and asks you itself. This one
# holds "your package" and never says who is asking.
_HELD = _any(r"\b(?:packages?|parcels?|shipment|item|(?:shipping )?order|delivery|cannot deliver)\b")
_BAD_ADDRESS = _any(r"\b(?:incorrect|incomplete|missing|wrong|invalid)\b.{0,25}\b(?:address|house number|zip code)\b",
                    r"\b(?:address|zip code)\b.{0,20}\b(?:incorrect|incomplete|wrong|invalid|problem|issue)\b")
_STUCK = _any(r"\b(?:on hold|warehouse|suspended|(?:cannot|can't|unable to|could not) (?:be )?(?:deliver\w*|ship\w*)|return your)\b")
_FIX_ADDRESS = _any(r"\bcheck,? (?:please|pls)\b", r"\b(?:update|modify|change|correct|fill in)\b.{0,40}\b(?:address|online|information)\b",
                    r"\bupdate it within\b", r"\brepl(?:y|ying)\b.{0,12}\bok\b")
_ASKS_ITSELF = _any(r"\b(?:i|send me)\b")
_SHOP = re.compile(r"\W{0,4}(?!(?:[\w'&]+ ){0,3}(?:customer|support|team|\w*post\w*|usps|ups|fedex|dhl|dpd|evri|purolator|parcels?|packages?|deliver\w*|"
                   r"shipping|couriers?|mail|service|logistics|alerts?|notice)\b)[\w'&]+(?: [\w'&]+){0,3} ?:", re.I)

# --- Tolls ---------------------------------------------------------------------
# A toll road mails a bill with a due date. It doesn't want the money at once.
_TOLL = _any(r"\b(?:e-?toll|tollway|(?:road|final|unpaid|outstanding|your) toll|toll (?:roads?|bill|payment|notice))\b")
_PAY_AT_ONCE = _any(r"\b(?:pay|paid|payment|settle\w*|bill|fee|action)\b.{0,50}\b(?:immediately|asap|manually)\b",
                    r"\bblack ?list\w*\b")
_FRIEND = _any(r"\b(?:can|could) you\b")

# --- Tickets and court papers ----------------------------------------------------
# A court may text you a date. It doesn't text the whole paper with its law
# sections, and a city doesn't put your licence behind a stranger's link.
_ROAD_FINE = _any(r"\b(?:toll|parking|traffic|speeding)\b.{0,40}\b(?:violations?|infractions?|tickets?|fines?|penalt\w+|evasion)\b",
                  r"\binfraction (?:notice|code)\b")
_PAY = _any(r"\b(?:pay(?:ments?)?|remit)\b")
_LAW_SECTION = _any(r"\u00a7", r"\b(?:vehicle|administrative|traffic) (?:code|regulation|rule) \d{2}", r"\bhereby notified\b")
_NOTICE = _any(r"\b(?:final|infraction) notice\b", r"\bnotice of (?:\w+ )?(?:infraction|violation)\b", r"\benforcement\b")
_YOUR_LICENCE = _any(r"\byour (?:driver'?s? )?licen[cs]e\b.{0,60}\b(?:suspen\w*|revo\w*|valid|cancel\w*)\b",
                     r"\b(?:suspen\w*|revo\w*|cancel\w*)\b.{0,40}\byour (?:driver'?s? )?licen[cs]e\b")

# --- Police and warrants -----------------------------------------------------------
# Real police and court clerks leave a number and wait. They don't set the clock
# running on an arrest, or take money to stop one.
_ARREST = _any(r"\bwarrant\b.{0,50}\b(?:your (?:arrest|name)|for you)\b", r"\b(?:to arrest you|you will be arrested)\b")
_CALL_AT_ONCE = _any(rf"\b{_CALL}\b[^,!?]{{0,50}}\b{_HURRY}\b", rf"\b{_HURRY},? {_CALL}\b", r"\b(?:gift cards?|bitcoin)\b",
                     rf"\b{_CALL}\b[^!?]{{0,50}}\bto (?:settle|avoid|stop|drop)\b")

# --- Tax and benefits ----------------------------------------------------------------
# The government never asks for bank details by text.
_OFFICE = (r"(?:service canada|cra|canada revenue agency|irs|my ?gov|hmrc|income ?(?:dept|tax)|franchise tax board|"
           r"(?:\w+ ){0,2}department of (?:revenue|taxation|treasury|finance))")
_FROM_OFFICE = _any(rf"\b{_OFFICE}\W{{0,2}}:")
_STATE_MONEY = _any(rf"\b{_OFFICE}\b", r"\b(?:state benefits|ebt|snap benefits|trillium|carbon rebate|gst credit)\b")
_GIVE_DETAILS = _any(r"\b(?:confirm\w*|provide|submit|enter|verify\w*)\b.{0,30}\b(?:bank\w*|payment|direct deposit|profile) "
                     r"(?:account )?(?:information|info|details)\b",
                     r"\b(?:details|insufficient)\b.{0,15}\b(?:incorrect|wrong|information)\b.{0,90}\b(?:click|submit|update)\b")
_THEIR_SITE = _any(r"\bin my account\b")

# --- Alerts sent through an email service, and disguised words --------------------------
# Banks don't send texts that start with FRM: and shout a number or a link.
_MAIL_HEADS = _any(r"\b(?:frm|from)\b ?:.{0,100}\b(?:subj?|msg) ?:", r"#[\w-]{0,20}(?:locked|limited)\b")
_BANKISH = _any(r"\b(?:bank\w*|bnk|credit|visa|master ?card|debit ?card|card-locked|debitcard-limited|\w*fargo|chase\w*)\b")
_CALL_THIS_NOW = _any(rf"\bcall\W{{1,3}}{_NUMBER}(?:\W{{1,4}}now\b|\W{{0,3}}$)")
_LOCKED = _any(r"\b(?:locked|blocked|\w+-limited|frozen|suspended|hold|urgent)\b")

_PIECES = re.compile(r"(?<![\w.,'`*^@$!-])[a-z][\w.,'`*^@$!]{2,18}[a-z](?!\w)", re.I)
_MARK = re.compile(r"(?<=[a-z])[\d.,'`*^@$!_]+(?=[a-z])", re.I)
_LOOKS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "@": "a", "$": "s", "!": "l", "i": "l", "_": None,
                        ".": None, ",": None, "'": None, "`": None, "*": None, "^": None})
# The words such texts most often hide. i and l count as the same letter.
_HIDDEN = frozenset(w.replace("i", "l") for w in (
    "blocked suspended locked frozen deactivated disconnected banned expired account verify verification password "
    "federal refund electricity security paypal netflix amazon kyc suspend unlock sim paytm").split())
_CLICK_HERE = _any(r"\bclick here\b")
_CONTACT_US = _any(r"\b(?:call|cont[ae]ct)\b")


def _asked(for_it: re.Pattern, text: str, *unless: re.Pattern) -> bool:
    """True if the text asks for it, and doesn't say in the same sentence that nobody should."""
    for found in islice(for_it.finditer(text), 20):
        said = text[max(0, found.start() - 160):found.start()]
        said = said[max(map(said.rfind, ".!?")) + 1:]
        if not any(words.search(said) for words in (_SAYS_NOT, *unless)):
            return True
    return False


def _disguised(text: str) -> bool:
    """A word like "l0c.ked": nobody types that by accident in a notice."""
    return any(_MARK.search(m.group()) and m.group().lower().translate(_LOOKS) in _HIDDEN
               for m in islice(_PIECES.finditer(text), 400))


def problem_findings(text: str, sent: bool, hosts: list[str], official: bool = False) -> list[Finding]:
    """At most one warning. `sent` says the text sends you to a link we can't
    vouch for, `hosts` are the sites it links to (see stories.as_told). `official`
    says it only links to official sites: then just the threat of an arrest counts."""

    def warn(title: str, detail: str, weight: int = 20) -> list[Finding]:
        return [Finding(WARN, title, detail, weight=weight, category="content")]

    seen = re.sub(r" {2,}", " ", _LOOSE.sub(" ", text)).strip()
    if _ARREST.search(seen) and _CALL_AT_ONCE.search(seen):
        return warn("Police or court threat",
                    "It threatens you with a case or an arrest and wants you to call or pay right away. Police and courts "
                    "don't do that by text. Look up the office's number yourself and ask.", 25)
    if _asked(_CARDS_FOR_IT, seen, _WE_PAY) or _near(_OWED, _PAID_IN_CARDS, seen, 80) and _asked(_PAID_IN_CARDS, seen, _WE_PAY):
        return warn("Wants to be paid in gift cards",
                    "It wants gift cards for a fee, a fine or a debt. Nobody you really owe money takes them. Once somebody has "
                    "the numbers on the cards, the money is gone.", 25)
    if official:
        return []

    if _asked(_PASS_IT_ON, seen):
        return warn("Asks for a code sent to you",
                    "It asks you to pass on a code. That code can let them into your account. Never share one, even with "
                    "a friend: their account may have been taken over.", 25)

    if (_DEAR.search(text) and _CONTACT_US.search(text) or _CLICK_HERE.search(text)) and _disguised(text):
        return warn("Words spelled to get past filters",
                    "It hides words like \"blocked\" or \"account\" with odd letters and marks. Scammers do that to get "
                    "past spam filters. A real company has no reason to.", 25)
    if _MAIL_HEADS.search(text) and _BANKISH.search(text) and _LOCKED.search(text) and (sent or _CALL_THIS_NOW.search(seen)):
        return warn("Alert sent in an odd way",
                    "It looks like an email pushed through to your phone, saying an account is locked. Banks don't send "
                    "alerts like that. Call the number on the back of your card instead.", 25)

    if _ROAD_FINE.search(seen) and _PAY.search(seen) and _NOTICE.search(seen) and (
            _LAW_SECTION.search(seen) or sent and _YOUR_LICENCE.search(seen)):
        return warn("Ticket or court notice by text",
                    "It copies an official paper about a toll or ticket and wants you to pay. Courts and cities mail those. "
                    "Look up their number yourself and ask. Don't use the link or number in this message.", 25)
    if _near(_TOLL, _PAY_AT_ONCE, seen, 120) and _YOU.search(seen) and not _FRIEND.search(seen):
        return warn("Toll to pay in a hurry",
                    "It says you owe a toll and hurries you to pay. Check on the toll company's own site instead.")

    if (sent and _STATE_MONEY.search(seen) or _FROM_OFFICE.search(seen) and not _THEIR_SITE.search(seen)) and \
            _GIVE_DETAILS.search(seen):
        return warn("Benefit or tax money on hold",
                    "It says money from the government is waiting until you give your details. Sign in to the "
                    "government's own site to check, and don't send details from this message.")

    if (_near(_POWER_CUT, _NO_TIME, seen, 80) or _near(_POWER_CUT, _AT_NINE, seen, 80) and not _ANOTHER_DAY.search(seen)) and _OVER_A_BILL.search(seen) and _CALL_IN.search(seen):
        return warn("Threat to cut your power",
                    "It says your power goes off within hours unless you call. Power companies send letters and give "
                    "you weeks. Call the number on your own bill.")

    if _near(_BAD_ADDRESS, _HELD, seen, 120) and _STUCK.search(seen) and _FIX_ADDRESS.search(seen) and \
            _YOU.search(seen) and not _ASKS_ITSELF.search(seen) and not _SHOP.match(seen) and not _CALL_THEM.search(seen):
        return warn("Parcel that needs something from you",
                    "It says a parcel is stuck until you fix your address. Look up the parcel on the courier's own site "
                    "instead, with the number from the shop you ordered from.")

    if _EVENT.search(seen) and _IF_NOT_YOU.search(seen) and _CALL_THEM.search(seen) and (
            _BIG_LABEL.search(seen) or
            _BIG_ACCOUNT.search(seen) and not (_FROM_ELSEWHERE.match(seen) and _HANDED_OUT.search(seen))):
        return warn("Big company with a number to call",
                    "It reports a charge or a sign-in and gives you a number to call. These companies don't text you one. "
                    "The person who answers is the scammer. Open the company's own app to check.")

    if _DEAR.search(seen) and _BLOCKED.search(seen) and _CALL_ANY.search(seen) and _BANK.search(seen) and not _YOU_KNOW_WHY.search(seen) or \
            sent and _MONEY_NAME.search(seen) and _OPEN_IT.search(seen) and not _MY_STORY.search(seen):
        return warn("Threat to cut you off",
                    "It says a card, account or phone line is blocked, and tells you to fix it from this message. Don't use "
                    "its link or number. Open the company's own app or call the number on your card or bill.")
    return []

"""Scam texts about a problem you have to fix: a locked card, a charge you
didn't make, a parcel, a power cut, a toll, a tax or benefit case.

Read last, when no other text check found anything, so there is one warning at
most. Real banks, couriers and power companies report the same problems, so a
problem is never enough. Each check also needs what the real sender doesn't do:
threaten you over details you "did not update", give you a number to approve a
charge, take a reply for a parcel, or cut your power within the hour."""

from __future__ import annotations

import re
from itertools import islice

from .models import WARN, Finding
from .stories import (
    _CALL_FAST, _CUT, _JUST_NEWS, _MONEY_SUM, _NOT_ME, _OWN_WAY, _POINTS, _SERVICE, _any, _near,
)

_AMOUNT = rf"(?:{_MONEY_SUM})"
# People often hide the last digits when they share a text.
_NUMBER = r"\+?\(?\d(?:[\d ().+-]{5,18}\d|[\d ().+-]{2,12}(?:x{3,4}|redacted)\b)"
_CALL = r"(?:call|contact|dial|phone|ring|reach)"
_CALL_NUMBER = _any(rf"\b(?:{_CALL}|calling)\b.{{0,50}}{_NUMBER}", r"\bpress (?:1|one)\b")
_ACT = _any(rf"\b(?:{_CALL}|connect|reply|respond|press|pay|click|tap|visit|submit)\b")
_DEAR = _any(r"\bdears? ?\W?(?:\w+ ){0,3}(?:customer|user|client|consumer|member|holder)s?\b")
# Asks you to come in, which no scammer does.
_IN_PERSON = _any(r"\bat (?:a|any|the|your|our) (?:(?!post |app )\w+ )?(?:branch|desk|office|store|counter)\b", r"\b(?:stop|drop|come) (?:by|in)\b",
                  r"\bwith (?:your )?id\b")
# "Reply Y" is how honest texts work, but not to get a link or fix an address.
_REPLY_FOR = _any(r"\breply\b.{0,12}\b(?:y|yes|1|ok)\b.{0,30}\b(?:link|address|activate)\b")
_SEND_PIN = _any(r"\breply (?:back )?with your\b.{0,25}\b(?:pin|password|passcode|cvv|cvc|card number)\b")
# Advice about scams uses all the words of one.
_ADVICE = _any(r"\b(?:never(?! (?:share|disclose|give))|scam(?:s|mers?)?|fraudsters?|phishing|beware)\b")

# --- Accounts and cards ------------------------------------------------------
_BANK_THING = (r"(?:(?:debit|credit|atm|bank)(?:\W{1,3}(?:debit|credit|card|account)){0,2}|(?:bank )?accounts?|a/?c|sim|"
               r"kyc|(?:net|online) ?banking|wallet)")
_IS_CUT = _any(rf"\b{_BANK_THING}\b.{{0,40}}\b(?:has|have|had|is|are|was|been|being|will)\b.{{0,20}}\b{_CUT}\b",
               rf"\b{_BANK_THING}\W{{1,3}}(?:blocked|locked|suspended|frozen)\b")
_NOT_KEPT_UP = _any(r"\b(?:because|due to|until|since)\b.{0,30}\b(?:not?|non|did ?n[o']t|has ?n[o']t|pending|"
                    r"incomplete)\b.{0,30}\b(?:updat\w*|verif\w*|registration|documents?|kyc)\b",
                    r"\bsecurity reasons?\b.{0,40}\b(?:new (?:\w+ ){0,3}card|(?:re-?)?activation)\b")
_HAS_BEEN_CUT = _any(rf"\b(?:your|ur) .{{0,30}}\b{_BANK_THING}\b.{{0,20}}\b(?:has|have|had|is|are|was) (?:\w+ ){{0,2}}"
                     r"(?:blocked?|suspended|locked|disabled|frozen|de-?activated|expired?)\b")
_HOURS_LEFT = _any(rf"\b{_SERVICE}\b.{{0,40}}\b(?:block\w*|de-?activat\w*|suspend\w*|disconnect\w*|on hold)\b.{{0,12}}\b"
                   r"(?:(?:with)?in )?\d{1,3} ?(?:hours?|hrs?|minutes?|mins?)\b")
_VERIFY = _any(r"\b(?:re-?)?(?:verify|confirm|validate|authenticate|complete|conduct|upload|provide|pass|secure)\b.{0,40}\b"
               r"(?:identity|accounts?|personal (?:data|details|info\w*)|verification|security check|e-?signature|it)\b",
               r"\b(?:verify|confirm|validate) your details\b")
_OR_LOSE_IT = _any(r"\b(?:otherwise|or else|(?:to|and) avoid|to keep|to prevent|failure to)\b.{0,60}\b(?:lock|block|suspen|"
                   r"cancel|restrict|clos|degrad|terminat|de-?activat)\w*")
_ACCOUNT = _any(r"\b(?:accounts?|cards?|wallet|apple ?id|banking|profile|payment method)\b")
_OF_A_BANK = _any(r"\b(?:debit|credit|atm|bank|sim|kyc|wallet)\b")
_RISK = _any(r"\baccounts?\b.{0,25}\b(?:judged|flagged|marked|under|deemed)\b.{0,20}\b(?:risk|fraud\w*)\b")
_ODD_USE = _any(r"\b(?:unusual|suspicious|alarming)\b.{0,40}\bactivit(?:y|ies)\b", r"\bwithout your knowledge\b",
                r"\bfraud\w* risk\b", r"\bunauthori[sz]ed log ?-?ins?\b", r"\btrying to access your account\b")
_MUST_VERIFY = _any(r"\b(?:must|(?:required|need|have) to)\b.{0,20}\b(?:verif\w+|authenticate)\b", r"\brequires? verification\b",
                    r"\bverification process\b", r"\bauthenticate to\b")
_HURRY_CALL = _any(rf"\b{_CALL}\b.{{0,60}}\b(?:immediat\w*|urgently|quickly|at once)\b",
                   rf"\b(?:immediat\w*|urgently|quickly|at once)\W{{1,3}}{_CALL}\b", rf"\burgently {_CALL}\b")
_STEM_CUT = _any(rf"\b{_SERVICE}\b.{{0,60}}\b(?:block\w*|de-?activat\w*|suspend\w*|expired?|on hold|pending|rejected|stopped)\b",
                 r"\boutgoing calls\b.{0,30}\bstopped\b")
_TAG = _any(r"\b(?:card|account|access)\W{1,3}(?:locked|limited|frozen|suspended)\b", r"\bunusual activity\b")
_CALL_THIS_NOW = _any(rf"\bcall\W{{1,3}}{_NUMBER}\W{{1,4}}now\b")
_SHUT = _any(r"\b(?:locked|frozen|suspended|disabled|blocked)\b")
_OPEN_UP = _any(r"\b(?:unlock|restore|re-?activate|reconnect|resolve|authenticate|verify)\b")
_FACE = _any(r"\bface verification\b", r"\badditional (?:identification|verification)\b", r"\bawaiting re-?validation\b")
_FIRMWARE = _any(r"\bfirmware\b.{0,80}\blos(?:e|ing) (?:your )?(?:assets|funds|coins)\b")
_BANK_ALERT = _any(r"^\W{0,4}(?:\w+[^\w:]{1,3}){0,3}(?:bank ?of ?america|bofa|wells ?fargo|chase|citi(?:bank)?|capital ?one|us ?bank|pnc|"
                   r"truist|navy ?federal|rbc|bmo|cibc|scotia ?bank|td|tangerine|desjardins|interac|hsbc|barclays|lloyds)\b.{0,40}"
                   r"\b(?:alerts?|notifications?|security ?cent(?:er|re)|(?:action|attention) (?:is )?required)\b")
_BY_CLICKING = _any(r"\bby clicking\b")
_GIVE_DETAILS = _any(r"\b(?:verify|confirm|update|provide)\b.{0,12}\b(?:personal|identity|your info\w*|your account\b(?! activity))")
_RUNS_OUT = _any(r"\byour (?:apple|icloud) ?id\b.{0,30}\bexpir\w*\b",
                 r"\brenew(?:al)?\b.{0,6}\byou?r? (?:\w+ )?bills?\b")
_UNCONFIRMED = _any(r"\b(?:e-?mail address|identity|(?:phone|mobile) number|account)\b.{0,15}\b(?:is|are) no longer "
                    r"(?:verified|confirmed|valid)\b")

# --- "Was this you?" ---------------------------------------------------------
# Companies that don't text you a number to call about your account.
_BIG_NAME = (r"(?:paypal|coinbase|binance|kraken|gemini|crypto\.com|metamask|ledger|trezor|robinhood|google|gmail|"
             r"apple|icloud|amazon|microsoft|outlook|facebook|instagram|whats ?app|"
             r"netflix|cash ?app|venmo|zelle|yahoo|kucoin|okx|bybit|uphold|trust ?wallet|exodus|snapchat|tiktok|"
             r"telegram|discord)")
_FROM_BIG_NAME = _any(rf"^\W{{0,4}}(?:\w+\W{{1,3}})?{_BIG_NAME}\b(?! (?:pay|review)s?\b)",
                      rf"\b(?:your|new|to) {_BIG_NAME}\b(?! (?:pay|review)s?\b)",
                      rf"\b(?:{_BIG_NAME}|crypto|bitcoin|btc)\W{{1,3}}(?:\w+ )?(?:code|otp|log ?-?in|withdrawal|security)\b")
_ACCOUNT_EVENT = _any(r"\b(?:logged|log ?-?in|sign ?-?in|signed in|withdrawal|password|2-step|verification|security|code|otp|"
                      r"new device|transfer)\b")
_IF_NOT_YOU = _any(_NOT_ME.pattern, r"\bif not\b", r"\bnot (?:made|done|placed|authori[sz]ed) by you\b",
                   r"\b(?:is not|isn't|not) correct\b", r"\bdid ?n[o']?t (?:you )?(?:request|make|authori[sz]e|place|approve)(?: (?:it|this)\b| ?\?)",
                   r"\bif (?:this|it) (?:is|was) (?:a mistake|an error)\b")
# "If you did not get the invoice" doubts nothing.
_GOT_NOTHING = _any(r"\bif you did(?: not|n't) (?:get|receive|need)\b")
_CALL_ME = _any(r"\b(?:call|text) me\b")
_SUPPORT_NOW = _any(r"\bcontact (?:\w+ )?support (?:immediately|now|urgently|asap)\b")
_CODE_TO_CANCEL = _any(r"\b(?:withdrawal|transfer|log ?-?in|payee) code\b.{0,100}\bto cancel\b")
_WAS_CHANGED = _any(r"\b(?:contact details|(?:phone|mobile) number|settings|e-?mail address)\b.{0,30}\b(?:changed|updated)\b",
                    r"\b(?:from|with|paired) an? (?:new|unknown|unrecogni[sz]ed) device\b")
_GO = _any(r"\b(?:visit|via|follow|go to|log ?-?in|tap|click)\b")
# The link was cut off, taken out of the copy, or written with gaps so nothing sees it.
_NO_LINK_LEFT = _any(r"\b(?:log ?-?in to|go to|cancel via)\W{0,4}$", r"\w(?: \. ?|\. )(?:com|net|info|top|xyz|pw|ca)\b(?! \w+ing\b)",
                     r"\bhttps?:(?://)?(?!\S)", r"\b(?:visit|via|follow|tap|click)\W{1,4}(?:link|url)\b")

# --- Charges -----------------------------------------------------------------
_SUM = _any(_AMOUNT)
_YES_OR_NO = _any(r"\bapprove ?(?:/|or|and|,) ?(?:to )?(?:decline|deny|reject|cancel)\b")
_QUOTE = _any(r"\b(?:quote|estimate|proposal|repairs?|work)\b")
_MONEY_LEFT = _any(r"\b(?:charged?|debit|transactions?|purchased?|debited|payments?|paid|attempt(?:ed)?|e-?transfer|renew\w*|order(?=.{0,40}\bauthori))\b")
_CARD_ENDS = _any(r"\b(?:ending|ends|last (?:4|four))\b", r"[x*]{2,}\d", r"\b(?:card|crd|a/?c|acct|account) (?:no\.? ?)?\d{4}\b")
_KINDLY_CALL = _any(rf"\bkindly {_CALL}\b", rf"\bplease {_CALL} (?:\w+ )?(?:immediately|urgently|now)\b")
_SELLER = r"(?:amazon|amzn|paypal|geek squad|norton|mcafee|best ?buy|walmart|ebay|cash ?app|zelle|venmo|bitcoin|apple(?! pay))"
_SELLER_BILL = _any(rf"(?<!with )(?<!via )(?<!by )\b{_SELLER}\b")
_DENY = _any(r"\bto (?:deny|decline)\b")
_PRESS_ONE = _any(r"\bpress (?:1|one)\b")
# Apple Pay and PayPal are also how you pay a small shop, so these need a "support" line as well.
_PAID_THROUGH = _any(r"\b(?:via|with|by|through|using) (?:your )?(?:apple pay|google pay|paypal|cash ?app|venmo|zelle)\b",
                     r"\b(?:app store|google play|itunes)\b")
_CHARGED = _any(r"\b(?:charged?|debited|purchased?|ordered|order placed)\b")
_SUPPORT = _any(r"\b(?:support|help ?(?:desk|line)|customer (?:care|service))\b")
_STOP_IT = _any(r"\b(?:cancel|dispute|(?:not?|n't|un) ?authori[sz]ed?|not you|was ?n'?t you|stop it)\b")
# "Harbour Repairs: your Apple screen ...", but not "Alert: ..." or "PayPal: ...".
_OTHER_SHOP = re.compile(rf"\W{{0,4}}(?!(?:[\w'&]+ ){{0,3}}(?:{_SELLER}|alerts?|notice|order|invoice|receipt|bank|security|"
                         r"purchase|confirmation|payment|fraud|urgent|attention|important|reminder|new)\b)"
                         r"[\w'&]+(?: [\w'&]+){1,4} ?:", re.I)

# --- Power -------------------------------------------------------------------
_POWER = _any(r"\b(?:elec\w{2,12}|power|hydro|gas)\b")
_POWER_CUT = _any(r"\b(?:dis\W?con\w{2,8}|d[il]sconn\w*|cut|closed?|suspended|terminated|shut ?off)\b")
_BILL_NOT_UPDATED = _any(r"\bbills?\b.{0,40}\b(?:not|n't) ?(?:been )?(?:updated?|reflected)\b", r"\bnot updated?\b.{0,60}\bbills?\b",
                         r"\b(?:electric\w*|eb|power) (?:bills? )?officer?\b")
_ANY_MINUTE = _any(r"\b(?:with)?in (?:the next )?\d{1,3} ?(?:minutes?|mins?|hours?|hrs?)\b", r"\btonight\b",
                   r"\b(?:8|9|10|11)(?:[:.]\d\d)? ?p\.?m\b")
_UNPAID = _any(r"\b(?:unpaid|overdue|past due|outstanding|non-?payment|bills?|balance)\b")
_REPAIRS = _any(r"\b(?:planned|repairs?|maintenance|outage|replac\w+|upgrad\w+|crews?|install\w*|electrician)\b")

# --- Parcels -----------------------------------------------------------------
_BOX = r"(?:parcels?|packages?|packets?|shipments?|shipping|orders?|items?|deliver(?:y|ed)?)"
_A_BOX = _any(rf"\b{_BOX}\b", r"\bcannot deliver\b")
_BAD_ADDRESS = _any(r"\b(?:incorrect|incomplete|missing|wrong|invalid|unclear)\b.{0,25}\b(?:address|house number|street|zip code)\b",
                    r"\b(?:address|zip code)\b.{0,30}\b(?:incorrect|incomplete|missing|wrong|invalid|problem|issue)\b")
_FIX_IT = _any(r"\bcheck,? (?:please|pls)\b", r"\b(?:please|pls) check\b", r"\bre-?activate\b",
               r"\b(?:update|modify|change|correct|fill in)\b.{0,40}\b(?:address|online|in time|promptly|information)\b",
               r"\bupdate it within\b")
# A shop that asks you itself: it gives a name, a question, or wants the answer back.
_JUST_ASKS = _any(r"\?", r"\b(?:it's|this is|i'm|i am) \w+", r"\b(?:call|text|tell|message|let) (?:me|us)\b",
                  r"\breply(?:ing)? (?:with|to this|here)\b", r"\bby reply\w*\b")
# "Harbour Toys: your address is missing ..." names a shop, not a courier.
_A_SHOP = re.compile(r"\W{0,4}(?!(?:[\w'&]+ ){0,3}(?:\w*post\w*|usps|ups|fedex|dhl|dpd|evri|hermes|purolator|parcels?|packages?|"
                     r"deliver\w*|shipping|shipment|couriers?|mail|customs|depot|express|logistics|alerts?|notice|important|"
                     r"urgent|update)\b)[\w'&]+(?: [\w'&]+){1,3} ?:", re.I)
_POST = _any(r"\b(?:canada post|usps|postal service|royal ?mail|(?:our|the) post office|australia post|an post)\b")
_REPLY_Y = _any(r"\b(?:text|reply|respond|send)\b.{0,12}\b(?:y|yes|ok|1)\b.{0,50}\b(?:re-?schedul\w*|re-?activat\w*|"
                r"re-?deliver\w*|re-?ship\w*|steps|link|address)\b")
# Fees a courier asks for, not a shop: duty, or an unpaid fee that sends the parcel back.
_BOX_FEE = _any(rf"\b(?:unpaid|customs|duty|duties|re-?delivery|clearance)\b.{{0,40}}{_AMOUNT}",
                rf"{_AMOUNT}.{{0,20}}\b(?:unpaid|customs|duty|duties|re-?delivery|clearance)\b",
                rf"\b(?:shipping|delivery|postage) (?:fees?|costs?|charges?)\b.{{0,30}}{_AMOUNT}.{{0,120}}\breturned\b",
                rf"{_AMOUNT}.{{0,15}}\b(?:shipping|delivery|postage) (?:fee|charge)\b.{{0,120}}\breturned\b",
                rf"\b(?:waiting for|awaiting) (?:re-?)?delivery\b.{{0,60}}\bpayment\b.{{0,12}}{_AMOUNT}",
                rf"\bdelivery fee of {_AMOUNT}.{{0,60}}\bto proceed\b")
_PAY_FIRST = _any(r"\b(?:pay|paid|confirm)\b.{0,80}\b(?:sender|within|before|expires?|delivered|release|proceed)\b",
                  r"\b(?:sender|within|before|expires?|release|proceed)\b.{0,80}\bpay\b")
_PAY_IN_PERSON = _any(r"\b(?:pay|to) (?:the |your )?(?:driver|courier)\b", r"\bat the (?:door|counter)\b", r"\bpick(?:ed)? ?-?up\b",
                      r"\bbring\b", r"\bin cash\b")
_SENT_BACK = _any(rf"\b{_BOX}\b.{{0,80}}\b(?:transit|our|the) (?:transit )?(?:warehouse|depot|cent(?:er|re))\b")
_CANNOT_LEAVE_IT = _any(r"\bno (?:safe|secure) place\b", r"\b(?:not|n't)\b.{0,20}\b(?:safe|secure) place\b",
                        r"\bnot at the (?:\w+ )?address\b", r"\baddressee unknown\b")

# --- Tolls -------------------------------------------------------------------
_TOLL = _any(r"\b(?:e-?)?toll(?:s|way|way)?\b", r"\btrip\b.{0,40}\bunable to charge\b")
_NOT_PAID = _any(r"\bunable to (?:charge|collect)\b", r"\bwithout paying\b", r"\bdefault(?:ed)?\b", r"\bfinal (?:\w+ )?notice\b",
                 r"\bsettle\b", r"\btoll bill\b.{0,25}\b(?:asap|immediately)\b", r"\boutstanding (?:toll|fee)\b")
_OR_ELSE = _any(r"\b(?:avoid|penalt\w+|fined?|fines|blacklist\w*|immediately|asap|legal action)\b")

# --- Police, courts, ID ------------------------------------------------------
_AGAINST_YOU = _any(r"\b(?:case|complaint|lawsuit|charges?|warrant)\b.{0,30}\b(?:opened|filed|registered|lodged|issued)\b"
                    r".{0,12}\bagainst you\b")
_RANK = _any(r"\b(?:captain|officer|sergeant|sgt|detective|deputy|inspector|constable|agent|police|immediately|urgently|"
             r"arrest(?:ed)?)\b")
_ARREST = _any(r"\bwarrant\b.{0,40}\b(?:your arrest|arrest you|your name|for you)\b", r"\byou will be arrested\b",
               r"\bpresented? in court\b", r"\bto arrest you\b")
_TAX_OFFICE = _any(r"\b(?:irs|cra|canada revenue|revenue agency|internal revenue|social security|service canada)\b")
_PAY_BOND = _any(r"\b(?:pay|bond|bail|gift cards?|e-?transfer|bitcoin)\b")
_COURT = _any(r"\bappear (?:before|in|at)\b.{0,20}\bcourt\b")
_CASE_FILE = _any(r"\b(?:view|open|see|download|check)\b.{0,20}\b(?:documents?|files?|notice|summons)\b")
_ID_CUT = _any(r"\byour (?:social (?:insurance|security)(?: (?:number|no|card))?|s\.?i\.?n(?: number)?|ssn|tfn|tax return|federal "
               r"return)\b.{0,25}\b(?:suspended|blocked|banned|frozen|de-?activated|locked)\b",
               r"\b(?:suspended|blocked|banned|frozen) your (?:social (?:insurance|security)|ssn|tfn)\b")
_LICENCE = r"(?:driver'?s? licen[cs]es?|driving (?:privileges?|licen[cs]es?)|(?:vehicle|car) registration|licen[cs]e plates?)"
_LICENCE_CUT = _any(rf"\b{_LICENCE}\b.{{0,60}}\b(?:suspen\w*|revo\w*|cancel\w*)\b",
                    rf"\b(?:suspen\w*|revo\w*|cancel\w*)\b.{{0,40}}\b{_LICENCE}\b",
                    r"\bdriver'?s? licen[cs]e\b.{0,120}\bsuspension of your licen[cs]e\b")
_OWED = _any(r"\bpay\b.{0,60}\b(?:tickets?|tolls?|fines?|violations?|balance|citation)\b",
             r"\b(?:tickets?|tolls?|fines?|violations?|balance|citation)\b.{0,60}\bpay\b",
             r"\b(?:validate|verify|confirm)\b.{0,20}\b(?:driver|licen[cs]e|details)\b")
_LAST_WORD = _any(r"\b(?:final|last) (?:notice|reminder|warning)\b", r"\bsection \d", r"\b(?:pursuant|failure to)\b",
                  r"\bregulations?\b", r"\blegal action\b", r"\bimmediately\b")
_HEALTH_CARD = _any(r"\b(?:ohip|ramq|(?:health|medicare|health insurance) card)\b.{0,120}\b(?:avoid|los(?:e|ing|s)|suspen\w*|"
                    r"interrupt\w*|de-?activat\w*|cancel\w*)\b")
_LICENCE_OFFICE = _any(r"dmv\b", r"\bmotor vehicles?\b", r"\b(?:mto|service ?ontario|ministry of transport\w*)\b")
_UPDATE_IT = _any(r"\b(?:update|validate|verify|confirm)\b.{0,30}\b(?:licen[cs]e|details|information|record|card)\b")
_CLINIC = _any(r"\b(?:appointment|visit|clinic|pharmacy|doctor|dr|dentist)\b")

# A fake ticket or court paper. Real courts text reminders too, but not the whole paper with its law sections.
_COURT_PAPER = _any(r"\b(?:case (?:no|number)|judge|court of|county of|state of)\b")
_ROAD_FINE = _any(r"\b(?:toll|parking|traffic|speeding|highway|driving)\b.{0,40}\b(?:violations?|infractions?|tickets?|fines?|"
                  r"invoices?|penalt\w+|evasion|offen[cs]es?|citations?)\b", r"\b(?:infraction|violation) (?:notice|code)\b",
                  r"\bnotice of (?:\w+ ){0,2}(?:violation|infraction)\b", r"\b(?:unpaid|outstanding|overdue) (?:\w+ )?tolls?\b")
_LAW_WORDS = _any(r"\bnotice of\b", r"\bfinal (?:\w+ )?notice\b", r"\bhereby\b", r"\bpursuant\b", r"\balleged\b", r"\u00a7",
                  r"\b(?:vehicle|administrative|traffic) code\b", r"\benforcement\b", r"\bstatutes?\b")
_PAY = _any(r"\b(?:pay(?:ment|ments|ing)?|settle\w*|remit)\b")
_LICENCE_TALK = _any(r"\byour (?:driver'?s? )?licen[cs]e\b.{0,60}\b(?:suspen\w*|revo\w*|valid|cancel\w*)\b",
                     r"\b(?:suspen\w*|revo\w*|cancel\w*)\b.{0,40}\byour (?:driver'?s? )?licen[cs]e\b")
_PAY_NOW = _any(r"\bfinal (?:\w+ )?(?:notice|reminder|warning)\b", r"\b(?:pay|payment|settle|made)\b.{0,30}\b(?:now|immediately|today|"
                r"within \d{1,2} hours)\b")
_SOON = _any(r"\bwithin (?:the next )?\d{1,2} hours\b", r"\bcredit (?:score|report|rating)\b", r"\bprosecut\w*\b")
_DAILY_FEE = _any(r"\b(?:unpaid|overdue|outstanding)\b.{0,20}\b(?:parking|toll|traffic|ticket|invoice)\b.{0,100}\bdaily\b.{0,15}\b(?:fee|fine|"
                  r"charge|penalty)\b")

# --- Benefits and tax --------------------------------------------------------
_BENEFIT = _any(r"\b(?:benefits?|ebt|snap|gst|hst|ccb|(?:carbon|climate) (?:rebate|action)|old age security|oas|cpp|"
                r"social security|unemployment|trillium|e-?transfer)\b.{0,80}\b(?:on hold|suspended|be (?:closed|stopped|cancell?ed|terminated)|"
                r"closure|paused|failed)\b", r"\blosing your .{0,20}\bbenefits?\b")
_PROVE_IT = _any(r"\b(?:confirm|verify|update|validate|confirming|verifying|updating)\b.{0,20}\b(?:profile|identity|bank\w*|card|"
                 r"direct deposit|personal)\b")
_WORK = _any(r"\b(?:hr|payroll|employer|enrol\w*|manager)\b")
_TAX = _any(r"\b(?:irs|cra|mygov|tax (?:department|office|agency|authority)|income ?(?:tax|dept)|revenue)\w*\b.{0,60}\b(?:refund|return)\b")
_TAX_BODY = _any(r"\bdepartment of (?:revenue|taxation|(?:the )?treasury|finance)\b", r"\b(?:franchise tax board|comptroller|revenue agency|"
                 r"internal revenue|irs|cra|hmrc)\b")
_SEND_BANK = _any(r"\b(?:provide|submit|send|update|confirm|need|enter)\b.{0,25}\b(?:payment|bank\w*|direct deposit|deposit) (?:account )?"
                  r"(?:information|info|details)\b")
_FOR_YOU = _any(r"\b(?:our office|call me|we'll|drop off)\b")
_ONE_WRONG = _any(r"\b(?:details?|information)\b.{0,15}\b(?:incorrect|insufficient|wrong|missing|incomplete)\b",
                  r"\b(?:incorrect|insufficient|wrong) (?:\w+ )?(?:information|details?)\b")
_REFUND = _any(r"\brefunds?\b")
_SEND_FORM = _any(r"\b(?:click|submit|request form)\b", r"\bupdate immediately\b")

# --- Phones and photos -------------------------------------------------------
_INFECTED = _any(r"\byour (?:\w+ ){0,2}(?:i?phone|android|mobile|cell)\b.{0,30}\b(?:infected|hacked|virus(?:es)?)\b",
                 r"\bbreached your (?:mobile|phone)\b")
_CLEAN_IT = _any(r"\b(?:remove|clean|install|click|tap|download|scan)\b", r"\btake (?:\w+ )?action\b")
_CLOUD_FULL = _any(r"\byour (?:\w+ ){0,2}(?:cloud|icloud|storage|drive)\b.{0,30}\b(?:full|exceeded|expired)\b")
_WILL_DELETE = _any(r"\b(?:photos?|videos?|files?|data|backups?)\b.{0,50}\b(?:deleted|lost|removed|erased)\b")
_PAY_MORE = _any(r"\b(?:upgrade|renew|pay|click|tap|update|extend)\b")
_FOUND_PHONE = _any(r"\byour (?:lost|stolen|missing) (?:\w+ ){0,2}?(?:iphone|ipad|phone|device|watch|macbook)\b.{0,40}\b(?:located|"
                    r"found|detected|online|turned on)\b")
_SEE_WHERE = _any(r"\b(?:view|check|see|track|find)\b.{0,20}\b(?:location|where|map|it)\b")

# --- Alerts through a mail-to-text service, and disguised words --------------
_MAIL_HEADS = _any(r"^\W{0,3}(?:alert\W{1,3})?(?:frm|from|fr)\b ?:.{0,100}\b(?:subj?|msg)\b ?:")
_LOCKED = _any(r"\b(?:locked|frozen|suspended|on hold|limited|(?:has )?hold (?:has )?been)\b", rf"\b{_CALL}\W{{1,3}}{_NUMBER}\W{{1,3}}now\b")
_BANKISH = _any(r"\b(?:acc(?:ount)?s?|card|bank\w*|credit|alert)\b", rf"\b{_BIG_NAME}\b")
_PIECES = re.compile(r"(?<![\w.,'`*^@$!-])[a-z][\w.,'`*^@$!]{2,18}[a-z](?!\w)", re.I)
_MARK = re.compile(r"(?<=[a-z])[\d.,'`*^@$!_]+(?=[a-z])", re.I)
_LOOKS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "@": "a", "$": "s", "!": "l", "i": "l", "_": None,
                        ".": None, ",": None, "'": None, "`": None, "*": None, "^": None})
# The words such texts most often hide. i and l count as the same letter.
_HIDDEN = frozenset(w.replace("i", "l") for w in (
    "blocked suspended locked frozen deactivated disconnected banned expired account verify verification password "
    "federal refund electricity security paypal netflix amazon kyc blocked suspend unlock").split())
_MY_OWN = _any(r"\bmy\b")

_LOOSE = re.compile(r"[()\[\]{}*#~_\"|]+|(?<=[a-z])[.,](?=[a-z])", re.I)


def _disguised(text: str) -> bool:
    """A word like "l0c.ked": nobody types that by accident in a notice."""
    return any(_MARK.search(m.group()) and m.group().lower().translate(_LOOKS) in _HIDDEN
               for m in islice(_PIECES.finditer(text), 400))


def problem_findings(text: str, sent: bool, hosts: list[str]) -> list[Finding]:
    """At most one warning. `sent` says the text sends you to a link we can't
    vouch for, `hosts` are the sites it links to (see stories.as_told)."""

    def warn(title: str, detail: str, weight: int = 20) -> list[Finding]:
        return [Finding(WARN, title, detail, weight=weight, category="content")]

    if _ADVICE.search(text):
        return []
    if _disguised(text) and not _MY_OWN.search(text):
        return warn("Words spelled to get past filters",
                    "It hides words like \"blocked\" or \"account\" with odd letters and marks. Scammers do that to get "
                    "past spam filters. A real company has no reason to.", 25)
    seen = re.sub(r" {2,}", " ", _LOOSE.sub(" ", text)).strip()
    fine = _ROAD_FINE.search(seen) and _PAY.search(seen)
    # A fake court paper tells you to "appear in person", so this comes before the honest ways out.
    if fine and _COURT_PAPER.search(seen) and len(_COURT_PAPER.findall(seen)) > 1 and _LAW_WORDS.search(seen):
        return warn("Ticket or court notice by text",
                    "It copies a court paper about a toll or ticket. Courts mail those, they don't text them. Look up the "
                    "court's number yourself and ask. Don't use the link or number in this message.", 25)
    if _SEND_PIN.search(seen):
        return warn("Asks for your PIN or password",
                    "It asks you to send a PIN, password or card number in a reply. No bank or agency does that. Don't "
                    "send it.", 25)
    if _OWN_WAY.search(seen) and not _REPLY_FOR.search(seen) or _IN_PERSON.search(seen):
        return []
    number = _CALL_NUMBER.search(seen)
    doubt = None if _GOT_NOTHING.search(seen) else _IF_NOT_YOU.search(seen)
    money = _SUM.search(seen)
    news = _JUST_NEWS.search(seen)

    if _MAIL_HEADS.search(seen) and _LOCKED.search(seen) and _BANKISH.search(seen):
        return warn("Alert sent in an odd way",
                    "It looks like an email pushed through to your phone, saying an account is locked. Banks don't send "
                    "alerts like that. Call the number on the back of your card instead.", 25)

    if not number and _near(_POINTS, _BY_CLICKING, seen):
        return warn("Points about to expire",
                    "It says your points are about to expire and gives a link to cash them in. Check your points in the "
                    "company's own app instead.")

    # Money: approve by phone, or a big name with a number to call.
    pressed = _PRESS_ONE.search(seen) and _SELLER_BILL.search(seen) and _STOP_IT.search(seen)
    if pressed or money:
        fake = pressed or _YES_OR_NO.search(seen) and number and not _QUOTE.search(seen) or \
            _NO_LINK_LEFT.search(seen) and _DENY.search(seen) and _MONEY_LEFT.search(seen)
        if not fake and number and _near(_SUM, _MONEY_LEFT, seen):
            fake = doubt and _CHARGED.search(seen) and (_PAID_THROUGH.search(seen) or _SELLER_BILL.search(seen)) and _SUPPORT.search(seen) or \
                doubt and not _CARD_ENDS.search(seen) and (_KINDLY_CALL.search(seen) or _CALL_FAST.search(seen)) or \
                _SELLER_BILL.search(seen) and _STOP_IT.search(seen) and not _OTHER_SHOP.match(seen)
        if fake:
            return warn("Charge you didn't make",
                        "It reports a charge and wants you to call its number to stop it. The person who answers is the "
                        "scammer. Check your card or account in its own app, or call the number on your card.")

    if _CODE_TO_CANCEL.search(seen) and sent or \
            _FROM_BIG_NAME.search(seen) and _ACCOUNT_EVENT.search(seen) and doubt and number and not _CALL_ME.search(seen) or \
            _WAS_CHANGED.search(seen) and _SUPPORT_NOW.search(seen):
        return warn("Security alert with a number to call",
                    "It says somebody got into your account and tells you how to reach \"support\". These companies don't "
                    "give out a number or link that way. Open the company's own app to check.")
    if (sent or not hosts and _NO_LINK_LEFT.search(seen)) and doubt and _near(_WAS_CHANGED, _IF_NOT_YOU, seen) and \
            _GO.search(seen, doubt.start()):
        return warn("\"Wasn't you?\" with an unknown link",
                    "It reports a change you may not know about, and its link isn't a site we know to be official. Open "
                    "the company's own app to check.")

    # Police, courts, ID numbers, licences.
    if _AGAINST_YOU.search(seen) and _RANK.search(seen) and _ACT.search(seen) or \
            _ARREST.search(seen) and (_PAY_BOND.search(seen) or _TAX_OFFICE.search(seen)) and _ACT.search(seen) or \
            sent and _COURT.search(seen) and _CASE_FILE.search(seen):
        return warn("Police or court threat",
                    "It threatens you with a case or an arrest. Police, courts and tax offices don't do that by text or "
                    "take payment that way. Look up the office's number yourself and ask.", 25)
    if _ID_CUT.search(seen):
        return warn("Your ID number or licence is at risk",
                    "It says your ID number or tax file is blocked. Governments don't block those, and they don't text "
                    "you about it. Don't reply, call or give your number.", 25)
    if _LICENCE_CUT.search(seen) and _OWED.search(seen) and _LAST_WORD.search(seen) or \
            sent and not _CLINIC.search(seen) and (_HEALTH_CARD.search(seen) or _near(_LICENCE_OFFICE, _UPDATE_IT, seen)):
        return warn("Your ID number or licence is at risk",
                    "It says you will lose your licence, registration or health coverage unless you act on this message. "
                    "Check on the government's own site instead.")

    if fine and (_LICENCE_TALK.search(seen) and (sent or _PAY_NOW.search(seen)) or _SOON.search(seen) or
                 _DAILY_FEE.search(seen)):
        return warn("Ticket or court notice by text",
                    "It says you owe a toll or ticket and hurries you with penalties. Check on the city's or toll company's own "
                    "site instead, or call the number on the ticket you got.")

    # Benefits and tax money.
    if _near(_BENEFIT, _PROVE_IT, seen) and not _WORK.search(seen) and not _MY_OWN.search(seen) or \
            _near(_TAX, _ONE_WRONG, seen) and _SEND_FORM.search(seen) or \
            _TAX_BODY.search(seen) and _near(_REFUND, _SEND_BANK, seen) and not _FOR_YOU.search(seen):
        return warn("Benefit or tax money on hold",
                    "It says money from the government is waiting until you give your details. Sign in to the "
                    "government's own site to check, and don't send details from this message.")

    # Power.
    if _POWER.search(seen) and not _REPAIRS.search(seen) and _ACT.search(seen) and (
            _BILL_NOT_UPDATED.search(seen) and _POWER_CUT.search(seen) or
            _near(_POWER, _POWER_CUT, seen, 80) and _near(_POWER_CUT, _ANY_MINUTE, seen, 60) and _UNPAID.search(seen) and
            (number or sent)):
        return warn("Threat to cut your power",
                    "It says your power goes off within hours unless you call or pay. Power companies send letters and "
                    "give you weeks. Call the number on your own bill.")

    # Parcels.
    asks = _JUST_ASKS.search(seen) or _A_SHOP.match(seen)
    bad_address = _near(_BAD_ADDRESS, _A_BOX, seen, 120)
    if not asks and bad_address and _near(_BAD_ADDRESS, _FIX_IT, seen, 120) or \
            (bad_address or _POST.search(seen)) and _REPLY_Y.search(seen) or \
            money and _near(_BOX_FEE, _A_BOX, seen, 100) and _PAY_FIRST.search(seen) and not _PAY_IN_PERSON.search(seen) or \
            sent and _SENT_BACK.search(seen) and _CANNOT_LEAVE_IT.search(seen):
        return warn("Parcel that needs something from you",
                    "It says a parcel is stuck until you reply, fix your address or pay a small fee. Look up the parcel "
                    "on the courier's own site instead, with the number from the shop you ordered from.")

    if _TOLL.search(seen) and _near(_NOT_PAID, _OR_ELSE, seen):
        return warn("Toll to pay in a hurry",
                    "It says you owe a toll and hurries you to pay. Check on the toll company's own site instead.")

    # Phones and photos.
    if _near(_INFECTED, _CLEAN_IT, seen) or _near(_CLOUD_FULL, _WILL_DELETE, seen) and _PAY_MORE.search(seen) or \
            sent and _near(_FOUND_PHONE, _SEE_WHERE, seen):
        return warn("Your phone or photos are at risk",
                    "It says your phone is infected, your photos will be deleted or your lost phone was found, and wants "
                    "you to act on this message. Check in your phone's own settings instead.")

    # Accounts and cards.
    if news:
        return []
    if _near(_IS_CUT, _NOT_KEPT_UP, seen, 100) and (_DEAR.search(seen) or _OF_A_BANK.search(seen)) or \
            _DEAR.search(seen) and _HAS_BEEN_CUT.search(seen) or \
            _HOURS_LEFT.search(seen) and number or \
            _near(_VERIFY, _OR_LOSE_IT, seen, 100) and _ACCOUNT.search(seen) or \
            _near(_RISK, _VERIFY, seen) or _near(_ODD_USE, _GIVE_DETAILS, seen) or \
            _RUNS_OUT.search(seen) or _TAG.search(seen) and _CALL_THIS_NOW.search(seen) or \
            _DEAR.search(seen) and _STEM_CUT.search(seen) and _HURRY_CALL.search(seen) or \
            not number and _near(_IS_CUT, _MUST_VERIFY, seen) or \
            sent and (_UNCONFIRMED.search(seen) or _FACE.search(seen) or _FIRMWARE.search(seen) or
                      _near(_SHUT, _OPEN_UP, seen, 80)):
        return warn("Threat to cut you off",
                    "It says an account, card or service is blocked or about to be, and tells you to act on it from this "
                    "message. Don't use its link or number. Open the company's own app or call the number on your card "
                    "or bill.")
    if sent and _BANK_ALERT.search(seen):
        return warn("Well-known company, unknown link",
                    "It says it's an alert from a bank, and its link isn't one of the sites we know that bank to use. Open "
                    "the bank's own app or type its address yourself.")
    return []

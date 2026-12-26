"""Scam texts that offer something: a prize, a refund, easy work, a deal, or a
relative with a new number.

Families, charities, schools and small shops use the same words. So each check
needs the thing only the scammer asks for, never the topic alone. Read last,
when no other text check found anything, so there is one warning at most."""

from __future__ import annotations

import re

from .models import WARN, Finding
from .stories import _JOB_STORY, _MONEY_SUM, _PHONE, _PRIZE_STORY, _any, _near, at_a_start

_SUM = rf"(?:{_MONEY_SUM}|\b\d{{1,3}}(?:,\d{{2,3}}){{1,4}}\b)"

# --- Codes. People at home share codes too, so it takes a reason only a scammer gives.
_CODE_LURE = _any(r"\b(?:this|that|yours) (?:was|is) my old (?:phone )?number\b", r"\bwhen i add you\b",
                  r"\bcode\b.{0,60}\b(?:scam\w*|legit|you'?re real|real (?:person|buyer|seller))\b")
_PASS_IT_ON = _any(r"\b(?:send|tell|give|forward) (?:me|us|it to me) (?:the |that )?(?:\w+ )?code\b")
_HAND_OVER = _any(r"\b(?:return|send|reply with|give us) the code\b.{0,8}\bto (?:block|stop) (?:\w+ )?(?:users?|transfer|payment)\b",
                  r"\b(?:won|chosen)\b.{0,160}\bsend\b.{0,12}\b(?:six|6)[ -]digits? (?:code )?you\b")

# --- Prizes. A real one is picked up, or paid without a fee and without signing up.
_PRIZE = _any(r"\b(?:mobile|phone|cell|sim) (?:number|no\.?) (?:has |have |was |is |been |randomly ){0,3}(?:won|selected|picked|chosen)\b"
              r".{0,60}\b(?:lakhs?|crores?|million|award|grant)\b",
              r"\bun-?redeemed\b.{0,60}\bidentifier code\b", r"\bselected to receive\b.{0,30}\baward\b.{0,80}\bclaim code\b",
              r"\bregister now to transfer\b", r"\bdirectly in your account\W{1,3}register now\b", r"\bclaim now and withdraw\w*\b",
              r"\b(?:prize|1st price|first won|first prize)\b.{0,120}\breg\w*\.?(?: \w+)? charges?\b",
              r"\bdeposit before\b.{0,20}\bto take this prize\b", r"\bprize money\b.{0,25}\bcan be transferred to your\b",
              r"\b(?:pay|send)\b.{0,30}\b(?:fee|tax)\b.{0,12}\b(?:to (?:get|receive|claim|release)|before we (?:send|ship|pay)) "
              r"(?:your |the |you )(?:prize|winnings|money|car)\b",
              r"\bclaim your prize\b.{0,20}\bregister your details\b.{0,12}\b(?:portal|link|website|official)\b")

# --- Money that has arrived never needs you to sign up, approve it or pay.
_CAME_IN = _any(rf"\b(?:a/? ?c|account|wallet|you)\b.{{0,60}}\bcredited\b.{{0,40}}{_SUM}",
                rf"{_SUM}.{{0,40}}\bcredited\b.{{0,40}}\b(?:a/? ?c|account|wallet|you)\b", rf"\baccount has {_SUM}",
                rf"\breceived payment of {_SUM}", rf"\byour (?:\w+ )?amount\b.{{0,15}}{_SUM}.{{0,20}}\bcredited\b",
                rf"{_SUM}.{{0,6}}\bcan be (?:\w+ ){{0,2}}(?:credited|processed|transferred|converted|withdrawn|released|cashed out|paid out)\b", r"\bearnings? balance\b",
                rf"{_SUM}.{{0,25}}\bdisbursed to your\b")
_TO_GET_IT = _any(r"\b(?:register|sign ?up|download|click)\b.{0,40}\bto (?:withdraw\b|approved?\b|receive(?: your (?:amount|money|payment)\b"
                  r"|\W*(?:[.!?]|$)))", r"\bregister now\W*(?:[.!?]|$)", r"\bcomplete (?:the )?process\W*(?:[.!?]|$)", r"\bby (?:simply )?verifying your\b", r"\bpay (?:the )?(?:gst|tax)\b.{0,20}\bcharge\b",
                  # "A $300 tax deposit releases the whole balance." A real payout has any tax taken off already.
                  r"\b(?:tax|fee|deposit|charge|commission)\b[^.!?]{0,30}\b(?:releases?|unlocks?)\b[^.!?]{0,20}\b(?:balance|funds|gains?|profits?|winnings|earnings|payout|money)\b",
                  r"\bpay\b[^.!?]{0,30}\b(?:tax|fee|deposit|commission)\b[^.!?]{0,30}\bto (?:release|unlock|withdraw|cash out)\b")
_ACTIVATE = _any(r"\bactivate your (?:a/? ?c|account)\b")
_ASKED_FOR = _any(r"\b(?:refund\w*|cash ?back|prize|government\w*)\b.{0,20}\bhas requested money from you\b")

# --- Refunds. Nobody has to prove or accept a real one.
_REFUND = _any(r"\brefund (?:validation request|verification request|confirmation process)\b",
               r"\bsubmit a (?:formal )?(?:refund\W)?request for the remittance\b", r"\brefund\w*\b.{0,40}\bremaining time to claim\b")
_ACCEPT_REFUND = _any(r"\bto accept your (?:funds?|refund|money)\b")
_TROUBLE = _any(r"\b(?:outage|(?:billing|price|pricing|charge) error|error (?:charge|on|in))\b")
_REPLY_FOR_MONEY = _any(r"\breply yes\b.{0,30}\b(?:deposit|get|receive) your money\b", rf"{_SUM} free gift\b.{{0,60}}\bsurvey\b")
_MONEY_LINK = _any(r"\bsen(?:t|ds) you (?:a )?(?:payment|funds?|money) due to\b", r"\bvisit\W{1,3}https?\S{1,80} to get your money back\b")

# --- Work
_CAR = _any(rf"\b(?:pay you|(?:get|be) paid) {_SUM}.{{0,30}}\b(?:by placing|for driving|to (?:wrap|drive|put|carry))\b.{{0,60}}\byour "
            r"(?:car|truck|vehicle|van)\b",
            rf"\b(?:wrap|sticker|decal)\b.{{0,30}}\byour (?:car|truck|vehicle|van)\b.{{0,40}}\b(?:make|earn|get paid|get) {_SUM} "
            r"(?:weekly|(?:a|per|every|each) week)\b(?! off)")
# A real employer names itself and the job. These say "our company" and a wage, or only that the work is easy.
_HIRED_ALREADY = _any(r"\b(?:resume|applicati[o0]n|joining|selected)\b.{0,50}\bour company\b.{0,30}\b(?:salary|wages?|can get)\b.{0,12}\d")
_REMOTE = _any(r"\b(?:remote|online(?! (?:store|shop|class|training))|work[- ](?:from|at)[- ]home)\b")
_JOB = _any(r"\b(?:jobs?|work|r[e\u00e9]sum[e\u00e9]|roles?|positions?|hiring|recruit\w*|openings?|opportunity|assistants?)\b")
_REAL_JOB = _any(r"\binterview\b", r"\byou(?:'ve)? (?:applied|asked)\b", r"(?:\ban |/ ?)h(?:ou)?r\b", r"\d (?:a|per) year\b", r"\$ ?\d{2,3} ?k\b")
_JOB_SIGNS = (
    _any(r"\b\d{2,3}(?: ?(?:-|\u2013|to) ?\d{2,3})? ?min(?:ute)?s?\b.{0,12}\b(?:day|daily)\b",
         r"\b(?:1|one)(?: ?(?:-|\u2013|to) ?[\d.]{1,3})? hours? (?:a day|per day|daily|each day)\b", r"\b[12](?: ?(?:-|\u2013|to) ?\d)? ?h(?:ou)?rs? ?/ ?day\b"),
    _any(r"\d ?(?:/ ?|a |per |each )day\b", r"\d,?\d{3} (?:a|per) week\b", r"[$\u00a3\u20ac] ?\d{2,4} daily\b", r"\bfor (?:working )?\d{1,2} days\b[^.$]{0,20}[$\u00a3\u20ac] ?\d",
         r"\bin your (?:spare|free) time\b.{0,60}[$\u00a3\u20ac] ?\d", r"\b(?:during|after) (?:the )?training\b.{0,20}\bearn\b.{0,12}[$\u00a3\u20ac] ?\d"),
    _any(r"\b(?:supplier|merchant|product|e-?commerce) (?:orders?|listings?|data|product) (?:processing|optimi[sz]\w*|review\w*|updat\w*|entry)\b", r"\b2[2-9] ?(?:\+|years? (?:old|or older|of age|and (?:over|older)))"),
    _any(r"\br[e\u00e9]sum[e\u00e9]\b[^.!?]{0,20}\brecommended by\b"),
    _any(r"\b(?:stress[- ]free|low[- ]effort|task[- ]based|hassle[- ]free|(?:simple|easy|light) (?:remote |online |work[- ]from[- ]home )?"
         r"(?:part[- ]time )?(?:work|job|tasks?)|(?:job|role|work|position) is (?:\w+ )?(?:simple|easy|light|straightforward))\b"),
    _any(r"\b(?:optimi[sz]\w*|refresh\w*|boost\w*|updat\w+|improv\w+)\b.{0,40}\b(?:product|listings?|merchants?|sellers?|"
         r"visibility)\b"),
    _any(r"\b(?:multiple|several|various|many) (?:\w+ ){0,2}(?:platforms?|agenc\w+|recruiters?|job (?:sites?|boards?))\b"),
    # A job with no name.
    _any(r"\b(?:a|an|our|existing|any) (?:(?:remote|online|part[- ]?time|flexible|side)[ ,]{1,2}){2,3}(?:job|work|role|position|"
         r"opportunity)\b(?! (?:as|in)\b)"),
)
# A real recruiter says these too, so they only count next to one of the signs above.
_ANY_RECRUITER = (
    _any(r"\b(?:reviewed|looked at) your (?:\w+ )?background\b(?! check)", r"\byour background (?:fits|matches)\b"),
    _any(r"\b(?:to (?:know|hear)|you|like) more\b"),
)
# Job sites don't text people a job.
_JOB_SITE = _any(r"\b(?:i'?m|i am|this is|here)\b[^.!?]{0,30}\b(?:from|with|at|of) (?:indeed|linked ?in|zip ?recruiter|glassdoor)\b"
                 r".{0,30}\b(?:have|is) an? (?:job (?:opening|for you)|opening for you)\b")

# --- Strangers with money to move, and lenders who shame people
_DEAL = _any(r"\b(?:transfer|transer|donate|give) my funds?\b.{0,25}\bto you (?:on|for|in)\b", r"\bfunds? to transfer to you\b",
             r"\bi(?:'m| am) an? foreign investor\b", r"\binvest in (?:india|canada|your country)\W{1,3}i need your\b",
             r"\btransaction for you to split\b", r"\bpartner with me in\b.{0,12}\b(?:transaction|supply of)\b")
_LOAN = _any(r"\bloans?\b")
_SHAME = _any(r"\b(?:will|we'll|avoid|or we|start)\b(?: \w+)? (?:contact|call|message|tell|inform)\w* your (?:family|friends|"
              r"relatives|contacts|contact list|boss)\b", r"\byour (?:all )?contact list\b", r"police case\b", r"\bimprisonment\b")
_NOT_PAID = _any(r"\b(?:over ?due|late|unpaid|repay|due,|not (?:pay|paid)|non[- ]payment|dues)\b")

# --- Your boss, your child, a wrong number
_NO_CALLS = _any(r"\b(?:meeting|conference|seminar)\b.{0,80}\b(?:can(?:'| ?no)?t (?:talk|speak|(?:take|answer) (?:\w+ )?calls?)|"
                 r"calls (?:are )?not allowed)\b")
_FAVOUR = _any(r"\b(?:get|buy|purchase|pick up)\b.{0,20}\bgift cards for (?:me|(?:a |our |some )?clients?)\b",
               r"\bi need you to (?:get|buy|purchase|pick up)\b.{0,30}\bgift ?cards?\b",
               # A real boss says what the task is.
               r"\bneed\b.{0,20}\ba (?:quick |small |urgent )?(?:task|errand) (?:done|completed)\b"
               r"[^:]{0,30}\b(?:urgently|quickly|as soon as possible|asap|right (?:now|away))\b(?!:)")
_HI_MOM = r"^\W{0,4}(?:(?:hi|hey|hello|hiya|\d+)\W{1,3})?(?:mu+m+y?|mo+m+y?|mam|dad+y?|nan|nana|gran(?:ny|dma|dpa|d)?)\b"
# "Mom got a new number" tells somebody else about her, unless it goes on to ask for money.
_DOES = r"(?:got|gets?|ha[sd]|have|is|are|was|were|says?|said|will|needs?|wants?|changed|gave)"
_NOT_ABOUT_HER = rf"(?!'s| (?:(?:and|&|or) \w+ )?{_DOES}\b)"


def _new_phone(parent: str) -> tuple[re.Pattern, re.Pattern]:
    """(a text with a new number, one about a broken phone), to this parent."""
    return (_any(parent + r".{0,160}\b(?:(?:this is|here'?s|save|text|mes+age|using) my|(?:have|got|using|is) a) (?:new|temp\w*|different) "
                 r"(?:phone |mobile |cell )?num\w*\b(?! plate| for)"),
            _any(parent + r".{0,90}\b(?:(?:phone|fone|scre+ns?|sim)\b.{0,40}\b(?:gone|won'?t|dead|broke\w*|smashed|cracked|lost)|"
                 r"(?:dropped|broke|lost|smashed) my (?:\w+ )?phone)\b"))


_NEW_NUMBER, _BROKEN_PHONE = _new_phone(_HI_MOM + _NOT_ABOUT_HER)
_NEW_NUMBER_FOR_MONEY, _BROKEN_PHONE_FOR_MONEY = _new_phone(_HI_MOM)
_TEXT_ME_HERE = _any(r"\b(?:text|mes+age|msg|whats ?app) me (?:here|on (?:here|this))\b", r"\bsave this\b")
# Signs of a real person: a name, or plans for today. Neither excuses asking for money, and
# anyone can say "see you" next to the number you should write to.
_SAYS_WHO = _any(r"\b(?:it'?s|this is|i'?m) (?!me\b|dead\b|broken\b|urgent\b)[a-z]{2,14}(?:[,.!]|$)",
                 r"\b(?!me\b)[a-z]{2,14} here\b[,.!]", r"\blove,? [a-z]{2,14}\W*$")
_PLANS = _any(r"\bsee (?:u|you)\b", r"\bpick me up\b", r"\bhome (?:at|by)\b",
              r"\b(?:at|till|until) \d", r"\b(?:mon|tues|wednes|thurs|fri|satur|sun)day\b")
_SIGNED = re.compile(r"\b(?:[Oo]n [A-Z][a-z]+'?s phone\b|[Yy]our [A-Z][a-z]+\W*$)|[.!?,] ?(?!Thanks|Hello|Bonjour|Merci)[A-Z][a-z]{1,14}\W{0,3}(?:x+\W*)?$|\b(?:me|(?:grand)?(?:son|daughter)) [A-Z][a-z]+")
_SEND_MONEY = _any(rf"\b(?:send|transfer|lend|need|pay)\b.{{0,25}}(?:{_SUM}|\bmoney\b)")
# "I'm in jail" with a price on it. News about somebody else's arrest asks you for nothing.
_ARRESTED = _any(r"\b(?:i'?m|i am|i was|i got|i'?ve been|your (?:(?:grand)?(?:son|daughter)|nephew|niece|brother|sister|husband|wife) (?:is|was|has been|got))\b"
                 r".{0,60}\b(?:(?:in|to) (?:police )?(?:jail|custody(?! (?:court|hearing|battle|of))|prison)|arrested|locked up|detained|"
                 r"held by (?:the )?police)\b",
                 # Somebody who speaks for them: "I'm writing for your nephew. He is in custody."
                 r"\b(?:for|about|on behalf of|represent(?:s|ing)?|regarding) your (?:grand(?:son|daughter|child|kid)|son|daughter|child|nephew|niece|brother|sister|husband|wife|cousin)\b"
                 r".{0,80}\b(?:(?:in|to) (?:police )?(?:jail|custody(?! (?:court|hearing|battle|of))|prison)|arrested|locked up|detained|held by (?:the )?police)\b",
                 r"\b(?:police|cops|they|jail)\b.{0,20}\b(?:(?:wo ?n'?t|will not|refuse to) (?:release|let) me|(?:are |r |is )?(?:holding|keeping) me)\b")
_AT_THE_STATION = _any(r"\b(?:i'?m|i am|your (?:(?:grand)?(?:son|daughter)|nephew|niece|brother|sister|husband|wife) is)\b.{0,30}\bpolice station\b")
_TO_GET_OUT = _any(rf"\b(?:needs?|send|wire|e-?transfer|pay)\b.{{0,25}}(?:{_SUM}|\b\d{{1,3}}k\b|\b\d{{3,6}}\b)", rf"\bbail\b.{{0,20}}{_SUM}", rf"\b(?:post|pay|for)\b.{{0,15}}{_SUM}.{{0,10}}\bbond\b",
                   r"\b(?:money for|post) bail\b", r"\bbail (?:money|is)\b",
                   r"\b(?:post|pay|posting|paying) (?:a |the |his |her |their )?(?:cash |bail )?bond\b")
_BAIL = _any(r"\b(?:bail|gift cards?|(?:cash|bail|surety) bonds?)\b")
_IN_SECRET = _any(r"\b(?:lawyer|attorney)\b", r"\b(?:do ?n'?t tell|tell (?:nobody|no one)|between us)\b")
_FOR_FUN = _any(r"\b(?:fundrais\w*|raise|monopoly|escape room|(?:video|board) ?game)\b")
_WRONG_NUMBER = _any(r"\bwrong (?:number|area code)\b.{0,250}\b(?:you(?:'re| are| seem| sound)|for being) (?:\w+ )?(?:kind|friendly|nice|polite)\b.{0,60}"
                     r"\b(?:where are you from|nice to meet you, i|(?:do you|r u|are you) (?:use|have|on) (?:whats ?app|telegram|signal|wechat|line)|(?:add|text|message) me)\b", r"\bwrong number\b.{0,250}\byour kind name\b")
_WRONG = _any(r"\bwrong (?:number|person|contact)\b")
# "I'm Lily, find me on WhatsApp +1 646 ..." With no address in it, it's a friend with two phones.
_MY_CHAT = _any(r"\b(?:telegram|whats ?app|wechat|snapchat|instagram|line (?:app|id)|signal app)\b\W{0,3}(?:(?:is|at|on|id|user ?name|number|under|mine|it'?s)\W{1,3}){0,3}(?:@?(?=\w*[\d_])\w{5,}|@\w{4,}|\+?\(?\d[\d ()-]{8,})")
# "I'm Rina, the one putting together the ski group." Not "I'm in charge of a wine club, nice to meet you".
_RUNS = r"(?:putting together|organi[sz]ing|running|coordinating|in charge of|setting up)"
_ORGANISES = _any(rf"\b(?:the (?:one|person|mom|mum|dad|parent|coach)|who(?:'s| is)|i'?m|i am) {_RUNS} (?:the|our)\b[^.!?]{{0,25}}\b(?:group|team|club|class|party|choir|league|event|fundraiser|committee|trip|chat|car ?pool|sale)\b")
# He wants the people of that group to write, not whoever reads this.
_WHO_JOINS = _any(r"\bif you(?:r| are|'re| were| want| wanted| meant| still| need|'d like)\b", r"\bour (?:whats ?app|group|chat|signal|telegram)\b(?! (?:is|:)? ?@)", r"\b(?:the|our) (?:\w+ )?(?:group|team|club|class)(?:'s)? (?:chat|whats ?app)\b")
_SAYS_HELLO = _any(r"\b(?:i'?m|i am|my name is|call me)\s+(?!(?:not|so|sorry|the|a|an|at|in|on|your|just|still|looking|texting|here|with|from|leo'?s)\b)[a-z]{2,14}\b", r"\byou (?:seem|sound|look)\b", r"\b(?:make|be|new) friends?\b", r"\b(?:fate|destiny|get to know|chat with you|nice to meet)\b")


def _close(first: re.Pattern, second: re.Pattern, text: str, reach: int = 170) -> bool:
    """_near, but quick when one half isn't there at all."""
    return bool(second.search(text)) and _near(first, second, text, reach)


# "I am HR from Amazon, $300 a day, one hour, add me on WhatsApp." No company hires in a chat.
_FROM_HR = _any(r"\b(?:hr|human resources|hiring manager|recruiter|recruitment)\b(?: \w+){0,2} (?:from|at|with|of|for)\b", r"\bpart[- ]?time (?:workers?|staff|assistants?|helpers?|employees?)\b",
                r"\bonline (?:workers?|staff|assistants?|helpers?)\b")
_PAID_BY_THE_DAY = _any(rf"{_SUM}.{{0,20}}\b(?:(?:a|per|each|every) day|daily)\b", rf"{_SUM} ?/ ?day\b")
_IN_A_CHAT = _any(r"\b(?:whats ?app|telegram|wechat)\b")
_LITTLE_WORK = _any(r"\b(?:[12]|one|two|an)(?: ?(?:-|\u2013|to) ?[23])? hours?\b", r"\b\d{1,2}(?: ?(?:-|\u2013|to) ?\d{1,2})? ?min(?:ute)?s?\b", r"\b(?:no experience|easy|simple|from (?:home|(?:your )?phone)|online)\b")


# "I got your number from the recruitment database. May the person in charge send you the job on WhatsApp?"
_GOT_YOUR_NUMBER = _any(r"\b(?:obtained|got|found|received|given|have) your (?:\w+ )?(?:contact|number|details|profile|resume)\b[^.!?]{0,40}\b(?:recruit\w*|database|indeed|linked ?in|platforms?|agency|job (?:board|site)s?)\b")
_THEY_WILL_WRITE = _any(r"\b(?:person in charge|supervisor|manager|colleague|team leader|hr)\b[^.!?]{0,60}\b(?:send|contact|message|add|reach|share)\b.{0,90}\b(?:whats ?app|telegram)\b")


def _easy_job(text: str, sent: bool) -> bool:
    if _FROM_HR.search(text) and _PAID_BY_THE_DAY.search(text) and _IN_A_CHAT.search(text) and _LITTLE_WORK.search(text):
        return True
    if _REAL_JOB.search(text):
        return False
    if _HIRED_ALREADY.search(text) or _JOB_SITE.search(text) or _GOT_YOUR_NUMBER.search(text) and _THEY_WILL_WRITE.search(text):
        return True
    if not (_REMOTE.search(text) and _JOB.search(text)):
        return False
    signs = sum(bool(sign.search(text)) for sign in _JOB_SIGNS)
    return signs >= 2 or signs == 1 and any(sign.search(text) for sign in _ANY_RECRUITER)


def _new_number(text: str, sent: bool) -> bool:
    for_money = bool(_SEND_MONEY.search(text))
    number, broken = (_NEW_NUMBER_FOR_MONEY, _BROKEN_PHONE_FOR_MONEY) if for_money else (_NEW_NUMBER, _BROKEN_PHONE)
    if not (at_a_start(number, text) or _TEXT_ME_HERE.search(text) and at_a_start(broken, text)):
        return False
    return for_money or not (
        _SAYS_WHO.search(text) or _SIGNED.search(text) or _PLANS.search(text) and not _PHONE.search(text))


# What it is, how to say it, how sure we are, and how to tell.
_OFFERS = (
    ("Asks for a code sent to you",
     "It asks you to pass on a code. That code can let them into your account. Never share one, even with a friend: their "
     "account may have been taken over.", 25,
     lambda text, sent: bool(_HAND_OVER.search(text)) or _close(_CODE_LURE, _PASS_IT_ON, text)),
    (_PRIZE_STORY,
     "It says you won, and wants a fee, your details or a sign-up before you get it. A real prize costs nothing. Don't pay "
     "or fill anything in.", 20,
     lambda text, sent: bool(_PRIZE.search(text))),
    ("Money waiting for you",
     "It says money is waiting and you must do something to get it. Real payments arrive by themselves. Check your balance "
     "in your bank's own app.", 20,
     lambda text, sent: bool(_ASKED_FOR.search(text)) or _close(_CAME_IN, _TO_GET_IT, text, 100) or
     sent and _close(_CAME_IN, _ACTIVATE, text, 100)),
    ("Refund you have to confirm",
     "It wants you to confirm or accept a refund from this message. Real refunds go back to your card by themselves. "
     "Ask the company on a number you already have.", 20, 
     lambda text, sent: bool(_REFUND.search(text) or sent and _ACCEPT_REFUND.search(text))),
    ("Sorry for the trouble, here is money",
     "It offers you money for a mistake or an outage. Real companies take it off your bill. Check in the company's own "
     "app.", 20,
     lambda text, sent: _close(_TROUBLE, _REPLY_FOR_MONEY, text) or sent and _close(_TROUBLE, _MONEY_LINK, text)),
    ("Paid to put a sticker on your car",
     "It offers weekly pay for an advert on your car. They send a fake cheque and ask you to pass some of the money on. "
     "The bank takes the cheque back later.", 25, lambda text, sent: bool(_CAR.search(text))),
    (_JOB_STORY,
     "It offers you easy work you didn't ask for and wants you to answer. Look the company up yourself, and never pay or "
     "give ID to get a job.", 20, _easy_job),
    ("Business deal from a stranger",
     "It offers you a private deal or a share of someone's money. The next step is a fee.", 20,
     lambda text, sent: bool(_DEAL.search(text))),
    ("Loan that threatens you or your family",
     "It threatens to call your family, your boss or the police about a loan. Real lenders don't do that. Don't pay from "
     "this message.", 25, lambda text, sent: _close(_LOAN, _SHAME, text) and _close(_LOAN, _NOT_PAID, text)),
    ("Says it is your boss",
     "It sounds like a boss who is too busy to talk and needs a favour. The next text asks for gift cards or a transfer. "
     "Call your boss on a number you already have.", 20, lambda text, sent: _close(_NO_CALLS, _FAVOUR, text)),
    ("Family member with a new number",
     "It may be your child, but scammers send these same words to strangers and ask for money next. Call the old number "
     "before you answer or send anything.", 20, _new_number),
    ("Someone in trouble who needs money",
     "It says somebody close to you is under arrest and needs money now. Scammers use this on grandparents. Don't "
     "answer. Call that person on the number you already have.", 25,
     lambda text, sent: not _FOR_FUN.search(text) and (
         _close(_ARRESTED, _TO_GET_OUT, text) and bool(_BAIL.search(text) or _IN_SECRET.search(text)) or
         _close(_AT_THE_STATION, _TO_GET_OUT, text) and bool(_BAIL.search(text)))),
    ("Stranger who keeps chatting",
     "It starts as a wrong number and then wants to get to know you. Scammers begin this way and talk about money weeks "
     "later. You don't have to answer.", 20, lambda text, sent: bool(_WRONG_NUMBER.search(text) or _WRONG.search(text) and _MY_CHAT.search(text) and _SAYS_HELLO.search(text) and not (_ORGANISES.search(text) and _WHO_JOINS.search(text)))),
)


# The ones that need no link: they ask you to answer, call or pay.
_NEEDS_NO_LINK = ("Asks for a code sent to you", "Says it is your boss", "Family member with a new number",
                  "Someone in trouble who needs money", "Stranger who keeps chatting")


def offer_findings(text: str, sent: bool, hosts: list[str], official: bool = False) -> list[Finding]:
    """At most one warning. `sent` says the text sends you to a link we can't
    vouch for (see stories.as_told). `hosts` keeps the call the same as the other text checks.
    `official` says it only links to official sites, and those excuse most stories."""
    for title, detail, weight, told in _OFFERS:
        if (not official or title in _NEEDS_NO_LINK) and told(text, sent):
            return [Finding(WARN, title, detail, weight=weight, category="content")]
    return []

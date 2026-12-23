"""Scam texts that offer something: a prize, a refund, easy work, a loan, a deal,
or a stranger who wants to get to know you.

Read last, when no other text check found anything, so there is one warning at
most."""

from __future__ import annotations

import re

from .models import WARN, Finding
from .stories import (
    _CONTACT, _DIGIT_LETTER, _JOB_STORY, _MONEY_SUM, _NOT_ME, _PRIZE_STORY,
    _YOU_APPLIED, _any, _near, _on,
)

_SUM = rf"(?:{_MONEY_SUM}|\b\d{{1,3}}(?:,\d{{2,3}}){{1,4}}\b)"
_SUMS = _any(_SUM)
_EMAIL = r"[\w.+-]{1,40}@[\w-]{1,40}\.\w"
# To write to a person: an email address, a chat app, or "for more details".
_WRITE = _any(_EMAIL, r"\b(?:whats ?app|telegram|wa\.me|t\.me)\b",
              r"\b(?:contact|e-?mail|mail|write|reply|respond)\b.{0,40}\b(?:details|info\w*|via|urgently|immediately|asap|"
              r"right now)\b", r"\b(?:contact|e-?mail|reach) me\b.{0,20}(?:\bat\b|:)",
              r"\bdetails\b.{0,20}\b(?:contact|e-?mail) me\b",
              r"\bon this (?:e-?mail|mail)\b", r"\bme an? e-?mail\b|\bme e-?mail\b")

# --- Money that is waiting for you
_CAME_IN = _any(rf"\b(?:a/? ?c|account|wallet|you)\b.{{0,60}}\bcredited\b.{{0,40}}{_SUM}",
                rf"{_SUM}.{{0,40}}\bcredited\b.{{0,40}}\b(?:a/? ?c|account|wallet|you)\b",
                rf"\b(?:received|receive|incoming) (?:a )?(?:payment|transfer|deposit) of {_SUM}",
                rf"\byour (?:\w+ )?(?:amount|loan amount|cash ?back)\b.{{0,15}}{_SUM}.{{0,20}}\bcredited\b",
                rf"{_SUM}.{{0,25}}\b(?:disbursed|sent|paid)\b.{{0,15}}\b(?:in)?to your (?:bank )?(?:a/? ?c|account)\b",
                rf"\baccount has {_SUM}", rf"{_SUM}.{{0,6}}\bcan be (?:\w+ ){{0,2}}(?:credited|processed|transferred)\b",
                r"\bmoney (?:has been |was |is )?sent to your account\b", r"\bearnings? balance\b")
# A payment that has arrived needs none of this. The second list only counts next to a link.
_TO_GET_IT = _any(r"\b(?:register|sign ?up|download|verify\w*)\b.{0,40}\b(?:receive|withdraw|get|claim|your|pan|now)\b",
                  r"\bcomplete (?:the )?process\b", r"\bto withdraw\b",
                  r"\b(?:to|and) (?:receive|claim|release|accept) (?:it|your|the)\b",
                  r"\b(?:must|needs? to|has to) be verified\b", r"\benter your details\b",
                  r"\bactivate your (?:a/? ?c|account)\b",
                  r"\bget (?:more )?details\b", r"\bpay (?:the )?(?:gst|tax|fee|charge)\b",
                  r"\bto approved?\b.{0,20}\btrans\w+")
_TAP_IT = _any(r"\b(?:click|tap)\b.{0,60}\b(?:to (?:complete|approve|link|accept|get)|(?:check|see) your amount)\b",
               r"\b(?:for details )?check now\b", r"\bapproved\b.{0,12}\bclick\b")
_FUND = (r"(?:(?:relief|grants?|compensation|stimulus|survival|entitlement|unpaid|unclaimed|hardship|"
         r"recovery|assistance|solidarity)(?: \w+){0,2}? (?:funds?|payments?|money|grant)|grant of|cash entitlement|"
         r"benefit funds?)")
_FUND_FOR_YOU = _any(rf"\b(?:allocated|awarded|granted|released?|receive|beneficiar\w+|entitled|selected|"
                     rf"re-?ceived)\b.{{0,70}}"
                     rf"\b{_FUND}\b", rf"\b{_FUND}\b.{{0,50}}\b(?:approved|processed|allocated|released?|beneficiar\w+)\b",
                     rf"{_SUM}.{{0,25}}\ballocated to you\b", rf"\bbenefi\w+\b.{{0,60}}(?:{_SUM}|\bcash\b)",
                     rf"\b(?:you(?:'re| are) owed|settlement)\b.{{0,30}}{_SUM}", rf"\b{_FUND}\b.{{0,40}}\bon hold\b",
                     r"\b(?:transfer|payment) approved\b", r"\btransfer from (?:the )?(?:government|cra|irs)\b")
_FUND_ASK = _any(_EMAIL, r"\b(?:call|text|contact|(?:e-?)?mail(?: to)?|write to) (?:m(?:r|rs|s)\b|the (?:officer|manager|"
                 r"agent)\b)",
                 r"\bconfirm (?:you|that|receipt|to)\b", r"\breply (?:to|with)\b",
                 r"\b(?:number|phone) (?:has been |was |is )?(?:randomly |automatically )?selected\b",
                 r"\bsend (?:us )?your (?:full )?name\b",
                 r"\b(?:submit|reply with|enter|provide|confirm) (?:your )?bank(?:ing)? (?:info\w*|name|details|account)\b")
_ASKED_FOR = _any(r"\b(?:refund\w*|cash ?back|prize|rewards?|government\w*|bonus)\b.{0,20}\bhas requested (?:money|"
                  rf"{_SUM})")

# --- Refunds and money for some trouble
_REFUND = _any(rf"\b(?:refund|repayment|reimbursement)\b.{{0,20}}\bof {_SUM}", rf"{_SUM}.{{0,12}}\b(?:refund|rebate)\b",
               r"\brefund (?:validation|confirmation|verification)\b",
               r"\b(?:overdue|unclaimed|approved) (?:\w+ )?(?:refund|benefits?)\b")
_REFUND_ASK = _any(r"\brequest (?:your |the )?(?:refund|repayment)\b",
                   r"\b(?:requires?|required|requested|must|need to|necessary)\b.{0,50}\b(?:validat\w+|verif\w+|submit|"
                   r"formal)\b",
                   r"\b(?:complete|finish) (?:the |our )?(?:required )?(?:\w+ )?verification\b",
                   r"\bsubmit a (?:formal )?(?:refund )?request\b", r"\b(?:text|call|contact) m(?:r|rs|s)\b")
_ANY_REFUND = _any(r"\brefund(?:ing|s|ed)?\b", r"\bsent you a (?:return|payment|rebate)\b", r"\brebate\b")
_ACCEPT_IT = _any(r"\bto accept your (?:funds?|refund|money)\b", r"\btime (?:left |remaining )?to claim\b",
                  r"\bprovide (?:us )?(?:your )?(?:\w+ )?(?:payment|bank(?:ing)?|collection|deposit) (?:info\w*|details)\b",
                  r"\b(?:text|reply|press)\W{1,3}(?:1|y|yes|ok)\b.{0,20}\b(?:view|see|get|receive|accept|claim|details)\b")
_DEPOSIT_IT = _any(rf"\b(?:return|refund|transfer|payment) of {_SUM}.{{0,20}}\bready to be deposited\b",
                   r"\bdeposit your money\b.{0,20}\d")
_TROUBLE = _any(r"\b(?:outage|disrupt\w+|(?:billing|price|pricing|system|charge) error|error (?:charge|on|in)|"
                r"network (?:was|is) down|"
                r"inconvenience|overcharged)\b")
_MAKE_GOOD = _any(r"\bcompensat(?:ing|ed?)\b", r"\bindemnity\b", rf"{_SUM}.{{0,6}}\bfree (?:gift|item)\b",
                  r"\bfree (?:gift|item)\b", r"\bsen(?:t|ds?|ding) (?:you|a|your)\b.{0,15}\b(?:payment|funds?|money)\b",
                  r"\b(?:get|deposit|receive|claim) your (?:money|funds?|payment)\b")
_TAKE_IT = _any(r"\bsurvey\b", r"\breply yes\b", r"\binterac\b", r"\bdeposit your\b")

# --- Prizes
_WON = r"(?:w[o0]n|winner|awarded|rewarded)"
_NUMBER_WON = _any(rf"\b(?:mobile|phone|cell|sim|whats ?app) (?:number|no\.?) (?:has |have |was |is |been |randomly )"
                   rf"{{0,3}}(?:{_WON}|selected|picked|chosen)\b.{{0,60}}(?:{_SUM}|\b(?:car|lakhs?|crores?|million|prize|"
                   rf"award|grant)\b)",
                   r"\bnumbers? ending\b.{0,20}\b(?:selected|chosen|picked)\b.{0,40}\b(?:award|prize|voucher|gift)\b")
_YOU_WON = _any(rf"\byou(?:'ve|'re| have| has| are| were|r)?(?: \w+){{0,3}}? (?:{_WON}|runner[- ]up|wn)\b",
                r"\bcongrat\w+\b.{0,80}\b(?:first|1st|lucky|selected|w[o0]n|winner|draw)\b",
                rf"\b{_WON} you\b", r"\bcongrat\w+\b.{0,160}\b(?:lucky|draw|winner)\b", r"\bprize (?:money|amount)\b",
                r"\bto take (?:this|your) prize\b", r"\bselected to win\b")
_BIG_PRIZE = _any(_SUM, r"\b(?:brand[- ]new|new|free) (?:\w+ ){0,2}(?:car|suv|truck|iphone|vehicle)\b",
                  r"\b(?:lakhs?|crores?|million)\b", r"\bcar\b")
_PAY_FIRST = _any(r"\b(?:regi\w{2,9}tion|regition|processing|service|delivery|clearance|transfer|tds|gst|tr)(?: \w+)? "
                  r"(?:charges?|fees?|payment)\b", r"\breg\.? charge\b", r"\b(?:have to|must|need to) (?:deposit|pay)\b",
                  r"\bdeposit before\b")
_PRIZE_ASK = _any(r"\b(?:register (?:now|here|to)|(?:to|for) (?:your )?claims?|claim (?:it|now|code|your)|transfer (?:it|"
                  r"your))\b",
                  r"\b(?:in(?:to)?|to) your (?:bank )?(?:a/? ?c|account)\b",
                  r"\bsend (?:us )?your (?:account|name|details|id)\b",
                  r"\b(?:help ?(?:cent(?:er|re)|line)|customer care)\b")
# A race, a team or a raffle you paid for.
_REAL_EVENT = _any(r"\b(?:spot|place in|entry|race|run|marathon|teams?|camp|tournament|auction|raffle|tickets?|scholarship|"
                   r"class|league|season)\b")
_PLACED = _any(r"\b(?:finished|came|placed) (?:in )?(?:1st|2nd|3rd|first|second|third)\b.{0,80}\b(?:what you(?:'ve)? won|"
               r"(?:collect|claim) (?:your|the) (?:winnings?|prize|gift|reward))\b",
               r"\b(?:finished|came|placed)\b.{0,80}\bcollect your winnings\b",
               r"\blucky day\b.{0,60}\b(?:find out why|prize|winner)\b")
_CLAIM_PRIZE = _any(r"\bclaim your (?:\w+ )?(?:prize|reward|winnings?|tickets?|gift)\b")
_YOUR_DETAILS = _any(r"\b(?:register|enter|confirm|submit|fill in|leave) your (?:\w+ )?(?:details|info\w*)\b")
_CLAIM_CODE = _any(r"\b(?:award|prize|un-?redeemed|unclaimed|winner)\b.{0,120}\b(?:claim|identifier|winner|winning) "
                   r"(?:code|number|no)\b")
_CALL = _any(r"\b(?:call|text|contact|phone|quot\w+)\b")
_SURVEY = _any(r"\b(?:survey|poll|questionnaire|feedback)\b")
# A shop may give a small free gift too, so that one needs an unknown link.
_SURVEY_FREEBIE = _any(r"\b(?:no[- ]cost|complimentary) (?:product|item)\b", r"\bfreebies?\b")
_SURVEY_GIFT = _any(r"\bfree (?:product|item|gift)\b",
                    rf"\b(?:get|enjoy|getting|receive) (?:a )?(?:free )?{_SUM} (?:gift|reward)\b(?! ?card)")
_MAYBE_WIN = _any(r"\b(?:chance|enter(?:ed)?|draw|next (?:visit|order|purchase)|with (?:any|your) (?:order|purchase))\b")
_GOT_MINE = _any(rf"\bi(?:'ve)? (?:just |have |also )?(?:got|received|claimed) (?:a |my |"
                 rf"an )?(?:free )?{_SUM}.{{0,12}}\b(?:gift ?card|"
                 r"voucher)\b.{0,60}\bget yours\b", r"\bget yours (?:before|now|here|while)\b.{0,60}\bgift ?card\b")

# --- Work
_EASY_WORK = _any(r"\b(?:remote|work(?:ing)?[ -](?:from|at)[ -]home|home[- ]based|online|from your (?:phone|home)|from home|"
                  r"mobile phone|"
                  r"personal assist\w+|flexible|part[- ]?time)\b")
_WORK = _any(r"\b(?:jobs?|work|roles?|position|recruit\w*|hiring|assistan\w+|promoter|opportunity|employment|people|workers|"
             r"openings?|vacanc\w+)\b")
_TOO_EASY = _any(r"\bno (?:prior )?experience (?:is )?(?:needed|required|necessary)\b",
                 r"\b(?:got|found|received) your (?:number|contact|details)\b.{0,30}\b(?:agenc\w+|recruit\w+|indeed|"
                 r"linked ?in)\b",
                 r"\b(?:\d{2,3}(?: ?(?:-|to) ?\d{2,3})? min(?:ute)?s?|1 ?(?:-|to) ?[23] hours?) (?:a|per|each|every) day\b",
                 rf"\bpay\b.{{0,15}}{_SUM}.{{0,20}}\b(?:weekly|daily|a week|per week|a day)\b",
                 r"\b(?:salary|earn|income)\b.{0,20}\d.{0,20}\b(?:weekly|daily|a week|per week|a day|per day)\b",
                 r"\bdaily (?:pay|salary|wage)\b", rf"\bpersonal assist\w+\b.{{0,80}}\bpay\b.{{0,15}}{_SUM}",
                 r"\bhiring a team\b")
# Naming a job site proves nothing. A real recruiter there has one job, at one place.
_JOB_SITE = _any(r"\b(?:indeed|linked ?in|glassdoor|zip ?recruiter)\b")
_ANY_HOURS = _any(r"\bflexible\b", r"\bpart[- ]?time\b", r"\byour (?:own|free) (?:hours|time|schedule)\b",
                  r"\bwork (?:is )?online\b|\bonline work\b")
_FROM_HOME = _any(r"\b(?:remote|from home|home[- ]based|online|from your phone|own hours)\b")
_DAY_SUM = _any(rf"{_SUM}.{{0,12}}\b(?:weekly|daily|(?:a|per) (?:day|week))\b")
_ANSWER_ME = _any(r"\b(?:would you like|do you want|are you open|do you have time|are you (?:free|available))\b",
                  r"\breply\b", r"\bwh?ats ?app\b", r"\btelegram\b", r"\bif (?:you(?:'re| are) )?interested\b",
                  r"\b(?:tell|share|send) you more\b", r"\btext (?:me|back|us)\b", r"\b(?:for|more) (?:info\w*|details)\b")
_RESUME_PAY = _any(r"\b(?:resume|cv|profile|joining|applicati[o0]n)\b.{0,60}\b(?:reviewed|passed|approved|noticed|selected|"
                   r"recommended)\b.{0,60}\b(?:salary|wages?|can get|pay is)\b.{0,15}\d",
                   r"\b(?:reviewed|passed|approved|selected) your (?:resume|cv|profile)\b.{0,40}\b(?:salary|wages?|"
                   r"pay is)\b.{0,12}\d",
                   r"\bselected\b.{0,20}\bjoin our company\b.{0,30}\b(?:salary|wages?|pay)\b.{0,12}\d")
# What fake recruiters say together. A real one may say any single one of these.
_JOB_SIGNS = (
    # An hour of work a day.
    _any(r"\b\d{2,3}(?: ?(?:-|\u2013|to) ?\d{2,3})? ?min(?:ute)?s?\b.{0,12}\b(?:day|daily)\b",
         r"\b(?:1|one)(?: ?(?:-|\u2013|to) ?[\d.]{1,3})? hours? (?:a day|per day|daily|each day)\b"),
    _any(r"\d ?(?:/ ?|a |per |each )day\b", r"\b(?:daily|per day)\b.{0,20}[$\u00a3\u20ac] ?\d",
    r"\bpaid (?:daily|the same day)\b",
         r"\d,?\d{3} (?:a|per) week\b", r"\b\d{3,5} (?:an|per) hour\b"),
    _any(r"\b(?:stress[- ]free|low[- ]effort|task[- ]based|hassle[- ]free|easily earn|(?:very|incredibly|exceptionally|"
    r"extremely|"
         r"super|really) (?:simple|easy|light|straightforward)|(?:simple|easy|light) (?:remote |online |home )?(?:work|job|"
         r"tasks?)|"
         r"(?:job|role|work|position) is (?:\w+ )?(?:simple|easy|light))\b"),
    _any(r"\b(?:optimi[sz]\w*|refresh\w*|boost\w*|updat\w+|increas\w+|improv\w+|support\w*|test\w*|"
    r"promot\w+)\b.{0,40}\b(?:product|app|"
         r"apps|listings?|merchants?|sellers?|downloads?|online presence)\b"),
    _any(r"\b(?:multiple|several|various|many) (?:\w+ ){0,2}(?:platforms?|agenc\w+|recruiters?|job sites?)\b",
         r"\b(?:obtained|got) your (?:phone )?number\b",
         r"\b(?:reviewed|looked at|gone through|seen) your (?:\w+ )?background\b"),
    _any(r"\b(?:must be|at least|over|aged?|you(?:'re| are)|older than|if) (?:at least )?2\d\b(?! ?%)",
    r"\b2\d ?(?:\+|(?:years? )?(?:or|and) "
         r"(?:older|above))"),
)
_PAID_JOB = _any(r"\b(?:jobs?|roles?|positions?|hiring|recruit\w*|openings?|opportunity|earn|salary|pay|"
                 r"work[ -]from[ -]home|remote work)\b")
_JOB_BOARD = (r"(?:indeed|linked ?in|zip ?recruiter|glassdoor|monster|job ?bank|workopolis|jobillico|snagajob)")
_FROM_BOARD = _any(rf"\b(?:i'?m|i am|this is|name is|here)\b[^.!?]{{0,40}}\b(?:from|with|at|of) {_JOB_BOARD}\b")
_BIG_RECRUITER = _any(r"\b(?:recruit(?:ment|ing|er)|hiring|hr|human resources)\b(?: \w+){0,4} \b(?:at|for|from|of|team|"
                      r"department)\b",
                      r"\bhr\b")
_REMOTE = _any(r"\b(?:remote|online|from[ -]home)\b")
_VAGUE_JOB = _any(r"\b(?:part[- ]?time|flexible)\b(?:[ ,/]\w+){0,1} (?:remote|online|work[- ]from[- ]home|"
                  r"home[- ]based) (?:job|work|role|position|opportunity)\b",
                  r"\b(?:remote|online)\b(?:[ ,/]\w+){0,1} (?:part[- ]?time|flexible) (?:job|work|role|position|"
                  r"opportunity)\b",
                  r"\b(?:flexible|side) (?:online |remote |side )?(?:job|work|role|position)\b")
_YOUR_RESUME = _any(r"\byour (?:cv|resume|profile|background)\b")
_KNOW_MORE = _any(r"\b(?:would you be|are you) open to\b", r"\bwould you like (?:to (?:know|hear|learn)|more)\b",
                  r"\blike to know more\b", r"\b(?:can|may|shall|could) i "
                  r"(?:tell|send|share|give)\b", r"\b(?:are you|if) interested\b")
_REAL_TALK = _any(r"\binterview\b", r"\bappl(?:ied|ying|ication)\b", r"\byou asked\b")
_REAL_PAY = _any(r"(?:\b(?:an|per) hour\b|/ ?h(?:ou)?r\b|\b(?:a|per) year\b|\bannual\w*)")
_JOB_FOR_YOU = _any(r"\bpart[- ]?time job (?:offer )?for you\b.{0,120}(?:" + _EMAIL + r"|\bwhats ?app\b|\btelegram\b)")
_LIKE_IT = _any(r"\b(?:like|follow|subscribe|rate|review|likes)\b.{0,40}\b(?:videos?|channels?|bloggers?|hotels?|posts?|"
                r"tik ?tok|"
                r"youtube|instagram|products?|works)\b")
_EACH_PAYS = _any(rf"\b(?:earn|get paid|paid|make|get)\b.{{0,15}}{_SUM}.{{0,25}}\b(?:for|per|each|every)\b",
                  r"\b(?:earn|get paid)\b.{0,12}\d")
_TASK = _any(r"\btasks?\b")
_TASK_PAYS = _any(r"\b(?:top ?-?up|recharge|deposit)\b.{0,30}\d.{0,40}\b(?:earn|withdraw|commission)\b",
                  rf"\bget {_SUM}.{{0,25}}\b(?:finish\w*|complet\w+|each task)\b")
_CAR = _any(r"\b(?:sticker|decal|wrap|advert)\b.{0,50}\b(?:car|truck|vehicle|van|bike)\b",
            r"\b(?:car|truck|vehicle|van)\b.{0,30}\b(?:sticker|decal|wrap)\b", r"\bwrap your (?:car|truck|vehicle|van)\b")
_PAYS_YOU = _any(rf"\b(?:pay you|get paid|you(?:'ll| will)? (?:be )?(?:get|getting|paid|earn|receive)|earn|"
                 rf"make)\b.{{0,25}}{_SUM}")
_SUPPLIES = _any(r"\b(?:(?:work|office|training|home office|working) (?:supplies|equipment|materials|tools)|"
                 r"home office|equipment for (?:the|your) (?:job|work))\b")
_SHOPPER = _any(r"\b(?:mystery|secret) shopp(?:ers?|ing)\b")
_SHOPPER_PAY = _any(rf"\b(?:earn|pay|paid|get)\b.{{0,15}}{_SUM}")
_PAY_FOR_WORK = _any(rf"\bpayment (?:of|worth) {_SUM}.{{0,160}}\b(?:confirmation|screenshot|proof|receipt)\b",
                     r"\b(?:check|cheque)\b.{0,60}\bdeposit\b.{0,80}\b(?:vendor|seller)\b",
                     r"\bdeposit (?:it|the (?:check|cheque))\b.{0,80}\bvendor\b")
_YOUR_PHOTO = _any(r"\b(?:use|paint|draw|sketch)\b.{0,40}\b(?:your|of you)\b.{0,12}\b(?:pictures?|photos?|pics?|images?|"
                   r"selfies?)\b",
                   r"\b(?:mural|painting|portrait|drawing) of (?:you|your)\b")
_FOUND_YOU = _any(r"\binstagram\b", r"\bmuse\b", r"\bi(?:'m| am) an? (?:\w+ )?artist\b",
                  r"\b(?:came across|found|love|like|saw|seen)\b.{0,12}\byour (?:\w+ )?(?:page|profile|pictures?|"
                  r"photos?|pics?)\b")
_PAID_YOU = _any(r"\b(?:get paid|be paid|pay you|compensat\w+|mobile deposit)\b")

# --- Deals and strangers with money
_DEAL = _any(r"\b(?:need|want|seek(?:ing)?|require) your (?:\W?\w+ ?\W? ?){0,3}?(?:partnership|assistance|help|service|"
             r"advice)\b",
             r"\bpartner with me\b", r"\bi have (?:\w+ ){0,3}?(?:transaction|funds?|proposal) (?:for|to)\b",
             r"\b(?:transfer|transer|donate|give|entrust)\b.{0,12}\bfunds?\b.{0,25}\b(?:to|through) you\b",
             r"\bi(?: a|')m an? foreign investor\b", r"\b(?:urgent|confidential|important) (?:\w+ )?proposal\b",
             r"\breliable (?:and \w+ )?(?:person|partner)\b")
_DEAL_ABOUT = _any(r"\b(?:transactions?|funds?(?! ?(?:drive|rais))|invest\w*|proposal|supply of|charity|million)\b", _SUM)
_DEAD = _any(r"\b(?:late|deceased) (?:client|customer|relati(?:ve|on)s?|kin)\b",
             r"\b(?:client|customer)\b.{0,12}\b(?:died|passed away)\b")
_DEAD_MONEY = _any(r"\b(?:no heirs?|unclaimed|next of kin|funds?|inherit\w+)\b")

# --- Loans
_LOAN = _any(r"\bloans?\b")
_SHAME = _any(r"\b(?:will(?! you\b)|we'll|avoid|start|going to|otherwise|or|before we|have to)\b(?: \w+){0,3}? (?:contact|"
              r"call|inform|notif|messag|"
              r"tell|visit)\w*(?: \w+){0,3} (?:family|contacts?|contact list|relatives|friends|employer|boss|"
              r"references)\b(?! of\b)",
              r"\bcontact list\b.{0,20}\bcall\b", r"\baffecting your life\b",
              r"\b(?:officers?|police)\b.{0,30}\byour (?:work\w*|home|house|door|office)\b",
              r"(?:police|court) (?:case|complaint)\b", r"\b(?:imprison\w*|jail|arrest(?:ed)?|arrest warrant)\b")
_OWED = _any(r"\b(?:over ?due|due|late|unpaid|owe|(?:re)?pay\w*|paid|payment)\b")
_HE_OWES = _any(r"\b(?:kindly|help|please help)(?: \w+)? (?:inform|notify|tell|remind)\b.{0,90}\b(?:pay|"
                r"repay)\b.{0,30}\bloan\b"
                r".{0,80}\b(?:legal|borrowed|embarrass\w*|overdue)\b",
               r"\bloan\b.{0,60}\bover ?due\b.{0,40}\bhelp (?:to )?(?:notify|inform|tell)\b")
_FEE_FIRST = _any(r"\b(?:pay|deposit|add|send|transfer)\b[^%]{0,20}\d ?%.{0,60}\b(?:abilit\w+|capacity|release|verify)\b",
                  r"\b(?:pay|deposit|send)\b.{0,20}\brefundable\b",
                  rf"\b(?:send|pay|deposit)\b.{{0,12}}{_SUM}.{{0,30}}\bto (?:activate|unlock|release)\b",
                  r"\bpay\b.{0,40}\b(?:fee|insurance)\b.{0,40}\b(?:release|unlock|receive) (?:the|your) (?:money|funds?|"
                  r"loan)\b")
_NO_CHECKS = _any(r"\bblack ?listed\b", r"\bno credit checks?\b", r"\bguaranteed (?:loan|approval)\b")
# No real lender says these.
_ANYBODY = _any(r"\bblack ?listed\b(?: \w+){0,3} (?:accepted|welcome)\b", r"\bincluding black ?listed\b",
                r"\bsays? no\b.{0,12}\bwe say yes\b")
_LOAN_REQUEST = _any(r"\b(?:saw|see|got|received|noticed)\b.{0,20}\b(?:your loan (?:request|application)|"
                     r"you (?:recently )?(?:requested|asked for|"
                     r"applied for) a loan)\b")
_PRE_APPROVED = _any(r"\bpre-?approved\b.{0,20}\d{2,3},?\d{3}\b", r"\d{2,3},?\d{3}\b.{0,60}\bpre-?approved\b")
_UP_TO = _any(r"\byou(?:'re| are)? qualif\w+ for (?:up to )?\$?\d{2,3},?\d{3}\b",
              r"\bget you (?:approved )?(?:for )?up to \$?\d{1,3},?\d{3}\b")
_TODAY_ONLY = _any(r"\block it in\b", r"\b(?:offer |this )?(?:ends|expires) (?:today|tonight)\b")
_COPY_LINK = _any(r"\bmanually copy\b.{0,30}\b(?:url|link|address)\b",
                  r"\bcopy the (?:url|link) (?:to|into) (?:the|your) browser\b")
_COPY_WHY = _any(r"\b(?:download|register|loans?|pay|payment)\b")
_IF_BROKEN = _any(r"\b(?:if|trouble|problem|unable|can(?:'| ?no)?t open)\b")

# --- Investing and crypto
_COINS = _any(r"\d ?(?:btc|bitcoins?|eth|usdt)\b", r"\b(?:exchange|crypto|trading) (?:account|wallet)\b")
_FREE_COINS = _any(r"\bunclaimed\b", r"\b(?:withdraw|claim) (?:it|them|now|before|your)\b")
_HERE_IS_LOGIN = _any(r"\bpass ?word ?(?::|is\b|=) ?(?=\S{0,20}\d)\S")
_EXCHANGE = _any(r"\b(?:coinbase|binance|kraken|crypto\.com|gemini|metamask|trust wallet|crypto|btc|bitcoin)\b")
_WITHDRAWAL = _any(r"\bwithdraw\w*\b", r"\b(?:verification|security|log-?in|otp|sign-?in) code\b",
                   r"\bnew (?:device|login|log-in|sign-in)\b")
_PHONE = _any(r"\b(?:call|contact|dial|phone|support)\b.{0,40}(?<!\d)\+?\d(?:[ ()-]{0,2}\d){9,12}(?!\d)")
_INVEST = _any(r"\b(?:crypto|bitcoin|invest\w*|trad(?:e|ing)|autotrad\w*|capital|minimum (?:pay|deposit|investment)|"
               r"min\.? deposit)\b")
_SURE_GAIN = _any(r"\b(?:instant(?:ly)?|same[- ]day|quick)\b(?: \w+){0,2} (?:returns?|profits?|payouts?)\b",
                  r"\b(?:profits?|returns?|earn\w*)\b(?: \w+){0,2} (?:without|no|zero) risk\b", r"\btension free\b",
                  r"\bdouble your (?:money|bitcoins?|crypto)\b", r"\b\d{1,3} ?% (?:a|per|every|each) (?:day|week)\b",
                  r"\btrades? for (?:you|me)\b",
                  rf"{_SUM}.{{0,40}}\b(?:make|get|earn|receive|becomes?|returns?)\b.{{0,12}}{_SUM}.{{0,25}}\b(?:within|"
                  rf"in) (?:just )?"
                  r"\d{1,2} (?:hours?|hrs?|minutes?|mins?|days?)\b")

# --- Codes and favours
_GET_CODE = _any(r"\b(?:receive|get|send|sent|text)\b.{0,40}\b(?:codes?|(?:6|six|4|four)[- ]?digits?)\b.{0,60}\b(?:sms|text|"
                 r"number|phone|"
                 r"message)\b",
                 r"\b(?:add you|my old (?:phone )?number|vote (?:for|me)|contest|won|chosen|giveaway|claim)\b.{0,220}"
                 r"\b(?:codes?|(?:six|6) digits)\b",
                 r"\bcode\b.{0,50}\b(?:scam\w*|legit|a bot|real (?:person|buyer|seller))\b",
                 r"\bcode\b.{0,40}\bby mistake\b",
                 r"\bcode to (?:make sure|verify|confirm|prove|check|see)\b.{0,20}\b(?:you|real|legit)")
_PASS_IT_ON = _any(r"\b(?:send|tell|give|forward|read) (?:me|us|it to me|it to us|here|it here|it back)\b.{0,30}\b(?:codes?|"
                   r"digits|number|"
                   r"what it is)\b", r"\bsend (?:\w+ )?the (?:six|6) digits\b",
                   r"\bcodes?\b.{0,60}\b(?:send|forward|text) it to me\b")
_CODE_TO_STOP = _any(r"\b(?:return|send|reply with|give us) the code\b.{0,20}\b(?:to )?(?:block|stop|secure|"
                     r"protect)\b.{0,20}"
                     r"\b(?:users?|transfer|payment|account|transaction|log-?in|access)\b")
# Somebody at home signing in to the TV.
_TV = _any(r"\b(?:netflix|disney|prime|hulu|crave|spotify|tv|roku|streaming)\b")
_LURED = _any(r"\b(?:won|chosen|claim|giveaway|prize)\b")
_HOUSE_CODE = _any(r"\b(?:door|gate|lock|locker|garage|building|entry|buzzer|wi-?fi|alarm|airbnb|promo|discount|coupon|"
                   r"parking|zip|"
                   r"postal|area|source|qr|dress)\b")
_CARD = (r"(?:game ?pass|steam|xbox|roblox|robux|itunes|apple|google play|psn|playstation|razer|nintendo|vanilla|gift)")
_CARD_CODE = _any(rf"\b(?:need|get|buy|want|send|purchase)\b.{{0,40}}\b{_CARD}(?: (?:gift|game))?(?: ?cards?|"
                  rf" pass)?(?: codes?)?\b")
_CARD_BACK = _any(r"\b(?:pass|cards?|gift) codes?\b",
                  r"\b(?:send|text|share)\b.{0,25}\b(?:codes?|pictures?|photos?|pics?)\b")
_POLITE = _any(r"\b(?:offend\w*|bother\w*|small (?:favou?r|help)|favou?r|if (?:you|u) don'?t mind|(?:very )?small help|"
               r"(?:pay|refund) you(?: back)?|urgent(?:ly)?)\b")

_NO_CALLS = _any(r"\b(?:can(?:'| ?no)?t|unable to|not able to) (?:talk|call|speak|(?:take|answer|make|"
                 r"pick up) (?:\w+ )?calls?)\b",
                 r"\bcalls? (?:is |are |aren'?t |isn'?t )?(?:not )?(?:allowed|permitted)\b", r"\bno calls\b")
_YOUR_CELL = _any(r"\byour (?:cell|mobile|personal|whats ?app)(?: phone)? (?:number|no|#)")
_BUSY = _any(r"\b(?:meeting|conference|seminar|session)\b")
_A_TASK = _any(r"\b(?:a|an|one|quick|small|urgent) (?:\w+ )?(?:tasks?|errands?(?! on)|assignment)\b")
_IS_THIS_YOU = _any(r"\blet me know (?:if|when|once) you(?:'ve| have)? (?:receiv\w+|got|get|see) (?:this|my) (?:text|"
                    r"message|msg)\b")
_THE_BOSS = _any(r"[,(-] ?(?:the )?(?:ceo|chief executive|managing director|president)\b")

# --- Family and money
_KIN = r"(?:mu+m+y?|mo+m+y?|mam|dad+y?|papa|nan|nana|gran(?:ny|dma|dpa|d)?|grandson|granddaughter|son|daughter)"
_PHONE_GONE = _any(rf"\b{_KIN}\b.{{0,90}}\b(?:sc?re+ns?|phone|fone|cell|mobile)\b.{{0,25}}\b(?:gone|wo ?n'?t|dead|died|"
                   rf"broke\w*|smashed|"
                   r"cracked|fault\w*|not work\w*|stopped)\b")
_NEW_NUMBER = _any(r"\b(?:save|text|mes+age|msg|reply|whats ?app)\b.{0,20}\b(?:my new|this(?: new)?|on this|new) (?:one|"
                   r"num\w*|no)\b",
                   r"\bsave this\b", r"\bmes+age me on whats ?app\b")
_HELLO_MOM = rf"^\W{{0,4}}(?:(?:hi|hey|hello|hiya)\W{{1,3}})?{_KIN}\b"
_HI_MOM = _any(rf"{_HELLO_MOM}.{{0,160}}\b(?:my|have a|got a|here'?s a|this is a|using a) (?:new|temp\w*|"
               rf"different) (?:\w+ )?number\b")
_MOM_HERE = _any(rf"{_HELLO_MOM}.{{0,200}}\b(?:text|message|msg|reply to|write) me (?:here|on (?:this|here))\b")
_PHONE_BROKE = _any(r"\b(?:phone|cell|mobile|sim)\b.{0,30}\b(?:dropped|fell|broke\w*|lost|smashed|damaged|dead|"
                    r"unresponsive)\b",
                    r"\b(?:dropped|broke|lost|smashed|damaged) my (?:\w+ )?(?:phone|cell|mobile|sim)\b")
# Scammers don't know the child's name, so they leave it out.
_SIGNED = re.compile(r"\b(?:[Ii]t'?s|[Tt]his is|[Ll]ove|[Ii]'?m|xo+)\b[ ,-]{1,3}(?!My\b|Me\b|Your\b|The\b)[A-Z][a-z]+|"
    r"[.!?,-] ?[A-Z][a-z]{1,14}\W{0,3}$")
_MUST_PAY = _any(r"\b(?:have|need|got) to pay\b.{0,30}\b(?:today|now|tonight|by tomorrow)\b")
_NO_BANK = _any(r"\bcan ?(?:no|')?t\b.{0,30}\b(?:transactions?|(?:my|online) bank(?:ing)?|banking app)\b")
_NO_PHONE = _any(r"\b(?:do ?n'?t have|without|lost|new|broken?|old) (?:my )?(?:\w+ )?phone\b")
_IN_TROUBLE = _any(r"\b(?:in|to) (?:jail|prison|custody)\b", r"\b(?:was|been|got|is|am) arrested\b", r"\bpolice station\b",
                   r"\b(?:car|bad|an) (?:accident|crash)\b", r"\bkidnapped\b")
_WHO_IS_IT = _any(rf"\b(?:{_KIN}|it'?s me|your (?:friend|cousin|brother|sister|nephew|niece|husband|wife))\b")
_NEEDS_MONEY = _any(r"\bbail\b", r"\bneed \d{3,5}\b", rf"\b(?:need|needs|send|pay|wire|transfer)\b.{{0,25}}{_SUM}")
_QUIET = _any(r"\bbail\b", r"\bdo ?n'?t tell\b", r"\bbetween us\b", r"\bkeep (?:it|this) (?:quiet|(?:a )?secret)\b",
              r"\b(?:right now|urgent\w*|asap|immediately)\b")
_WRONG_CARD = _any(r"\b(?:brought|took|have|grabbed|got) (?:my |the |an )?(?:old|wrong|expired) card\b")
_ACCOUNT = _any(r"\b(?:send|transfer|lend)\b.{0,20}\d.{0,140}\b(?:bsb|acc(?:ount)?|sort code|iban|a/c|transit)\b.{0,6}\d")
_SENT_WRONG = _any(r"\b(?:accidentally|mistakenly) (?:zelled|venmoed|e-?transfer+ed) you \d{2,5}\b",
                   rf"\b(?:sent|transferred|e-?transfer+ed|zelled|venmoed|deposited|"
                   rf"paid)\b.{{0,20}}{_SUM}.{{0,50}}\b(?:by (?:mistake|accident)|"
                   r"accidentally|wrong (?:person|account|number|email))\b",
                   rf"\b(?:accidentally|mistakenly) (?:sent|transferred|e-?transfer+ed|deposited|paid)\b.{{0,30}}{_SUM}")
_SEND_BACK = _any(r"\b(?:zelle|venmo|e-?transfer|send|return|pay|transfer|refund) (?:it|me|that|the money|the funds)\b")
# A friend doesn't say these.
_A_STRANGER = _any(r"\byou do ?n'?t know me\b", r"\b(?:sir|ma'?am|madam|stranger)\b",
                   r"\bback to (?:this|the|my (?:other|husband|wife|son|daughter|sister|brother|friend))\b",
                   r"\bto your (?:zelle|cash ?app|venmo|paypal|account|bank|number)\b")

# --- Meeting people
_MEET = _any(r"\b(?:want|wish|wanna|like|need) to (?:meet|get out|hang ?out|hook ?up|chat)\b",
             r"\b(?:view|see|get|got|read) (?:my|your) invite\b")
_LET_ME_KNOW = _any(r"\b(?:let me know|read your invite|answer (?:me )?here|"
                    r"reply here)\b[^\w]{0,6}(?:now)?[^\w]{0,3}(?:https?|www\.|"
                    r"[\w-]{2,30}\.[a-z]{2,8}/|$)")
_FAR_AWAY = _any(r"\b(?:syria|yemen|iraq|afghanistan|somalia|libya|ukraine|oil rig|peace ?keep\w+)\b")
_KNOW_YOU = _any(r"\b(?:know you (?:more|better)|get to know you|be (?:my |your )?friends?)\b")
_LONELY = _any(r"\bsingle (?:lady|woman|girl|mom)\b.{0,20}\b(?:want|wants|look|looking|seek|seeking)\b.{0,12}\bman\b",
               r"\bnude (?:video|call|pics?|chat)\b", r"\bbooty call\b")
_PARTY_SITES = ("partiful.com", "evite.com", "paperlesspost.com", "punchbowl.com", "greenvelope.com", "lu.ma", "luma.com",
                "doodle.com", "when2meet.com", "meetup.com", "facebook.com", "fb.me", "instagram.com", "theknot.com",
                "zola.com",
                "withjoy.com", "signupgenius.com", "rsvpify.com")
_WRONG_NUMBER = _any(r"\bwrong (?:number|person|area code)\b", r"\bnumber wrong\b")
_KEEPS_ON = _any(r"\bwhat(?:'s| is) your name\b", r"\bwhere are you from\b",
                 r"\b(?:know|have|ask) your (?:kind |good )?name\b", r"\bbe (?:your )?friends?\b",
                 r"\bmake (?:a )?friends?\b", r"\b(?:fate|destiny|meant to be)\b",
                 r"\bnice (?:to|talking|chatting) (?:meet\w*|to|with|talk\w*)\b")
_FLATTERS = _any(r"\b(?:you(?:'re| are| seem| sound)|thank you)\b.{0,16}\b(?:kind|friendly|nice|polite|sweet)\b",
                 r"\b(?:bother\w*|interrupt\w*|disturb\w*|inconvenien\w*)\b")

# --- Homes and sales
_HOME = _any(r"\b\d ?-?(?:bed|bd|br|bdrm)\b",
             r"\b(?:home|house|apartment|condo|rental|unit)s? (?:is |are )?(?:available|for rent)\b")
_ABROAD = _any(r"\b(?:i'?m|i am|we'?re|we are|currently) (?:\w+ )?(?:abroad|overseas|out of (?:the )?(?:country|state|"
               r"province|town))\b")
_KEYS = _any(r"\bdeposit\b.{0,60}\b(?:mail|send|ship|courier) (?:you )?the keys?\b(?! back)",
             r"\b(?:mail|send|ship|courier) (?:you )?the keys?\b(?! back).{0,60}\bdeposit\b")
_BUYING = _any(r"\binterested in your\b",
               r"\b(?:i'll|i will|i want to|i'd like to|i would like to|interested in) (?:take|buy\w*|purchas\w+)\b",
               r"\bstill (?:for sale|available)\b",
               r"\byour (?:item|ad|listing)\b", r"\bselling\b")
_COURIER = _any(r"\b(?:certified|cashier'?s?|bank) (?:check|cheque)\b.{0,60}\b(?:mover|agent|courier)\b",
               r"\b(?:courier|mover|shipper|shipping (?:agent|company)|pick ?-?up agent|fedex|ups|purolator|"
               r"delivery (?:agent|guy|man))\b.{0,60}"
                r"\b(?:cash|money|envelope|payment)\b",
                r"\b(?:courier|mover|shipper|shipping agent|pick ?-?up agent)\b.{0,60}\bpick (?:it|the \w+) ?up\b.{0,60}"
                r"\b(?:pay you|paid|payment)\b")
_PAY_APP = _any(r"\b(?:zelle|cash ?app|venmo|paypal|interac|e-?transfer)\b")
_UPGRADE = _any(r"\b(?:upgrad\w+|convert\w*|chang\w+|expand\w*|need)\b.{0,30}\bbusiness\b.{0,80}\b(?:send|refund|extra|"
                r"additional|more|buyer)\b")


def _close(first: re.Pattern, second: re.Pattern, text: str, reach: int = 170) -> bool:
    """_near, but quick when one half isn't there at all."""
    return bool(second.search(text)) and _near(first, second, text, reach)


def _about(first: re.Pattern, second: re.Pattern, reach: int = 170):
    return lambda text, sent: _close(first, second, text, reach)


# Marks dropped inside a word, but not the ones in "I'll" and "part-time".
_MARKS = re.compile(r"(?<=[a-z])(?!'(?:s|t|re|ve|ll|d|m)\b|-)[0-9'\"`*_.,-]{1,2}(?=[a-z])|(?<=\b[a-z]) (?=[a-z]\b)", re.I)


def _easy_job(text: str, sent: bool) -> bool:
    if _RESUME_PAY.search(text) and not _REAL_PAY.search(text) or _JOB_FOR_YOU.search(text):
        return True
    if not _WORK.search(text):
        return False
    real = bool(_REAL_TALK.search(text) or _REAL_PAY.search(text))
    signs = sum(bool(sign.search(text)) for sign in _JOB_SIGNS)
    if _EASY_WORK.search(text) and _PAID_JOB.search(text) and signs >= (3 if real else 2):
        return True
    if not real and _KNOW_MORE.search(text) and (
            _FROM_BOARD.search(text) or _VAGUE_JOB.search(text) and _REMOTE.search(text) and
            (_BIG_RECRUITER.search(text) or _YOUR_RESUME.search(text))):
        return True
    if real or _YOU_APPLIED.search(text) or not _ANSWER_ME.search(text) or not _close(_EASY_WORK, _WORK, text, 60):
        return False
    return _close(_EASY_WORK, _TOO_EASY, text) or _close(_ANY_HOURS, _JOB_SITE, text) or \
        _close(_FROM_HOME, _DAY_SUM, text)


def _prize(text: str, sent: bool) -> bool:
    if _close(_CLAIM_PRIZE, _YOUR_DETAILS, text, 80):
        return True
    if _REAL_EVENT.search(text):
        return bool(sent and _PLACED.search(text))
    return bool(_NUMBER_WON.search(text) or _PLACED.search(text) or _close(_CLAIM_CODE, _CALL, text, 60) or
                _close(_YOU_WON, _BIG_PRIZE, text, 100) and _close(_YOU_WON, _PRIZE_ASK, text))


# What it is, how to say it, how sure we are, and how to tell.
_OFFERS = (
    ("Prize with a fee to pay first",
     "It says you won, and wants a fee or deposit before you get it. A real prize costs nothing. Don't pay.", 25,
     lambda text, sent: not _REAL_EVENT.search(text) and _close(_YOU_WON, _PAY_FIRST, text) and bool(_BIG_PRIZE.search(text))),
    ("Asks for a code sent to you",
     "It asks you to pass on a code. That code lets them into your account. Never share one, even with a friend: their "
     "account may have been taken over.", 25,
     lambda text, sent: bool(_CODE_TO_STOP.search(text)) or not _HOUSE_CODE.search(text) and
     not (_TV.search(text) and not _LURED.search(text)) and _close(_GET_CODE, _PASS_IT_ON, text)),
    (_PRIZE_STORY,
     "It says you won or were picked for something you didn't enter. The next step is a fee or your bank details.", 20, _prize),
    ("Money waiting for you",
     "It says money is waiting and you must do something to get it. Real payments arrive by themselves. Check your balance "
     "in your bank's own app.", 20,
     lambda text, sent: bool(_ASKED_FOR.search(text)) or _close(_CAME_IN, _TO_GET_IT, text, 100) or
     sent and _close(_CAME_IN, _TAP_IT, text, 100) or bool(_DEPOSIT_IT.search(text)) or sent and _close(_COINS, _FREE_COINS, text, 80) or
     not _YOU_APPLIED.search(text) and _close(_FUND_FOR_YOU, _FUND_ASK, text)),
    ("Refund you have to confirm",
     "It wants you to request or confirm a refund from this message. Real refunds go back to your card by themselves. "
     "Ask the company on a number you already have.", 20,
     lambda text, sent: _close(_REFUND, _REFUND_ASK, text, 120) or _close(_ANY_REFUND, _ACCEPT_IT, text, 120)),
    ("Sorry for the trouble, here is money",
     "It offers you money or a gift for a mistake or an outage. Real companies take it off your bill. Check in the "
     "company's own app.", 20,
     lambda text, sent: _close(_TROUBLE, _MAKE_GOOD, text) and bool(sent or _TAKE_IT.search(text))),
    ("Free gift for a survey",
     "It promises a free gift for a few answers or a click. The next page asks for your card to pay for shipping.", 20,
     lambda text, sent: bool(_GOT_MINE.search(text)) or
     not _MAYBE_WIN.search(text) and (_close(_SURVEY, _SURVEY_FREEBIE, text) or sent and _close(_SURVEY, _SURVEY_GIFT, text))),
    ("Paid to put a sticker on your car",
     "It offers weekly pay for an advert on your car. They send a fake cheque and ask you to pass some of the money on. "
     "The bank takes the cheque back later.", 25, _about(_CAR, _PAYS_YOU)),
    ("Easy tasks for money",
     "It pays for likes, ratings or small tasks. You earn a little at first, then have to pay in to get your money out.", 25,
     lambda text, sent: _close(_LIKE_IT, _EACH_PAYS, text, 100) and not _MAYBE_WIN.search(text) or _close(_TASK, _TASK_PAYS, text, 100)),
    ("Job that asks you to pay first",
     "It wants you to pay for work supplies, or cash a cheque and send money on. A real employer never asks that.", 25,
     lambda text, sent: _close(_SUPPLIES, _PAY_FOR_WORK, text) or _close(_SHOPPER, _SHOPPER_PAY, text)),
    (_JOB_STORY,
     "It offers you easy work you didn't ask for and wants you to answer. Look the company up yourself, and never pay or "
     "give ID to get a job.", 20, _easy_job),
    ("Wants to pay for your photos",
     "A stranger offers money to use your picture. They send a fake cheque that is too big and ask for the rest back.", 20,
     lambda text, sent: _close(_YOUR_PHOTO, _PAID_YOU, text) and bool(_FOUND_YOU.search(text))),
    ("Business deal from a stranger",
     "It offers you a private deal or a share of someone's money. The next step is a fee.", 20,
     lambda text, sent: _close(_DEAL, _DEAL_ABOUT, text, 120) and bool(_WRITE.search(text)) or _close(_DEAD, _DEAD_MONEY, text, 80)),
    ("Loan that threatens you or your family",
     "It threatens to call your family, your boss or the police about a loan. Real lenders don't do that. Don't pay from "
     "this message.", 25, lambda text, sent: _close(_LOAN, _SHAME, text) and _close(_LOAN, _OWED, text) or bool(_HE_OWES.search(text))),
    ("Loan with a fee to pay first",
     "It wants money before it pays out a loan. In Canada and the US that is against the rules. Don't pay.", 25,
     _about(_LOAN, _FEE_FIRST)),
    ("Easy loan from a stranger",
     "It offers a loan to anyone, with no checks. These often ask for a fee first, or take your ID and contacts.", 20,
     lambda text, sent: _close(_LOAN, _ANYBODY, text) or _close(_LOAN, _NO_CHECKS, text) and
     bool(sent or _CONTACT.search(text) or _ANSWER_ME.search(text))),
    ("Loan you may not have asked for",
     "It says a loan is ready for you. If you didn't ask for one, don't answer. If you did, call the lender on the number "
     "from its own site, and never pay a fee first.", 20,
     lambda text, sent: _close(_LOAN_REQUEST, _PRE_APPROVED, text) or _close(_UP_TO, _TODAY_ONLY, text)),
    ("Asks you to copy a link by hand",
     "Phones and apps block known bad links, and copying one by hand gets around that. Don't open it.", 20,
     lambda text, sent: _close(_COPY_LINK, _COPY_WHY, text) and not _IF_BROKEN.search(text)),
    ("Someone else's crypto account",
     "It gives you a login to an account full of crypto. The money isn't real, and taking it out costs a fee you never "
     "get back.", 25, _about(_COINS, _HERE_IS_LOGIN, 400)),
    ("Crypto alert with a number to call",
     "It reports a withdrawal or login and gives a number to call. That number reaches the scammer. Open the exchange's "
     "own app instead.", 25,
     lambda text, sent: _close(_EXCHANGE, _WITHDRAWAL, text) and _close(_NOT_ME, _PHONE, text, 80)),
    ("Easy money offer",
     "It promises quick or certain profit. Nobody can promise that, and these groups take the money you put in.", 20,
     _about(_INVEST, _SURE_GAIN, 80)),
    ("Stranger asking for gift card codes",
     "It asks you to buy a card and pass on the code. Whoever has the code has the money, and you can't get it back.", 25,
     lambda text, sent: _close(_CARD_CODE, _CARD_BACK, text, 120) and bool(_POLITE.search(text))),
    ("Says it is your boss",
     "It sounds like a boss who is busy and checks that you answer. The next text asks for gift cards or a transfer. "
     "Call your boss on a number you already have.", 20,
     lambda text, sent: _close(_IS_THIS_YOU, _THE_BOSS, text) or (_close(_BUSY, _NO_CALLS, text) or _close(_BUSY, _YOUR_CELL, text)) and
     bool(_A_TASK.search(text))),
    ("Family member with a new number",
     "It says it's your child or relative on a new or broken phone. Scammers send this to strangers and ask for money "
     "next. Call the number you already have for them.", 25, _about(_PHONE_GONE, _NEW_NUMBER)),
    ("Family member with a new number",
     "It may be your child, but scammers send these same words to strangers and ask for money next. Call the old number "
     "before you answer or send anything.", 20,
     lambda text, sent: bool(_HI_MOM.search(text) or _MOM_HERE.search(text) and _PHONE_BROKE.search(text)) and
     not _SIGNED.search(text)),
    ("Someone stuck who needs money",
     "It says somebody can't pay a bill because of their phone. Scammers who pose as family ask for money this way. Call the "
     "person on the number you already have.", 20,
     lambda text, sent: _close(_MUST_PAY, _NO_BANK, text) and bool(_NO_PHONE.search(text))),
    ("Someone stuck who needs money",
     "It says somebody you know is stuck and needs money now. Call them on the number you already have before you send "
     "anything.", 25,
     lambda text, sent: _close(_IN_TROUBLE, _NEEDS_MONEY, text) and bool(_WHO_IS_IT.search(text) and _QUIET.search(text)) or
     _close(_WRONG_CARD, _ACCOUNT, text)),
    ("Money sent to you by mistake",
     "It says you got money by mistake and should send it back. The first payment can be stolen or fake. Don't send "
     "anything, and let your bank undo it.", 20,
     lambda text, sent: _close(_SENT_WRONG, _SEND_BACK, text) and bool(_A_STRANGER.search(text))),
    ("Stranger who keeps chatting",
     "It starts as a wrong number and then wants to be friends. Scammers begin this way and talk about money weeks later. "
     "You don't have to answer.", 20,
     lambda text, sent: _close(_WRONG_NUMBER, _KEEPS_ON, text, 400) and bool(_FLATTERS.search(text))),
    ("Stranger who wants to get to know you",
     "It's a doctor, soldier or worker far away who wants to be close to you. Money trouble comes next. Don't answer.", 20,
     _about(_FAR_AWAY, _KNOW_YOU)),
    ("Home you can't see first",
     "The owner is away and wants a deposit before you see the home. Don't pay. Visit it, or walk away.", 25,
     _about(_ABROAD, _KEYS)),
    ("Home for rent with an unknown link",
     "It offers a home with no credit check, and its link isn't a site we know. Never pay or send ID before you have seen "
     "the home.", 20,
     lambda text, sent: sent and _close(_HOME, _NO_CHECKS, text)),
    ("Buyer who sends a courier",
     "The buyer won't come but sends someone with the money or to collect. The payment is usually fake. Sell in person, "
     "and check your bank before you hand anything over.", 20, _about(_BUYING, _COURIER)),
    ("Payment stuck until you upgrade",
     "It says you must upgrade your account or send money back to get paid. Payment apps don't do that. Check the app "
     "itself.", 25, _about(_PAY_APP, _UPGRADE)),
)
_INVITE = ("Invitation with an unknown link",
           "It asks you to meet or answer through a link from someone you may not know. If you don't know the sender, don't "
           "open it.", 20)


def offer_findings(text: str, sent: bool, hosts: list[str]) -> list[Finding]:
    """At most one warning. `sent` says the text sends you to a link we can't
    vouch for, `hosts` are the sites it links to (see stories.as_told)."""
    def warn(title: str, detail: str, weight: int) -> list[Finding]:
        return [Finding(WARN, title, detail, weight=weight, category="content")]

    for seen in dict.fromkeys((text, _MARKS.sub("", _DIGIT_LETTER.sub(
            lambda m: "oleas"["01345".index(m.group())], text)))):
        for title, detail, weight, told in _OFFERS:
            if told(seen, sent):
                return warn(title, detail, weight)
        if sent and not any(_on(host, _PARTY_SITES) for host in hosts) and \
                (_close(_MEET, _LET_ME_KNOW, seen) or _LONELY.search(seen)):
            return warn(*_INVITE)
    return []

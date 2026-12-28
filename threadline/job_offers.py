"""Fake recruiters and fake job offers, in texts, emails and pictures of either.

A real recruiter finds your profile too, a real company sends you an offer to sign, and a
real job test can be a project you run. None of that is a warning by itself. What gives the
fake ones away is what comes together: an offer from somebody you never spoke to, a project
to run before anybody has talked to you, a job that starts on a chat app. So every story
here needs at least two such things, and what a message says about scams isn't counted.
"""

from __future__ import annotations

import re
from typing import NamedTuple

from .auth import FREEMAIL
from .disguise import reveal
from .job_offers_french import french_story, left_out
from .letters import _LETTER, _MAILING, _has_own_site, _in_pieces, _own_company
from .models import BAD, WARN, Finding
from .parser import ParsedEmail
from .stories import _any, _flat, _on, _parts
from .urlscan import _registered_domain

# Where companies keep their applications, offers, tests and signatures.
_HIRING_SITES = (
    "myworkday.com", "myworkdayjobs.com", "workday.com", "greenhouse.io", "greenhouse-mail.io", "lever.co", "smartrecruiters.com", "icims.com",
    "ashbyhq.com", "bamboohr.com", "jobvite.com", "taleo.net", "successfactors.com", "successfactors.eu", "workable.com", "teamtailor.com",
    "recruitee.com", "breezy.hr", "ultipro.com", "ukg.com", "adp.com", "rippling.com", "gusto.com", "dayforcehcm.com", "njoyn.com",
    "docusign.com", "docusign.net", "hellosign.com", "dropboxsign.com", "adobesign.com", "echosign.com", "pandadoc.com", "signnow.com",
    "hackerrank.com", "codesignal.com", "codility.com", "coderpad.io", "hackerearth.com", "testgorilla.com", "coderbyte.com", "qualified.io")

# --- who writes, and what about ---------------------------------------------------

_ABOUT_YOU = r"(?:profile|application|resume|r\u00e9sum\u00e9|cv|background|portfolio|github)"
_FOUND_YOU = _any(
    r"\b(?:found|saw) you on (?:github|linked ?in|indeed)\b",
    rf"\b(?:came across|saw|seen|found|review(?:ed|ing)|loved?|liked?|looked at|noticed|impressed (?:by|with)) your (?:\w+ ){{0,2}}{_ABOUT_YOU}\b",
    rf"\byour (?:\w+ )?{_ABOUT_YOU} (?:has been |was |is |really )?(?:match\w*|fits?|suits?|selected|chosen|approved|recommended|shortlisted|picked|an? (?:great|good|"
    r"perfect|strong|excellent) (?:match|fit))\b")
_JOB = _any(r"\b(?:jobs?|roles?|positions?|internships?|hiring|hired|recruit\w*|employment|interviews?|vacanc\w+|onboarding|offer letter|assistants?|gig|remote work|work from home|home office|remote office|mystery shoppers?|candidates?|orientation|new hires?|remote team|working from home|equipment (?:checks?|cheques?)|company software|first (?:salary|pay ?check|pay ?cheque)|work laptop)\b")
# Somebody is choosing you for work. "Role" and "position" alone are said about many things.
_HIRING = _any(r"\b(?:recruit\w*|interview\w*|hiring|hired|hire you|job|applying|applicants?|candidates?|vacanc\w+|take-?home|your application|"
               r"(?:developer|engineer|dev|assistant|specialist|coordinator|frontend|backend) (?:role|position)|talent (?:partner|team|acquisition|scout))\b",
               r"\b(?:looking for|need) an? (?:[\w-]+ ){0,2}(?:cto|developer|dev|engineer|programmer|designer)\b", _FOUND_YOU.pattern)
# The one who writes is the one who hires: not a friend with a test of their own, or a meetup.
_HIRES_YOU = _any(r"\byour (?:\w+ )?(?:interview|application|assessment|take-?home|coding (?:task|test|challenge))\b", r"\b(?:our|the|next) (?:\w+ ){0,3}(?:interview|hiring process|recruitment process)\b",
                  r"\b(?:i'm|i am|we're|we are|this is) (?:[\w'-]+ ){0,5}(?:recruit\w*|hiring|looking for|building)\b", r"\bneed an? (?:[\w-]+ ){0,3}(?:dev|developer|engineer|programmer|cto)\b",
                  r"\b(?:our|this|the) (?:[\w-]+ ){1,3}(?:role|position|opening)\b", r"\b(?:thanks|thank you) for (?:applying|your (?:application|interest))\b", r"\b(?:developer|dev|engineer) (?:role|position)\b",
                  _FOUND_YOU.pattern)
_REMOTE = _any(r"\bvirtual (?:\w+ )?(?:role|position|job|internship|assistant)\b", r"\b(?:remote(?:ly)?|(?:work(?:ing)?|job) (?:from|at) home|from home|from anywhere)\b")
# "We'd like to offer you an interview" offers no job.
_NO_JOB = r"(?!(?:an? |the )?(?:\w+ )?(?:interview|call|chat|round|stage|step|shortlist|assessment)\b)"
_NOUN = r"(?:job|role|position|contract|post|internship)"
_OFFERS = _any(
    rf"\boffer(?:ing)? you {_NO_JOB}(?:[\w/-]+ ){{0,7}}{_NOUN}\b",
    r"\b(?:job offer|offer of employment)\b", r"\bwant you (?:as|to be) our\b", r"\byour employment (?:begins|starts)\b",
    rf"\b(?:selected|chosen|approved|picked|accepted) (?:you )?for {_NO_JOB}(?:the|our|a|an) (?:[\w/-]+ ){{1,6}}{_NOUN}\b",
    r"\b(?:congratulations|congrats) on your new (?:job|role|position)\b", r"\b(?:wants?|like|decided|happy|glad|pleased|delighted) to (?:hire|employ) you\b", r"\byou have been employed\b",
    rf"\bgive you {_NO_JOB}(?:the|a|our) (?:[\w/-]+ ){{1,6}}{_NOUN}\b", rf"\boffering you {_NO_JOB}(?:the|a|an) (?:[\w/-]+ ){{0,6}}{_NOUN}\b",
    rf"\byou (?:got|have|get) the (?:[\w/-]+ ){{0,6}}{_NOUN}\b", r"\byou(?:'re| are|r|'ve been| have been) (?:now |officially )?hired\b",
    r"\byour (?:application|resume|cv) (?:was|is|has been) (?:approved|accepted)\b", r"\byou (?:can )?start (?:on (?:mon|tues|wednes|thurs|fri)day|tomorrow)\b")
_PAPERS = r"(?:offer(?: letter| pdf)?|(?:employment |work )?contract|(?:employment |offer )?letter|agreement)"
_SIGN_IT = _any(rf"\b(?:open|download|sign|review and sign)\b[^.!?]{{0,50}}\b{_PAPERS}\b",
                rf"\b{_PAPERS}\b[^.!?]{{0,60}}\b(?:open|download|sign)\b", rf"\b{_PAPERS}\b.{{0,160}}\b(?:open|download|sign) (?:it|and)\b",
                rf"\b{_PAPERS} (?:\w+ ){{0,6}}is ready\b[^!?]{{0,20}}\bsign\b")
_TODAY = _any(r"\b(?:today|tonight|now|immediately|right away|at once|(?:before|until|by) (?:midnight|tonight)|asap|(?:within|in) 24 hours|same day)\b",
              r"\b(?:by|before) \d{1,2}(?::\d\d)? ?[ap]\.?m\b\.?(?! (?:\w+ )?(?:(?:mon|tues|wednes|thurs|fri|satur|sun)day|tomorrow|next)\b)")
_NO_INTERVIEW = _any(r"\bno (?:\w+ )?interviews?\b", r"\bno calls? (?:needed|required|necessary)\b", r"\bdo(?:n't| not) do interviews\b", r"\bwithout (?:an? |any )?(?:\w+ )?interviews?\b", r"\bskip(?:ped|ping)? (?:the|an|your) interview\b",
                     r"\bno need (?:for|of) an? (?:\w+ )?interview\b", r"\binterview is(?: not|n't) (?:needed|required|necessary)\b", r"\bhire you directly\b")
# A shop's hiring day: no interview "to apply", and a place to go to.
_COME_BY = _any(r"\bto apply\b", r"\bhiring (?:event|day|fair)\b", r"\b(?:come|walk|stop|drop) (?:in|by)\b", r"\bin person\b")
# You talked to them before. It takes back what a stranger's offer would mean.
_YOU_TALKED = _any(
    r"\b(?:after|following|during|from|since) (?:your|our|the) (?:\w+ ){0,2}(?:interviews?|call|meeting|conversation|chat)\b",
    r"\b(?:thanks|thank you)(?: again| so much)? for (?:\w+ ){0,2}(?:speaking|talking|chatting|meeting|coming|interviewing|taking the time|the (?:\w+ )?(?:call|chat|interview))\b",
    r"\b(?:great|nice|good|lovely) (?:meeting|talking|speaking|chatting)\b", r"\b(?:meet|met) (?:you|and get to know you)\b", r"\bas (?:agreed|discussed)\b",
    r"\byou applied\b", r"\byour application (?:for|to|at)\b")
_BACK_AGAIN = _any(r"\b(?:you worked (?:with|for) us|welcome back|same (?:job|position|role) as last|(?:returning|seasonal) (?:staff|employees?)|again this (?:year|summer|winter|season))\b")

_YOU_APPLIED = _any(r"\b(?:thanks|thank you) for (?:applying|your (?:application|interest))\b")

# --- pay ------------------------------------------------------------------------------

_NO_SKILL = _any(r"\b(?:data entry|typ(?:ing|ists?)|(?:no|zero|without) (?:\w+ )?experience)\b")
_CLAIM_IT = _any(r"\b(?:claim|reserve|secure|grab) your (?:spot|place|seat|position)\b")
_HOURLY = re.compile(r"[$\u00a3\u20ac] ?(\d{2,3})(?:\.\d\d)?(?: ?(?:-|\u2013|to) ?[$\u00a3\u20ac]? ?\d{2,3})? ?(?:/ ?|an? |per )h(?:ou)?r\b", re.I)
_WEEKLY = _any(r"[$\u00a3\u20ac] ?\d{3}(?:\.\d\d)? ?(?:/ ?|a |per |each |every )?week(?:ly)?\b", r"\bweekly (?:\w+ )?(?:salary|stipend|pay|wage|compensation)\b",
               r"\bpay is [$\u00a3\u20ac] ?\d{3} weekly\b")
_DAILY = _any(r"[$\u00a3\u20ac] ?\d{3}(?: ?(?:-|\u2013|to) ?[$\u00a3\u20ac]? ?\d{3})? ?(?:/ ?|a |per |each )day\b", r"[$\u00a3\u20ac] ?\d{3} daily\b")
_EASY_WORK = _any(r"\b(?:data entry|(?:office|admin(?:istrative)?|personal|virtual) assistants?|online assessors?|typists?|(?:app|product) optimi[sz]\w+|payroll assistant|"
                  r"typing|(?:no|zero) (?:\w+ )?experience)\b")

# --- code and files ---------------------------------------------------------------------

_CODE_SITES = ("github.com", "gitlab.com", "bitbucket.org")
_GET_CODE = _any(r"\b(?:clone|download|pull|unzip|check out|review)\b[^.!?]{0,50}\b(?:repo(?:sitory)?|project|code(?:base)?|zip|script)\b", r"\bjust clone it\b",
                 r"\bclone https?://", r"\bgit clone\b", r"\brun our (?:\w+ )?script\b", r"\bunzip (?:it|the)\b", r"\bopen (?:the|our|this) (?:\w+ )?(?:folder|project|workspace)\b", r"\b(?:task|test|assessment)\b[^.!?]{0,30}\bproject\. download it\b")
_RUN_IT = _any(r"\b(?:npm|yarn|pnpm|bun|npx) (?:install|i|start|run|dev|build)\b", r"\bpip3? install\b", r"\b(?:python3?|node|bash|sh) [\w./-]{1,60}\.(?:py|js|sh)\b", r"\bdocker[- ]compose up\b",
               r"\b(?:run|start|launch|execute|open) [\w./-]{1,60}\.(?:exe|msi|bat|cmd|ps1|sh|py|js)\b", r"\btrust the (?:authors?|workspace|folder)\b", r"\brun the (?:build )?(?:task|installer|file)\b", r"\b(?:run|start|launch|execute) (?:it|the (?:project|code|app|script|server)|our (?:\w+ )?(?:project|code|app|script))\b",
               r"\b(?:get|have) it (?:running|working|started)\b", r"\bset it up (?:locally|on your)\b", r"\brunning locally\b", r"\bstart the server\b",
               r"\binstall (?:the|its|all) (?:dependencies|packages|requirements)\b", r"\bopen (?:your|a|the) terminal\b", r"\bpaste the command\b")
# A real one has a date to hand it in, and comes after you applied or talked. It doesn't have to run before anybody meets you.
_HAND_IN = _any(r"\bpull request\b", r"\b(?:send|submit|return|hand in)\b[^.!?]{0,60}\b(?:by|before|within) (?:next |the )?(?:\w+day|january|february|march|april|may|june|july|"
                r"august|september|october|november|december|\d+ days|(?:end of the )?week)\b", r"\b(?:spend|take) (?:\w+ ){0,2}more than \d")
_WHEN_DONE = _any(r"\bno (?:\w+ )?(?:deadline|rush|hurry)\b", r"\b(?:send|share|email)\b[^.!?]{0,60}\b(?:whenever|when|once) you(?:'re| are)? (?:finish\w*|done|ready)\b", r"\b(?:two|three|four|\d) hours at (?:most|the most)\b")
_BEFORE_WE_MEET = _any(r"\bbefore (?:we|our|the|your|you|i) (?:(?!schedule\b)\w+ ){0,3}(?:meet\w*|call|interview|talk|speak)\b")
_SHIELD = r"(?:anti-?virus|(?:windows |microsoft )?defender|virus (?:protection|scanner)|smart ?screen|gatekeeper)"
_SHIELD_OFF = _any(rf"\b(?:turn(?:ing)? off|disabl(?:e|ing)|switch(?:ing)? off|deactivat(?:e|ing)|pause|uninstall) (?:\w+ ){{0,2}}{_SHIELD}\b",
                   rf"\b(?:turn|switch) (?:\w+ ){{0,2}}{_SHIELD} off\b", rf"\b{_SHIELD}\b[^.!?]{{0,40}}\b(?:disable|ignore|turn off|switch off) (?:it|the warning)\b",
                   rf"\b{_SHIELD}\b[^.!?]{{0,60}}\b(?:click|press|choose) (?:on )?[\"']?allow\b",
                   r"\brun anyway\b", r"\b(?:allow|open|install|run) it (?:anyway|if (?:your|the) (?:computer|laptop|mac|pc|system) (?:blocks|warns))\b")
# "Never pause your antivirus or turn off Defender" says the opposite. "Don't worry, turn it off" doesn't.
_NOT = r"\b(?:never|not|cannot|can't|don't|mustn't|shouldn't|won't|avoid|without|nobody)"
_SAYS_DONT = _any(rf"{_NOT}(?: (?:ever|to|please|need to|(?:ask|tell|want|require|expect)(?: you| anyone)?(?: to)?))*\s$", rf"{_NOT} [^.!?;:]{{0,70}}\b(?:or|nor) $")
_THEIR_APP = _any(r"\b(?:install|download)\b[^.!?]{0,40}\b(?:our|this) (?:\w+ )?(?:meeting|interview|video|chat) (?:app|software|tool|client)\b",
                  r"\b(?:need|use) our (?:\w+ )?(?:meeting|interview|video|chat) (?:app|software|tool|client)\b")
_ON_COMPUTER = _any(r"\b(?:open|run|download|install)\b[^.!?]{0,50}\bon (?:your|a) (?:computer|laptop|pc|desktop|machine)\b", r"\bnot on your phone\b")
_ODD_WAY = _any(r"\benable (?:editing|content|macros)\b", r"\bonly (?:opens|works|runs) on (?:windows|an? (?:pc|computer|laptop))\b", r"\bpassword[- ]protected (?:file|document|pdf|zip|archive)\b")
_ODD_FILE = _any(r"\brun [\w.-]{1,60}\.exe\b", r"\bhttps?://[^\s<>\"]{1,300}\.(?:zip|rar|7z|iso|exe|msi|dmg|pkg|scr)\b")
_WINDOWS_ONLY = _any(r"\bonly (?:opens|works|runs) on (?:windows|an? (?:pc|computer|laptop))\b")

# --- a chat app, money, papers ------------------------------------------------------------

_SIGNAL = r"(?:telegram|(?:on|via|using(?: the)?) signal|signal app|(?:install|download|get) signal)"
_ON_CHAT = _any(rf"\b{_SIGNAL}\b", r"\bwhats ?app\b", r"\bt\.me\b", r"\bwa\.me\b")
_STARTS_THERE = _any(
    r"\b(?:start|begin)\b[^.!?]{0,20}\b(?:training|work|onboarding|job)\b", r"\bto (?:start|get started|begin|onboard|accept)\b", r"\bto onboard\b",
    r"\binterviews? (?:is|are|will be|takes place)\b[^.!?]{0,30}\b(?:text|chat|signal|telegram|whats ?app)\b",
    r"\b(?:onboarding|training|hiring|hr) (?:manager|coordinator|supervisor|officer|desk|team)\b[^!?]{0,60}\b(?:telegram|signal|whats ?app)\b",
    r"\b(?:telegram|signal|whats ?app)\b[^.!?]{0,40}\binterview\b")
_CHAT_INTERVIEW = _any(r"\binterviews?\b[^.!?]{0,40}\b(?:on|via|over|through|by) (?:the )?(?:telegram|signal)\b", rf"\b(?:{_SIGNAL}|whats ?app)\b[^.!?]{{0,90}}\b(?:text|written|chat) interview\b")
# A shop's own people do write on WhatsApp about shifts.
_SHIFTS = _any(r"\b(?:shifts?|schedule|rota)\b")
_PAY_FIRST = _any(r"\bpay\b[^.!?]{0,40}\b(?:fee|background (?:check|screening))\b", r"\b(?:buy|purchase|pay(?: [$\u00a3\u20ac] ?\d{2,4})? for)\b[^.!?]{0,40}\b(?:licen[cs]e|software|laptop|equipment|starter kit|training(?: kit)?)\b")
_SEND_A_FEE = _any(r"\b(?:pay|send|transfer)\b[^.!?]{0,60}\b(?:registration|training|certification|onboarding|activation|enrol?lment|starter kit) (?:deposit|fee)\b",
                   r"\b(?:pay|send|transfer) [$\u00a3\u20ac] ?\d[^.!?]{0,60}\b(?:training|onboarding|hr) department\b")
_ODD_RAIL = _any(r"\b(?:gift cards?|usdt|crypto\w*|bitcoins?|zelle|venmo|cash ?app|western union|moneygram|wire transfer)\b")
# The police take their own fee, and a company pays you back for that receipt.
_POLICE = _any(r"\b(?:local|your|the) police\b", r"\bpolice (?:station|check|service)\b", r"\bvulnerable sector\b", r"\bkeep (?:your|the) receipt\b")
_YOU_GET_IT_BACK = _any(r"\bapproved vendor\b", r"\b(?:reimburs\w+|refund\w*|returned|added|paid back|get it back)\b[^.!?]{0,60}\bfirst (?:pay ?check|pay|salary|pay ?cheque|cheque|check|month)\b")
_REFUNDED = _any(r"\b(?:reimburs\w+|refund\w*|paid back)\b")
# A company that lets you choose a laptop pays it back too.
_YOUR_CHOICE = _any(r"\b(?:you can|you may|if you)\b[^.!?]{0,30}\b(?:buy|purchase)\b", r"\byour own (?:laptop|computer|equipment)\b")
_UNLOCK = _any(r"\bdeposit [$\u00a3\u20ac]? ?\d[^.!?]{0,30}\bto (?:activate|unlock|start|open)\b")
_PASS_ON = _any(r"\b(?:receive|accept|collect|get)\b[^.!?]{0,60}\b(?:in|into|to|on) your (?:\w+ )?(?:bank )?account\b[^.!?]{0,60}\b(?:forward|transfer|pass|send)\b",
               r"\breceive (?:packages|parcels)\b[^.!?]{0,20}\b(?:at home|at your (?:home|address|place))\b.{0,120}\b(?:re-?ship|ship|forward|send)\b",
               r"\b(?:receive|accept|collect)\b[^.!?]{0,30}\b(?:packages|parcels)\b[^.!?]{0,20}\b(?:at|to) your (?:home|house|address|place|home address)\b.{0,160}\b(?:re-?ship|repackage|ship|forward|drop) (?:\w+ )?(?:them|out|off)\b",
               r"\b(?:packages|parcels) (?:will |are )?(?:arrive|delivered|be delivered|sent|come) (?:at|to) your (?:home|house|address)\b.{0,200}\b(?:re-?ship|forward|ship|drop) (?:them|off)\b")
_INTO_YOURS = _any(r"\b(?:funds?|money|payments?|deposited|lands?)\b[^.!?]{0,60}\b(?:in|into|to) your (?:\w+ ){0,3}account\b")
_A_CUT = _any(r"\bkeep(?:ing)? (?:a )?\d{1,2} ?%", r"\b\d{1,2} ?% (?:commission|on every|of (?:each|every))\b", r"\bplus \d{1,2} ?%")
_THE_REST = _any(r"\b(?:forward|transfer|send|wire|remit)\b[^.!?]{0,20}\b(?:rest|balance|remaining|remainder|difference)\b")
_BANK_LOGIN = _any(r"\b(?:send|share|provide|give|reply with|text|enter|submit|fill (?:in|out)|type|confirm)\b[^.!?]{0,120}\b(?:bank(?:ing)?|online banking) (?:\w+ )?(?:log-?in|password|username|user ?id|credentials)\b",
                  r"\bwith your e-?mail password\b")
_LINK = re.compile(r"https?://\S+")
# A check that has to be spent before the bank sees that it's false.
_CHEQUE = _any(r"\b(?:e-?check|cheque|cashier'?s check|equipment check|startup check|(?:the|a|your) (?:[\w$,-]+ ){0,3}check)\b")
_CHEQUE_TO_BUY = _any(r"\b(?:e-?check|check|cheque) to (?:purchase|buy|cover|pay for) (?:\w+ ){0,3}(?:equipment|laptop|software|computer|macbook|supplies)\b")
_DEPOSIT_IT = _any(r"\bdeposit\b")
_TO_THEIR_SHOP = _any(r"\b(?:send|transfer|e-?transfer|wire|zelle|withdraw|pay|forward|venmo)\b[^.!?]{0,120}\b(?:our|their|approved|accredited|equipment|laptop|office) (?:\w+ ){0,2}(?:vendor|supplier)\b")
_SHOPPER = _any(r"\b(?:mystery|secret) shoppers?\b")
_SHOPS_WITH = _any(r"\b(?:gift cards?|moneygram|western union|cover (?:the |your )?purchases)\b")
_SENDS_ID = _any(r"\b(?:send|share|text|reply with)\b[^.!?]{0,40}\b(?:photo|picture|copy|scan) of your (?:driver'?s? licen[cs]e|passport|id)\b[^.!?]{0,60}\b(?:ssn|social security|sin|bank)\b",
                r"\b(?:send|share|reply with)\b[^.!?]{0,60}\b(?:ssn|social security|sin|bank)\b[^.!?]{0,60}\b(?:photo|picture|copy|scan) of your (?:driver'?s? licen[cs]e|passport|id)\b")

# --- jobs for students ----------------------------------------------------------------------

_CAMPUS = _any(r"\b(?:university|college|campus|students?|professor|prof\.|department|dean)\b")
_YOUR_DETAILS = (
    _any(r"\bfull ?-?(?:legal )?names?\b", r"\binclude their name\b"), _any(r"\byear of study\b", r"\bgraduation year\b", r"\bacademic standing\b"),
    _any(r"\b(?:department|major|program of study|academic program)\b"), _any(r"\b(?:phone|contact|mobile|cell|telephone) numbers?\b", r"\bcontact information\b"),
    _any(r"\b(?:alternat\w+|personal|private) (?:e-?)?mail\b"), _any(r"\b(?:gender|date of birth|your age|name, age)\b"),
    _any(r"\b(?:school|university)(?: student)? e-?mail\b", r"\bemail address\b"))
_OTHER_MAIL = _YOUR_DETAILS[4]
_FEW_HOURS = _any(r"\bpart[- ]time\b", r"\b(?:few|\d{1,2}) hours (?:a|per|each|every) (?:week|day)\b")
_MAILBOX = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@([\w-]{1,63}(?:\.[\w-]{1,63}){1,4})")
_BY_TEXT = _any(r"\b(?:text|sms|(?:text )?message|email|e-mail)\b[^!?]{0,80}\(?\b\d{3}\)?[ .-]{1,2}\d{3}[ .-]{1,2}\d{4}\b")

# --- a recruiter who names nothing ------------------------------------------------------------

_NAMES_NOTHING = _any(r"\ba (?:new )?(?:role|job|position|opening) (?:you (?:may|might|will) like|(?:matching|that (?:matches|fits)) your (?:preferences|profile|skills))\b",
                      r"\brecruiter (?:has )?(?:reviewed|viewed|saw) your (?:profile|resume) and (?:wants|would like) to\b")
_SIGNED_UP = _any(r"\bopt in\b")
_REPLY_YES = _any(r"\b(?:reply|respond|answer|text)(?: back)?(?: with)? [\"']?(?:yes|ok|okay|y|interested)\b")

# --- a message about these scams ----------------------------------------------------------------

# Only what follows in the same sentence is left out. "We never share your data" says nothing about the rest.
_TOLD = _any(r"\b(?:will|would|do|does|we|recruiters|employers|companies) never\b[^.!?]{0,20}\b(?:ask|request|require|charge|want|need|tell|make|offer|send|contact|hire|interview)\b",
             r"\b(?:scammers?|scams?|fraudsters?|criminals|be careful of|beware of|fake (?:recruit\w*|jobs?|(?:job )?offers?))\b",
             r"\b(?:they|he|she|the (?:sender|scammer|recruiter|e-?mail|message|caller)) (?:\w+ )?(?:say|said|claim\w*|ask(?:ed|s)?|pretend\w*|tells?|told|offer(?:ed|s)?|want(?:ed|s)?|sends?|sent|mail(?:s|ed))\b",
             r"\b(?:nobody|no one|no (?:real |honest )?(?:company|employer|recruiter)) (?:should|will|would|ever)\b", r"\bpeople (?:are|have|who)\b(?=[^.!?]{0,60}\b(?:in our name|offers?|asked|told|contacted)\b)")

_HIRE_WORDS = frozenset("career careers job jobs offer offers hr talent hire hiring recruit recruiting recruitment recruiter onboarding staffing hired".split())
_SAY = {
    "sign": ("Job offer with something to open or sign", "It offers a job and hurries you to open, download or sign something. Fake offers do this to get your "
             "details or to put a virus on your computer. Find the company's own website yourself and ask them about the offer."),
    "stranger": ("Job offer without an interview", "It offers you a job although nobody has really spoken with you. Real companies talk to you first. Look the "
                 "company up yourself and ask if the job exists."),
    "code": ("Job test that runs code on your computer", "It wants you to download and run a project or a program before you've really talked. Fake recruiters use this "
             "to steal passwords and files. Don't run it."),
    "shield": ("Recruiter who wants your protection off", "It tells you to get around your antivirus or a warning on your computer. No real job asks for that. Don't "
               "download or run anything from this message."),
    "chat": ("Job that starts on a chat app", "It gives you a job and sends you to a chat app to begin. Real companies interview you first and write from their own "
             "address."),
    "pay": ("Job that wants money first", "It wants you to pay or buy something before you start, and promises the money back. A real employer never does "
            "that. Don't pay."),
    "cheque": ("Job that sends you a check first", "It wants you to deposit a check and send part of the money on. The check bounces days later, and you lose the money you "
               "sent."),
    "mule": ("Job that has you pass on money or parcels", "It wants you to take in money or parcels and send them on. They are usually stolen, and you can get into trouble with the "
             "bank or the police. Don't share your account or address."),
    "papers": ("Job that asks for your ID or bank login", "It wants your ID or your bank login in a message. No employer needs your bank login. Don't send "
               "them."),
    "details": ("Job for students that wants your details", "It offers weekly pay for a few easy hours and wants your details sent to a private address or phone "
                "number. Ask the university's career centre if the job is real."),
    "easy": ("Too much pay for an easy job", "It offers a lot of money for simple work from home. Look the company up yourself, and never pay or give ID to get a "
             "job."),
    "nameless": ("Recruiter who doesn't name the job", "It says there is a job for you, but not which one or where, and only wants an answer. Answering tells a scammer "
                 "that your number works."),
}
# What one item of a newsletter can say too, unless you are the one who has the job.
_IN_A_NEWSLETTER = frozenset(("easy", "nameless", "stranger"))
_YOU_HAVE_IT = _any(r"\b(?:you(?:'ve| have|'re| are|r application| were)?) (?:been |is |was |now |officially )*(?:pre-?)?(?:selected|hired|chosen|approved|accepted|picked)\b")
_YOUR_TEST = _any(r"\b(?:your|our|the|first) (?:\w+ ){0,2}(?:interview|application|assessment|coding (?:task|test|challenge))\b", r"\binterview (?:task|test)\b", r"\bi'm (?:\w+ )?recruiting\b",
                  r"\byour (?:experience|background|skills)\b", r"\bwe pay\b", _FOUND_YOU.pattern)
_ANY_PAY = re.compile(r"[$\u00a3\u20ac] ?\d")
_ITEM = 900
JOB_TITLES = frozenset(title for title, _ in _SAY.values())
# Other checks that already say it.
_SAID_ALREADY = frozenset(("Job offer from a stranger", "Job offer with easy daily pay", "Easy job on a chat app", "Job that sends you a check first",
                           "Job offer that wants your other email address"))


def _say(story: str, sure: bool = False) -> list[Finding]:
    title, detail = _SAY[story]
    return [Finding(BAD if sure else WARN, title, detail, weight=45 if sure else 25, category="content")]


def _named_after_hiring(host: str) -> bool:
    """True for "acme-careers.com" or "talent-offer-desk.com". A company keeps its jobs on its own site."""
    name = _registered_domain(host).split(".")[0].split("-")
    return len(name) > 1 and not _HIRE_WORDS.isdisjoint(name)


def _hourly(text: str) -> int:
    return max((int(hit[1]) for hit in _HOURLY.finditer(text)), default=0)


def _shield_off(text: str) -> bool:
    return any(not _SAYS_DONT.search(text[max(0, hit.start() - 90):hit.start()]) for hit in _SHIELD_OFF.finditer(text))


def _real_task(text: str, talked: bool) -> bool:
    if _BEFORE_WE_MEET.search(text) or _ODD_FILE.search(text):
        return False
    return bool(_HAND_IN.search(text)) and (talked or bool(_YOU_APPLIED.search(text))) or talked and bool(_WHEN_DONE.search(text))


def _student_job(text: str, sender: str) -> bool:
    if not (_CAMPUS.search(text) and _JOB.search(text)):
        return False
    details = sum(bool(kind.search(text)) for kind in _YOUR_DETAILS)
    weekly, remote, by_text = (bool(sign.search(text)) for sign in (_WEEKLY, _REMOTE, _BY_TEXT))
    mailboxes = {host.lower() for host in _MAILBOX.findall(text)}
    private = any(host in FREEMAIL for host in mailboxes | {sender})
    home = _registered_domain(sender)
    elsewhere = bool(sender) and any(_registered_domain(host) != home for host in mailboxes)
    if details >= 3 and (private or by_text) and (weekly or remote):
        return True
    return details >= 4 and remote and bool(_OTHER_MAIL.search(text)) or weekly and remote and (by_text or elsewhere and (details >= 1 or _FEW_HOURS.search(text)))


class _Sites(NamedTuple):
    """What the links of a message say, worked out once for all of its pieces."""
    linked: bool        # it has any links
    unknown: list[str]  # the sites that aren't a known hiring service
    odd: bool           # one of those is named like a hiring desk
    code: bool          # one is a site for sharing code


def _sites(hosts: list[str]) -> _Sites:
    unknown = [host for host in hosts if not _on(host, _HIRING_SITES)]
    return _Sites(bool(hosts), unknown, any(map(_named_after_hiring, unknown)), any(_on(host, _CODE_SITES) for host in hosts))


def _story(text: str, sites: _Sites, sender: str, newsletter: bool) -> tuple[str, bool] | None:
    """Which story this piece tells, and whether that is sure. `sender` is the site it was written from, "" when nobody knows."""
    unknown = sites.unknown
    if french := french_story(text, bool(unknown)):
        return french
    if not (_JOB.search(text) or _HIRING.search(text) or _OFFERS.search(text)):
        return None
    text = left_out(_TOLD, text)
    hiring, offers, found_you = (bool(sign.search(text)) for sign in (_HIRING, _OFFERS, _FOUND_YOU))
    back_again = bool(_BACK_AGAIN.search(text))
    no_interview = bool(_NO_INTERVIEW.search(text)) and not _COME_BY.search(text) and not back_again
    today, remote, talked = (bool(sign.search(text)) for sign in (_TODAY, _REMOTE, _YOU_TALKED))
    talked = talked or back_again
    odd_site = sites.odd or _named_after_hiring(sender)
    stranger = no_interview or found_you and offers and not talked

    runs = bool(_RUN_IT.search(text)) and (bool(_GET_CODE.search(text)) or sites.code)
    hires_you = offers or bool(_HIRES_YOU.search(text))
    hiring = hiring or hires_you
    if hires_you and _shield_off(text):
        return "shield", True
    if hiring and (runs and hires_you and not _real_task(text, talked) and (not newsletter or offers or _YOUR_TEST.search(text)) or _THEIR_APP.search(text) and unknown):
        return "code", False
    if _BANK_LOGIN.search(_LINK.sub(" ", text)) or offers and (no_interview or remote or today) and _SENDS_ID.search(text):
        return "papers", False
    if _CHEQUE.search(text) and _DEPOSIT_IT.search(text) and _TO_THEIR_SHOP.search(text) or _SHOPPER.search(text) and _CHEQUE.search(text) and _SHOPS_WITH.search(text) \
            or offers and not talked and _CHEQUE_TO_BUY.search(text):
        return "cheque", False
    if not _POLICE.search(text) and (
            _PAY_FIRST.search(text) and _YOU_GET_IT_BACK.search(text) and not _YOUR_CHOICE.search(text) or remote and _UNLOCK.search(text)
            or _SEND_A_FEE.search(text) and _ODD_RAIL.search(text) and _REFUNDED.search(text)):
        return "pay", False
    if _PASS_ON.search(text) and (remote or _ANY_PAY.search(text)) or _INTO_YOURS.search(text) and _A_CUT.search(text) and _THE_REST.search(text):
        return "mule", False
    starts_there = _ON_CHAT.search(text) and _STARTS_THERE.search(text) and (offers or no_interview or found_you)
    if starts_there and (remote or stranger or not _SHIFTS.search(text)) or hiring and _CHAT_INTERVIEW.search(text):
        return "chat", False
    if hiring and (not talked and _ODD_FILE.search(text) or _WINDOWS_ONLY.search(text)):
        return "sign", False
    if offers and today and odd_site and unknown and not talked:
        return "sign", no_interview or found_you
    if _SIGN_IT.search(text):
        odd_way = bool(_ODD_WAY.search(text))
        if stranger and not talked:
            return "sign", today and bool(unknown) and (odd_site or no_interview)
        if offers and unknown and odd_way and not talked:
            return "sign", False
        if today and (unknown or sender) and (odd_site or odd_way or bool(_ON_COMPUTER.search(text)) or sender in FREEMAIL and not talked):
            return "sign", False
    if _student_job(text, sender):
        return "details", False
    pay = _hourly(text)
    if not talked and no_interview and (offers or found_you or _REPLY_YES.search(text)):
        return "stranger", False
    if found_you and offers and not talked and remote and pay >= 60:
        return "stranger", False
    easy = 30 if offers or _NO_SKILL.search(text) else 40
    if _EASY_WORK.search(text) and remote and (pay >= easy or _DAILY.search(text)) and (found_you or offers or _REPLY_YES.search(text) or _CLAIM_IT.search(text)):
        return "easy", False
    if remote and _DAILY.search(text) and found_you and _REPLY_YES.search(text):
        return "easy", False
    if _NAMES_NOTHING.search(text) and _REPLY_YES.search(text) and not sites.linked and not _SIGNED_UP.search(text):
        return "nameless", False
    return None


def _read(text: str, sites: _Sites, sender: str, newsletter: bool = False) -> list[Finding]:
    """At most one warning about this piece."""
    said = _story(text, sites, sender, newsletter)
    # Anybody can put "unsubscribe" under a letter, so that only takes back what an ad for a job says as well.
    if said is None or newsletter and said[0] in _IN_A_NEWSLETTER and not _YOU_HAVE_IT.search(text):
        return []
    return _say(*said)


def text_job_findings(text: str, hosts: list[str], found: list[Finding] = ()) -> list[Finding]:
    """At most one warning for a text message, or for a picture of any message. `found` is what
    the other checks said, so that nothing is said twice."""
    if any(f.title in _SAID_ALREADY for f in found):
        return []
    # A pasted newsletter, or a picture of one. A text message has fewer lines, and often says how to opt out.
    newsletter = text.count("\n") >= 4 and bool(_MAILING.search(text))
    sites = _sites(hosts)
    return _in_pieces(lambda piece: _read(piece, sites, "", newsletter), _flat(text), _ITEM if newsletter else _LETTER)


def email_job_findings(email: ParsedEmail, hosts: list[str], found: list[Finding] = ()) -> list[Finding]:
    """At most one warning for an email. `hosts` are the sites it sends you to."""
    if any(f.title in _SAID_ALREADY for f in found):
        return []
    sites = _sites(hosts)
    for _, text, sender in _parts(email):
        text = reveal(text)[0]
        # A newsletter has many jobs in it, so what it says is read closer together. Colleagues do share projects and contracts.
        newsletter = bool(_MAILING.search(text)) and _has_own_site(email, sender)
        said = _in_pieces(lambda piece: _read(piece, sites, sender, newsletter), text, _ITEM if newsletter else _LETTER)  # noqa: B023 (used at once)
        if said and not (_own_company(email, sender) and said[0].title != _SAY["details"][0]):
            return said
    return []

"""Fake recruiters and fake job offers, in texts, emails and pictures of either.

A real recruiter finds your profile too, a real company sends you an offer to sign, and a
real job test can be a project you run. None of that is a warning by itself. What gives the
fake ones away is what comes together: an offer from somebody you never spoke to, a project
to run before anybody has talked to you, a job that starts on a chat app. So every story
here needs at least two such things, and what a message says about scams isn't counted.
"""

from __future__ import annotations

import re

from .auth import FREEMAIL
from .disguise import reveal
from .letters import _LETTER, _MAILING, _has_own_site, _in_pieces, _own_company
from .models import BAD, WARN, Finding
from .parser import ParsedEmail
from .stories import _any, _flat, _on, _parts, sentences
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
_JOB = _any(r"\b(?:jobs?|roles?|positions?|internships?|hiring|hired|recruit\w*|employment|interviews?|vacanc\w+|onboarding|offer letter|assistants?|gig|first (?:salary|pay ?check|pay ?cheque)|work laptop)\b")
# Somebody is choosing you for work. "Role" and "position" alone are said about many things.
_HIRING = _any(r"\b(?:recruit\w*|interview\w*|hiring|hired|hire you|job|applying|applicants?|candidates?|vacanc\w+|take-?home|your application|"
               r"(?:developer|engineer|dev|assistant|specialist|coordinator|frontend|backend) (?:role|position)|talent (?:partner|team|acquisition|scout))\b",
               r"\b(?:looking for|need) an? (?:[\w-]+ ){0,2}(?:cto|developer|dev|engineer|programmer|designer)\b", _FOUND_YOU.pattern)
# The one who writes is the one who hires: not a friend with a test of their own, or a meetup.
_HIRES_YOU = _any(r"\byour (?:\w+ )?(?:interview|application|assessment|take-?home|coding (?:task|test|challenge))\b", r"\b(?:our|the|next) (?:\w+ )?(?:interview|hiring process|recruitment process)\b",
                  r"\b(?:i'm|i am|we're|we are|this is) (?:[\w'-]+ ){0,5}(?:recruit\w*|hiring|looking for|building)\b", r"\bneed an? (?:[\w-]+ ){0,3}(?:dev|developer|engineer|programmer|cto)\b",
                  r"\b(?:our|this|the) (?:[\w-]+ ){1,3}(?:role|position|opening)\b", r"\b(?:thanks|thank you) for (?:applying|your (?:application|interest))\b", r"\b(?:developer|engineer) (?:role|position)\b",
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
              r"\b(?:by|before) \d{1,2}(?::\d\d)? ?[ap]\.?m\b")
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

_YOU_APPLIED = _any(r"\b(?:thanks|thank you) for (?:applying|your (?:application|interest))\b")

# --- pay ------------------------------------------------------------------------------

_HOURLY = re.compile(r"[$\u00a3\u20ac] ?(\d{2,3})(?:\.\d\d)?(?: ?(?:-|\u2013|to) ?[$\u00a3\u20ac]? ?\d{2,3})? ?(?:/ ?|an? |per )h(?:ou)?r\b", re.I)
_WEEKLY = _any(r"[$\u00a3\u20ac] ?\d{3}(?:\.\d\d)? ?(?:/ ?|a |per |each |every )?week(?:ly)?\b", r"\bweekly (?:\w+ )?(?:salary|stipend|pay|wage|compensation)\b",
               r"\bpay is [$\u00a3\u20ac] ?\d{3} weekly\b")
_DAILY = _any(r"[$\u00a3\u20ac] ?\d{3}(?: ?(?:-|\u2013|to) ?[$\u00a3\u20ac]? ?\d{3})? ?(?:/ ?|a |per |each )day\b", r"[$\u00a3\u20ac] ?\d{3} daily\b")
_EASY_WORK = _any(r"\b(?:data entry|(?:office|admin(?:istrative)?|personal|virtual) assistants?|online assessors?|typists?|(?:app|product) optimi[sz]\w+|payroll assistant|"
                  r"no (?:\w+ )?experience)\b")

# --- code and files ---------------------------------------------------------------------

_CODE_SITES = ("github.com", "gitlab.com", "bitbucket.org")
_GET_CODE = _any(r"\b(?:clone|download|pull|unzip|check out|review)\b[^.!?]{0,50}\b(?:repo(?:sitory)?|project|code(?:base)?|zip|script)\b", r"\bjust clone it\b",
                 r"\brun our (?:\w+ )?script\b", r"\bunzip it\b", r"\b(?:task|test|assessment)\b[^.!?]{0,30}\bproject\. download it\b")
_RUN_IT = _any(r"\bnpm (?:install|i|start|run)\b", r"\b(?:run|start|launch|execute) (?:it|the (?:project|code|app|script|server)|our (?:\w+ )?(?:project|code|app|script))\b",
               r"\b(?:get|have) it (?:running|working|started)\b", r"\bset it up (?:locally|on your)\b", r"\brunning locally\b", r"\bstart the server\b",
               r"\binstall (?:the|its|all) (?:dependencies|packages|requirements)\b", r"\bopen (?:your|a|the) terminal\b", r"\bpaste the command\b")
# A real one has a date to hand it in, and comes after you applied or talked. It doesn't have to run before anybody meets you.
_HAND_IN = _any(r"\bpull request\b", r"\b(?:send|submit|return|hand in)\b[^.!?]{0,60}\b(?:by|before|within) (?:next |the )?(?:\w+day|january|february|march|april|may|june|july|"
                r"august|september|october|november|december|\d+ days|(?:end of the )?week)\b", r"\b(?:spend|take) (?:\w+ ){0,2}more than \d")
_BEFORE_WE_MEET = _any(r"\bbefore (?:we|our|the|your|you|i) (?:\w+ ){0,3}(?:meet\w*|call|interview|talk|speak|schedule)\b")
_SHIELD = r"(?:anti-?virus|(?:windows |microsoft )?defender|virus (?:protection|scanner)|smart ?screen|gatekeeper)"
_SHIELD_OFF = _any(rf"(?<!n't )(?<!not )(?<!never )\b(?:turn(?:ing)? off|disabl(?:e|ing)|switch(?:ing)? off|deactivat(?:e|ing)|pause|uninstall) (?:\w+ ){{0,2}}{_SHIELD}\b",
                   rf"(?<!n't )(?<!not )(?<!never )\b(?:turn|switch) (?:\w+ ){{0,2}}{_SHIELD} off\b",
                   rf"\b{_SHIELD}\b[^.!?]{{0,40}}(?<!n't )(?<!not )(?<!never )\b(?:disable|ignore|turn off|switch off) (?:it|the warning)\b",
                   r"\brun anyway\b", r"\b(?:allow|open|install|run) it (?:anyway|if (?:your|the) (?:computer|laptop|mac|pc|system) (?:blocks|warns))\b")
_THEIR_APP = _any(r"\b(?:install|download)\b[^.!?]{0,40}\b(?:our|this) (?:\w+ )?(?:meeting|interview|video|chat) (?:app|software|tool|client)\b",
                  r"\b(?:need|use) our (?:\w+ )?(?:meeting|interview|video|chat) (?:app|software|tool|client)\b")
_ON_COMPUTER = _any(r"\b(?:open|run|download|install)\b[^.!?]{0,50}\bon (?:your|a) (?:computer|laptop|pc|desktop|machine)\b", r"\bnot on your phone\b",
                    r"\benable (?:editing|content|macros)\b", r"\bonly (?:opens|works|runs) on (?:windows|an? (?:pc|computer|laptop))\b", r"\bpassword[- ]protected (?:file|document|pdf|zip|archive)\b")
_ODD_FILE = _any(r"\bhttps?://[^\s<>\"]{1,300}\.(?:zip|rar|7z|iso|exe|msi|dmg|pkg|scr)\b")
_WINDOWS_ONLY = _any(r"\bonly (?:opens|works|runs) on (?:windows|an? (?:pc|computer|laptop))\b")

# --- a chat app, money, papers ------------------------------------------------------------

_SIGNAL = r"(?:telegram|(?:on|via|using(?: the)?) signal|signal app)"
_ON_CHAT = _any(rf"\b{_SIGNAL}\b", r"\bwhats ?app\b", r"\bt\.me\b", r"\bwa\.me\b")
_STARTS_THERE = _any(
    r"\b(?:start|begin)\b[^.!?]{0,20}\b(?:training|work|onboarding|job)\b", r"\bto (?:start|get started|begin|onboard|accept)\b", r"\bto onboard\b",
    r"\binterviews? (?:is|are|will be|takes place)\b[^.!?]{0,30}\b(?:text|chat|signal|telegram|whats ?app)\b",
    r"\b(?:onboarding|training|hiring|hr) (?:manager|coordinator|supervisor|officer|desk|team)\b[^!?]{0,60}\b(?:telegram|signal|whats ?app)\b",
    r"\b(?:telegram|signal|whats ?app)\b[^.!?]{0,40}\binterview\b")
_CHAT_INTERVIEW = _any(r"\binterviews?\b[^.!?]{0,40}\b(?:on|via|over|through|by) (?:the )?(?:telegram|signal)\b")
_PAY_FIRST = _any(r"\bpay\b[^.!?]{0,40}\b(?:fee|background (?:check|screening))\b", r"\b(?:buy|purchase|pay(?: [$\u00a3\u20ac] ?\d{2,4})? for)\b[^.!?]{0,40}\b(?:licen[cs]e|software|laptop|equipment|starter kit|training(?: kit)?)\b")
_YOU_GET_IT_BACK = _any(r"\bapproved vendor\b", r"\b(?:reimburs\w+|refund\w*|returned|added|paid back|get it back)\b[^.!?]{0,60}\bfirst (?:pay ?check|pay|salary|pay ?cheque|cheque|check|month)\b")
# A company that lets you choose a laptop pays it back too.
_YOUR_CHOICE = _any(r"\b(?:you can|you may|if you)\b[^.!?]{0,30}\b(?:buy|purchase)\b", r"\byour own (?:laptop|computer|equipment)\b")
_UNLOCK = _any(r"\bdeposit [$\u00a3\u20ac]? ?\d[^.!?]{0,30}\bto (?:activate|unlock|start|open)\b")
_PASS_ON = _any(r"\b(?:receive|accept|collect|get)\b[^.!?]{0,60}\b(?:in|into|to|on) your (?:\w+ )?(?:bank )?account\b[^.!?]{0,60}\b(?:forward|transfer|pass|send)\b",
               r"\breceive (?:packages|parcels)\b[^.!?]{0,20}\b(?:at home|at your (?:home|address|place))\b.{0,120}\b(?:re-?ship|ship|forward|send)\b")
_BANK_LOGIN = _any(r"\b(?:send|share|provide|give|reply with|text)\b[^.!?]{0,120}\b(?:bank(?:ing)? (?:login|password|username)|online banking)\b")
_SENDS_ID = _any(r"\b(?:send|share|text|reply with)\b[^.!?]{0,40}\b(?:photo|picture|copy|scan) of your (?:driver'?s? licen[cs]e|passport|id)\b[^.!?]{0,60}\b(?:ssn|social security|sin|bank)\b")

# --- jobs for students ----------------------------------------------------------------------

_CAMPUS = _any(r"\b(?:university|college|campus|students?|professor|prof\.|department|dean)\b")
_YOUR_DETAILS = (
    _any(r"\bfull ?-?(?:legal )?names?\b", r"\binclude their name\b"), _any(r"\byear of study\b", r"\bgraduation year\b", r"\bacademic standing\b"),
    _any(r"\b(?:department|major|program of study|academic program)\b"), _any(r"\b(?:phone|contact|mobile|cell|telephone) numbers?\b", r"\bcontact information\b"),
    _any(r"\b(?:alternat\w+|personal|private) (?:e-?)?mail\b"), _any(r"\b(?:gender|date of birth|your age|name, age)\b"),
    _any(r"\b(?:school|university)(?: student)? e-?mail\b", r"\bemail address\b"))
_OTHER_MAIL = _YOUR_DETAILS[4]
_MAILBOX = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@([\w-]{1,63}(?:\.[\w-]{1,63}){1,4})")
_BY_TEXT = _any(r"\b(?:text|sms|(?:text )?message|email|e-mail)\b[^!?]{0,80}\(?\b\d{3}\)?[ .-]{1,2}\d{3}[ .-]{1,2}\d{4}\b")

# --- a recruiter who names nothing ------------------------------------------------------------

_NAMES_NOTHING = _any(r"\ba (?:new )?(?:role|job|position|opening) (?:you (?:may|might|will) like|(?:matching|that (?:matches|fits)) your (?:preferences|profile|skills))\b",
                      r"\brecruiter (?:has )?(?:reviewed|viewed|saw) your (?:profile|resume) and (?:wants|would like) to\b")
_REPLY_YES = _any(r"\b(?:reply|respond|answer|text)(?: back)?(?: with)? [\"']?(?:yes|ok|okay|y|interested)\b")

# --- a message about these scams ----------------------------------------------------------------

_ABOUT_SCAMS = _any(r"\bfake (?:recruiters?|jobs?|job offers?|offers?)\b", r"\bscam(?:s|mers?)?\b", r"\bin our name\b", r"\b(?:will|would|do|we) never\b")
_NOT_THEIR_OWN = _any(r"\b(?:never|they|scam\w*|fake|fraud\w*|be careful|beware)\b", r"\bpeople (?:are|have|who)\b")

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


def _own_words(text: str) -> str:
    """The text without what it says about scams, when it is about them."""
    if not _ABOUT_SCAMS.search(text):
        return text
    return " ".join(part for part in sentences(text) if not _NOT_THEIR_OWN.search(part))


def _real_task(text: str, talked: bool) -> bool:
    return bool(_HAND_IN.search(text)) and (talked or bool(_YOU_APPLIED.search(text))) and not _BEFORE_WE_MEET.search(text)


def _student_job(text: str, sender: str) -> bool:
    if not (_CAMPUS.search(text) and _JOB.search(text)):
        return False
    details = sum(bool(kind.search(text)) for kind in _YOUR_DETAILS)
    weekly, remote, by_text = (bool(sign.search(text)) for sign in (_WEEKLY, _REMOTE, _BY_TEXT))
    mailboxes = {host.lower() for host in _MAILBOX.findall(text)}
    private = any(host in FREEMAIL for host in mailboxes | {sender})
    elsewhere = bool(sender) and any(_registered_domain(host) != _registered_domain(sender) for host in mailboxes)
    if details >= 3 and (private or by_text) and (weekly or remote):
        return True
    return details >= 4 and remote and bool(_OTHER_MAIL.search(text)) or weekly and remote and (by_text or elsewhere)


def _read(text: str, hosts: list[str], sender: str) -> list[Finding]:
    """At most one warning about this piece. `sender` is the site it was written from, "" when nobody knows."""
    if not (_JOB.search(text) or _HIRING.search(text) or _OFFERS.search(text)):
        return []
    text = _own_words(text)
    unknown = [host for host in hosts if not _on(host, _HIRING_SITES)]
    hiring, offers, found_you = (bool(sign.search(text)) for sign in (_HIRING, _OFFERS, _FOUND_YOU))
    no_interview = bool(_NO_INTERVIEW.search(text)) and not _COME_BY.search(text)
    today, remote, talked = (bool(sign.search(text)) for sign in (_TODAY, _REMOTE, _YOU_TALKED))
    odd_site = any(map(_named_after_hiring, [*unknown, sender]))
    stranger = no_interview or found_you and offers and not talked

    runs = bool(_RUN_IT.search(text)) and (bool(_GET_CODE.search(text)) or any(_on(host, _CODE_SITES) for host in hosts))
    hires_you = offers or bool(_HIRES_YOU.search(text))
    hiring = hiring or hires_you
    if hires_you and _SHIELD_OFF.search(text):
        return _say("shield", sure=True)
    if hiring and (runs and hires_you and not _real_task(text, talked) or _THEIR_APP.search(text) and unknown):
        return _say("code")
    if _BANK_LOGIN.search(text) or offers and (no_interview or remote or today) and _SENDS_ID.search(text):
        return _say("papers")
    if _PAY_FIRST.search(text) and _YOU_GET_IT_BACK.search(text) and not _YOUR_CHOICE.search(text) or remote and _UNLOCK.search(text):
        return _say("pay")
    if _PASS_ON.search(text):
        return _say("mule")
    if _ON_CHAT.search(text) and _STARTS_THERE.search(text) and (offers or no_interview or found_you) or hiring and _CHAT_INTERVIEW.search(text):
        return _say("chat")
    if hiring and (not talked and _ODD_FILE.search(text) or _WINDOWS_ONLY.search(text)):
        return _say("sign")
    if offers and today and odd_site and unknown and not talked:
        return _say("sign", sure=no_interview or found_you)
    if _SIGN_IT.search(text):
        if stranger:
            return _say("sign", sure=today and bool(unknown) and (odd_site or no_interview))
        if offers and unknown and not talked and _ON_COMPUTER.search(text):
            return _say("sign")
        if today and (unknown or sender) and (odd_site or sender in FREEMAIL or _ON_COMPUTER.search(text)):
            return _say("sign")
    if _student_job(text, sender):
        return _say("details")
    pay = _hourly(text)
    if no_interview and (offers or found_you or _REPLY_YES.search(text)):
        return _say("stranger")
    if found_you and offers and not talked and remote and pay >= 60:
        return _say("stranger")
    if _EASY_WORK.search(text) and remote and (pay >= 30 or _DAILY.search(text)) and (found_you or offers or _REPLY_YES.search(text)):
        return _say("easy")
    if remote and _DAILY.search(text) and found_you and _REPLY_YES.search(text):
        return _say("easy")
    if _NAMES_NOTHING.search(text) and _REPLY_YES.search(text) and not hosts:
        return _say("nameless")
    return []


def text_job_findings(text: str, hosts: list[str], found: list[Finding] = ()) -> list[Finding]:
    """At most one warning for a text message, or for a picture of any message. `found` is what
    the other checks said, so that nothing is said twice."""
    if any(f.title in _SAID_ALREADY for f in found):
        return []
    return _in_pieces(lambda piece: _read(piece, hosts, ""), _flat(text), _LETTER)


def email_job_findings(email: ParsedEmail, hosts: list[str], found: list[Finding] = ()) -> list[Finding]:
    """At most one warning for an email. `hosts` are the sites it sends you to."""
    if any(f.title in _SAID_ALREADY for f in found):
        return []
    for _, text, sender in _parts(email):
        text = reveal(text)[0]
        # A newsletter has many jobs in it, and colleagues do share projects and contracts.
        if _MAILING.search(text) and _has_own_site(email, sender):
            continue
        said = _in_pieces(lambda piece: _read(piece, hosts, sender), text, _LETTER)  # noqa: B023 (used at once)
        if said and not (_own_company(email, sender) and said[0].title != _SAY["details"][0]):
            return said
    return []

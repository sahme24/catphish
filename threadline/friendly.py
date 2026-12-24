"""A calm tip under a friendly text from a number the reader may not know.

Some scams open with nothing but a friendly hello and ask for money weeks
later. A real friend sends the same words, so this is never a warning sign: it
adds nothing to the score and doesn't change the result. It is only for a
result of "Nothing found", and only for a text that opens the way a stranger
does and holds nothing else: no link, code, company, errand, demand or threat.
A tip that is missing does no harm and a wrong one does, so when in doubt
there is none.
"""

from __future__ import annotations

import re

from .stories import _KNOWN_NAME

TIP = {
    "title": "Don't know this number?",
    "text": "You don't have to answer. Some scams start with a friendly chat and only ask for money weeks later.",
}

_LONGEST = 500       # shorter than the opening kept of a long text
# Many of these are screenshots, so the sender, the clock and the date can be
# in the text, and a "|" can stand for an I.
_PHONE = re.compile(r"\b(?:today|yesterday|(?:sun|mon|tue|wed|thu|fri|sat)\w*,? \w{3,9} \d{1,2}),? (?:at )?\d{1,2}:\d\d(?: ?[ap]m)?\b|\+?\(?\d(?:[ ().\u2010-\u2015-]{0,3}\d){9,14}(?!\d)|\b20[2-4]\d\b", re.I)

# How a stranger opens: is this you, how are you, do you remember me, wrong
# number, nice to meet you, shall we. Only a text with one of these can get the
# tip, because a list of what to keep out never covers every notice or threat.
_AN_OPENER = re.compile(
    r"\bhow (?:are|r|have|'ve|was|is|'s|about) (?:you|u|your|it|things|everything|life|the weather)\b|\bhow(?:'s| is|'ve) (?:you|your|it|things|everything|life|the)\b|"
    r"\bhow old are you\b|\bwhat(?:'s| is) up\b|\bwhat(?:s up| are (?:you|u) (?:doing|up to)| have you been)\b|"
    r"\bis (?:this|that) (?!the\b|a\b|for\b|about\b)[^.!?]{2,40}\?|\b(?:who|whose) (?:is|are|'s) (?:this|you|using)|\b(?:still|using|save|saved) (?:your|this|my|the) (?:number|contact)|"
    r"\b(?:do|did|don't|didn't) you (?:still )?(?:remember|recogni[sz]e|know|save|like|enjoy|play|have)\b|\bremember me\b|\blong time\b|\bbeen (?:ages|a while)\b|"
    r"\b(?:heard|talked|spoken|seen) (?:from |to )?(?:you|each other)\b|\bwe(?:'ve)? (?:once )?(?:met|talked|spoke|exchanged|chatted)\b|"
    r"\b(?:got|gave me|saw|found|have|had|saved|lost) (?:your|this|the wrong) (?:number|contact|profile|name)\b|\bmy (?:contacts|address book|phone ?book)\b|"
    r"\bsave my (?:\w+ ){0,3}number\b|\bhow we met\b|\bbother you\b|\brun something by you\b|\bthinking of you\b|\bcatch up\b|\btime to (?:chat|talk)\b|\bconnect with you\b|"
    r"\bwrong (?:number|person|message)\b|\b(?:nice|great|good|lovely|pleased?) (?:to meet|meeting|to e-?meet|to know)\b|"
    r"\b(?:i'm|i am|my name is|it's|this is) (?-i:[A-Z][a-z]+)\b[^?]*\?|"
    r"\bare (?:you|u|we) (?:still |also |all )?(?:free|busy|there|awake|up|ok(?:ay)?|around|on|coming|going|eating|meeting|available|single|from|in|at|mr|mrs|ms|(?-i:[A-Z]\w+))\b|\b(?:you|u) (?:there|home|up|awake)\?|"
    r"\b(?:want|wanna|would you like|care|fancy|shall we|can we|let's|lets|let us)\b[^.!?]{0,60}\b(?:coffee|tea|drinks?|dinner|lunch|brunch|eat|food|restaurant|golf|tennis|yoga|hik\w+|walk|movie|chat|talk|meet|friends)\b|"
    r"\b(?:golf|coffee|dinner|lunch|drinks) (?:today|tonight|tomorrow|sometime)\b|\bwhen (?:are|will) you (?:coming|be back|free)\b|\bnew (?:here|in (?:the )?(?:city|town|area))\b|\bjust moved here\b|"
    r"\b(?:have a|hope you|wish\w* you)\b[^.!?]{0,30}\b(?:good|great|nice|lovely|wonderful|beautiful|carefree|best|slept|happy)\b|"
    r"^\W*(?:hi|hey+|hello|hiya|good (?:morning|afternoon|evening|night)|allo|coucou|salut|bonsoir)(?: there| dear| friend| you)?\W*$|"
    r"\bcomment (?:\u00e7a va|vas[- ]tu|allez[- ]vous|tu vas)|(?<!\w)\u00e7a va\b|\bquoi de neuf|\bfait (?:un bail|longtemps)|\btu (?:te souviens|fais quoi|es l\u00e0|es libre)|\best[- ]ce que c'est\b|"
    r"\btromp\w+ de num\u00e9ro|\bmauvais num\u00e9ro|\bde te rencontrer|\benchant\u00e9e?\b|\bbelle journ\u00e9e", re.I)
# What companies, clinics and schools text about, and how their texts end.
_NOT_A_CHAT = re.compile(
    r"\d{4}|https?:|www\.|\w@\w|[$\u20ac\u00a3]|^\W{0,4}[A-Z][\w&'. -]{2,40}: |"
    r"(?i:\b(?:reply|text|txt) (?:with )?\W?(?:stop|help|yes|no|end|[ync1-9])\b|\b(?:msg|data) rates?\b|"
    r"\b(?:unsubscribe|opt[ -]?out|orders?|parcels?|packages?|deliver\w*|couriers?|shipp\w+|tracking|refunds?|invoices?|"
    r"receipts?|balance|appointments?|appt|reservations?|bookings?|prescriptions?|pharmacy|clinic|dentist|accounts?|"
    r"passwords?|passcode|codes?|log ?in|verif\w+|subscriptions?|member(?:s|ship)?|customers?|coupons?|promo|sale|offers?|"
    r"reminder|families|parents|students|interviews?|applications?|positions?|salary|hiring|recruit\w*|survey|vot(?:e|ers?|ing)|"
    r"donat\w+|for free|free (?:\w+ )?(?:gifts?|trial|packs?|quote|estimate|entry|samples?)|"
    r"commandes?|colis|livraisons?|factures?|rendez-vous|rdv|comptes?|mot de passe|rappel)\b)")
# How an office, a crew or a sales desk writes, even without naming itself.
_A_NOTICE = re.compile(
    r"\b(?:our|we (?:will|are|have|tried|noticed|miss|need|can)|we'(?:ll|re|ve|d)|"
    r"your (?:\w+ ){1,2}(?:is|are|has|have|was|were|will|expires?|ends?)|ready|due|delayed|cancell?ed|suspended|approved|expire\w*|"
    r"reschedul\w+|in stock|office|teams?|desk|crew|technician|driver|library|school|classes|feedback|visit|shop(?:ping)?|store|"
    r"warranty|insurance|results|(?:call|contact) (?:us|back|now|me)|this is [\w ]{2,30}(?: from| at| with|,? your)|"
    r"nos|notre|nous (?:avons|sommes)|votre (?:\w+ ){1,2}(?:est|sera|a \u00e9t\u00e9))\b", re.I)
# A copied email is not a text from a number.
_EMAIL_LINES = re.compile(r"^\W*to me\b|^\s*(?:thanks|thank you|cheers|merci),?\s*\n?\s*[A-Z]\w+\s*\Z", re.I | re.M)
_AN_EMAIL = re.compile(r"\b(?:subject:|inbox|dear (?:sir|madam|mr|mrs|ms|[A-Z]\w+,)|(?:kind|best|warm) regards|regards,|"
                       r"sincerely|attached|attachment|objet :|cordialement)", re.I)
# A link the scanner doesn't count as one: a bare number address, or a dot spelled out.
_HIDDEN_LINK = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}|\w ?(?:\(?\bdot\b\)?|\. |[\[(]\.[\])]|[\u2024\uff0e\u3002]| ?\.) ?(?:com|net|org|info|top|xyz|ca|co|shop|site|online|club|vip|love|live|link|app)\b", re.I)
# A demand, money or a threat is nothing friendly, and this tip would play it
# down: "weeks later" is wrong when somebody wants something today.
_NOT_FRIENDLY = re.compile(
    r"\b(?:pay\w*|paid|money|cash|cheques?|checks?|a fine|fined|fees?|rates?|dollars|bucks|loans?|invest\w*|crypto|bitcoin|"
    r"banks?|cartels?|escorts?|brothel|girls|ssn|sin number|police|lawyer|sue|kill\w*|hurt|consequences|"
    r"wast(?:ed|ing)|sex\w*|nudes?|sugar|argent|payer|dette|"
    r"send|lend|borrow|spot me|cover|need\w*|help|funds?|rent|bills?|cards?|wire|e-?transfer|venmo|zelle|western union|"
    r"urgent\w*|emergency|accident|hospital|arrest\w*|jail|bail|warrant|prize|won|win|toll|gold|trading|inheritance|savings|fortune|owe\w*|"
    r"photos?|pictures|pics|videos?|watching|recorded|harm\w*|find you|know where|regret|sorry if|or (?:i|we|else)|last chance|"
    r"(?:don't|do not|never) (?:tell|call|ignore)|your (?:son|daughter|kids?|child\w*|wife|husband|family|house|home|boss)|"
    r"answer (?:me|now)|do (?:what|as) (?:i|we)|come out(?:side)?|envoie\w*|aide|urgence|besoin)\b", re.I)
# Asking for something, telling someone what to do, or hinting at harm.
_A_DEMAND = re.compile(
    r"\b(?:can|could|will|would) (?:you|u)\b(?! (?:like|love|be back|come|join|have time))|\b(?:kindly|please|pls|plz|must|favou?rs?|mind \w+ing|asap|immediately|today or|by (?:tonight|tomorrow|today))\b|"
    r"\b(?:chip in|top ?up|cash app|front me|grab|buy|purchase|cosign|deposit|vouchers?|tickets?|wallet|stolen|stuck|trouble|broke|short on|surgery|tight|between us|secret|quiet|be nice to me)\b|"
    r"\bi(?:'ll| will| know (?!you)| still have|'m coming| am coming|'m going to| am going to|'d hate)\b|\bwe(?: have your|'ve got| know)\b|\byou(?:'d)? better\b|\byou(?:'ll| will) be\b|\bthe one (?:who|that)\b|\byou(?:'re| are) (?:going to|gonna)\b|"
    r"\b(?:dont|don't|do not|never|stop) (?:tell|call|ignore|make|block|be|try|move|lie)\b|\bhappen to\b|\bwatch (?:your|ur)\b|\boutside your\b|\bfind (?:you|u)\b|\bsee you soon\b|\bor (?:else|the)\b|\blast (?:warning|chance)\b|"
    r"\brembours\w*|\bregrett\w*|\bgueule\b|\bsinon\b|\b(?:peux|pourrais|veux)-tu\b|\bs'il (?:te|vous) pla[i\u00ee]t\b|\bje (?:sais|vais|te rembourse)\b|\btu (?:me dois|habites|r\u00e9ponds)\b|\bpr[\u00ea\u00e9]te\w*|\bprete[rsz]?\b|\bd[\u00e9e]panne\w*|\bvirement|\bpiasses?\b|\bach\u00e8te\w*|\bcartes?\b|\bphotos?\b", re.I)
# Somebody with a job to do: a time, a date, a visit, "it's the plumber".
_AN_ERRAND = re.compile(
    r"\b(?:votre|vos|staff|meeting room|room \d|daycare|garderie|reception|manager|clinic|dentist|vet|plumber|electrician|\u00e9lectricien|mechanic|tailor|roofers?|cleaning(?! up)|service|session|inspection|confirm\w*|remind\w*|rappel|"
    r"thank(?:s| you) for (?!your (?:kind|under|reply|patien))|closed|ferm\u00e9e?|open (?:until|from|for)|pick ?up|drop (?:by|off)|arrive[sd]?|scheduled?|booked|renews?|moved to)\b|"
    r"\b(?:it's|this is|i'm|i am|c'est|ici) (?:the|your|la|le|ton|ta|votre|l')|\b(?:landlord|superintendent|plombier|concierge)\b|\b(?:the|your) \w+ (?:is|are|will|has) (?:ready|closed|booked|confirmed|cancell?ed|on|in|at|here|now|be)\b|"
    r"\b(?:at|by|from|before|after|until|between) \d{1,2}(?::\d\d)?\b(?! (?:years?|people|friends))|\b[\u00e0a] \d{1,2} ?h\b", re.I)
# These want something today, so "weeks later" is wrong: the numbers that came to your phone,
# a family member's or friend's new number, or a move to another chat app.
_WANTS_IT_NOW = re.compile(
    r"\b(?:numbers|digits|chiffres|num\u00e9ros)\b.{0,60}\b(?:came|come|sent|got|get|arrived?|reached|received|popped|phone|re\u00e7us?|arriv\u00e9s?|t\u00e9l\u00e9phone)\b|"
    r"\b(?:came|sent|got|arrived|reached|received|re\u00e7u|arriv\u00e9)\b.{0,60}\b(?:numbers|digits|chiffres)\b|"
    r"\b(?:read|forward|tell|give|dis|donne|lis|transf\u00e8re)[- ](?:it |them |that |les |le )?(?:to )?(?:me|moi)\b|"
    r"\b(?:new|different|temporary|other|nouveau|autre) (?:\w+ )?(?:number|num\u00e9ro|phone|t\u00e9l\u00e9phone)\b|\bchang\w+ (?:de |my |of )?(?:numbers?|num\u00e9ro)\b|"
    r"\b(?:whats ?app|telegram|signal|wechat|viber|snapchat|snap|discord|messenger|skype|kik|imo|zangi)\b|\bon line\b", re.I)
_BLOCKED = (_WANTS_IT_NOW, _NOT_A_CHAT, _A_NOTICE, _AN_ERRAND, _AN_EMAIL, _HIDDEN_LINK, _NOT_FRIENDLY, _A_DEMAND, _KNOWN_NAME)


def tip_for(case) -> dict | None:
    """The tip for a scanned text whose result is "Nothing found", or None."""
    if case.kind != "sms" or case.urls:
        return None
    sender = str(case.headers.get("from_addr") or "")
    if sender and ("@" in sender or len(re.sub(r"\D", "", sender)) < 10):
        return None     # a company's short number, a name or an email address
    text = str(case.body_preview or "")
    if len(text) > _LONGEST or _EMAIL_LINES.search(text):
        return None     # before the spaces go, or a long gap could hide an ending that was cut
    text = " ".join(text.replace("\u2019", "'").replace("|", "I").split())
    text = _PHONE.sub(" ", text)
    if not _AN_OPENER.search(text) or any(p.search(text) for p in _BLOCKED):
        return None
    return dict(TIP)

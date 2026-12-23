"""A calm tip under a friendly text from a number the reader may not know.

Some scams open with nothing but a friendly hello and ask for money weeks
later. A real friend sends the same words, so this is never a warning sign: it
adds nothing to the score and doesn't change the result. It is only for a
result of "Nothing found", and only for a text that sounds like one person
chatting to another: no link, code, company, order, money or threat.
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
_PHONE = re.compile(r"\+?\(?\d(?:[ ().\u2010-\u2015-]{0,3}\d){9,14}(?!\d)|\b20[2-4]\d\b")
# Somebody says hello, talks about themselves, or asks you something.
_A_PERSON = re.compile(
    r"\b(?:hi|hey+|hello|hiya|howdy|good (?:morning|afternoon|evening|night)|bonjour|bonsoir|salut|all[o\u00f4]|coucou)\b|"
    r"\b(?:i|im|my|je|moi|mon|ma)\b|\bj'|\b(?:you|u|we|us|let's|tu|vous|on)\b[^.!?]{0,80}\?|"
    r"\b(?:are|do|did|can|could|would|will|have|how|what|when|where|who) (?:you|u|we)\b", re.I)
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
_AN_EMAIL = re.compile(r"\b(?:subject:|inbox|dear (?:sir|madam|mr|mrs|ms|[A-Z]\w+,)|(?:kind|best|warm) regards|regards,|"
                       r"sincerely|attached|attachment|objet :|cordialement)", re.I)
# A link the scanner doesn't count as one: a bare number address, or a dot spelled out.
_HIDDEN_LINK = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}|\w ?(?:\(?\bdot\b\)?| \. |\[\.\]) ?(?:com|net|org|info|top|xyz|ca|me|co|shop|site)\b", re.I)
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
_BLOCKED = (_NOT_A_CHAT, _A_NOTICE, _AN_EMAIL, _HIDDEN_LINK, _NOT_FRIENDLY, _KNOWN_NAME)


def tip_for(case) -> dict | None:
    """The tip for a scanned text whose result is "Nothing found", or None."""
    if case.kind != "sms" or case.urls:
        return None
    sender = str(case.headers.get("from_addr") or "")
    if sender and ("@" in sender or len(re.sub(r"\D", "", sender)) < 10):
        return None     # a company's short number, a name or an email address
    text = str(case.body_preview or "")
    if len(text) > _LONGEST or re.search(r"(?m)^\W*to me\b", text):
        return None     # before the spaces go, or a long gap could hide an ending that was cut
    text = " ".join(text.replace("\u2019", "'").replace("|", "I").split())
    # Moving the chat to WhatsApp is part of it, so that name doesn't count.
    text = _PHONE.sub(" ", re.sub(r"\bwhats ?app\b", " ", text, flags=re.I))
    if not _A_PERSON.search(text) or any(p.search(text) for p in _BLOCKED):
        return None
    return dict(TIP)

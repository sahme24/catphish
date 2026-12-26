"""A screenshot of an email that is open on a phone.

There is often no link in it, only a button, and most don't show the sender's address
(shown_sender.py reads it where they do). So what counts is the letter itself. Rules made
for emails read it here, next to the ones for text messages, and only for a picture that
shows an email. Shops and clinics write things in an email that would be odd in a text.
Those are left alone only when nothing is asked of you, since a scammer can borrow every
other word.
"""

from __future__ import annotations

import re
from dataclasses import replace
from itertools import islice

from .disguise import reveal
from .email_tricks import email_tricks, wants_an_update, without_tales
from .imposters import imposter_findings
from .known_numbers import CALLS, as_links
from .letters import letter_findings
from .models import WARN, Finding
from .parser import ParsedEmail
from .stories import _CHAT_APP, _EMAIL_PHONE, _JOB_STORY, _STORIES, _any, _flat, email_story_findings, sentences, vouched_for
from .urlscan import _registered_domain, bare_links

_TOP = 16           # lines: a long subject takes four or five of them
_FOOT = 220         # characters: the buttons under an email

# Icons beside these words are read as a few loose letters.
_NOISE = r"\W{0,3}(?:\w{1,3}\W{0,3}){0,3}"
_BOX = r"(?:(?:all )?inbox(?:es)?|bo[i\u00ee]te de r[e\u00e9]ception|r[e\u00e9]ception)"
# Mail: the way back to the inbox, and "To: Jordan Reyes >". A new text message has "To:" too, mostly with a number.
_BACK = re.compile(rf"\W{{0,4}}{_BOX}\b{_NOISE}", re.I)
_TO = re.compile(r"\W{0,3}(?:to|[\u00e0a]) ?: ?[^\d\n:@]{2,50}[>\u00bb\u203a]\W{0,3}", re.I)
_NEW_TEXT = re.compile(r"\W{0,3}(?:new|nouveau) (?:i?message|texte)\b\W{0,3}(?:cancel|annuler)?\W{0,3}", re.I)
# Gmail: "to me" under the sender, "Inbox" beside the subject, and three buttons at the end. Outlook: "To: You".
_TO_ME = re.compile(r"(?:\W{0,3}\w{0,3}\W{1,3})?(?:to ?me|[\u00e0a] ?moi|(?:to|[\u00e0a]) ?:? ?(?:you|vous))\b(?:\W{0,3}\w{0,2}){0,4}\W{0,3}", re.I)
_LABEL = re.compile(rf"[^\n]{{0,120}}\b{_BOX}\b\W{{0,3}}(?:\w{{1,2}}\W{{0,2}}){{0,2}}", re.I)
_BUTTONS = re.compile(r"[^\w\n]{0,4}(?:\w{1,2}[^\w\n]{1,3})?(?:(?:reply|reply all|forward|r[e\u00e9]pondre|r[e\u00e9]pondre [\u00e0a] tous|"
                      r"transf[e\u00e9]rer)\b[^\w\n]{0,4}(?:\w{1,2}[^\w\n]{1,3})?){1,3}", re.I)
_LAST = (re.compile(r"\breply all\b|\br[e\u00e9]pondre [\u00e0a] tous\b", re.I), re.compile(r"\bforward\b|\btransf[e\u00e9]rer\b", re.I))


# "PayPal 9:41 AM" and "PayPal 3 hours ago": the name, and when it came.
_SENT_AT = re.compile(r"\W{0,9}\b(?:\d{1,2}[:.h]\d\d\b.*|\d{1,2} ?(?:h|hours?|m|min(?:ute)?s?|d|days?|heures?|jours?)(?: ago)?\b.*|yesterday\b.*|hier\b.*|il y a\b.*|"
                      r"(?:mon|tues|wednes|thurs|fri|satur|sun)day\b.*|(?:jan|feb|f[e\u00e9]v|mar|apr|avr|ma[iy]|jun|juin|jul|juil|aug|ao[u\u00fb]|sep|oct|nov|d[e\u00e9]c)[a-z\u00fb\u00e9]{0,6}\.? \d{1,2}\b.*|"
                      r"\d{1,2}[/.-]\d{1,2}(?:[/.-]\d{2,4})?\b.*)$", re.I)


def name_on_top(text: str) -> str:
    """The sender's name in a screenshot of an open email: the line above "To: you" or "to me". "" when it isn't clear."""
    lines = [line for raw in text.split("\n") if (line := " ".join(raw.split()))][:_TOP]
    to = next((at for at, line in enumerate(lines) if _TO.fullmatch(line) or _TO_ME.fullmatch(line)), 0)
    if not to or not words_of_email(text):
        return ""
    # Outlook has the time on a line of its own between the two.
    return next((name for line in reversed(lines[max(0, to - 2):to]) if (name := re.sub(r"^\W+|\W+$", "", _SENT_AT.sub("", line[:200]))[:80])), "")


# "Pick it up at the counter": a raffle. A fake prize can't be fetched anywhere, and has a fee.
_FETCH_IT = _any(
    r"\b(?:pick (?:it|them|this|that|your \w+(?: \w+)?) up|pick up (?:it|the|your)|collect (?:it|your|the)|come (?:by|in|and get|to)|stop by|drop (?:by|in)|swing by|fetch it)\b[^.!?]{0,60}"
    r"\b(?:counter|desk|store|shop|school|arena|rink|library|church|hall|club|gym|booth|market|cafe|caf\u00e9|office)\b",
    r"\b(?:passe[rz]|venez|venir|r[e\u00e9]cup[e\u00e9]re[rz])\b[^.!?]{0,60}\b(?:comptoir|boutique|magasin|[e\u00e9]cole|ar[e\u00e9]na|biblioth[e\u00e8]que|[e\u00e9]glise|accueil|secr[e\u00e9]tariat|librairie|caf[e\u00e9]|gymnase|bureau)\b")
_WITH_A_FEE = _any(r"\b(?:fees?|pay|payment|deposit|tax(?:es)?|insurance|customs|shipping|gift ?cards? (?:code|number)|wire|transfer (?:the|a|your)|bitcoin|crypto\w*|bank (?:details|account|info\w*)|card number|"
                   r"frais(?! ni)|payer|paiement|taxes?|douanes?|livraison)\b")


def fetch_it_yourself(told: list[Finding], words: str, sites: list[str]) -> bool:
    """Whether the story is a prize that waits at a counter near you, with no link and no fee."""
    return bool(told) and _STORIES["prize"][2] in told[0].detail and not sites and bool(_FETCH_IT.search(words)) and not _WITH_A_FEE.search(words)


def without_app(letter: str) -> str:
    """An email's words without those of the app around them, once it's clear that it is one."""
    return words_of_email(letter) or letter


def words_of_email(text: str) -> str:
    """The subject and the message in a screenshot of an open email, without the words
    of the app around them. "" for any other picture, and when it isn't clear."""
    lines = [" ".join(line.split()) for line in text.split("\n")]
    top = [at for at, line in enumerate(lines) if line][:_TOP]
    to = [at for at in top if _TO.fullmatch(lines[at])]
    back = [at for at in top[:3] if _BACK.fullmatch(lines[at])]
    me = [at for at in top if _TO_ME.fullmatch(lines[at])]
    label = [at for at in top if _LABEL.fullmatch(lines[at])]
    end = text[-_FOOT:]
    buttons = all(word.search(end) for word in _LAST)
    if any(_NEW_TEXT.fullmatch(lines[at]) for at in top[:4]) or not (to or back or bool(me) + bool(label) + buttons >= 2):
        return ""
    own = {*to[:1], *back[:1], *me[:1]}
    if buttons:
        own |= {at for at in range(len(lines) - 8, len(lines)) if at >= 0 and _BUTTONS.fullmatch(lines[at])}
    if label and label[0] not in own:       # "Your order has shipped Inbox"
        lines[label[0]] = re.sub(rf"\W*\b{_BOX}\b[^\n]*$", "", lines[label[0]], flags=re.I)
    return "\n".join(line for at, line in enumerate(lines) if at not in own).strip()


# ---- a password that runs out, but may stay the same ------------------------

_RUNS_OUT = r"(?:expir\w*|(?:due|set|up) for (?:renewal|reset)|(?:runs?|ran) out|de-?activat\w*|out of date)"
# Not "your password no longer expires", "the expiration policy is retired" or the passcode of a door.
_REALLY = r"(?<!no longer )(?<!never )(?<!n't )(?<!not )"
_NO_RULE = r"(?! (?:polic(?:y|ies)|rules?|periods?)\b)"
_PASSWORD_ENDS = _any(rf"\b(?:pass ?words?|log-?in|mots? de passe)\b.{{0,120}}\b{_REALLY}{_RUNS_OUT}\b{_NO_RULE}", rf"\b{_REALLY}{_RUNS_OUT}\b{_NO_RULE}.{{0,120}}\b(?:pass ?words?|mots? de passe)\b")
_KEEPS_IT = _any(r"\b(?:keep|retain|maintain|re-?use|re-?activate|activate|confirm|continue(?: \w+){0,3} (?:with|using|use)|use)"
                 r" (?:(?:my|your|the|using|to|with) ){0,3}(?:same|current|existing|old|present) (?:e-?mail |mailbox |webmail )?(?:pass ?word|passcode|credentials)\b",
                 # A button that says "Keep password", not "keep your password safe".
                 r"\bkeep (?:my )?pass ?word\b(?! (?:safe|secret|private|secure|confidential|handy|in|to|and|for|where|out|from|reset)\b)",
                 r"\b(?:conserve[rz]|garde[rz]|r[e\u00e9]utilise[rz]|maint(?:enir|enez)) (?:(?:mon|votre|le|ce) )?(?:m[e\u00ea]me mot de passe|mot de passe (?:actuel|existant))\b")
# "If you didn't ask for this, you can keep using your current password", and "until then".
_NO_CHANGE = re.compile(r"\b(?:did(?:n't| not)|do(?:n't| not)|have(?:n't| not)|never|un ?less|if this was(?:n't| not)|no longer|cannot|can(?:'t|not)|not)\b"
                        r"[^.!?]{0,80}$", re.I)
_TILL_THEN = re.compile(r"[^.!?]{0,30}\b(?:until|till|for now|in the meantime|(?:along|together) with|to (?:sign|log) in and|and then|when you|first|before (?:you|picking|choosing|setting))\b", re.I)


_FOR_NOW = re.compile(r"\b(?:for now|until then|till then|meanwhile|in the meantime|jusque-l[a\u00e0]|pour l'instant|entre-temps)\b[^.!?]{0,60}$", re.I)


def _same_password(text: str) -> list[Finding]:
    """Who really runs your email wants a new password, never the old one again."""
    if not _PASSWORD_ENDS.search(text):
        return []
    for keep in _KEEPS_IT.finditer(text):
        before = max(0, keep.start() - 120)
        if _NO_CHANGE.search(text, before, keep.start()) or _FOR_NOW.search(text, before, keep.start()) or _TILL_THEN.match(text, keep.end()):
            continue
        return [Finding(
            WARN, "Lets you keep a password that runs out",
            "It says a password is about to stop working, and that you can keep the same one with its button. Whoever runs "
            "your email doesn't offer that. The page behind it takes your password. Change it in your mail settings instead.",
            weight=30, category="content")]
    return []


# Reading a picture takes a capital I that stands alone for an upright line: "| have access to your device".
_AN_I = re.compile(r"(?<![^\s\"'(])\|(?=['\u2019]?\s?[a-z])")


def _told(message: str, name: str, address: str) -> list[Finding]:
    letter = ParsedEmail(from_display=name, from_addr=address.lower(), reply_to="", return_path="", subject="", date="", sender_ip="",
                         spf="unknown", dkim="unknown", dmarc="unknown", spf_detail="", dkim_detail="", dmarc_detail="",
                         body_text=message, pages=(), body_seen=message)
    return letter_findings(letter) or email_story_findings(letter, [], False) or imposter_findings(letter, [])


def email_findings(message: str, name: str = "", address: str = "", sure: bool = True) -> list[Finding]:
    """At most one warning about the words of an email in a screenshot. The name and the address are the sender's, if it shows
    them. `sure` is False when nothing around the words says that it is an email."""
    message = without_tales(_AN_I.sub("I", reveal(message[:20_000])[0]), by_phone=True)
    # Whoever calls the number on a company's own site reaches that company.
    message = as_links(message)[0]
    found = _told(message, name, address)
    if address:         # Letters can be read wrong, so an address never makes a warning smaller.
        found = [*found, *_told(message, name, "")]
    words = _flat(message)
    said = [f for f in (*found, *_same_password(words), email_tricks(words, sure=sure, known=calls_the_company(words))) if f and f.weight]
    return sorted(said, key=lambda f: -f.weight)[:1]


# Shops and newsletters say these things in most of their emails, and an email is long enough to
# hold both halves of a story by chance. The first ones prove nothing there, the others a little.
_ONLY_IN_TEXTS = frozenset((
    "Account problem with an unknown link", "\"Wasn't you?\" with an unknown link", _JOB_STORY))
_LITTLE = frozenset((
    "Common scam story with a link", "Threat to cut you off", "Prize you didn't enter for", "Parcel with an unknown link",
    "Payment to sort out with an unknown link", "Money on offer with an unknown link"))
# Few ordinary emails tell these two next to a strange link.
_STILL_COUNT = tuple(f"It talks about {_STORIES[key][2]} " for key in ("parcel", "refund"))
# "irs-rebate-portal.example": shops hardly ever have such a name, and scam sites often do.
_MADE_UP = re.compile(r"(?=.*-)(?:.*-.*-|.*(?:secur|verif|valid|log-?in|sign-?in|auth|claim|refund|rebate|sync|updat|account|support|confirm|release|recover|unlock|billing|payment|portal|"
                      r"service|alert|wallet|renew|reward|bonus|deliver|parcel|track|share ?point|one ?drive|docu ?sign|drop ?box))")


# "Verify your identity at https://larkfield.example": a shop puts its links behind buttons and pictures.
_OF_YOURS = r"(?:verification|validation|payment|security|identity|account|activation|renewal|delivery|claim|log-?in|sign-?in)"
_DO_IT = (r"(?:(?:re-?)?(?:verify|confirm|update|restore|review|validate|activate|unlock|authenticate|schedule)|re-?set|apply|enroll?|(?:re-?)?claim|collect|pay|acknowledg\w*|reinstate|undo|make (?:a |the |your )?payment|re-?route|nominate|deposit|renew|cancel|sign ?in|log ?in|recover|secure|accept|"
          rf"settle|resolve|submit|redeem|check|receive|release|unblock|fix|avoid|complete (?:\S{{1,20}} ){{0,2}}{_OF_YOURS}|action (?:is )?(?:required|needed)|"
          r"(?:r[e\u00e9]-?)?(?:v[e\u00e9]rifi|confirm|valid|activ|initialis|renouvel|s[e\u00e9]curis|d[e\u00e9]pos|d[e\u00e9]bloqu|r[e\u00e9]cup[e\u00e9]r|r[e\u00e9]clam|annul|pay|accept|r[e\u00e9]gl)e[rz]|"
          r"mett(?:ez|re) [\u00e0a] jour|rece(?:voir|vez)|[e\u00e9]viter|(?:connectez|identifiez|inscrivez)-vous|(?:se|vous) connecter)")
_VERB = re.compile(rf"\b(?:(?P<do>{_DO_IT})|(?P<press>click|tap|press|follow|clique[rz]|suive[rz])|"
                   r"(?P<see>visit|open|go to|head to|use|visite[rz]|ouvre[rz]|alle[rz]|acc[e\u00e9]de[rz]|rendez-vous))\b", re.I)
# From the verb to the link: the rest of the sentence, and perhaps a short one more ("You have 24 hours.").
# The point in "$45.50" doesn't end it.
_UP_TO_IT = re.compile(r"(?:[^.!?]|\.(?=\d)){0,110}[.!?:]?\s*(?:[^.!?]{5,70}[.!?:]\s*)?(?:(?:link|lien)\s?)?[:.>\u2013-]{0,5}\s*", re.I)
# "Visit our site at ..." is in many emails, so there has to be a "to restore your access" too.
_WHAT_FOR = re.compile(rf"[^.!?]{{0,60}}\b(?:to|and|so|or|pour|et|sinon) (?:[^\s.!?]{{1,15}} ){{0,3}}(?:{_DO_IT}|keep|stays?|continue|protect|lose|garder|r[e\u00e9]activer)\b", re.I)
_AFTER_IT = re.compile(rf"\s*(?:[-:\u2013,.]\s*)?(?:[^.!?]{{5,70}}[.!?:]\s*)?(?:please |kindly |veuillez |to |pour )?(?:[^\s.!?]{{1,15}} ){{0,2}}{_DO_IT}\b", re.I)
# The links at the end that every email has.
_SMALL_PRINT = re.compile(r"\b(?:privacy|preferences?|unsubscrib\w*|terms|polic(?:y|ies)|notifications?|e-?mail settings|opt[- ]?out|browser|follow us|copyright|photos?|pictures?|"
                          r"confidentialit\w*|pr[e\u00e9]f[e\u00e9]rences|d[e\u00e9]sabonn\w*|help (?:cent(?:er|re)|page|desk)|support cent(?:er|re)|contact us|questions?|faqs?|about us|learn more|more info\w*|"
                          r"read more)\b|\u00a9", re.I)
_LINK = re.compile(r"(?:https?:\s?/\s?/\s?|\bwww\.)(?P<host>[^\s<>\"')\]/?#:]{1,253})[^\s<>\"')\]]{0,2000}", re.I)


def _told_to_use(before: str, after: str) -> bool:
    """Whether the words around a link are what the email wants you to do with it."""
    for verb in reversed(list(_VERB.finditer(before))):
        between = before[verb.end():]
        if not _UP_TO_IT.fullmatch(between):
            continue
        # "Update your email preferences at" is small print. So is "To unsubscribe, click".
        around = between if verb["do"] else re.split(r"[.!?]\s", before[:verb.start()])[-1] + between + re.split(r"[.!?]\s", after, maxsplit=1)[0]
        if not _SMALL_PRINT.search(around) and (not verb["see"] or _WHAT_FOR.match(after)):
            return True
    behind = _AFTER_IT.match(after)
    return bool(behind) and not _SMALL_PRINT.search(before[-60:]) and not _SMALL_PRINT.search(after[:behind.end() + 40])


def _links_in(words: str, sites: list[str]):
    """The links written out in `words`. A picture often shows one with no http or www in front: "marlbrook.example/login"."""
    bare = sorted({site.lower() for site in sites if site}, key=len, reverse=True)
    if not bare:
        return _LINK.finditer(words)
    return re.finditer(rf"{_LINK.pattern}|(?<![\w@./:-])(?P<bare>{'|'.join(map(re.escape, bare))})(?![\w@-]|\.\w)(?:/[^\s<>\"')\]]{{0,2000}})?", words, re.I)


def asked_sites(words: str, sites: list[str]) -> list[str]:
    """Those of the `sites` whose link is written out right beside what the email wants you to do."""
    words, asked, last, said = words[:20_000], [], 0, False
    links = list(islice(_links_in(words, sites), 200))
    for link, following in zip(links, [*links[1:], None]):
        # An address can hold any word, so the words of the one before don't count.
        before = words[max(last, link.start() - 260):link.start()]
        after = words[link.end():min(link.end() + 200, following.start() if following else len(words))]
        # "Sign in at https://... or https://...": the second one as well.
        said = _told_to_use(before, after) or said and len(before) <= 25 and not re.search(r"[.!?]\s", before) and not _SMALL_PRINT.search(before)
        last, host, whole = link.end(), (link["host"] or link["bare"]).lower(), link.group().lower()
        if said:
            asked += [site for site in sites if site and host in (site, f"www.{site}")] or [site for site in sites if site and site in whole]
    return list(dict.fromkeys(asked))


# Another way out of the email than a number.
_A_BUTTON = _any(r"(?<!not )(?<!n't )(?<!cannot )(?<!never )\b(?:reply|respond|write back)\b", r"\b(?:click|tap|press|buttons?|below|attach\w*|cliquez|appuyez|bouton|ci-dessous|ci-joint\w*|pi[e\u00e8]ce jointe|r[e\u00e9]pondez)\b")
_CALL_THERE = re.compile(rf"\b(?:call|contact|reach|dial|phone|ring|speak|talk|appelez|composez|joignez|contactez)\b[^.!?]{{0,90}}{CALLS}", re.I)
# "Write to help@larkfield.example". The addresses in a list of messages are only the ones they came from.
_WRITE_TO = re.compile(r"\b(?:reply|write|contact|e-?mail|send|forward|reach|message|[e\u00e9]crivez|envoyez|contactez)\b[^.!?]{0,60}?[\w.+-]{1,64}@([\w-]{1,63}(?:\.[\w-]{1,63}){1,4})", re.I)
# The buttons of the mail app at the very end.
_APP_BUTTONS = re.compile(r"(?:\W{0,9}\b(?:reply(?: all)?|forward|r[e\u00e9]pondre(?: [\u00e0a] tous)?|transf[e\u00e9]rer)\b(?:\W{1,3}\w{1,2}\b)?\W{0,9}){1,3}$", re.I)


def without_buttons(words: str) -> str:
    """The words of an email without "Reply" and "Forward" at the very end, which belong to the app."""
    return words[:-_FOOT] + _APP_BUTTONS.sub(" ", words[-_FOOT:])


def calls_the_company(words: str) -> bool:
    """Whether the email wants you to call a number that stands on the site of a company we know, and gives you no other way.
    `words` has such a number written as that site (see known_numbers.py). A link that is written out proves nothing in a
    picture: it can say one address and go to another. The number you see is the one you dial."""
    words = without_buttons(words[:20_000])
    if not _CALL_THERE.search(words) or _EMAIL_PHONE.search(words) or _A_BUTTON.search(words):
        return False
    # "Update account now", and at the bottom the number Netflix really has: the button is what counts there.
    if any(wants_an_update(part) for part in sentences(words) if not _CALL_THERE.search(part)):
        return False
    hosts = [link["host"].lower().strip(".") for link in islice(_LINK.finditer(words), 100)]
    hosts += [link.split("/")[2].lower() for link in bare_links(words)] + [mail[1].lower() for mail in islice(_WRITE_TO.finditer(words), 50)]
    return all(map(vouched_for, hosts))


def in_an_email(told: list[Finding], sites: list[str], sure: bool = True, asked: bool = False, words: str = "") -> list[Finding]:
    """What a story made for text messages is worth in an email. `sites` are the ones its links go to.
    `sure` is False when it could be a long text message, and those do offer jobs. `asked` says that one
    of these links stands right behind what the email wants you to do. `words` is the message."""
    if not told or told[0].title not in _LITTLE | _ONLY_IN_TEXTS or told[0].detail.startswith(_STILL_COUNT) or \
            any(_MADE_UP.match(_registered_domain(site).rsplit(".", 1)[0]) for site in sites):
        return told
    if told[0].title == _JOB_STORY:
        return told if not sure or _CHAT_APP.search(words) else []      # a company answers by email
    if asked:
        return told
    if told[0].title in _ONLY_IN_TEXTS:
        return []
    detail = told[0].detail.replace("Scam texts often", "Scam emails often")
    return [replace(told[0], weight=10, detail=f"{detail} Real companies write about this too, so on its own it is only a small sign.")]


# ---- what shops and clinics write in an email -------------------------------

# A scammer has to ask for the cards or for the codes on them. A shop that sends you one doesn't.
_WANTS_CARDS = _any(
    r"\b(?:send|text|give|share|forward|show|reply|respond|e-?mail|whats ?app|read|snap|take|need|have|provide|tell|enter)\b[^.!?]{0,60}"
    r"\b(?:me|us|codes?|numbers|pins?|pics?|pictures?|photos?|backs?)\b(?! (?:at|in|on) (?:the )?(?:checkout|till|store|shop))",
    r"\bwhat(?:'s| is| are|'re) (?:the|your|those) (?:\w+ )?(?:codes?|numbers|pins?)\b", r"\b(?:reply|respond|answer|write back)(?: (?:here|now|back|soon|today|to (?:me|us)))?[.!?]",
    r"\b(?:scratch\w*|reimburs\w*|pay (?:you|me|us|the|your|it|this|with|by|in|using)|refund you|errands?|tasks?|favou?rs?|clients?|staffs?|"
    r"employees?|vendors?|irs|arrest\w*|warrants?|fines?|bail|debts?|taxes|meeting|conference|asap|urgent\w*|quietly|surprise|"
    r"(?:get|buy|pick up|purchase|grab)(?: me| us| them)? (?:some|a few|several|the|two|three|four|five|six|ten|\d{1,2})(?: \S{1,15}){0,3} cards|"
    r"can you|could you|would you|will you|are you|i need|i want|i would|i'd|i'll|i am|i'm)\b")
_GET_CARDS = _any(r"\b(?:get|buy|pick up|purchase|grab|procure|order|collect|go|stop|bring|find)\b[^.!?]{0,60}\bcards\b")
_GIFT_CARD = r"(?:e-?)?gift ?cards?\b"
_CARD_CAME = _any(
    rf"\b(?:sent|bought|gave|got|treated) you\b[^.!?]{{0,50}}\b{_GIFT_CARD}", rf"\b(?:here(?:'s| is| are)|enjoy|redeem|you(?:'ve| have)? (?:received|redeemed|earned|got))\b[^.!?]{{0,60}}\b{_GIFT_CARD}",
    rf"\byour (?:(?!(?:is|are|was|be|by|in|if|to|or|as|and|via|once|when|with|after|until|unless|before|through|using)\b)\S{{1,15}} ){{0,4}}{_GIFT_CARD} (?:order |balance |code |number |purchase )?(?:is|are|has|have|was|of|from|for|will)\b")


def only_sends_a_card(message: str) -> bool:
    """True for an email that brings you a gift card and asks nothing about it."""
    message = _flat(_AN_I.sub("I", message))
    return bool(_CARD_CAME.search(message)) and not _WANTS_CARDS.search(message) and not _GET_CARDS.search(message)

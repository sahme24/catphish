"""A screenshot of an email that is open on a phone, in Apple's Mail app or in the Gmail app.

The sender's address isn't in such a picture, and there is often no link either, only a
button. So what counts is the letter itself. Rules made for emails read it here, next to
the ones for text messages, and only for a picture that shows one of these two apps.
Shops and clinics write things in an email that would be odd in a text. Those are left
alone only when nothing is asked of you, since a scammer can borrow every other word.
"""

from __future__ import annotations

import re

from .disguise import reveal
from .imposters import imposter_findings
from .letters import letter_findings
from .models import WARN, Finding
from .parser import ParsedEmail
from .stories import _CHARGED, _any, _flat, email_story_findings

_TOP = 16           # lines: a long subject takes four or five of them
_FOOT = 220         # characters: the buttons under an email

# Icons beside these words are read as a few loose letters.
_NOISE = r"\W{0,3}(?:\w{1,3}\W{0,3}){0,3}"
_BOX = r"(?:(?:all )?inbox(?:es)?|bo[i\u00ee]te de r[e\u00e9]ception|r[e\u00e9]ception)"
# Mail: the way back to the inbox, and "To: Jordan Reyes >". A new text message has "To:" too, mostly with a number.
_BACK = re.compile(rf"\W{{0,4}}{_BOX}\b{_NOISE}", re.I)
_TO = re.compile(r"\W{0,3}(?:to|[\u00e0a]) ?: ?[^\d\n:@]{2,50}[>\u00bb\u203a]\W{0,3}", re.I)
_NEW_TEXT = re.compile(r"\W{0,3}(?:new|nouveau) (?:i?message|texte)\b\W{0,3}(?:cancel|annuler)?\W{0,3}", re.I)
# Gmail: "to me" under the sender, "Inbox" beside the subject, and three buttons at the end.
_TO_ME = re.compile(r"(?:\W{0,3}\w{0,3}\W{1,3})?(?:to ?me|[\u00e0a] ?moi)\b(?:\W{0,3}\w{0,2}){0,4}\W{0,3}", re.I)
_LABEL = re.compile(rf"[^\n]{{0,120}}\b{_BOX}\b\W{{0,3}}(?:\w{{1,2}}\W{{0,2}}){{0,2}}", re.I)
_BUTTONS = re.compile(r"[^\w\n]{0,4}(?:\w{1,2}[^\w\n]{1,3})?(?:(?:reply|reply all|forward|r[e\u00e9]pondre|r[e\u00e9]pondre [\u00e0a] tous|"
                      r"transf[e\u00e9]rer)\b[^\w\n]{0,4}(?:\w{1,2}[^\w\n]{1,3})?){1,3}", re.I)
_LAST = (re.compile(r"\breply all\b|\br[e\u00e9]pondre [\u00e0a] tous\b", re.I), re.compile(r"\bforward\b|\btransf[e\u00e9]rer\b", re.I))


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
_PASSWORD_ENDS = _any(rf"\b(?:pass ?words?|passcode|log-?in)\b.{{0,120}}\b{_RUNS_OUT}\b", rf"\b{_RUNS_OUT}\b.{{0,120}}\b(?:pass ?words?|passcode)\b")
_KEEPS_IT = _any(r"\b(?:keep|retain|maintain|re-?use|re-?activate|activate|confirm|continue(?: \w+){0,3} (?:with|using|use)|use)"
                 r" (?:(?:my|your|the|using|to|with) ){0,3}(?:same|current|existing|old|present) (?:e-?mail |mailbox |webmail )?(?:pass ?word|passcode|credentials)\b",
                 # A button that says "Keep password", not "keep your password safe".
                 r"\bkeep (?:my )?pass ?word\b(?! (?:safe|secret|private|secure|confidential|handy|in|to|and|for|where|out|from|reset)\b)")
# "If you didn't ask for this, you can keep using your current password", and "until then".
_NO_CHANGE = re.compile(r"\b(?:did(?:n't| not)|do(?:n't| not)|have(?:n't| not)|never|un ?less|if this was(?:n't| not)|no longer|cannot|can(?:'t|not)|not)\b"
                        r"[^.!?]{0,80}$", re.I)
_TILL_THEN = re.compile(r"[^.!?]{0,30}\b(?:until|till|for now|in the meantime|(?:along|together) with|to (?:sign|log) in and|and then|when you)\b", re.I)


def _same_password(text: str) -> list[Finding]:
    """Who really runs your email wants a new password, never the old one again."""
    if not _PASSWORD_ENDS.search(text):
        return []
    for keep in _KEEPS_IT.finditer(text):
        if _NO_CHANGE.search(text, max(0, keep.start() - 120), keep.start()) or _TILL_THEN.match(text, keep.end()):
            continue
        return [Finding(
            WARN, "Lets you keep a password that runs out",
            "It says a password is about to stop working, and that you can keep the same one with its button. Whoever runs "
            "your email doesn't offer that. The page behind it takes your password. Change it in your mail settings instead.",
            weight=30, category="content")]
    return []


# Reading a picture takes a capital I that stands alone for an upright line: "| have access to your device".
_AN_I = re.compile(r"(?<![^\s\"'(])\|(?=['\u2019]?(?: [a-z]|[a-z]))")


def email_findings(message: str) -> list[Finding]:
    """At most one warning about the words of an email in a screenshot (see words_of_email)."""
    message = _AN_I.sub("I", reveal(message[:20_000])[0])
    letter = ParsedEmail(from_display="", from_addr="", reply_to="", return_path="", subject="", date="", sender_ip="",
                         spf="unknown", dkim="unknown", dmarc="unknown", spf_detail="", dkim_detail="", dmarc_detail="",
                         body_text=message, pages=(), body_seen=message)
    # Nothing is known about the sender, so only the words of the letter count in these.
    found = letter_findings(letter) or email_story_findings(letter, [], False) or imposter_findings(letter, [])
    return [f for f in found if f.weight][:1] or _same_password(_flat(message))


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
_BOOKED = _any(r"\b(?:appointments?|bookings?|reservations?|booked|check-?up|(?:your|a) visit|rendez-vous)\b")
_A_BILL = _any(r"\b(?:orders?|purchases?|transactions?|invoices?|subscriptions?|renew\w*|refunds?|payments?|paid|withdraw\w*|transfers?)\b")
_TO_CANCEL = re.compile(r"\b(?:(?:if you )?(?:need|want|wish|have) )?to (?:(?:change|move|reschedule|modify)(?: or |, | / |/))?cancel\b"
                        r"(?:(?: or |, | / |/)(?:change|move|reschedule|modify))?", re.I)


def only_sends_a_card(message: str) -> bool:
    """True for an email that brings or sells a gift card and asks nothing about it."""
    return not _WANTS_CARDS.search(_flat(_AN_I.sub("I", message)))


def without_ways_to_cancel(message: str) -> str:
    """A reminder of an appointment without its "to cancel or reschedule", which isn't a threat
    to cancel anything. The number to call stays. A bill keeps those words."""
    if _BOOKED.search(message) and not _CHARGED.search(message) and not _A_BILL.search(message):
        return _TO_CANCEL.sub("", message)
    return message

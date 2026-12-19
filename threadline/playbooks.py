"""Verdict labels and panic-proof action plans, written and reviewed by people.

Everything a person is told to DO comes from this file, never from the AI.
The AI may suggest which scam type a message is (see ai._SCHEMA), but the
steps for that type are fixed text below. That keeps safety advice
deterministic, testable and the same for everyone.

Two jobs:

1. Labels. The stored verdict values (MALICIOUS, SUSPICIOUS, LIKELY CLEAN)
   stay as they are: history rows, stats, feedback and API clients use them.
   What people READ comes from VERDICT_LABELS. "Clean" is never shown: no
   automated check can promise a message is safe.

2. Action plans. Every result carries a short plan for the scam type the
   message looks like: what it wants, what to do in the next 5 minutes,
   what not to do, what to do if you already clicked, and who to contact.

Writing rules for the text here: short sentences, everyday words, about a
6th to 8th grade reading level. It must work in the UK and the US, so no
phone numbers, agency names or spellings that only fit one country.
"""

from __future__ import annotations

import re

from . import outcome

# ---------------------------------------------------------------------------
# Verdict labels
# ---------------------------------------------------------------------------

MALICIOUS = "MALICIOUS"
SUSPICIOUS = "SUSPICIOUS"
LIKELY_CLEAN = "LIKELY CLEAN"
VERDICTS = (MALICIOUS, SUSPICIOUS, LIKELY_CLEAN)

# A stored verdict on its own, in the words from outcome.py. A full scan
# result carries its own label, which can be "Be careful" or "Nothing found
# by our checks" where the verdict alone would say "Nothing found" (see
# outcome.decide and outcome.describe).
# static/shared.js, extension/background/service-worker.js and the
# extension's panels carry the same three strings for rows that come without
# a label (tests/test_playbooks.py checks they match).
VERDICT_LABELS = {v: outcome.LABELS[outcome.from_verdict(v)] for v in VERDICTS}

# Shown when a verdict is missing or unknown: never the reassuring label.
UNKNOWN_LABEL = VERDICT_LABELS[SUSPICIOUS]

# Used when no scam type matched. Every result carries a verification step,
# the lowest band included, because "nothing found" is not "safe".
GENERIC_VERIFY = (
    "If in doubt, contact them another way. Use the number on your card or "
    "bill, or open their official app or website yourself. Never use the "
    "links or numbers in this message.")


def verdict_label(verdict: str) -> str:
    return VERDICT_LABELS.get(str(verdict or "").upper(), UNKNOWN_LABEL)


# ---------------------------------------------------------------------------
# Action plans
# ---------------------------------------------------------------------------

SECTIONS = ("wants", "next_steps", "dont", "if_clicked", "contacts")

_HEADINGS = {
    "next_steps": "What to do in the next 5 minutes",
    "dont": "What NOT to do",
    "if_clicked": "If you already clicked, replied or paid",
    "contacts": "Who to contact",
}

# The first heading depends on how sure the scan is, so a message with no
# strong signals isn't described as if it were a confirmed scam.
_WANTS_HEADING = {
    MALICIOUS: "What this message wants you to do",
    SUSPICIOUS: "What this message may want you to do",
    LIKELY_CLEAN: "If this were a scam, it would want you to",
}

_NEVER_CODES = ("Never share a one-time code. No real company will ask you "
                "to read one out or type it in for them.")
_REPORT = ("Report it to your local fraud reporting service or the police. "
           "Search for the official site yourself.")
_TALK = {"who": "Someone you trust",
         "how": "A family member or friend. Talk it through before you act. "
                "Scammers count on you rushing."}
_FRAUD_AUTHORITY = {"who": "Your local fraud reporting service",
                    "how": "Search for your country's official fraud "
                           "reporting site yourself. Don't use links from "
                           "the message."}

PLAYBOOKS: dict[str, dict] = {
    "bank": {
        "label": "Bank or card message",
        "wants": "Get you to log in on a fake bank page, read out a code, or "
                 "move your money. Then they take it.",
        "next_steps": [
            "Stop. You don't have to act right now, even if it says you do.",
            "Open your banking app yourself, or call the number on the back "
            "of your card.",
            "Ask the bank if this message is real.",
        ],
        "dont": [
            "Don't tap links or call numbers in the message.",
            "Don't move money to a \"safe\" account. Banks never ask you to.",
            "Don't read out or type in a code someone sends you.",
        ],
        "if_clicked": [
            "Call your bank's fraud line now, using the number on the back "
            "of your card. Ask them to freeze the card or stop the payment.",
            "If you typed your password, change it from a device you trust. "
            "Turn on two-step verification (2FA).",
            _NEVER_CODES,
            "Check your account for payments you didn't make over the next "
            "few weeks.",
            _REPORT,
        ],
        "contacts": [
            {"who": "Your bank",
             "how": "Call the number on the back of your card, or use the "
                    "official app."},
            _FRAUD_AUTHORITY,
            _TALK,
        ],
        "verify": "If in doubt, call your bank on the number on the back of "
                  "your card. Or open your banking app yourself. Never use "
                  "the links or numbers in this message.",
    },
    "parcel": {
        "label": "Parcel or delivery message",
        "wants": "Get you to pay a small \"delivery fee\" on a fake page, so "
                 "they can steal your card details.",
        "next_steps": [
            "Stop. A missed parcel can wait a few minutes.",
            "Think: are you really waiting for something?",
            "Check the tracking number on the shop's or courier's own app or "
            "website. Type the address in yourself.",
        ],
        "dont": [
            "Don't tap the link, even to \"just look\".",
            "Don't enter card details to pay a delivery or customs fee.",
            "Don't reply. It tells them your number or email works.",
        ],
        "if_clicked": [
            "If you entered card details, call your bank now on the number "
            "on the back of your card. Ask them to block the card.",
            "Expect follow-up calls or texts pretending to be your bank. "
            "Hang up and call the bank yourself.",
            _NEVER_CODES,
            _REPORT,
        ],
        "contacts": [
            {"who": "The shop or courier",
             "how": "Use the app or website you ordered from. Type the "
                    "address yourself."},
            {"who": "Your bank, if you paid",
             "how": "Call the number on the back of your card."},
            _FRAUD_AUTHORITY,
        ],
        "verify": "If in doubt, open the shop's or courier's app or website "
                  "yourself and enter your tracking number. Never use the "
                  "links or numbers in this message.",
    },
    "tax": {
        "label": "Tax or government message",
        "wants": "Scare you about a fine, refund or legal trouble, so you "
                 "pay them or hand over your personal details.",
        "next_steps": [
            "Stop. Real tax offices and government agencies give you time.",
            "Sign in to the official government website. Type the address "
            "yourself.",
            "Check your account there for any real message or bill.",
        ],
        "dont": [
            "Don't pay with gift cards, crypto or a bank transfer to a "
            "stranger. Governments don't take these.",
            "Don't share your ID number, tax number or bank details.",
            "Don't call numbers in the message, or stay on a call that "
            "threatens arrest.",
        ],
        "if_clicked": [
            "If you paid, call your bank's fraud line now on the number on "
            "the back of your card. Ask them to stop the payment.",
            "If you shared ID or tax numbers, tell the real agency through "
            "its official website. Ask about protecting your identity.",
            "If you typed a password, change it from a device you trust and "
            "turn on two-step verification (2FA).",
            _NEVER_CODES,
            _REPORT,
        ],
        "contacts": [
            {"who": "The real agency",
             "how": "Use the contact details on its official website, typed "
                    "in yourself."},
            {"who": "Your bank, if you paid",
             "how": "Call the number on the back of your card."},
            _FRAUD_AUTHORITY,
        ],
        "verify": "If in doubt, go to the official government website "
                  "yourself and check your account there. Never use the "
                  "links or numbers in this message.",
    },
    "invoice": {
        "label": "Invoice or payment-change request",
        "wants": "Get your business to pay a real-looking invoice into the "
                 "scammer's account. Often they say the supplier's bank "
                 "details have changed.",
        "next_steps": [
            "Hold the payment. Do not pay anything yet.",
            "Call the supplier on a number you already had, such as one from "
            "an old invoice or your contacts.",
            "Tell your finance team or manager before anyone pays.",
        ],
        "dont": [
            "Don't change bank details because of an email alone.",
            "Don't use the phone number or reply address in this message.",
            "Don't let \"urgent\" or \"confidential\" stop you from checking "
            "with a colleague.",
        ],
        "if_clicked": [
            "If you already paid, call your bank's fraud line right away. "
            "The sooner you call, the better the chance of getting it back.",
            "Call the supplier on a known number and tell them. Their email "
            "may have been hacked.",
            "Alert finance and IT now, so no one else pays.",
            _NEVER_CODES,
            "If you typed a work password, change it from a device you trust "
            "and turn on two-step verification (2FA).",
            _REPORT,
        ],
        "contacts": [
            {"who": "The supplier",
             "how": "Call a number you already had. Never the one in this "
                    "message."},
            {"who": "Your finance team or manager",
             "how": "Tell them before any payment goes out."},
            {"who": "Your bank",
             "how": "Call the business fraud line if money has left."},
            {"who": "Your IT support",
             "how": "Ask them to check for a hacked mailbox."},
        ],
        "verify": "If in doubt, call the supplier on a number you already "
                  "had, such as one from an old invoice. Never use the "
                  "contact details in this message.",
    },
    "account": {
        "label": "Password or account security message",
        "wants": "Get you to type your password or a code into a fake "
                 "sign-in page. Then they take over your account.",
        "next_steps": [
            "Stop. Don't sign in from this message.",
            "Open the app, or type the website address yourself.",
            "Check your account's security page for real alerts.",
        ],
        "dont": [
            "Don't tap \"verify\", \"reset\" or \"sign in\" links in the "
            "message.",
            "Don't share a sign-in code with anyone, even \"support\".",
            "Don't approve sign-in requests you didn't start.",
        ],
        "if_clicked": [
            "Change your password now, from a device you trust. Use the "
            "official app or a website address you type yourself.",
            "Turn on two-step verification (2FA).",
            "If you use the same password anywhere else, change it there "
            "too.",
            _NEVER_CODES,
            "For a work account, tell your IT support right away.",
        ],
        "contacts": [
            {"who": "The company's official support",
             "how": "Find it in the app or on the website you type yourself."},
            {"who": "Your IT support, for work accounts",
             "how": "Use your usual helpdesk, not contacts in the message."},
            _TALK,
        ],
        "verify": "If in doubt, open the app or type the website address "
                  "yourself and check your account there. Never use the "
                  "links in this message.",
    },
    "job": {
        "label": "Job offer",
        "wants": "Get you to pay a fee, share ID or bank details, or move "
                 "money for them. The job isn't real.",
        "next_steps": [
            "Stop. Real jobs don't rush you or hire without a proper "
            "interview.",
            "Look up the company yourself and find its official careers "
            "page.",
            "Check that the job is listed there.",
        ],
        "dont": [
            "Don't pay for training, equipment or a \"starter kit\".",
            "Don't send ID or bank details before you have checked.",
            "Don't receive or forward money for anyone. That can make you "
            "part of a crime.",
        ],
        "if_clicked": [
            "If you paid or shared bank details, call your bank's fraud "
            "line now. Use the number on the back of your card.",
            "If you sent ID, watch for accounts opened in your name. Ask your "
            "local fraud service about protecting your identity.",
            "If money was sent to you to pass on, stop. Tell your bank.",
            _NEVER_CODES,
            _REPORT,
        ],
        "contacts": [
            {"who": "The real company",
             "how": "Use the contact page on its official website."},
            {"who": "Your bank, if you paid or shared details",
             "how": "Call the number on the back of your card."},
            _FRAUD_AUTHORITY,
        ],
        "verify": "If in doubt, find the company's official careers page "
                  "yourself and contact them there. Never use the links or "
                  "numbers in this message.",
    },
    "family": {
        "label": "Family emergency message",
        "wants": "Make you think a loved one is in trouble on a new number, "
                 "so you send money fast.",
        "next_steps": [
            "Stop. Take a breath before you send anything.",
            "Call your family member on the number you already have saved.",
            "If you can't reach them, call another family member who would "
            "know.",
        ],
        "dont": [
            "Don't send money to a new number or a new bank account.",
            "Don't trust a voice note or call alone. Voices can be faked.",
            "Don't keep it secret, even if they ask you to.",
        ],
        "if_clicked": [
            "If you sent money, call your bank's fraud line now on the "
            "number on the back of your card. Ask them to stop the payment.",
            "Block the new number.",
            _NEVER_CODES,
            _REPORT,
        ],
        "contacts": [
            {"who": "Your family member",
             "how": "Call the number you already have saved for them."},
            {"who": "Your bank, if you sent money",
             "how": "Call the number on the back of your card."},
            _FRAUD_AUTHORITY,
        ],
        "verify": "If in doubt, call your family member on the number you "
                  "already have saved. Or ask something only they would "
                  "know. Never use the new number in this message.",
    },
    "crypto": {
        "label": "Crypto or investment offer",
        "wants": "Get you to send money or crypto for big, \"guaranteed\" "
                 "returns that will never be paid out.",
        "next_steps": [
            "Stop. Don't send any money or crypto.",
            "Talk it over with someone you trust.",
            "Check the company with your local financial regulator.",
        ],
        "dont": [
            "Don't trust promises of guaranteed or very high returns.",
            "Don't share your wallet's recovery phrase. Anyone with it can "
            "take everything.",
            "Don't install apps or give screen access to a \"coach\" or "
            "\"advisor\".",
        ],
        "if_clicked": [
            "Stop sending money. Crypto transfers usually can't be reversed.",
            "If you paid by card or bank transfer, call your bank's fraud "
            "line now. Use the number on the back of your card.",
            "Beware \"recovery\" services that promise to get your money "
            "back for a fee. They are scams too.",
            "If you shared a recovery phrase, move what's left to a new "
            "wallet from a device you trust.",
            _NEVER_CODES,
            _REPORT,
        ],
        "contacts": [
            {"who": "Your local financial regulator",
             "how": "Search for its official website yourself to check the "
                    "company."},
            {"who": "Your bank, if you paid",
             "how": "Call the number on the back of your card."},
            _TALK,
        ],
        "verify": "If in doubt, check the company with your local financial "
                  "regulator and talk to someone you trust first. Never use "
                  "the links or numbers in this message.",
    },
    "command": {
        "label": "Message or page that asks you to run a command",
        "headings": {"if_clicked": "If you already pasted or ran it"},
        "wants": "Get you to paste a hidden command into your own computer. "
                 "It can steal your passwords and files.",
        "next_steps": [
            "Stop. Don't paste anything, and don't press Enter.",
            "Close the page or message.",
            "Copy any ordinary word, so the command is no longer waiting to "
            "be pasted.",
        ],
        "dont": [
            "Don't open Run, Terminal or PowerShell because a page or "
            "message tells you to.",
            "Don't trust a human check that needs more than a tick or a "
            "picture puzzle.",
            "Don't turn off your antivirus to make it work.",
        ],
        "if_clicked": [
            "Disconnect that computer from the internet now. Turn off Wi-Fi "
            "or unplug the cable.",
            "Use a different device to change your passwords. Start with "
            "email and banking.",
            "Turn on two-step verification (2FA) and sign out of all other "
            "sessions.",
            "Have the computer checked before you use it again. Ask your IT "
            "support or a repair shop you trust.",
            "Call your bank's fraud line if you bank or shop on that "
            "computer.",
            _NEVER_CODES,
            _REPORT,
        ],
        "contacts": [
            {"who": "Your IT support, for a work computer",
             "how": "Tell them right away, even if nothing seems wrong."},
            {"who": "A repair shop you trust, for your own computer",
             "how": "Find it yourself. Don't use a number from the page."},
            _FRAUD_AUTHORITY,
        ],
        "verify": "If in doubt, don't run it. Ask your IT support or someone "
                  "you trust. Never use the links or numbers in this message.",
    },
    "generic": {
        "label": "General message",
        "wants": "Get you to act fast: click a link, reply, pay, or share "
                 "personal details, before you stop to check.",
        "next_steps": [
            "Stop. Nothing real needs an answer this minute.",
            "Contact the sender another way, using details you already "
            "trust.",
            "Ask someone you trust to take a look.",
        ],
        "dont": [
            "Don't tap links or open attachments you weren't expecting.",
            "Don't call numbers or reply to addresses in the message.",
            "Don't send money, gift cards or codes.",
        ],
        "if_clicked": [
            "If you typed a password, change it from a device you trust and "
            "turn on two-step verification (2FA).",
            "If you paid or shared card details, call your bank's fraud "
            "line now. Use the number on the back of your card.",
            _NEVER_CODES,
            _REPORT,
        ],
        "contacts": [
            {"who": "The real organization",
             "how": "Use its official app, or a website you type yourself."},
            {"who": "Your bank, if you paid",
             "how": "Call the number on the back of your card."},
            _TALK,
        ],
        "verify": GENERIC_VERIFY,
    },
}

GENERIC = "generic"
# Picked by a check, never by keywords or the AI (see clickfix.py). Keeping it
# out of SCAM_TYPES also leaves the AI's instructions as they were tested.
COMMAND = "command"
SCAM_TYPES = tuple(k for k in PLAYBOOKS if k not in (GENERIC, COMMAND))

# The findings that pick it.
COMMAND_MESSAGE = "Asks you to paste and run a command"
COMMAND_PAGE = "Linked page asks you to paste and run a command"

# ---------------------------------------------------------------------------
# Picking a scam type
# ---------------------------------------------------------------------------

# (pattern, weight). Weight 2 is a phrase that alone says what the message
# is; weight 1 needs a second hit. Patterns run on lowercased text.
_SIGNALS: dict[str, list[tuple[str, int]]] = {
    "bank": [
        (r"\bbank(ing)?\b", 1),
        (r"\b(debit|credit) card\b", 1),
        (r"\bcard (has been |was )?(blocked|suspended|locked|frozen)\b", 2),
        (r"\b(unusual|suspicious) (transaction|payment|card activity)\b", 2),
        (r"\bnew payee\b|\bsort code\b|\brouting number\b", 2),
        (r"\bsafe account\b", 2),
        (r"\bfraud (team|department)\b", 1),
        (r"\btransaction\b|\boverdraft\b|\bstatement\b", 1),
    ],
    "parcel": [
        (r"\b(parcel|package|shipment|courier)\b", 1),
        (r"\bdeliver(y|ed)?\b", 1),
        (r"\b(redeliver|re-deliver|missed delivery|delivery attempt)\w*", 2),
        (r"\b(customs|delivery|shipping) fee\b", 2),
        (r"\btracking (number|code|id)\b", 1),
        (r"\b(usps|royal mail|dhl|fedex|ups|evri|hermes|dpd|parcelforce|"
         r"canada post|auspost)\b", 1),
    ],
    "tax": [
        (r"\btax(es)?\b", 1),
        (r"\b(hmrc|irs|cra|ato)\b", 2),
        (r"\btax (refund|rebate|return)\b", 2),
        (r"\bgovernment\b|\bgov\b|\bcouncil\b|\bdvla\b|\bdmv\b", 1),
        (r"\bsocial security\b|\bnational insurance\b|\bbenefits?\b", 1),
        (r"\b(penalty|fine|arrest warrant|legal action)\b", 1),
        (r"\b(unpaid|outstanding) (toll|fine|penalty)\b", 2),
    ],
    "invoice": [
        (r"\binvoices?\b", 1),
        (r"\b(bank|banking|account|payment) (details|information|info|"
         r"instructions) (have |has )?(changed|updated)\b", 2),
        (r"\b(new|updated|change of) (bank|banking|remittance) "
         r"(details|account|information)\b", 2),
        (r"\b(we|i)('ve| have)?( just| recently)? (changed|switched|moved) "
         r"(our )?banks?\b", 2),
        (r"\bchangé de banque\b|\bnouvelles? coordonnées bancaires\b", 2),
        (r"\bfactures?\b", 1),
        (r"\b(remittance|wire transfer|purchase order|accounts payable)\b", 1),
        (r"\b(supplier|vendor)\b", 1),
        (r"\b(overdue|outstanding|unpaid) (invoice|payment|balance)\b", 1),
        (r"\b(process|make|arrange) (a |the )?(urgent )?(payment|transfer)\b", 1),
    ],
    "account": [
        (r"\bpassword\b", 1),
        (r"\b(verify|confirm|validate) your (account|identity|email)\b", 2),
        (r"\b(sign[- ]?in|log[- ]?in) (attempt|activity|alert)\b", 2),
        (r"\bsecurity (alert|notice|warning)\b", 1),
        (r"\baccount (will be |has been |is )?(locked|disabled|suspended|"
         r"deactivated|closed|on hold)\b", 1),
        (r"\b(mailbox|storage) (is )?(full|quota)\b", 2),
        (r"\b(verification|security|one[- ]time) code\b", 1),
        (r"\breset\b", 1),
    ],
    "job": [
        (r"\b(job|position|vacancy|role) (offer|opening|opportunity)\b", 2),
        (r"\b(hiring|recruit\w*|vacancy|interview)\b", 1),
        (r"\b(work from home|remote work|part[- ]time|flexible hours)\b", 1),
        (r"\b(salary|per (day|hour|week)|daily pay|commission)\b", 1),
        (r"\b(starter kit|training fee|onboarding)\b", 1),
    ],
    "family": [
        (r"\bhi (mum|mom|mam|dad|mummy|mommy|grandma|gran|nan)\b", 2),
        (r"\b(this is|it'?s) my new number\b|\bnew number\b", 2),
        (r"\b(lost|broke|dropped|smashed) my phone\b", 2),
        (r"\b(mum|mom|dad|son|daughter|grandson|granddaughter)\b", 1),
        (r"\b(need|send) (some )?money\b|\bhelp me pay\b", 1),
        (r"\bdon'?t tell (anyone|dad|mum|mom)\b", 1),
    ],
    "crypto": [
        (r"\b(crypto|cryptocurrency|bitcoin|btc|ethereum|eth|usdt|tether)\b", 2),
        (r"\b(wallet|seed phrase|recovery phrase|private key)\b", 1),
        (r"\b(invest|investment|investing|trading|trader|forex)\b", 1),
        (r"\b(guaranteed|daily|high|huge) (returns?|profits?)\b", 2),
        (r"\b(mining|staking|airdrop)\b", 1),
    ],
}

_COMPILED = {k: [(re.compile(p), w) for p, w in v] for k, v in _SIGNALS.items()}

# Below this, the message doesn't clearly look like any one type, and the
# generic plan is the honest answer.
_MIN_SCORE = 2


def classify(text: str) -> str:
    """Best-matching scam type for a message's text, or "generic".

    Deterministic keyword scoring. Ties go to the type listed first in
    SCAM_TYPES; there's no ranking subtlety worth more than that, and the
    AI's pick (when one ran) takes priority anyway (see resolve_type)."""
    lowered = str(text or "").lower().replace("\u2019", "'")
    best, best_score = GENERIC, 0
    for key in SCAM_TYPES:
        score = sum(w for rx, w in _COMPILED[key] if rx.search(lowered))
        if score > best_score:
            best, best_score = key, score
    return best if best_score >= _MIN_SCORE else GENERIC


def resolve_type(text: str, ai_hint: object = None) -> str:
    """The AI's pick when it named a known type, otherwise classify(text).
    The AI only chooses WHICH stored plan applies; it never writes one."""
    if isinstance(ai_hint, str) and ai_hint in SCAM_TYPES:
        return ai_hint
    return classify(text)


def action_plan(scam_type: str, verdict: str) -> dict:
    """The plan shown under a verdict: plain data, safe to send to any
    client. Unknown types fall back to the generic plan."""
    key = scam_type if scam_type in PLAYBOOKS else GENERIC
    book = PLAYBOOKS[key]
    headings = dict(_HEADINGS)
    headings["wants"] = _WANTS_HEADING.get(str(verdict or "").upper(),
                                           _WANTS_HEADING[SUSPICIOUS])
    headings.update(book.get("headings", {}))
    return {
        "scam_type": key,
        "scam_label": book["label"],
        "headings": headings,
        "wants": book["wants"],
        "next_steps": list(book["next_steps"]),
        "dont": list(book["dont"]),
        "if_clicked": list(book["if_clicked"]),
        "contacts": [dict(c) for c in book["contacts"]],
        "verify": book["verify"],
    }


def presentation(verdict: str, scam_type: str, result: str = "",
                 clean: bool = False) -> dict:
    """The human-readable fields every result carries next to its stored
    verdict: the label, the verification step and the action plan. `result`
    is the outcome key when the caller has worked one out. `clean` says the
    checks saw no warning signs, so the plan isn't worded as an accusation."""
    result = result or outcome.from_verdict(verdict)
    if result == outcome.CANT_CONFIRM and not clean:
        verdict = SUSPICIOUS
    plan = action_plan(scam_type, verdict)
    return {
        "verdict_label": outcome.LABELS[result],
        "verification_step": plan["verify"],
        "action_plan": plan,
    }

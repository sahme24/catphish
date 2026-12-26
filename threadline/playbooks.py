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
import unicodedata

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


def known_story(text: str) -> str:
    """The first, narrow reading of a message's text: a scam type or "generic".

    Kept as it is: more than the plan depends on it. The plan people read comes
    from classify(). Ties go to the type listed first in SCAM_TYPES."""
    lowered = str(text or "").lower().replace("\u2019", "'")
    best, best_score = GENERIC, 0
    for key in SCAM_TYPES:
        score = sum(w for rx, w in _COMPILED[key] if rx.search(lowered))
        if score > best_score:
            best, best_score = key, score
    return best if best_score >= _MIN_SCORE else GENERIC


# What each kind of scam talks about, the most particular stories first.
# Patterns run on lowercase text without accents, on one line.
_MONEY = (r"(?:[$\u00a3\u20ac] ?\d|\b(?:usd|cad|aud|gbp|eur) ?\$?\d|"
          r"\d ?(?:[$\u00a3\u20ac]|(?:usd|cad|aud|gbp|eur|dollars|euros)\b))")
_CALL = (r"\b(?:call|dial|phone|reach|contact|ring|appelez|contactez|composez|rappelez)\b.{0,60}\d{3}|"
         r"\bhelp-?desk\b|\bsupport (?:contact|no|number)\b")
_BANKS = (r"\b(?:credit union|wells fargo|bank of america|bofa|chase (?:bank|fraud|alert|customer|card)|citibank|"
          r"capital one|hsbc|lloyds|barclays|natwest|santander|monzo|revolut|rbc|cibc|bmo|td (?:bank|canada|alert)|"
          r"scotiabank|tangerine|desjardins|interac|banque|bnp|credit agricole|societe generale|caisse d'epargne|"
          r"commbank|westpac|nab alert|zelle|venmo|cash ?app)\b|(?<!food )(?<!blood )\bbank\b.{0,20}\b(?:alert|fraud|notice)\b")
_OFFICE = (r"\b(?:department of (?:revenue|treasury|taxation|motor vehicles|safety)|motor vehicles?|[a-z]{0,2}dmv|dvla|"
           r"taxation office|revenue (?:agency|service)|mygov|hmrc|dwp|centrelink|department for work and pensions|"
           r"(?:superior|district|county|traffic) court|revenu quebec|agence du revenu|service canada|saaq|ramq|"
           r"impots|assurance maladie|carte vitale|antai|caf(?= ?:| vous))\b")
_NOT_ME = (r"n't (?:you|do|authori[sz]e|recogni[sz]e|place|make|request|approve|ask|initiate)\b|"
           r"\bnot (?:you|do|done|authori[sz]ed?|recogni[sz]ed?|initiated|make|made|request(?:ed)?|asked|order)\b|"
           r"\b(?:unauthori[sz]ed|unexpected|a mistake|not yours|pas (?:vous|a l'origine|autorise\w*|demande\w*))\b")
_CLOSE = r"(?:daughter|son|grandson|granddaughter|child|fils|fille|petit-fils|petite-fille)"
_STORIES: tuple[tuple[str, tuple[str, ...]], ...] = (
    # Blackmail and threats. None of the plans fits, whatever else is in it.
    (GENERIC, (r"\bvideo of you\b|\b(?:recorded|filmed|hacked|tracking|malware|trojan|pirate|filme)\b",
               r"\b(?:videos?|photos|camera|webcam|contacts|secrets)\b",
               r"\bvideo of you\b|\b(?:i|we|je|j'ai|nous) (?:\w+ ){0,3}(?:recorded|filmed|hacked|own|gained|started|installed|access|have|pirate|filme)\b",
               r"\b(?:send|pay|bitcoin|btc|envoie|paie|payez|passwords?)\b")),
    # A supplier who wants to be paid somewhere else.
    ("invoice", (r"\b(?:bank|banking|remittance) (?:account )?(?:details|information|info|instructions)\b.{0,30}\b(?:changed|updated)\b|"
                 r"\b(?:our|the|my) (?:new|updated) (?:bank|banking|remittance) (?:account|details|information)\b|"
                 r"\b(?:changed|switched|moved) (?:our |to a new )?banks?\b|\bchange de banque\b|\bnouvelles? coordonnees bancaires\b|"
                 r"\bnouveau (?:rib|compte bancaire)\b|\brib a change\b",
                 r"\b(?:pay\w*|invoices?|transfers?|remit\w*|factures?|virements?|reglements?)\b")),
    # A parent or child who writes from another phone.
    ("family", (r"\b(?:mom|mum|mam|dad|grandma|grandpa|gran|nan|aunt(?:ie)?|uncle|maman|papa|mamie|papi)\b",
                r"\bnew (?:number|phone)\b(?! (?:case|charger|plan))|\bwork phone\b|\b(?:lost|broke|dropped|smashed|cracked) my (?:\w+ )?phone\b|"
                r"\bphone (?:is |got )?(?:broken?|lost|smashed|damaged)\b|"
                r"\bnouveau (?:numero|telephone)\b|\bchange de numero\b|"
                r"\btelephone (?:est |a ete )?(?:casse|tombe|perdu|mort)\b|\b(?:casse|perdu) mon (?:telephone|portable)\b")),
    # The same, by somebody who can't get at their own bank.
    ("family", (r"\b(?:don't have|lost|broke) my (?:\w+ )?phone\b", r"\b(?:pay|rent|bill|transfer)\b",
                r"\bbanking app\b|\b(?:can't|cannot) (?:pay|do the (?:transaction|transfer|payment))\b")),
    ("family", (rf"\b(?:your|votre|ton|ta) {_CLOSE}\b.{{0,60}}\b(?:police|jail|arrested|accident|hospital|bail|prison|arrete)\b",
                r"\b(?:pay|send|bail|money|cash|payez|envoyez|caution|argent)\b")),
    # A prize or a handout. The general plan fits it best.
    (GENERIC, (r"\b(?:giving away (?:money|cash|\$)|jackpot|lottery|sweepstakes?|lucky (?:draw|winner)|you(?:'ve| have)? won|"
               r"vous avez gagne|tirage au sort|gros lot)\b",)),
    # Work nobody asked for.
    ("job", (r"\b(?:recruit\w*|hiring|human resources|hr (?:team|department|platforms?|representative)|vacanc\w+|jobs?|"
             r"job opening|freelance|open roles?|position|recrut\w+|embauch\w+|emploi|poste)\b",
             r"\b(?:remote|work(?:ing)?[- ](?:from|at)[- ]home|part[- ]?time|per day|daily (?:pay|salary|income)|"
             r"(?:your|our) (?:profile|background|resume|cv)|(?:looking|open) for work|job (?:openings?|vacancies)|"
             r"for (?:our|this|the) (?:[\w-]+ ){0,4}(?:position|role)|great fit|hiring process|be hired|"
             r"offer (?:you )?(?:of employment|a job)|has (?:an?|open) (?:job|position)|have (?:an?|open) (?:job|position)s?(?! interview)|"
             r"teletravail|a domicile|temps partiel|par jour|votre (?:profil|cv|candidature))\b")),
    ("job", (r"\b(?:looking for|open for|interested in|cherchez) (?:an? |du |un )?(?:new )?(?:work|job|travail|emploi)\b",)),
    ("job", (r"[$\u00a3\u20ac] ?\d[\d,.]* ?(?:/|an?\b|per\b) ?(?:hr|hour|day|week)\b",
             r"\b(?:from home|from your phone|remote\w*|telegram|signal|whats ?app|interview)\b")),
    ("job", (r"\bdeposit the (?:check|cheque)\b|\b(?:check|cheque)\b.{0,60}\bdeposit\b",
             r"\b(?:errands|assignment|equipment|position|work with me)\b")),
    ("job", (r"\b(?:mystery|secret) shoppers?\b|\b(?:you're|you are) hired\b|\b(?:training|starter) kit\b|"
             r"\b(?:simple|easy|online) (?:\w+ )?tasks?\b.{0,60}\b(?:minutes|hours?|daily)\b|"
             r"\bde l'heure\b.{0,60}\b(?:experience|telegram|whats ?app|chez vous)\b",)),
    ("job", (r"\b(?:open role|(?:the|this|your) position)\b",
             r"\b(?:our .{0,30}team|hiring|check .{0,60}deposit|deposit .{0,20}check|interview|background)\b")),
    # Fines, tolls, taxes and benefits.
    ("tax", (r"\b(?:unpaid|outstanding|overdue|evasion|violation|avoid|due) .{0,40}\btolls?\b|"
             r"\btolls?\b.{0,40}\b(?:unpaid|outstanding|overdue|evasion|violation|notice|payment|invoice|balance)\b|"
             r"\b(?:parking|traffic|speeding|school zone).{0,40}\b(?:tickets?|violations?|infractions?|fines?|fees|invoice|penalty)\b|"
             r"\bunpaid ticket\b|\bfines?\b.{0,80}\bcourt\b|\b(?:pay|settle) (?:the|your) (?:\w+ )?fines?\b.{0,60}\b(?:here|link|securely|before)\b|"
             r"\b(?:amende|contravention|infraction|peage)s?\b.{0,120}\b(?:pay\w+|regl\w+|penalites|majoration|impaye\w*)\b",
             r"\b(?:pay|paid|payment|unpaid|settled?|outstanding|charged|licen[cs]e|legal|court|pay(?:ez|er)|regl\w+)\b")),
    ("tax", (r"\b(?:highway|bridge|motorway|turnpike|autoroute|number plate|licen[cs]e plate|your plate)\b",
             r"\b(?:you owe|unpaid|without paying|overdue|impaye\w*)\b", r"\b(?:pay|settle|payez|reglez)\b")),
    ("tax", (_OFFICE, r"\b(?:refund|rebate|pay|unpaid|outstanding|fines?|penalt\w+|suspen\w+|verify|confirm|update|"
             r"eligible|not (?:submitted|received)|remboursement|pay(?:er|ez)|regl(?:er|ez)|"
             r"confirme[rz]|mett\w+ a jour)\b")),
    ("tax", (r"\b(?:tax (?:compliance|relief|resolution|debt)|penalty relief|(?:food|snap|ebt) (?:benefits? )?card|benefits card|"
             r"remboursement d'impots?)\b",)),
    # The police or a court that wants you to call or pay.
    ("tax", (r"\b(?:warrant|mandat)\b.{0,40}\b(?:arrest\w*|your name|for you|contre vous)\b|\bjury duty\b.{0,60}\bwarrant\b|"
             r"\b(?:be|being|etre) (?:arrested|arrete)\b.{0,80}\b(?:unless|within|today|si vous)\b",
             r"\b(?:call|phone|contact|pay|appelez|rappelez|payez)\b")),
    # A charge you don't know, with a number to call or a yes to send.
    ("bank", (_MONEY, r"\b(?:payment|transaction|charged?|purchase|order(?:ed)?|debited|deducted|billed|subscription|"
              r"(?:card|you) (?:was |were )?(?:used|paid)|(?:visa|mastercard) was used|utilisee|transfer|paiement|achat|debite|virement|declined|sent to|attempt)\b",
              _NOT_ME + r"|\b(?:did you|was (?:this|it) you|if this was|(?<!stop )to (?:cancel|deny|confirm|discontinue|dispute)|"
              r"cancel your (?:order|plan)|was refunded|pour annuler)\b",
              _CALL + r"|https?:|\b(?:reply|answer) (?:with )?(?:yes|no|y|n|1|help)\b|\bhead to\b|\bvisit\b|\bsupport\b|\bapple pay\b|\bdu? .{0,20}banque\b")),
    ("bank", (_BANKS, r"\b(?:alerts?|fraud|blocked|suspended|declined|on hold|held|pending|unusual|limited|locked|"
              r"restrict\w+|verif\w+|confirm\w*|upgrade|extra payment|additional payment|suspendue?|bloquee?|"
              r"inhabituel\w*|new sign|to accept|stop working|new device|nouvel appareil)\b")),
    ("bank", (r"\byour (?:\w+ )?(?:card|savings|online banking|net ?banking|bank account)\b.{0,60}\b(?:blocked|suspended|locked|frozen|"
              r"disabled|deactivated|limited|restricted)\b|\bblocked your (?:\w+ )?card\b|"
              r"\bbank\b.{0,60}\b(?:blocked|suspended|locked|frozen|disabled|limited|restricted) your (?:access|account)\b|\bbank\b.{0,60}\baccount\b.{0,30}"
              r"\b(?:blocked|suspended|locked|frozen|disabled|limited)\b",)),
    ("bank", (r"\bvotre carte(?! (?:de (?:bibliotheque|membre|fidelite|transport)|cadeau))\b|\bconseiller bancaire\b",
              r"\b(?:bloque\w*|suspendu\w*|inhabituel\w*|frauduleu\w*|desactive\w*|limite\w*|opposition)\b")),
    # Something about a parcel you may be waiting for.
    ("parcel", (r"\b(?:parcel|package|shipment|deliver(?:y|ed|ing)?|colis|livraison|livre)\b",
                r"\b(?:re-?schedul\w+|re-?deliver\w*|delivery (?:attempt|fee)|(?:shipping|customs) fees?|"
                r"(?:wrong|incorrect|incomplete|invalid) (?:\w+ )?(?:address|number)|address\w* discrepanc\w+|on hold|(?:being|is|was) held|"
                r"deliver\w* failed|failed deliver\w*|livraison echouee|"
                r"order could ?n(?:'|o)t be delivered|new delivery (?:date|time)|"
                r"frais de (?:livraison|douane|port)|adresse (?:\w+ )?(?:incorrecte|incomplete|erronee)|"
                r"returned to (?:our|the) depot|find your (?:house|address)|(?:fix|update) (?:the|your) (?:\w+ )?address|douane|"
                r"(?:nouvelle|reprogramme[rz]) (?:la |une |votre )?livraison|n'a pas pu etre livre|en attente)\b")),
    ("parcel", (r"\b(?:purolator|dhl|fedex|ups|usps|royal mail|canada post|postes canada|evri|dpd|an post|auspost|chronopost|colissimo|"
                r"mondial relay|la poste|courier|livreur|colis)\b",
                r"\b(?:missed you|find your (?:house|address)|(?:fix|update) (?:the|your) (?:\w+ )?address|another (?:time|day)|customs (?:payment|charge|duty)|release fee|creneau|point relais|"
                r"boite aux lettres|pas pu etre (?:livre|remis|distribue))\b")),
    # A wallet, a windfall in coins or a sure profit.
    ("crypto", (r"\b(?:airdrop|usdt|crypto assets|crypto ?monnaies?|bitcoin|ethereum|trading|placement|investi\w*)\b",
                r"\b(?:claim|balance|wallet|solde|rendements?|benefices?|gains?|garanti\w*)\b")),
    ("crypto", (r"\b(?:trade|trading|trader|signals|invest|investing|investment|investissez|forex)\b",
                r"\d ?%|\b(?:profits?|returns?|per week|par (?:jour|semaine|mois)|double your)\b",
                r"\b(?:teach|join|guaranteed|earn|made me|start with|group|robot|gagnez|garanti\w*|whats ?app|telegram)\b")),
    ("crypto", (r"\b(?:trust ?wallet|metamask|ledger|trezor|phantom|(?:crypto|digital) (?:\w+ )?wallet)\b",
                r"\b(?:verif\w+|validate|sync\w*|locked|suspended|restricted|lost|update|restore)\b")),
    # Your sign-in, a code or your storage.
    ("account", (r"\b(?:withdrawal|verification|security|sign-?in|log-?in|otp|confirmation|recovery) (?:otp )?code\b|"
                 r"\b(?:otp|code) (?:is the otp )?(?:for your|to confirm)|\buse code\b|\bcode de (?:verification|securite|connexion|retrait)\b",
                 _NOT_ME, _CALL)),
    ("account", (r"\b(?:send|receive|get) (?:you )?(?:a|the) (?:verification )?code\b", r"\b(?:log|sign|get back) in\b|\btrusted contacts?\b")),
    ("account", (r"\b(?:new|unrecogni[sz]ed|unusual|unknown|recent|different) (?:[\w+]+ ){0,3}(?:sign|log)-?[ -]?in\b|"
                 r"\blogged in from a\b|\bregistered on a new device\b|\bnew device .{0,30}added\b|\bcard was added\b|\baccessed from a different\b|"
                 r"\bconnexion (?:inhabituelle|suspecte)\b|\bnouvelle connexion\b",)),
    ("account", (r"\b(?:your|votre) (?:[\w+&-]+ ){0,3}(?:account|id|e-?mail(?: address)?|mailbox|membership|subscription|compte|"
                 r"boite mail|abonnement|password|page|mot de passe)\b.{0,60}\b(?:blocked|disabled|deactivated|suspended|locked|limited|"
                 r"closed|changed|removed|deleted|expire[sd]?|at risk|needs to be updated|is being accessed|re-?login|"
                 r"bloque|suspendu|desactive|limite|expire|verrouille|supprime|annule)\b",)),
    ("account", (r"\b(?:instagram|facebook|whats ?app|tiktok|snapchat|google|gmail|microsoft|outlook|apple|icloud|amazon|paypal|netflix|"
                 r"disney|spotify|linkedin)\b",
                 r"\b(?:confirm (?:it's|that it's) you|(?:was|is)n't you|wasn't done by you|(?:n'est|n'etait) pas vous|nouvel appareil|"
                 r"update your (?:billing|payment)|lose (?:your|access)|(?:could|did)n't renew|paiement a (?:echoue|ete refuse))\b")),
    ("account", (r"\b(?:e-?mail|mailbox|photo|icloud)\b", r"\bstorage\b", r"\b(?:full|limit|upgrade|9\d ?%)")),
    ("account", (r"\bcloud\b", r"\b(?:storage|stockage|folder|photos|stored|data)\b",
                 r"\b(?:full|plein|sature|expired?|overdue|disabled|blocked|erased?|delet\w+|risk|running out|requires|"
                 r"action|deletion|supprime\w*)\b")),
    ("account", (r"\b(?:reset|remove|change|reinitialise\w*|modifie\w*) .{0,30}\b(?:password|2-step|mot de passe)\b|"
                 r"\b(?:verification|security) settings were changed\b|\bremove (?:2-step|two-step)\b|"
                 r"\baccess your mailbox\b|\bpayment method (?:has |have |may have |did ?n't )?(?:expired|go through|failed)\b|"
                 r"\bapple id\b.{0,60}\b(?:verify|used|billed|charged)\b|\bdevice\b.{0,20}\blocated\b",)),
)
_STORY_RX = [(key, [re.compile(p) for p in patterns]) for key, patterns in _STORIES]
# A story is told at the start. The rest of a long letter is about other things.
_STORY_LETTERS = 3000

# A finding that already names the story settles it when the words don't.
_BY_FINDING = {
    "Parcel with an unknown link": "parcel",
    "Parcel with a wrong address": "parcel",
    "Parcel that needs something from you": "parcel",
    "Unpaid toll or ticket": "tax",
    "Threat of arrest or seizure": "tax",
    "Ticket or court notice by text": "tax",
    "Tax refund to claim": "tax",
    "Government message with an unknown link": "tax",
    "Benefit or tax money on hold": "tax",
    "Court notice from an unknown sender": "tax",
    "Government statement from an unknown sender": "tax",
    "Job offer from a stranger": "job",
    "Job offer with easy daily pay": "job",
    "Easy job on a chat app": "job",
    "Job that sends you a check first": "job",
    "Job offer that wants your other email address": "job",
    "Job offer with something to open or sign": "job",
    "Job offer without an interview": "job",
    "Job test that runs code on your computer": "job",
    "Recruiter who wants your protection off": "job",
    "Job that starts on a chat app": "job",
    "Job that wants money first": "job",
    "Job that has you pass on money or parcels": "job",
    "Job that asks for your ID or bank login": "job",
    "Job for students that wants your details": "job",
    "Too much pay for an easy job": "job",
    "Recruiter who doesn't name the job": "job",
    "Family member with a new number": "family",
    "Someone stuck who needs money": "family",
    "Someone in trouble who needs money": "family",
    "Paid to put a sticker on your car": "job",
    "Easy money offer": "crypto",
    "Promise of easy profit": "crypto",
    "Investment tip with sure profits": "crypto",
    "Crypto wallet message from an unknown sender": "crypto",
    "New bank details": "invoice",
    "New bank details and pressure to pay": "invoice",
    "Asks to change where a salary goes": "invoice",
    "Someone posing as your bank": "bank",
    "Hurries you to call a number about a payment": "bank",
    "Asks for a code sent to you": "account",
    "Asks for your PIN or a secret number": "bank",
    "Full mailbox, and a link to sign in": "account",
    "Says your mailbox is about to stop working": "account",
    # What an email in a picture is after (email_tricks.py).
    "Says something is wrong with your mailbox": "account",
    "Wants you to confirm your details": "account",
    "Says your cloud storage is ending": "account",
    "Something is wrong, and a number to call": "bank",
    "A bill with a number to call": "bank",
    "A bill for computer protection or crypto": "bank",
    "Money that waits until you do something": "bank",
    "An alarm hidden in a shared file": "bank",
    "A job that starts with a cheque": "job",
    "Crypto that isn't yours": "crypto",
    "Wants you to verify a crypto wallet": "crypto",
    "Your account, reported by mistake": "account",
    "Wants your email password to show you a message": "account",
    "A job that costs money first": "job",
}
# Blackmail and threats. None of the plans fits, whatever else is in it.
_THREATS = frozenset(("Blackmail that wants crypto", "Threat to share a video of you", "Threat to share private pictures",
                       "Threat to you or your family", "Says it hacked you"))


_PAID_IN_CRYPTO = "Wants money in gift cards or crypto"


def _story(text: str) -> str:
    """The story the words tell, GENERIC when no plan fits it, "" when we don't know it."""
    start = unicodedata.normalize("NFKD", str(text or "")[:_STORY_LETTERS].lower().replace("\u2019", "'"))
    start = " ".join("".join(c for c in start if not unicodedata.combining(c)).split())
    return next((key for key, wanted in _STORY_RX if all(rx.search(start) for rx in wanted)), "")


def classify(text: str, findings=(), kept: str = GENERIC) -> str:
    """The plan that fits a message best, or "generic" when none clearly does.
    `findings` are what the checks saw in it, `kept` what the scan made of the
    whole message with disguised letters put right. This picks words to read
    and nothing else: no score or result comes from it."""
    if any(f.title in _THREATS for f in findings):
        return GENERIC
    told = _story(text) or (kept if kept != GENERIC else known_story(text))
    # Somebody who wants to be paid in crypto doesn't promise you a profit, so the plan about investments doesn't fit.
    if told == "crypto" and any(f.title == _PAID_IN_CRYPTO for f in findings):
        return GENERIC
    if told != GENERIC:
        return told
    return next((_BY_FINDING[f.title] for f in findings if f.title in _BY_FINDING), GENERIC)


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

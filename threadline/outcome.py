"""The three results people read, and the honest account behind each one.

The scanner keeps its own verdicts (MALICIOUS, SUSPICIOUS, LIKELY CLEAN) and
0-100 score for history, stats and API clients. This module turns a finished
scan into what a person sees:

    Likely scam      the score is in the top band: the checks point to a scam
    Be careful       the score is in the middle band, or our own checks
                     flagged the message and the AI review played it down
    Nothing found    the score is in the low band and no check flagged it

The result always follows the score, so there is no "we don't know" answer.
The score shown with a result always agrees with it (see fit).
Four rules keep "Nothing found" honest:

1. If the rules flagged the message and the AI talked the score down below
   the warning line, the result is "Be careful". Two reviewers disagreed,
   and that is worth telling the person.
2. If the AI didn't review the message, for any reason, the label says
   "Nothing found by our checks" and the advice says the AI review didn't
   run. The fixed rules miss some scams, so their silence isn't the same.
3. If a check that matters was tried and failed, the result is "Be careful"
   when any other check saw even a small warning sign. Otherwise the label
   says "Nothing found by our checks" and the advice says we couldn't finish
   every check. A check that was never part of this scan (a message with no
   links, for example) is listed as skipped instead, and the advice says so.
4. If an email holds no words we could read (it's locked, or only a picture or
   a file), the label says "We couldn't read this email", whatever an AI made
   of the subject, and the advice says why and what to do instead.

Those two labels carry the tone "neutral", so every client shows them in a
neutral colour, never the green of a full "Nothing found".

The list of checks, and the list of what left the device, are built from what
this scan recorded while it ran. Nothing here is fixed text that could claim
a check that never happened.

This module imports nothing from the rest of the package, so anything may
import it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

LIKELY_SCAM = "likely_scam"
CANT_CONFIRM = "cant_confirm"
NOTHING_FOUND = "nothing_found"

LABELS = {
    LIKELY_SCAM: "Likely scam",
    CANT_CONFIRM: "Be careful",
    NOTHING_FOUND: "Nothing found",
}

ADVICE = {
    LIKELY_SCAM: ("Don't click or reply. Open the company's site yourself to "
                  "check."),
    CANT_CONFIRM: ("There are warning signs. Check with the person or company "
                   "on a number you already have before you act."),
    NOTHING_FOUND: ("That's not a guarantee. If it asks for money or a "
                    "password, check another way first."),
}

_RANK = {NOTHING_FOUND: 0, CANT_CONFIRM: 1, LIKELY_SCAM: 2}

# Shared by the scanner, the AI review and saved history, so they all agree.
MALICIOUS_AT = 45
SUSPICIOUS_AT = 20

# The scores each result may be shown with.
BANDS = {
    NOTHING_FOUND: (0, SUSPICIOUS_AT - 1),
    CANT_CONFIRM: (SUSPICIOUS_AT, MALICIOUS_AT - 1),
    LIKELY_SCAM: (MALICIOUS_AT, 100),
}

# The stored verdict that goes with each result.
VERDICTS = {LIKELY_SCAM: "MALICIOUS", CANT_CONFIRM: "SUSPICIOUS",
            NOTHING_FOUND: "LIKELY CLEAN"}


def for_score(score: int) -> str:
    """The result a score falls in."""
    score = min(max(score, 0), 100)
    return next(k for k, (low, high) in BANDS.items() if low <= score <= high)


def verdict_for(score: int) -> str:
    """The stored verdict (MALICIOUS, SUSPICIOUS, LIKELY CLEAN) for a score."""
    return VERDICTS[for_score(score)]


def fit(score: int, key: str) -> int:
    """The score to show with this result. Keeps the shown score and the
    shown result in agreement. For display only: later steps of a scan use
    the case's own score."""
    low, high = BANDS[key]
    return min(max(score, low), high)


def milder_than(key: str) -> list:
    """The results that are more reassuring than this one."""
    return [k for k, rank in _RANK.items() if rank < _RANK[key]]


def more_serious(*keys) -> str:
    """The most serious of these results ("" when none is known)."""
    return max((k for k in keys if k in _RANK), key=_RANK.get, default="")


# The stored verdict on its own, for rows and clients with nothing more.
_FROM_VERDICT = {
    "MALICIOUS": LIKELY_SCAM,
    "SUSPICIOUS": CANT_CONFIRM,
    "LIKELY CLEAN": NOTHING_FOUND,
}

# The two lines in the list of checks where an AI read the message.
AI_REVIEW = "AI review"
DEEPER = "Deeper investigation"

# How one check ended.
DONE = "done"          # ran, nothing unusual
HIT = "hit"            # ran and found something
SKIPPED = "skipped"    # not part of this scan
FAILED = "failed"      # should have run and couldn't

# The things a scan writes down as it goes (see Case.activity). Each entry is
# {"what": key, "count": tried, "answered": got an answer}.
VIRUSTOTAL = "virustotal"
URLHAUS = "urlhaus"
ABUSEIPDB = "abuseipdb"
HYBRID = "hybrid_analysis"
RDAP = "rdap"
REDIRECTS = "redirects"
IMAGES = "images"
# Lists we keep a copy of (feeds.py). Looking in one sends nothing anywhere.
CERT_POLSKA = "cert_polska"
PHISHDESTROY = "phishdestroy"
PHISHING_DATABASE = "phishing_database"
# The base models (base_models.py). They run on this server and send nothing.
SIGNATURES = "signatures"                # answered: long enough to compare
SPAMASSASSIN = "spamassassin"            # the whole email
SPAMASSASSIN_PART = "spamassassin_part"  # only part of an email: it didn't run
BAYES = "bayes"                          # count 0: the model file couldn't be read
# Why an email holds no words we could read (unread.py).
LOCKED = "locked"
WEB_PICTURE = "web_picture"              # only a picture that sits on a website
SENT_PICTURE = "sent_picture"            # only a picture, and we found no words in it
ONLY_FILE = "only_file"
_ACTIVITY = (VIRUSTOTAL, URLHAUS, ABUSEIPDB, HYBRID, RDAP, REDIRECTS, IMAGES,
             CERT_POLSKA, PHISHDESTROY, PHISHING_DATABASE,
             SIGNATURES, SPAMASSASSIN, SPAMASSASSIN_PART, BAYES,
             LOCKED, WEB_PICTURE, SENT_PICTURE, ONLY_FILE)
_LISTS = ((VIRUSTOTAL, "VirusTotal"), (URLHAUS, "URLhaus"),
          (ABUSEIPDB, "AbuseIPDB"), (HYBRID, "Hybrid Analysis"))
_SAVED_LISTS = ((CERT_POLSKA, "CERT Polska"), (PHISHDESTROY, "PhishDestroy"),
                (PHISHING_DATABASE, "Phishing.Database"))

# Why the AI review ended the way it did.
AI_DONE = "done"
AI_FAILED = "failed"            # asked, no usable answer
AI_KEY_FAILED = "key_failed"    # the person's own key didn't work
AI_BUSY = "busy"                # the shared daily budget was spent
AI_LIMIT = "limit"              # this account's AI scans are used up
AI_BASIC = "basic"              # a guest's basic scan
AI_OFFLINE = "offline"          # the person turned outside checks off
AI_NOT_NEEDED = "not_needed"    # every other check agreed
AI_OFF = "off"                  # no AI on this server
_AI_SENT = (AI_DONE, AI_FAILED, AI_KEY_FAILED)

# Who an AI review went to, as a scan result names it. A result never names
# the company behind the AI or the model a person picked for their own key.
OUR_AI = "Our AI provider"
YOUR_KEY = "Your AI key"
AI_RECIPIENTS = (OUR_AI, YOUR_KEY)


@dataclass
class Run:
    """What the web app knows about a scan that the case itself doesn't."""
    ai: str = AI_OFF
    ai_name: str = "Claude"    # internal only, never shown
    own_key: bool = False      # the AI ran on the person's own key
    ai_flagged: bool = False   # the AI's own score was above the warning line
    ai_earlier: list = field(default_factory=list)   # sent to before a retry
    offline: bool = False
    # False for a basic scan, which never contacts the linked websites.
    links_allowed: bool = True
    at_home: bool = False      # a copy on the person's own computer (local.py)
    # No link is opened unless the person presses its button.
    on_request: bool = False
    # One result per link picked for the isolated browser (sandbox.detonate).
    sandbox: list = field(default_factory=list)
    # Links the safety rule keeps us from opening (privacy.is_sensitive_link).
    is_private_link: object = None
    screenshot: bool = False        # the message came from a picture
    saved: bool = False             # a summary goes into the person's history
    deep_steps: list | None = None  # the steps of a deeper investigation
    deep_proxy: bool = False        # its visits went through a proxy service
    deep_pages: list = field(default_factory=list)   # what those visits found
    # The result the person already has, when only a page they asked for was
    # added. The new result is never more reassuring than this one.
    at_least: str = ""


def from_verdict(verdict: str) -> str:
    """Unknown or missing is never the reassuring answer."""
    return _FROM_VERDICT.get(str(verdict or "").upper(), CANT_CONFIRM)


def clean(key) -> str:
    """A stored or received outcome key, or "" when it isn't one of ours."""
    return key if isinstance(key, str) and key in LABELS else ""


def decide(verdict: str, rules_verdict: str = "", checks=(), score: int | None = None) -> str:
    """The result for a scan.

    verdict        the final stored verdict, after any AI review
    rules_verdict  the verdict of the fixed rules, before the AI review
    checks         check_list() for this scan
    score          the final score, so the result agrees with it
    """
    key = from_verdict(verdict)
    if score is not None and _RANK[for_score(score)] > _RANK[key]:
        key = for_score(score)
    if key != NOTHING_FOUND:
        return key
    if rules_verdict and from_verdict(rules_verdict) != NOTHING_FOUND:
        return CANT_CONFIRM
    # A check that couldn't finish (a link we couldn't open, a picture we ran
    # out of time reading) next to any other warning sign, however small,
    # is "Be careful", never an all-clear.
    if any(c["status"] == FAILED for c in checks) and any(c["status"] == HIT for c in checks):
        return CANT_CONFIRM
    return NOTHING_FOUND


# "Nothing found" when the AI review didn't answer or a check couldn't finish.
CHECKS_ONLY = "Nothing found by our checks"
# "Nothing found" in an email we saw no words of.
NOT_READ = "We couldn't read this email"
# How history remembers them. 0 is a full "Nothing found".
_GREY = {1: CHECKS_ONLY, 2: NOT_READ}

READING = "Reading the email"
# What stood in the way, and what the person can do.
_NOT_READ = {
    LOCKED: ("It's locked, so we only saw who sent it and the subject.",
             "If you didn't expect a locked email, ask that person on a number you already have before you open it."),
    WEB_PICTURE: ("It's only a picture from a website, and we don't load those.",
                  "Take a screenshot of the email and check that instead."),
    SENT_PICTURE: ("It's only a picture, and we couldn't read any words in it.",
                   "If you see words in it, take a screenshot and check that instead."),
    ONLY_FILE: ("It has no words, only a file, and we never open files.",
                "Don't open a file you didn't expect. Ask that person on a number you already have."),
}


def from_label(label: str) -> str:
    """The result key for a label describe() gave, or "" for any other text."""
    if label in _GREY.values():
        return NOTHING_FOUND
    return next((k for k, text in LABELS.items() if text == label), "")


def grey(shown: dict | None) -> int:
    """The number history keeps for the outcome of a scan (_GREY), 0 for all but the grey ones."""
    shown = shown or {}
    if shown.get("tone") != "neutral":
        return 0
    return next((n for n, label in _GREY.items() if label == shown.get("label")), 1)


def grey_label(number: int) -> str:
    """The label for a number grey() gave."""
    return _GREY.get(number, CHECKS_ONLY)


# The colour family each client uses. "neutral" is only for the labels in _GREY.
TONES = {LIKELY_SCAM: "bad", CANT_CONFIRM: "warn", NOTHING_FOUND: "ok"}


def _ai_reviewed(checks) -> bool:
    return any(c["name"] in (AI_REVIEW, DEEPER) and c["status"] in (DONE, HIT)
               for c in checks)


def looks_clean(verdict: str, rules_verdict: str = "") -> bool:
    """True if neither the rules nor the final verdict raised a warning."""
    return all(from_verdict(v) == NOTHING_FOUND for v in (verdict, rules_verdict or verdict))


def _what_to_do(checks) -> str:
    """Why we couldn't read an email, and what the person can do instead."""
    why = next((c["detail"] for c in checks if c["name"] == READING), "")
    return " ".join(next((told for told in _NOT_READ.values() if told[0] == why), (why,)))


def describe(key: str, checks=(), lowered: bool = False, clean: bool = False) -> dict:
    """The label and advice for a result, as sent to every client. `clean`
    says the checks that ran found no warning signs."""
    advice = ADVICE[key]
    label = LABELS[key]
    failed = [c["name"] for c in checks
              if c["status"] == FAILED or c.get("detail") == _FILTER_SILENT]
    skipped = [c["name"] for c in checks if c["status"] == SKIPPED]
    if key != LIKELY_SCAM and READING in failed:
        if key == NOTHING_FOUND:
            return {"key": key, "label": NOT_READ, "advice": _what_to_do(checks), "tone": "neutral"}
        advice = f"{NOT_READ}. {advice}"
    elif key == CANT_CONFIRM and lowered:
        advice = "Our checks and the AI review didn't agree. " + advice
    elif key != LIKELY_SCAM and failed:
        advice = "We couldn't finish every check. " + advice
    elif key == NOTHING_FOUND and not _ai_reviewed(checks):
        advice = ("The AI review didn't run on this one, and our checks alone "
                  "miss some scams. ") + advice
    elif key == NOTHING_FOUND and skipped:
        advice += " Some checks were skipped, and they're listed below."
    tone = TONES[key]
    if key == NOTHING_FOUND and (failed or not _ai_reviewed(checks)):
        label, tone = CHECKS_ONLY, "neutral"
    return {"key": key, "label": label, "advice": advice, "tone": tone}


def activity(what: str, count: int, answered: int) -> dict:
    if what not in _ACTIVITY:
        raise ValueError("unknown activity " + repr(what))
    return {"what": what, "count": count, "answered": answered}


def clean_activity(items) -> list:
    """Activity from a case a browser sent back: known keys and small whole
    numbers only, so it can't put its own words into the result."""
    kept = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict) or item.get("what") not in _ACTIVITY:
            continue
        count, answered = item.get("count"), item.get("answered")
        if type(count) is int and type(answered) is int and 0 <= answered <= count <= 1000:
            kept.append(activity(item["what"], count, answered))
    return kept[:len(_ACTIVITY)]


def _check(name: str, status: str, detail: str) -> dict:
    return {"name": name, "status": status, "detail": detail}


def _many(count: int, one: str, more: str = "") -> str:
    return f"{count} {one if count == 1 else more or one + 's'}"


def _warnings(case, *categories) -> list:
    return [f for f in case.findings
            if f.category in categories and f.severity in ("bad", "warn")]


def _titles(findings) -> str:
    """The warning signs by name. Titles only: details can quote the message."""
    return "; ".join(dict.fromkeys(f.title for f in findings[:3])) + "."


def _has(case, title: str) -> bool:
    return any(f.title == title for f in case.findings)


def _log(case) -> dict:
    return {item["what"]: item for item in case.activity}


# About the sender of an email in a picture (shown_sender.py). A text's other "domain" findings belong to its link.
_SHOWN_SENDER = "Sender name doesn't match the address"


def _sender(case) -> dict:
    sms = case.kind == "sms"
    hits = _warnings(case, "sender") + [f for f in _warnings(case, "domain") if f.title == _SHOWN_SENDER] if sms \
        else _warnings(case, "auth", "domain")
    if hits:
        return _check("Sender", HIT, _titles(hits))
    if sms:
        if _has(case, "The picture shows the sender's address"):
            return _check("Sender", DONE, "We compared the address in the picture with the name and saw nothing odd. "
                          "A picture can't prove who sent it.")
        if _has(case, "The picture doesn't show the sender's address"):
            return _check("Sender", SKIPPED, "The picture doesn't show the sender's address. Open the sender's details in "
                          "your mail app and take the picture again, and we can compare it with the name.")
        if _has(case, "Sender not provided"):
            return _check("Sender", SKIPPED, "No number or address was given.")
        if _has(case, "Sent from an email address"):
            return _check("Sender", DONE, "It came from an email address. For an email that alone says nothing.")
        return _check("Sender", DONE, "Nothing unusual about the number.")
    results = [case.auth.get(k) for k in ("spf", "dkim", "dmarc")]
    if not case.headers.get("from_addr"):
        return _check("Sender", SKIPPED, "No sender in what we were given.")
    if all(r == "pass" for r in results):
        return _check("Sender", DONE, "The mail records confirm the sender's domain.")
    if "pass" in results:
        return _check("Sender", DONE,
                      "Nothing unusual. Some of the sender's mail records were missing.")
    if any(r in ("fail", "softfail", "permerror") for r in results):
        return _check("Sender", DONE,
                      "Looks forwarded, so the mail records can't confirm the sender.")
    return _check("Sender", DONE,
                  "Nothing unusual in the address. The full mail records weren't "
                  "included, so we can't confirm who sent it.")


def _reading(case) -> dict | None:
    """Only there when it went wrong. Every other check says what it read."""
    why = next((why for why in _NOT_READ if why in _log(case)), "")
    return _check(READING, FAILED, _NOT_READ[why][0]) if why else None


def _wording(case, run: Run) -> dict | None:
    hits = _warnings(case, "content")
    if hits:
        return _check("Wording", HIT, _titles(hits))
    if _reading(case):
        return None         # that line says it already, and the extension shows twelve
    if _has(case, "Language not covered"):
        if run.ai == AI_DONE:
            return _check("Wording", SKIPPED,
                          "Our word checks don't cover this language. The AI "
                          "review read it.")
        return _check("Wording", FAILED,
                      "Our word checks don't cover this language.")
    return _check("Wording", DONE, "No pressure or requests for private details found.")


def _links(case, run: Run) -> dict:
    if not case.urls and run.screenshot:
        # A button's address isn't written on it, so a picture can't show it.
        return _check("Links", SKIPPED, "None written in the screenshot. A button "
                      "in it can still lead somewhere, and we can't see where.")
    if not case.urls:
        return _check("Links", SKIPPED, "None in this message.")
    # In a text the "domain" finding is about the link, unless a picture shows the sender of an email.
    hits = [f for f in _warnings(case, "url", *(["domain"] if case.kind == "sms" else [])) if f.title != _SHOWN_SENDER]
    if hits:
        return _check("Links", HIT, _titles(hits))
    return _check("Links", DONE, _many(len(case.urls), "link") + " looked at. "
                  "No tricks found in the address" + ("." if len(case.urls) == 1 else "es."))


def _lists(case, run: Run) -> dict:
    name = "Scam and abuse lists"
    hits = _warnings(case, "reputation")
    if hits:
        return _check(name, HIT, _titles(hits))
    log = _log(case)
    # Only lists with a fresh copy are in the log, so only those are named.
    saved = [label for key, label in _SAVED_LISTS if key in log]
    note = " Not on the lists we keep on our server: " + ", ".join(saved) + "." if saved else ""
    if run.offline or _has(case, "Reputation checks skipped"):
        return _check(name, SKIPPED, "Outside checks were turned off for this scan." + note)
    tried = [(label, log[key]) for key, label in _LISTS
             if key in log and log[key]["count"]]
    answered = [label for label, item in tried if item["answered"]]
    if answered:
        detail = "Nothing bad on " + " or ".join(answered) + "."
        silent = [label for label, item in tried if not item["answered"]]
        if silent:
            detail += " No answer from " + " or ".join(silent) + "."
        return _check(name, DONE, detail + note)
    # Our own copies don't make up for an outside service that didn't answer.
    if tried:
        return _check(name, FAILED, "No answer from " +
                      " or ".join(label for label, _ in tried) + "." + note)
    if saved:
        return _check(name, DONE, note.strip())
    if not case.urls and not case.attachments:
        return _check(name, SKIPPED, "There was no link or file to look up.")
    return _check(name, SKIPPED, "Not set up on this server.")


def _known_scams(case) -> dict:
    name = "Known scam messages"
    item = _log(case).get(SIGNATURES)
    if not item:
        return _check(name, SKIPPED, "Not set up on this server.")
    hits = _warnings(case, "signature")
    if hits:
        return _check(name, HIT, _titles(hits))
    if not item["answered"]:
        return _check(name, SKIPPED, "Too short to compare with the scam messages we know.")
    return _check(name, DONE, "Not a close copy of any scam message we know.")


# Skipped, not failed: it changes the label (describe) but never the result,
# or a small warning sign would read "Be careful" whenever the filter is down.
_FILTER_SILENT = "SpamAssassin didn't answer in time, so it wasn't counted."


def _spam_filter(case) -> dict | None:
    name = "Spam filter (SpamAssassin)"
    if case.kind == "sms":
        return None
    log = _log(case)
    if SPAMASSASSIN in log:
        if not log[SPAMASSASSIN]["answered"]:
            return _check(name, SKIPPED, _FILTER_SILENT)
        hits = _warnings(case, "spam_filter")
        if hits:
            return _check(name, HIT, _titles(hits))
        if any(f.category == "spam_filter" for f in case.findings):
            return _check(name, DONE, "SpamAssassin read the whole email and put it just over "
                          "its own spam line. That alone isn't enough for us, so it added "
                          "nothing.")
        return _check(name, DONE, "SpamAssassin read the whole email, headers included, "
                      "and didn't call it spam.")
    if SPAMASSASSIN_PART in log:
        return _check(name, SKIPPED, "It needs the whole email with its headers, and we "
                      "only had part of it. In Gmail, the extension can send the whole email.")
    return _check(name, SKIPPED, "Not set up on this server.")


def _word_model(case) -> dict:
    name = "Word model (Bayes)"
    item = _log(case).get(BAYES)
    if not item:
        return _check(name, SKIPPED, "Not set up on this server.")
    if not item["count"]:
        return _check(name, SKIPPED, "The model file on this server couldn't be read.")
    if not item["answered"]:
        return _check(name, SKIPPED, "Too few words it knows to judge this message.")
    hits = _warnings(case, "model")
    if hits:
        return _check(name, HIT, _titles(hits) + " It only counts when our other "
                      "checks already found enough for a warning.")
    if any(f.category == "model" for f in case.findings):
        return _check(name, DONE, "It leans towards scam, but our other checks didn't find "
                      "enough for a warning, so it added nothing.")
    return _check(name, DONE, "The words don't look like the scams it learned from.")


# What the check says when a link ended on a sign-in page.
SIGN_IN = "This link asks you to sign in, so we didn't go further."
_SIGN_IN_HOSTS = ("login.microsoftonline.com", "login.microsoft.com", "login.live.com",
                  "login.windows.net", "account.live.com", "accounts.google.com",
                  "login.yahoo.com", "appleid.apple.com", "idmsa.apple.com")
_SIGN_IN_WORDS = (r"(?:\b|_)(?:log[\s_-]?in|sign[\s_-]?in|log on|sign on|sso|oauth2?|"
                  r"saml2?|work or school account|choose an account)(?:\b|_)")


def _asks_to_sign_in(res: dict) -> bool:
    """True when the page a link ended on is a sign-in page."""
    try:
        parts = urlsplit(str(res.get("final_url") or ""))
    except ValueError:
        return False
    host = (parts.hostname or str(res.get("landed_on") or "")).lower()
    if not host:
        return False
    if host in _SIGN_IN_HOSTS or res.get("status") in (401, 407):
        return True
    asks = res.get("has_password_field") or res.get("credential_fields")
    return bool(asks) and bool(re.search(_SIGN_IN_WORDS, parts.path or "", re.I)
                               or re.search(_SIGN_IN_WORDS, str(res.get("title") or ""), re.I))


def _viewed(res: dict) -> bool:
    return not (res.get("error") or res.get("bot_blocked") or res.get("unread"))


def _visited(res: dict) -> bool:
    """True if the browser contacted the site, whether or not a page loaded."""
    error = str(res.get("error") or "")
    if res.get("redirects"):
        return True    # a website answered, even if a later step was refused
    return error not in ("skipped", "unavailable") and not error.startswith("blocked:")


def _opening(case, run: Run) -> dict | None:
    name = "Opening the links"
    if not case.urls:
        return None
    hits = _warnings(case, "sandbox")
    private = run.is_private_link or (lambda url: False)
    results = [r for r in run.sandbox if isinstance(r, dict)]
    wanted = [r for r in results
              if r.get("by_request") is True or not private(str(r.get("url", "")))]
    if hits and not wanted:
        return _check(name, HIT, _titles(hits))     # only a deeper investigation opened them
    if run.offline:
        return _check(name, SKIPPED, "Outside checks were turned off for this scan.")
    if not run.links_allowed:
        return _check(name, SKIPPED, "We only open a link when you press its button." if run.on_request else
                      "Basic scans don't open links.")
    left = _many(len(unopened_personal(case, run)), "link")
    personal = "" if left.startswith("0 ") else (
        f" We didn't open {left} that " +
        ("looks" if left == "1 link" else "look") + " personal.")
    seen = [r for r in wanted if _viewed(r)]
    total = len(case.urls)
    if not results:
        followed = _log(case).get(REDIRECTS)
        if followed and 0 < followed["answered"] < followed["count"]:
            return _check(name, FAILED, f"Followed {followed['answered']} of "
                          f"{followed['count']} links to the final address. We couldn't "
                          "finish following the rest.")
        if followed and followed["answered"]:
            return _check(name, DONE, "Followed " + _many(followed["answered"], "link") +
                          " to the final address. We didn't open any pages.")
        if followed:
            return _check(name, FAILED, "We couldn't follow the links in this message.")
        if all(private(u.url) for u in case.urls):
            return _check(name, SKIPPED, _PRIVATE_LINKS)
        return _check(name, SKIPPED, "We didn't open any links in this message.")
    if not wanted:
        return _check(name, SKIPPED, _PRIVATE_LINKS)
    flagged = {u.url for u in case.urls if u.flags}
    missed = ""
    if not seen and all(_asks_to_sign_in(r) for r in wanted):
        missed = (SIGN_IN if len(wanted) == 1 else
                  "These links ask you to sign in, so we didn't go further.")
    elif not seen:
        missed = ("We couldn't see the page behind " +
                  ("the link." if len(wanted) == 1 else "any of the links."))
    elif any(str(r.get("url", "")) in flagged and not _viewed(r) for r in wanted):
        missed = "We couldn't see the page behind a link that looks odd."
    if missed:
        return _check(name, FAILED, missed + (" Also: " + _titles(hits) if hits else "") + personal)
    copied = list(dict.fromkeys(w for r in seen for w in r.get("copied_signs") or []))[:4]
    if hits:
        return _check(name, HIT, _titles(hits) + personal + (
            " Signs of a copied page: " + "; ".join(copied) + "." if copied else ""))
    small = (" Small sign" + "s" * (len(copied) > 1) + ", not enough to warn about: " +
             "; ".join(copied) + ".") if copied else ""
    if len(seen) < total:
        return _check(name, DONE, f"Opened {len(seen)} of {total} links in a separate "
                      "browser. Nothing bad seen." + small + personal)
    return _check(name, DONE, "Opened " + _many(len(seen), "link") +
                  " in a separate browser. Nothing bad seen." + small)


_PRIVATE_LINKS = ("The links look personal, like a sign-in or unsubscribe link, "
                  "so we didn't open them.")


def unopened_personal(case, run: Run) -> list:
    """The links that look personal and that nobody asked us to open."""
    private = run.is_private_link or (lambda url: False)
    asked = {str(r.get("url", "")) for r in run.sandbox
             if isinstance(r, dict) and r.get("by_request") is True}
    return [u.url for u in case.urls if private(u.url) and u.url not in asked]


def unopened(case, run: Run) -> list:
    """Every link nobody asked us to open."""
    asked = {str(r.get("url", "")) for r in run.sandbox
             if isinstance(r, dict) and r.get("by_request") is True}
    return [u.url for u in case.urls if u.url not in asked]


def _pictures(case, run: Run) -> dict | None:
    name = "Text in pictures"
    if run.screenshot:
        return _check(name, DONE, "We read the message from your screenshot.")
    item = _log(case).get(IMAGES)
    if not item:
        return None
    hits = _warnings(case, "image")
    if hits:
        return _check(name, HIT, _titles(hits))
    if item["answered"] < item["count"]:
        return _check(name, FAILED, "We couldn't read every picture in this message.")
    return _check(name, DONE, "Read " + _many(item["count"], "picture") + ". Nothing unusual.")


def _files(case) -> dict | None:
    if not case.attachments:
        return None
    hits = _warnings(case, "attachment")
    if hits:
        return _check("Attachments", HIT, _titles(hits))
    return _check("Attachments", DONE, "Nothing unusual in " +
                  _many(len(case.attachments), "file") + ". We never open the files.")


def _ai(case, run: Run) -> dict:
    name = AI_REVIEW
    who = "The AI on your own key" if _on_own_key(run) else "Our AI"
    if run.ai == AI_DONE:
        read = who + " read a filtered copy of the message and "
        if run.ai_flagged:
            return _check(name, HIT, read + "saw warning signs.")
        return _check(name, DONE, read + "saw no clear warning signs.")
    if run.ai == AI_FAILED:
        return _check(name, FAILED, who + " didn't give an answer.")
    if run.ai == AI_KEY_FAILED:
        return _check(name, FAILED, "The AI check with your own key didn't work.")
    if run.ai == AI_BUSY:
        return _check(name, FAILED, "The free AI reviews for today are all used.")
    return _check(name, SKIPPED, {
        AI_LIMIT: "You've used today's AI scans.",
        AI_BASIC: "Basic scans don't include it.",
        AI_OFFLINE: "Outside checks were turned off for this scan.",
        AI_NOT_NEEDED: "Not needed: the other checks agreed.",
    }.get(run.ai, "This server has no AI set up."))


def check_list(case, run: Run | None = None) -> list:
    """Every check for this scan and how it ended, in reading order."""
    run = run or Run(offline=_has(case, "Reputation checks skipped"))
    checks = [_reading(case), _sender(case), _wording(case, run), _links(case, run), _opening(case, run),
              _lists(case, run), _known_scams(case), _spam_filter(case), _word_model(case),
              _pictures(case, run), _files(case), _ai(case, run)]
    if run.deep_steps is not None:
        worked = [s for s in run.deep_steps if not s.get("failed")]
        checks.append(_check(DEEPER, DONE,
                             "The AI took " + _many(len(run.deep_steps), "more step") +
                             (". Not all of them worked."
                              if len(worked) < len(run.deep_steps) else ".")))
    return [{**c, "detail": _at_home(c["detail"])} if run.at_home else c for c in checks if c]


def _at_home(words: str) -> str:
    """The same words where there is no server, only the person's own computer."""
    return (words.replace("This server has no AI set up.", "No AI is set up yet.")
            .replace("on this server", "on this computer").replace("on our server", "on this computer"))


def _on_own_key(run: Run) -> bool:
    return run.own_key or run.ai_name != Run.ai_name


def ai_recipients(run: Run) -> list:
    """Every AI that was sent this message, answered or not, as the result
    names it (AI_RECIPIENTS)."""
    names = [n for n in run.ai_earlier if n in AI_RECIPIENTS]
    if run.ai in _AI_SENT or run.deep_steps is not None:
        names.append(YOUR_KEY if _on_own_key(run) else OUR_AI)
    return list(dict.fromkeys(names))


def left_device(case, run: Run) -> list:
    """Who received something from this scan, and what. [{"to", "what"}]"""
    what = "The screenshot. We read the words in it and" if run.screenshot else \
        "The message and who sent it. We"
    what += " don't keep the message."
    if run.saved:
        what += " We save the sender, subject and result to your history."
    out = [{"to": "CatPhish's server", "what": what}]
    if run.at_home:
        out = [{"to": "CatPhish on this computer", "what":
                what.replace("We save the", "The").replace("result to your", "result are saved to your")}]
    log = _log(case)

    def tried(key: str) -> int:
        return log[key]["count"] if key in log else 0

    steps = [s for s in run.deep_steps or [] if isinstance(s, dict)
             and not str(s.get("outcome", "")).startswith("refused")]
    if tried(VIRUSTOTAL):
        out.append({"to": "VirusTotal",
                    "what": _many(tried(VIRUSTOTAL), "website name") + " from the links."})
    if tried(URLHAUS):
        out.append({"to": "URLhaus",
                    "what": _many(tried(URLHAUS), "link address", "link addresses") + "."})
    if tried(ABUSEIPDB):
        out.append({"to": "AbuseIPDB",
                    "what": "The internet address of the mail server that sent it."})
    if tried(HYBRID):
        out.append({"to": "Hybrid Analysis",
                    "what": "A fingerprint of " + _many(tried(HYBRID), "attached file") +
                            ", not the file itself."})
    if tried(RDAP) or any(s.get("tool") == "domain_age" for s in steps):
        out.append({"to": "The public website register (rdap.org)",
                    "what": "Website names from the links, to see how old the sites are."})

    opened = [r for r in run.sandbox if isinstance(r, dict) and _visited(r)]
    deep_visits = [s for s in steps if s.get("tool") in ("trace_redirects", "open_in_sandbox")
                   and "couldn't open: skipped" not in str(s.get("outcome", ""))
                   and "couldn't open: unavailable" not in str(s.get("outcome", ""))]
    if opened or tried(REDIRECTS) or deep_visits:
        how = "A visit from our server, not from your device."
        if any(r.get("via_proxy") for r in opened) or (deep_visits and run.deep_proxy):
            how = "A visit from our server through a proxy service, not from your device."
        elif run.at_home:
            how = "A visit from your internet address, so they know the message was opened."
        asked = [r for r in opened if r.get("by_request") is True]
        if any(not r.get("error") or r.get("redirects") or r.get("status") for r in asked):
            how += "" if run.on_request else " That includes a link you asked us to open."
        elif asked:    # no reply that proves the website was reached
            how += " That may include a link you asked us to open."
        out.append({"to": "The linked websites", "what": how})
    names = ai_recipients(run)
    if names:
        out.append({"to": " and ".join([names[0]] + [n[0].lower() + n[1:] for n in names[1:]]),
                    "what": "The start of the message and what our checks found. Links are "
                            "cut to the website name, and we hide the addresses, long "
                            "numbers and codes we can spot."})
    else:
        out.append({"to": "AI", "what": "Nothing went to an AI."})
    return out


def settle(key: str, checks: list) -> list:
    """The checks as shown under this result. Small signs that don't add up to
    a warning are still named, but a warning mark next to "Nothing found" would
    say two things at once."""
    if key != NOTHING_FOUND:
        return checks
    return [{**c, "status": DONE,
             "detail": "Not enough for a warning, but worth knowing: " + c["detail"]}
            if c["status"] == HIT else c for c in checks]


def present(case, run: Run) -> dict:
    """The fields every scan result carries on top of the older ones."""
    checks = check_list(case, run)
    key = decide(case.verdict, case.rules_verdict, checks, case.score)
    if _RANK.get(run.at_least, 0) > _RANK[key]:
        key = run.at_least
    checks = settle(key, checks)
    clean = looks_clean(case.verdict, case.rules_verdict)
    lowered = from_verdict(case.verdict) == NOTHING_FOUND and not clean
    shown = describe(key, checks, lowered, clean)
    if key == NOTHING_FOUND and run.links_allowed and not run.offline \
            and unopened_personal(case, run):
        shown["advice"] += " We didn't open every link, because some look personal."
    # The case's own score rides inside the outcome, which every page copies
    # back, so a retry or a link opened later starts from it, not from the
    # score shown.
    shown["case_score"] = case.score
    return {"outcome": shown, "checks": checks,
            "left_device": left_device(case, run),
            "score": fit(case.score, key)}

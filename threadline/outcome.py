"""The three results people read, and the honest account behind each one.

The scanner keeps its own verdicts (MALICIOUS, SUSPICIOUS, LIKELY CLEAN) and
0-100 score for history, stats and API clients. This module turns a finished
scan into what a person sees:

    Fail            there are warning signs worth acting on
    Pass            the AI review and the other checks found nothing worth one
    Not finished    something stopped us, so there is no answer yet

Three rules keep "Pass" honest:

1. A warning from the final verdict is always "Fail", at any strength and
   whatever else didn't work.
2. If the AI didn't review the message, for any reason, there is no "Pass".
   The fixed rules miss most scams, so their silence isn't enough.
3. If a check that matters was tried and failed, there is no "Pass". A check
   that was never part of this scan (a message with no links, for example) is
   listed as skipped instead, and the advice says so.

The fixed rules can flag a message that the AI then clears. That is a "Pass",
with the small signs still listed: the AI can lower a result by one level at
most, and never below strong evidence (see ai.py).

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

# The keys are older than the words people read now. They stay as they are,
# because saved history, API clients and released extensions use them.
FAIL = "likely_scam"
NOT_FINISHED = "cant_confirm"
PASS = "nothing_found"

LABELS = {
    FAIL: "Fail",
    NOT_FINISHED: "Not finished",
    PASS: "Pass",
}

ADVICE = {
    FAIL: ("Don't click or reply. Open the company's site yourself to "
           "check."),
    NOT_FINISHED: ("Call the person or company on a number you already have "
                   "before you act."),
    PASS: ("A pass is not a guarantee. If it asks for money or a "
           "password, check another way first."),
}

_RANK = {PASS: 0, NOT_FINISHED: 1, FAIL: 2}


def milder_than(key: str) -> list:
    """The results that are more reassuring than this one."""
    return [k for k, rank in _RANK.items() if rank < _RANK[key]]


# The stored verdict on its own, for rows and clients with nothing more.
_FROM_VERDICT = {
    "MALICIOUS": FAIL,
    "SUSPICIOUS": FAIL,
    "LIKELY CLEAN": PASS,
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
_ACTIVITY = (VIRUSTOTAL, URLHAUS, ABUSEIPDB, HYBRID, RDAP, REDIRECTS, IMAGES,
             CERT_POLSKA, PHISHDESTROY, PHISHING_DATABASE)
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
AI_UNFINISHED = "unfinished"    # a deeper review that could look at nothing
_AI_SENT = (AI_DONE, AI_FAILED, AI_KEY_FAILED)


@dataclass
class Run:
    """What the web app knows about a scan that the case itself doesn't."""
    ai: str = AI_OFF
    ai_name: str = "Claude"
    ai_flagged: bool = False   # the AI's own score was above the warning line
    ai_earlier: list = field(default_factory=list)   # sent to before a retry
    offline: bool = False
    # False for a basic scan, which never contacts the linked websites.
    links_allowed: bool = True
    # One result per link picked for the isolated browser (sandbox.detonate).
    sandbox: list = field(default_factory=list)
    # Links the safety rule keeps us from opening (privacy.is_sensitive_link).
    is_private_link: object = None
    # Websites where anyone can put a page (feeds.is_shared_site). Seeing one
    # page there says nothing about another. Without it, every site counts.
    is_shared_site: object = None
    screenshot: bool = False        # the message came from a picture
    saved: bool = False             # a summary goes into the person's history
    deep_steps: list | None = None  # the steps of a deeper investigation
    deep_proxy: bool = False        # its visits went through a proxy service
    # The result the person already has, when only a page they asked for was
    # added. The new result is never more reassuring than this one.
    at_least: str = ""


def from_verdict(verdict: str) -> str:
    """Unknown or missing is never the reassuring answer."""
    return _FROM_VERDICT.get(str(verdict or "").upper(), NOT_FINISHED)


def clean(key) -> str:
    """A stored or received outcome key, or "" when it isn't one of ours."""
    return key if isinstance(key, str) and key in LABELS else ""


def saved(verdict: str, key: str = "") -> str:
    """The result for a history row. Rows from before 2026-12-17 can hold a
    warning under the middle key, and a warning is always a "Fail". Rows from
    before results were stored don't say whether an AI read the message, so
    they can't be a "Pass"."""
    return FAIL if from_verdict(verdict) == FAIL else clean(key) or NOT_FINISHED


def decide(verdict: str, rules_verdict: str = "", checks=()) -> str:
    """The result for a scan.

    verdict        the final stored verdict, after any AI review
    rules_verdict  the verdict of the fixed rules, before the AI review
    checks         check_list() for this scan
    """
    if rules_verdict == "MALICIOUS":    # the AI can't clear this, however often it's asked
        return FAIL
    key = from_verdict(verdict)
    return NOT_FINISHED if key == PASS and _stopped(checks) else key


# What a person reads when one of these checks is why there's no answer. The
# AI review comes first: without it there is never a "Pass".
_STOPPED = {
    "Opening the links": "We couldn't see the page behind a link",
    "Scam and abuse lists": "The scam lists didn't answer",
    "Text in pictures": "We couldn't read a picture in it",
    DEEPER: "We couldn't see the page behind a link",
    "Wording": "Our word checks don't cover this language",
}


def _stopped(checks) -> str:
    """Why this scan can't give a "Pass", or "" when nothing stopped it."""
    if not _ai_reviewed(checks):
        failed = any(c["name"] == AI_REVIEW and c["status"] == FAILED for c in checks)
        return "The AI review didn't work" if failed else "The AI didn't review this one"
    return next((_STOPPED.get(c["name"], "One of our checks didn't work")
                 for c in checks if c["status"] == FAILED), "")


def _ai_reviewed(checks) -> bool:
    return any(c["name"] in (AI_REVIEW, DEEPER) and c["status"] in (DONE, HIT)
               for c in checks)


def review_counts(steps, earlier_checks) -> bool:
    """Whether a deeper investigation leaves the message with an AI review:
    one of its steps worked, it needed none, or there was a review before it."""
    earlier = [c for c in earlier_checks if isinstance(c, dict) and "name" in c and "status" in c] \
        if isinstance(earlier_checks, list) else []
    return not steps or any(not s.get("failed") for s in steps) or _ai_reviewed(earlier)


def looks_clean(verdict: str, rules_verdict: str = "") -> bool:
    """True if neither the rules nor the final verdict raised a warning."""
    return all(from_verdict(v) == PASS for v in (verdict, rules_verdict or verdict))


def describe(key: str, checks=(), verdict: str = "", clean: bool = False) -> dict:
    """The label, the reason and the advice for a result, as sent to every
    client. `clean` says neither the fixed rules nor the final verdict raised a
    warning. Released extensions show only the label and the advice, so the
    advice has to make sense without the reason."""
    advice = ADVICE[key]
    if key == FAIL:
        reason = "Looks like a scam" if verdict == "MALICIOUS" else "We found warning signs"
    elif key == PASS:
        reason = "No warning signs found" if clean else "Nothing worth a warning"
        if not clean:
            advice = "We saw a few small signs, and they're listed below. " + advice
        if any(c["status"] == SKIPPED for c in checks):
            advice += " Some checks were skipped, and they're listed below."
    else:
        reason = _stopped(checks) or "We couldn't finish checking this one"
        if not clean:
            advice = "We saw small signs of a scam and couldn't finish every check. " + advice
        elif any(c["status"] == FAILED for c in checks):
            advice = "We couldn't finish every check. " + advice
        elif not _ai_reviewed(checks):
            advice = ("Our basic checks saw no warning signs, but they miss many scams "
                      "without the AI review. ") + advice
    return {"key": key, "label": LABELS[key], "reason": reason, "advice": advice}


def sentence(shown: dict) -> str:
    """The result in one line, for a report or an email: "Fail: looks like..."."""
    reason = shown["reason"]
    return f"{shown['label']}: {reason[0].lower()}{reason[1:]}"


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


def _sender(case) -> dict:
    sms = case.kind == "sms"
    # A text's "domain" findings belong to its link: see _links.
    hits = _warnings(case, "sender") if sms else _warnings(case, "auth", "domain")
    if hits:
        return _check("Sender", HIT, _titles(hits))
    if sms:
        if _has(case, "Sender not provided"):
            return _check("Sender", SKIPPED, "No number or address was given.")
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


def _wording(case, run: Run) -> dict:
    hits = _warnings(case, "content")
    if hits:
        return _check("Wording", HIT, _titles(hits))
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
    # In a text the "domain" finding is about the link, not the sender.
    hits = _warnings(case, "url", *(["domain"] if case.kind == "sms" else []))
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
        for label, item in tried:
            if 0 < item["answered"] < item["count"]:
                detail += f" {label} answered {item['answered']} of {item['count']} questions."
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
    if run.offline:
        return _check(name, SKIPPED, "Outside checks were turned off for this scan.")
    if not run.links_allowed:
        return _check(name, SKIPPED, "Basic scans don't open links.")
    hits = _warnings(case, "sandbox")
    private = run.is_private_link or (lambda url: False)
    results = [r for r in run.sandbox if isinstance(r, dict)]
    wanted = [r for r in results
              if r.get("by_request") is True or not private(str(r.get("url", "")))]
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
        return _check(name, SKIPPED, "This server can't open links.")
    if not wanted:
        return _check(name, SKIPPED, _PRIVATE_LINKS)
    missed = ""
    if not seen:
        missed = ("We couldn't see the page behind " +
                  ("the link." if len(wanted) == 1 else "any of the links."))
    elif any(_matters(r, case, run, seen) for r in wanted if not _viewed(r)):
        missed = (f"Opened {len(seen)} of {total} links. We couldn't see the page "
                  "behind at least one of the others.")
    if missed:
        return _check(name, FAILED, missed + (" Also: " + _titles(hits) if hits else "") + personal)
    if hits:
        return _check(name, HIT, _titles(hits) + personal)
    if len(seen) < total:
        return _check(name, DONE, f"Opened {len(seen)} of {total} links in a separate "
                      "browser. Nothing bad seen." + personal)
    return _check(name, DONE, "Opened " + _many(len(seen), "link") +
                  " in a separate browser. Nothing bad seen.")


# The row of icons at the bottom of ordinary mail. These sites turn scanners
# away, and what they hide is a company's own profile. Only a profile: anyone
# can put a scam in a post.
_SOCIAL = ("facebook.com", "instagram.com", "linkedin.com", "pinterest.com",
           "threads.net", "tiktok.com", "twitter.com", "x.com", "youtube.com")
_PROFILE = re.compile(r"/(?:(?:company|in|school|showcase|channel|c|user)/)?@?[\w.-]*/?")


def _parts(url) -> tuple:
    """(host, path, query) of an address, or empty strings."""
    try:
        parts = urlsplit(url if isinstance(url, str) else "")
        return (parts.hostname or "").removeprefix("www."), parts.path, parts.query
    except ValueError:
        return "", "", ""


def _is_profile(url) -> bool:
    host, path, query = _parts(url)
    return (any(host == site or host.endswith("." + site) for site in _SOCIAL)
            and not query and _PROFILE.fullmatch(path or "/") is not None)


def _matters(res: dict, case, run: Run, seen: list) -> bool:
    """Whether a link we couldn't see leaves the scan unfinished. It does unless
    we know where it goes, and that's a social profile or a website we did see.
    Otherwise a scam could hide its page behind one harmless link."""
    link = next((u for u in case.urls if u.url == str(res.get("url", ""))), None)
    if link is None or link.flags or res.get("by_request") is True:
        return True
    hops = res.get("redirects")
    hops = [h.get("to") for h in hops if isinstance(h, dict)] if isinstance(hops, list) else []
    if not res.get("landed_on"):
        if hops:
            return True    # on its way somewhere else when it stopped
        end = link.url
    else:
        end = res.get("final_url")
    # A profile often sends a scanner on to its own sign-in page.
    host = _parts(end)[0]
    if _is_profile(next((u for u in (link.url, *hops, end) if _same_site(u, host)), end)):
        return False
    shared = run.is_shared_site or (lambda host: True)
    return not host or shared(host) or host not in {_parts(r.get("final_url"))[0] for r in seen}


def _same_site(url, host: str) -> bool:
    return bool(host) and _parts(url)[0] == host


_PRIVATE_LINKS = ("The links look personal, like a sign-in or unsubscribe link, "
                  "so we didn't open them.")


def unopened_personal(case, run: Run) -> list:
    """The links that look personal and that nobody asked us to open."""
    private = run.is_private_link or (lambda url: False)
    asked = {str(r.get("url", "")) for r in run.sandbox
             if isinstance(r, dict) and r.get("by_request") is True}
    return [u.url for u in case.urls if private(u.url) and u.url not in asked]


def _pictures(case, run: Run) -> dict | None:
    name = "Text in pictures"
    if run.screenshot:
        return _check(name, DONE, "We read the message from your screenshot.")
    item = _log(case).get(IMAGES)
    if not item:
        return None
    hits = _warnings(case, "image")
    if item["answered"] < item["count"]:
        return _check(name, FAILED, "We couldn't read every picture in this message." +
                      (" Also: " + _titles(hits) if hits else ""))
    if hits:
        return _check(name, HIT, _titles(hits))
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
    if run.ai == AI_DONE:
        read = run.ai_name + " read a filtered copy of the message and "
        if run.ai_flagged:
            return _check(name, HIT, read + "saw warning signs.")
        return _check(name, DONE, read + "saw no clear warning signs.")
    if run.ai == AI_FAILED:
        return _check(name, FAILED, run.ai_name + " didn't give an answer.")
    if run.ai == AI_UNFINISHED:
        return _check(name, FAILED, run.ai_name + " couldn't look at anything it asked for.")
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
    checks = [_sender(case), _wording(case, run), _links(case, run), _opening(case, run),
              _lists(case, run), _pictures(case, run), _files(case), _ai(case, run)]
    if run.deep_steps is not None:
        worked = [s for s in run.deep_steps if not s.get("failed")]
        nothing = bool(run.deep_steps) and not worked
        pages = [s for s in run.deep_steps if s.get("tool") == "open_in_sandbox"
                 and not str(s.get("outcome", "")).startswith("refused")]
        unseen = (bool(pages) and all(s.get("failed") for s in pages)
                  and not any(_viewed(r) for r in run.sandbox if isinstance(r, dict)))
        # An extra nobody has to run, so one that got nowhere takes no "Pass"
        # away, unless it was the only look anyone had at the linked page.
        checks.append(_check(DEEPER, FAILED if unseen else SKIPPED if nothing else DONE,
                             "The AI took " + _many(len(run.deep_steps), "more step") +
                             (". None of them worked." if nothing else ". Not all of them worked."
                              if len(worked) < len(run.deep_steps) else ".")))
    return [c for c in checks if c]


def ai_recipients(run: Run) -> list:
    """Every AI service that was sent this message, answered or not."""
    names = list(run.ai_earlier)
    if run.ai in _AI_SENT:
        names.append(run.ai_name)
    if run.deep_steps is not None:
        names.append("Claude")
    return list(dict.fromkeys(names))


def left_device(case, run: Run) -> list:
    """Who received something from this scan, and what. [{"to", "what"}]"""
    what = "The screenshot. We read the words in it and" if run.screenshot else \
        "The message and who sent it. We"
    what += " don't keep the message."
    if run.saved:
        what += " We save the sender, subject and result to your history."
    out = [{"to": "CatPhish's server", "what": what}]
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
        asked = [r for r in opened if r.get("by_request") is True]
        if any(not r.get("error") or r.get("redirects") or r.get("status") for r in asked):
            how += " That includes a link you asked us to open."
        elif asked:    # no reply that proves the website was reached
            how += " That may include a link you asked us to open."
        out.append({"to": "The linked websites", "what": how})
    names = ai_recipients(run)
    if names:
        out.append({"to": " and ".join(names),
                    "what": "The start of the message and what our checks found. Links are "
                            "cut to the website name, and we hide the addresses, long "
                            "numbers and codes we can spot."})
    else:
        out.append({"to": "AI", "what": "Nothing went to an AI."})
    return out


def settle(key: str, checks: list) -> list:
    """The checks as shown under this result. Small signs that don't add up to
    a warning are still named, but a warning mark next to "Pass" would say two
    things at once."""
    if key != PASS:
        return checks
    return [{**c, "status": DONE,
             "detail": "Not enough for a warning, but worth knowing: " + c["detail"]}
            if c["status"] == HIT else c for c in checks]


def present(case, run: Run) -> dict:
    """The fields every scan result carries on top of the older ones."""
    checks = check_list(case, run)
    key = decide(case.verdict, case.rules_verdict, checks)
    if _RANK.get(run.at_least, 0) > _RANK[key]:
        key = run.at_least
    checks = settle(key, checks)
    shown = describe(key, checks, case.verdict,
                     looks_clean(case.verdict, case.rules_verdict))
    if key == PASS and run.links_allowed and not run.offline \
            and unopened_personal(case, run):
        shown["advice"] += " We didn't open every link, because some look personal."
    return {"outcome": shown, "checks": checks,
            "left_device": left_device(case, run)}

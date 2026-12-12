"""Cloaking: does a link show scanners something different from people?

A phishing kit that cloaks serves its credential page only to visitors who
look like victims (a phone, a home internet connection) and sends anything
that looks like a scanner (a desktop on a cloud address) to google.com, a
404 or a blank page. A link that does that is hiding from inspection, and
a real company's link has no reason to. So when the sandbox has time, it
opens the same link a second time as a different visitor and compares what
the two visits saw.

The comparison is deliberately cheap and coarse: where the visit ended up
(registered domain), the page title, whether there was a credential form,
how much text there was, and the HTTP status. It only speaks up when the
difference is the kind cloaking produces: a sign-in form for one visitor
and a decoy for the other. Ordinary differences between a site's desktop
and phone layouts (a login box on one, a "Log in" button on the other, a
redirect to the app store) stay silent, because a false alarm on a bank's
real homepage teaches people to ignore the warning.

Everything here is pure: it takes sandbox result dicts and returns a
Finding or None, so it is unit-tested without a browser or a network.
"""

from __future__ import annotations

from . import profiles
from .models import BAD, WARN, Finding
from .urlscan import _safe_urlparse

FINDING_TITLE = "Cloaking: this link shows different content to scanners than to people"

# Where cloaking kits send visitors they don't want: big, harmless sites
# that look like a normal destination to a quick automated check.
DECOY_DOMAINS = frozenset({
    "google.com", "bing.com", "yahoo.com", "duckduckgo.com", "wikipedia.org",
    "youtube.com", "example.com", "example.org", "example.net",
})

# A legitimate link may send phones to the app store instead of the web
# login a desktop gets. That is a layout choice, not cloaking. Matched on the
# full host: play.google.com's registered domain is google.com, a decoy.
APP_STORE_HOSTS = frozenset({"apps.apple.com", "itunes.apple.com",
                             "play.google.com", "appgallery.huawei.com"})

_NOT_FOUND_TITLES = ("404", "not found", "page not found", "403", "forbidden",
                     "access denied", "suspended", "unavailable")

# Less text than this on a page that loaded without error is effectively a
# blank page. Real landing pages, even sign-in pages, carry more.
_BLANK_TEXT_CHARS = 40
_BLANK = "a blank page"


def summarize(result: dict) -> dict:
    """The few facts about a sandbox visit that the comparison needs."""
    if type(result) is not dict:
        raise ValueError("result must be a sandbox result dict")
    has_creds = bool(result.get("has_password_field")) or len(
        result.get("credential_fields") or []) > 0
    status = result.get("status")
    if type(status) is not int:
        status = None
    # None when the page was never read (it timed out mid-observation), so
    # an unread page isn't mistaken for a blank one.
    text_length = result.get("text_length")
    if type(text_length) is not int:
        text_length = None
    return {
        "landed_on": str(result.get("landed_on") or ""),
        "final_url": str(result.get("final_url") or ""),
        "title": str(result.get("title") or "")[:120],
        "credentials": has_creds,
        "text_length": text_length,
        "status": status,
        "error": str(result.get("error") or ""),
        "bot_blocked": bool(result.get("bot_blocked")),
        "profile": str(result.get("profile") or "desktop"),
        "via_proxy": bool(result.get("via_proxy")),
    }


def visitor(summary: dict) -> str:
    """Plain words for who made a visit, e.g. "a phone on a home connection"."""
    profile = profiles.PROFILES.get(summary.get("profile", ""), profiles.DESKTOP)
    if summary.get("via_proxy"):
        return profile.description + " on a home internet connection"
    return profile.description + " from our server"


def decoy_reason(summary: dict) -> str:
    """Why this visit looks like a decoy page, or "" when it looks real."""
    status = summary.get("status")
    if type(status) is int and status >= 400:
        return "an HTTP %d error" % status
    title = summary.get("title", "").lower()
    for marker in _NOT_FOUND_TITLES:
        if marker in title:
            return 'an error page ("%s")' % summary.get("title", "")[:60]
    if summary.get("landed_on", "") in DECOY_DOMAINS:
        return summary["landed_on"]
    if is_blank(summary):
        return _BLANK
    return ""


def is_blank(summary: dict) -> bool:
    text_length = summary.get("text_length")
    return type(text_length) is int and text_length < _BLANK_TEXT_CHARS


def is_app_store(summary: dict) -> bool:
    host = (_safe_urlparse(summary.get("final_url", "")).hostname or "").lower()
    return host in APP_STORE_HOSTS


def _comparable(summary: dict) -> bool:
    # A visit that failed, timed out, was skipped or hit an anti-bot wall
    # says nothing about what the page would have shown.
    if summary["error"] != "" or summary["bot_blocked"]:
        return False
    return summary["landed_on"] != ""


def compare(first: dict, second: dict, url: str) -> Finding | None:
    """A cloaking Finding when two visits to `url` saw meaningfully
    different pages, or None.

    first, second  sandbox result dicts (or summaries from summarize()) for
                   the same link visited as two different visitors
    url            the link as it should appear in the finding (defanged)
    """
    if type(url) is not str:
        raise ValueError("url must be a str")
    a = first if "credentials" in first else summarize(first)
    b = second if "credentials" in second else summarize(second)
    if not _comparable(a) or not _comparable(b):
        return None

    if a["credentials"] == b["credentials"]:
        if a["credentials"]:
            return None  # both saw a sign-in form: nothing hidden
        return _decoy_only(a, b, url)

    trap, other = (a, b) if a["credentials"] else (b, a)
    if is_app_store(other):
        return None
    decoy = decoy_reason(other)
    moved = trap["landed_on"] != other["landed_on"]
    if decoy == "" and not moved:
        # Same site, both real pages, a form on only one: an ordinary
        # desktop/phone layout difference. Not evidence of anything.
        return None

    if decoy != "":
        what = decoy
        if moved and decoy != other["landed_on"]:
            what = decoy + " on " + other["landed_on"]
        severity = BAD
        weight = 30
        if decoy == _BLANK and not moved:
            # A blank page on the same site may only be a slow render on
            # that visit, so it counts for less than a 404 or a decoy site.
            severity = WARN
            weight = 15
    else:
        what = "a different site, " + other["landed_on"]
        severity = WARN
        weight = 15
    detail = (
        "We opened %s twice. Visited as %s, it showed a sign-in form on %s. "
        "Visited as %s, it showed %s instead. Phishing kits do this to hide "
        "the real page from security scanners while still showing it to the "
        "people they target. A genuine company link has no reason to." % (
            url, visitor(trap), trap["landed_on"], visitor(other), what))
    return Finding(severity, FINDING_TITLE, detail, weight=weight, category="sandbox")


def _decoy_only(a: dict, b: dict, url: str) -> Finding | None:
    """Neither visit saw a form, but one was sent to a decoy and the other
    to a real page on a different site: the page itself may need a click
    or a later step, yet one visitor is still being steered away."""
    if a["landed_on"] == b["landed_on"]:
        return None
    a_decoy = decoy_reason(a)
    b_decoy = decoy_reason(b)
    if (a_decoy == "") == (b_decoy == ""):
        return None
    real, decoy = (a, b) if a_decoy == "" else (b, a)
    if is_app_store(real) or is_app_store(decoy):
        return None
    detail = (
        "We opened %s twice. Visited as %s, it went to %s. Visited as %s, it "
        "went to %s instead. Sending some visitors to a harmless page is how "
        "phishing kits hide from scanners." % (
            url, visitor(real), real["landed_on"], visitor(decoy),
            decoy_reason(decoy)))
    return Finding(WARN, FINDING_TITLE, detail, weight=10, category="sandbox")


def second_look_summary(result: dict) -> dict:
    """What the second visit saw, small enough to attach to the first
    visit's result for the UI and the AI brief (no screenshot)."""
    summary = summarize(result)
    summary["visitor"] = visitor(summary)
    return summary

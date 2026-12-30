"""Opening a link we skipped because it looks personal, after the person says yes.

The first scan ends with a signed ticket: the whole result, the links that can
be asked for, and how the scan ended. The page sends the ticket back unchanged
with the number of one link, so nothing here is taken from the browser except
that number. The message itself is never stored.

What the opened page shows can only add to the result. It never turns a warning
into something milder, because no AI has read it.
"""

from __future__ import annotations

import re
import time
from collections import deque
from threading import Lock
from urllib.parse import parse_qsl, urlsplit

from . import feeds, injection, link_notes, outcome, sandbox
from .models import Case, Finding, UrlInfo, case_from_dict
from .privacy import is_sensitive_link, may_ask_to_open
from .scanner import _SEV_ORDER, _verdict
from .urlscan import PLAIN_HTTP, _registered_domain, _safe_urlparse, as_opened, defang_text, is_legit_brand_domain

TICKET_S = 900


USED = "You already asked us to open this link. Scan the message again to open it once more."
STALE = "This result was updated since. Scan the message again to open more links."
BUSY = "We're still opening another link for you. Please wait for it to finish."
DAILY = "You've opened as many skipped links as we allow in a day. Please try again tomorrow."
EVERYONE = ("CatPhish has opened as many skipped links as it can for one day. This isn't "
            "about you. Please try again tomorrow.")


class Claims:
    """Who opened what, for as long as a ticket can live. Each link opens at
    most once, one at a time, and only from the newest version of the result, so
    an older tab can't undo what a later visit found. One process, so memory is
    enough: a restart also makes every older ticket invalid."""

    def __init__(self, per_person: int = 15, everyone: int = 300):
        self.per_person, self.everyone = per_person, everyone
        self._scans: dict = {}     # nonce -> {"at", "used", "version", "busy"}
        self._visits: deque = deque()    # (when, who, nonce, number), the last 24 hours
        self._reviewed: dict = {}  # (who, history row) -> when an AI review changed it
        self._lock = Lock()

    def take(self, nonce: str, number: int, version: int, who) -> str:
        """Reserve one link. Returns "" or the reason it can't be opened."""
        now = time.monotonic()
        with self._lock:
            self._scans = {k: v for k, v in self._scans.items()
                           if v["busy"] or now - v["at"] < TICKET_S + 60}
            while self._visits and now - self._visits[0][0] > 86400:
                self._visits.popleft()
            scan = self._scans.get(nonce, {"used": set(), "version": 0, "busy": False})
            if number in scan["used"]:
                return USED
            if scan["busy"]:
                return BUSY
            if version != scan["version"]:
                return STALE
            if sum(visit[1] == who for visit in self._visits) >= self.per_person:
                return DAILY
            if len(self._visits) >= self.everyone:
                return EVERYONE
            scan["used"].add(number)
            self._scans[nonce] = {**scan, "at": now, "busy": True}
            self._visits.append((now, who, nonce, number))
            return ""

    def finish(self, nonce: str, number: int, contacted: bool) -> None:
        """`contacted` is False only when the browser certainly never got as far
        as the website. Then the person gets the link back."""
        with self._lock:
            scan = self._scans[nonce]
            scan["busy"] = False
            if contacted:
                scan["version"] += 1
            else:
                scan["used"].discard(number)
                # This visit and no other: someone else's may have come after it.
                self._visits = deque(v for v in self._visits if v[2:] != (nonce, number))

    def note_review(self, row: tuple) -> None:
        """An AI review changed this saved scan, so its offer no longer counts."""
        now = time.monotonic()
        with self._lock:
            self._reviewed = {k: at for k, at in self._reviewed.items() if now - at < TICKET_S + 60}
            self._reviewed[row] = now

    def reviewed(self, row: tuple | None) -> bool:
        with self._lock:
            return row in self._reviewed


# The row of icons at the bottom of ordinary mail. Profile pages only: anyone
# can put a scam in a post, and a short link can lead anywhere.
_PROFILE = re.compile(
    r"(?ai)(?:www\.|m\.)?(?:(?:facebook|instagram|twitter|x)\.com/(?!(?:login|dialog|intent|share|sharer|home|i|search|hashtag|explore|settings|messages"
    r"|recover|checkpoint|accounts|oauth|help|privacy|policies)\b)[\w.-]+(?<!\.php)"
    r"|youtube\.com/(?:@|c/|channel/|user/)[\w.-]+"
    r"|(?:tiktok\.com|threads\.(?:net|com))/@[\w.]+)/?"
    r"|(?:www\.|[a-z]{2}\.)?(?:pinterest\.com/[\w.-]+"
    r"|linkedin\.com/(?:company|school|showcase|in)/[\w%-]+)/?")


# Words only. A dot or an escaped sign further up can hold another address.
_OWN_PAGE = re.compile(r"(?:/[\w~+,-]+)*(?:\.(?:html?|aspx?|jsp|page|pdf))?/?")


def _plain(url) -> tuple:
    """(host, path) of a link that is nothing more than that, or two empty
    strings. Campaign tags are fine: they never change where a link goes. A dot
    at the end of the host isn't: it slips past every list of names."""
    try:
        # Only a link that opens as it is written gets this far, so it is read as written.
        parts = urlsplit(url)
        host = parts.hostname or ""
        extra = (as_opened(url) != url or parts.scheme not in ("http", "https") or parts.username is not None
                 or parts.port is not None or parts.fragment or host.endswith(".")
                 or any(not key.startswith("utm_")
                        for key, _ in parse_qsl(parts.query, keep_blank_values=True)))
        return ("", "") if extra else (host, parts.path)
    except (TypeError, ValueError, AttributeError):
        return "", ""


def is_profile(url: str) -> bool:
    """Whether a link goes to somebody's profile page on a social network.
    Those sites show a scanner a sign-in page or nothing at all, so a visit
    tells us nothing and takes the turn of a link that matters."""
    return bool(_PROFILE.fullmatch("".join(_plain(url))))


def is_known_page(url: str) -> bool:
    """Whether the address alone says what is behind a link: a profile, or a
    page on a well-known company's main website, which only the company can
    change."""
    host, path = _plain(url)
    site = host.removeprefix("www.")
    return is_profile(url) or (site == _registered_domain(host) and is_legit_brand_domain(site)
                               and not feeds.is_shared_site(site) and bool(_OWN_PAGE.fullmatch(path)))


def _turn(url: str) -> str:
    """What gets one turn when links are opened: a website, or only this link
    when anyone can put a page there."""
    host = (_safe_urlparse(url).hostname or "").lower().rstrip(".")
    anyones = feeds.is_shared_site(host) or is_legit_brand_domain(host)
    return url if anyones else host.removeprefix("www.")


def is_odd(info: UrlInfo) -> bool:
    """Whether the link has a warning sign. Plain http is a weak one, and on a
    page we know it says nothing: the footers of ordinary mail are full of it."""
    return bool(info.flags) and not (info.flags == [PLAIN_HTTP] and is_known_page(info.url))


def targets(urls: list, limit: int) -> list:
    """The links to open for this message. A profile page isn't worth a visit
    unless something about the link looks odd."""
    return [info for info in prioritize(urls) if is_odd(info) or not is_profile(info.url)][:limit]


def prioritize(urls: list) -> list:
    """The order to open links in.

    On the live server there is time for about three, and the order in an email
    says nothing about which one is dangerous: the logo and the social icons
    come first, and the phishing link is often the eighth. Worse, an attacker
    who knows only the first few are opened can simply put harmless links in
    front of it.

    Links with warning signs go first. Then one link for each website, so a
    second link to a site never takes another site's turn, unless anyone can put
    a page there. After those the rest, with the pages we know by their address.
    Links that look personal go last, because nobody opens those without a yes.
    Within each group the order stays as it was, so the result is predictable.
    """
    if type(urls) is not list:
        raise ValueError("urls must be a list, got " + type(urls).__name__)
    groups: tuple = ([], [], [], [], [])
    sites = set()
    for flagged in (True, False):
        for info in urls:
            if is_odd(info) is not flagged:
                continue
            if is_sensitive_link(info.url):
                groups[3 if flagged else 4].append(info)
                continue
            if not flagged and is_known_page(info.url):
                groups[2].append(info)
                continue
            site = _turn(info.url)
            groups[0 if flagged else 2 if site in sites else 1].append(info)
            sites.add(site)
    return [info for group in groups for info in group]


def choices(case: Case, limit: int) -> list:
    """The skipped links a person can ask for, the ones with warning signs first."""
    picked: list[UrlInfo] = []
    for info in prioritize(case.urls):
        if may_ask_to_open(info.url) and all(info.url != p.url for p in picked):
            picked.append(info)
    return [{"url": p.url, "defanged": p.defanged, "domain": p.domain,
             "flagged": bool(p.flags)} for p in picked[:limit]]


def pack(case: Case, run: outcome.Run, ended: str, links: list, nonce: str,
         ai_summary: str | None, version: int = 0, row: int | None = None, shown: str = "",
         ai_ours: bool = False) -> dict:
    """`row` is the history row of this scan, if it has one. `ended` is the scan's
    own result and `shown` the one the person reads, after their lists. `ai_summary`
    is the AI review's words without our line, and `ai_ours` says we wrote them in
    place of an AI's (ai.OURS): only we sign the ticket, so no AI can set it."""
    return {"case": case.to_dict(), "ended": ended, "shown": shown or ended, "links": links, "nonce": nonce,
            "version": version, "row": row,
            "ai_summary": ai_summary, "ai_ours": ai_ours is True,
            "run": {"ai": run.ai, "ai_name": run.ai_name, "ai_flagged": run.ai_flagged,
                    "own_key": run.own_key,
                    "screenshot": run.screenshot, "saved": run.saved,
                    "sandbox": [{k: v for k, v in r.items() if k != "screenshot"}
                                for r in run.sandbox]}}


def unpack(state: dict) -> tuple:
    """(case, run) from a ticket whose signature was already checked."""
    run = outcome.Run(links_allowed=True, at_least=state["ended"],
                      is_private_link=is_sensitive_link, **state["run"])
    return case_from_dict(state["case"]), run


def _site(url) -> str:
    """Only the website of an address: "https://shop.example/"."""
    parts = _safe_urlparse(str(url or ""))
    return f"{parts.scheme}://{parts.hostname}/" if parts.hostname else ""


def skipped(case: Case, run: outcome.Run, offered: list) -> list:
    """The links we didn't open and can't offer, so the page can still name them."""
    urls = {link["url"] for link in offered}
    left = set(outcome.unopened_personal(case, run)) - urls
    return list(dict.fromkeys(u.defanged for u in case.urls if u.url in left))


def add_page(case: Case, run: outcome.Run, link: dict, result: dict) -> None:
    """Fold one opened page into the case: add its finding, never lower a score."""
    result["by_request"] = True
    # Worded before the address is cut down to its website below.
    result["note"] = result.get("note") or link_notes.note(result)
    # A personal page can put private details in its addresses and its console.
    # The result only needs to know which websites were involved.
    result["console_errors"] = []
    result["final_url"] = _site(result.get("final_url"))
    result["redirects"] = [{**hop, "from": _site(hop.get("from")), "to": _site(hop.get("to"))}
                           for hop in result.get("redirects") or []]
    run.sandbox = [r for r in run.sandbox if r.get("url") != link["url"]] + [result]
    finding = sandbox.sandbox_finding(result, link["defanged"])
    found = ([finding] if finding is not None else []) + new_findings(case, injection.page_findings(result))
    if _raise(case, found):
        case.verdict, case.confidence = _verdict(case.score)
    case.chain = sandbox.chain_after_detonation(case.chain, run.sandbox)


def _worse(*verdicts) -> str:
    return max(verdicts, key=lambda v: len(outcome.milder_than(outcome.from_verdict(v))))


def add_visit(case: Case, run: outcome.Run, url: str, page: dict) -> bool:
    """Fold one page that a deeper investigation opened into the case. It counts
    like a page the scan opened: as evidence of our own, which the AI's opinion
    can't wave away. A page we already know about doesn't count twice. Returns
    True if this one adds to the score."""
    run.deep_pages.append({k: v for k, v in page.items() if k != "screenshot"})
    named = next((u.defanged for u in case.urls if u.url == url), "") or defang_text(url)
    finding = sandbox.sandbox_finding(page, named)
    return _count(case, ([finding] if finding is not None else []) + injection.page_findings(page))


def _raise(case: Case, found: list[Finding], own: bool = False) -> bool:
    """Add findings and their weight to the case. A warning that an opened page
    brings is one of our own checks, so the rules' verdict goes up with it, and no
    later AI review can turn it into "Nothing found". True if they add anything.

    After an AI review the case's score is that AI's. With `own`, small signs only
    add up with what our own checks found, and never with what an AI made of it."""
    case.findings += found
    case.findings.sort(key=lambda f: _SEV_ORDER.get(f.severity, 9))
    weight = sum(f.weight for f in found)
    if weight <= 0:
        return False
    total = min(sum(f.weight for f in case.findings), 100)
    rules, _ = _verdict(total)
    before = case.rules_verdict or case.verdict
    if own and case.rules_verdict:
        case.score, case.rules_verdict = max(case.score, total), _worse(before, rules)
        return True
    case.score = min(case.score + weight, 100)
    case.rules_verdict = _worse(before, rules, _verdict(case.score)[0])
    return True


def new_findings(case: Case, found: list[Finding], by_site: bool = False) -> list[Finding]:
    """The ones the case doesn't have yet, by their title. With `by_site`, two
    websites with the same sign are two signs, the way a scan counts them
    (reputation.py). Words written for an AI count once, wherever they are."""
    def name(finding: Finding) -> tuple:
        return finding.title, finding.detail if by_site and finding.title != injection.FINDING_TITLE else ""
    have, new = {name(f) for f in case.findings}, []
    for finding in found:
        if name(finding) not in have:
            have.add(name(finding))
            new.append(finding)
    return new


def count_findings(case: Case, found: list[Finding]) -> bool:
    """Add what the tools of a deeper investigation found, the way a scan that
    had found it would count it. Returns True if that adds anything."""
    return _count(case, found, own=True)


def _count(case: Case, found: list[Finding], own: bool = False) -> bool:
    if not _raise(case, new_findings(case, found, by_site=own), own):
        return False
    verdict, confidence = _verdict(case.score)
    if _worse(case.verdict, verdict) != case.verdict:
        case.verdict, case.confidence = verdict, confidence
    return True

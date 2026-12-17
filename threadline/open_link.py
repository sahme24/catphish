"""Opening a link we skipped because it looks personal, after the person says yes.

The first scan ends with a signed ticket: the whole result, the links that can
be asked for, and how the scan ended. The page sends the ticket back unchanged
with the number of one link, so nothing here is taken from the browser except
that number. The message itself is never stored.

What the opened page shows can only add to the result. It never turns a warning
into something milder, because no AI has read it.
"""

from __future__ import annotations

import time
from collections import deque
from threading import Lock
from urllib.parse import urlsplit

from . import outcome, sandbox
from .models import Case, UrlInfo, case_from_dict
from .privacy import is_sensitive_link, may_ask_to_open
from .scanner import _SEV_ORDER, _verdict

TICKET_S = 900


USED = "You already asked us to open this link. Scan the message again to open it once more."
STALE = "This result was updated since. Scan the message again to open more links."
BUSY = "We're still opening another link for you. Please wait for it to finish."
DAILY = "You've opened as many skipped links as we allow in a day. Please try again tomorrow."


class Claims:
    """Who opened what, for as long as a ticket can live. Each link opens at
    most once, one at a time, and only from the newest version of the result, so
    an older tab can't undo what a later visit found. One process, so memory is
    enough: a restart also makes every older ticket invalid."""

    def __init__(self, per_person: int = 15, everyone: int = 300):
        self.per_person, self.everyone = per_person, everyone
        self._scans: dict = {}     # nonce -> {"at", "used", "version", "busy"}
        self._visits: deque = deque()    # (when, who, nonce, number), the last 24 hours
        self._rows: dict = {}      # (who, history row) -> what changed that saved scan since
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
            if (len(self._visits) >= self.everyone
                    or sum(visit[1] == who for visit in self._visits) >= self.per_person):
                return DAILY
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

    def changed(self, row: tuple | None, *, opened: int | None = None) -> None:
        """Note what changed one saved scan: an AI review, or the number of links
        opened so far. A page that missed the change must not undo it."""
        if row is None:
            return
        now = time.monotonic()
        with self._lock:
            self._rows = {k: v for k, v in self._rows.items() if now - v["at"] < 86400}
            kept = self._rows.setdefault(row, {"opened": 0, "reviewed": False})
            kept["at"] = now
            if opened is None:
                kept["reviewed"] = True
            else:
                kept["opened"] = opened

    def reviewed(self, row: tuple | None) -> bool:
        """An AI review came after the scan, so its offer no longer counts."""
        with self._lock:
            return self._rows.get(row, {}).get("reviewed", False)

    def missed_one(self, row: tuple | None, opened) -> bool:
        """The page asking for an AI review hasn't seen every link we opened."""
        with self._lock:
            return self._rows.get(row, {}).get("opened", 0) > (
                opened if type(opened) is int else 0)


def choices(case: Case, limit: int) -> list:
    """The skipped links a person can ask for, the ones with warning signs first."""
    picked: list[UrlInfo] = []
    for info in sandbox.prioritize(case.urls):
        if may_ask_to_open(info.url) and all(info.url != p.url for p in picked):
            picked.append(info)
    return [{"url": p.url, "defanged": p.defanged, "domain": p.domain,
             "flagged": bool(p.flags)} for p in picked[:limit]]


def pack(case: Case, run: outcome.Run, ended: str, links: list, nonce: str,
         ai_summary: str | None, version: int = 0, row: int | None = None) -> dict:
    """`row` is the history row of this scan, if it has one."""
    return {"case": case.to_dict(), "ended": ended, "links": links, "nonce": nonce,
            "version": version, "row": row,
            "ai_summary": ai_summary,
            "run": {"ai": run.ai, "ai_name": run.ai_name, "ai_flagged": run.ai_flagged,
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
    try:
        parts = urlsplit(str(url or ""))
        return f"{parts.scheme}://{parts.hostname}/" if parts.hostname else ""
    except ValueError:
        return ""


def skipped(case: Case, run: outcome.Run, offered: list) -> list:
    """The links we didn't open and can't offer, so the page can still name them."""
    urls = {link["url"] for link in offered}
    left = set(outcome.unopened_personal(case, run)) - urls
    return list(dict.fromkeys(u.defanged for u in case.urls if u.url in left))


def add_page(case: Case, run: outcome.Run, link: dict, result: dict) -> None:
    """Fold one opened page into the case: add its finding, never lower a score."""
    result["by_request"] = True
    # A personal page can put private details in its addresses and its console.
    # The result only needs to know which websites were involved.
    result["console_errors"] = []
    result["final_url"] = _site(result.get("final_url"))
    result["redirects"] = [{**hop, "from": _site(hop.get("from")), "to": _site(hop.get("to"))}
                           for hop in result.get("redirects") or []]
    run.sandbox = [r for r in run.sandbox if r.get("url") != link["url"]] + [result]
    finding = sandbox.sandbox_finding(result, link["defanged"])
    if finding is not None:
        case.findings.append(finding)
        case.findings.sort(key=lambda f: _SEV_ORDER.get(f.severity, 9))
        if finding.weight > 0:
            case.score = min(case.score + finding.weight, 100)
            case.verdict, case.confidence = _verdict(case.score)
    case.chain = sandbox.chain_after_detonation(case.chain, run.sandbox)

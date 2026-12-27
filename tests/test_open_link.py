""""Open it anyway": a skipped link opens once, only after a yes, and what it
shows can only add to the result."""

import asyncio
import copy
import json
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from unittest.mock import Mock
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

import app as app_module
from threadline import db, link_notes, open_link, outcome, sandbox, scanner
from threadline.models import Finding
from threadline.privacy import is_sensitive_link, may_ask_to_open, refuse_sensitive

from quick_db import no_disk_wait

PERSONAL = "https://parcel-help.example/confirm?token=abc123"
OTHER = "https://parcel-help.example/unsubscribe?id=9"
MESSAGE = {"raw": f"From: a@shop.example\nSubject: Hi\n\nYour parcel: {PERSONAL} or {OTHER}"}


def page(url, **changes):
    result = sandbox._blank_result()
    result.update({"url": url, "final_url": url, "landed_on": "parcel-help.example", "status": 200,
                   "text_length": 50, "title": "Parcel", **changes})
    return result


# ---- the rule ------------------------------------------------------------

def test_a_yes_covers_only_the_main_page():
    for url in (PERSONAL, OTHER, "https://x.example/" + "a" * 40):
        assert refuse_sensitive(url, False, True)
        assert refuse_sensitive(url, True, False)
        assert not refuse_sensitive(url, True, True)
        # Only a real True counts, never something that looks like one.
        assert refuse_sensitive(url, "true", True) and refuse_sensitive(url, 1, True)
    assert not refuse_sensitive("https://shop.example/shoes", False, False)


@pytest.mark.parametrize("url", [
    "https://user:pw@x.example/reset", "https://user@x.example/reset", "ftp://x.example/reset",
    "javascript:alert(1)//reset", "https:///reset", "https://x.example/reset?" + "a" * 4096,
    "", None, "https://[bad/reset", "data:text/html,reset", "file:///etc/reset"])
def test_some_links_can_never_be_asked_for(url):
    assert not may_ask_to_open(url)
    assert url == "" or url is None or refuse_sensitive(url, True, True)


# ---- the result ----------------------------------------------------------

def _random_case(rng):
    score = rng.randint(0, 100)
    verdict, confidence = scanner._verdict(score)
    links = [PERSONAL, OTHER, "https://plain.example/a"][:rng.randint(1, 3)]
    case = scanner.scan(MESSAGE["raw"], offline=True)
    case.score, case.verdict, case.confidence = score, verdict, confidence
    case.rules_verdict = rng.choice(["", "LIKELY CLEAN", "SUSPICIOUS", "MALICIOUS"])
    case.urls = [copy.deepcopy(case.urls[0]) for _ in links]
    for info, url in zip(case.urls, links):
        info.url = info.defanged = url
        info.flags = rng.choice([[], ["odd"]])
    case.findings = [f for f in case.findings if f.title != "Reputation checks skipped"]
    if rng.random() < .3:
        case.findings.append(Finding("bad", "Odd link", "x", 10, "url"))
    first = [page(url, error=rng.choice(["", "timeout", "skipped"])) if not is_sensitive_link(url)
             else sandbox.skipped_result(url, "x.example") for url in links]
    run = outcome.Run(ai=rng.choice([outcome.AI_DONE, outcome.AI_FAILED, outcome.AI_LIMIT]),
                      sandbox=first, is_private_link=is_sensitive_link)
    return case, run


def test_a_page_never_makes_a_result_milder():
    rng = random.Random(7)
    rank = outcome._RANK
    for _ in range(400):
        case, run = _random_case(rng)
        before = outcome.present(case, run)["outcome"]["key"]
        links = open_link.choices(case, 5)
        state = open_link.pack(case, run, before, links, "n", None)
        again, later = open_link.unpack(state)
        result = page(links[0]["url"], error=rng.choice(["", "", "timeout", "no answer"]),
                      threat_level=rng.choice(["none", "suspicious", "malicious", "unverified"]),
                      threat_signals=["x"], run_command=rng.choice(["", "", "maybe", "likely"]))
        open_link.add_page(again, later, links[0], result)
        after = outcome.present(again, later)
        assert rank[after["outcome"]["key"]] >= rank[before]
        assert again.score >= case.score
        assert [r["url"] for r in later.sandbox].count(links[0]["url"]) == 1
        opening = next(c for c in after["checks"] if c["name"] == "Opening the links")
        assert opening["status"] != outcome.SKIPPED


def test_nothing_found_always_mentions_links_we_skipped():
    case = scanner.scan(MESSAGE["raw"], offline=True)
    case.findings, case.score, case.verdict = [], 0, "LIKELY CLEAN"
    plain = copy.deepcopy(case.urls[0])
    plain.url = "https://plain.example/a"
    case.urls.append(plain)
    results = [sandbox.skipped_result(u.url, "x") for u in case.urls[:2]] + [page(plain.url)]
    run = outcome.Run(ai=outcome.AI_DONE, sandbox=results, is_private_link=is_sensitive_link)
    shown = outcome.present(case, run)
    assert shown["outcome"]["key"] == "nothing_found"
    assert "didn't open every link" in shown["outcome"]["advice"]
    opening = next(c for c in shown["checks"] if c["name"] == "Opening the links")
    assert "We didn't open 2 links that look personal." in opening["detail"]


# ---- the website ---------------------------------------------------------

class Browser:
    """Stands in for the isolated browser and writes down every visit."""

    def __init__(self):
        self.visits, self.answer, self.broken = [], {}, False

    def session(self):
        outer = self

        class Session:
            async def __aenter__(self):
                if outer.broken:
                    raise ConnectionError("worker unavailable")
                return object()

            async def __aexit__(self, *exc):
                return False
        return Session()

    async def open(self, url, consented=False, **kwargs):
        await asyncio.sleep(0)
        if refuse_sensitive(url, consented, True):
            return sandbox.skipped_result(url, "parcel-help.example")
        self.visits.append((url, consented))
        return page(url, **self.answer)


@pytest.fixture
def site(monkeypatch, tmp_path, request):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "open.db"))
    no_disk_wait(monkeypatch, request)
    db.init_db()
    browser = Browser()
    monkeypatch.setattr(scanner, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: True)
    monkeypatch.setattr(app_module.sandbox, "browser_session", browser.session)
    monkeypatch.setattr(app_module.sandbox, "detonate_bounded", browser.open)
    monkeypatch.setattr(app_module, "_OPEN_CLAIMS", open_link.Claims())
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    review = Mock(return_value={"risk_score": 5, "confidence": "HIGH", "summary": "Looks fine.",
                                "actions": []})
    monkeypatch.setattr(app_module.ai, "analyze_case", review)
    client = TestClient(app_module.app, base_url="https://testserver")
    return client, browser, review


def _scan(client, **body):
    return client.post("/api/scan", json={**MESSAGE, **body}).json()


def _open(client, offer, link=0, **kwargs):
    return client.post("/api/open-link", json={"ticket": offer["ticket"], "link": link}, **kwargs)


def _sign_in(client, email):
    uid = db.upsert_google_user(email, "Test", email)["id"]
    client.cookies.set(app_module._COOKIE, db.create_session(uid))
    return uid


def test_nothing_opens_without_a_yes_and_once_after_it(site):
    client, browser, review = site
    result = _scan(client)
    assert browser.visits == []
    assert [s["personal"] for s in result["sandbox"]] == [True, True]
    offer = result["open_links"]
    assert len(offer["links"]) == 2 and "url" not in offer["links"][0]

    first = _open(client, offer)
    assert first.status_code == 200, first.text
    assert first.headers["cache-control"] == "no-store"
    assert browser.visits == [(PERSONAL, True)]
    data = first.json()
    assert all("screenshot" not in visit for visit in data["case"]["sandbox"])
    assert any("a link you asked us to open" in row["what"] for row in data["case"]["left_device"])
    assert [link["opened"] for link in data["open_links"]["links"]] == [True, False]
    # The same link again, with the old ticket or the new one.
    assert _open(client, offer).status_code == 409
    assert _open(client, data["open_links"]).status_code == 409
    assert len(browser.visits) == 1
    # The second link carries what the first one found.
    second = _open(client, data["open_links"], 1).json()
    assert [s["url"] for s in second["case"]["sandbox"] if s.get("by_request")] == [PERSONAL, OTHER]
    assert review.call_count == 1    # the scan's own review, and no other


# ---- a page that sends people on by itself --------------------------------

PLAIN = {"raw": "From: a@shop.example\nSubject: Hi\n\nYour parcel: https://parcel-help.example/track"}
MOVED = {"cross_domain": True, "landed_on": "fee-desk.example", "final_url": "https://fee-desk.example/"}


@pytest.fixture
def ages(site, monkeypatch):
    """A made-up register: which sites it was asked about, and how old they are."""
    client, browser, _ = site
    _sign_in(client, "a@example.org")
    asked, known = [], {"fee-desk.example": 2}

    def answer(domain):
        asked.append(domain)
        return known.get(domain)
    monkeypatch.setattr("threadline.reputation.domain_age_days", answer)
    return client, browser, asked


def test_how_new_a_site_is_that_only_a_browser_gets_to(ages):
    client, browser, asked = ages
    before = _scan(client, **PLAIN)
    assert set(browser.visits) == {("https://parcel-help.example/track", False)} and asked == []
    browser.answer = MOVED
    after = _scan(client, **PLAIN)
    assert asked == ["fee-desk.example"]
    assert "fee-desk.example was registered 2 day(s) ago." in [f["detail"] for f in after["findings"]]
    assert after["score"] >= 20 > before["score"]      # "Be careful", though the AI saw nothing


def test_every_visitor_and_every_link_counts(ages, monkeypatch):
    """The second visitor may be sent somewhere else, a page on a shared site
    takes nobody's place, and a site far down in the message is new to us too."""
    client, browser, asked = ages
    links = [f"https://shop{n}.example/a" for n in range(7)]
    lands = dict(zip(links, ["maple.github.io", "harbor.myshopify.com", "pay-desk.example", "shop6.example", "shop0.example"]))

    async def visit(url, profile=None, **kwargs):
        lands_on = lands.get(url, "") if not (first := url in seen) else "second-desk.example" * (url == links[4])
        seen.add(url)
        site = ".".join(lands_on.split(".")[-2:]) or url.split("/")[2]
        return page(url, landed_on=site, cross_domain=site != url.split("/")[2], profile="desktop" if first else "phone")
    seen = set()
    monkeypatch.setattr(app_module.sandbox, "detonate_bounded", visit)
    monkeypatch.setattr(app_module, "_CLOAKING_MAX_URLS", 5)
    _scan(client, raw="From: a@shop.example\nSubject: Hi\n\n" + "\n".join(links))
    assert sorted(asked) == ["pay-desk.example", "second-desk.example", "shop6.example"]


def test_a_register_we_ask_is_on_the_list_of_who_was_asked(ages):
    client, browser, asked = ages
    browser.answer = MOVED
    result = _scan(client, raw="From: a@shop.example\nSubject: Hi\n\nYour parcel: https://203.0.113.9/track")
    assert asked == ["fee-desk.example"]
    assert any("register" in row["to"] for row in result["left_device"])
    asked.clear()
    browser.answer = {"landed_on": "203.0.113.9"}
    result = _scan(client, raw="From: a@shop.example\nSubject: Hi\n\nYour parcel: https://203.0.113.9/track")
    assert asked == [] and not any("register" in row["to"] for row in result["left_device"])


@pytest.mark.parametrize("landed", ["paypal.com", "parcel-help.example", "", "..", "x", "a/../b.example", "a b.example",
                                    "203.0.113.9", "b\u00fccher.example", "a." * 200 + "example"])
def test_no_register_is_asked_about_these(ages, landed):
    client, browser, asked = ages
    browser.answer = {**MOVED, "landed_on": landed}
    assert _scan(client, **PLAIN)["score"] is not None
    assert asked == []


def test_nobody_is_asked_twice_or_when_nothing_was_opened(ages, monkeypatch):
    client, browser, asked = ages
    browser.answer = {**MOVED, "error": "timeout"}
    _scan(client, **PLAIN)
    browser.answer = MOVED
    _scan(client, **PLAIN, offline=True)
    monkeypatch.setattr(scanner, "reputation_findings", lambda *a, **kw: [
        Finding("bad", "Newly registered domain", "fee-desk.example was registered 2 day(s) ago.", 25, "reputation")])
    said = [f["detail"] for f in _scan(client, **PLAIN)["findings"]]
    assert asked == [] and said.count("fee-desk.example was registered 2 day(s) ago.") == 1


def test_a_slow_register_holds_nobody_up(monkeypatch):
    done, asked = threading.Event(), []
    monkeypatch.setattr(app_module, "_AGES_WAIT_S", 0.5)
    monkeypatch.setattr("threadline.reputation.domain_age_days", lambda domain: asked.append(domain) or done.wait(20))

    async def wait():
        started = time.monotonic()
        found = await app_module._ages_behind(scanner.scan(PLAIN["raw"], offline=True), [page("https://parcel-help.example/track", **MOVED)])
        took = time.monotonic() - started
        done.set()
        return found, took
    found, took = asyncio.run(wait())
    assert found == [] and took < 5 and asked == ["fee-desk.example"]


def test_a_failed_age_lookup_never_costs_the_result(ages, monkeypatch):
    client, browser, _ = ages
    browser.answer = MOVED

    def broken(*args):
        raise RuntimeError("can't start new thread")
    monkeypatch.setattr(app_module, "ages_of", broken)
    assert _scan(client, **PLAIN)["outcome"]


def test_a_new_shops_second_address_counts_once(ages, monkeypatch):
    client, browser, _ = ages
    monkeypatch.setattr(scanner, "reputation_findings", lambda *a, **kw: [
        Finding("bad", "Newly registered domain", "fee-desk.test was registered 2 day(s) ago.", 25, "reputation")])
    browser.answer = MOVED
    found = {f["detail"].split(" ")[0]: f["weight"] for f in _scan(client, **PLAIN)["findings"] if " registered " in f["detail"]}
    assert found == {"fee-desk.test": 25, "fee-desk.example": 0}


def test_a_bad_page_raises_the_result_and_the_history(site):
    client, browser, _ = site
    uid = _sign_in(client, "a@example.org")
    result = _scan(client)
    browser.answer = {"threat_level": "malicious", "run_command": "likely",
                      "threat_signals": ["tells visitors to run a command"]}
    opened = _open(client, result["open_links"]).json()["case"]
    assert opened["score"] > result["score"]
    assert opened["outcome"]["key"] == "likely_scam"
    assert opened["scam_type"] == app_module.playbooks.COMMAND
    row = client.get("/api/history").json()["scans"][0]
    assert row["score"] == opened["score"]
    assert db.ai_usage(uid)[0] == 1


def test_changed_expired_and_borrowed_tickets_are_refused(site, monkeypatch):
    client, browser, _ = site
    monkeypatch.setattr(app_module.app.state.work_budget, "per_caller", 100)
    _sign_in(client, "a@example.org")
    offer = _scan(client)["open_links"]
    good = offer["ticket"]
    swapped = good["evidence"].replace("parcel-help", "someone-else")
    for change in ({"evidence": swapped}, {"expires": good["expires"] + 1},
                   {"signature": "0" * 64}, {"signature": None}, {"evidence": 5},
                   {"expires": "9999999999"}, {"expires": True}):
        assert _open(client, {"ticket": {**good, **change}}).status_code == 403
    assert _open(client, {"ticket": {}}).status_code == 403
    for number in (-1, 2, 99):
        assert _open(client, offer, number).status_code == 400
    stranger = TestClient(app_module.app, base_url="https://testserver")
    assert _open(stranger, offer).status_code == 403
    _sign_in(stranger, "b@example.org")
    assert _open(stranger, offer).status_code == 403
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "testserver")
    assert _open(client, offer, headers={"Origin": "https://evil.example"}).status_code == 403
    # An investigation ticket is signed with the same key but for another use.
    other = app_module._investigation_ticket(1, _scan(client))
    assert _open(client, {"ticket": other}).status_code == 403
    now = time.time()
    monkeypatch.setattr(app_module.time, "time", lambda: now + 901)
    assert _open(client, offer).status_code == 403
    assert browser.visits == []


def test_busy_browser_gives_the_link_back_and_silence_does_not(site, monkeypatch):
    client, browser, _ = site
    offer = _scan(client)["open_links"]
    browser.broken = True
    assert _open(client, offer).status_code == 503
    browser.broken = False
    browser.answer = {"error": "unavailable"}
    silent = _open(client, offer).json()
    assert silent["page"]["error"] == "no answer"
    assert any(row["to"] == "The linked websites" for row in silent["case"]["left_device"])
    assert _open(client, offer).status_code == 409
    assert len(browser.visits) == 1


def test_a_stale_tab_and_a_late_ticket_change_nothing(site, monkeypatch):
    client, browser, _ = site
    _sign_in(client, "a@example.org")
    offer = _scan(client)["open_links"]
    browser.answer = {"threat_level": "malicious", "run_command": "likely", "threat_signals": ["x"]}
    newer = _open(client, offer).json()
    browser.answer = {}
    # A second tab still has the first ticket, where nothing bad was found yet.
    assert _open(client, offer, 1).status_code == 409
    high = newer["case"]["score"]
    assert client.get("/api/history").json()["scans"][0]["score"] == high
    db.raise_scan_result(1, 1, "LIKELY CLEAN", "LOW", 0, "nothing_found", 1)
    assert client.get("/api/history").json()["scans"][0]["score"] == high
    # The next ticket ends when the first one would have.
    assert newer["open_links"]["ticket"]["expires"] == offer["ticket"]["expires"]


def test_daily_limits():
    claims = open_link.Claims(per_person=3, everyone=5)
    for n in range(3):
        assert claims.take(f"a{n}", 0, 0, "ann") == ""
        claims.finish(f"a{n}", 0, True)
    assert claims.take("a9", 0, 0, "ann") == open_link.DAILY
    assert claims.take("b1", 0, 0, "bob") == ""
    claims.finish("b1", 0, False)    # never left, so it doesn't count
    for n in range(2):
        assert claims.take("b1", n, n, "bob") == ""
        claims.finish("b1", n, True)
    assert claims.take("c1", 0, 0, "cat") == open_link.EVERYONE    # not their own limit


def test_many_requests_at_once_open_a_link_once():
    claims = open_link.Claims()
    with ThreadPoolExecutor(32) as pool:
        assert list(pool.map(lambda _: claims.take("n", 0, 0, "ann"), range(2000))).count("") == 1
    assert claims.take("n", 1, 0, "ann") == open_link.BUSY
    claims.finish("n", 0, True)
    assert claims.take("n", 0, 1, "ann") == open_link.USED
    assert claims.take("n", 1, 0, "ann") == open_link.STALE
    assert claims.take("n", 1, 1, "ann") == ""


def test_basic_offline_and_extension_scans_get_no_offer(site):
    client, _, _ = site
    assert "open_links" not in _scan(client, offline=True)
    older = client.post("/api/scan", json=MESSAGE, headers={
        "Accept": "application/x-ndjson", "Origin": "chrome-extension://x"})
    assert "open_links" not in older.text
    plain = client.post("/api/scan", json={"raw": "From: a@shop.example\n\nHello there"}).json()
    assert "open_links" not in plain


def test_open_link_shares_the_scan_limits():
    assert "/api/open-link" in app_module.admission._PATHS


def test_every_kind_of_check_is_counted_once(site, monkeypatch):
    client, browser, _ = site
    monkeypatch.setattr(app_module.agent, "is_configured", lambda: True)

    async def investigate(*args, **kwargs):
        return {"opinion": {"risk_score": 5, "confidence": "HIGH", "summary": "Fine.", "actions": []},
                "steps": []}

    monkeypatch.setattr(app_module.agent, "investigate", investigate)
    uid = _sign_in(client, "work@example.org")
    budget = app_module.app.state.work_budget
    result = _scan(client)
    assert len(budget._starts) == 1
    assert _open(client, result["open_links"], 99).status_code == 400
    assert client.post("/api/explain", json={"case": {}}).status_code == 403
    assert len(budget._starts) == 1
    assert _open(client, result["open_links"]).status_code == 200
    assert len(budget._starts) == 2
    assert client.post("/api/explain", json={"case": result["case_ticket"]}).status_code in (200, 409)

    def look_deeper(case):
        with client.websocket_connect("/ws/investigate") as ws:
            ws.send_json({"case": case.get("case_ticket", case)})
            said = [ws.receive_json()["type"]]
            while said[-1] not in ("error", "quota", "investigation_complete"):
                said.append(ws.receive_json()["type"])
            return said[-1]

    other = _scan(client, raw=MESSAGE["raw"] + " Thanks.")
    count = len(budget._starts)
    assert client.post("/api/explain", json={"case": other["case_ticket"]}).status_code == 200
    assert look_deeper(other) == "investigation_complete"
    assert len(budget._starts) == count + 2
    for _ in range(app_module._DEEP_DAILY_LIMIT):
        db.record_deep_use(uid)
    assert look_deeper(other) == "quota" and look_deeper({"score": 50}) == "error"
    assert len(budget._starts) == count + 2


@pytest.fixture
def ai_says_zero(site, monkeypatch):
    """Retry or look deeper with an AI that calls everything safe. Takes the case a page would send."""
    client, _, review = site
    monkeypatch.setattr(app_module.agent, "is_configured", lambda: True)
    nothing = {"risk_score": 0, "confidence": "HIGH", "summary": "The page says it is fine.", "actions": []}

    async def investigate(*args, **kwargs):
        return {"opinion": dict(nothing), "steps": [], "findings": []}

    monkeypatch.setattr(app_module.agent, "investigate", investigate)

    def ask(then, case):
        review.side_effect, review.return_value = None, dict(nothing)
        if then == "retry":
            reply = client.post("/api/explain", json={"case": case})
            assert reply.status_code == 200, reply.text
            return reply.json()
        with client.websocket_connect("/ws/investigate") as ws:
            ws.send_json({"case": case})
            while (event := ws.receive_json())["type"] not in ("error", "quota", "investigation_complete"):
                pass
        assert event["type"] == "investigation_complete", event
        return event["data"]
    return ask


@pytest.mark.parametrize("then", ["retry", "deep"])
def test_a_warning_from_an_opened_page_outlasts_the_ai(site, ai_says_zero, then):
    """The scan found nothing. The opened page took it to "Be careful", and that is
    one of our own checks: a later AI review can't take it back, in history either."""
    client, browser, _ = site
    uid = _sign_in(client, "a@example.org")
    result = _scan(client)
    assert result["outcome"]["key"] == "nothing_found" and result["score"] == 5
    browser.answer = {"threat_level": "suspicious", "threat_signals": ["x"]}
    data = _open(client, result["open_links"]).json()
    assert data["case"]["outcome"]["key"] == "cant_confirm"
    assert data["case"]["rules_verdict"] == "SUSPICIOUS"
    after = ai_says_zero(then, data["case_ticket"])
    assert after["outcome"]["key"] == db.user_scans(uid)[0]["outcome"] == "cant_confirm"


def test_an_honest_opened_page_leaves_the_rules_verdict(site, ai_says_zero):
    client, _, _ = site
    _sign_in(client, "a@example.org")
    result = _scan(client)
    data = _open(client, result["open_links"]).json()
    assert data["case"]["rules_verdict"] == result["rules_verdict"]
    assert ai_says_zero("deep", data["case_ticket"])["outcome"]["key"] == "nothing_found"


def test_a_warning_from_a_deep_look_outlasts_the_ai_too():
    case = scanner.scan(MESSAGE["raw"], offline=True)
    case.score, case.verdict, case.rules_verdict = 5, "LIKELY CLEAN", "LIKELY CLEAN"
    run = outcome.Run()
    assert open_link.add_visit(case, run, PERSONAL, page(PERSONAL, threat_level="suspicious", threat_signals=["x"]))
    assert (case.score, case.verdict, case.rules_verdict) == (20, "SUSPICIOUS", "SUSPICIOUS")


@pytest.mark.parametrize("then", ["retry", "deep"])
def test_a_page_from_before_this_release_goes_on_after_a_yes(site, ai_says_zero, then):
    """Its script only merges `case` into the result it shows, and sends all of that."""
    client, _, review = site
    _sign_in(client, "a@example.org")
    review.side_effect = ValueError("no answer")
    shown = _scan(client)
    offer = shown.pop("open_links")
    shown.update(_open(client, offer).json()["case"])
    assert ai_says_zero(then, shown)["outcome"]["key"]


def test_a_guest_gets_no_signed_copy_with_an_opened_link(site):
    client, _, _ = site
    data = _open(client, _scan(client)["open_links"]).json()
    assert "case_ticket" not in data and "case_ticket" not in data["case"]


# ---- found by the QA review of 2026-12-17 ---------------------------------

REAL_VISIT = sandbox.detonate_bounded    # the site fixture replaces it
BAD = {"threat_level": "malicious", "run_command": "likely", "threat_signals": ["x"]}


def test_an_older_scan_never_touches_a_newer_history_row(site):
    client, browser, review = site
    uid = _sign_in(client, "a@example.org")
    first = _scan(client)
    review.side_effect = TimeoutError
    second = _scan(client)
    assert first["case_id"] == second["case_id"]
    assert second["outcome"]["label"] == "Nothing found by our checks"
    browser.answer = BAD
    opened = _open(client, first["open_links"]).json()["case"]
    assert opened["outcome"]["key"] == "likely_scam"
    # The second scan replaced the first one's line. What the older page's
    # opened link found still reaches the history: a serious result is never
    # lost, and the line never goes milder.
    [only] = db.user_scans(uid)
    assert (only["score"], only["outcome"]) == (opened["score"], "likely_scam")
    assert only["score"] >= second["score"]


def test_a_newer_page_retry_never_undoes_what_an_older_page_opened(site):
    client, browser, review = site
    uid = _sign_in(client, "a@example.org")
    first = _scan(client)
    review.side_effect = TimeoutError
    second = _scan(client)
    browser.answer = BAD
    opened = _open(client, first["open_links"]).json()["case"]
    assert opened["outcome"]["key"] == "likely_scam"
    # The newer page never saw that link. Its AI retry says the message is
    # fine, and the history must still keep the scam.
    second.pop("open_links", None)
    review.side_effect = None
    review.return_value["risk_score"] = 5
    client.post("/api/explain", json={"case": second["case_ticket"]})
    [only] = db.user_scans(uid)
    assert only["outcome"] == "likely_scam"
    assert only["score"] >= opened["score"]

def test_history_keeps_the_more_serious_score_and_result(site):
    uid = _sign_in(site[0], "a@example.org")
    _scan(site[0])
    row = 1    # the only scan in this database
    ranks = outcome._RANK
    rng, score, rank = random.Random(3), db.user_scans(uid)[0]["score"], 0
    for _ in range(300):
        new, key = rng.randint(0, 100), rng.choice(list(ranks))
        db.raise_scan_result(uid, row, "SUSPICIOUS", "LOW", new, key, 1)
        db.raise_scan_result(uid + 1, row, "MALICIOUS", "HIGH", 100, "likely_scam", 1)
        score, rank = max(score, new), max(rank, ranks[key])
        # The saved score and result are kept in agreement.
        rank = max(rank, ranks[outcome.for_score(score)])
        score = outcome.fit(score, next(k for k in ranks if ranks[k] == rank))
        saved = db.user_scans(uid)[0]
        assert (saved["score"], ranks[saved["outcome"]]) == (score, rank)


def test_a_ticket_from_before_an_ai_retry_is_refused(site):
    client, browser, review = site
    uid = _sign_in(client, "a@example.org")
    review.side_effect = TimeoutError
    scan = _scan(client)
    offer = scan.pop("open_links")
    review.side_effect = None
    review.return_value["risk_score"] = 90
    assert client.post("/api/explain", json={"case": scan["case_ticket"]}).json()["score"] == 90
    assert _open(client, offer).status_code == 409
    assert browser.visits == [] and db.user_scans(uid)[0]["score"] == 90
    review.return_value["risk_score"] = 5
    assert _open(client, _scan(client)["open_links"]).status_code == 200


def test_a_long_queue_never_outlives_the_ticket(site, monkeypatch):
    client, browser, _ = site
    offer = _scan(client)["open_links"]
    now, real = [offer["ticket"]["expires"] - 1], sandbox.acquire_within
    monkeypatch.setattr(app_module.time, "time", lambda: now[0])

    async def slow(*args):
        now[0] += 2
        return await real(*args)
    monkeypatch.setattr(sandbox, "acquire_within", slow)
    assert _open(client, offer).status_code == 403
    assert browser.visits == [] and not app_module._OPEN_CLAIMS._visits


def test_a_refund_goes_to_the_person_who_is_owed_it():
    claims = open_link.Claims(per_person=2)
    assert claims.take("a", 0, 0, "ann") == ""
    assert claims.take("b", 0, 0, "bob") == ""
    claims.finish("a", 0, False)
    claims.finish("b", 0, True)
    assert [visit[1] for visit in claims._visits] == ["bob"]


def test_every_skipped_link_stays_named(site, monkeypatch):
    client, browser, _ = site
    raw = "From: a@shop.example\nSubject: Hi\n\n" + "\n".join(
        f"https://shop.example/confirm?token={n}" for n in range(6))
    scan = _scan(client, raw=raw)
    offer, named = scan["open_links"], {u["defanged"] for u in scan["urls"]}
    assert len(offer["links"]) == 5 and len(offer["more"]) == 1
    assert {row["defanged"] for row in offer["links"]} | set(offer["more"]) == named
    for number in range(5):
        offer = _open(client, offer, number).json()["open_links"]
    assert len(offer["more"]) == 1 and len(browser.visits) == 5
    # Too big to sign: nothing to open, but still named.
    monkeypatch.setattr(app_module, "_MAX_CASE_CHARS", 10)
    offer = _scan(client, raw=raw)["open_links"]
    assert offer["links"] == [] and offer["ticket"] is None and set(offer["more"]) == named


def test_an_opened_page_leaves_no_private_details_behind(site):
    client, browser, _ = site
    secret = "https://parcel-help.example/confirm?token=abc123&name=MARKER"
    browser.answer = {"console_errors": ["MARKER"], "redirects": [
        {"from": secret, "to": "/MARKER", "status": 302}, {"from": secret, "to": secret, "status": 302}]}
    case = _open(client, _scan(client)["open_links"]).json()["case"]
    assert "MARKER" not in str(case)
    assert case["sandbox"][-1]["final_url"] == "https://parcel-help.example/"


def test_a_website_that_answered_is_listed_even_if_a_later_step_was_refused(site):
    client, browser, _ = site
    browser.answer = {"error": "blocked: the link leads to a private network address",
                      "redirects": [{"from": PERSONAL, "to": "http://127.0.0.1/", "status": 302}]}
    case = _open(client, _scan(client)["open_links"]).json()["case"]
    assert any(row["to"] == "The linked websites" for row in case["left_device"])


def test_an_opened_sign_in_page_shows_the_plain_note_not_its_own_title(site):
    client, browser, _ = site
    browser.answer = {"final_url": "https://login.microsoftonline.com/common/oauth2/authorize",
                      "landed_on": "microsoftonline.com",
                      "title": "You can't sign in here with a personal account. "
                               "Use your work or school account instead."}
    reply = _open(client, _scan(client)["open_links"])
    assert reply.status_code == 200, reply.text
    shown = reply.json()["page"]
    assert shown["note"] == link_notes.SIGN_IN
    assert shown["title"] == ""
    assert "work or school" not in json.dumps(shown)


@pytest.mark.parametrize("error", ["unavailable", "timeout", "navigation failed"])
def test_an_unconfirmed_visit_is_never_called_a_visit(site, error):
    client, browser, _ = site
    browser.answer = {"error": error, "status": None}
    case = _open(client, _scan(client)["open_links"]).json()["case"]
    row = next(r for r in case["left_device"] if r["to"] == "The linked websites")
    assert "may include a link you asked us to open" in row["what"]


def test_a_retry_changes_only_its_own_scan(site):
    """Found by QA: a retry used to rewrite the newest scan of the same message."""
    client, browser, review = site
    uid = _sign_in(client, "a@example.org")
    review.side_effect = TimeoutError
    first = _scan(client)
    review.side_effect = None
    later = _scan(client)
    browser.answer = BAD
    opened = _open(client, later["open_links"]).json()
    assert opened["case"]["score"] > 5
    del first["open_links"]
    client.post("/api/explain", json={"case": first["case_ticket"]}).json()
    # The later scan replaced the first one's line. The first page's AI retry
    # can't touch it, and the serious result the later page found stays.
    [only] = db.user_scans(uid)
    assert (only["score"], only["outcome"]) == (opened["case"]["score"], "likely_scam")
    # The newer scan's own offer still works.
    assert _open(client, opened["open_links"], 1).status_code == 200
    before = db.user_scans(uid)
    # Nobody else's row, no other message's row, and nothing that isn't a row.
    for who, row, case_id in ((uid + 1, 2, first["case_id"]), (uid, 2, "other"), (uid, None, first["case_id"]),
                              (uid, True, first["case_id"]), (uid, 2 ** 70, first["case_id"])):
        db.update_scan_result(who, row, case_id, "LIKELY CLEAN", "LOW", 0, "nothing_found", 9)
    assert db.user_scans(uid) == before


def test_a_page_that_missed_an_opened_link_cannot_undo_it(site, monkeypatch):
    client, browser, review = site
    monkeypatch.setattr(app_module.app.state.work_budget, "per_caller", 100)
    uid = _sign_in(client, "a@example.org")
    review.side_effect = TimeoutError
    scan = _scan(client)
    offer = scan.pop("open_links")
    review.side_effect = None
    browser.answer = BAD
    reply = _open(client, offer).json()    # say this never arrived
    opened = reply["case"]
    calls = review.call_count
    # Kept with the saved scan, so a restart in between changes nothing.
    monkeypatch.setattr(app_module, "_OPEN_CLAIMS", open_link.Claims())
    for count in (None, 0, -1, "1", True, 2 ** 70):
        older = app_module._case_ticket(uid, {**scan, "links_opened": count})
        stale = client.post("/api/explain", json={"case": older})
        assert stale.status_code == 409
    db.update_scan_result(uid, 1, scan["case_id"], "LIKELY CLEAN", "LOW", 0, "nothing_found", 0)
    assert review.call_count == calls
    assert db.user_scans(uid)[0]["score"] == opened["score"]
    assert client.post("/api/explain", json={"case": reply["case_ticket"]}).status_code == 200


def test_skipped_links_are_named_without_a_browser_too(site, monkeypatch):
    client, _, _ = site
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    scan = _scan(client)
    assert scan["open_links"]["links"] == []
    assert set(scan["open_links"]["more"]) == {u["defanged"] for u in scan["urls"]}


def test_a_browser_that_never_started_costs_nothing(site, monkeypatch):
    client, _, _ = site

    class Broken:
        async def new_context(self, **kwargs):
            raise sandbox.PlaywrightError("no context")

    monkeypatch.setattr(sandbox, "detonate_bounded", REAL_VISIT)
    for consented, error in ((True, "skipped"), (False, "Error")):
        url = PERSONAL if consented else "https://shop.example/a"
        result = asyncio.run(sandbox.detonate(url, browser=Broken(), consented=consented))
        assert result["error"] == error
    session = type("S", (), {"__aenter__": lambda self: asyncio.sleep(0, Broken()),
                             "__aexit__": lambda self, *exc: asyncio.sleep(0, False)})
    monkeypatch.setattr(sandbox, "browser_session", session)
    assert _open(client, _scan(client)["open_links"]).status_code == 503
    assert not app_module._OPEN_CLAIMS._visits



def test_a_scam_then_a_timed_out_rescan_stays_a_scam_and_grey_is_grey(site):
    """Security re-check of #135: the AI said Likely scam, then the rescan's
    AI timed out. History must keep Likely scam, never a green Nothing found."""
    client, browser, review = site
    uid = _sign_in(client, "a@example.org")
    review.return_value["risk_score"] = 95
    first = _scan(client)
    assert first["outcome"]["key"] == "likely_scam"
    review.side_effect = TimeoutError
    second = _scan(client)
    assert second["outcome"]["label"] == "Likely scam"   # the page says the same
    assert second["score"] == first["score"]
    assert second["checks"][0]["name"] == "Earlier check"
    [only] = db.user_scans(uid)
    assert (only["outcome"], only["verdict_label"]) == ("likely_scam", "Likely scam")
    assert only["score"] == first["score"] and only["tone"] == "bad"
    # An AI retry of the rescan can't take the line below the scam either.
    review.side_effect = None
    review.return_value["risk_score"] = 2
    client.post("/api/explain", json={"case": second["case_ticket"]})
    [only] = db.user_scans(uid)
    assert only["outcome"] == "likely_scam" and only["score"] == first["score"]


def test_history_shows_a_checks_only_result_grey(site):
    client, browser, review = site
    uid = _sign_in(client, "b@example.org")
    review.side_effect = TimeoutError
    _scan(client)
    [only] = db.user_scans(uid)
    assert (only["outcome"], only["verdict_label"], only["tone"]) == (
        "nothing_found", "Nothing found by our checks", "neutral")


def _mail(*links):
    return scanner.scan(("From: a@shop.example\nSubject: Hi\n\n" + " ".join(links)).encode(), offline=True)


@pytest.mark.parametrize("starting, links, ended", [
    # A page can't hide by being slow: it had its turn.
    (0, {"slow": 9, "next": 9}, ["timeout", "skipped"]),
    # A link that only got the last moments ran out of time.
    (0, {"quick": 0.4, "slow": 9, "next": 9}, ["", "skipped", "skipped"]),
    (0.45, {"quick": 0.1, "slow": 9}, ["", "skipped"])])
@pytest.mark.parametrize("closing", [0, 0.25])
def test_a_slow_page_was_tried_and_one_we_never_got_to_was_not(monkeypatch, starting, links, ended, closing):
    monkeypatch.setattr(app_module, "_SANDBOX_BUDGET_S", 0.6)
    monkeypatch.setattr(app_module, "_SANDBOX_TIMEOUT_MS", 360)
    monkeypatch.setattr(app_module, "_SANDBOX_STAGE_GRACE_S", 0.1)
    monkeypatch.setattr(sandbox, "is_available", lambda: True)

    @asynccontextmanager
    async def browser():
        # Time a slow browser takes to start or to close isn't the page's.
        await asyncio.sleep(starting)
        try:
            yield object()
        finally:
            await asyncio.sleep(closing)

    async def visit(url, **kwargs):
        await asyncio.sleep(links[urlsplit(url).hostname.split(".")[0]])
        return page(url)

    monkeypatch.setattr(sandbox, "browser_session", browser)
    monkeypatch.setattr(sandbox, "detonate_bounded", visit)
    case = _mail(*(f"https://{name}.example/" for name in links))
    assert [r["error"] for r in asyncio.run(app_module._detonate_case(case, False))] == ended


def test_mail_with_only_profile_links_starts_no_browser(monkeypatch):
    started, told = [], []

    async def tell(*args):
        told.append(args)

    monkeypatch.setattr(sandbox, "is_available", lambda: True)
    monkeypatch.setattr(sandbox, "browser_session", lambda: started.append(1))
    case = _mail("https://www.facebook.com/shop", "https://x.com/shop")
    assert asyncio.run(app_module._detonate_case(case, False, tell)) == []
    assert not started and not told
    case.findings = []
    check = next(c for c in outcome.check_list(case, outcome.Run()) if c["name"] == "Opening the links")
    assert "server" not in check["detail"]

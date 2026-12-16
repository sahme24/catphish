""""Open it anyway": a skipped link opens once, only after a yes, and what it
shows can only add to the result."""

import asyncio
import copy
import random
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

import app as app_module
from threadline import db, open_link, outcome, sandbox, scanner
from threadline.models import Finding
from threadline.privacy import is_sensitive_link, may_ask_to_open, refuse_sensitive

PERSONAL = "https://parcel-help.example/confirm?token=abc123"
OTHER = "https://parcel-help.example/unsubscribe?id=9"
MESSAGE = {"raw": f"From: a@shop.example\nSubject: Hi\n\nYour parcel: {PERSONAL} or {OTHER}"}


def page(url, **changes):
    result = sandbox._blank_result()
    result.update(url=url, final_url=url, landed_on="parcel-help.example", status=200,
                  text_length=50, title="Parcel", **changes)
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
def site(monkeypatch, tmp_path):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "open.db"))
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
    db.update_scan_result(1, newer["case"].get("case_id", ""), "LIKELY CLEAN", "LOW", 0, "", True)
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
    assert claims.take("c1", 0, 0, "cat") == open_link.DAILY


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

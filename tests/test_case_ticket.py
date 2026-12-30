"""An AI retry and a deep investigation on the website start only from a result this
server made for that account, and go on from it as they always did."""

import json
import socket
import threading
import time

import pytest
from fastapi.testclient import TestClient

import app as app_module
from threadline import db, open_link, scanner

from quick_db import no_disk_wait

TEXT = "Your parcel is on hold. Pay the $1.99 fee today at https://parcel-help.example/pay"
OPINION = {"risk_score": 60, "confidence": "HIGH", "summary": "A fake parcel text.", "actions": ["Delete it."]}
# What the page has always been told, plus the signed copy.
RETRY = {"score", "verdict", "confidence", "summary", "actions", "scam_type", "rules_verdict", "outcome",
         "checks", "left_device", "ai_sent_to", "recommendations", "verdict_label",
         "verification_step", "action_plan", "sender_list", "report_markdown", "case_ticket"}
LOOK = RETRY | {"findings", "links_opened", "steps", "deep_uses_left"}


class Site:
    """The website with one account, and a note of every paid call."""

    def __init__(self, monkeypatch):
        self.asked, self.opens = [], []
        monkeypatch.setattr(scanner, "reputation_findings", lambda *a, **kw: [])
        monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
        monkeypatch.setattr(app_module, "_OPEN_CLAIMS", open_link.Claims())
        monkeypatch.setattr(app_module.app.state.work_budget, "per_caller", 1000)
        monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
        monkeypatch.setattr(app_module.agent, "is_configured", lambda: True)
        monkeypatch.setattr(app_module.ai, "analyze_case", self.review)
        monkeypatch.setattr(app_module.agent, "investigate", self.investigate)
        self.works = False
        self.client, self.uid = self.person("sam@example.org")

    def person(self, email):
        client = TestClient(app_module.app, base_url="https://testserver")
        uid = db.upsert_google_user(email, "Test", email)["id"]
        client.cookies.set(app_module._COOKIE, db.create_session(uid))
        return client, uid

    def review(self, case, **_):
        self.asked.append(case)
        if not self.works:
            raise ValueError("no answer")
        return dict(OPINION)

    async def investigate(self, case, open_page, on_step=None, api_key=None):
        self.asked.append(case)
        return {"opinion": dict(OPINION), "steps": []}

    def scan(self, **body):
        """A result no AI has read yet: the page offers a retry for it."""
        self.works = False
        result = self.client.post("/api/scan", json={"raw": TEXT, "kind": "sms", **body}).json()
        self.asked.clear()
        self.works = True
        return result

    def retry(self, case, client=None):
        return (client or self.client).post("/api/explain", json={"case": case})

    def look(self, case, client=None):
        with (client or self.client).websocket_connect("/ws/investigate") as ws:
            ws.send_json({"case": case})
            while (event := ws.receive_json())["type"] not in ("error", "quota", "investigation_complete"):
                pass
        return event

    def spent(self):
        with db._connect() as conn:
            return [conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("ai_retries", "deep_uses")]


@pytest.fixture
def site(monkeypatch, tmp_path, request):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "case.db"))
    no_disk_wait(monkeypatch, request)
    db.init_db()
    return Site(monkeypatch)


def _altered(result):
    """What somebody could send instead of the signed copy."""
    good = result["case_ticket"]
    case = json.loads(good["evidence"])
    milder = {**case, "score": 0, "verdict": "LIKELY CLEAN", "findings": []}
    text = json.dumps(milder, separators=(",", ":"))
    yield "nothing", {}
    yield "a result with no signed copy", {k: v for k, v in result.items() if k != "case_ticket"}
    yield "a result around a changed copy", {**result, "case_ticket": {**good, "evidence": text}}
    yield "a case written by hand", {**milder, "case_id": "ABC123"}
    yield "another case under the old signature", {**good, "evidence": text}
    yield "one more space", {**good, "evidence": good["evidence"] + " "}
    yield "a later end", {**good, "expires": good["expires"] + 1}
    yield "an end that isn't a number", {**good, "expires": str(good["expires"])}
    yield "true for an end", {**good, "expires": True}
    yield "no signature", {k: v for k, v in good.items() if k != "signature"}
    yield "an empty signature", {**good, "signature": ""}
    yield "letters no signature has", {**good, "signature": "é" * 64}
    yield "a list for a signature", {**good, "signature": [good["signature"]]}
    yield "a case that isn't text", {**good, "evidence": case}
    yield "half a letter", {**good, "evidence": "\ud800"}
    yield "a case beside the signed one", {**good, "score": 0, "findings": []}
    yield "the extension's signature", {
        **good, "signature": app_module._case_signature(1, good["expires"], good["evidence"])}
    yield "the signature for links", {
        **good, "signature": app_module._case_signature("open-link:1", good["expires"], good["evidence"])}


def test_only_the_signed_case_is_accepted(site):
    result = site.scan()
    before, spent = db.user_scans(site.uid), site.spent()
    for what, case in _altered(result):
        body = json.dumps({"case": case})
        reply = site.client.post("/api/explain", content=body, headers={"Content-Type": "application/json"})
        assert (reply.status_code, reply.json()["detail"]) == (403, app_module._CASE_REFUSED), what
        event = site.look(case)
        assert event == {"type": "error", "message": app_module._CASE_REFUSED}, what
    assert site.asked == [] and site.spent() == spent
    assert db.user_scans(site.uid) == before


def test_a_page_from_before_this_release_goes_on(site):
    """A page loaded before tickets existed sends its whole result. Only the
    signed copy inside it is read: the fields around it change nothing."""
    result = site.scan()
    milder = {**result, "score": 0, "verdict": "LIKELY CLEAN", "findings": [], "history_row": None}
    reply = site.retry(milder)
    assert reply.status_code == 200
    [asked] = site.asked
    assert asked["score"] == result["outcome"]["case_score"] and asked["findings"] == result["findings"]
    assert db.user_scans(site.uid)[0]["score"] == 60
    then = {**result, **reply.json(), "findings": []}
    event = site.look(then)
    assert event["type"] == "investigation_complete"
    assert site.asked[-1]["findings"] == result["findings"]


def test_a_signed_case_belongs_to_one_account_and_ends(site, monkeypatch):
    result = site.scan()
    other, _ = site.person("alex@example.org")
    assert site.retry(result["case_ticket"], other).status_code == 403
    assert site.look(result["case_ticket"], other)["message"] == app_module._CASE_REFUSED
    now = time.time()
    monkeypatch.setattr(app_module.time, "time", lambda: now + app_module._CASE_TICKET_S + 60)
    assert app_module._signed_case(result["case_ticket"], site.uid) is None
    assert site.asked == []


def test_a_website_case_is_no_use_anywhere_else(site):
    ticket = site.scan()["case_ticket"]
    headers = {"x-catphish-client": "extension-v2"}
    assert site.client.post("/api/investigate", json={"case": ticket}, headers=headers).status_code == 403
    assert site.client.post("/api/open-link", json={"ticket": ticket, "link": 0}).status_code == 403


@pytest.mark.parametrize("live", [False, True])
def test_a_retry_goes_on_as_before(site, live):
    if live:
        site.works = False
        with site.client.websocket_connect("/ws/scan") as ws:
            ws.send_json({"raw": TEXT, "kind": "sms"})
            while (event := ws.receive_json())["type"] != "scan_complete":
                pass
        result, site.works = event["data"], True
        site.asked.clear()
    else:
        result = site.scan()
    reply = site.retry(result["case_ticket"])
    assert reply.status_code == 200 and reply.json().keys() == RETRY
    [asked] = site.asked
    for field in ("kind", "headers", "auth", "urls", "findings", "body_preview"):
        assert asked[field] == result[field]
    assert asked["score"] == result["outcome"]["case_score"]
    assert reply.json()["summary"] == f"{app_module.ai.NOTE} {OPINION['summary']}"
    assert reply.json()["actions"] == [] and reply.json()["score"] == 60
    assert db.user_scans(site.uid)[0]["score"] == 60


def test_a_deep_investigation_goes_on_as_before(site):
    result = site.scan()
    event = site.look(result["case_ticket"])
    assert event["type"] == "investigation_complete" and event["data"].keys() == LOOK
    [asked] = site.asked
    for field in ("kind", "headers", "auth", "urls", "findings", "body_preview"):
        assert asked[field] == result[field]
    assert event["data"]["score"] == 60 and db.user_scans(site.uid)[0]["score"] == 60


def test_each_answer_brings_the_next_signed_case(site):
    """A retry, then a deeper look, then a retry: each starts from the last result."""
    result = site.scan()
    first = site.retry(result["case_ticket"]).json()
    then = site.look(first["case_ticket"])["data"]
    last = site.retry(then["case_ticket"])
    assert last.status_code == 200
    assert [case["score"] for case in site.asked] == [
        result["outcome"]["case_score"], first["outcome"]["case_score"], then["outcome"]["case_score"]]
    # The page's own copy of the result and the signed one never drift apart.
    signed = app_module._signed_case(then["case_ticket"], site.uid)
    page = {**result, **first, **then}
    for field in signed.keys() - {"ai_opinion"}:
        assert signed[field] == page[field], field
    assert signed["ai_opinion"] is True


def test_an_open_page_still_works_after_a_restart(site):
    ticket = site.scan()["case_ticket"]
    db._kept_keys.clear()
    assert site.retry(ticket).status_code == 200


def test_a_guest_gets_no_signed_case(site):
    guest = TestClient(app_module.app, base_url="https://testserver")
    assert "case_ticket" not in guest.post("/api/scan", json={"raw": TEXT, "kind": "sms"}).json()


def test_the_page_sends_the_signed_case_and_never_exports_it(site):
    """The scan page itself, in a real browser: scan, retry, look deeper, export."""
    sync_api = pytest.importorskip("playwright.sync_api")
    uvicorn = pytest.importorskip("uvicorn")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app_module.app, host="127.0.0.1", port=port,
                                           log_level="warning", lifespan="off"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started and thread.is_alive():
        time.sleep(0.05)
    try:
        with sync_api.sync_playwright() as playwright:
            try:
                browser = playwright.chromium.launch()
            except sync_api.Error:
                pytest.skip("Chromium isn't installed here")
            base = f"http://127.0.0.1:{port}"
            context = browser.new_context(accept_downloads=True)
            context.set_default_timeout(15000)
            context.add_cookies([{"name": app_module._COOKIE, "url": base,
                                  "value": db.create_session(site.uid)}])
            page = context.new_page()
            page.goto(base + "/scan", wait_until="load")
            page.locator("#topbar .navbar").wait_for()
            page.wait_for_function("() => typeof deepUsesLeft === 'number'")
            page.fill("#rawInput", TEXT)
            page.click("#analyze")
            page.locator("#aiBtn").wait_for()
            asked = len(site.asked)
            site.works = True
            page.click("#aiBtn")
            page.locator("#aiSummary").wait_for()
            page.click("#deepBtn")
            page.get_by_text("Investigation complete", exact=False).first.wait_for()
            assert len(site.asked) == asked + 2 and site.spent() == [1, 1]
            assert page.locator("#aiError").text_content() == page.locator("#deepError").text_content() == ""
            # "Open it anyway" brings a signed copy twice, once for pages older than this one.
            page.route("**/api/open-link", lambda route: route.fulfill(json={
                "case": {"links_opened": 1, "case_ticket": {"signature": "new"}}, "case_ticket": {"signature": "new"},
                "open_links": {"ticket": {}, "links": [{"defanged": "x", "domain": "x", "opened": True}]},
                "page": {"url": "x", "raw_url": "x", "domain": "x", "observations": [], "threat_signals": []}}))
            page.evaluate("askOffer = {ticket: {}, links: [{defanged: 'x', domain: 'x'}]}; openAnyway(0)")
            page.wait_for_function("() => caseTicket && caseTicket.signature === 'new'")
            assert not page.evaluate("'case_ticket' in currentCase")
            with page.expect_download() as download:
                page.evaluate("document.getElementById('exportJson').click()")
            assert "case_ticket" not in download.value.path().read_text(encoding="utf-8")
            browser.close()
    finally:
        server.should_exit = True
        thread.join(timeout=10)

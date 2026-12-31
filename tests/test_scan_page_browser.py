"""The scan page and the pages around it, in a real browser: what people read when
something goes wrong, and what each page asks the network for.
Skipped where Playwright or Chromium isn't installed."""

import contextlib
import json
import os
import re
import socket
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("THREADLINE_DB", os.path.join(tempfile.mkdtemp(), "test.db"))

import app as app_module  # noqa: E402
from threadline import db  # noqa: E402
from threadline.admission import WorkBudget  # noqa: E402

sync_api = pytest.importorskip("playwright.sync_api")
uvicorn = pytest.importorskip("uvicorn")

db.init_db()

ROOT = Path(__file__).resolve().parents[1]
TEXT = "CRA: You have a refund of $412.80 waiting. Claim it here: https://refund.example/claim"
EMAIL = (ROOT / "samples" / "clean-notification.eml").read_text(encoding="utf-8")
LONG = "Hello, this is the monthly letter from your building office. " * 12
BUSY = "The scanner is busy. Please try again shortly."
PHONE = ("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) "
         "Chrome/131.0.0.0 Mobile Safari/537.36")

# Stands in for the live connection. `plan` says what each new one does; the last
# entry repeats. Everything the page sends is kept in `sent`.
SOCKET = """
window.sent = [];
window.answer = result;
window.WebSocket = class {
  constructor() {
    const step = plan.length > 1 ? plan.shift() : plan[0];
    const say = m => this.onmessage({data: JSON.stringify(m)});
    this.send = text => {
      sent.push(JSON.parse(text));
      Promise.resolve().then(() => {
        if (step === "busy") say({type: "error", message: BUSY});
        if (step === "drop") { say({type: "parse_started"}); this.onclose(); }
        if (step === "done") say({type: "scan_complete", data: result});
        if (step === "line") window.turn = () => say({type: "parse_started"});
      });
    };
    Promise.resolve().then(() => step === "refuse" ? this.onerror() : this.onopen());
  }
  close() {}
};
"""

CONTRAST = """() => {
  const canvas = document.createElement('canvas'); canvas.width = canvas.height = 1;
  const pen = canvas.getContext('2d', {willReadFrequently: true});
  const light = ([r, g, b]) => { const f = v => { v /= 255; return v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; };
    return .2126 * f(r) + .7152 * f(g) + .0722 * f(b); };
  const paint = color => { pen.fillStyle = color; pen.fillRect(0, 0, 1, 1); return pen.getImageData(0, 0, 1, 1).data; };
  const low = [];
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) {
    const el = walk.currentNode.parentElement, words = walk.currentNode.textContent.trim();
    if (!words || el.closest('script,style') || !el.offsetParent) continue;
    const behind = []; for (let e = el; e; e = e.parentElement) behind.unshift(getComputedStyle(e).backgroundColor);
    let back; behind.forEach(color => { back = paint(color); });
    const a = light(back), b = light(paint(getComputedStyle(el).color));
    const ratio = (Math.max(a, b) + .05) / (Math.min(a, b) + .05);
    if (ratio < 4.5) low.push(words.slice(0, 30) + ' ' + ratio.toFixed(2));
  }
  return low;
}"""


@pytest.fixture(scope="module")
def site():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app_module.app, host="127.0.0.1", port=port,
                                           log_level="warning", lifespan="off"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    with sync_api.sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch()
        except sync_api.Error:
            pytest.skip("Chromium isn't installed here")
        yield browser, f"http://127.0.0.1:{port}"
        browser.close()
    server.should_exit = True
    thread.join(timeout=10)


@pytest.fixture(scope="module")
def result():
    # The files before this one may have used up the free checks. A fresh work budget
    # is set plainly, as conftest does: pytest 9.2 looks for an attribute's old value
    # in __dict__, and Starlette keeps app.state elsewhere, so undoing a monkeypatch
    # of it deleted the budget for every file after this one.
    app_module.app.state.work_budget = WorkBudget()
    with pytest.MonkeyPatch.context() as mine:
        mine.setattr(app_module, "_ANON_DAILY_LIMIT", 99)
        reply = TestClient(app_module.app).post("/api/scan", json={"raw": TEXT, "kind": "sms", "offline": True})
    assert reply.status_code == 200
    return reply.json()


@pytest.fixture
def scan_page(site, result):
    """Opens the scan page with a stand-in for the live connection."""
    browser, base = site
    opened = []

    def go(*plan, answers=(), **options):
        options.setdefault("viewport", {"width": 1280, "height": 800})
        context = browser.new_context(**options)
        opened.append(context)
        context.set_default_timeout(8000)
        page = context.new_page()
        page.add_init_script(f"var plan = {json.dumps(plan)}, BUSY = {json.dumps(BUSY)}, "
                             f"result = {json.dumps(result)};{SOCKET}")
        page.asked = []
        replies = list(answers)

        def answer(route):
            page.asked.append(route.request.post_data)
            reply = replies.pop(0) if len(replies) > 1 else replies[0]
            route.abort() if reply is None else route.fulfill(**reply)

        page.route("**/api/scan", answer)
        page.goto(base + "/scan", wait_until="networkidle")
        return page

    yield go
    for context in opened:
        context.close()


def _busy(seconds=5):
    return {"status": 429, "json": {"detail": {"message": BUSY}}, "headers": {"Retry-After": str(seconds)}}


def _hold(page):
    """Requests for a check get no answer until the test gives one."""
    held = []
    page.route("**/api/scan", held.append)
    return held


def _paste(page, words):
    page.context.grant_permissions(["clipboard-read", "clipboard-write"])
    page.evaluate("words => navigator.clipboard.writeText(words)", words)
    page.locator("#rawInput").focus()
    page.keyboard.press("Control+V")


@pytest.mark.parametrize("seconds", [5, 20])
def test_a_dropped_check_tries_again_when_the_server_says_so(scan_page, result, seconds):
    page = scan_page("drop", answers=[_busy(seconds), _busy(seconds), {"json": result}])
    page.clock.install()
    page.fill("#rawInput", EMAIL)
    page.click("#analyze")
    page.get_by_text("It's busy, trying again in a moment").wait_for()
    assert len(page.asked) == 1
    page.clock.run_for(seconds * 1000 - 200)
    assert len(page.asked) == 1
    page.clock.run_for(2300)    # up to two seconds later, so that not everyone asks at once
    page.wait_for_timeout(200)
    assert len(page.asked) == 2 and page.locator("#progressPanel").is_visible()
    page.clock.run_for(seconds * 1000 + 2100)
    page.locator("#results").wait_for()
    assert len(page.asked) == 3


def test_a_dropped_check_stops_waiting_in_the_end(scan_page):
    page = scan_page("drop", answers=[_busy()])
    page.clock.install()
    page.fill("#rawInput", EMAIL)
    page.click("#analyze")
    for _ in range(12):
        page.clock.run_for(7100)
        page.wait_for_timeout(60)
    assert 5 <= len(page.asked) <= 9
    assert page.locator("#error").inner_text().startswith(BUSY)
    assert page.locator("#rawInput").input_value() == EMAIL


def test_every_try_at_one_message_has_the_same_number(scan_page, result):
    """The server counts one free scan for it, however often the connection drops."""
    page = scan_page("drop", "refuse", "done", answers=[None, {"json": result}])
    page.fill("#rawInput", EMAIL)
    page.click("#analyze")
    page.get_by_role("button", name="Try again").click()
    page.locator("#results").wait_for()
    page.click("#newCase")
    page.fill("#rawInput", EMAIL + "\nOne more line.")
    page.click("#analyze")
    page.locator("#results").wait_for()
    first, later = page.evaluate("sent.map(s => s.attempt)")
    assert [json.loads(body)["attempt"] for body in page.asked] == [first, first]
    assert re.fullmatch(r"[0-9a-f]{32}", first) and re.fullmatch(r"[0-9a-f]{32}", later) and first != later


def test_a_shared_text_is_not_hidden_by_the_answer_before_it(scan_page, result):
    page = scan_page("refuse")
    held = _hold(page)
    page.fill("#rawInput", EMAIL)
    page.click("#analyze")
    page.get_by_text("live progress unavailable").wait_for()
    page.evaluate("text => { location.hash = '#text=' + encodeURIComponent(text); }", TEXT)
    page.get_by_text("This is the text you shared.").wait_for()
    with contextlib.suppress(sync_api.Error):    # the page has already let go of it
        held[0].fulfill(json=result)
    page.wait_for_timeout(400)
    assert page.locator("#rawInput").input_value() == TEXT and page.locator("#rawInput").is_visible()
    assert not page.locator("#results").is_visible() and not page.locator("#progressPanel").is_visible()
    assert page.locator("#error").inner_text() == ""
    page.click("#analyze")
    page.wait_for_timeout(200)
    assert json.loads(held[1].request.post_data)["raw"] == TEXT
    held[1].fulfill(json=result)
    page.locator("#results").wait_for()


def test_a_shared_text_never_takes_over_the_last_messages_sender(scan_page, result):
    page = scan_page("refuse", answers=[{"json": result}])
    page.click("#modeSms")
    page.fill("#smsSender", "+1 613 555 0144")
    page.fill("#rawInput", "Lunch at noon?")
    page.evaluate("text => { location.hash = '#text=' + encodeURIComponent(text); }", TEXT)
    page.get_by_text("This is the text you shared.").wait_for()
    page.click("#analyze")
    page.locator("#results").wait_for()
    asked = json.loads(page.asked[0])
    assert asked["raw"] == TEXT and asked["sender"] == ""


SHOT = {"name": "text.png", "mimeType": "image/png", "buffer": b"\x89PNG\r\n\x1a\n" + bytes(32)}


def _answer_pictures(page, *replies):
    """Reply to each picture in turn (None: the connection drops). Lists the numbers they came with."""
    sent, replies = [], list(replies)

    def answer(route):
        sent.append(re.search(r'name="attempt"\s+([0-9a-f]{32})\s', route.request.post_data_buffer.decode("latin-1"))[1])
        reply = replies.pop(0)
        route.abort() if reply is None else route.fulfill(json=reply)
    page.route("**/api/scan/image", answer)
    return sent


def test_every_try_at_one_picture_has_the_same_number(scan_page, result):
    page = scan_page("done")
    sent = _answer_pictures(page, None, result, result)
    page.click("#modeSms")
    page.set_input_files("#smsShot", SHOT)
    page.click("#analyze")
    page.get_by_role("button", name="Try again").click()
    page.locator("#results").wait_for()
    page.click("#newCase")
    page.set_input_files("#smsShot", SHOT)
    page.click("#analyze")
    page.locator("#results").wait_for()
    assert sent[0] == sent[1] != sent[2]


def test_the_same_picture_picked_again_has_the_same_number(scan_page, result):
    page = scan_page("done", user_agent=PHONE, viewport={"width": 375, "height": 700})
    sent = _answer_pictures(page, None, result)
    page.set_input_files("#quickFile", SHOT)
    page.get_by_role("button", name="Try again").wait_for()
    page.set_input_files("#quickFile", SHOT)
    page.locator("#results").wait_for()
    assert sent[0] == sent[1]


MAIL = ("TD Bank\nto me\nYour statement is ready\nHello Jordan, your statement for December is ready. "
        "Sign in to EasyWeb the way you always do to read it.")


@pytest.mark.parametrize(("picture", "said"), [(True, "You gave us: A screenshot"),
                                               (False, "You gave us: The message's words")])
def test_an_email_is_never_called_a_text(scan_page, monkeypatch, picture, said):
    """A screenshot or pasted words can be an email, a text or a chat, so the page only says what it was given."""
    monkeypatch.setattr(app_module, "_ANON_DAILY_LIMIT", 99)
    monkeypatch.setattr(app_module.ocr, "is_available", lambda: True)
    monkeypatch.setattr(app_module.ocr, "try_text", lambda image: MAIL)
    app_module.app.state.work_budget = WorkBudget()
    ask = TestClient(app_module.app).post
    reply = ask("/api/scan/image", files={"file": tuple(SHOT[k] for k in ("name", "buffer", "mimeType"))},
                data={"offline": "1"}) if picture else ask("/api/scan", json={"raw": MAIL, "kind": "sms", "offline": True})
    assert reply.status_code == 200, reply.text
    page = scan_page("done")
    page.evaluate("found => { result = found; }", reply.json())
    _answer_pictures(page, reply.json())
    page.click("#modeSms")
    if picture:
        page.set_input_files("#smsShot", SHOT)
    else:
        page.fill("#rawInput", MAIL)
    page.click("#analyze")
    page.locator("#results").wait_for()
    first = page.locator("#rawSource .src-line").first.text_content()
    assert first == said


def test_signing_in_halfway_is_said_and_keeps_the_message(scan_page):
    words = "You signed in while this was being checked, so we stopped. Check it again to use your account."
    page = scan_page("drop", answers=[{"status": 409, "json": {"detail": {"message": words}}}])
    page.fill("#rawInput", EMAIL)
    page.click("#analyze")
    page.get_by_text(words).wait_for()
    assert page.locator("#rawInput").input_value() == EMAIL and page.locator("#analyze").is_enabled()
    assert len(page.asked) == 1


def test_a_shared_text_survives_a_check_started_with_one_tap(scan_page):
    page = scan_page("refuse", user_agent=PHONE, viewport={"width": 375, "height": 700},
                     permissions=["clipboard-read", "clipboard-write"])
    _hold(page)
    page.evaluate("words => navigator.clipboard.writeText(words)", "Your parcel is held. Pay at https://parcel.example/pay")
    page.click("#quickPaste")
    page.get_by_text("live progress unavailable").wait_for()
    page.evaluate("text => { location.hash = '#text=' + encodeURIComponent(text); }", TEXT)
    page.wait_for_timeout(400)
    assert page.locator("#rawInput").input_value() == TEXT and page.locator("#analyze").is_enabled()


def test_a_check_without_an_answer_ends(scan_page):
    page = scan_page("refuse")
    _hold(page)
    page.clock.install()
    page.fill("#rawInput", EMAIL)
    page.click("#analyze")
    page.get_by_text("live progress unavailable").wait_for()
    page.clock.run_for(290_000)
    assert page.locator("#progressPanel").is_visible()
    page.clock.run_for(11_000)
    page.get_by_text("The scan took too long and was stopped.").wait_for()
    assert page.locator("#analyze").is_enabled() and page.locator("#rawInput").input_value() == EMAIL
    assert page.get_by_role("button", name="Try again").count() == 1


def test_a_finished_result_waits_for_nothing_else(scan_page):
    page = scan_page("done")
    page.route("**/api/guest-ai-cookie", lambda route: None)
    page.evaluate("answer.guest_ai_day = '2026-12-22'")
    page.fill("#rawInput", EMAIL)
    page.click("#analyze")
    page.locator("#results").wait_for()


def test_waiting_in_line_is_said_out_loud(scan_page):
    page = scan_page("line")
    page.clock.install()
    page.fill("#rawInput", EMAIL)
    page.click("#analyze")
    said = page.locator("#slowHint")
    page.get_by_text("Reading the message").wait_for()
    page.wait_for_timeout(200)
    page.clock.run_for(2000)
    assert said.inner_text() == "" and said.get_attribute("role") == "status"
    page.clock.run_for(20_000)
    assert "waiting in line" in said.inner_text() and "Opening links" not in said.inner_text()
    page.evaluate("turn()")
    page.clock.run_for(200)
    assert "Opening links" in said.inner_text()
    assert "waiting" not in page.locator("#stepList").inner_text()


def test_a_busy_site_keeps_the_message_and_offers_one_try_again(scan_page):
    page = scan_page("busy", "done")
    page.fill("#rawInput", EMAIL)
    page.click("#analyze")
    again = page.get_by_role("button", name="Try again")
    again.wait_for()
    assert again.count() == 1 and page.locator("#error").inner_text().startswith(BUSY)
    assert page.locator("#rawInput").input_value() == EMAIL
    page.keyboard.press("Tab")
    again.click()
    page.locator("#results").wait_for()
    assert [s["raw"] for s in page.evaluate("sent")] == [EMAIL, EMAIL]


def test_try_again_works_after_pasting_on_a_phone(scan_page):
    page = scan_page("busy", "done", user_agent=PHONE, viewport={"width": 375, "height": 700},
                     permissions=["clipboard-read", "clipboard-write"])
    page.evaluate("words => navigator.clipboard.writeText(words)", TEXT)
    page.click("#quickPaste")
    again = page.get_by_role("button", name="Try again")
    again.wait_for()
    assert again.count() == 1
    again.click()
    page.locator("#results").wait_for()
    assert [s["raw"] for s in page.evaluate("sent")] == [TEXT, TEXT]


def test_an_error_is_announced_and_inside_the_window(scan_page):
    page = scan_page("busy")
    page.fill("#rawInput", EMAIL)
    page.click("#analyze")
    page.get_by_role("alert").get_by_text("The scanner is busy").wait_for()
    page.wait_for_timeout(700)
    box = page.get_by_role("alert").filter(has_text="busy").bounding_box()
    assert box["y"] >= 0 and box["y"] + box["height"] <= 800


@pytest.mark.parametrize("reply, words", [
    ({"status": 503, "json": {"detail": "We can't check messages right now. Please try again in a few minutes."}},
     "We can't check messages right now. Please try again in a few minutes."),
    ({"status": 503, "body": "<h1>Service Unavailable</h1>"},
     "Something went wrong on our side. Please try again in a minute."),
    ({"status": 422, "json": {"detail": [{"loc": ["body", "raw"], "type": "missing"}]}},
     "Something went wrong on our side. Please try again in a minute."),
    (None, "We couldn't reach CatPhish. Check your connection and try again."),
])
def test_a_problem_on_our_side_reads_as_a_sentence(scan_page, reply, words):
    page = scan_page("refuse", answers=[reply])
    page.fill("#rawInput", EMAIL)
    page.click("#analyze")
    page.locator("#error:not(:empty)").wait_for()
    assert page.locator("#error").evaluate("e => e.firstChild.textContent") == words


@pytest.mark.parametrize("button, offered", [("A scam", True), ("Yes", False)])
def test_a_wrong_result_says_how_to_get_an_answer(scan_page, button, offered):
    page = scan_page("done")
    page.route("**/api/feedback", lambda route: route.fulfill(json={"ok": True}))
    page.fill("#rawInput", EMAIL)
    page.click("#analyze")
    page.locator("#results").wait_for()
    if offered:
        page.click("#fbWrong")
    page.get_by_role("button", name=button, exact=True).click()
    page.get_by_text("We saved your answer").wait_for()
    link = page.locator("#feedbackMsg a")
    assert link.count() == int(offered)
    if offered:
        assert "Want an answer? Write to us" in page.locator("#feedbackMsg").inner_text()
        assert link.inner_text() == "Write to us" and link.get_attribute("href") == "/privacy#contact"
    assert 'id="contact"' in (ROOT / "static/privacy.html").read_text(encoding="utf-8")


@pytest.mark.parametrize("key, shown", [("nothing_found", 1), ("cant_confirm", 0)])
def test_the_tip_for_a_friendly_text_stands_under_a_calm_result(scan_page, result, key, shown):
    page = scan_page("done")
    outcome = {**result["outcome"], "key": key,
               "tip": {"title": "Don't know this <b>number</b>?", "text": "You don't <i>have</i> to answer."}}
    page.evaluate("outcome => { answer.outcome = outcome; }", outcome)
    page.fill("#rawInput", EMAIL)
    page.click("#analyze")
    page.locator("#results").wait_for()
    tip = page.locator("#scanCoverage .friendly-tip")
    assert tip.count() == shown
    if shown:
        assert tip.locator("strong, p").all_inner_texts() == ["Don't know this <b>number</b>?", "You don't <i>have</i> to answer."]
        assert tip.evaluate("el => getComputedStyle(el).marginTop") == "16px"
        assert page.evaluate(CONTRAST) == []


def test_a_short_paste_is_checked_as_a_text_message(scan_page):
    page = scan_page("done")
    _paste(page, TEXT)
    note = page.get_by_text("This looks like a text message, so we'll check it as one.")
    note.wait_for()
    assert page.locator("#modeSms").get_attribute("class") == "mtab active"
    assert page.locator("#rawInput").input_value() == TEXT
    page.click("#analyze")
    page.locator("#results").wait_for()
    assert page.evaluate("sent.map(s => s.kind)") == ["sms"]
    page.get_by_text("This looked like a text message, so we checked it as one.").wait_for()
    page.get_by_role("button", name="Check it as an email instead").click()
    page.wait_for_function("sent.length === 2")
    page.locator("#results").wait_for()
    assert page.evaluate("sent[1]")["kind"] == "email" and page.evaluate("sent[1]")["raw"] == TEXT
    assert not page.locator("#kindNote").is_visible()


def test_one_click_checks_a_short_paste_as_an_email(scan_page):
    page = scan_page("done")
    _paste(page, TEXT)
    page.get_by_role("button", name="Check it as an email instead").click()
    page.locator("#results").wait_for()
    assert page.evaluate("sent.map(s => s.kind)") == ["email"]


def test_words_typed_by_hand_count_too(scan_page):
    page = scan_page("done")
    page.fill("#rawInput", TEXT)
    page.click("#analyze")
    page.locator("#results").wait_for()
    assert page.evaluate("sent.map(s => s.kind)") == ["sms"]


def test_picking_email_yourself_is_kept(scan_page):
    page = scan_page("done")
    _paste(page, TEXT)
    page.click("#modeEmail")
    page.click("#analyze")
    page.locator("#results").wait_for()
    assert page.evaluate("sent.map(s => s.kind)") == ["email"]


@pytest.mark.parametrize("words", [
    EMAIL, "From: Sam <sam@home.example>\nSubject: Lunch\n\nFriday?", LONG,
    "To: you@home.example\nDate: Tue, 22 Dec 2026 10:00:00 -0500\n\nYour account is closed today.",
    "---------- Message transféré ----------\nDe : Banque <info@banque.example>\nObjet : Votre compte\n\nCliquez ici.",
    "De : Banque\nEnvoyé : mardi\nÀ : vous\n\nVotre compte est bloqué.",
    "Von: Bank\nBetreff: Ihr Konto\n\nBitte bestätigen.",
    "<p>Your parcel is held.</p><a href='https://parcel.example/pay'>Pay now</a>",
])
def test_an_email_or_a_long_paste_stays_an_email(scan_page, words):
    page = scan_page("done")
    _paste(page, words)
    assert page.locator("#modeEmail").get_attribute("class") == "mtab active"
    page.click("#analyze")
    page.locator("#results").wait_for()
    assert page.evaluate("sent.map(s => s.kind)") == ["email"]
    assert not page.locator("#kindNote").is_visible()


def test_pasting_an_email_over_a_text_goes_back_to_email(scan_page):
    page = scan_page("done")
    _paste(page, TEXT)
    page.keyboard.press("Control+A")
    _paste(page, EMAIL)
    assert page.locator("#modeEmail").get_attribute("class") == "mtab active"
    assert not page.locator("#kindNote").is_visible()


def test_every_text_message_example_counts_as_short(scan_page):
    page = scan_page("done")
    lines = [line for name in ("scam_texts", "ordinary_texts")
             for line in (ROOT / f"tests/gate/{name}.txt").read_text(encoding="utf-8").splitlines()
             if line.strip() and not line.startswith("#")]
    lines.append((ROOT / "samples/smish-cra.txt").read_text(encoding="utf-8"))
    assert len(lines) > 30
    assert page.evaluate("lines => lines.filter(line => !readsAsText(line))", lines) == []


def test_the_scan_page_has_one_main_heading(scan_page):
    page = scan_page("done")
    heading = page.locator("h1")
    assert heading.count() == 1 and heading.inner_text() == "Check a message"


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_every_label_on_the_architecture_page_is_easy_to_read(site, scheme):
    browser, base = site
    page = browser.new_page(color_scheme=scheme)
    page.goto(base + "/architecture", wait_until="networkidle")
    for path in ("full", "basic", "deep"):
        page.click(f"[data-path={path}]")
        assert page.evaluate(CONTRAST) == [], path
    page.close()


@pytest.mark.parametrize("path", ["/", "/faq", "/scan", "/history", "/dashboard", "/architecture", "/research", "/static/404.html"])
def test_pages_ask_only_this_site(site, path):
    browser, base = site
    user = db.upsert_google_user("fonts@example.com", "Tester", "fonts")
    context = browser.new_context()
    context.add_cookies([{"name": "__session", "value": db.create_session(user["id"]), "url": base}])
    page = context.new_page()
    asked, failed = [], []
    page.on("request", lambda request: asked.append(request.url))
    page.on("console", lambda message: failed.append(message.text) if message.type == "error" else None)
    page.goto(base + path, wait_until="networkidle")
    outside = {urlsplit(url).netloc for url in asked if urlsplit(url).scheme in ("http", "https")}
    assert outside == {urlsplit(base).netloc} and failed == []
    context.close()


@pytest.mark.parametrize("page_name", ["scan", "history", "dashboard"])
def test_case_numbers_keep_their_typeface(site, page_name):
    browser, base = site
    user = db.upsert_google_user("fonts@example.com", "Tester", "fonts")
    context = browser.new_context()
    context.add_cookies([{"name": "__session", "value": db.create_session(user["id"]), "url": base}])
    page = context.new_page()
    page.goto(f"{base}/{page_name}", wait_until="networkidle")
    assert page.evaluate("Promise.all([400, 500].map(w => document.fonts.load(w + ' 13px \"IBM Plex Mono\"', 'A1')))"
                         ".then(found => found.map(f => f.length))") == [1, 1]
    context.close()


def _until(page, true, seconds):
    end = time.monotonic() + seconds
    while not page.evaluate(true) and time.monotonic() < end:
        page.wait_for_timeout(50)
    return page.evaluate(true)


def test_a_real_check_shows_its_steps_live_and_only_from_here(site, monkeypatch):
    """The page's own live connection, with nothing standing in for it."""
    browser, base = site
    monkeypatch.setattr(app_module, "_ANON_DAILY_LIMIT", 99)
    app_module.app.state.work_budget = WorkBudget()
    page = browser.new_page()
    page.add_init_script("""window.live = []; const Real = WebSocket;
      window.WebSocket = class extends Real { constructor(...a) { super(...a);
        this.addEventListener("message", e => live.push(JSON.parse(e.data).type)); } };""")
    asked = []
    page.on("request", lambda r: asked.append(r.url) if "/api/scan" in r.url else None)
    page.goto(base + "/scan", wait_until="networkidle")
    page.fill("#rawInput", TEXT)
    page.click("#analyze")
    assert _until(page, "window.live.includes('scan_complete')", 20)
    assert page.evaluate("window.live.length") > 1 and not asked
    page.evaluate("""window.refused = [];
      document.addEventListener("securitypolicyviolation", e => refused.push(e.effectiveDirective));
      try { new WebSocket("wss://elsewhere.example/"); } catch { refused.push("connect-src"); }""")
    assert _until(page, "window.refused.includes('connect-src')", 5)
    page.close()


def test_the_page_rules_name_no_other_host():
    rules = TestClient(app_module.app).get("/scan").headers["Content-Security-Policy"]
    assert not re.search(r"https?://", rules)


@pytest.mark.parametrize("width", [320, 375, 1280])
def test_the_page_for_a_wrong_address_shows_the_way_on(site, width):
    browser, base = site
    page = browser.new_page(viewport={"width": width, "height": 800})
    page.goto(base + "/static/404.html", wait_until="networkidle")
    assert page.locator("h1").count() == 1
    main = page.locator("main")
    assert main.get_by_role("link", name="Check a message").get_attribute("href") == "/scan"
    assert main.get_by_role("link", name="Go to the home page").get_attribute("href") == "/"
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    # It can be shown at any address, so nothing on it may depend on where it is.
    source = (ROOT / "static/404.html").read_text(encoding="utf-8")
    assert all(link.startswith("/") for link in re.findall(r'(?:href|src)="([^"]*)"', source))
    page.close()


def test_a_skipped_step_stays_in_its_row(scan_page):
    """A step that was skipped is one row of the list. The skip link at the top shares the word, not its place above the page."""
    page = scan_page("line")
    page.evaluate("setStep('urls', 'skip')")
    assert page.evaluate("getComputedStyle(stepEl('urls')).position") != "absolute"
    # The skip link still waits above the page until it gets the focus.
    assert page.evaluate("getComputedStyle(document.getElementById('skip')).top") == "-80px"
    page.focus("#skip")
    assert page.evaluate("getComputedStyle(document.getElementById('skip')).top") == "12px"

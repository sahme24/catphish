"""The scan page and the pages around it, in a real browser: what people read when
something goes wrong, and what each page asks the network for.
Skipped where Playwright or Chromium isn't installed."""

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


def _busy():
    return {"status": 429, "json": {"detail": {"message": BUSY}}, "headers": {"Retry-After": "5"}}


def _paste(page, words):
    page.context.grant_permissions(["clipboard-read", "clipboard-write"])
    page.evaluate("words => navigator.clipboard.writeText(words)", words)
    page.locator("#rawInput").focus()
    page.keyboard.press("Control+V")


def test_a_dropped_check_waits_for_the_last_one_to_finish(scan_page, result):
    page = scan_page("drop", answers=[_busy(), _busy(), {"json": result}])
    page.clock.install()
    page.fill("#rawInput", EMAIL)
    page.click("#analyze")
    page.get_by_text("Still finishing your last check").wait_for()
    assert len(page.asked) == 1
    page.clock.run_for(4000)
    assert len(page.asked) == 1
    page.clock.run_for(1100)
    page.wait_for_function("document.querySelector('#error').textContent === ''")
    page.wait_for_timeout(200)
    assert len(page.asked) == 2 and page.locator("#progressPanel").is_visible()
    page.clock.run_for(5100)
    page.locator("#results").wait_for()
    assert len(page.asked) == 3


def test_a_dropped_check_stops_waiting_in_the_end(scan_page):
    page = scan_page("drop", answers=[_busy()])
    page.clock.install()
    page.fill("#rawInput", EMAIL)
    page.click("#analyze")
    for _ in range(12):
        page.clock.run_for(5100)
        page.wait_for_timeout(60)
    assert len(page.asked) == 7
    assert page.locator("#error").inner_text().startswith(BUSY)
    assert page.locator("#rawInput").input_value() == EMAIL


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
        assert "Want an answer?" in page.locator("#feedbackMsg").inner_text()
        assert link.inner_text() == "Write to us" and link.get_attribute("href") == "/privacy#contact"
    assert 'id="contact"' in (ROOT / "static/privacy.html").read_text(encoding="utf-8")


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


@pytest.mark.parametrize("words", [EMAIL, "From: Sam <sam@home.example>\nSubject: Lunch\n\nFriday?", LONG])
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
    for path in ("full", "basic", "deep", "ios"):
        page.click(f"[data-path={path}]")
        assert page.evaluate(CONTRAST) == [], path
    page.close()


@pytest.mark.parametrize("path", ["/scan", "/history", "/dashboard", "/architecture", "/static/404.html"])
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

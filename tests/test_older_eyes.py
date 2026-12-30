"""Large text, a keyboard or a screen reader: checking a message still works.
The browser tests are skipped where Playwright or Chromium isn't installed."""

import json
import os
import re
import socket
import tempfile
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("THREADLINE_DB", os.path.join(tempfile.mkdtemp(), "test.db"))

import app as app_module  # noqa: E402
from threadline import db  # noqa: E402

db.init_db()

STATIC = Path(__file__).resolve().parents[1] / "static"
TEXT = "CRA: You have a refund of $412.80 waiting. Claim it here: https://refund.example/claim"
PHONE = ("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) "
         "Chrome/131.0.0.0 Mobile Safari/537.36")

# Stands in for the live connection: the answer comes when the test calls finish().
SOCKET = """
window.WebSocket = class {
  constructor() { Promise.resolve().then(() => this.onopen()); }
  send() {
    this.onmessage({data: JSON.stringify({type: "parse_started"})});
    window.finish = message => this.onmessage({data: JSON.stringify(message)});
  }
  close() {}
};
"""

# What browsers do when someone doubles the size of the words only.
DOUBLE = """() => {
  const all = [...document.querySelectorAll('body, body *')].filter(el => !el.closest('svg'));
  const sizes = all.map(el => parseFloat(getComputedStyle(el).fontSize));
  all.forEach((el, i) => el.style.setProperty('font-size', sizes[i] * 2 + 'px', 'important'));
  dispatchEvent(new Event('resize'));
}"""

SMALL = """() => [...document.querySelectorAll('button, summary, input, a.btn, #guestLogin')]
  .filter(el => el.checkVisibility() && !el.closest('#topbar'))
  .map(el => [el.id || el.textContent.trim(), el.getBoundingClientRect()])
  .filter(([, box]) => box.width < 43.5 || box.height < 43.5)
  .map(([name, box]) => `${name} ${Math.round(box.width)}x${Math.round(box.height)}`)"""


def test_the_home_page_has_one_header():
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    assert len(re.findall(r"<header[ >]", page)) == page.count("</header>") == 1


@pytest.mark.parametrize("name", ["scan", "history", "dashboard"])
def test_a_page_has_one_main_part_and_starts_with_its_title(name):
    page = (STATIC / f"{name}.html").read_text(encoding="utf-8")
    assert len(re.findall(r"<main[ >]", page)) == page.count("</main>") == 1
    levels = re.findall(r"<h([1-6])[ >]", page.split("</script>\n<script")[0])
    assert levels[0] == "1" and levels.count("1") == 1
    assert '<span class="panel-title"' not in page
    assert '<header id="topbar">' in page


@pytest.fixture(scope="module")
def site():
    sync_api = pytest.importorskip("playwright.sync_api")
    uvicorn = pytest.importorskip("uvicorn")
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


@pytest.fixture
def visit(site):
    browser, base = site
    opened = []

    def go(path, width=1280, **options):
        context = browser.new_context(viewport={"width": width, "height": 800},
                                      reduced_motion=options.pop("reduced_motion", "reduce"), **options)
        opened.append(context)
        context.set_default_timeout(8000)
        page = context.new_page()
        page.add_init_script(SOCKET)
        page.goto(base + path, wait_until="load")
        if path != "/iphone":
            page.locator("#topbar .navbar").wait_for()
        return page

    yield go
    for context in opened:
        context.close()


def _focused(page):
    return page.evaluate("() => document.activeElement.id")


def _tab_to(page, name, most=25):
    for _ in range(most):
        page.keyboard.press("Tab")
        if _focused(page) == name:
            return
    raise AssertionError(f"Tab never reached {name}")


def test_the_whole_check_by_keyboard(visit, monkeypatch):
    monkeypatch.setattr(app_module, "_ANON_DAILY_LIMIT", 99)    # other tests may have used up the day's free checks
    reply = TestClient(app_module.app).post("/api/scan", json={"raw": TEXT, "kind": "sms", "offline": True})
    assert reply.status_code == 200, reply.text
    page = visit("/scan")
    _tab_to(page, "rawInput")
    page.keyboard.insert_text(TEXT)
    _tab_to(page, "analyze")
    page.keyboard.press("Enter")
    page.locator("#progressPanel").wait_for()
    assert _focused(page) == "progressTitle"
    page.evaluate("result => finish({type: 'scan_complete', data: result})", reply.json())
    page.locator("#results").wait_for()
    # The answer itself is where a keyboard or a screen reader lands, as a heading.
    assert _focused(page) == "verdict"
    page.get_by_role("heading", name=re.compile("^Result: Be careful"), level=2).wait_for()
    assert "Warning sign:" in page.locator("#findings .finding").first.text_content()
    _tab_to(page, "newCase", 40)
    page.keyboard.press("Enter")
    assert _focused(page) == "pageTitle" and page.locator("#rawInput").is_visible()


def test_after_a_failed_check_the_next_key_tries_again(visit):
    page = visit("/scan")
    page.fill("#rawInput", TEXT)
    page.click("#analyze")
    page.locator("#progressPanel").wait_for()
    page.evaluate("finish({type: 'error', message: 'The scanner is busy. Please try again shortly.'})")
    page.get_by_role("alert").get_by_role("button", name="Try again").wait_for()
    assert page.evaluate("() => document.activeElement.textContent") == "Try again"


def test_the_how_to_box_keeps_the_keyboard_and_gives_it_back(visit):
    page = visit("/scan")
    page.locator("#howToBtn").focus()
    page.keyboard.press("Enter")
    page.get_by_role("dialog", name="Getting the full email").wait_for()
    assert _focused(page) == "howtoClose"
    for _ in range(8):
        page.keyboard.press("Tab")
        assert page.evaluate("() => !document.activeElement.closest('#main, #topbar, #skip')")
    page.keyboard.press("Escape")
    assert _focused(page) == "howToBtn"


def test_steps_still_to_come_can_be_read(visit):
    page = visit("/scan")
    page.fill("#rawInput", TEXT)
    page.click("#analyze")
    page.locator("#progressPanel").wait_for()
    assert page.evaluate("() => [...document.querySelectorAll('.step')].map(el => getComputedStyle(el).opacity)") == ["1"] * 5


@pytest.mark.parametrize("path, width", [("/scan", 390), ("/scan", 1280), ("/iphone", 360)])
def test_buttons_are_big_enough_to_press(visit, path, width):
    phone = {"user_agent": PHONE, "has_touch": True} if width < 700 else {}
    page = visit(path, width, reduced_motion="no-preference", **phone)
    if path == "/scan" and phone:
        page.click("#quickType")
    page.wait_for_timeout(100)
    assert page.evaluate(SMALL) == []


@pytest.mark.parametrize("width", [390, 1280])
def test_very_large_words_never_cut_off_the_main_button(visit, width):
    page = visit("/", width, **({"user_agent": PHONE, "has_touch": True} if width < 700 else {}))
    page.evaluate(DOUBLE)
    page.wait_for_timeout(200)
    seen = page.evaluate("""() => {
      const box = el => document.querySelector(el).getBoundingClientRect();
      const button = document.querySelector('#webScan').checkVisibility() ? '#webScan' : '#askPaste';
      return {hero: box('.hero').bottom, button: box(button).bottom, note: box('#heroNote').bottom,
              bar: box('.navbar').bottom, title: box('.hero h1').top};
    }""")
    assert seen["button"] < seen["hero"] and seen["note"] < seen["hero"], json.dumps(seen)
    assert seen["bar"] <= seen["title"], json.dumps(seen)


@pytest.mark.parametrize("path", ["/", "/scan", "/privacy", "/terms"])
def test_very_large_words_never_push_the_page_sideways(visit, path):
    page = visit(path, 390, user_agent=PHONE, has_touch=True)
    if path == "/scan":
        page.click("#quickType")
        page.fill("#rawInput", TEXT)
        page.click("#analyze")
        page.locator("#progressPanel").wait_for()
        page.evaluate("""() => {
          for (const note of document.querySelectorAll(".step-note")) note.textContent = "opening 2";
        }""")
    page.evaluate(DOUBLE)
    page.wait_for_timeout(200)
    assert page.evaluate("() => document.documentElement.scrollWidth - innerWidth") <= 0


def test_the_header_says_where_you_are_and_what_its_button_does(visit):
    page = visit("/scan")
    theme = "() => document.documentElement.dataset.theme"
    assert page.evaluate(theme) == "dark"
    page.get_by_role("button", name="Switch between dark and light").click()
    assert page.evaluate(theme) == "light"
    here = page.evaluate("""async () => {
      CatPhish.me = async () => ({name: "Sam"});      // the menu of somebody signed in
      await CatPhish.topbar("/scan");
      return [...document.querySelectorAll('nav[aria-label="Main menu"] [aria-current="page"]')].map(a => a.textContent);
    }""")
    assert here == ["Scanner"]


def test_the_floating_button_never_lies_over_words_with_no_way_past(visit):
    page = visit("/", 1280)
    page.evaluate(DOUBLE)
    page.wait_for_timeout(300)
    # The page's own buttons are further down, so nothing floats over the title,
    # also after a jump back up from further down the page.
    assert page.locator("#floatCta").get_attribute("aria-hidden") == "true"
    past = page.evaluate("document.querySelector('.hero').getBoundingClientRect().bottom + 50")
    for top, hidden in ((past, "false"), (0, "true")):
        page.evaluate("top => scrollTo({top, behavior: 'instant'})", top)
        page.wait_for_timeout(300)
        assert page.locator("#floatCta").get_attribute("aria-hidden") == hidden
    page = visit("/", 390, user_agent=PHONE, has_touch=True)
    page.evaluate("scrollTo({top: document.body.scrollHeight, behavior: 'instant'})")
    page.wait_for_timeout(300)
    assert page.locator("#floatCta").get_attribute("aria-hidden") == "true"


def _answer(monkeypatch):
    monkeypatch.setattr(app_module, "_ANON_DAILY_LIMIT", 99)
    reply = TestClient(app_module.app).post("/api/scan", json={"raw": TEXT, "kind": "sms", "offline": True})
    assert reply.status_code == 200, reply.text
    return reply.json()


def _checked(page, result):
    page.fill("#rawInput", TEXT)
    page.click("#analyze")
    page.locator("#progressPanel").wait_for()
    page.evaluate("result => finish({type: 'scan_complete', data: result})", result)
    page.locator("#results").wait_for()


@pytest.mark.parametrize("path", ["/faq", "/privacy", "/terms"])
def test_the_menu_is_a_part_of_its_own(visit, path):
    page = visit(path)
    assert page.get_by_role("banner").count() == 1 and page.get_by_role("main").count() == 1


def test_only_words_are_read_out(visit, monkeypatch):
    """No unnamed pictures, and no cross or triangle that is only drawn."""
    page = visit("/scan")
    assert "img" not in page.locator("#intake").aria_snapshot()
    _checked(page, _answer(monkeypatch))
    plan = page.locator("#planBody").aria_snapshot()
    assert "Don't" in plan and "✕" not in plan and "▸" not in plan, plan
    assert page.locator("#reportReadyBanner svg").get_attribute("aria-hidden") == "true"


def test_the_reasons_can_be_read_one_by_one(visit, monkeypatch):
    page = visit("/scan")
    result = _answer(monkeypatch)
    _checked(page, result)
    reasons = page.get_by_role("list", name="What we noticed").get_by_role("listitem")
    assert reasons.count() == len(result["findings"]) > 1


def test_the_steps_of_a_check_are_read_out(visit):
    page = visit("/scan")
    page.fill("#rawInput", TEXT)
    page.click("#analyze")
    page.locator("#progressPanel").wait_for()
    page.evaluate("""() => {
      window.heard = 0;
      new MutationObserver(all => { heard += all.length; })
        .observe(document.getElementById("stepList"), {childList: true, subtree: true});
      setStep("parse", "done", "1 link"); setStep("urls", "skip"); setStep("rep", "fail"); setStep("sandbox", "run", "waiting");
      for (let i = 0; i < 20; i++) setStep("sandbox", "run", "waiting");
    }""")
    # Unchanged words aren't written again, or they would be read out over and over.
    assert page.evaluate("heard") == 2
    assert page.locator("#stepList").get_attribute("aria-live") == "polite"
    for step, word in (("parse", "Done"), ("urls", "Skipped"), ("rep", "Didn't work")):
        assert page.locator(f'[data-step="{step}"]').get_by_role("img", name=word).count() == 1
    assert page.locator('.step[aria-current="step"]').get_attribute("data-step") == "sandbox"


def test_a_deeper_look_is_read_out(visit, monkeypatch):
    page = visit("/scan")
    result = dict(_answer(monkeypatch), tier="free")
    page.evaluate("deepEnabled = true")
    _checked(page, result)
    page.locator("#deepBtn").focus()
    page.keyboard.press("Enter")
    said = page.locator("#said")
    assert said.get_attribute("role") == "status" and said.text_content() == "Investigating…"
    assert page.locator("#deepSteps").get_attribute("aria-live") == "polite"
    page.evaluate("""result => finish({type: "investigation_complete", data: {...result,
      verdict: "MALICIOUS", verdict_label: "Likely scam", outcome: {key: "likely_scam", advice: "Delete it."},
      score: 90, confidence: "high", steps: [], summary: "A fake refund.", actions: []}})""", result)
    page.locator("#aiSummary").wait_for()
    assert said.text_content().startswith("Result: Likely scam.")
    assert _focused(page) == "deepStatus"      # the pressed button is gone
    page.click("#newCase")
    assert said.text_content() == ""


@pytest.mark.parametrize("works", [True, False])
def test_an_ai_review_tried_again_is_read_out(visit, monkeypatch, works):
    page = visit("/scan")
    result = dict(_answer(monkeypatch), tier="free", ai_status="unavailable")
    reply = {"json": dict(result, verdict="MALICIOUS", verdict_label="Likely scam", outcome={"key": "likely_scam"},
                          summary="A fake refund.", actions=[])} if works else {"status": 500, "json": {"detail": "No."}}
    page.route("**/api/explain", lambda route: route.fulfill(**reply))
    page.evaluate("aiEnabled = true")
    _checked(page, result)
    page.locator("#aiBtn").focus()
    page.keyboard.press("Enter")
    if works:
        page.locator("#aiSummary").wait_for()
        assert page.locator("#said").text_content().startswith("Result: Likely scam.")
        assert _focused(page) == "aiSummary"
    else:
        page.get_by_text("No.", exact=True).wait_for()
        assert page.locator("#said").text_content() == "" and _focused(page) == "aiBtn"


def test_a_lost_answers_note_in_the_report_shows_the_domain_as_written(visit, monkeypatch):
    page = visit("/scan")
    offer = {"ticket": "t", "more": [], "links": [{"domain": "re**fu`nd.example", "defanged": "hxxps://refund[.]example"}]}
    page.route("**/api/open-link", lambda route: route.fulfill(json={}))
    _checked(page, dict(_answer(monkeypatch), open_links=offer))
    page.get_by_role("button", name=re.compile("^Open it anyway: link 1")).click()
    page.wait_for_function("() => (currentCase.report_markdown || '').startsWith('**This result')")
    first = page.evaluate("currentCase.report_markdown.split('\\n')[0]")
    assert "We may have opened `re**fund[.]example`," in first, first


@pytest.mark.parametrize("answered", [True, False])
def test_a_link_opened_on_request_says_the_new_result(visit, monkeypatch, answered):
    page = visit("/scan")
    offer = {"ticket": "t", "more": [], "links": [{"domain": "refund.example", "defanged": "hxxps://refund[.]example"}]}
    result = dict(_answer(monkeypatch), open_links=offer)
    reply = {"case": {"verdict": "MALICIOUS", "verdict_label": "Likely scam", "outcome": {"key": "likely_scam"}},
             "page": {"url": "https://refund.example", "domain": "refund.example", "threat_level": "malicious"},
             "open_links": {"ticket": "t", "links": [], "more": []}} if answered else {}
    page.route("**/api/open-link", lambda route: route.fulfill(json=reply))
    _checked(page, result)
    page.get_by_role("button", name=re.compile("^Open it anyway: link 1")).focus()
    page.keyboard.press("Enter")
    page.wait_for_function("() => document.activeElement.id === 'askStatus'")
    # An answer that never arrives leaves the result as it was, and says so too.
    assert page.locator("#said").text_content().startswith(
        "Result: Likely scam." if answered else "Result: Be careful.")

"""The website pages in a real browser, served by the app on this machine.
Skipped where Playwright or Chromium isn't installed."""

import os
import socket
import tempfile
import threading
import time

import pytest

os.environ.setdefault("THREADLINE_DB", os.path.join(tempfile.mkdtemp(), "test.db"))

import app as app_module  # noqa: E402
from threadline import db  # noqa: E402

sync_api = pytest.importorskip("playwright.sync_api")
uvicorn = pytest.importorskip("uvicorn")

db.init_db()

WIDTHS = [360, 390, 768, 1024, 1280, 1440]
# Short laptop windows as well as roomy ones: the words reach lowest there.
HEIGHTS = [640, 720, 900]
# Document times (seconds) at which each of the three verdict chips is fully shown.
CHIP_TIMES = [3.0, 9.0, 15.0]

UA = {
    "edge": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
             "Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"),
    "chrome": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
               "Chrome/131.0.0.0 Safari/537.36"),
    "firefox": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "safari": ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
               "(KHTML, like Gecko) Version/18.1 Safari/605.1.15"),
}

MEASURE = """(t) => {
  const art = document.querySelector('.hero-art');
  art.pauseAnimations(); art.setCurrentTime(t);
  const shown = el => { const s = getComputedStyle(el); return s.display !== 'none' && s.visibility !== 'hidden' && el.offsetParent !== null; };
  const boxes = [];
  const add = (what, r) => { if (r.width > 0 && r.height > 0) boxes.push({what, left: r.left, top: r.top, right: r.right, bottom: r.bottom}); };
  document.querySelectorAll('a, button').forEach(el => { if (shown(el)) add('button: ' + el.textContent.trim().slice(0, 30), el.getBoundingClientRect()); });
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) {
    const node = walk.currentNode, parent = node.parentElement;
    if (!node.textContent.trim() || !parent || parent.closest('svg') || !shown(parent)) continue;
    const range = document.createRange(); range.selectNodeContents(node);
    for (const r of range.getClientRects()) add('text: ' + node.textContent.trim().slice(0, 30), r);
  }
  const chips = [...document.querySelectorAll('.hero-art .catch-chip')].map(g => {
    const r = g.querySelector('rect').getBoundingClientRect();
    let el = g, visible = r.width > 0;
    while (el && visible) { if (getComputedStyle(el).display === 'none') visible = false; el = el.parentElement; }
    return {label: g.textContent.trim(), visible, left: r.left, top: r.top, right: r.right, bottom: r.bottom};
  });
  return {boxes, chips};
}"""


def _spaces(text):
    # Newer browsers put a narrow no-break space before AM and PM.
    return text.replace("\u202f", " ").replace("\u00a0", " ")


def _overlap(a, b):
    return a["left"] < b["right"] and b["left"] < a["right"] and a["top"] < b["bottom"] and b["top"] < a["bottom"]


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


@pytest.mark.parametrize("width", WIDTHS)
def test_hero_verdict_chips_never_cover_words_or_buttons(site, width):
    browser, base = site
    for height in HEIGHTS:
        page = browser.new_page(viewport={"width": width, "height": height})
        page.goto(base + "/", wait_until="networkidle")
        page.wait_for_timeout(150)
        for index, at in enumerate(CHIP_TIMES):
            seen = page.evaluate(MEASURE, at)
            chip = seen["chips"][index]
            if not chip["visible"]:
                continue
            covered = [box["what"] for box in seen["boxes"] if _overlap(chip, box)]
            assert covered == [], f"{width}x{height}: {chip['label']} covers {covered}"
        page.close()


def test_hero_verdict_chips_show_when_there_is_room(site):
    browser, base = site
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    page.goto(base + "/", wait_until="networkidle")
    page.wait_for_timeout(150)
    chips = page.evaluate(MEASURE, CHIP_TIMES[1])["chips"]
    assert [c["label"] for c in chips] == ["NOTHING FOUND", "BE CAREFUL", "LIKELY SCAM"]
    assert all(c["visible"] for c in chips)
    page.close()


def _signed_in_context(browser, base, timezone_id):
    user = db.upsert_google_user(f"clock-{timezone_id}@example.com", "Tester", f"clock-{timezone_id}")
    db.record_scan(user["id"], {"case_id": "CLOCK1", "verdict": "LIKELY CLEAN", "confidence": "low",
                                "score": 0, "kind": "email", "urls": [], "findings": [],
                                "headers": {"subject": "Hello", "from_addr": "a@example.com"}})
    with db._connect() as conn:
        conn.execute("UPDATE scans SET created_at = ? WHERE user_id = ?",
                     ("2026-12-19T15:30:00.000000+00:00", user["id"]))
    context = browser.new_context(timezone_id=timezone_id, locale="en-US")
    context.add_cookies([{"name": "__session", "value": db.create_session(user["id"]),
                          "url": base}])
    return context


@pytest.mark.parametrize("path, cell", [("/history", "#rows time"), ("/dashboard", "#uRows time")])
def test_case_times_show_in_the_viewers_own_zone(site, path, cell):
    browser, base = site
    context = _signed_in_context(browser, base, "America/Toronto")
    page = context.new_page()
    page.goto(base + path, wait_until="networkidle")
    shown = page.locator(cell).first
    shown.wait_for()
    # 15:30 UTC is 10:30 AM in Toronto in December.
    assert _spaces(shown.inner_text()) == "Dec 19, 2026, 10:30 AM"
    assert shown.get_attribute("title") == "Your time zone: America/Toronto"
    context.close()


def test_local_time_helper_names_today_and_tomorrow(site):
    browser, base = site
    context = _signed_in_context(browser, base, "Asia/Tokyo")
    page = context.new_page()
    page.goto(base + "/history", wait_until="networkidle")
    got = page.evaluate("""() => {
      const now = new Date('2026-12-19T03:00:00Z');   // noon in Tokyo
      return [CatPhishTime.clock('2026-12-19T05:00:00Z', now),
              CatPhishTime.clock('2026-12-19T16:00:00Z', now),
              CatPhishTime.clock('2026-12-21T05:00:00Z', now),
              CatPhishTime.dateTime('2026-12-19T15:30:00'),
              CatPhishTime.dateTime('')];
    }""")
    got = [_spaces(text) for text in got]
    assert got == ["2:00 PM", "1:00 AM tomorrow", "Dec 21, 2:00 PM", "Dec 20, 2026, 12:30 AM", ""]
    context.close()


@pytest.mark.parametrize("browser_name, expected", [
    ("edge", "Edge"), ("chrome", "Chrome"), ("firefox", "Firefox"), ("safari", "Chrome or Firefox"),
])
def test_landing_page_names_only_the_visitors_browser(site, browser_name, expected):
    browser, base = site
    context = browser.new_context(user_agent=UA[browser_name], viewport={"width": 1280, "height": 900})
    page = context.new_page()
    page.goto(base + "/", wait_until="networkidle")
    where = page.locator("#extWhere")
    assert where.inner_text() == expected
    how = page.locator("#how").inner_text()
    assert "Also works in Edge" not in how
    if browser_name != "edge":
        assert "Edge" not in how
    context.close()


# True if the pulse touches the words of its row.
PULSE_ON_WORDS = """() => {
  const row = document.querySelector('#demoList .next-step'), box = row.getBoundingClientRect();
  const dot = getComputedStyle(row, '::after'), left = box.right - parseFloat(dot.right) - parseFloat(dot.width);
  const words = document.createRange();
  words.selectNodeContents(row.querySelector('.line.first'));
  return words.getBoundingClientRect().right > left;
}"""


@pytest.mark.parametrize("width", [700, 780, 1000, 1101, 1241, 1280, 1440])
def test_the_example_inbox_answers_every_email(site, width):
    """Open each example, select the cat, read the answer. Nothing is sent."""
    browser, base = site
    page = browser.new_page(viewport={"width": width, "height": 900}, user_agent=UA["chrome"])
    errors, scans = [], []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(base + "/", wait_until="networkidle")
    page.on("request", lambda request: scans.append(request.url))
    card, cat, rows = page.locator("#demoCard"), page.locator("#demoCat"), page.locator("#demoList button")
    assert card.is_visible(), "the first email starts with its answer showing"
    # A round pulse leads to an email, then the cat, then goes away.
    step = page.locator("#demo .next-step")
    if page.locator("#demoBack").is_visible():
        assert step.get_attribute("id") == "demoBack"
        page.locator("#demoBack").click()
    assert page.locator("#demoList .next-step").is_visible() and step.count() == 1
    assert page.evaluate(PULSE_ON_WORDS) is False
    rows.nth(2).click()
    assert step.count() == 1 and step.get_attribute("id") == "demoCat"
    cat.click()
    card.wait_for(state="visible")
    assert step.count() == 0
    answers = []
    for index in range(rows.count()):
        if page.locator("#demoBack").is_visible():
            page.locator("#demoBack").click()
        rows.nth(index).click()
        assert cat.is_visible() and not card.is_visible()
        cat.click()
        card.wait_for(state="visible")
        answers.append(card.locator(".answer").inner_text())
        # The answer stays inside the mail window and off the email's words.
        box, frame = card.bounding_box(), page.locator("#demoMail").bounding_box()
        assert box["y"] >= frame["y"] and box["x"] >= frame["x"]
        for text in page.locator("#demoMessage p, #demoMessage .from span").all():
            t = text.bounding_box()
            assert (t["x"] + t["width"] <= box["x"] or t["y"] + t["height"] <= box["y"]), (width, index)
    assert answers == ["Likely scam", "Nothing found", "Likely scam", "Likely scam", "Nothing found"]
    page.locator("#demoClose").click()
    assert cat.is_visible() and not card.is_visible()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert errors == [] and scans == []
    page.close()


def _on_screen(browser, base, **options):
    options.setdefault("viewport", {"width": 1280, "height": 900})
    page = browser.new_context(user_agent=UA["chrome"], **options).new_page()
    page.problems = []
    page.on("pageerror", lambda error: page.problems.append(str(error)))
    page.goto(base + "/", wait_until="networkidle")
    page.locator("#demo").evaluate("el => el.scrollIntoView({block: 'center', behavior: 'instant'})")
    return page


def until(page, js, seconds=20):
    """Waits for this to be true. wait_for_function needs eval, which the page forbids."""
    for _ in range(seconds * 20):
        if page.evaluate(js):
            return
        page.wait_for_timeout(50)
    raise AssertionError(f"never true: {js}")


def the_moment(page, when, js):
    """Runs js in the page the moment `when` comes true. The example moves on
    by itself, so a slow computer that looks first and acts second is too late."""
    return page.evaluate("""() => new Promise((done, fail) => {
      const look = () => { if (%s) { seen.disconnect(); done(%s); } };
      const seen = new MutationObserver(look);
      seen.observe(document.body, {subtree: true, childList: true, attributes: true});
      setTimeout(() => fail(new Error('never came')), 20000);
      look();
    })""" % (when, js))


def _open_email(page):
    return page.locator("#demoMessage .subject").inner_text()


@pytest.mark.parametrize("width", [1000, 1280])
def test_the_example_inbox_plays_by_itself(site, width):
    """The cat's paw opens an email and selects the cat, without a word on it."""
    browser, base = site
    page = _on_screen(browser, base, viewport={"width": width, "height": 900})
    ghost = page.locator("#demo .ghost.on")
    ghost.wait_for(state="attached")
    assert ghost.inner_text() == "" and ghost.get_attribute("aria-hidden") == "true"
    assert page.evaluate("getComputedStyle(document.querySelector('.ghost')).pointerEvents") == "none"
    page.locator("#demoMessage .subject", has_text="Your account is locked").wait_for(state="attached")
    page.locator("#demoCard").wait_for(state="visible")
    # Nobody asked, so it takes no focus and a screen reader isn't told.
    assert page.evaluate("document.activeElement === document.body")
    assert page.locator("#demoCard").get_attribute("aria-live") == "off"
    assert page.locator("#demo .next-step").count() == 0
    assert page.problems == []
    page.context.close()


def test_the_visitor_takes_the_example_over(site):
    browser, base = site
    page = _on_screen(browser, base)
    ghost, step = page.locator("#demo .ghost.on"), page.locator("#demo .next-step")
    ghost.wait_for(state="attached")
    # The page moving under a resting mouse isn't the visitor.
    page.evaluate("""() => document.querySelector('#demo').dispatchEvent(
        new PointerEvent('pointermove', {pointerType: 'mouse', movementX: 0, movementY: 0, bubbles: true}))""")
    assert ghost.count() == 1
    box = page.locator("#demo").bounding_box()
    page.mouse.move(box["x"] + 300, box["y"] + 60)
    page.mouse.move(box["x"] + 340, box["y"] + 90)
    page.locator("#demo .ghost:not(.on)").wait_for(state="attached")
    step.wait_for(state="attached")
    assert page.locator("#demoCard").get_attribute("aria-live") is None
    # It goes on when the mouse leaves without a click, and never after one.
    page.mouse.move(box["x"] + 300, box["y"] - 40)
    ghost.wait_for(state="attached")
    page.locator("#demoList button").nth(4).click()
    page.mouse.move(box["x"] + 300, box["y"] - 40)
    page.wait_for_timeout(2500)
    assert ghost.count() == 0 and _open_email(page) == "Your order has shipped"
    assert step.get_attribute("id") == "demoCat"
    assert page.problems == []
    page.context.close()


def test_a_click_without_a_pointer_takes_it_over_too(site):
    # What voice control and some screen readers send.
    browser, base = site
    page = _on_screen(browser, base)
    page.locator("#demo .ghost.on").wait_for(state="attached")
    page.locator("#demoList button").nth(4).dispatch_event("click")
    page.wait_for_timeout(3000)
    assert page.locator("#demo .ghost.on").count() == 0 and _open_email(page) == "Your order has shipped"
    page.context.close()


def test_the_example_waits_for_the_visitor(site):
    """A visitor who steps in while it is checking gets the button back, not an answer nobody asked for."""
    browser, base = site
    page = _on_screen(browser, base)
    the_moment(page, "document.querySelector('#demoCat').disabled", "document.querySelectorAll('#demoList button')[4].focus()")
    page.wait_for_timeout(1500)
    assert page.locator("#demo .ghost.on").count() == 0
    assert page.locator("#demoCat").is_enabled() and not page.locator("#demoCard").is_visible()
    assert page.evaluate("document.activeElement === document.querySelectorAll('#demoList button')[4]")
    page.context.close()


def test_the_example_stops_off_screen(site):
    browser, base = site
    page = _on_screen(browser, base)
    page.locator("#demoMessage .subject", has_text="Your account is locked").wait_for(state="attached")
    page.evaluate("scrollTo({top: 0, behavior: 'instant'})")
    page.locator("#demo:not(.playing)").wait_for(state="attached")
    before = page.locator("#demoMail").inner_text()
    page.wait_for_timeout(2500)
    assert page.locator("#demoMail").inner_text() == before
    page.context.close()


# Notes every word the cat's paw or its arm lies on, in every frame, and counts the taps. `there` are the frames of a tap
# in which the paw really is where it taps.
WORDS_UNDER = """() => {
  const demo = [...document.querySelectorAll('.stage')].find(el => el.checkVisibility()), ghost = demo.querySelector('.ghost'), paw = ghost.querySelector('path');
  window.presses = 0; window.under = []; window.there = 0;
  paw.style.pointerEvents = 'fill';     // so the browser can be asked what lies at a point
  let down = false;
  (function look() {
    const was = down, at = paw.getBoundingClientRect(), tip = ghost.getBoundingClientRect();
    down = ghost.classList.contains('down');
    if (was && !down) presses++;
    if (down && document.elementFromPoint(tip.left, tip.top) === paw) there++;
    const words = document.createTreeWalker(demo, NodeFilter.SHOW_TEXT);
    for (let node; ghost.classList.contains('on') && (node = words.nextNode());) {
      if (!node.data.trim() || !node.parentElement.checkVisibility() || under.includes(node.data)) continue;
      // Without what an ellipsis cuts off.
      const range = document.createRange(), shown = node.parentElement.getBoundingClientRect(), end = shown.right - parseFloat(getComputedStyle(node.parentElement).paddingRight);
      range.selectNodeContents(node);
      const lies = [...range.getClientRects()].some(b => {
        if (b.top > shown.bottom - 4) return false;
        for (let x = Math.max(b.left + 1, at.left); x < Math.min(b.right, end, at.right); x += 4)
          for (const y of [b.top + 3, (b.top + b.bottom) / 2, b.bottom - 3])
            if (y > at.top && y < at.bottom && document.elementFromPoint(x, y) === paw) return true;
      });
      if (lies) under.push(node.data);
    }
    requestAnimationFrame(look);
  })();
}"""


@pytest.mark.parametrize("width", [500, 800, 1000, 1240, 1360])
def test_the_paw_never_covers_a_word(site, width):
    """Neither on its way in and out nor while it taps, and it taps where it says."""
    browser, base = site
    page = _on_screen(browser, base, viewport={"width": width, "height": 900})
    page.evaluate(WORDS_UNDER)
    until(page, "presses >= 4")
    assert page.evaluate("under") == [] and page.evaluate("there") > 0
    page.context.close()


def test_the_paw_stays_away_when_the_words_leave_no_room(site):
    """With very large words it may find no way in. The example plays on without it."""
    browser, base = site
    page = _on_screen(browser, base, viewport={"width": 500, "height": 900})
    page.add_style_tag(content="#demo .inbox .line, #demo .inbox .line * { font-size: 40px !important; line-height: 1 !important; white-space: normal !important; overflow: visible !important }")
    page.evaluate(WORDS_UNDER)
    until(page, "presses >= 4")
    assert page.evaluate("under") == []
    assert page.problems == []
    page.context.close()


def test_the_cats_eyes_follow_the_mouse(site):
    browser, base = site
    page = _on_screen(browser, base)
    box, eyes = page.locator("#demo").bounding_box(), page.locator("#demoEyes")
    seen = set()
    for x in (40, box["width"] - 20):
        page.mouse.move(box["x"] + x, box["y"] + 40)
        page.mouse.move(box["x"] + x, box["y"] + 60)
        seen.add(eyes.evaluate("el => el.style.transform"))
    assert len(seen) == 2 and "" not in seen
    page.context.close()


def test_less_motion_means_no_moving_paw(site):
    browser, base = site
    page = _on_screen(browser, base, reduced_motion="reduce")
    page.wait_for_timeout(1500)
    assert page.locator("#demo .ghost.on").count() == 0
    row = page.locator("#demoList button").nth(2)
    assert "next-step" in row.get_attribute("class")
    assert row.evaluate("el => getComputedStyle(el, '::before').animationName") == "none"
    page.context.close()

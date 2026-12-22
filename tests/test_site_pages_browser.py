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
    # "Click here" leads to an email, then the cat, then goes away.
    tap = page.locator("#demo .tap")
    if page.locator("#demoBack").is_visible():
        assert page.locator("#demoBack .tap").is_visible()
        page.locator("#demoBack").click()
    assert page.locator("#demoList .tap").is_visible() and tap.count() == 1
    rows.nth(2).click()
    assert page.locator("#demoCat .tap").is_visible() and tap.count() == 1
    label, text = tap.bounding_box(), page.locator("#demoMessage .pay").bounding_box()
    assert text["y"] + text["height"] <= label["y"] or text["x"] + text["width"] <= label["x"]
    cat.click()
    card.wait_for(state="visible")
    assert tap.count() == 0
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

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
    assert [c["label"] for c in chips] == ["Nothing found", "Be careful", "Likely scam"]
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
def test_the_setup_steps_name_only_the_visitors_browser(site, browser_name, expected, monkeypatch):
    browser, base = site
    for store, link in app_module._OUR_LISTINGS.items():
        monkeypatch.setenv(f"CATPHISH_{store.upper()}_EXTENSION_URL", link)
    context = browser.new_context(user_agent=UA[browser_name], viewport={"width": 1280, "height": 900})
    page = context.new_page()
    page.route("**/api/config", lambda route: route.fulfill(json={"extension_links": app_module._OUR_LISTINGS}))
    page.goto(base + "/", wait_until="networkidle")
    store = "firefox" if browser_name == "firefox" else "chrome"
    if browser_name == "safari":
        assert not page.locator("#getExt").is_visible()
    else:
        assert page.locator("#getExt").inner_text() == "Add to " + expected
        assert page.locator("#getExt").get_attribute("href") == app_module._OUR_LISTINGS[store]
    page.locator("#howLink").click()
    page.wait_for_url(base + "/faq#extension", wait_until="networkidle")
    assert page.locator("#extension[open] ol li").count() == 3
    where = page.locator("#extWhere")
    assert where.inner_text() == expected
    links = page.locator("#extCtas a").evaluate_all("links => links.map(a => a.href)")
    assert links == (list(app_module._OUR_LISTINGS.values()) if browser_name == "safari" else [app_module._OUR_LISTINGS[store]])
    how = page.locator("#extension").inner_text()
    assert "Also works in Edge" not in how
    if browser_name != "edge":
        assert "Edge" not in how
    context.close()


def until(page, js, seconds=20):
    """Waits for this to be true. wait_for_function needs eval, which the page forbids."""
    for _ in range(seconds * 20):
        if page.evaluate(js):
            return
        page.wait_for_timeout(50)
    raise AssertionError(f"never true: {js}")


@pytest.mark.parametrize("width", [390, 1280])
def test_the_menu_and_old_question_links_reach_the_right_page(site, width):
    browser, base = site
    page = browser.new_page(viewport={"width": width, "height": 844}, reduced_motion="reduce")
    page.goto(base + "/", wait_until="networkidle")
    links = page.locator(".nav-links a")
    links.first.wait_for()
    assert links.evaluate_all("items => items.map(a => a.getAttribute('href'))") == [
        "/#checks", "/research", "/#trust", "/faq"]
    assert links.all_inner_texts() == ["How it works", "Research", "Privacy", "FAQ"]
    for section in ("checks", "trust"):
        page.locator(f'.nav-links a[href="/#{section}"]').click()
        page.wait_for_url(base + "/#" + section)
        until(page, f"((y) => y >= 0 && y < 100)(document.querySelector('#{section} h2').getBoundingClientRect().top)")
    page.locator('.nav-links a[href="/faq"]').click()
    page.locator('.nav-links a[aria-current="page"][href="/faq"]').wait_for()
    assert page.locator("h1").inner_text() == "Questions"
    page.goto(base + "/#faq-links", wait_until="commit")
    page.wait_for_url(base + "/faq#faq-links")
    page.locator("#faq-links[open] .acc-body").wait_for(state="visible")
    page.close()


def test_without_scripts_the_example_still_has_an_answer(site):
    browser, base = site
    page = browser.new_page(java_script_enabled=False, viewport={"width": 390, "height": 844})
    page.goto(base + "/")
    assert not page.locator(".pick").is_visible()
    assert page.locator(".slip .in-mail").is_visible()
    assert page.locator(".end .answer").inner_text() == "Likely scam"
    assert page.locator(".end .fish").is_visible()
    page.close()

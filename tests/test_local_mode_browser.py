"""The pages of a copy on somebody's own computer, in a real browser.
Skipped where Playwright or Chromium isn't installed."""

from urllib.parse import urlsplit

import pytest

import local_copy

sync_api = pytest.importorskip("playwright.sync_api")

SHOP, PERSONAL = "https://parcel-help.example/track", "https://parcel-help.example/confirm?token=abc123"
TEXT = f"Your parcel is waiting: {SHOP} or {PERSONAL}"
WARNING = ("The scammer's site will see your internet address and know the message was opened. "
           "It opens in a throwaway browser, never in yours.")


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as playwright:
        try:
            chromium = playwright.chromium.launch()
        except sync_api.Error:
            pytest.skip("Chromium isn't installed here")
        yield chromium
        chromium.close()


@pytest.fixture
def home(browser, tmp_path):
    """(page, visits). Every address the page asks for is in page.asked, and
    every mistake it makes in page.wrong."""
    with local_copy.quiet_home(tmp_path / "home.db") as (module, visits), local_copy.running(module) as base:
        context = browser.new_context(base_url=base, viewport={"width": 1280, "height": 900})
        context.set_default_timeout(8000)
        page = context.new_page()
        page.asked, page.wrong = [], []
        page.on("request", lambda request: page.asked.append(request.url))
        page.on("websocket", lambda live: page.asked.append(live.url))
        page.on("pageerror", lambda error: page.wrong.append(str(error)))
        yield page, visits
        ours = urlsplit(base).netloc
        assert not page.wrong
        assert not [url for url in page.asked if not url.startswith(("data:", "blob:")) and urlsplit(url).netloc != ours]
        context.close()


def _scan(page, words=TEXT):
    page.goto("/scan", wait_until="networkidle")
    page.click("#modeSms")
    page.fill("#rawInput", words)
    page.click("#analyze")
    page.locator("#results").wait_for()


def test_no_page_asks_anyone_else_for_anything(home):
    """The fixture checks every address when the test ends."""
    page, _ = home
    for path in ("/", "/scan", "/history", "/dashboard", "/faq", "/guides", "/privacy", "/terms", "/architecture", "/login"):
        page.goto(path, wait_until="networkidle")
    page.goto("/scan", wait_until="networkidle")
    for words in ("Sign in", "Sign out", "Hi,"):
        assert not page.get_by_text(words, exact=False).locator("visible=true").count(), words
    assert any(url.endswith("/api/me") for url in page.asked)


def test_the_first_press_shows_the_warning_and_later_ones_do_not(home):
    page, visits = home
    _scan(page)
    buttons = page.get_by_role("button", name="Open this link safely")
    assert buttons.count() == 2 and not visits
    warning = page.get_by_role("dialog")

    buttons.first.click()
    assert warning.locator("p").inner_text() == WARNING
    warning.get_by_role("button", name="Cancel").click()
    warning.wait_for(state="detached")
    assert not visits and buttons.first.evaluate("b => b === document.activeElement")

    buttons.first.click()    # not read to the end, so it comes again
    warning.wait_for()
    page.keyboard.press("Escape")
    warning.wait_for(state="detached")
    assert not visits

    buttons.first.click()
    warning.get_by_role("button", name="Open this link").click()
    page.locator("#askStatus", has_text="We opened the link").wait_for()
    assert visits == [SHOP] and buttons.count() == 1

    buttons.first.click()
    page.locator("#askList li").first.wait_for(state="detached")
    assert visits == [SHOP, PERSONAL] and not warning.count()
    assert "A visit from your internet address" in page.locator("#results").inner_text()


def test_opening_links_on_every_scan(home):
    page, visits = home
    page.goto("/scan", wait_until="networkidle")
    box, warning = page.get_by_label("Open links on every scan"), page.get_by_role("dialog")
    assert not box.is_checked()
    assert "We only open a link when you press its button." in page.locator("#scanPrivacy").inner_text()
    box.click()
    assert warning.locator("p").inner_text() == WARNING
    warning.get_by_role("button", name="Cancel").click()
    page.locator("#visitsOn:enabled").wait_for()
    assert not box.is_checked()
    box.click()
    warning.get_by_role("button", name="Turn it on").click()
    page.locator("#visitsOn:enabled").wait_for()
    assert box.is_checked() and "Every scan also opens links" in page.locator("#scanPrivacy").inner_text()
    _scan(page)
    assert SHOP in visits
    page.goto("/scan", wait_until="networkidle")
    assert box.is_checked()    # kept
    box.click()
    page.locator("#visitsOn:enabled").wait_for()
    assert not box.is_checked() and not warning.count()


def test_a_tab_opened_before_the_setting_changed_keeps_its_word(home):
    page, visits = home
    page.goto("/scan", wait_until="networkidle")
    other = page.context.new_page()
    other.goto("/scan", wait_until="networkidle")
    other.locator("#visitsOn").click()
    other.get_by_role("dialog").get_by_role("button", name="Turn it on").click()
    other.locator("#visitsHelp", has_text="during every scan").wait_for()
    assert "We only open a link when you press its button." in page.locator("#scanPrivacy").inner_text()
    page.click("#modeSms")
    page.fill("#rawInput", TEXT)
    page.click("#analyze")
    page.locator("#results").wait_for()
    assert not visits and page.get_by_role("button", name="Open this link safely").count() == 2


def test_a_check_pressed_before_everything_arrived(home):
    page, visits = home
    held = []
    page.route("**/static/local.js*", held.append)
    page.goto("/scan", wait_until="domcontentloaded")
    page.click("#modeSms")
    page.fill("#rawInput", TEXT)
    with page.expect_websocket() as live:
        page.click("#analyze")
        live.value.wait_for_event("framereceived")
    held[0].continue_()
    page.locator("#results").wait_for()
    assert not visits


def test_deleting_all_history(home):
    page, _ = home
    page.goto("/history", wait_until="networkidle")
    delete, sure = page.get_by_role("button", name="Delete all history"), page.get_by_role("dialog")
    assert not delete.count()    # nothing to delete yet
    _scan(page)
    page.goto("/history", wait_until="networkidle")
    delete.click()
    sure.get_by_role("button", name="Cancel").click()
    assert page.locator("#rows tr").count() == 1
    delete.click()
    sure.get_by_role("button", name="Delete all history").click()
    page.get_by_text("Your history is deleted.").wait_for()
    assert not delete.count() and page.get_by_text("No cases yet.").is_visible()
    page.reload(wait_until="networkidle")
    assert page.get_by_text("No cases yet.").is_visible() and not delete.count()


def test_on_a_phones_screen_the_setting_is_under_the_message(browser, tmp_path):
    phone = {"viewport": {"width": 390, "height": 844}, "is_mobile": True, "has_touch": True, "user_agent":
             "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"}
    with local_copy.quiet_home(tmp_path / "phone.db") as (module, _), local_copy.running(module) as base:
        context = browser.new_context(base_url=base, **phone)
        page = context.new_page()
        page.goto("/scan", wait_until="networkidle")
        page.click("#quickType")
        words, setting = page.locator("#rawInput").bounding_box(), page.locator(".local-visits").bounding_box()
        assert setting["y"] >= words["y"] + words["height"]
        assert page.locator('#quickTerms a[href="/terms"]').is_visible()
        assert not page.locator("#scanPrivacy").is_visible()   # said once, not twice
        context.close()


@pytest.mark.parametrize("width", [360, 768, 1280])
def test_the_new_parts_fit(home, width):
    page, _ = home
    page.set_viewport_size({"width": width, "height": 800})
    _scan(page)
    wide = "() => document.documentElement.scrollWidth - innerWidth"
    assert page.evaluate(wide) <= 0
    page.get_by_role("button", name="Open this link safely").first.click()
    box = page.get_by_role("dialog").bounding_box()
    assert box["x"] >= 0 and box["x"] + box["width"] <= width
    page.keyboard.press("Escape")
    for path in ("/scan", "/history"):
        page.goto(path, wait_until="networkidle")
        assert page.evaluate(wide) <= 0

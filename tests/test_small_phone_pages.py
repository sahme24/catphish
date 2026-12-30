"""Small screens, a sideways phone and the browser's larger letters."""

import pytest
from test_older_eyes import PHONE
from test_signin_pages_browser import CODE, _ask_for_a_code, app_module, site, sync_api  # noqa: F401


@pytest.fixture
def phone(site):  # noqa: F811
    browser, base = site
    page = browser.new_page(viewport={"width": 320, "height": 640}, user_agent=PHONE,
                            is_mobile=True, has_touch=True)
    yield page, base
    page.close()


def _double(page):
    if page.context.browser and page.context.browser.browser_type.name == "chromium":
        session = page.context.new_cdp_session(page)
        session.send("Page.enable")
        session.send("Page.setFontSizes", {"fontSizes": {"standard": 32, "fixed": 32}})
        page.reload()
    else:
        page.evaluate("document.documentElement.style.fontSize = '200%'")
    sync_api.expect(page.locator("html")).to_have_css("font-size", "32px")
    page.evaluate("document.fonts.ready.then(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))))")


@pytest.mark.parametrize("path", ["/login", "/auth/email/verify"])
def test_sign_in_words_grow_with_the_phone(phone, path):
    page, base = phone
    page.goto(base + path)
    card = page.locator(".auth-card")
    words = card.locator("h1, .lead, .btn, .auth-note, label, input:not([type=hidden])")
    sizes = "els => els.map(el => parseFloat(getComputedStyle(el).fontSize))"
    before = words.evaluate_all(sizes)
    _double(page)
    after = words.evaluate_all(sizes)
    assert before and all(b > a for a, b in zip(before, after, strict=True)), (before, after)
    assert card.evaluate("el => el.scrollWidth <= el.clientWidth && el.getBoundingClientRect().right <= 320")


# A page can hide its overflow. Check where the actual words are painted.
LINES = """el => {
  const range = document.createRange();
  range.selectNodeContents(el);
  return [...range.getClientRects()].map(r => r.toJSON());
}"""


@pytest.mark.parametrize("path, selector, lines", [
    ("/", "#heroTitle .for-phone", 3), ("/", ".layers .answer", 2), ("/faq", "#faqTitle", 1),
])
def test_large_words_fit_without_breaking_in_two(phone, path, selector, lines):
    page, base = phone
    page.goto(base + path)
    _double(page)
    rects = page.locator(selector).first.evaluate(LINES)
    assert 0 < len(rects) <= lines
    assert all(0 <= r["left"] and r["right"] <= 320 for r in rects)


def test_the_dashboard_fits_with_large_letters(phone):
    page, base = phone
    sent = _ask_for_a_code(page, base)
    page.fill("#codeInput", CODE.match(sent["Subject"]).group(1))
    page.wait_for_url(base + "/history")
    page.goto(base + "/dashboard")
    _double(page)
    page.locator("#uScans", has_text="0").wait_for()
    assert page.locator("main").evaluate("el => el.scrollWidth <= 320")
    assert all(r["right"] <= 320 for r in page.locator("h1").evaluate(LINES))


def test_how_scans_work_keeps_the_theme_and_a_way_home(phone):
    page, base = phone
    page.goto(base + "/")
    for theme in ["light", "dark"]:
        page.locator(".theme-toggle").click()
        page.goto(base + "/architecture")
        assert page.evaluate("getComputedStyle(document.documentElement).colorScheme") == theme
        card = page.locator(".node").first.bounding_box()
        assert card["x"] >= 12 and card["x"] + card["width"] <= 308
        page.get_by_role("link", name="CatPhish AI").click()
        page.wait_for_url(base + "/")


def test_the_moon_stays_clear_of_the_sideways_phone_headline(phone):
    page, base = phone
    page.set_viewport_size({"width": 915, "height": 412})
    page.goto(base + "/")
    page.evaluate("document.fonts.ready")
    moon = page.locator(".hero-moon").bounding_box()
    if moon:
        for line in page.locator("#heroTitle .for-phone").first.evaluate(LINES):
            assert (line["right"] <= moon["x"] or line["top"] >= moon["y"] + moon["height"]
                    or line["bottom"] <= moon["y"])


def test_home_screenshot_picker_offers_gifs(phone):
    page, base = phone
    page.goto(base + "/")
    assert "image/gif" in page.locator("#askFile").get_attribute("accept").split(",")

"""Larger letters, a phone, a keyboard or a screen reader: nothing is covered, cut off or silent.
Skipped where Playwright or Chromium isn't installed."""

import re
from pathlib import Path

import pytest
# app_module gives the checks here limits of their own: see conftest.py.
from test_older_eyes import DOUBLE, PHONE, _answer, _checked, app_module, site, visit  # noqa: F401

ON_A_PHONE = {"width": 390, "user_agent": PHONE, "has_touch": True}
PAGES = ["/", "/faq", "/scan", "/iphone", "/privacy", "/terms"]

# The size of the letters in every piece of text that can be seen, without titles and drawings.
SIZES = """() => {
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT), sizes = {};
  for (let node; (node = walk.nextNode());) {
    const el = node.parentElement, words = node.data.trim();
    if (words && el.checkVisibility() && !el.closest('h1, h2, h3, svg, script, style, [aria-hidden=true]'))
      sizes[words] = parseFloat(getComputedStyle(el).fontSize);
  }
  return sizes;
}"""

# The same for "Try it here", with the answer to the open email showing.
TRY_IT_COVERED = """() => {
  const box = el => el.getBoundingClientRect(), mail = document.querySelector('#demoMail'), card = document.querySelector('#demoCard');
  const over = (a, b) => a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
  const out = [];
  for (const el of document.querySelectorAll('#demo .stage-try > *')) if (over(box(el), box(mail))) out.push(el.textContent);
  for (const el of document.querySelectorAll('#demoMessage .subject, #demoMessage b, #demoMessage p, #demoMessage .pay')) {
    const words = document.createRange();
    words.selectNodeContents(el);
    if (over(box(words), box(card))) out.push(el.textContent);
  }
  if (box(card).bottom > box(mail).bottom || box(card).top < box(mail).top) out.push('the answer is cut off');
  return out;
}"""

# What lies over the words of the example, or reaches out of its window.
COVERED = """() => {
  const out = [];
  for (const step of document.querySelectorAll('#layers .step')) {
    const picture = step.querySelector('.fish, .mark').getBoundingClientRect();
    const box = step.getBoundingClientRect();
    for (const text of step.querySelectorAll('.say h3, .say p:not(.found), .found > span')) {
      const words = document.createRange();
      words.selectNodeContents(text);
      for (const line of words.getClientRects()) {
        if (line.left < picture.right || line.right > box.right + 1 || line.bottom > box.bottom + 1)
          out.push(text.textContent);
      }
    }
  }
  if (document.querySelectorAll('#layers .step').length !== 8) out.push('missing layers');
  return out;
}"""

CONTRAST = """() => {
  const light = color => {
    const [r, g, b] = color.match(/[\\d.]+/g).map(v => (v /= 255) <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const box = document.querySelector('#rawInput'), edge = light(getComputedStyle(box).borderTopColor);
  return [box, box.closest('.panel')].map(el => light(getComputedStyle(el).backgroundColor))
    .map(back => (Math.max(edge, back) + 0.05) / (Math.min(edge, back) + 0.05));
}"""


def _larger_letters(page, path, size=32):
    """What the letter size in the browser's own settings does."""
    if page.context.browser and page.context.browser.browser_type.name != "chromium":
        pytest.skip("Only Chromium lets a test change this setting")
    session = page.context.new_cdp_session(page)
    session.send("Page.enable")
    session.send("Page.setFontSizes", {"fontSizes": {"standard": size, "fixed": size}})
    page.reload(wait_until="load")
    if path != "/iphone":
        page.locator("#topbar .navbar").wait_for()


@pytest.mark.parametrize("path", PAGES)
def test_the_browsers_own_letter_size_counts(visit, path):  # noqa: F811
    page = visit(path)
    before = page.evaluate(SIZES)
    _larger_letters(page, path)
    after = page.evaluate(SIZES)
    both = before.keys() & after.keys()
    assert len(both) > 5
    # Not exactly twice everywhere: the page takes the layout of a smaller screen.
    assert [words for words in both if after[words] < before[words] * 1.5] == []


@pytest.mark.parametrize("path", [*PAGES, "/guides/407-etr-text-scam"])
def test_larger_letters_fit_on_a_phone(visit, path):  # noqa: F811
    page = visit(path, **ON_A_PHONE)
    _larger_letters(page, path)
    assert page.evaluate("document.documentElement.scrollWidth - innerWidth") <= 0


@pytest.mark.parametrize("width", [500, 1000, 1280, 1440])
def test_the_example_never_covers_its_own_words(visit, width):  # noqa: F811
    page = visit("/", width)
    assert page.evaluate(COVERED) == []
    page.evaluate(DOUBLE)
    page.wait_for_timeout(200)
    assert page.evaluate(COVERED) == []


def _try_it(page):
    page.locator("#demo").scroll_into_view_if_needed()
    page.locator("#demoCat").click()
    page.locator("#demoCard").wait_for(state="visible")


@pytest.mark.parametrize("width", [500, 1000, 1280, 1440])
def test_try_it_here_never_covers_its_own_words(visit, width):  # noqa: F811
    page = visit("/", width)
    _try_it(page)
    assert page.evaluate(TRY_IT_COVERED) == []
    page.evaluate(DOUBLE)
    page.wait_for_timeout(200)
    assert page.evaluate(TRY_IT_COVERED) == []


def test_try_it_here_grows_with_the_browsers_letters(visit):  # noqa: F811
    page = visit("/")
    _larger_letters(page, "/")
    _try_it(page)
    assert page.evaluate(TRY_IT_COVERED) == []


def test_the_example_grows_with_the_browsers_letters(visit):  # noqa: F811
    page = visit("/")
    _larger_letters(page, "/")
    assert page.evaluate(COVERED) == []


@pytest.mark.parametrize("path", ["/", "/faq", "/scan"])
def test_the_news_and_the_menu_wrap_on_a_phone(visit, path):  # noqa: F811
    page = visit(path, **ON_A_PHONE)
    page.evaluate(DOUBLE)
    page.wait_for_timeout(200)
    assert page.evaluate("""() => {
      const news = document.querySelector('.announce'), words = document.createRange(), out = [];
      words.selectNodeContents(news.querySelector('.announce-short'));
      const box = words.getBoundingClientRect(), close = news.querySelector('.dismiss').getBoundingClientRect();
      if (news.scrollWidth > news.clientWidth || box.left < 0 || box.right > close.left) out.push('the news');
      for (const link of document.querySelectorAll('.nav-links a')) {
        const b = link.getBoundingClientRect();
        if (b.left < 0 || b.right > innerWidth) out.push(link.textContent);
      }
      return out;
    }""") == []


@pytest.mark.parametrize("large", [False, True])
def test_the_path_of_a_message_fits_on_a_phone(visit, monkeypatch, large):  # noqa: F811
    result = _answer(monkeypatch)
    result["chain"][0]["sub"] = "notice@parcel-desk-redelivery-department.example"
    page = visit("/scan", **ON_A_PHONE)
    page.click("#quickType")
    _checked(page, result)
    if large:
        page.evaluate(DOUBLE)
    steps = page.evaluate("""() => [...document.querySelectorAll('#chain .node-label, #chain .node-sub')].map(el => {
      const box = el.getBoundingClientRect(), all = document.querySelector('#chain').getBoundingClientRect();
      return [el.textContent, el.scrollWidth <= el.clientWidth && box.left >= all.left && box.right <= all.right, box.top];
    })""")
    assert len(steps) == 2 * len(result["chain"]) > 4
    assert [words for words, whole, _ in steps if not whole] == []
    tops = [top for *_, top in steps]
    assert tops == sorted(set(tops)), "one under the other"


@pytest.mark.parametrize("size", [24, 32])
def test_a_result_with_a_long_link_fits_on_a_phone(visit, monkeypatch, size):  # noqa: F811
    """A link has no spaces to break at. With larger letters it must still wrap, not widen the page."""
    result = _answer(monkeypatch)
    assert result["findings"]
    result["findings"][0]["detail"] = ("Goes to https://parcel-desk-redelivery-department.example/track/"
                                       + "a1b2c3d4e5" * 5)
    page = visit("/scan", **ON_A_PHONE)
    _larger_letters(page, "/scan", size)
    page.click("#quickType")
    _checked(page, result)
    page.locator("#findings .finding").first.wait_for()
    assert page.evaluate("document.documentElement.scrollWidth - innerWidth") <= 0


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_the_edge_of_the_text_box_can_be_seen(visit, theme):  # noqa: F811
    page = visit("/scan")
    page.evaluate("theme => { document.documentElement.dataset.theme = theme; }", theme)
    page.wait_for_timeout(300)
    assert min(page.evaluate(CONTRAST)) >= 3


@pytest.mark.parametrize("path, after", [
    ("/", "webScan"), ("/faq", None), ("/iphone", "/scan"), ("/privacy", None), ("/terms", None), ("/scan", "modeEmail"),
    ("/login", None), ("/guides", None), ("/guides/407-etr-text-scam", None)])
def test_the_first_tab_skips_the_menu(visit, path, after):  # noqa: F811
    page = visit(path)
    skip = page.locator("#skip")
    assert skip.bounding_box()["y"] < -20
    if page.context.browser and page.context.browser.browser_type.name == "webkit":
        skip.focus()    # Safari's Tab key passes over links unless somebody asks for them
    else:
        page.keyboard.press("Tab")
    assert page.evaluate("document.activeElement.id") == "skip"
    page.wait_for_timeout(300)
    box = skip.bounding_box()
    assert box["y"] >= 0 and box["height"] >= 44 and skip.inner_text().startswith("Skip to ")
    page.keyboard.press("Enter")
    page.wait_for_timeout(100)
    assert page.evaluate("document.querySelector(location.hash) !== null")
    if page.context.browser and page.context.browser.browser_type.name == "webkit":
        return
    page.keyboard.press("Tab")
    assert page.evaluate("!document.activeElement.closest('#topbar, #skip, .brandmark') && document.activeElement !== document.body")
    if after:
        assert page.evaluate("document.activeElement.id || document.activeElement.getAttribute('href')") == after


_STATIC = Path(__file__).resolve().parents[1] / "static"
_OTHER_PAGES = ["auth.html", "email-signin.html", "dashboard.html", "history.html", "stats.html",
                *sorted(f"guides/{page.name}" for page in (_STATIC / "guides").glob("*.html"))]


@pytest.mark.parametrize("page", _OTHER_PAGES)
def test_a_skip_link_and_a_banner_where_there_is_a_top_bar(page):
    html = (_STATIC / page).read_text(encoding="utf-8")
    assert '<a class="btn skip" id="skip" href="#main">Skip to content</a>\n<header id="topbar"></header>' in html
    assert re.search(r'<main [^>]*id="main"', html)


_LOOK = "el => { const s = getComputedStyle(el); return [s.color, s.backgroundColor, s.borderTopColor, s.textDecorationLine]; }"
# How far a button's colour is from the colour behind it, on a scale of 0 to 255.
_STANDS_OUT = """el => {
  const paint = (under, node) => {
    const [r, g, b, a = 1] = getComputedStyle(node).backgroundColor.match(/[\\d.]+/g).map(Number);
    return [r, g, b].map((v, i) => v * a + under[i] * (1 - a));
  };
  const around = [];
  for (let node = el.parentElement; node; node = node.parentElement) around.unshift(node);
  const behind = around.reduce(paint, [0, 0, 0]);
  return Math.max(...paint(behind, el).map((v, i) => Math.abs(v - behind[i])));
}"""


@pytest.mark.parametrize("theme", ["dark", "light"])
@pytest.mark.parametrize("path, spot", [
    ("/faq", "#topbar .nav-right .text-link"), ("/faq", ".faq-list summary"), ("/", ".navbar.overlay .theme-toggle"),
    ("/scan", "#modeSms"), ("/scan", "#probe"), ("/scan", "#noteProbe")])
def test_the_pointer_shows_what_it_is_over(visit, path, spot, theme):  # noqa: F811
    page = visit(path)
    page.evaluate("theme => { document.documentElement.dataset.theme = theme; }", theme)
    plain = {"#probe": "panel", "#noteProbe": "panel limit-note"}.get(spot)    # any plain button on a panel or a note
    if plain:
        page.evaluate("""([kind, id]) => document.querySelector('main').insertAdjacentHTML('afterbegin',
          `<div class="panel"><div class="${kind.replace('panel', '')}"><button type="button" class="btn" id="${id}">Try</button></div></div>`)""",
                      [plain, spot[1:]])
    target = page.locator(spot).first
    page.wait_for_timeout(300)
    before = target.evaluate(_LOOK)
    target.hover()
    page.wait_for_timeout(300)
    after = target.evaluate(_LOOK)
    assert after != before
    if plain:    # and not to the colour behind it
        assert target.evaluate(_STANDS_OUT) >= 8


def test_a_failed_sign_in_is_read_out(visit):  # noqa: F811
    page = visit("/login?error=state")
    page.get_by_role("alert").filter(has_text="Sign-in session expired, please try again.").wait_for()


@pytest.mark.parametrize("width, letters", [(390, 32), (320, 24), (320, 16)])
def test_nothing_runs_off_a_real_phone(site, width, letters):  # noqa: F811
    """A phone widens its own window for a page that is too wide, so this compares with the screen."""
    browser, base = site
    context = browser.new_context(viewport={"width": width, "height": 700}, is_mobile=True, has_touch=True)
    for path in ("/", "/research", "/privacy", "/faq", "/guides", "/guides/check-a-link"):
        page = context.new_page()
        context.new_cdp_session(page).send("Page.setFontSizes", {"fontSizes": {"standard": letters, "fixed": letters}})
        page.goto(base + path, wait_until="load")
        assert page.evaluate("document.documentElement.scrollWidth") <= width, path
        if letters == 16:    # the whole menu is on one row
            links = page.locator("nav[aria-label='Main menu'] a")
            assert links.count() == 4 and len({round(links.nth(i).bounding_box()["y"]) for i in range(4)}) == 1, path
        page.close()
    context.close()

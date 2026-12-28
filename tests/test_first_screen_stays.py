"""On a phone the first screen of the home page stays in place, cat and all, and
the rest of the page slides over it."""

import io
import re

import pytest
from PIL import Image

from test_home_phone_demo import PHONES
from test_home_phone_demo import _phone as _open
from test_site_pages_browser import UA, site, until  # noqa: F401  (site is a fixture)

# Small and big phones, one lying on its side, and a tablet.
SIZES = [(320, 460), (320, 568), (375, 553), (393, 659), (393, 793), (430, 932), (667, 331), (768, 1024)]
EDGE = 56    # how far the soft edge of the page reaches up

WHERE = """() => {
  const box = name => { const r = document.querySelector(name).getBoundingClientRect(); return [r.top, r.bottom]; };
  return {title: box('.hero h1'), menu: box('.navbar'), cat: box('.hero-art rect[y="480"]'), first: box('.first-screen'),
          note: box('#heroNote'), said: box('#askNote'), page: box('.sheet')[0], window: innerHeight};
}"""


def _phone(browser, base, *how, **options):
    """The page with its own letters, which make the first screen as tall as it stays."""
    page = _open(browser, base, *how, **options)
    page.evaluate("document.fonts.ready.then(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))))")
    return page


def _scroll(page, y):
    page.evaluate("""y => { scrollTo({top: y, behavior: 'instant'});
      return new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))); }""", y)


def _where(page, y):
    _scroll(page, y)
    return page.evaluate(WHERE)


def _to_the_cat(page):
    """How far to scroll until the end of the first screen is in the window."""
    at = _where(page, 0)
    return max(0, at["first"][1] - at["window"])


def _contrast(over, under):
    """How well two colours stand apart, 4.5 being enough for small words."""
    light = [sum(share * (c / 3294.6 if c <= 10 else ((c / 255 + 0.055) / 1.055) ** 2.4)
                 for share, c in zip((0.2126, 0.7152, 0.0722), colour)) for colour in (over, under)]
    return (max(light) + 0.05) / (min(light) + 0.05)


def _larger_words(page, times):
    page.evaluate("""times => { const all = [...document.querySelectorAll('.first-screen, .first-screen *')].filter(el => !el.closest('svg'));
      const sizes = all.map(el => parseFloat(getComputedStyle(el).fontSize));
      all.forEach((el, i) => el.style.setProperty('font-size', sizes[i] * times + 'px', 'important')); }""", times)
    page.wait_for_timeout(100)


@pytest.mark.parametrize("device", PHONES)
def test_the_page_slides_over_a_first_screen_that_stays(site, device):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, device, 393, 793)
    down = _to_the_cat(page)
    still = _where(page, down)
    assert still["menu"][0] >= -40    # the menu is there, at most the news above it is gone
    for more in (90, 300, 700):
        now = _where(page, down + more)
        assert now["page"] == pytest.approx(still["page"] - more, abs=1)
        for name in ("title", "menu", "cat", "note"):
            assert now[name] == pytest.approx(still[name], abs=1), (name, more)
    assert page.problems == []
    page.context.close()


@pytest.mark.parametrize("width, height, times", [*((*size, 1) for size in SIZES), (393, 793, 1.3), (375, 553, 1.5), (393, 659, 2)])
def test_the_whole_cat_is_seen_before_the_page_covers_it(site, width, height, times):  # noqa: F811
    """A window shorter than the first screen scrolls on until the cat is in it."""
    browser, base = site
    page = _phone(browser, base, "iphone", width, height)
    if times > 1:
        _larger_words(page, times)
    down = _to_the_cat(page)
    at = _where(page, down)
    assert EDGE <= at["first"][1] - at["note"][1] <= EDGE + 8, "under the words only the page's soft edge, which fades no word"
    assert 0 <= at["cat"][0] and at["cat"][1] <= min(at["page"], at["window"]) - EDGE
    # No empty strip between the two on the way.
    for y in range(0, int(down) + 500, 60):
        at = _where(page, y)
        assert at["first"][1] >= min(at["page"], at["window"]) - 1, y
    page.context.close()


@pytest.mark.parametrize("width, height", [(320, 568), (393, 793), (667, 331)])
def test_nothing_covered_can_be_tapped(site, width, height):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, "iphone", width, height)
    for y in range(0, page.evaluate("document.querySelector('.first-screen').offsetHeight") + 60, 45):
        _scroll(page, y)
        assert page.evaluate("""edge => {
          const page = document.querySelector('.sheet').getBoundingClientRect().top, wrong = [];
          for (const el of document.querySelectorAll('.first-screen a, .first-screen button')) {
            const r = el.getBoundingClientRect();
            for (let y = Math.max(1, r.top + 1); r.width && y < Math.min(r.bottom, innerHeight - 1); y += 3) {
              const hit = el.contains(document.elementFromPoint(r.left + r.width / 2, y));
              if (hit ? y > page - edge / 2 + 1 : y < page - edge) wrong.push([el.textContent.trim(), y, page, hit]);
            }
          }
          return wrong;
        }""", EDGE) == [], y
    page.context.close()


@pytest.mark.parametrize("width, height", [(320, 568), (360, 640), (375, 667), (390, 844), (393, 793), (430, 932)])
def test_a_message_under_the_buttons_moves_nothing_above_it(site, width, height):  # noqa: F811
    """"There's nothing copied yet" makes the first screen taller. The button must not run away from the finger, and the
    page lets you read it."""
    browser, base = site
    tapped = 0
    for y in (0, 30, 100, 160, 200):
        page = _phone(browser, base, "iphone", width, height)
        page.evaluate("Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {read: async () => [], readText: async () => ''}})")
        before, button = _where(page, y), page.locator("#askPaste").bounding_box()
        if button["y"] >= 0 and button["y"] + button["height"] < min(before["page"], height) - EDGE:
            page.locator("#askPaste").evaluate("el => el.click()")
            until(page, "document.getElementById('askNote').textContent")
            page.wait_for_timeout(200)
            now, tapped = page.evaluate(WHERE), tapped + 1
            for name in ("title", "menu"):
                assert now[name] == pytest.approx(before[name], abs=1), (y, name)
            assert page.locator("#askPaste").bounding_box()["y"] == pytest.approx(button["y"], abs=1), y
            assert now["said"][1] <= now["page"] - EDGE / 2, y
            # Whoever scrolls on moves it with the page, never faster, and sees as much of the cat as without the message.
            free, on, most = lambda at: min(at["page"], at["window"]) - at["cat"][1], page.evaluate("scrollY"), []  # noqa: E731
            for more in range(10, max(210, int(now["first"][1] - now["window"]) + 70), 10):
                page.evaluate("dispatchEvent(new Event('touchmove'))")
                last, now = now, _where(page, on + more)
                assert -1 <= last["title"][0] - now["title"][0] <= 11, (y, more)
                most.append(free(now))
            assert max(most) >= (EDGE if y == 0 else free(before)) - 11, (y, most)
        page.context.close()
    assert tapped >= 2


@pytest.mark.parametrize("y", [0, 150, 300, 500, 700, 900])
@pytest.mark.parametrize("size", [(393, 793), (412, 915)])
def test_turning_the_phone_and_back_keeps_your_place(site, size, y):  # noqa: F811
    """A big phone on its side is as wide as a computer's window."""
    browser, base = site
    page = _phone(browser, base, "iphone", *size)
    start = _where(page, y)
    for width, height in (size[::-1], size):
        page.set_viewport_size({"width": width, "height": height})
        until(page, f"innerWidth === {width}")    # a busy computer takes its time to turn
        page.evaluate("new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))")
        page.wait_for_timeout(300)
        if width > height and 200 < start["page"] < 380:
            assert page.evaluate(WHERE)["page"] < size[0], "what you read is still in the window"
    now = page.evaluate(WHERE)
    assert now["page"] == pytest.approx(start["page"], abs=3)
    if start["page"] > 0:    # under the page the title can't be seen, and it may stand aside there
        assert now["title"] == pytest.approx(start["title"], abs=3)
    page.context.close()


@pytest.mark.parametrize("further", [False, True])
@pytest.mark.parametrize("words", ["See the steps", "Paste and check"])
def test_words_under_the_page_can_be_searched_for(site, words, further):  # noqa: F811
    """Whoever looks for them with the browser's own search sees them, as soon as the page lies over
    all of the first screen, and from further down."""
    browser, base = site
    page = _phone(browser, base, "iphone", 393, 793)
    first = page.evaluate("document.querySelector('.first-screen').offsetHeight")
    for y in ((1200, 1500) if further else (first + 60,)):
        page.evaluate("dispatchEvent(new Event('touchmove'))")
        _scroll(page, y)
    page.wait_for_timeout(300)
    assert page.evaluate("words => window.find(words, false, false, true)", words)
    page.wait_for_timeout(1000)
    top, bottom, sheet = page.evaluate("""() => { const r = getSelection().getRangeAt(0).getBoundingClientRect();
      return [r.top, r.bottom, document.querySelector('.sheet').getBoundingClientRect().top]; }""")
    assert 0 <= top and bottom <= min(sheet, 793) - EDGE / 2, (top, bottom, sheet)
    page.context.close()


def test_on_the_way_back_the_page_uncovers_it_again(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, "iphone", 393, 793)
    down = _to_the_cat(page)
    still = _where(page, down + 100)
    _scroll(page, 2000)
    for y in range(1500, int(down) + 100, -120):
        page.evaluate("dispatchEvent(new Event('touchmove'))")    # somebody scrolls there by hand
        now = _where(page, y)
        if now["page"] > 0:
            assert now["title"] == pytest.approx(still["title"], abs=1) and now["cat"] == pytest.approx(still["cat"], abs=1), y
    assert now["page"] > 300
    page.context.close()


@pytest.mark.parametrize("way", ["one fast flick", "the button for back", "a slow way back"])
def test_it_is_back_in_place_however_fast_you_return(site, way):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, "iphone", 393, 793)
    before = _where(page, 250)
    if way == "one fast flick":
        _scroll(page, 2500)
        page.evaluate("dispatchEvent(new Event('touchmove'))")
        _scroll(page, 250)
    elif way == "a slow way back":
        # Some browsers take their time to scroll back, and on a busy phone the page rests on the way.
        _scroll(page, 6000)
        page.wait_for_timeout(300)
        page.evaluate("dispatchEvent(new PopStateEvent('popstate'))")
        _scroll(page, 3000)
        page.wait_for_timeout(300)
        _scroll(page, 250)
        page.wait_for_timeout(200)
    else:
        page.evaluate("""document.querySelector('.nav-links a[href$="#trust"]').click()""")
        until(page, "(was => was === (window.was = scrollY) && was > 2000)(window.was)")    # it has arrived
        page.wait_for_timeout(300)
        page.evaluate("history.back()")
        until(page, "Math.abs(scrollY - 250) < 2")
        page.wait_for_timeout(200)
    now = page.evaluate(WHERE)
    for name in ("title", "cat"):
        assert now[name] == pytest.approx(before[name], abs=2), name
    page.context.close()


@pytest.mark.parametrize("width, height", [(393, 793), (390, 797), (402, 812), (430, 873)])
def test_the_news_leaves_the_cat_above_safaris_bar(site, width, height):  # noqa: F811
    """On an iPhone Safari's bar lies over the last 80px or so of the window. The news at the top doesn't
    push the cat down under it, and the first screen fits in the window. Only an iPhone gives up the second
    sentence under the title for it."""
    browser, base = site
    seen = {}
    for news in (True, False):
        page = _phone(browser, base, "iphone", width, height)
        sentence = page.locator(".hero-lead.for-phone span")
        assert page.locator(".announce").count() == 1
        if not news:
            page.evaluate("document.querySelector('.announce .dismiss').click()")
            page.evaluate("new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))")
        seen[news] = at = _where(page, 0)
        assert at["first"][1] <= height + 0.5, news
        assert sentence.is_visible() is (not news or height > 860)
        page.context.close()
    assert seen[True]["cat"][1] <= height - 75 and seen[False]["cat"][1] <= height - 75
    page = _phone(browser, base, "android", width, height)
    assert page.locator(".hero-lead.for-phone span").is_visible()
    page.context.close()


def test_only_the_first_screen_stays(site):  # noqa: F811
    """The examples further down have lines and boxes with names of their own."""
    browser, base = site
    page = _phone(browser, base, "iphone", 393, 793)
    assert page.evaluate("[...document.querySelectorAll('.sheet, .sheet *, .site-foot *')].filter(el => getComputedStyle(el).position === 'sticky').map(el => el.className)") == []
    assert page.evaluate("getComputedStyle(document.querySelector('.first-screen')).position") == "sticky"
    page.context.close()


def test_a_keyboard_that_steps_back_brings_the_page_up(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, "iphone", 393, 659)
    _scroll(page, 900)
    page.locator(".sheet a:visible, .sheet button:visible").first.focus()
    seen = []
    for _ in range(30):
        page.keyboard.press("Shift+Tab")
        page.wait_for_timeout(40)
        at = page.evaluate("""() => { const el = document.activeElement, r = el.getBoundingClientRect();
          return el.closest('.first-screen') && [el.textContent.trim(), r.top, r.bottom, document.querySelector('.sheet').getBoundingClientRect().top]; }""")
        if not at:
            break
        seen.append(at[0])
        assert at[1] >= 0 and at[2] <= min(at[3], 659) - EDGE / 2, at
    assert {"On an iPhone? See the steps", "Paste and check", "Check a screenshot"} <= set(seen)
    page.context.close()


def test_the_drawing_rests_while_the_page_covers_it(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, "iphone", 393, 793)
    rests = """() => { const art = document.querySelector('.hero-art');
      return [art.animationsPaused(), getComputedStyle(art).visibility, getComputedStyle(art.querySelector('.cat-tail')).animationPlayState]; }"""
    moves = [False, "visible", "running"]
    assert page.evaluate(rests) == moves
    _scroll(page, 1500)
    assert page.evaluate(rests) == [True, "hidden", "paused"]
    # It is back before the page uncovers its first line.
    _scroll(page, 0)
    down = _to_the_cat(page)
    art = page.evaluate("document.querySelector('.hero-art').getBoundingClientRect().height")
    _scroll(page, down + art)
    assert page.evaluate(rests) == moves
    page.context.close()


def test_the_floating_button_comes_and_goes(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, "iphone", 393, 793)
    hidden = "document.getElementById('floatCta').getAttribute('aria-hidden') === 'true'"
    until(page, hidden)
    page.locator("#answers").evaluate("el => el.scrollIntoView({block: 'start', behavior: 'instant'})")
    until(page, f"!({hidden})")
    _scroll(page, 0)
    until(page, hidden)
    page.context.close()


def test_less_motion_scrolls_as_one_page(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, "iphone", 393, 659, reduced_motion="reduce")
    start = _where(page, 0)
    for y in (200, 900, 0):
        now = _where(page, y)
        assert now["title"][0] == pytest.approx(start["title"][0] - y, abs=1)
        assert page.evaluate("(a => [a.animationsPaused(), a.getCurrentTime(), getComputedStyle(a).visibility])"
                             "(document.querySelector('.hero-art'))") == [True, pytest.approx(3.4, abs=0.01), "visible"]
    page.context.close()


@pytest.mark.parametrize("times", [0, 1.5, 3, 5])
def test_the_last_words_stay_easy_to_read_on_the_drawing(site, times):  # noqa: F811
    """What the drawing shows behind them, the lit windows too, is dark."""
    browser, base = site
    page = _phone(browser, base, "iphone", 393, 793)
    page.evaluate("t => { const art = document.querySelector('.hero-art'); art.pauseAnimations(); art.setCurrentTime(t); }", times)
    page.add_style_tag(content=".hero-copy, .hero-copy * { color: transparent !important; text-decoration-color: transparent !important; }")
    for width, height in SIZES:
        page.set_viewport_size({"width": width, "height": height})
        page.wait_for_timeout(60)
        _scroll(page, _to_the_cat(page))
        for name, ink in ((".hero-more:visible", 0.86),):
            box = page.locator(name).bounding_box()
            if box["y"] < 0:
                continue
            picture = Image.open(io.BytesIO(page.screenshot(clip=box))).convert("RGB")
            behind = max((colour for _, colour in picture.getcolors(1 << 24)), key=sum)
            words = [255 * ink + part * (1 - ink) for part in behind]
            assert _contrast(words, behind) >= 6, (name, width, height, behind)
    page.context.close()


@pytest.mark.parametrize("width, height", [(1024, 768), (1280, 720), (1366, 768)])
def test_a_computer_keeps_the_small_words_easy_to_read(site, width, height):  # noqa: F811
    """On a computer the caught fish swims behind them, at any moment of the drawing."""
    browser, base = site
    page = browser.new_page(viewport={"width": width, "height": height}, user_agent=UA["chrome"], reduced_motion="no-preference")
    page.goto(base + "/", wait_until="networkidle")
    page.evaluate("document.fonts.ready")
    inks = {name: page.evaluate("name => getComputedStyle(document.querySelector(name)).color", name)
            for name in (".hero-lead.for-desktop", "#heroNote")}
    page.add_style_tag(content=".hero-copy, .hero-copy * { color: transparent !important; text-decoration-color: transparent !important; }")
    for t in [step / 2 for step in range(36)]:    # the drawing comes round every 18 seconds
        page.evaluate("t => { const art = document.querySelector('.hero-art'); art.pauseAnimations(); art.setCurrentTime(t); }", t)
        page.evaluate("new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))")
        for name, ink in inks.items():
            *colour, share = ([float(part) for part in re.findall(r"[\d.]+", ink)] + [1])[:4]
            picture = Image.open(io.BytesIO(page.screenshot(clip=page.locator(name).bounding_box()))).convert("RGB")
            behind = max((seen for _, seen in picture.getcolors(1 << 24)), key=sum)
            words = [c * share + part * (1 - share) for c, part in zip(colour, behind)]
            assert _contrast(words, behind) >= 6, (name, width, height, t, behind)
    page.close()


@pytest.mark.parametrize("width", [500, 800, 1280])
def test_a_computer_keeps_its_page(site, width):  # noqa: F811
    """Also in a narrow window. The box around the first screen changes nothing there."""
    browser, base = site
    page = browser.new_page(viewport={"width": width, "height": 720}, user_agent=UA["chrome"], reduced_motion="no-preference")
    page.goto(base + "/", wait_until="networkidle")
    start, now = _where(page, 0), _where(page, 200)
    assert now["title"][0] == pytest.approx(start["title"][0] - 200, abs=1)
    assert page.evaluate("""() => ['.first-screen', '.sheet', '.site-foot'].map(name => { const s = getComputedStyle(document.querySelector(name));
      return [s.position, s.zIndex, getComputedStyle(document.querySelector(name), '::before').content]; })""") == [["static", "auto", "none"]] * 3
    _scroll(page, 0)
    assert page.evaluate("""() => {
      const all = [...document.querySelectorAll('body *')].filter(el => !el.closest('svg, .ghost, .catch-chip'));
      const places = () => all.map(el => { const r = el.getBoundingClientRect(); return [r.left, r.top, r.width, r.height].map(Math.round).join(' '); });
      const before = places(), first = document.querySelector('.first-screen'), at = all.indexOf(first);
      first.replaceWith(...first.childNodes);
      const after = places();
      return all.filter((el, i) => i !== at && before[i] !== after[i]).map(el => el.className || el.tagName);
    }""") == []
    page.close()


def test_without_scripts_the_page_scrolls_as_one(site):  # noqa: F811
    browser, base = site
    context = browser.new_context(user_agent=PHONES["iphone"], viewport={"width": 393, "height": 659}, java_script_enabled=False)
    page = context.new_page()
    page.goto(base + "/")
    top = page.locator(".hero h1").bounding_box()["y"]
    page.mouse.move(200, 300)
    page.mouse.wheel(0, 200)
    page.wait_for_timeout(700)
    assert page.locator(".hero h1").bounding_box()["y"] < top - 100
    context.close()

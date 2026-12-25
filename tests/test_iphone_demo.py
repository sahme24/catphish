"""The drawn example on /iphone."""

import re
from pathlib import Path

import pytest

from test_site_pages_browser import site  # noqa: F401  (a fixture)

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "static" / "iphone.html").read_text()


def test_every_step_has_a_caption_and_its_number():
    body = PAGE.split('id="demo"', 1)[1].split("</ol>", 1)[0]
    assert len(re.findall(r'class="frame[ "]', body)) == body.count('class="cap"') == 3
    assert re.findall(r'<span class="n">(\d)</span>', body) == ["1", "2", "3"]


def test_the_drawn_buttons_are_the_ones_on_the_home_page():
    home = (ROOT / "static" / "index.html").read_text()
    drawn = re.findall(r'<span class="w-btn[^"]*"[^>]*>([^<]+)</span>', PAGE)
    assert drawn == re.findall(r'id="ask(?:Shot|Paste)">.*?</svg>([^<]+)</button>', home) == ["Check a screenshot", "Paste and check"]


def test_the_page_has_its_own_share_preview():
    for tag in ('name="description"', 'property="og:title"', 'property="og:description"',
                'property="og:image"', 'name="twitter:card"'):
        assert PAGE.count(tag) == 1, tag


def test_the_fewest_taps_come_first():
    body = PAGE.split('id="demo"', 1)[1]
    assert body.index("take a screenshot") < body.index("<b>Check a screenshot</b>") < body.index("Rather copy it?")


IPHONE = ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 "
          "(KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1")
CHOICES = {"A text": "text", "An email in Gmail": "gmail", "An email in Mail": "mail"}
# Words that are cut off or run off the page, and choices that are hard to tap.
PROBLEMS = """() => {
  const out = [];
  for (const el of document.querySelectorAll('.demo label, .demo button')) {
    const r = el.getBoundingClientRect();
    if (r.width && !el.closest('.art') && (r.width < 44 || r.height < 44)) out.push(`small: ${el.textContent.trim()}`);
  }
  for (const el of document.querySelectorAll('main *')) {
    // The drawn phone's side buttons stick out of it on purpose.
    if (el.closest('.art, svg') || el.matches('input') || !el.clientWidth) continue;
    if (el.scrollWidth > el.clientWidth + 1) out.push(`cut off: ${el.className || el.tagName}`);
  }
  if (document.documentElement.scrollWidth > innerWidth) out.push('the page scrolls sideways');
  return out;
}"""


def _open(browser, base, width=390, **options):
    page = browser.new_context(user_agent=IPHONE, viewport={"width": width, "height": 844}, is_mobile=True,
                               has_touch=True, **options).new_page()
    page.problems = []
    page.on("pageerror", lambda error: page.problems.append(str(error)))
    page.goto(base + "/iphone", wait_until="load")
    return page


def _shown(page):
    """Which of the three drawings, and which words in the first step."""
    return page.evaluate("""() => [...document.querySelectorAll('.frame:first-child [class*="of-"]')]
        .filter(el => el.offsetParent).map(el => el.className.match(/of-(\\w+)/)[1])""")


@pytest.mark.parametrize("width", [320, 375, 390, 430])
@pytest.mark.parametrize("motion", ["reduce", "no-preference"])
def test_each_choice_shows_its_own_steps(site, width, motion):  # noqa: F811
    page = _open(*site, width=width, reduced_motion=motion)
    for name, kind in CHOICES.items():
        page.get_by_role("radio", name=name).tap()
        assert page.get_by_role("radio", name=name).is_checked()
        assert _shown(page) == [kind, kind]
        assert page.evaluate(PROBLEMS) == []
    assert page.problems == []
    page.context.close()


@pytest.mark.parametrize("width", [320, 390])
def test_large_words_fit(site, width):  # noqa: F811
    page = _open(*site, width=width, reduced_motion="reduce")
    page.evaluate("""() => { const all = [...document.querySelectorAll('main *')].filter(el => !el.closest('.phone'));
        const sizes = all.map(el => parseFloat(getComputedStyle(el).fontSize) * 1.5);
        all.forEach((el, i) => { el.style.fontSize = sizes[i] + 'px'; }); }""")
    assert page.evaluate(PROBLEMS) == []
    page.context.close()


def test_the_choices_work_from_a_keyboard_and_have_a_name(site):  # noqa: F811
    page = _open(*site)
    group = page.get_by_role("group", name="What did you get?")
    assert group.get_by_role("radio").count() == 3 and group.get_by_role("listitem").count() == 3
    page.locator(".get").focus()
    page.keyboard.press("Tab")
    assert page.evaluate("document.activeElement.id") == "gotText"
    page.keyboard.press("ArrowRight")
    assert page.get_by_role("radio", name="An email in Gmail").is_checked() and _shown(page) == ["gmail", "gmail"]
    page.context.close()


def test_the_choices_work_without_scripts(site):  # noqa: F811
    page = _open(*site, java_script_enabled=False)
    page.get_by_role("radio", name="An email in Mail").tap()
    assert page.locator(".phone.of-mail").is_visible() and not page.locator(".phone.of-text").is_visible()
    assert page.locator(".frame .cap").count() == 3 and not page.locator(".demo-ctrl").is_visible()
    page.context.close()


def test_another_choice_starts_from_its_first_step(site):  # noqa: F811
    page = _open(*site)
    page.locator("#demo-dots button").nth(2).tap()
    page.get_by_role("radio", name="An email in Gmail").tap()
    assert page.locator(".frame").first.evaluate("el => el.classList.contains('is-on')")
    page.context.close()

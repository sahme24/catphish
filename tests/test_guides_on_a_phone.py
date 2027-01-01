"""The everyday scam guides on a phone, in the dark and the light: nothing pushed off
the side, words that can be read, a button to the checker that stands out, and a
first Tab that skips the menu. Skipped where Playwright or Chromium isn't installed."""

import pytest

from test_guides import EVERYDAY
from test_older_eyes import PHONE, site, visit  # noqa: F401  (two of them are fixtures)
from test_phone_pages import SMALL_LINKS

ON_A_PHONE = {"width": 390, "user_agent": PHONE, "has_touch": True}

# How far apart the colours of some words are from what is behind them (WCAG contrast).
CONTRAST = """selector => {
  const light = color => {
    const [r, g, b] = color.match(/[\\d.]+/g).slice(0, 3).map(v => (v /= 255) <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const behind = el => {
    for (let node = el; node; node = node.parentElement) {
      const back = getComputedStyle(node).backgroundColor;
      if (!/rgba\\(.*,\\s*0\\)$|transparent/.test(back)) return back;
    }
    return "rgb(255, 255, 255)";
  };
  return [...document.querySelectorAll(selector)].filter(el => el.checkVisibility()).map(el => {
    const [a, b] = [light(getComputedStyle(el).color), light(behind(el))];
    return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
  });
}"""
WORDS = "main h1, main h2, main p:not(.checked):not(.source):not(.small), main li, main th, main td, .example p"


def _theme(page, theme):
    if page.evaluate("document.documentElement.dataset.theme") != theme:
        page.click("#topbar .theme-toggle")
    assert page.evaluate("document.documentElement.dataset.theme") == theme
    page.wait_for_timeout(300)


@pytest.mark.parametrize("theme", ["dark", "light"])
@pytest.mark.parametrize("path", EVERYDAY)
def test_an_everyday_guide_reads_well_on_a_phone(visit, path, theme):  # noqa: F811
    page = visit(path, **ON_A_PHONE)
    _theme(page, theme)
    assert page.evaluate("document.documentElement.scrollWidth - innerWidth") <= 0
    words = page.evaluate(CONTRAST, WORDS)
    assert len(words) > 20 and min(words) >= 4.5
    # The smaller grey notes are read less, but still have to be readable.
    assert min(page.evaluate(CONTRAST, "main .checked, main .source, main .small")) >= 4.5
    assert page.evaluate(SMALL_LINKS) == []


@pytest.mark.parametrize("theme", ["dark", "light"])
@pytest.mark.parametrize("path", EVERYDAY)
def test_the_button_to_the_checker_stands_out_and_fits(visit, path, theme):  # noqa: F811
    page = visit(path, **ON_A_PHONE)
    _theme(page, theme)
    button = page.locator(".second-opinion a.btn.primary")
    assert button.count() == 1 and button.get_attribute("href") == "/scan"
    button.scroll_into_view_if_needed()
    box = button.bounding_box()
    assert box["height"] >= 44 and box["x"] >= 0 and box["x"] + box["width"] <= 390
    assert min(page.evaluate(CONTRAST, ".second-opinion a.btn.primary")) >= 4.5
    button.click()
    page.wait_for_url("**/scan")


@pytest.mark.parametrize("path", EVERYDAY)
def test_the_first_tab_on_an_everyday_guide_skips_the_menu(visit, path):  # noqa: F811
    page = visit(path)
    page.keyboard.press("Tab")
    assert page.evaluate("document.activeElement.id") == "skip"
    page.keyboard.press("Enter")
    page.wait_for_timeout(100)
    assert page.evaluate("location.hash") == "#main"
    page.keyboard.press("Tab")
    assert page.evaluate("!!document.activeElement.closest('main')")

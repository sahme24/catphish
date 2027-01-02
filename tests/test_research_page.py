"""The research page: the December story stays as it was, every January number comes
from docs/benchmark.md, and the page runs no script of its own."""
import re
from pathlib import Path

import pytest

from test_scan_page_browser import site  # noqa: F401  (a fixture)

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "static/research.html").read_text(encoding="utf-8")
REPORT = (ROOT / "docs/benchmark.md").read_text(encoding="utf-8")
# Built from their numbers, so this file holds no dash of its own.
DASHES = re.compile("[" + chr(0x2013) + chr(0x2014) + "]|&[mn]dash;|&#0*82(11|12);", re.I)
# A count, a rate or a range: anything with a comma, a point or a percent sign, or three digits or more.
NUMBER = re.compile(r"\d[\d,.]*\d%?|\d%|\d{3,}")
YEAR = re.compile(r"20[0-2]\d")


def _between(text, start, end):
    return text[text.index(start):text.index(end)]


def _words(markup):
    """What a reader sees: no styles, no tags."""
    return re.sub(r"<[^>]+>", " ", re.sub(r"<style>.*?</style>", " ", markup, flags=re.S))


def test_the_byline_and_portrait_stay():
    assert '<img src="/static/art/salman-ahmed.jpg" alt="Salman Ahmed" width="48" height="48">' in PAGE
    assert "<b>Salman Ahmed</b><span>Founder, CatPhish AI</span><i> · </i><span>December 2026</span>" in PAGE
    assert '<span class="upd">Updated January 2027</span>' in PAGE


def test_the_december_numbers_stay():
    for number in ("97.2%", "480 of 494", "69.8%", "345 of 494", "80.3%", "294 of 366", "39.0%", "41 of 105",
                   "2 of 371", "1,101 of 2,087", "282 of 447"):
        assert number in PAGE, number
    for figure in range(1, 5):
        assert f'id="figure-{figure}"' in PAGE


def test_every_january_number_is_in_the_report():
    section = _between(PAGE, '<section id="january">', '<section id="appendix">')
    page = _words(re.sub(r'<text class="tick"[^>]*>[^<]*</text>', " ", section))    # the chart's scale, 0% to 100%
    report = set(NUMBER.findall(_between(REPORT, "## January 2027", "## What we tested")))
    found = [n for n in NUMBER.findall(page) if not YEAR.fullmatch(n)]
    assert len(found) > 60
    assert [n for n in found if n not in report] == []


def test_the_top_of_the_page_points_to_january():
    box = _between(PAGE, '<aside class="update"', "</aside>")
    words = " ".join(_words(box).split())
    assert PAGE.index('id="picture"') < PAGE.index(box) < PAGE.index('<section id="nutshell">')
    assert "January 2027 update" in words
    assert "offline checks alone, with no AI review" in words
    assert "494 emails in the picture above are December's test, the one with the AI review" in words
    # Only these figures, and the January ones are in that part of the report.
    assert [n for n in NUMBER.findall(words) if not YEAR.fullmatch(n)] == ["15,120", "770,000", "494"]
    january = _between(REPORT, "## January 2027", "## What we tested")
    assert "15,120 messages, mostly dated 2025 and 2026" in january
    assert "more than 770,000 distinct messages and links" in january
    assert '<a href="#january-2027">' in box
    assert PAGE.count('id="january-2027"') == 1
    assert '<h2 id="january-2027">January 2027' in PAGE


def test_january_says_checks_alone_and_keeps_the_weak_spot():
    page = _words(_between(PAGE, '<section id="january">', '<section id="appendix">'))
    assert "checks alone" in page and "no AI review" in page and "can't be set beside the AI review" in page
    assert "weak spot" in page and "2 of 488" in page
    assert "Too few to estimate reliably" in page and "0 of 15 ordinary ones" in page
    assert "App template emails were flagged about twice as often as list mail." in page
    assert "account and sign-in notices" not in page


def test_figure_5_caption_is_the_last_thing_in_its_figure():
    """The HTML standard puts a figcaption first or last in its figure."""
    figure = re.search(r'<figure id="figure-5">(.*?)</figure>', PAGE, re.S).group(1).strip()
    assert figure.endswith("</figcaption>") and figure.count("<figcaption") == 1
    assert "<details" not in figure
    assert '</figure>\n      <details class="numbers"><summary>Numbers for Figure 5</summary>' in PAGE


@pytest.mark.parametrize("name", ["static/research.html", "docs/benchmark.md", "README.md"])
def test_no_long_dashes(name):
    assert not DASHES.search((ROOT / name).read_text(encoding="utf-8"))


def test_the_words_have_no_double_hyphen():
    assert "-" * 2 not in _words(PAGE)


def test_the_page_runs_no_script():
    """So its Content-Security-Policy allows no script at all."""
    assert not re.search(r"<script|\son[a-z]+\s*=|javascript:", PAGE, re.I)


@pytest.mark.parametrize("width", [390, 1280])
def test_a_visitor_gets_from_the_front_page_to_january(site, width):  # noqa: F811
    browser, base = site
    page = browser.new_page(viewport={"width": width, "height": 900}, reduced_motion="reduce")
    page.goto(base + "/", wait_until="networkidle")
    link = page.locator('.site-foot a[href="/research"]')
    assert link.inner_text() == "Research"
    link.click()
    page.wait_for_url(base + "/research")
    assert page.locator("script").count() == 0
    assert page.evaluate("document.documentElement.scrollWidth - innerWidth") <= 0
    # Nothing in the box is cut off or sticks out of it.
    assert page.evaluate("""() => { const box = document.querySelector('.update'), edge = box.getBoundingClientRect();
      return box.scrollWidth <= box.clientWidth && [...box.querySelectorAll('h2, p, a')].every(el => {
        const b = el.getBoundingClientRect();
        return b.left > edge.left && b.right < edge.right && b.top > edge.top && b.bottom < edge.bottom; }); }""")
    jump = page.locator('.update a[href="#january-2027"]')
    assert jump.bounding_box()["height"] >= 44
    jump.click()
    page.wait_for_url(base + "/research#january-2027")
    assert 0 <= page.locator("#january-2027").bounding_box()["y"] < 100
    page.close()


@pytest.mark.parametrize("width", [390, 1280])
def test_january_fits_the_screen(site, width):  # noqa: F811
    browser, base = site
    page = browser.new_page(viewport={"width": width, "height": 900})
    errors = []
    page.on("console", lambda message: errors.append(message.text) if message.type == "error" else None)
    page.goto(base + "/research", wait_until="networkidle")
    page.evaluate("document.querySelectorAll('details').forEach(d => d.open = true)")
    assert page.evaluate("document.documentElement.scrollWidth - innerWidth") <= 0
    # Every word in the January section is painted inside the screen, the chart labels included.
    outside = page.evaluate("""() => [...document.querySelectorAll('#january :is(p, th, td, small, text, h2, h3, li)')]
      .filter(el => { const box = el.getBoundingClientRect(); return box.width && (box.left < 0 || box.right > innerWidth); })
      .map(el => el.textContent.trim().slice(0, 40))""")
    assert outside == []
    # Each label in Figure 5 stays clear of the one below it.
    rows = page.evaluate("[...document.querySelectorAll('#figure-5 text:not(.tick)')].map(t => t.getBoundingClientRect())"
                         ".map(b => [b.top, b.bottom])")
    assert len(rows) == 4 and all(above[1] <= below[0] for above, below in zip(rows, rows[1:]))
    assert errors == []
    page.close()

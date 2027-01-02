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


def _hero():
    """The crash test card, then the 15,120 recent messages."""
    return _between(PAGE, '<figure class="scale"', '<figure class="den"'), _between(PAGE, '<section class="recent"', '<section id="nutshell">')


def test_the_cat_and_its_494_emails_stay():
    cat = _between(PAGE, '<figure class="den" id="picture">', '<section class="recent"')
    assert "Each dot is a real phishing email<span>494 we had never read, 22 December 2026</span>" in cat
    for count, words in ((345, "caught by the checks"), (135, "more caught by the AI review"), (14, "missed")):
        assert f"<dt>{count}</dt><dd>{words}</dd>" in cat


def test_every_number_at_the_top_is_in_the_january_report():
    january = _between(REPORT, "## January 2027", "## What we tested")
    scale, recent = (" ".join(_words(part).split()) for part in _hero())
    found = [n.rstrip(",.") for n in NUMBER.findall(scale + " " + recent) if not YEAR.fullmatch(n.rstrip(",."))]
    assert sorted({n for n in found if n not in january}) == ["494", "69.8%", "97.2%"]    # the cat's count and rates, from December
    december = _between(REPORT, "## Results: with the AI review", "## What each part adds")
    assert "69.8% (345 of 494" in december and "97.2% (480 of 494" in december
    assert "The cat's 494 emails" in scale
    assert "more than 770,000 distinct messages and links" in january and "more than 1.76 million times in all" in january
    for count, words in (("462,728", "recent and made-up links"), ("129,616", "public texts, real and AI-written"),
                         ("117,586", "full emails, mostly 2025 and 2026"), ("50,000", "made-up stress messages")):
        assert f"{count} {words}" in scale
    for rate, count in (("67.7%", "130 of 192"), ("3.5%", "455 of 13,184"), ("23.5%", "42 of 179"), ("0.4%", "2 of 488")):
        assert rate in recent and count in recent and re.search(re.escape(rate) + r"\W+" + re.escape(count), january)


def test_the_top_keeps_crash_tests_and_rates_apart():
    scale, recent = (" ".join(_words(part).split()) for part in _hero())
    assert "crash test" in scale and "0 crashes" in scale and "%" not in scale
    assert "Offline checks alone, no AI review" in scale
    assert "Offline rules only · AI review off" in recent
    assert ("These numbers are offline checks alone: AI review, SpamAssassin, saved scam lists, and the link sandbox were all "
            "turned off. The live site runs AI review on top (in December's test above, AI review lifted phishing catch rate "
            "from 69.8% to 97.2%).") in recent
    assert recent.index("Offline rules only") < recent.index("15,120") < recent.index("67.7%")
    assert "weak spot" in recent
    assert '<a class="more" href="#january-2027">' in _hero()[1]
    assert PAGE.count('id="january-2027"') == 1
    assert '<h2 id="january-2027">January 2027' in PAGE


@pytest.mark.parametrize("shape", ["wide", "tall"])
def test_the_recent_picture_has_one_dot_for_each_message(shape):
    picture = re.search(rf'<svg class="dots {shape}".*?</svg>', PAGE, re.S).group(0)

    def dots(name):
        lines = re.search(rf'class="{name}" d="([^"]+)"', picture).group(1)
        return sum((int(length) - 1) // 10 + 1 for length in re.findall(r"v(\d+)", lines))

    assert (dots("scam"), dots("plain")) == (948, 14172)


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
    jump = page.locator('.recent a[href="#january-2027"]')
    assert jump.bounding_box()["height"] >= 44
    jump.click()
    page.wait_for_url(base + "/research#january-2027")
    assert 0 <= page.locator("#january-2027").bounding_box()["y"] < 100
    page.close()


@pytest.mark.parametrize("width", [320, 360, 390, 601, 820, 1101, 1280, 1440])
def test_the_top_fits_the_screen_and_is_drawn_to_scale(site, width):  # noqa: F811
    browser, base = site
    page = browser.new_page(viewport={"width": width, "height": 900}, reduced_motion="reduce")
    page.goto(base + "/research", wait_until="networkidle")
    assert page.evaluate("document.documentElement.scrollWidth - innerWidth") <= 0
    # No words stick out of their card, or out of their tile on the map.
    assert page.evaluate("""() => ['.scale', '.den', '.recent', '.map li'].flatMap(name => [...document.querySelectorAll(name)])
      .flatMap(card => { const edge = card.getBoundingClientRect(), words = document.createTreeWalker(card, NodeFilter.SHOW_TEXT), out = [];
        while (words.nextNode()) { const range = document.createRange(); range.selectNodeContents(words.currentNode);
          for (const b of words.currentNode.textContent.trim() ? range.getClientRects() : [])
            if (b.left < edge.left || b.right > edge.right || b.top < edge.top - 1 || b.bottom > edge.bottom + 1) out.push(words.currentNode.textContent); }
        return out; })""") == []
    # The same area stands for the same count, in the tiles and in the two squares.
    area = page.evaluate("""() => Object.fromEntries(['.links', '.texts', '.mails', '.stress', '.recent-sq', '.cat-sq'].map(name => {
      const b = document.querySelector('.scale ' + name).getBoundingClientRect(); return [name, b.width * b.height]; }))""")
    each = {".links": 462728, ".texts": 129616, ".mails": 117586, ".stress": 50000, ".recent-sq": 15120, ".cat-sq": 494}
    per = [area[name] / count for name, count in each.items()]
    assert max(per) / min(per) < 1.12
    assert page.locator(".recent svg:visible").count() == 1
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

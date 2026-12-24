"""The drawn example on /iphone."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "static" / "iphone.html").read_text()


def test_every_step_has_a_caption_and_its_number():
    body = PAGE.split('id="demo"', 1)[1].split("</ol>", 1)[0]
    assert len(re.findall(r'class="frame[ "]', body)) == body.count('class="cap"') == 4
    assert re.findall(r'<span class="n">(\d)</span>', body) == ["1", "2", "3", "4"]


def test_the_drawn_buttons_are_the_ones_on_the_home_page():
    home = (ROOT / "static" / "index.html").read_text()
    drawn = re.findall(r'<span class="w-btn[^"]*"[^>]*>([^<]+)</span>', PAGE)
    assert drawn == re.findall(r'id="ask(?:Shot|Paste)">.*?</svg>([^<]+)</button>', home) == ["Check a screenshot", "Paste and check"]


def test_the_page_has_its_own_share_preview():
    for tag in ('name="description"', 'property="og:title"', 'property="og:description"',
                'property="og:image"', 'name="twitter:card"'):
        assert PAGE.count(tag) == 1, tag

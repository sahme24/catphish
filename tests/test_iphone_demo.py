"""The drawn Quick Check example on /iphone says what the Shortcut says."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "static" / "iphone.html").read_text()
SHORTCUT = (ROOT / "docs" / "CatPhish-Quick-Check.cherri").read_text()


def test_demo_has_both_tabs():
    assert 'id="demo"' in PAGE
    assert ">Add it</button>" in PAGE
    assert ">Already have it? Use it</button>" in PAGE


def test_result_buttons_match_the_shortcut_menu():
    result_menu = SHORTCUT.split('menu "{summary}"', 1)[1]
    items = re.findall(r'item "([^"]+)"', result_menu)
    shown = re.findall(r'<span class="opt">([^<]+)</span>', PAGE)
    assert shown == items == ["Done", "Why?", "Full check with AI", "Copy result"]


def test_confirm_text_matches_the_shortcut():
    prompt = re.search(r'confirm\("([^\\]+)\\n', SHORTCUT).group(1)
    assert f"<p>{prompt}</p>" in PAGE
    assert "Quick check without AI." in SHORTCUT and "Quick check without AI." in PAGE


def test_every_frame_has_a_caption():
    for panel in ("demo-add", "demo-use"):
        body = PAGE.split(f'id="{panel}"', 1)[1].split("</ol>", 1)[0]
        assert len(re.findall(r'class="frame[ "]', body)) == body.count('class="cap"') == 5


def test_home_page_points_iphone_visitors_to_the_demo():
    index = (ROOT / "static" / "index.html").read_text()
    assert '"/iphone#demo"' in index


def test_the_page_has_its_own_share_preview():
    for tag in ('name="description"', 'property="og:title"', 'property="og:description"',
                'property="og:image"', 'name="twitter:card"'):
        assert PAGE.count(tag) == 1, tag

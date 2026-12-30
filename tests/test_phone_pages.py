"""Pages on a phone: boxes Safari doesn't zoom into, words that can be read in the
help form, links big enough to tap, and nothing pushed off the side by very large
letters. Skipped where Playwright or Chromium isn't installed."""

import re
from pathlib import Path

import pytest

from test_larger_text import _larger_letters
from test_older_eyes import PHONE, site, visit  # noqa: F401  (two of them are fixtures)
from threadline import db

STATIC = Path(__file__).resolve().parents[1] / "static"
IPHONE = ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 "
          "(KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1")
ON_AN_IPHONE = {"width": 393, "user_agent": IPHONE, "has_touch": True}
# Safari's page zoom at 200% on an iPhone 15 leaves a page 197 px wide.
ZOOMED_IPHONE = {"width": 197, "user_agent": IPHONE, "has_touch": True}
NUMBER = "+15550199988"

# Every box someone can type in or pick from, and the size of its letters.
FIELDS = """() => [...document.querySelectorAll('input, select, textarea')]
  .filter(e => !['hidden', 'file', 'checkbox', 'radio', 'submit', 'button'].includes(e.type) && e.checkVisibility())
  .map(e => [e.id || e.name || e.tagName, parseFloat(getComputedStyle(e).fontSize)])"""

# Links that stand on their own (not inside a sentence) shorter than 44 px.
SMALL_LINKS = """() => [...document.querySelectorAll('a[href]')]
  .filter(a => a.checkVisibility() && !a.classList.contains('skip'))
  .filter(a => a.parentElement.textContent.trim() === a.textContent.trim()
               || a.matches('footer a, .guide-list a, .related a'))
  .map(a => [a.textContent.trim(), Math.round(a.getBoundingClientRect().height)])
  .filter(([, height]) => height < 44)"""


def _sign_in(page, site):  # noqa: F811
    user = db.upsert_google_user("phone-pages@example.com", "Tester", "phone-pages")
    page.context.add_cookies([{"name": "__session", "value": db.create_session(user["id"]), "url": site[1]}])
    return user


def test_the_typing_form_has_no_box_safari_zooms_into(visit):  # noqa: F811
    """Safari zooms the whole page in when a box with letters under 16 px is tapped."""
    page = visit("/scan", **ON_AN_IPHONE)
    page.tap("#quickType")
    fields = page.evaluate(FIELDS)
    assert {name for name, _ in fields} >= {"rawInput", "smsSender"}
    assert [field for field in fields if field[1] < 16] == []


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_the_help_forms_list_box_is_drawn_in_the_pages_colours(visit, theme):  # noqa: F811
    """Safari paints a list box light unless it is told the page is dark, and the
    dark theme's light letters then can't be seen on it."""
    page = visit("/privacy", **ON_AN_IPHONE)
    page.evaluate("theme => localStorage.setItem('catphish-theme', theme)", theme)
    page.reload(wait_until="load")
    page.evaluate("document.getElementById('helpBox').showModal()")
    box = page.locator("#helpCategory")
    assert box.evaluate("e => getComputedStyle(e).colorScheme") == theme
    assert [field for field in page.evaluate(FIELDS) if field[1] < 16] == []


@pytest.mark.parametrize("signed_in", [False, True], ids=["guest", "signed in"])
@pytest.mark.parametrize("path", ["/scan", "/guides", "/privacy", "/terms", "/login", "/history"])
def test_nothing_scrolls_sideways_on_an_iphone_at_200_percent(visit, site, path, signed_in):  # noqa: F811
    if path == "/history" and not signed_in:
        pytest.skip("only for an account")
    page = visit("/scan", **ZOOMED_IPHONE)
    if signed_in:
        _sign_in(page, site)
    page.goto(site[1] + path, wait_until="networkidle")
    page.locator("#topbar .navbar").wait_for()
    assert page.evaluate("document.documentElement.scrollWidth - innerWidth") <= 0


@pytest.mark.parametrize("path", ["/scan", "/privacy", "/history"])
def test_the_top_bar_fits_when_signed_in_with_the_largest_letters(visit, site, path):  # noqa: F811
    page = visit("/scan", width=320, user_agent=PHONE, has_touch=True)
    _sign_in(page, site)
    page.goto(site[1] + path, wait_until="networkidle")
    _larger_letters(page, path)
    page.wait_for_timeout(300)
    assert page.evaluate("document.documentElement.scrollWidth - innerWidth") <= 0
    assert page.locator("#topbar .nav-right").bounding_box()["x"] >= 0


def test_a_blocked_number_reads_on_one_line_with_the_largest_letters(visit, site):  # noqa: F811
    page = visit("/scan", width=320, user_agent=PHONE, has_touch=True)
    user = _sign_in(page, site)
    db.mark_sender(user["id"], NUMBER, "blocked")
    page.goto(site[1] + "/history", wait_until="networkidle")
    _larger_letters(page, "/history")
    number = page.locator("#sendersList b", has_text=NUMBER)
    number.wait_for()
    lines = number.evaluate("""b => { const words = document.createRange(); words.selectNodeContents(b);
      return new Set([...words.getClientRects()].map(r => Math.round(r.top))).size; }""")
    assert lines == 1


@pytest.mark.parametrize("path", ["/guides", "/guides/unpaid-toll-text-scam", "/guides/407-etr-text-scam"])
def test_every_link_on_a_guide_is_big_enough_to_tap(visit, path):  # noqa: F811
    page = visit(path, **ON_AN_IPHONE)
    assert page.evaluate(SMALL_LINKS) == []


def test_every_guide_marks_its_related_guides():
    """The list of related guides is styled by its class, so none may be without it."""
    for page in (STATIC / "guides").glob("*.html"):
        text = page.read_text(encoding="utf-8")
        if "Related guides" in text:
            assert '<h2>Related guides</h2>\n  <ul class="related">' in text, page.name


@pytest.mark.parametrize("larger", ["page zoom", "letter size"])
def test_the_iphone_pages_three_choices_stack_with_very_large_letters(visit, larger):  # noqa: F811
    if larger == "page zoom":
        page = visit("/iphone", **ZOOMED_IPHONE)
    else:
        page = visit("/iphone", width=320, user_agent=PHONE, has_touch=True)
        _larger_letters(page, "/iphone")
    boxes = [page.locator(f"label[for={choice}]").bounding_box() for choice in ("gotText", "gotGmail", "gotMail")]
    whole = page.locator("#demo").bounding_box()["width"]
    assert all(box["width"] >= whole * 0.9 for box in boxes), boxes
    assert boxes[0]["y"] < boxes[1]["y"] < boxes[2]["y"]


def test_add_to_home_screen_names_the_button_safari_has_today():
    """Safari on iOS 26 keeps Share behind the More button (three dots) by the address bar."""
    for name in ("iphone.html", "scan.html"):
        text = (STATIC / name).read_text(encoding="utf-8")
        assert "left end of the address bar" not in text, name
        assert re.search(r"First tap the (<strong>)?More(</strong>)? button \(•••\) by the address bar", text), name


def test_the_sign_in_code_is_big_on_a_small_phone(visit):  # noqa: F811
    """The box that stops Safari zooming in must not shrink the six digits."""
    page = visit("/login", width=320, user_agent=PHONE, has_touch=True, is_mobile=True)
    page.evaluate("document.getElementById('emailSent').hidden = false")   # the step after an address is given
    page.fill("#codeInput", "888888")
    size, over = page.locator("#codeInput").evaluate(
        "e => [parseFloat(getComputedStyle(e).fontSize), e.scrollWidth - e.clientWidth]")
    assert size >= 28 and over <= 1, (size, over)   # WebKit counts one pixel over even when they fit


def test_the_screenshot_hint_names_every_kind_of_picture():
    hints = re.findall(r"Or upload a screenshot of the text \(([^·]+) ·", (STATIC / "scan.html").read_text(encoding="utf-8"))
    assert len(hints) == 2 and set(hints) == {"PNG, JPEG, WebP, GIF"}, hints


def test_every_screenshot_picker_takes_the_same_pictures_as_the_server():
    """The server reads PNG, JPEG, WebP and GIF screenshots, so every way in offers all four."""
    scan = (STATIC / "scan.html").read_text(encoding="utf-8")
    for picker in ("quickFile", "smsShot"):
        accept = re.search(rf'id="{picker}" accept="([^"]+)"', scan).group(1).split(",")
        assert sorted(accept) == ["image/gif", "image/jpeg", "image/png", "image/webp"], picker
    share = (STATIC / "manifest.webmanifest").read_text(encoding="utf-8")
    assert '"image/gif"' in share and '".gif"' in share

"""\"Warn your family\": the picture of the fake page with its circles, made on the
device and handed to the phone's own Share menu."""

import base64
import io
import re

import pytest
from PIL import Image, ImageDraw

from test_scan_page_browser import result, scan_page, site  # noqa: F401  (all three are fixtures)
from test_trick_page import BOXES, HOST, _link, _trick, scam, show  # noqa: F401  (two of them are fixtures)

WIDE, TALL, FOOT = 1080, 1350, 134
WORDS = "I got this message today. If you get it too, don’t open the link."
# What the phone's Share menu would get. `fail` is what goes wrong in it.
MENU = """fail => {
  window.sent = [];
  Object.defineProperty(navigator, 'canShare', {value: d => !!d.files, configurable: true});
  Object.defineProperty(navigator, 'share', {configurable: true, value: async d => {
    const read = new FileReader();
    await new Promise(done => { read.onload = done; read.readAsDataURL(d.files[0]); });
    window.sent.push({files: d.files.length, name: d.files[0].name, type: d.files[0].type, text: d.text, url: d.url, data: read.result});
    if (fail) throw new DOMException('no', fail);
  }});
}"""
NO_MENU = "() => { for (const name of ['share', 'canShare']) Object.defineProperty(navigator, name, {value: undefined, configurable: true}); }"


def _drawn(data):
    return Image.open(io.BytesIO(base64.b64decode(data.split(",")[1]))).convert("RGB")


def _tapped(page, fail=""):
    page.evaluate(MENU, fail)
    page.click(".warn-button")
    page.wait_for_function("() => window.sent.length > 0")
    return page.evaluate("window.sent")


def _coloured(width, height, boxes):
    """A page whose boxes are filled, so they can be found again on the finished picture."""
    page = Image.new("RGB", (width, height), "#FFFFFF")
    for colour, (left, top, wide, high) in boxes.items():
        ImageDraw.Draw(page).rectangle((left, top, left + wide, top + high), fill=colour)
    out = io.BytesIO()
    page.save(out, "JPEG", quality=95, subsampling=0)
    return base64.b64encode(out.getvalue()).decode()


def _where(picture, is_it):
    """Left, top, right and bottom of the pixels that look like this."""
    data = picture.load()
    found = [(x, y) for y in range(0, picture.height, 2) for x in range(0, picture.width, 2) if is_it(*data[x, y])]
    xs, ys = [x for x, _ in found], [y for _, y in found]
    return min(xs), min(ys), max(xs), max(ys)


def _red(r, g, b):
    return r > 190 and g < 90 and b < 90


def test_one_tap_hands_one_picture_to_the_share_menu_and_nothing_leaves_the_page(show, scam):  # noqa: F811
    page = show(scam)
    button = page.locator("#warnBody .warn-button")
    assert button.inner_text().strip() == "Warn your family"
    assert "Nothing from your message is on it." in page.locator(".warn-note").inner_text()
    page.wait_for_load_state("networkidle")
    asked = []
    page.on("request", lambda request: asked.append(request.url))
    [sent] = _tapped(page)
    assert (sent["files"], sent["name"], sent["type"], sent["text"], sent.get("url")) == (1, "scam-warning.jpg", "image/jpeg", WORDS, None)
    assert _drawn(sent["data"]).size == (WIDE, TALL)
    assert [url for url in asked if not url.startswith(("data:", "blob:"))] == []
    assert button.is_visible() and page.locator(".warn-here *").count() == 0 and page.broken == []


def test_it_is_only_there_with_the_circles(show, scam):  # noqa: F811
    scam["sandbox"][1]["trick"] = None
    page = show(scam)
    assert page.locator("#warnBody *").count() == 0 and page.locator("#trickPanel").is_hidden()


def test_a_picture_that_cannot_be_opened_leaves_no_button(show, scam):  # noqa: F811
    scam["sandbox_screenshots"][0]["screenshot"] = "bm90IGEgcGljdHVyZQ=="
    page = show(scam)
    page.wait_for_function("() => !document.querySelector('#warnBody *')")
    assert page.broken == []


def test_closing_the_menu_changes_nothing(show, scam):  # noqa: F811
    page = show(scam)
    _tapped(page, "AbortError")
    page.wait_for_timeout(200)
    assert page.locator(".warn-button").is_visible() and page.locator(".warn-here *").count() == 0
    assert page.locator(".warn-status").inner_text() == ""


@pytest.mark.parametrize("menu", ["none", "refuses"])
def test_without_a_share_menu_the_picture_is_there_to_save(show, scam, menu, tmp_path):  # noqa: F811
    page = show(scam, width=1280, height=900)
    if menu == "none":
        page.evaluate(NO_MENU)
        page.click(".warn-button")
    else:
        _tapped(page, "NotAllowedError")
    shown = page.locator(".warn-here img")
    shown.wait_for()
    assert page.evaluate("async () => { const i = document.querySelector('.warn-here img'); await i.decode(); return [i.naturalWidth, i.naturalHeight]; }") == [WIDE, TALL]
    assert "likely a scam" in shown.get_attribute("alt")
    assert page.locator(".warn-button").is_hidden()
    assert page.evaluate("document.activeElement.closest('.warn-row') !== null")
    with page.expect_download() as saved:
        page.get_by_role("button", name="Save the picture").click()
    assert saved.value.suggested_filename == "scam-warning.jpg"
    saved.value.save_as(tmp_path / "it.jpg")
    assert Image.open(tmp_path / "it.jpg").size == (WIDE, TALL)
    assert page.locator(".warn-status").inner_text() == "Saved. Attach it to a message to your family."
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth") and page.broken == []


def test_copying_says_what_to_do_next_or_what_else_to_try(show, scam):  # noqa: F811
    page = show(scam)
    page.evaluate(NO_MENU)
    page.evaluate("""() => { window.copied = [];
      window.ClipboardItem = class { constructor(given) { this.given = given; } };
      Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {write: async items => {
        const png = await items[0].given['image/png'];
        window.copied.push([png.type, png.size > 1000]);
        if (window.copied.length > 1) throw new Error('no');
      }}}); }""")
    page.click(".warn-button")
    copy = page.get_by_role("button", name="Copy the picture")
    copy.click()
    page.wait_for_function("() => document.querySelector('.warn-status').textContent.startsWith('Copied')")
    copy.click()
    page.wait_for_function("() => document.querySelector('.warn-status').textContent.includes('Save the picture instead')")
    assert page.evaluate("window.copied") == [["image/png", True]] * 2


@pytest.mark.parametrize("width, height", [(390, 844), (1280, 800)], ids=["phone", "computer"])
def test_each_ring_is_around_its_own_box(show, scam, width, height):  # noqa: F811
    card, code = (width // 2 - 150, 300, 300, 44), (width // 2 - 150, 400, 120, 44)
    trick = _trick()
    for mark, (left, top, wide, high) in zip(trick["marks"][1:], (card, code)):
        mark["box"] = [left / width, top / height, wide / width, high / height]
    scam["sandbox"][1]["trick"] = trick
    scam["sandbox_screenshots"][0]["screenshot"] = _coloured(width, height, {"#1030E0": card, "#10A030": code})
    drawn = _drawn(_tapped(show(scam))[0]["data"])
    for is_it in (lambda r, g, b: b > 170 and r < 80 and g < 100, lambda r, g, b: g > 120 and r < 70 and b < 100):
        left, top, right, bottom = _where(drawn, is_it)
        middle = (left + right) // 2
        # Straight up, down and left from the colour the ring comes at once.
        for step in ((middle, top - 1, 0, -1), (middle, bottom + 1, 0, 1), (left - 1, (top + bottom) // 2, -1, 0)):
            x, y, across, down = step
            assert any(_red(*drawn.getpixel((x + n * across, y + n * down))) for n in range(16)), step


SENTENCES = [
    ("This isn’t the Canada Revenue Agency’s address. The real one ends in canada.ca.", "canada.ca"),
    ("This isn’t Canada Post’s address. The real one ends in canadapost.ca or canadapost-postescanada.ca.", "canadapost.ca or canadapost-postescanada.ca"),
    ("The link said www.a-very-long-name-for-a-small-shop-in-the-middle-of-nowhere.example, but it goes here.", "www.a-very-long-name-for-a-small-shop-in-the-middle-of-nowhere.example"),
]


@pytest.mark.parametrize("width, height", [(390, 844), (1280, 800)], ids=["phone", "computer"])
@pytest.mark.parametrize("said", SENTENCES, ids=["short", "long", "very long"])
def test_all_words_stay_in_their_place(show, scam, said, width, height):  # noqa: F811
    trick = _trick(width, height if height > 900 else 900)
    trick["marks"][0].update(text=said[0], strong=said[1])
    trick["address"] = "www.netflix.com.account-verification.session-8842.customers-helpdesk.netflix-billing-update.uk-refund.example"
    scam["sandbox"][1]["trick"] = trick
    scam["sandbox_screenshots"][0]["screenshot"] = _coloured(width, height, {})
    drawn = _drawn(_tapped(show(scam))[0]["data"])

    def blank(left, top, right, bottom):
        return all(min(drawn.getpixel((x, y))) > 235 for x in range(left, right, 3) for y in range(top, bottom, 3))
    assert blank(0, 0, 50, TALL - FOOT - 2) and blank(1042, 0, WIDE, TALL - FOOT - 2)       # the margins
    assert blank(0, TALL - FOOT - 34, WIDE, TALL - FOOT - 4)                                # above the foot
    assert max(drawn.getpixel((8, TALL - 20))) < 40                                         # the foot itself


def test_a_new_check_takes_the_old_picture_away(show, scam):  # noqa: F811
    page = show(scam)
    page.locator(".warn-button").wait_for()
    page.evaluate("() => { sandboxCards.forEach(link => { link.trick = null; }); renderTrick(currentCase); }")
    assert page.locator("#warnBody *").count() == 0


def test_the_words_on_it_name_our_site_and_no_dashes():
    source = open("static/warn.js", encoding="utf-8").read()
    assert "Strange message? Check it free: catphishai.com" in source and WORDS in source
    assert not re.search("[\u2013\u2014]", source) and "fetch(" not in source and HOST not in source and BOXES and _link

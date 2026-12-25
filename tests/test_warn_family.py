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
PHONE = (780, 1688)         # a phone's page as we photograph it: two dots for each one of its screen
WORDS = "I got a message with a link to this page. If you get one too, don’t open the link."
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
    assert page.locator(f"#{button.get_attribute('aria-describedby')}").inner_text() == \
        "Nothing is sent until you choose who. First look at the page above: is your name, email or phone number on it?"
    page.wait_for_load_state("networkidle")
    asked = []
    page.on("request", lambda request: asked.append(request.url))
    [sent] = _tapped(page)
    assert (sent["files"], sent["name"], sent["type"], sent["text"], sent.get("url")) == (1, "scam-warning.jpg", "image/jpeg", WORDS, None)
    assert _drawn(sent["data"]).size == (WIDE, TALL)
    assert [url for url in asked if not url.startswith(("data:", "blob:"))] == []
    assert button.is_visible() and page.locator(".warn-row *").count() == 0 and page.broken == []
    # What stood beside the button is what went out, to the last bit.
    assert page.locator(".warn-see img").get_attribute("src") == sent["data"]


def test_the_picture_gets_larger_and_smaller_again(show, scam):  # noqa: F811
    page = show(scam)
    picture, size = page.locator(".warn-see img"), page.locator(".warn-see span")
    small = picture.bounding_box()["width"]
    assert small < 130 and size.inner_text() == "See it larger" and "likely a scam" in picture.get_attribute("alt")
    page.click(".warn-see")
    assert picture.bounding_box()["width"] > 300 and size.inner_text() == "Make it smaller"
    assert page.locator(".warn-button").is_visible() and page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.click(".warn-see")
    assert picture.bounding_box()["width"] == small


@pytest.mark.parametrize("width", [320, 393, 768, 1280])
def test_the_button_stays_on_one_line_beside_its_picture(show, scam, width):  # noqa: F811
    page = show(scam, width=width)
    page.locator(".warn-button").wait_for()
    assert page.locator(".warn-button").bounding_box()["height"] < 60
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")


@pytest.mark.parametrize("share", [False, None, "yes"])
def test_a_page_that_may_name_the_person_gets_circles_and_no_button(show, scam, share):  # noqa: F811
    scam["sandbox"][1]["trick"]["share"] = share
    page = show(scam)
    page.locator(".tk-stage").wait_for()
    page.wait_for_timeout(400)
    assert page.locator(".tk-ring").count() == 3 and page.locator("#warnBody *").count() == 0 and page.broken == []


def test_a_picture_that_is_ready_too_late_never_shows_up(show, scam):  # noqa: F811
    """The next check is on the screen by then."""
    page = show(scam)
    page.locator(".warn-button").wait_for()
    page.evaluate("""() => {
      const real = HTMLImageElement.prototype.decode;
      window.drawn = 0;
      HTMLImageElement.prototype.decode = async function () { await new Promise(go => { window.go = go; }); return real.call(this); };
      const make = HTMLCanvasElement.prototype.toBlob;
      HTMLCanvasElement.prototype.toBlob = function (...a) { window.drawn += 1; return make.apply(this, a); };
      trickCard = null;
      renderTrick(currentCase);
    }""")
    page.wait_for_function("() => window.go")
    assert page.locator("#warnBody *").count() == 0
    page.evaluate("() => { sandboxCards.forEach(link => { link.trick = null; }); renderTrick(currentCase); window.go(); }")
    page.wait_for_function("() => window.drawn > 0")
    page.wait_for_timeout(300)
    assert page.locator("#warnBody *").count() == 0 and page.broken == []


def test_it_is_only_there_with_the_circles(show, scam):  # noqa: F811
    scam["sandbox"][1]["trick"] = None
    page = show(scam)
    assert page.locator("#warnBody *").count() == 0 and page.locator("#trickPanel").is_hidden()


def test_a_picture_that_cannot_be_opened_leaves_no_button(show, scam):  # noqa: F811
    scam["sandbox_screenshots"][0]["screenshot"] = "bm90IGEgcGljdHVyZQ=="
    page = show(scam)
    page.locator("#trickPanel").wait_for(state="hidden")
    page.wait_for_timeout(300)
    assert page.locator("#warnBody *").count() == 0 and page.broken == []


def test_closing_the_menu_changes_nothing(show, scam):  # noqa: F811
    page = show(scam)
    _tapped(page, "AbortError")
    page.wait_for_timeout(200)
    assert page.locator(".warn-button").is_visible() and page.locator(".warn-row *").count() == 0
    assert page.locator(".warn-status").inner_text() == ""


def test_a_second_tap_while_the_menu_opens_changes_nothing(show, scam):  # noqa: F811
    """A phone refuses a second menu while the first is open. Much later the same answer means
    that the first menu is stuck, and then the picture itself is the way out."""
    page = show(scam)
    page.evaluate("""() => {
      window.asked = 0;
      Object.defineProperty(navigator, 'canShare', {value: () => true, configurable: true});
      Object.defineProperty(navigator, 'share', {configurable: true, value: () => {
        window.asked += 1;
        return window.asked === 1 ? new Promise(() => {}) : Promise.reject(new DOMException('open already', 'InvalidStateError'));
      }});
    }""")
    page.dblclick(".warn-button")
    page.wait_for_function("() => window.asked === 2")
    assert page.is_visible(".warn-button") and page.locator(".warn-row *").count() == 0
    page.wait_for_timeout(1600)
    page.click(".warn-button")
    page.get_by_role("button", name="Save the picture").wait_for()


def test_the_button_comes_first_for_a_keyboard_and_a_screen_reader(show, scam):  # noqa: F811
    for width in (320, 393):
        page = show(scam, width=width)
        page.locator(".warn-button").wait_for()
        order = page.evaluate("[...document.querySelectorAll('#warnBody button')].map(one => one.className.split(' ').pop())")
        assert order == ["warn-button", "warn-see"]
        button, picture = page.locator(".warn-button").bounding_box(), page.locator(".warn-see").bounding_box()
        # On a small phone it stands above the picture, or else to its right.
        assert button["y"] + button["height"] <= picture["y"] if width == 320 else button["x"] >= picture["x"] + picture["width"]


@pytest.mark.parametrize("menu", ["none", "refuses"])
def test_without_a_share_menu_the_picture_is_there_to_save(show, scam, menu, tmp_path):  # noqa: F811
    page = show(scam, width=1280, height=900)
    if menu == "none":
        page.evaluate(NO_MENU)
        page.click(".warn-button")
    else:
        _tapped(page, "NotAllowedError")
    page.get_by_role("button", name="Save the picture").wait_for()
    copy = page.get_by_role("button", name="Copy the picture").count()
    assert page.locator(".warn-status").inner_text() == f"Sharing isn’t possible here. {'Copy or save' if copy else 'Save'} the picture instead."
    assert page.evaluate("async () => { const i = document.querySelector('.warn-see img'); await i.decode(); return [i.naturalWidth, i.naturalHeight]; }") == [WIDE, TALL]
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


@pytest.mark.parametrize("width, height", [(390, 844), PHONE, (1280, 800)], ids=["small photo", "phone", "computer"])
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


@pytest.mark.parametrize("width, height, boxes", [
    (390, 1500, {"#1030E0": (24, 300, 330, 44), "#10A030": (24, 1420, 330, 44)}),
    (390, 1500, {"#1030E0": (24, 20, 330, 44), "#10A030": (24, 900, 330, 44)}),
    (780, 3000, {"#1030E0": (48, 600, 660, 88), "#10A030": (48, 2840, 660, 88)}),
    (1366, 1400, {"#1030E0": (473, 220, 420, 46), "#10A030": (473, 860, 420, 46)}),
    (1366, 1400, {"#1030E0": (40, 30, 420, 46), "#10A030": (900, 1330, 420, 46)}),
    (1280, 800, {"#1030E0": (40, 700, 420, 46), "#10A030": (820, 720, 420, 46)}),
], ids=["phone", "phone, first at the top", "phone, two dots for one", "computer", "computer, in two corners", "computer, side by side"])
def test_boxes_far_apart_are_all_on_the_picture(show, scam, width, height, boxes):  # noqa: F811
    """A sentence about a circle nobody can see would only confuse."""
    trick = _trick()
    for mark, (left, top, wide, high) in zip(trick["marks"][1:], boxes.values()):
        mark["box"] = [left / width, top / height, wide / width, high / height]
    scam["sandbox"][1]["trick"] = trick
    scam["sandbox_screenshots"][0]["screenshot"] = _coloured(width, height, boxes)
    page = show(scam)
    page.locator(".warn-button").wait_for()
    # Drawn once more, to see where the page goes and which part of the picture it has.
    placed, view = page.evaluate("""async () => {
      const pen = CanvasRenderingContext2D.prototype, seen = {};
      for (const name of ['drawImage', 'rect']) {
        const real = pen[name];
        pen[name] = function (...given) { seen[name] = given.slice(-4); return real.apply(this, given); };
      }
      trickCard = null;
      renderTrick(currentCase);
      while (!document.querySelector('.warn-button')) await new Promise(go => setTimeout(go, 50));
      return [seen.drawImage, seen.rect];
    }""")
    drawn = _drawn(_tapped(page)[0]["data"])
    for left, top, wide, high in boxes.values():
        x, y = placed[0] + left / width * placed[2], placed[1] + top / height * placed[3]
        w, h = wide / width * placed[2], high / height * placed[3]
        assert x > view[0] + 4 and x + w < view[0] + view[2] - 4 and y > view[1] + 4 and y + h < view[1] + view[3] - 4
        for at in ((x + w / 2, y), (x + w / 2, y + h), (x, y + h / 2)):
            assert _red(*drawn.getpixel((round(at[0]), round(at[1])))), at


@pytest.mark.parametrize("width, height", [PHONE, (1170, 2532)])
def test_a_phones_page_keeps_its_whole_width(show, scam, width, height):  # noqa: F811
    """One narrow box would otherwise pull it so near that its words are cut on both sides."""
    trick = {**_trick(), "marks": [{"on": "cvv", "text": "This box asks for the code on the back of your card.", "box": [0.06, 0.3, 0.2, 0.03]}]}
    scam["sandbox"][1]["trick"] = trick
    edges = {"#1030E0": (0, 0, width // 20, height), "#10A030": (width - width // 20, 0, width // 20, height)}
    scam["sandbox_screenshots"][0]["screenshot"] = _coloured(width, height, edges)
    page = show(scam)
    drawn = _drawn(_tapped(page)[0]["data"])
    blue, green = _where(drawn, lambda r, g, b: b > 170 and r < 80 and g < 100), _where(drawn, lambda r, g, b: g > 120 and r < 70 and b < 100)
    assert blue[0] < 64 and 480 < green[2] < 504        # both edges of the page, with the sentences to their right
    assert "tk-phone" in page.locator("#trickBody").get_attribute("class")
    view, picture = page.locator(".tk-view").bounding_box(), page.locator(".tk-pic img").bounding_box()
    assert picture["width"] == pytest.approx(view["width"], abs=1)


def test_a_very_long_address_is_cut_once_and_keeps_its_end(show, scam):  # noqa: F811
    long = "a" * 80 + "-customer-service-and-billing-of-the-company.example"
    scam["sandbox"][1]["trick"].update(address="www." + long, site=long)
    page = show(scam)
    page.locator(".warn-button").wait_for()
    drawn = page.evaluate("""async () => {
      const words = [], real = CanvasRenderingContext2D.prototype.fillText;
      CanvasRenderingContext2D.prototype.fillText = function (said, ...at) { words.push(said); return real.call(this, said, ...at); };
      trickCard = null;
      renderTrick(currentCase);
      while (!document.querySelector('.warn-button')) await new Promise(go => setTimeout(go, 50));
      return words;
    }""")
    cut = [words for words in drawn if "…" in words]
    assert len(cut) == 1 and cut[0].count("…") == 1 and cut[0].endswith("billing-of-the-company.example")


SENTENCES = [
    ("This isn’t the Canada Revenue Agency’s address. The real one ends in canada.ca.", "canada.ca"),
    ("This isn’t Canada Post’s address. The real one ends in canadapost.ca or canadapost-postescanada.ca.", "canadapost.ca or canadapost-postescanada.ca"),
    ("The link said www.a-very-long-name-for-a-small-shop-in-the-middle-of-nowhere.example, but it goes here.", "www.a-very-long-name-for-a-small-shop-in-the-middle-of-nowhere.example"),
]


@pytest.mark.parametrize("width, height", [PHONE, (1170, 2532), (1280, 800)], ids=["phone", "phone, three dots for one", "computer"])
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


def test_its_styles_touch_nothing_else_on_the_page():
    """Everybody's page loads them, and other parts of it have names like "warn" too."""
    styles = re.sub(r"/\*.*?\*/", "", open("static/trick.css", encoding="utf-8").read(), flags=re.S)
    rules = re.findall(r"([^{}]+)\{", re.sub(r"@keyframes[^{]+\{(?:[^{}]+\{[^{}]*\}\s*)+\}", "", styles))
    names = [one.strip() for rule in rules if not rule.strip().startswith("@") for one in rule.split(",")]
    ours = re.compile(r"(?:\.trick|\.tk-|\.warncard|\.warn-|#warnBody)")
    assert len(names) > 60 and [name for name in names if not ours.match(name)] == []
    page = open("static/scan.html", encoding="utf-8").read()
    assert not re.search(r'class="[^"]*\b(?:warncard|warn-(?:see|side|button|row|note|status))\b', page)


def test_the_words_on_it_name_our_site_and_no_dashes():
    source = open("static/warn.js", encoding="utf-8").read()
    assert "Strange message? Check it free: catphishai.com" in source and WORDS in source
    assert not re.search("[\u2013\u2014]", source) and "fetch(" not in source and HOST not in source and BOXES and _link

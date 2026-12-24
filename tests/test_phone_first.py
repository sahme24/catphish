"""On a phone the home page starts a check itself: pick a screenshot or paste,
and the answer comes. Nobody has to add or download anything first."""

import re
from pathlib import Path

import pytest

from test_scan_page_browser import PHONE, SHOT, TEXT, result, scan_page, site  # noqa: F401  (three of them are fixtures)

STATIC = Path(__file__).resolve().parents[1] / "static"
IPHONE = ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 "
          "(KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1")
CLIPBOARD = ["clipboard-read", "clipboard-write"]


@pytest.fixture
def home(scan_page, site):  # noqa: F811
    def go(*plan, agent=IPHONE, permissions=CLIPBOARD, height=740):
        page = scan_page(*plan, user_agent=agent, viewport={"width": 375, "height": height}, has_touch=True,
                         permissions=permissions)
        page.goto(site[1] + "/", wait_until="networkidle")
        return page
    return go


def _copy(page, **kinds):
    page.evaluate("""kinds => navigator.clipboard.write([new ClipboardItem(Object.fromEntries(
      Object.entries(kinds).map(([kind, words]) => ["text/" + kind, new Blob([words], {type: "text/" + kind})])))])""", kinds)


def _sent(page):
    return [message["raw"] for message in page.evaluate("sent")]


@pytest.mark.parametrize("agent", [IPHONE, PHONE], ids=["iPhone", "Android"])
def test_a_copied_message_is_checked_with_one_tap(home, agent):
    page = home("done", agent=agent)
    _copy(page, plain=TEXT)
    page.tap("#askPaste")
    page.locator("#results").wait_for()
    assert _sent(page) == [TEXT]
    assert page.url.endswith("/scan")
    page.reload(wait_until="networkidle")
    page.wait_for_timeout(200)
    assert _sent(page) == [] and page.locator("#quickPaste").is_visible()


def test_a_screenshot_is_checked_as_soon_as_it_is_picked(home, result):  # noqa: F811
    page, seen = home("done"), []

    def answer(route):
        seen.append(route.request.post_data_buffer)
        route.fulfill(json=result)
    page.route("**/api/scan/image", answer)
    with page.expect_file_chooser() as chooser:
        page.tap("#askShot")
    chooser.value.set_files(SHOT)
    page.locator("#results").wait_for()
    assert len(seen) == 1 and SHOT["buffer"] in seen[0] and b"image/png" in seen[0]


def test_a_copied_email_keeps_the_address_behind_its_button(home):
    page = home("done")
    _copy(page, plain="Your mailbox is full. Keep my mail", html='Your mailbox is full. <a href="https://mail.example/keep">Keep my mail</a>')
    page.tap("#askPaste")
    page.locator("#results").wait_for()
    [raw] = _sent(page)
    assert raw.startswith("Content-Type: text/html") and "https://mail.example/keep" in raw


def test_nothing_copied_yet_is_said_right_there(home):
    page = home("done")
    page.evaluate("navigator.clipboard.writeText('')")
    page.tap("#askPaste")
    page.get_by_text("There’s nothing copied yet.").wait_for()
    assert page.url.endswith("/")


def test_a_phone_that_does_not_let_us_paste_gets_a_box_to_paste_in(home):
    page = home("done", permissions=[])
    page.tap("#askPaste")
    page.get_by_text("Your phone didn’t let us paste.").wait_for()
    assert page.locator("#rawInput").is_visible() and _sent(page) == []


@pytest.mark.parametrize("copied, words", [
    ("correct7horse", "This is one word or code"), ("My card is 4111 1111 1111 1111, thanks", "card number in it")])
def test_a_password_or_card_number_waits_for_a_second_tap(home, copied, words):
    page = home("done")
    _copy(page, plain=copied)
    page.tap("#askPaste")
    page.get_by_text(words).wait_for()
    page.wait_for_timeout(200)
    assert _sent(page) == [] and page.locator("#rawInput").input_value() == copied


LEAVE = """async ([text, age]) => {
  const store = await caches.open("asked-message");
  await store.put("/asked/message", new Response(JSON.stringify({copied: {text, html: ""}, at: Date.now() - age})));
}"""


@pytest.mark.parametrize("path, age", [("/scan", 0), ("/scan?asked=1", 61_000), ("/scan?asked=1", None)],
                         ids=["another way in", "too old", "nothing there"])
def test_only_a_fresh_tap_starts_a_check(home, site, path, age):  # noqa: F811
    page = home("done")
    if age is not None:
        page.evaluate(LEAVE, [TEXT, age])
    page.goto(site[1] + path, wait_until="networkidle")
    page.wait_for_timeout(300)
    assert _sent(page) == [] and page.locator("#quickPaste").is_visible()
    assert page.evaluate("caches.has('asked-message')") is False
    assert page.url.endswith("/scan")


def test_a_browser_that_keeps_nothing_still_gets_to_the_buttons(home):
    page = home("done")
    page.add_init_script("Object.defineProperty(window, 'caches', {get() { throw new DOMException('no', 'SecurityError'); }})")
    page.reload(wait_until="networkidle")
    _copy(page, plain=TEXT)
    page.tap("#askPaste")
    page.locator("#quickPaste").wait_for()
    assert page.url.endswith("/scan") and _sent(page) == []


@pytest.mark.parametrize("agent", [IPHONE, PHONE], ids=["iPhone", "Android"])
def test_both_buttons_are_on_the_first_screen_of_a_small_phone(home, agent):
    page = home("done", agent=agent, height=667)
    for name in ("#askShot", "#askPaste"):
        box = page.locator(name).bounding_box()
        assert box["y"] + box["height"] <= 667 and box["height"] >= 56, (name, box)
    assert not page.locator("#webScan").is_visible()
    note = page.locator("#heroNote")
    assert "AI provider" in note.inner_text()
    assert [link.get_attribute("href") for link in note.locator("a").all()] == ["/terms", "/privacy"]


@pytest.mark.parametrize("width, height", [(320, 568), (393, 659), (768, 1024)])
def test_the_small_print_can_be_read(home, width, height):
    """The drawing with its lit windows starts below it, and on an ordinary
    iPhone it is all on the first screen."""
    page = home("done")
    page.set_viewport_size({"width": width, "height": height})
    page.wait_for_timeout(100)
    note, art = page.locator("#heroNote").bounding_box(), page.locator(".hero-art").bounding_box()
    end = note["y"] + note["height"]
    assert end <= art["y"], (end, art)
    assert end <= height or width == 320, end


def test_the_buttons_do_not_move_when_the_letters_arrive():
    page, style = ((STATIC / name).read_text(encoding="utf-8") for name in ("index.html", "theme.css"))
    fonts = re.findall(r"url\('(/static/fonts/(?:figtree|gabarito)\.woff2)'\)", style)
    assert len(fonts) == 2
    for font in fonts:
        assert f'<link rel="preload" href="{font}" as="font" type="font/woff2" crossorigin>' in page, font


def test_a_computer_keeps_its_own_buttons(site):  # noqa: F811
    browser, base = site
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    page.goto(base + "/", wait_until="networkidle")
    assert not page.locator("#askShot").is_visible() and not page.locator("#askPaste").is_visible()
    assert page.locator("#webScan").is_visible()
    page.close()


@pytest.mark.parametrize("name", ["index", "iphone", "architecture"])
def test_no_page_sends_people_to_a_download_first(name):
    page = (STATIC / f"{name}.html").read_text(encoding="utf-8")
    assert not re.search(r"quick check|apple shortcut|iphone shortcut|\.shortcut\b", page, re.I)

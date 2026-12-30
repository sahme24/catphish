"""On a phone the home page starts a check itself: pick a screenshot or paste,
and the answer comes. Nobody has to add or download anything first."""
# ruff: noqa: F811  (the fixtures imported below are taken as test arguments)

import re
from pathlib import Path
from urllib.parse import quote

import pytest

from test_scan_page_browser import PHONE, SHOT, TEXT, result, scan_page, site  # noqa: F401  (three of them are fixtures)
from test_trick_page import scam  # noqa: F401  (a fixture: an answer with a circled page)
from threadline import db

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


def _pick(page):
    with page.expect_file_chooser() as chooser:
        page.tap("#askShot")
    chooser.value.set_files(SHOT)


def _kept(page):
    """How many messages wait in this browser. It has no store at all until the first one."""
    return page.evaluate("""() => new Promise((done, fail) => {
      const opening = indexedDB.open("asked-message", 1); let none = false;
      opening.onupgradeneeded = () => { none = true; opening.transaction.abort(); };
      opening.onerror = e => { e.preventDefault(); none ? done(0) : fail(opening.error); };
      opening.onsuccess = () => {
        const count = opening.result.transaction("messages").objectStore("messages").count();
        count.onsuccess = () => { opening.result.close(); done(count.result); }; }; })""")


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
    _pick(page)
    page.locator("#results").wait_for()
    assert len(seen) == 1 and SHOT["buffer"] in seen[0] and b"image/png" in seen[0]


def test_a_copied_email_keeps_the_address_behind_its_button(home):
    page = home("done")
    _copy(page, plain="Your mailbox is full. Keep my mail", html='Your mailbox is full. <a href="https://mail.example/keep">Keep my mail</a>')
    page.tap("#askPaste")
    page.locator("#results").wait_for()
    [raw] = _sent(page)
    assert raw.startswith("Content-Type: text/html") and "https://mail.example/keep" in raw


def test_a_signed_in_person_is_checked_with_their_own_key(home, site):  # noqa: F811
    """The check waits until the page knows who is asking."""
    page, key = home("done"), "sk-ant-" + "k" * 30
    user = db.upsert_google_user("one-tap@example.com", "Tester", "one-tap")
    page.context.add_cookies([{"name": "__session", "value": db.create_session(user["id"]), "url": site[1]}])
    page.evaluate("([slot, key]) => localStorage.setItem(slot, key)", [f"catphish-anthropic-key:{user['id']}", key])
    page.add_init_script("""const ask = window.fetch; window.fetch = async (...what) => {
      if (what[0] === "/api/me") await new Promise(done => setTimeout(done, 500));
      return ask(...what); }""")
    _copy(page, plain=TEXT)
    page.tap("#askPaste")
    page.locator("#results").wait_for()
    assert [(m["raw"], m.get("anthropic_key")) for m in page.evaluate("sent")] == [(TEXT, key)]


def test_nothing_copied_yet_is_said_right_there(home):
    page = home("done")
    # A screen reader only reads new words out in a box that was already there.
    assert page.locator("#askNote").evaluate("e => getComputedStyle(e).display") != "none"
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


LEAVE = """([text, age]) => {
  const now = Date.now;
  Date.now = () => now() - age;
  return CatPhish.asked.leave({text, html: ""}, null).finally(() => { Date.now = now; });
}"""


@pytest.mark.parametrize("path, age", [
    ("/scan", 0), ("/scan?asked=1", 61_000), ("/scan?asked=1", -86_400_000), ("/scan?asked=1", None)],
    ids=["another way in", "too old", "clock set back", "nothing there"])
def test_only_a_fresh_tap_starts_a_check(home, site, path, age):  # noqa: F811
    page = home("done")
    if age is not None:
        page.evaluate(LEAVE, [TEXT, age])
    page.goto(site[1] + path, wait_until="networkidle")
    page.wait_for_timeout(300)
    assert _sent(page) == [] and page.locator("#quickPaste").is_visible()
    assert not _kept(page) and page.url.endswith("/scan")
    assert ("didn’t come along" in page.locator("#quickNote").inner_text()) == ("asked" in path)


@pytest.mark.parametrize("how", ["offline", "server down"])
@pytest.mark.parametrize("what", ["words", "picture"])
def test_a_lost_connection_keeps_nothing_and_says_so(home, site, how, what):  # noqa: F811
    page = home("done")
    _copy(page, plain=TEXT)
    if how == "offline":
        page.context.set_offline(True)
    else:
        page.route(site[1] + "/scan", lambda route: route.fulfill(status=502, body="Bad gateway"))
    _pick(page) if what == "picture" else page.tap("#askPaste")
    page.get_by_text("We can’t reach CatPhish right now.").wait_for()
    assert page.url == site[1] + "/" and not _kept(page)
    page.context.set_offline(False)
    page.unroute(site[1] + "/scan")
    page.tap("#askPaste")
    page.locator("#results").wait_for()
    assert _sent(page) == [TEXT]


@pytest.mark.parametrize("path", ["/", "/privacy", "back"])
def test_a_copy_that_never_arrived_is_thrown_away_by_the_next_page(home, site, path):  # noqa: F811
    """The connection can still be lost between the look and the leap."""
    page = home("done")
    page.evaluate(LEAVE, [TEXT, 0])
    assert _kept(page)
    if path == "back":    # the page the browser had put aside
        page.evaluate("dispatchEvent(new PageTransitionEvent('pageshow', {persisted: true}))")
    else:
        page.goto(site[1] + path, wait_until="networkidle")
    page.wait_for_timeout(200)
    assert not _kept(page)


def test_a_scan_page_that_never_opens_is_given_up_on(home, site):  # noqa: F811
    page, asked = home("done"), []
    page.add_init_script("""const wait = window.setTimeout;
      window.setTimeout = (run, ms, ...more) => wait(run, ms === 30000 ? 700 : ms, ...more);""")
    page.reload(wait_until="networkidle")
    _copy(page, plain=TEXT)
    page.route(site[1] + "/scan?asked=1", asked.append)    # it answers the look, then hangs
    page.evaluate("document.getElementById('askPaste').click()")
    page.wait_for_timeout(1500)
    [held] = asked
    held.fulfill(status=204)    # no page to go to, so this one stays
    assert page.locator("#askNote").inner_text().startswith("We can’t reach CatPhish right now.")
    assert page.url == site[1] + "/" and not _kept(page)


@pytest.mark.parametrize("button", ["#askPaste", "#askShot"])
def test_a_tap_while_the_page_still_loads_gets_an_answer(home, site, button):  # noqa: F811
    page, held = home("done"), []
    _copy(page, plain=TEXT)
    page.route("**/static/shared.js*", held.append)
    page.goto(site[1] + "/", wait_until="commit")
    page.locator("#askPaste").wait_for()
    page.tap(button, no_wait_after=True)
    assert page.locator("#askNote").inner_text() == "One moment, the page is still loading."
    page.unroute("**/static/shared.js*")
    held[0].continue_()
    page.get_by_text("Ready. Tap the button once more.").wait_for()
    page.tap("#askPaste")
    page.locator("#results").wait_for()
    assert _sent(page) == [TEXT]


def test_a_page_that_did_not_load_completely_says_so(home, site):  # noqa: F811
    page, held = home("done"), []
    page.route("**/static/shared.js*", held.append)
    page.goto(site[1] + "/", wait_until="commit")
    page.locator("#askPaste").wait_for()
    page.tap("#askPaste", no_wait_after=True)
    held[0].abort()
    page.get_by_text("This page didn’t load completely. Please open it again.").wait_for()
    page.evaluate("document.getElementById('askNote').textContent = ''")
    page.tap("#askShot")
    assert page.locator("#askNote").inner_text().startswith("This page didn’t load completely.")


def test_a_computer_is_not_sent_to_a_button_it_does_not_have(site):  # noqa: F811
    browser, base = site
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    page.goto(base + "/scan?asked=1", wait_until="networkidle")
    page.wait_for_timeout(200)
    assert page.locator("#quickNote").inner_text() == "" and page.url == base + "/scan"
    page.close()


@pytest.mark.parametrize("path, note", [("/", "#askNote"), ("/scan", "#quickNote")])
def test_what_a_button_says_can_be_heard(home, site, path, note):  # noqa: F811
    """An empty status box is on the page from the start and takes no room, so a
    screen reader already listens to it when words appear."""
    page = home()
    page.goto(site[1] + path, wait_until="networkidle")
    box = page.locator(note)
    assert box.get_attribute("role") == "status"
    assert box.evaluate("e => [getComputedStyle(e).display === 'none', e.offsetHeight]") == [False, 0]


@pytest.mark.parametrize("what", ["words", "picture"])
@pytest.mark.parametrize("how", ["refuses", "never answers"])
def test_a_browser_that_keeps_nothing_says_so_beside_the_same_buttons(home, what, how):
    page = home("done")
    page.add_init_script("Object.defineProperty(window, 'indexedDB', {get() { %s }})" % (
        "throw new DOMException('no', 'SecurityError');" if how == "refuses" else "return {open: () => ({})};"))
    page.reload(wait_until="networkidle")
    _copy(page, plain=TEXT)
    _pick(page) if what == "picture" else page.tap("#askPaste")
    page.get_by_text("Your message didn’t come along.").wait_for()
    assert page.url.endswith("/scan") and _sent(page) == []
    page.tap("#quickPaste")
    page.locator("#results").wait_for()
    assert _sent(page) == [TEXT]


def test_no_room_for_a_picture_leaves_nothing_behind(home):
    page = home("done")
    page.evaluate("""() => { const put = IDBObjectStore.prototype.put; IDBObjectStore.prototype.put = function (...what) {
      const asked = put.apply(this, what); this.transaction.abort(); return asked; }}""")
    _pick(page)
    page.get_by_text("Your message didn’t come along.").wait_for()
    assert not _kept(page)


def test_a_browser_without_a_message_gets_no_store(home):
    page = home("done")
    page.goto(page.url + "scan", wait_until="networkidle")
    page.wait_for_timeout(200)
    assert page.evaluate("indexedDB.databases()") == []


SMALL_PRINT = ["We don’t save your message.", "An AI company and link-checking services may see parts of it.",
               "We may open its links, which can alert the sender.", "By checking you agree to the terms."]
PHONES = [(320, 460), (360, 560), (375, 548), (390, 664), (393, 659), (412, 839), (667, 331)]


@pytest.mark.parametrize("path, note, buttons", [
    ("/", "#askTerms", ["#askShot", "#askPaste"]), ("/scan", "#quickTerms", ["#quickPaste", "#quickShot"]),
    ("/scan typing", "#quickTerms", ["#analyze"])])
def test_what_happens_to_a_message_is_read_before_any_button(home, site, path, note, buttons):  # noqa: F811
    """The server counts on it for people without an account, so words under the
    buttons are not enough: on a small screen they could go unseen."""
    page = home("done")
    page.goto(site[1] + path.split()[0], wait_until="networkidle")
    if "typing" in path:
        page.tap("#quickType")
    words = page.locator(note)
    assert all(line in words.inner_text() for line in SMALL_PRINT)
    assert [link.get_attribute("href") for link in words.locator("a").all()] == ["/terms", "/privacy"]
    for width, height in PHONES:
        page.set_viewport_size({"width": width, "height": height})
        page.wait_for_timeout(60)
        page.evaluate("scrollTo(0, 0)")
        box = words.bounding_box()
        tops = [page.locator(name).bounding_box() for name in buttons]
        assert box["y"] + box["height"] <= min(top["y"] for top in tops), (width, height)
        if path == "/" and height > 540:    # a whole phone: all of it on the first screen
            assert max(top["y"] + top["height"] for top in tops) <= height, (width, height)
            assert min(top["height"] for top in tops) >= 56


@pytest.mark.parametrize("agent", [IPHONE, PHONE], ids=["iPhone", "Android"])
def test_the_front_page_of_a_phone(home, agent):
    page = home("done", agent=agent)
    assert not page.locator("#webScan").is_visible()
    assert page.locator("#heroNote").inner_text().strip() == "" and "account" not in page.locator(".hero").inner_text().lower()
    for width, height in [*PHONES, (768, 1024)]:    # the drawing lies behind the words and adds no height
        page.set_viewport_size({"width": width, "height": height})
        page.wait_for_timeout(60)
        note, cat = page.locator("#heroNote").bounding_box(), page.locator('.hero-art rect[y="480"]').first.bounding_box()
        hero, shot = page.locator(".hero").bounding_box(), page.locator("#askShot").bounding_box()
        assert 56 <= hero["y"] + hero["height"] - (note["y"] + note["height"]) <= 64, (width, height)  # room for the page's soft edge, no more
        assert cat["y"] < note["y"] + note["height"], (width, height)
        if width <= 600:    # on wider screens the drawing grows and its window reaches up behind the first button
            assert cat["y"] >= shot["y"] + shot["height"], (width, height)


def test_without_scripts_no_button_is_dead(site):  # noqa: F811
    browser, base = site
    context = browser.new_context(user_agent=IPHONE, viewport={"width": 375, "height": 667}, java_script_enabled=False)
    page = context.new_page()
    page.goto(base + "/")
    assert not page.locator("#askShot").is_visible() and not page.locator("#askPaste").is_visible()
    assert page.locator("#webScan").is_visible()
    context.close()


def test_a_computer_has_no_gap_where_the_phone_buttons_are(site):  # noqa: F811
    browser, base = site
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    page.goto(base + "/")
    for part in ("#askTerms", "#askShot", "#askPaste", "#askNote"):
        assert page.locator(part).evaluate("e => e.getClientRects().length") == 0, part
    assert page.locator("#heroCtas").bounding_box()["height"] < 70   # one row of buttons
    page.close()


def test_every_page_asks_for_the_same_version_of_the_shared_files():
    """Browsers once kept these for days. The number changes on every page when
    one of the files does, so a page never runs with an older one."""
    asked = {}
    for page in [*STATIC.rglob("*.html"), STATIC / "shared.js"]:
        for name, version in re.findall(r"/static/(theme\.css|shared\.js|favicon\.svg)\?v=(\d+)", page.read_text(encoding="utf-8")):
            asked.setdefault(version, set()).add(f"{page.name}: {name}")
    assert len(asked) == 1, asked


def test_the_buttons_do_not_move_when_the_letters_arrive():
    page, style = ((STATIC / name).read_text(encoding="utf-8") for name in ("index.html", "theme.css"))
    fonts = re.findall(r"url\('(/static/fonts/(?:figtree|gabarito)-latin\.woff2)'\)", style)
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


# Scam texts and ordinary ones that open with lines an email has too.
LIKE_AN_EMAIL = "From: Canada Post\nDate: Monday\nYour parcel is held. Pay $1.99 today: https://parcel.example/pay"
PHONE_TEXTS = [TEXT, LIKE_AN_EMAIL, "Received: 1 parcel\nLink: https://parcel.example/pay",
               "From: Mom\nCall me when you land, love you",
               "Your parcel from: Canada Post is held. Subject: a $1.99 fee. Pay at https://parcel.example/pay"]
SENDER = "+15550199988"


@pytest.mark.parametrize("words", PHONE_TEXTS)
def test_a_copied_message_is_checked_as_a_text(home, words):
    page = home("done")
    _copy(page, plain=words)
    page.tap("#askPaste")
    page.locator("#results").wait_for()
    assert [(m["raw"], m["kind"]) for m in page.evaluate("sent")] == [(words, "sms")]


@pytest.mark.parametrize("agent", [IPHONE, PHONE], ids=["iPhone", "Android"])
def test_a_typed_message_is_checked_as_a_text_with_its_sender(home, site, agent):  # noqa: F811
    page = home("done", agent=agent)
    page.goto(site[1] + "/scan", wait_until="networkidle")
    page.tap("#quickType")
    page.fill("#rawInput", LIKE_AN_EMAIL)
    page.fill("#smsSender", SENDER)
    page.tap("#analyze")
    page.locator("#results").wait_for()
    assert [(m["raw"], m["kind"], m["sender"]) for m in page.evaluate("sent")] == [(LIKE_AN_EMAIL, "sms", SENDER)]


# The smallest GIF there is.
GIF = "R0lGODlhAQABAIAAAP///wAAACH5BAEAAAAALAAAAAABAAEAAAICRAEAOw=="


def test_a_copied_gif_is_checked_like_any_picture(home, result):  # noqa: F811
    page, seen = home("done"), []

    def answer(route):
        seen.append(route.request.post_data_buffer)
        route.fulfill(json=result)
    page.route("**/api/scan/image", answer)
    page.evaluate("""data => { navigator.clipboard.read = async () => [{types: ["image/gif"],
      getType: async type => new Blob([Uint8Array.from(atob(data), c => c.charCodeAt(0))], {type})}]; }""", GIF)
    page.tap("#askPaste")
    page.locator("#results").wait_for()
    assert len(seen) == 1 and b"image/gif" in seen[0] and b"GIF89a" in seen[0]


# Puts a message in this browser the way static/sw.js does for a share from Android.
SHARE = """async ([text, big]) => {
  const inbox = await caches.open("shared-message");
  let name = "";
  if (big) {   // a phone photo: noise, so it stays over 5 MB as a PNG
    const canvas = document.createElement("canvas");
    canvas.width = canvas.height = 1600;
    const pen = canvas.getContext("2d"), noise = pen.createImageData(1600, 1600);
    for (let i = 0; i < noise.data.length; i++) noise.data[i] = i % 4 === 3 ? 255 : Math.random() * 256 | 0;
    pen.putImageData(noise, 0, 0);
    const photo = await new Promise(done => canvas.toBlob(done, "image/png"));
    await inbox.put("/shared/screenshot", new Response(photo, {headers: {"Content-Type": "image/png"}}));
    name = "photo.png";
  }
  await inbox.put("/shared/message", new Response(JSON.stringify({text, file: name, at: Date.now()})));
  return big ? (await (await inbox.match("/shared/screenshot")).blob()).size : 0;
}"""


def test_a_big_shared_photo_is_made_smaller_like_a_picked_one(home, site, result):  # noqa: F811
    page, seen = home("done", agent=PHONE), []

    def answer(route):
        seen.append(len(route.request.post_data_buffer))
        route.fulfill(json=result)
    assert page.evaluate(SHARE, ["", True]) > 5 * 1024 * 1024
    page.route("**/api/scan/image", answer)
    page.goto(site[1] + "/scan?shared=1", wait_until="networkidle")
    page.get_by_text("This is the screenshot you shared.").wait_for()
    page.tap("#analyze")
    page.locator("#results").wait_for()
    assert len(seen) == 1 and seen[0] < 5 * 1024 * 1024


@pytest.mark.parametrize("big", [False, True], ids=["text", "photo"])
def test_a_shared_message_can_be_put_away_with_back(home, site, big):  # noqa: F811
    page = home("done", agent=PHONE)
    page.evaluate(SHARE, [TEXT, big])
    page.goto(site[1] + "/scan?shared=1", wait_until="networkidle")
    page.locator("#sharedNotice").wait_for()
    page.tap("#quickBack")
    page.locator("#quickPaste").wait_for()
    assert not page.locator("#sharedNotice").is_visible() and not page.locator("#rawInput").is_visible()
    assert page.evaluate("document.getElementById('smsShot').files.length") == 0


def _on_the_buttons(page):
    page.locator("#quickPaste").wait_for()
    return (page.url.endswith("/scan") and not page.locator("#rawInput").is_visible()
            and not page.locator("#results").is_visible() and not page.locator("#progressPanel").is_visible())


@pytest.mark.parametrize("agent", [IPHONE, PHONE], ids=["iPhone", "Android"])
def test_back_from_the_typing_form_stays_in_the_scanner(home, site, agent):  # noqa: F811
    page = home("done", agent=agent)
    page.goto(site[1] + "/scan", wait_until="networkidle")
    page.tap("#quickType")
    page.fill("#rawInput", TEXT)
    page.go_back()
    assert _on_the_buttons(page)
    page.go_forward()
    page.locator("#rawInput").wait_for()
    assert page.locator("#rawInput").input_value() == TEXT
    page.go_back()
    page.go_back()
    page.wait_for_url(site[1] + "/")


@pytest.mark.parametrize("agent", [IPHONE, PHONE], ids=["iPhone", "Android"])
def test_back_from_an_answer_goes_to_the_buttons_and_forward_brings_it_back(home, site, agent):  # noqa: F811
    page = home("done", agent=agent)
    _copy(page, plain=TEXT)
    page.tap("#askPaste")
    page.locator("#results").wait_for()
    page.go_back()
    assert _on_the_buttons(page)
    page.go_forward()
    page.locator("#results").wait_for()
    assert page.locator("#verdict").is_visible() and len(_sent(page)) == 1
    page.go_back()
    page.go_back()
    page.wait_for_url(site[1] + "/")


def test_back_during_a_check_stops_it(home, site):  # noqa: F811
    page = home("line", agent=PHONE)
    _copy(page, plain=TEXT)
    page.tap("#askPaste")
    page.locator("#progressPanel").wait_for()
    page.go_back()
    assert _on_the_buttons(page)
    page.evaluate("window.turn && turn()")
    page.wait_for_timeout(300)
    assert not page.locator("#results").is_visible() and not page.locator("#progressPanel").is_visible()
    page.tap("#quickType")
    assert page.locator("#analyze").inner_text() == "Check it" and page.locator("#analyze").is_enabled()


def test_the_pages_own_back_then_the_phones_back_leaves_the_scanner(home, site):  # noqa: F811
    page = home("done", agent=PHONE)
    page.goto(site[1] + "/scan", wait_until="networkidle")
    page.tap("#quickType")
    page.tap("#quickBack")
    page.locator("#quickPaste").wait_for()
    page.go_back()
    page.wait_for_url(site[1] + "/")


def test_scan_another_then_the_phones_back_leaves_the_scanner(home, site):  # noqa: F811
    page = home("done", agent=PHONE)
    _copy(page, plain=TEXT)
    page.tap("#askPaste")
    page.locator("#results").wait_for()
    page.locator("#scanAnother").tap()
    page.locator("#quickPaste").wait_for()
    page.go_back()
    page.wait_for_url(site[1] + "/")


def test_a_computer_keeps_back_as_it_was(scan_page):  # noqa: F811
    page = scan_page("done")
    before = page.evaluate("history.length")
    page.fill("#rawInput", TEXT)
    page.click("#analyze")
    page.locator("#results").wait_for()
    assert page.evaluate("[history.length, history.state]") == [before, None]


def _scanner(home, site, *plan, agent=PHONE):  # noqa: F811
    """The scan page, with the home page behind it for Back to leave to."""
    page = home(*plan, agent=agent)
    page.goto(site[1] + "/scan", wait_until="networkidle")
    return page


def _pasted(page, words=TEXT):
    _copy(page, plain=words)
    page.tap("#quickPaste")
    page.locator("#results").wait_for()


def _typed(page, words=TEXT, sender=SENDER):
    page.tap("#quickType")
    page.fill("#rawInput", words)
    page.fill("#smsSender", sender)


def _form(page):
    page.locator("#rawInput").wait_for()
    return page.locator("#rawInput").input_value(), page.locator("#smsSender").input_value()


def _only_the_step(page):
    """Nothing of a message is ever written into the browser's history."""
    assert page.evaluate("JSON.stringify(history.state)") in ("null", '{"scanAway":true}')


def _leaves(page, site):  # noqa: F811
    """One press of Back goes to the page before the scanner."""
    page.go_back()
    page.wait_for_url(site[1] + "/")


@pytest.fixture
def offered(scam):  # noqa: F811
    """An answer with a circled fake page, a link we skipped, and what the server signed."""
    scam["open_links"] = {"ticket": "offer-1", "more": [],
                          "links": [{"domain": "claim.example", "defanged": "hxxps://claim[.]example/x", "opened": False}]}
    scam["case_ticket"] = {"signed": "case-1"}
    scam["case_id"] = "the-first-one"
    return scam


def _answered(scan_page, *answers, permissions=CLIPBOARD):  # noqa: F811
    page = scan_page("refuse", answers=[{"json": answer} for answer in answers], user_agent=IPHONE,
                     viewport={"width": 390, "height": 760}, has_touch=True, reduced_motion="reduce",
                     permissions=permissions)
    _typed(page)
    page.tap("#analyze")
    page.locator("#results").wait_for()
    return page


def _open_button(page):
    return page.get_by_role("button", name=re.compile("^Open it anyway: link 1"))


def _opened(case):
    return {"case": {key: case[key] for key in ("outcome", "verdict", "verdict_label")},
            "page": {"url": "https://claim.example/x", "domain": "claim.example", "threat_level": "malicious"},
            "open_links": {"ticket": "offer-2", "links": [], "more": []}, "case_ticket": {"signed": "case-2"}}


def test_forward_brings_the_answer_back_with_everything_on_it(scan_page, offered):  # noqa: F811
    page, asked = _answered(scan_page, offered), []
    for _ in range(2):
        page.go_back()
        assert _on_the_buttons(page)
        assert not page.locator("#verdict").is_visible() and page.locator("#caseId").inner_text() == ""
        page.go_forward()
        page.locator("#results").wait_for()
    assert page.locator("#verdict").is_visible() and page.locator("#pageTitle").inner_text() == "Your result"
    assert page.locator("#trickPanel").is_visible() and page.locator(".tk-ring").count() == 3
    assert page.locator("#sandboxShots .shot").count() == 2 and _open_button(page).is_visible()
    assert page.evaluate("caseTicket") == {"signed": "case-1"}
    kept = page.evaluate("JSON.stringify(currentCase)")
    assert not any(part in kept for part in ('"trick"', '"open_links"', '"case_ticket"'))
    _only_the_step(page)

    def answer(route):
        asked.append(route.request.post_data_json)
        route.fulfill(json=_opened(offered))
    page.route("**/api/open-link", answer)
    _open_button(page).tap()
    page.get_by_text("The result above now includes it.").wait_for()
    assert asked == [{"ticket": "offer-1", "link": 0}]


def test_an_answer_that_comes_after_back_waits_with_the_result(scan_page, offered):  # noqa: F811
    page, held = _answered(scan_page, offered), []
    page.route("**/api/open-link", held.append)
    _open_button(page).tap()
    page.wait_for_timeout(200)
    page.go_back()
    assert _on_the_buttons(page)
    held[0].fulfill(json=_opened(offered))
    page.wait_for_timeout(300)
    assert _on_the_buttons(page) and not page.locator("#verdict").is_visible()
    assert page.locator("#said").inner_text() == ""
    page.go_forward()
    page.locator("#results").wait_for()
    assert "The result above now includes it." in page.locator("#askStatus").inner_text()
    assert page.locator("#verdict").is_visible() and page.evaluate("caseTicket") == {"signed": "case-2"}


def test_an_old_answer_never_lands_on_the_next_message(scan_page, offered, result):  # noqa: F811
    page, held = _answered(scan_page, offered, result), []
    page.route("**/api/open-link", held.append)
    _open_button(page).tap()
    page.wait_for_timeout(200)
    page.go_back()
    _pasted(page, "Lunch at noon tomorrow?")
    held[0].fulfill(json=_opened(offered))
    page.wait_for_timeout(300)
    assert page.evaluate("currentCase.case_id") == result["case_id"]
    assert not page.locator("#askPanel").is_visible() and not page.locator("#trickPanel").is_visible()
    page.go_back()
    assert _on_the_buttons(page)
    page.go_forward()
    page.locator("#results").wait_for()
    assert page.locator("#caseId").inner_text() == f"Case #{result['case_id']}"


@pytest.mark.parametrize("agent", [IPHONE, PHONE], ids=["iPhone", "Android"])
def test_the_typed_sender_is_still_there_after_back_and_forward(home, site, agent):  # noqa: F811
    page = _scanner(home, site, "done", agent=agent)
    _typed(page)
    page.go_back()
    assert _on_the_buttons(page)
    page.go_forward()
    assert _form(page) == (TEXT, SENDER)
    _only_the_step(page)


def test_a_new_form_starts_empty_after_back(home, site):  # noqa: F811
    page = _scanner(home, site, "done")
    _typed(page)
    page.go_back()
    page.tap("#quickType")
    assert _form(page) == ("", "")
    page.go_back()
    assert _on_the_buttons(page)
    _leaves(page, site)


def test_back_during_a_typed_check_keeps_what_was_typed(home, site):  # noqa: F811
    page = _scanner(home, site, "line")
    _typed(page)
    page.tap("#analyze")
    page.locator("#progressPanel").wait_for()
    page.go_back()
    assert _on_the_buttons(page)
    page.go_forward()
    assert _form(page) == (TEXT, SENDER)
    assert page.locator("#analyze").inner_text() == "Check it" and page.locator("#analyze").is_enabled()
    page.evaluate("window.turn && turn()")
    page.wait_for_timeout(300)
    assert not page.locator("#results").is_visible() and not page.locator("#progressPanel").is_visible()


def test_forward_after_back_stopped_a_check_does_no_harm(home, site):  # noqa: F811
    page = _scanner(home, site, "line")
    _copy(page, plain=TEXT)
    page.tap("#quickPaste")
    page.locator("#progressPanel").wait_for()
    page.go_back()
    assert _on_the_buttons(page)
    page.go_forward()
    assert _on_the_buttons(page)
    _leaves(page, site)


@pytest.mark.parametrize("button", ["#newCase", "#scanAnother"])
def test_after_starting_another_message_one_back_leaves(home, site, button):  # noqa: F811
    page = _scanner(home, site, "done")
    _pasted(page)
    page.locator(button).tap()
    assert _on_the_buttons(page)
    _leaves(page, site)


@pytest.mark.parametrize("on", ["form", "answer"])
def test_after_a_reload_one_back_leaves(home, site, on):  # noqa: F811
    page = _scanner(home, site, "done")
    _typed(page) if on == "form" else _pasted(page)
    page.reload(wait_until="networkidle")
    assert _on_the_buttons(page)
    _leaves(page, site)


def test_back_after_a_lost_connection_leaves_with_the_words_still_there(home, site):  # noqa: F811
    page = _scanner(home, site, "refuse")
    _copy(page, plain=TEXT)
    # The connection drops. Done in the page itself, because page.route can miss
    # these requests in Safari's engine.
    page.evaluate("""() => { const real = window.fetch;
      window.fetch = (url, options) => String(url).startsWith("/api/scan")
        ? Promise.reject(new TypeError("Load failed")) : real(url, options); }""")
    page.tap("#quickPaste")
    page.locator("#quickNote .btn").wait_for()      # Try again
    page.evaluate("""addEventListener("pagehide", () =>
      sessionStorage.setItem("left-with", document.getElementById("quickNote").textContent))""")
    _leaves(page, site)
    assert "couldn't reach CatPhish" in page.evaluate("sessionStorage.getItem('left-with') || ''")


def _share(page, site, way, picture=False):  # noqa: F811
    if way == "shared":
        page.evaluate(SHARE, ["" if picture else TEXT, picture])
        page.goto(site[1] + "/scan?shared=1", wait_until="networkidle")
    else:
        page.goto(site[1] + "/scan#text=" + quote(TEXT), wait_until="networkidle")
    page.locator("#sharedNotice").wait_for()


@pytest.mark.parametrize("way", ["shared", "linked"])
def test_back_keeps_a_message_that_arrived_from_elsewhere(home, site, way):  # noqa: F811
    page = home("done", agent=PHONE)
    _share(page, site, way)
    page.fill("#smsSender", SENDER)
    page.go_back()
    assert _on_the_buttons(page) and not page.locator("#sharedNotice").is_visible()
    page.go_forward()
    assert _form(page) == (TEXT, SENDER) and page.locator("#sharedNotice").is_visible()
    _only_the_step(page)
    page.go_back()
    assert _on_the_buttons(page)
    _leaves(page, site)


def test_back_keeps_a_screenshot_that_was_shared_in(home, site):  # noqa: F811
    page = home("done", agent=PHONE)
    _share(page, site, "shared", picture=True)
    page.locator("#sharedShot").wait_for()
    page.go_back()
    assert _on_the_buttons(page)
    page.go_forward()
    page.locator("#sharedShot").wait_for()
    assert page.evaluate("document.getElementById('smsShot').files.length") == 1


@pytest.mark.parametrize("over", ["buttons", "an answer"])
def test_back_from_a_link_opened_in_the_open_scanner(home, site, over):  # noqa: F811
    page = _scanner(home, site, "done")
    if over == "an answer":
        _pasted(page, "Lunch at noon tomorrow?")
    page.evaluate("words => { location.hash = '#text=' + encodeURIComponent(words); }", TEXT)
    page.locator("#sharedNotice").wait_for()
    page.wait_for_timeout(200)
    assert _form(page) == (TEXT, "") and "#" not in page.url
    _only_the_step(page)
    # Nothing is ahead of it: Forward changes nothing.
    page.go_forward()
    page.wait_for_timeout(300)
    assert _form(page) == (TEXT, "")
    _only_the_step(page)
    page.go_back()
    assert _on_the_buttons(page)
    page.go_forward()
    assert _form(page) == (TEXT, "")
    page.go_back()
    assert _on_the_buttons(page)
    _leaves(page, site)


def _skip(page):
    """Use "Skip to the checker", which shows only to the keyboard and screen readers."""
    page.locator("#skip").focus()
    page.keyboard.press("Enter")
    page.wait_for_timeout(100)


@pytest.mark.parametrize("agent", [IPHONE, PHONE], ids=["iPhone", "Android"])
def test_back_and_forward_keep_their_places_after_skip_to_the_checker(home, site, agent):  # noqa: F811
    page = _scanner(home, site, "done", agent=agent)
    _skip(page)
    assert page.evaluate("[location.hash, document.activeElement.id]") == ["", "main"]
    _typed(page)
    page.go_back()
    assert _on_the_buttons(page)
    page.go_forward()
    assert _form(page) == (TEXT, SENDER)
    page.go_back()
    assert _on_the_buttons(page)
    _leaves(page, site)


def test_back_still_stops_a_check_after_skip_to_the_checker(home, site):  # noqa: F811
    page = _scanner(home, site, "line")
    _skip(page)
    _copy(page, plain=TEXT)
    page.tap("#quickPaste")
    page.locator("#progressPanel").wait_for()
    page.go_back()
    assert _on_the_buttons(page)
    _leaves(page, site)


# A photo with detail everywhere, and a picture with see-through parts.
NOISE = """async side => {
  const canvas = document.createElement("canvas"); canvas.width = canvas.height = side;
  const pen = canvas.getContext("2d"), noise = pen.createImageData(side, side);
  for (let i = 0; i < noise.data.length; i++) noise.data[i] = i % 4 === 3 ? 255 : Math.random() * 256 | 0;
  pen.putImageData(noise, 0, 0);
  const photo = await new Promise(done => canvas.toBlob(done, "image/png"));
  const small = await fitPicture(new File([photo], "photo.png", {type: "image/png"}));
  const seen = await createImageBitmap(small);
  return [photo.size, small.size, seen.width * seen.height];
}"""
SEE_THROUGH = """async () => {
  const canvas = document.createElement("canvas"); canvas.width = canvas.height = 3000;
  const pen = canvas.getContext("2d");
  pen.fillStyle = "#000"; pen.fillRect(1000, 1000, 1000, 1000);
  const picture = await new Promise(done => canvas.toBlob(done, "image/png"));
  const small = await createImageBitmap(await fitPicture(new File([picture], "a.png", {type: "image/png"})));
  const out = document.createElement("canvas"); out.width = small.width; out.height = small.height;
  const look = out.getContext("2d"); look.drawImage(small, 0, 0);
  return [[5, 5], [small.width / 2, small.height / 2]].map(([x, y]) => look.getImageData(x, y, 1, 1).data[0]);
}"""


def test_a_detailed_photo_is_always_made_small_enough_to_send(scan_page):  # noqa: F811
    page = scan_page("done", user_agent=PHONE, viewport={"width": 375, "height": 700})
    before, after, pixels = page.evaluate(NOISE, 2800)
    assert before > 5 * 1024 * 1024 and after <= 5 * 1024 * 1024 and pixels >= 1_000_000


def test_see_through_parts_of_a_big_picture_turn_white_not_black(scan_page):  # noqa: F811
    page = scan_page("done", user_agent=PHONE, viewport={"width": 375, "height": 700})
    corner, middle = page.evaluate(SEE_THROUGH)
    assert corner > 240 and middle < 15

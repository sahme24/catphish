"""The cat sits in the middle everywhere we draw it: the website, the extension,
Outlook's button and every icon file. Each one is measured the way a person sees
it, so a cat that is moved, cut off or drawn in a shifted box fails here."""

import functools
import io
import re
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from PIL import Image, ImageChops

from test_scan_page_browser import result, scan_page  # noqa: F401  (fixtures)
from test_site_pages_browser import app_module, db, site  # noqa: F401  (site is a fixture)
from test_trick_page import scam, show  # noqa: F401  (fixtures)
from test_warn_family import FOOT, NO_MENU, TALL, _drawn

ROOT = Path(__file__).resolve().parent.parent
MOST = 0.5                                      # pixels, at the size it is shown
SOFT = 0.2                                      # what the soft edges of an ordinary screen can hide
EAR = "M11.6 11.4 Q14.4 11.4"                   # how the drawing starts
ORANGE_TILE, CLEAR = "orange tile", "clear"

SIGNED_IN = {"/history", "/dashboard", "/stats"}
SITE = ["/", "/scan", "/faq", "/research", "/iphone", "/privacy", "/terms", "/login", *sorted(SIGNED_IN), "/guides",
        "/guides/unpaid-toll-text-scam", "/no-such-page"]
# Every file that draws the cat, and so is measured below. A new one belongs here and in a test.
DRAWN_IN = {"static/404.html", "static/faq.html", "static/index.html", "static/iphone.html", "static/research.html",
            "static/shared.js",
            "static/favicon.svg", "static/warn.js", "outlook-addin/pane.html", "extension/popup/popup.html",
            "extension/welcome/welcome.html", "extension/content/mail.js"}
ICONS = {f"extension/icons/icon-{n}.png": ORANGE_TILE for n in (16, 32, 48, 128)} | {
    f"static/icons/{name}.png": ORANGE_TILE
    for name in ("favicon-32", "icon-192", "icon-512", "icon-maskable-512", "apple-touch-icon")} | {
    f"outlook-addin/icons/icon-{n}.png": CLEAR for n in (16, 25, 32, 48, 50, 64, 75, 80, 96, 128, 144)}

# Each cat on the page, with the tile or circle right around it. A cat with none
# is measured against its own box.
FIND = """only => {
  const found = [], roots = [document];
  while (roots.length) {
    for (const el of roots.pop().querySelectorAll('*')) {
      if (el.shadowRoot) roots.push(el.shadowRoot);
      const cat = el.matches('img') ? /favicon[.]svg|[/]icons[/]/.test(el.src)
        : el.matches('svg') && [...el.children].some(one => !one.matches('symbol'))
          && (el.querySelector('use[href="#lynx"]') || el.querySelector('path[d^="EAR"]'));
      const box = el.getBoundingClientRect();
      if (cat && el.matches(only) && box.width && el.checkVisibility({visibilityProperty: true})) found.push(el);
    }
  }
  window.cats = found.map(cat => {
    const box = cat.getBoundingClientRect(), around = cat.parentElement || cat, tile = around.getBoundingClientRect();
    const {backgroundColor, backgroundImage} = getComputedStyle(around);
    const painted = backgroundColor !== 'rgba(0, 0, 0, 0)' || backgroundImage !== 'none';
    return {cat, tile: painted && tile.width < 2 * box.width && tile.height < 2 * box.height ? around : cat};
  });
  return window.cats.map(({cat, tile}) =>
    (tile === cat ? '' : tile.className + ' ') + (cat.getAttribute('class') || cat.tagName.toLowerCase()));
}""".replace("EAR", EAR)
QUIET = "*, *::before, *::after { animation: none !important; transition: none !important }" \
        "*::before, *::after { visibility: hidden !important }"
# Takes the drawing away and leaves its box, then gives the tile another colour.
HIDE = """i => {
  const {cat} = window.cats[i];
  if (cat.matches('img')) cat.style.setProperty('object-position', '-9999px', 'important');
  else for (const part of cat.children) part.style.setProperty('visibility', 'hidden', 'important');
}"""
PAINT = "i => window.cats[i].tile.style.setProperty('background', '#00F', 'important')"
# What an extension page or script asks its browser for.
CHROME = """(() => {
  const listen = {addListener() {}};
  window.chrome = {
    runtime: {id: 'test', getURL: path => 'https://extension.test/' + path, sendMessage: async () => ({}), onMessage: listen,
              connect: () => ({postMessage() {}, disconnect() {}, onMessage: listen, onDisconnect: listen})},
    storage: {local: {get: async () => ({}), set: async () => {}, remove: async () => {}}, onChanged: listen},
    tabs: {query: async () => [], create() {}}, permissions: {contains: async () => false}};
  const attach = Element.prototype.attachShadow;
  Element.prototype.attachShadow = function () { return attach.call(this, {mode: 'open'}); };
})()"""


def _middle(ink):
    """The middle of what is drawn, from 0 to 255 for each pixel. A pixel that is half
    covered counts as half, so small pictures are measured finer than one pixel. The
    faintest ones don't count: a browser may draw a round corner a little differently."""
    peak = ink.getextrema()[1]
    assert peak > 60, "no cat in this picture"
    ink = ink.point([0 if n < peak * SOFT else min(255, round(n * 255 / peak)) for n in range(256)])
    middles = []
    for line in (ink, ink.transpose(Image.Transpose.TRANSPOSE)):
        most = [line.crop((x, 0, x + 1, line.height)).getextrema()[1] / 255 for x in range(line.width)]
        first, last = (next(x for x in order if most[x]) for order in (range(line.width), range(line.width - 1, -1, -1)))
        middles.append((first + 1 - most[first] + last + most[last]) / 2)
    return middles


def _brightest(picture):
    return functools.reduce(ImageChops.lighter, picture.convert("RGB").split())


def off_centre(page, scale, only="*"):
    """How far right and down each cat on the page is from the middle of its tile, both
    as they are painted: a browser moves a box that starts between two pixels."""
    page.add_style_tag(content=QUIET)
    page.evaluate("""css => document.querySelectorAll('*').forEach(el => {
      if (el.shadowRoot) el.shadowRoot.append(Object.assign(document.createElement('style'), {textContent: css}));
    })""", QUIET)
    found = {}
    for i, name in enumerate(page.evaluate(FIND, only)):
        clip = page.evaluate("""i => {
          const {cat, tile} = window.cats[i];
          cat.scrollIntoView({block: 'center', behavior: 'instant'});
          const box = tile.getBoundingClientRect(), x = Math.max(0, Math.floor(box.left) - 4), y = Math.max(0, Math.floor(box.top) - 4);
          return {x, y, width: Math.ceil(box.right) + 4 - x, height: Math.ceil(box.bottom) + 4 - y};
        }""", i)
        shots = []
        for step in ("() => {}", HIDE, PAINT):
            page.evaluate(step, i)
            shots.append(Image.open(io.BytesIO(page.screenshot(clip=clip))).convert("RGB"))
        cat, tile = (_middle(_brightest(ImageChops.difference(*two))) for two in (shots[:2], shots[1:]))
        found[f"{i + 1} {name}"] = tuple(round((c - t) / scale, 2) for c, t in zip(cat, tile))
    return found


def icon_off_centre(picture, kind):
    """The same for an icon file: a white cat on an orange tile, or any cat on nothing."""
    ink = picture.convert("RGBA").getchannel("A" if kind == CLEAR else "B")
    if kind != CLEAR:
        tile = picture.convert("RGBA").getpixel((picture.width // 2, 0))[2]
        ink = ink.point([max(0, n - tile) for n in range(256)])
    across, down = _middle(ink)
    return round(across - picture.width / 2, 2), round(down - picture.height / 2, 2)


def _from_the_folder(route):
    file = ROOT / "extension" / urlsplit(route.request.url).path.lstrip("/")
    if file.is_file():
        route.fulfill(path=file)
    else:
        route.abort()


def extension_page(browser, address, scheme="dark", scale=4, width=360):
    page = browser.new_page(viewport={"width": width, "height": 800}, device_scale_factor=scale, color_scheme=scheme)
    page.add_init_script(CHROME)
    page.route("https://extension.test/**", _from_the_folder)
    page.goto("https://extension.test/" + address)
    return page


def mail_page(browser, scheme="dark", scale=4):
    """An open email with the cat on it, and the card that a click opens."""
    page = browser.new_page(viewport={"width": 1280, "height": 800}, device_scale_factor=scale, color_scheme=scheme)
    page.add_init_script(CHROME)
    page.route("https://extension.test/**", _from_the_folder)
    page.route("https://mail.google.com/**", lambda route: route.fulfill(
        path=ROOT / "extension/test/gmail-fixture.html", content_type="text/html"))
    page.goto("https://mail.google.com/mail/u/0/#inbox")
    for name in ("privacy", "panel", "original", "mail"):
        page.add_script_tag(path=ROOT / f"extension/content/{name}.js")
    page.evaluate("openThread('A')")
    page.locator(".badge").click()
    page.locator(".card .head svg").wait_for()
    return page


def site_page(browser, address, scheme="dark", scale=4, width=1280):
    page = browser.new_page(viewport={"width": width, "height": 800}, device_scale_factor=scale, reduced_motion="reduce")
    if urlsplit(address).path in SIGNED_IN:
        user = db.upsert_google_user("sam@example.org", "Sam", "sam")["id"]
        page.context.add_cookies([{"name": app_module._COOKIE, "value": db.create_session(user), "url": address}])
    page.add_init_script(f"localStorage.setItem('catphish-theme', '{scheme}')")
    # Not "networkidle": the numbers page doesn't read the answer that refuses it, so
    # that request stays open.
    page.goto(address)
    page.wait_for_function("""() => {
      const cats = [...document.querySelectorAll('img[src*="favicon.svg"]')];
      return cats.some(cat => cat.checkVisibility()) && cats.every(cat => cat.complete && cat.naturalWidth);
    }""")
    page.evaluate("document.fonts.ready")
    if urlsplit(address).path in SIGNED_IN:     # before that, the page may still go to /login
        page.get_by_text("Sign out").first.wait_for()
    assert page.url == address
    return page


def _all_centred(page, scale, at_least=1, only="*"):
    found = off_centre(page, scale, only)
    page.close()
    assert len(found) >= at_least, found
    most = MOST if scale > 1 else MOST + SOFT
    assert {name: off for name, off in found.items() if max(map(abs, off)) > most} == {}


# 1 is an ordinary computer screen, where a cat between two pixels is moved to one of them.
@pytest.fixture(params=[1, 4], ids=["ordinary screen", "sharp screen"])
def scale(request):
    return request.param


@pytest.fixture(params=["light", "dark"])
def scheme(request):
    return request.param


@pytest.mark.parametrize("small", [False, True], ids=["large header", "small header"])
def test_popup(site, scheme, scale, small):  # noqa: F811
    page = extension_page(site[0], "popup/popup.html", scheme, scale)
    page.evaluate("small => document.body.classList.toggle('compact', small)", small)
    _all_centred(page, scale)


def test_welcome_page(site, scheme, scale):  # noqa: F811
    width = 390 if scheme == "light" else 1280
    _all_centred(extension_page(site[0], "welcome/welcome.html", scheme, scale, width), scale, at_least=3)


def test_badge_and_card_on_an_email(site, scheme, scale):  # noqa: F811
    _all_centred(mail_page(site[0], scheme, scale), scale, at_least=2)


@pytest.mark.parametrize("path", SITE)
def test_website(site, scheme, path):  # noqa: F811
    browser, base = site
    width = 390 if scheme == "light" else 1280
    _all_centred(site_page(browser, base + path, scheme, 4, width), 4)


def test_button_that_comes_up_on_the_front_page(site, scheme, monkeypatch):  # noqa: F811
    # With a store link the button says "Add to Chrome", without a cat.
    monkeypatch.setattr(app_module, "_extension_links", dict)
    browser, base = site
    page = site_page(browser, base + "/", scheme, 4, 390)
    page.locator("#answers").scroll_into_view_if_needed()
    page.locator("#floatCta.show").wait_for()
    _all_centred(page, 4, only="#floatCta *")


@pytest.mark.parametrize("tile", ["background: #111", "background: linear-gradient(#111, #333)"])
@pytest.mark.parametrize("moved", [0, 0.4, 0.6, 3])
def test_a_cat_that_is_moved_is_noticed(site, tile, moved):  # noqa: F811
    page = site[0].new_page(device_scale_factor=4)
    page.route("https://extension.test/**", lambda route: route.fulfill(
        path=ROOT / "static/favicon.svg", content_type="image/svg+xml"))
    page.set_content(f"<div style='{tile}; width: 40px; height: 40px; display: grid; place-items: center'><img width=30 height=30 "
                     f"src='https://extension.test/favicon.svg' style='transform: translate({moved}px, 0)'></div>", wait_until="load")
    [(right, down)] = off_centre(page, 4).values()
    page.close()
    assert abs(right - moved) < 0.1 and abs(down) < 0.1


def test_outlook_pane(site, scheme, scale):  # noqa: F811
    browser, base = site
    page = browser.new_page(viewport={"width": 320, "height": 600}, device_scale_factor=scale, color_scheme=scheme)
    page.route("https://**/*", lambda route: route.abort())
    page.route("**/outlook/*", lambda route: route.fulfill(
        path=ROOT / "outlook-addin" / urlsplit(route.request.url).path.rsplit("/", 1)[1]))
    page.goto(base + "/outlook/pane.html", wait_until="load")
    _all_centred(page, scale)


def test_picture_for_the_family(show, scam):  # noqa: F811
    # The picture as it is copied: the JPEG that is shared blurs its colours by a few pixels.
    page = show(scam)
    page.evaluate(NO_MENU)
    page.evaluate("""() => {
      const save = HTMLCanvasElement.prototype.toBlob;
      HTMLCanvasElement.prototype.toBlob = function (...how) { window.copied = this.toDataURL('image/png'); save.apply(this, how); };
    }""")
    page.click(".warn-button")
    page.get_by_role("button", name="Copy the picture").click()
    copied = page.wait_for_function("window.copied").json_value()
    # The left end of the bar (#0A0A0A), with the tile (#E4882B) and the white cat. Red
    # goes from the bar to the tile, and blue from the tile to the cat.
    red, _, blue = _drawn(copied).crop((0, TALL - FOOT + 4, 156, TALL)).split()
    tile = _middle(red.point([min(max(0, n - 0x0A), 0xE4 - 0x0A) for n in range(256)]))
    cat = _middle(blue.point([max(0, n - 0x2B) for n in range(256)]))
    assert max(abs(c - t) for c, t in zip(cat, tile)) <= MOST, (cat, tile)


@pytest.mark.parametrize("name,kind", ICONS.items())
def test_icon(name, kind):
    assert max(map(abs, icon_off_centre(Image.open(ROOT / name), kind))) <= MOST


def test_favicon_ico():
    ico = Image.open(ROOT / "static/favicon.ico").ico
    off = {size: icon_off_centre(ico.getimage(size), ORANGE_TILE) for size in ico.sizes()}
    assert {size: at for size, at in off.items() if max(map(abs, at)) > MOST} == {}


@pytest.mark.parametrize("name", ["static/art/og-card.jpg", "extension/store-assets/promo-440x280.jpg"])
def test_picture_with_the_name_under_the_cat(name):
    # Only across: the name below shares the height with it.
    picture = Image.open(ROOT / name).convert("RGB")
    red, _, blue = picture.crop((0, 0, picture.width, picture.height * 2 // 3)).split()
    assert abs(_middle(ImageChops.subtract(red, blue))[0] - picture.width / 2) <= MOST


def test_a_drawing_with_its_own_box_gets_no_second_one():
    # The symbol's viewBox already moves the cat into place. The same one again on
    # the <svg> around it moves the cat twice, up and to the left.
    for file in [*(ROOT / "extension").rglob("*.html"), *(ROOT / "static").rglob("*.html")]:
        text = file.read_text(encoding="utf-8")
        boxed = {m[1] for m in re.finditer(r'<symbol\b(?=[^>]*\bviewBox=)[^>]*\bid="([^"]+)"', text)}
        twice = [m[2] for m in re.finditer(r'<svg\b([^>]*)>\s*<use\b[^>]*href="#([^"]+)"', text)
                 if m[2] in boxed and "viewBox=" in m[1]]
        assert twice == [], file


def test_every_place_the_cat_is_drawn_is_measured_here():
    names = subprocess.run(["git", "ls-files", "static", "extension", "outlook-addin", "gmail-addon"], cwd=ROOT,
                           capture_output=True, text=True, check=True).stdout.split("\n")
    drawn = set()
    for name in names:
        if name.endswith((".html", ".js", ".css", ".svg", ".gs")):
            text = (ROOT / name).read_text(encoding="utf-8")
            if EAR in text or re.search(r'<img\b[^>]*favicon\.svg|#lynx"|"brand-mark" src=', text):
                drawn.add(name)
    assert drawn == DRAWN_IN
    assert {name for name in names if "/icons/" in name} == set(ICONS)

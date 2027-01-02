"""The site's pages arrive quickly, never as an older version, and run only our own scripts."""

import base64
import hashlib
import os
import re
import time
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app as app_module
from test_home_phone_demo import PHONES
from test_site_pages_browser import _signed_in_context, site, until  # noqa: F401  (site is a fixture)
from threadline import pages

STATIC = Path(__file__).resolve().parent.parent / "static"
PAGES = ["/", "/scan", "/faq", "/privacy", "/terms", "/history", "/dashboard", "/architecture", "/research", "/iphone", "/stats",
         "/guides", "/guides/407-etr-text-scam"]
SIGNIN = ["/login", "/auth/email/verify", "/auth/extension/done", "/auth/extension/connect"]
KEPT = "public, max-age=31536000, immutable"
BAR = """() => { const bar = document.getElementById('topbar').cloneNode(true);
  bar.querySelector('.theme-toggle').textContent = '';
  const walk = document.createTreeWalker(bar, NodeFilter.SHOW_COMMENT), notes = [];
  while (walk.nextNode()) notes.push(walk.currentNode);
  notes.forEach(note => note.remove());
  return bar.innerHTML.replace(/>\\s+/g, '>').replace(/\\s+</g, '<').replace(/\\s+/g, ' ').trim(); }"""


@pytest.fixture
def client():
    return TestClient(app_module.app)


class _Scripts(HTMLParser):
    """What a page runs: its script tags, the scripts written in it, and code in any other tag."""

    def __init__(self, text):
        super().__init__(convert_charrefs=False)
        self.tags, self.written, self.elsewhere = [], [], []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.elsewhere += [name for name, _ in attrs if name.startswith("on")]
        if tag == "script":
            self.tags.append(dict(attrs))
            if not attrs:
                self.written.append("")

    def handle_data(self, data):
        if self.cdata_elem == "script" and not self.tags[-1]:
            self.written[-1] += data


def _files(text):
    return re.findall(r"""["'(](/static/[\w./-]+\.(?:css|js|svg|png|ico|woff2)(?:\?[^"')]*)?)["')]""", text)


@pytest.mark.parametrize("path", PAGES)
def test_a_page_that_is_still_the_same_is_not_sent_again(client, path):
    first = client.get(path)
    assert first.status_code == 200 and first.headers["cache-control"] == "no-cache"
    for tag in (first.headers["etag"], "W/" + first.headers["etag"], '"other", ' + first.headers["etag"]):
        again = client.get(path, headers={"If-None-Match": tag})
        assert again.status_code == 304 and again.content == b"" and again.headers["etag"] == first.headers["etag"]
        assert again.headers["content-security-policy"] == first.headers["content-security-policy"]
    assert client.get(path, headers={"If-None-Match": '"other"'}).content == first.content


def test_a_browser_that_asks_in_other_ways_also_hears_not_changed(client):
    tag = client.get("/").headers["etag"]
    assert client.get("/", headers={"If-None-Match": "*"}).status_code == 304
    assert client.get("/", headers=[("If-None-Match", '"other"'), ("If-None-Match", tag)]).status_code == 304
    assert client.get("/", headers=[("If-None-Match", '"other"'), ("If-None-Match", '"more"')]).status_code == 200


def _rules(text):
    """The style rules of a page in order, its style files included, without notes or empty lines."""
    text = re.sub(r'<link rel="stylesheet" href="/static/([\w./-]+)[^"]*">',
                  lambda m: f"<style>{(STATIC / m[1]).read_text(encoding='utf-8')}</style>", text)
    rules = " ".join(re.findall(r"<style>(.*?)</style>", text, re.S))
    return re.sub(r"\s+", " ", re.sub(r"/\*.*?\*/", "", rules, flags=re.S)).strip()


@pytest.mark.parametrize("path", ["/", "/scan", "/faq", "/iphone", "/guides",
                                  *sorted("/guides/" + p.stem for p in (STATIC / "guides").glob("*-*.html"))])
def test_a_page_people_open_first_waits_for_no_other_file(client, path):
    """All its style rules come with it, the same ones in the same order."""
    file = {"/": "index", "/guides": "guides/index"}.get(path, path[1:]) + ".html"
    page = client.get(path).text
    assert 'rel="stylesheet"' not in page
    assert _rules(page) == _rules((STATIC / file).read_text(encoding="utf-8"))


def test_the_front_page_has_one_address(client):
    """At /static/index.html it would miss the store links and the bar for people signed in."""
    reply = client.get("/static/index.html", follow_redirects=False)
    assert reply.status_code == 307 and reply.headers["location"] == "/"


def _runs_only_our_files_and_its_own_scripts(page):
    rule = re.search(r"script-src ([^;]*)", page.headers["content-security-policy"])[1]
    assert "unsafe" not in rule
    runs = _Scripts(page.text)
    named = {f"'sha256-{base64.b64encode(hashlib.sha256(code.encode()).digest()).decode()}'" for code in runs.written}
    assert set(rule.split()) == {"'self'"} | named
    assert all(not tag or tag == {"type": "application/ld+json"} or tag.keys() == {"src"} and tag["src"].startswith("/static/")
               for tag in runs.tags)
    assert not runs.elsewhere


@pytest.mark.parametrize("path", PAGES + SIGNIN)
def test_a_page_runs_only_our_files_and_its_own_scripts(client, path):
    page = client.get(path)
    assert page.status_code == 200
    _runs_only_our_files_and_its_own_scripts(page)


@pytest.mark.parametrize("file", sorted({p.relative_to(STATIC).as_posix() for p in STATIC.rglob("*.html")}
                                        - set(app_module._OWN_ADDRESS)))
def test_any_other_page_here_runs_only_its_own_scripts(client, file):
    page = client.get("/static/" + file)
    assert page.status_code == 200
    _runs_only_our_files_and_its_own_scripts(page)


def test_the_page_for_a_wrong_address_runs_only_its_own_scripts(client, monkeypatch):
    page = client.get("/no-such-page", headers={"accept": "text/html"})
    assert page.status_code == 404 and "/scan" in page.text
    _runs_only_our_files_and_its_own_scripts(page)
    monkeypatch.setattr(app_module, "STATIC", STATIC / "no-such-folder")
    page = client.get("/no-such-page", headers={"accept": "text/html"})
    assert page.status_code == 404 and "<h1>" in page.text
    _runs_only_our_files_and_its_own_scripts(page)


@pytest.mark.parametrize("file, address", [("auth.html", "/login"), ("email-signin.html", "/auth/email/verify"),
                                           ("extension-done.html", "/auth/extension/done"),
                                           ("extension-connect.html", "/auth/extension/connect")])
def test_a_sign_in_page_has_one_address(client, file, address):
    reply = client.get(f"/static/{file}?next=/history&from=extension", follow_redirects=False)
    assert reply.status_code == 307 and reply.headers["location"] == f"{address}?next=/history&from=extension"
    assert client.get(f"/static/{file}", follow_redirects=False).headers["location"] == address


@pytest.mark.parametrize("spelling", ["..%2fstatic%2f{}", ".%2f{}", "%2e%2e%2fstatic%2f{}", "./{}", "{}/",
                                      "..%2f" * 20 + "proc%2fself%2froot" + str(app_module.STATIC).replace("/", "%2f") + "%2f{}"])
@pytest.mark.parametrize("file, address", [("auth.html", "/login"), ("scan.html", "/scan"), ("index.html", "/")])
def test_a_page_has_one_address_however_it_is_spelled(client, spelling, file, address):
    for ask in (client.get, client.head):
        reply = ask("/static/" + spelling.format(file), follow_redirects=False)
        assert reply.status_code == 307 and reply.headers["location"] == address


def test_a_file_outside_is_still_out_of_reach(client):
    assert client.get("/static/..%2fapp.py").status_code == 404


def test_a_name_on_the_connect_page_never_becomes_a_script(client, monkeypatch):
    name = "<script>alert(1)</script>@example.org"
    monkeypatch.setattr(app_module.db, "user_for_session", lambda token: {"email": name})
    page = client.get("/auth/extension/connect")
    assert name not in page.text and "&lt;script&gt;alert(1)&lt;/script&gt;@example.org" in page.text
    assert re.search(r"script-src ([^;]*)", page.headers["content-security-policy"])[1] == "'self'"


def test_a_file_named_by_what_is_in_it_is_kept(client):
    found = {file for path in PAGES for file in _files(client.get(path).text)}
    assert len(found) >= 6
    for file in found:
        reply = client.get(file)
        assert reply.status_code == 200 and reply.headers["cache-control"] == KEPT, file
        asked = client.get(file, headers={"If-None-Match": reply.headers["etag"]})
        assert asked.status_code == 304 and asked.headers["cache-control"] == KEPT, file


@pytest.mark.parametrize("address", ["shared.js", "shared.js?v=20261224", "shared.js?v=", "theme.css?v=000000000000"])
def test_a_file_asked_for_any_other_way_is_checked_every_time(client, address):
    assert client.get("/static/" + address).headers["cache-control"] == "no-cache"


def test_a_missing_file_is_not_kept(client):
    assert client.get("/static/fonts/none.woff2").headers["cache-control"] == "no-cache"


def test_a_release_shows_at_once(client, tmp_path, monkeypatch):
    monkeypatch.setattr(app_module, "STATIC", tmp_path)
    (tmp_path / "index.html").write_text('<html lang="en"><link rel="stylesheet" href="/static/theme.css?v=1">'
                                         '<script src="/static/shared.js?v=1"></script>')
    seen = []
    for number, name in enumerate(("theme.css", "shared.js", "theme.css", "shared.js"), 1):
        (tmp_path / name).write_text(f"/* a note */ .a{{order:{number}}}")
        os.utime(tmp_path / name, ns=(number * 10**9, number * 10**9))
        reply = client.get("/", headers={"If-None-Match": seen[-1][0]} if seen else {})
        assert reply.status_code == 200
        seen.append((reply.headers["etag"], reply.text))
    assert len({tag for tag, _ in seen}) == 4
    assert ".a{order:3}" in seen[2][1] and "a note" not in seen[2][1]
    assert pages.name_of(tmp_path / "shared.js") in seen[3][1]


def test_a_file_written_again_in_place_gets_a_new_name(tmp_path):
    file = tmp_path / "shared.js"
    file.write_text("v=1")
    first, kept = pages.name_of(file), file.stat()
    time.sleep(0.05)    # the system notes change times a few milliseconds apart
    file.write_text("v=2")
    os.utime(file, ns=(kept.st_atime_ns, kept.st_mtime_ns))    # the old modification time, put back
    assert file.stat().st_mtime_ns == kept.st_mtime_ns and file.stat().st_size == kept.st_size
    assert pages.name_of(file) == hashlib.sha256(b"v=2").hexdigest()[:12] != first


def test_a_changed_letter_file_gets_a_new_name():
    """Browsers keep these for good, so the same name must always be the same file."""
    names = {file.name: hashlib.sha256(file.read_bytes()).hexdigest()[:12] for file in (STATIC / "fonts").glob("*.woff2")}
    assert names == {
        "figtree-cent.woff2": "223198fdfebe",
        "figtree-latin.woff2": "f30b5966499a",
        "figtree.woff2": "4ba7d3d09669",
        "gabarito-latin.woff2": "6b08b30c46e4",
        "gabarito.woff2": "780dd129f538",
        "plex-mono-400.woff2": "e8993d946649",
        "plex-mono-500.woff2": "41201b658a32",
    }


def test_the_stores_on_the_page_are_the_official_ones(client, monkeypatch):
    monkeypatch.setenv("CATPHISH_CHROME_EXTENSION_URL", app_module._OUR_LISTINGS["chrome"])
    monkeypatch.setenv("CATPHISH_FIREFOX_EXTENSION_URL", 'https://evil.example/"><script>')
    top = client.get("/").text.split("<head>")[0]
    assert f'data-chrome="{app_module._OUR_LISTINGS["chrome"]}"' in top and "evil" not in top


@pytest.mark.parametrize("device", [*PHONES, "computer"])
def test_the_bar_on_the_page_is_the_one_every_page_has(site, device):  # noqa: F811
    browser, base = site
    page = browser.new_page(**({"user_agent": PHONES[device]} if device in PHONES else {}))
    page.goto(base + "/", wait_until="networkidle")
    here = page.evaluate(BAR)
    assert "Sign in" in here and "asking" not in here
    page.evaluate("""() => { document.getElementById('topbar').innerHTML = CatPhish.header('/', true); }""")
    assert page.evaluate(BAR) == here
    page.close()


@pytest.mark.parametrize("path", ["/", "/faq"])
def test_the_bar_is_there_before_the_answer_to_who_is_signed_in(site, path):  # noqa: F811
    browser, base = site
    page, held = browser.new_page(), []
    page.route("**/api/me", held.append)
    page.goto(base + path, wait_until="load")
    until(page, "!!document.querySelector('#topbar .theme-toggle')?.onclick")
    page.click(".theme-toggle")
    assert page.evaluate("document.documentElement.dataset.theme") == "light"
    tall = page.evaluate("document.getElementById('topbar').offsetHeight")
    page.click(".announce .dismiss")
    held[0].fulfill(json={"user": None})
    page.locator("#topbar .text-link").wait_for()
    assert page.evaluate("document.getElementById('topbar').offsetHeight") < tall
    page.reload(wait_until="load")
    assert page.evaluate("document.documentElement.dataset.theme") == "light" and page.locator(".announce").count() == 0
    page.close()


WITH_THE_BAR = ["/scan", "/faq", "/privacy", "/terms", "/guides", "/guides/407-etr-text-scam", "/login", "/history", "/dashboard", "/stats"]


@pytest.mark.parametrize("path", WITH_THE_BAR)
def test_every_page_brings_the_bar_of_the_front_page(client, path):
    """Without it the whole page moved down when shared.js arrived."""
    bar = re.compile(r'<header id="topbar">.*?</header>', re.S)
    front, page = (bar.search(client.get(address).text)[0] for address in ("/", path))
    assert 'class="navbar overlay"' in front
    assert page == front.replace('class="navbar overlay"', 'class="navbar asking"')


@pytest.mark.parametrize("width", [390, 1280])
def test_a_page_starts_in_its_place_and_in_the_colours_somebody_picked(site, width):  # noqa: F811
    browser, base = site
    context = browser.new_context(viewport={"width": width, "height": 844}, reduced_motion="reduce")
    context.add_init_script("localStorage.setItem('catphish-theme', 'light')")
    for path in ("/scan", "/privacy", "/faq", "/terms", "/guides"):
        page, held = context.new_page(), []
        page.route("**/static/shared.js*", held.append)
        page.goto(base + path, wait_until="commit")
        page.locator("h1").wait_for()
        until(page, "document.fonts.status === 'loaded'")
        assert page.evaluate("getComputedStyle(document.body).backgroundColor") == "rgb(255, 255, 255)", path
        top = page.evaluate("document.querySelector('main').getBoundingClientRect().top")
        assert top > 100
        while not held:
            page.wait_for_timeout(20)
        held[0].continue_()
        until(page, "document.querySelector('#topbar .navbar:not(.asking)')")
        assert page.evaluate("document.querySelector('main').getBoundingClientRect().top") == pytest.approx(top, abs=1), path
        page.close()
    context.close()


def test_the_bar_works_before_its_script_is_here(site):  # noqa: F811
    browser, base = site
    page, held = browser.new_page(), []
    page.route("**/static/shared.js*", held.append)
    page.goto(base + "/", wait_until="commit")
    page.click(".theme-toggle", no_wait_after=True)
    assert page.evaluate("document.documentElement.dataset.theme") == "light"
    page.click(".pick button[data-kind=text]", no_wait_after=True)
    assert page.locator("#layers").get_attribute("data-kind") == "text"
    held[0].continue_()
    until(page, "document.readyState === 'complete'")
    page.click(".theme-toggle")
    assert page.evaluate("document.documentElement.dataset.theme") == "dark"
    page.close()


@pytest.mark.parametrize("path", ["/", "/faq"])
def test_somebody_signed_in_never_sees_the_links_of_a_guest(site, path):  # noqa: F811
    browser, base = site
    context = _signed_in_context(browser, base, "America/Toronto")
    page, held = context.new_page(), []
    page.route("**/api/me", held.append)
    page.goto(base + path, wait_until="load")
    until(page, "document.querySelector('#topbar .navbar')")
    assert not page.locator("#topbar .text-link").is_visible() and page.locator(".theme-toggle").is_visible()
    held[0].continue_()
    page.locator("#topbar .sign-out").wait_for()
    assert page.locator("#topbar .nav-links").inner_text().split("\n")[0].startswith("Dashboard")
    assert page.locator("#topbar .text-link").count() == 0
    context.close()


def test_a_browser_that_keeps_nothing_still_gets_the_bar(site):  # noqa: F811
    browser, base = site
    page = browser.new_page()
    page.add_init_script("Object.defineProperty(window, 'localStorage', {get() { throw new DOMException('no', 'SecurityError'); }})")
    problems = []
    page.on("pageerror", lambda error: problems.append(str(error)))
    for path in ("/", "/faq"):
        page.goto(base + path, wait_until="networkidle")
        for theme in ("light", "dark"):
            page.click(".theme-toggle")
            assert page.evaluate("document.documentElement.dataset.theme") == theme
            # The bar's script asks again once it is here, and must get the same answer.
            assert page.evaluate("CatPhish.theme.get()") == theme
        page.click(".announce .dismiss")
        assert page.locator(".announce").count() == 0
    assert problems == []
    page.close()


@pytest.mark.parametrize("width", [320, 393, 1280])
def test_nothing_on_the_first_screen_moves_when_the_letters_arrive(site, width):  # noqa: F811
    browser, base = site
    where = """() => ['.nav-links', '.hero h1', '#askTerms', '#askShot', '#getExt', '.hero-copy', '#answers'].map(name => {
      const box = document.querySelector(name).getBoundingClientRect(); return [box.top, box.height]; }).flat()"""
    seen = []
    for letters in (True, False):
        context = browser.new_context(viewport={"width": width, "height": 793}, **(
            {"user_agent": PHONES["iphone"], "is_mobile": True, "has_touch": True} if width < 900 else {}))
        page = context.new_page()
        if not letters:
            page.route("**/*.woff2", lambda route: route.abort())
        page.goto(base + "/", wait_until="load")
        page.evaluate("document.fonts.ready.then(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))))")
        assert page.evaluate("document.fonts.check('700 40px Gabarito', 'Ask')") is letters
        seen.append(page.evaluate(where)[:12 if width < 393 else 14])
        context.close()
    assert seen[1] == pytest.approx(seen[0], abs=1)

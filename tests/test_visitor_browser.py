"""Who a website sees when we open a link, and when a visit counts as having
seen the page. In a real browser, on pages served from this machine. Skipped
where Chromium isn't installed."""

import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from threadline import outcome, profiles, sandbox

WORDS = "<p>Our spring sale starts on Monday in every store and online.</p>"
PAGES = {
    "/page": (200, WORDS + "<iframe src='http://127.0.0.1:{port}/frame'></iframe><script>fetch('/data')</script>"),
    "/ordinary": (200, WORDS),
    "/refused": (403, "<title>Access Denied</title>" + WORDS),
    "/gone": (404, WORDS),
    "/busy": (999, WORDS),
    "/denied": (200, "<title>Access Denied</title>" + WORDS),
    "/empty": (200, ""),
    "/one-word": (200, "<p>Loading</p>"),
    "/picture": (200, "<img src='/letter.png' alt=''>"),
    "/moved-picture": (200, WORDS + "<img src='/go'><iframe src='/go'></iframe>"),
    # A page that asks for a password is a page, whatever status it sends.
    "/trap": (404, "<form><input type=password name=password></form>"),
    # Many pages are put together by their scripts.
    "/slow": (200, "<body></body><script>setTimeout(() => {{ document.body.innerHTML = '" + WORDS + "' }}, 3200)</script>"),
    # A page that is busy for two seconds at a time, with a hundred fields.
    "/busy-form": (200, WORDS + "<input name=q>" * 100 + "<input id=card-number><script>setInterval(() => {{"
                        "const end = Date.now() + 2000; while (Date.now() < end); }}, 10)</script>"),
    # Pages that try to hide what they ask for.
    "/renamed": (200, WORDS + "<img name=body><img name=title><form name=querySelectorAll><input name=shadowRoot>"
                       "<input name=shadowRoot><input name=localName><input name=pass-word></form>"),
    "/own-answers": (200, WORDS + "<iframe></iframe><input type=password><script>Document.prototype.querySelectorAll ="
                          " () => []; Element.prototype.getAttribute = () => ''; Object.defineProperty(HTMLElement.prototype,"
                          " 'innerText', {{get: () => ''}}); Object.defineProperty(document, 'title', {{get: () => 'x'}});</script>"),
    "/shadow": (200, WORDS + "<div></div><script>const root = document.querySelector('div').attachShadow({{mode: 'open'}});"
                     "root.innerHTML = '<span></span>'; root.querySelector('span').attachShadow({{mode: 'open'}}).innerHTML ="
                     " '<input placeholder=CVV>';</script>"),
    # Words with a "pin", a "sin" or an "ssn" inside, and boxes nobody types into.
    "/shop": (200, WORDS + "<input name=business_name><input placeholder='Shipping address'><input id=AppInput>"
                   "<input type=checkbox name=card><input type=hidden name=password><input type=radio name=pin>"),
    "/pay": (200, WORDS + "<input placeholder='Card number'><input name=userPIN1><input type=tel id=SIN_number>"
                  "<input placeholder='Social insurance number'><input name=OTPInput>"),
    "/heavy": (200, "<style>@font-face {{font-family: own; src: url(/own.woff2)}} p {{font-family: own}}</style>"
                    "<video src=/film.mp4 preload=auto></video><img src=/letter.png>" + WORDS),
    # Pages that send the browser on: to one they made, and to one that won't open.
    "/made": (200, "<script>location.replace(URL.createObjectURL(new Blob(['" + WORDS + "<input type=password>'],"
                   " {{type: 'text/html'}})))</script>"),
    "/dead-end": (200, WORDS + "<script>location.replace('http://localhost:9/')</script>"),
    # A check for a real browser: an error first, then the page.
    "/check": (403, "<title>One moment</title><script>document.cookie='ok=1'; location.reload()</script>"),
}


class _Server(BaseHTTPRequestHandler):
    seen: list = []

    def do_GET(self):
        type(self).seen.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
        if self.path == "/go":
            self.send_response(302)
            self.send_header("Location", "/page")
            self.end_headers()
            return
        status, body = PAGES.get(self.path, (200, WORDS))
        if self.path == "/check" and "ok=1" in self.headers.get("Cookie", ""):
            status, body = 200, WORDS
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.format(port=self.server.server_port).encode())

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def visits():
    """Every page's result, the headers each visitor sent, and the version."""
    if not sandbox._PLAYWRIGHT_AVAILABLE:
        pytest.skip("playwright isn't installed here")
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Server)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    patch = pytest.MonkeyPatch()
    patch.setattr(sandbox, "_WORKER", True)    # as on the live site
    patch.setattr(sandbox, "public_address", lambda host: True)
    patch.setattr(sandbox, "host_problem", lambda host: "")

    async def run():
        async with sandbox.async_playwright() as playwright:
            try:
                browser = await playwright.chromium.launch()
            except sandbox.PlaywrightError:
                return None
            version, headers, results = browser.version, {}, {}

            async def visit(path, profile=profiles.DESKTOP):
                return await sandbox.detonate(f"http://localhost:{server.server_port}{path}", 8000,
                                              browser=browser, profile=profile)
            for profile in (profiles.DESKTOP, profiles.MOBILE):
                _Server.seen = []
                await visit("/go", profile)
                headers[profile.name] = [hit for hit in _Server.seen if hit[0] != "/favicon.ico"]
            for path in (*PAGES, "/go"):
                _Server.seen = []
                results[path] = {**await visit(path), "asked_for": {hit[0] for hit in _Server.seen}}
            await browser.close()
            return results, headers, version

    try:
        found = asyncio.run(run())
    finally:
        patch.undo()
        server.shutdown()
        server.server_close()
    if found is None:
        pytest.skip("Chromium isn't installed here")
    return found


def test_the_browser_we_say_we_are_is_the_one_we_run(visits):
    assert visits[2].split(".")[0] == profiles.CHROME, "update CHROME in threadline/profiles.py"


def test_no_request_says_headless(visits):
    for name, hits in visits[1].items():
        assert {path for path, _ in hits} >= {"/go", "/page", "/frame", "/data"}, name
        for path, headers in hits:
            assert "headless" not in str(headers).lower(), (name, path, headers)


def test_the_desktop_names_the_same_chrome_everywhere(visits):
    for path, headers in visits[1]["desktop"]:
        assert f"Chrome/{profiles.CHROME}.0.0.0" in headers["user-agent"], path
        assert f'"Google Chrome";v="{profiles.CHROME}"' in headers["sec-ch-ua"], path
        assert headers["sec-ch-ua-platform"] == '"Windows"' and headers["sec-ch-ua-mobile"] == "?0"
    assert visits[1]["desktop"][0][1]["accept-language"] == "en-US,en;q=0.9"


def test_the_iphone_sends_no_chrome_headers(visits):
    for path, headers in visits[1]["mobile"]:
        assert "iPhone" in headers["user-agent"], path
        assert not [name for name in headers if name.startswith("sec-ch-")], (path, headers)


@pytest.mark.parametrize("path, fields", [
    ("/trap", ["password"]), ("/busy-form", ["card", "cardnumber"]), ("/renamed", ["password"]),
    ("/own-answers", ["password"]), ("/shadow", ["cvv"]), ("/ordinary", []), ("/shop", []),
    ("/pay", ["card", "cardnumber", "otp", "pin", "sin", "socialinsurance"])])
def test_a_page_cannot_hide_what_it_asks_for(visits, path, fields):
    result = visits[0][path]
    assert result["credential_fields"] == fields and result["has_password_field"] == ("password" in fields)
    assert not result["unread"] and result["title"] != "x"


def test_a_page_made_in_the_browser_keeps_the_name_of_its_website(visits):
    result = visits[0]["/made"]
    assert result["landed_on"] == "localhost" and result["credential_fields"] == ["password"]


def test_only_the_links_own_redirects_are_named(visits):
    assert [(hop["status"], hop["to"]) for hop in visits[0]["/go"]["redirects"]] == [(302, "/page")]
    assert "/go" in visits[0]["/moved-picture"]["asked_for"] and not visits[0]["/moved-picture"]["redirects"]


def test_words_do_not_wait_for_fonts_and_films(visits):
    assert {"/heavy", "/letter.png"} <= visits[0]["/heavy"]["asked_for"] <= {"/heavy", "/letter.png", "/favicon.ico"}


@pytest.mark.parametrize("path", ["/ordinary", "/trap", "/slow", "/check", "/busy-form", "/own-answers", "/heavy"])
def test_a_real_page_counts_as_seen(visits, path):
    result = visits[0][path]
    assert outcome._viewed(result), result


@pytest.mark.parametrize("path, said", [
    ("/refused", "error page (403)"), ("/gone", "error page (404)"), ("/busy", "error page (999)"),
    ("/denied", "error page"), ("/empty", "nothing we could read"),
    ("/one-word", "nothing we could read"), ("/picture", "nothing we could read"),
    ("/dead-end", "nothing we could read")])
def test_an_error_page_or_an_empty_one_does_not(visits, path, said):
    result = visits[0][path]
    assert result["error"] == "" and not outcome._viewed(result), result
    assert said in result["observations"][0]


def test_a_check_for_real_browsers_ends_with_the_page_status(visits):
    assert visits[0]["/check"]["status"] == 200

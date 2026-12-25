"""Who a website sees when we open a link, and when a visit counts as having
seen the page. In a real browser, on pages served from this machine. Skipped
where Chromium isn't installed."""

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

import pytest

from threadline import clickfix, outcome, profiles, sandbox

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
    # Words with a "pin", a "sin" or an "ssn" inside.
    "/shop": (200, WORDS + "<input name=business_name><input placeholder='Shipping address'><input id=AppInput>"
                   "<input type=hidden name=access_number>"),
    "/pay": (200, WORDS + "<input placeholder='Card number'><input name=userPIN1><input type=tel id=SIN_number>"
                  "<input placeholder='Social insurance number'><input name=OTPInput>"),
    "/heavy": (200, "<style>@font-face {{font-family: own; src: url(/own.woff2)}} p {{font-family: own}}</style>"
                    "<video src=/film.mp4 preload=auto></video><img src=/letter.png>" + WORDS),
    # Pages that send the browser on: to one they made, and to one that won't open.
    "/made": (200, "<script>location.replace(URL.createObjectURL(new Blob(['" + WORDS + "<input type=password>'],"
                   " {{type: 'text/html'}})))</script>"),
    "/dead-end": (200, WORDS + "<script>location.replace('http://localhost:9/')</script>"),
    # It asks for a password, then hides that before the words arrive.
    "/gone-again": (200, "<input type=password><script>setTimeout(() => {{ document.body.innerHTML = '" + WORDS + "' }}, 3500)</script>"),
    "/long-title": (200, "<title>" + "A" * 1_000_100 + "</title>" + WORDS),
    # A name that takes a careless reader seconds, next to the box that matters.
    "/long-name": (200, WORDS + "<input name=" + "1" * 120_000 + "a><input type=password>"),
    "/huge-name": (200, WORDS + "<input id=big><input type=password><script>"
                        "document.querySelector('#big').setAttribute('name', '1'.repeat(6e6))</script>"),
    "/long-text": (200, "<body><script>document.body.append('\\x01'.repeat(2e6) + ' Expires today')</script>"),
    "/long-start": (200, "<p></p><p>To confirm you are human, press Windows + R, then Ctrl + V to paste the verification code, and"
                         " press Enter.</p><script>document.querySelector('p').append('some words '.repeat(5e4))</script>"),
    # The same steps, waiting for a click after a long pile of other things.
    "/long-source": (200, WORDS + "<i></i>" * 100_000 + "<div hidden><p>To confirm you are human, press Windows + R, then Ctrl"
                          " + V to paste the verification code, and press Enter.</p></div>"),
    # All of it is more than a browser can give, and asking for it would take the time for everything else.
    "/hidden-pile": (200, "<p>To confirm you are human, press Windows + R, then Ctrl + V to paste the verification code, "
                          "and press Enter.</p><div hidden></div><script>const pile = '&'.repeat(3e7); for (let i = 0; i < 16; i++)"
                          " document.querySelector('div').append(pile, document.createElement('i'));</script>"),
    "/many-hosts": (200, WORDS + "<input type=password><div></div><script>const root = document.querySelector('div');"
                         "for (let i = 0; i < 3000; i++) root.append(document.createElement('b'));"
                         "root.attachShadow({{mode: 'open'}}).innerHTML = '<input name=cvv>';</script>"),
    "/drawing.svg": (200, "<svg xmlns='http://www.w3.org/2000/svg'><foreignObject width='800' height='800'><body"
                          " xmlns='http://www.w3.org/1999/xhtml'><p>Verify your account to keep using our services.</p>"
                          "<input type='password'/></body></foreignObject></svg>"),
    "/no-body": (200, "<p>Verify your account to keep using our services.</p><input type=password><script>const old ="
                      " document.body; document.documentElement.append(...old.children); old.remove()</script>"),
    # A check for a real browser: an error first, then the page.
    "/check": (403, "<title>One moment</title><script>document.cookie='ok=1'; location.reload()</script>"),
    # A page that asks its windows and workers who is visiting, and sends back what they say.
    "/windows": (200, WORDS + """<script>
const source = "self.look = async () => {{ const d = navigator.userAgentData; return {{ua: navigator.userAgent,"
  + " brands: d && d.brands, more: d && await d.getHighEntropyValues(['fullVersionList', 'platformVersion',"
  + " 'uaFullVersion', 'platform', 'architecture', 'bitness', 'model', 'wow64'])}}; }};";
const code = text => URL.createObjectURL(new Blob([source + text]));
eval(source);
window.open('/from-a-window');
const blank = window.open('about:blank');
new blank.WebSocket('ws://' + location.host + '/socket-from-a-window');
setTimeout(() => new blank.WebSocket('ws://' + location.host + '/socket-from-a-window'), 300);
const answers = [look(),
  new Promise(done => setTimeout(() => {{ blank.eval(source); blank.look().then(done); }}, 1200)),
  new Promise(done => {{ new Worker(code("new Worker('http://" + location.host + "/inner-worker'); look().then(postMessage)")).onmessage = e => done(e.data); }}),
  self.SharedWorker ? new Promise(done => {{
    const shared = new SharedWorker(code('onconnect = e => look().then(v => e.ports[0].postMessage(v))'));
    shared.port.onmessage = e => done(e.data);
  }}) : null];
answers.push(blank.navigator.userAgent);
Promise.all(answers).then(all => fetch('/report?' + encodeURIComponent(JSON.stringify(all))));
</script>"""),
}


# These keep the browser busy on purpose, so each gets it for itself.
ALONE = ("/busy-form", "/long-title", "/long-name", "/huge-name", "/long-text", "/long-start", "/long-source", "/hidden-pile",
         "/many-hosts")
_ID = "a1b2c3d4-e5f6-4789-8012-3456789abcde"
# A box, and what it asks for. The way scam pages and real sign-in pages write it.
BOXES = {
    "type=password name=loginfmt": "password", "name=passwd": "passwd", "name=userPassword1": "password",
    "name=user_pwd": "pwd", "name=pass-word": "password", "type=tel name=cardNumber": "card cardnumber",
    "placeholder='Card number'": "card cardnumber", "name=card_no": "card", "name=cardno": "card",
    "name=debitcard": "card", "name=n autocomplete=cc-number": "ccnumber", "name=c autocomplete=cc-csc": "cccsc",
    "name=cvv2": "cvv", "name=cardCvc": "card cvc", "name=c-v-v": "cvv", "name=ssn": "ssn", "name=SSN1": "ssn",
    "name=ssnLast4": "ssn", "placeholder='Social Security Number'": "socialsecurity", "name=sin": "sin",
    "placeholder='Social Insurance Number (SIN)'": "sin socialinsurance", "name=SIN_number": "sin", "name=userSIN": "sin",
    "name=sinnumber": "sin", "type=tel name=pin": "pin", "name=atm_pin": "pin", "name=atmpin": "pin",
    "name=cardPIN": "card pin", "name=pincode": "pin", "placeholder='Enter your 4-digit PIN'": "pin", "name=otp": "otp",
    "name=otpcode": "otp", "name=smsotp": "otp", "name=OTPInput": "otp pin", "autocomplete=one-time-code": "onetimecode",
    "name=mfa_code": "mfa", "id=2fa": "2fa", "name=iban": "iban", "name=routingNumber": "routing",
    "placeholder='Account number'": "accountnumber", "type=hidden name=pin": "pin",
    **{f"name={name}": "pin" for name in (
        "pininput", "pinbox", "pinfield", "pinconfirm", "pinverify", "pindigit1", "pinentry", "pin4digit", "PIN1Code",
        "PINcode", "PINInput", "userPIN", "p-i-n", "pinverification", "pinhash", "LOGINPINAREA",
        # With the letters of an ordinary word around it, or one next to it.
        "pin_key", "pin_form", "pin_four", "pin_folio", "pinfob", "pin_s1", "pins1", "atm_pins", "access_pin", "business_pin",
        "addressPinInput", "users_pin", "securityPinGrid", "loyalty_pin_grid", "loyaltypingrid", "pinput")},
    "name=PINgültig": "pin", "name=PINgénérateur": "pin", "placeholder='Votre PINgénéré'": "pin",
    "name=acces_sin": "sin", "name=acces_ssn": "ssn", "name=otp_ins": "otp pin", "placeholder='PINs eingeben'": "pin",
    # With a random id or the time next to it.
    **{f"name={name}": field for field in ("pwd", "passwd", "card", "cvc", "cvv", "mfa", "2fa", "pin")
       for name in (f"{field}-{_ID}", f"{_ID}-{field}", f"{field}_1734420000", f"{field}1734420000", f"{field}-8f114c22")},
    **{f"name={name}": "ssn" for name in (
        "ssnlast4", "SSNlast4", "ssnfull", "ssninput", "ssnfield", "ssnpart1", "ssnconfirm", "ssndigits", "s-s-n")},
    **{f"name={name}": "sin" for name in ("sininput", "sinfield", "sinfull", "sinlast3", "sinconfirm", "s-i-n")},
    "name=OTPcode": "otp", "name=o-t-p": "otp", "name=2-fa": "2fa", "name=2_fa_code": "2fa", "name=m-f-a": "mfa",
    "name=i-b-a-n": "iban", "name=r-o-u-t-i-n-g": "routing", "name=c-a-r-d": "card",
    # Ordinary boxes.
    "name=shipping_address": "", "name=business_name": "", "id=storeFilters_business": "", "id=HomepageLocationsAppInput": "",
    "name=Advertising": "", "placeholder='Shopping for something?'": "", "name=typing": "", "name=single": "",
    "id=choose-1-option-information-is-missing": "",
    "id=cmp-questions__input": "", "placeholder='Opinion (not published)'": "", "type=email name=email": "",
    "placeholder=\"What's in your area?\"": "", "placeholder='Trouver un magasin'": "", "placeholder='Start typing your address'": "",
    "id=email-5b2fa605-8f11-4c22-9d1a-2fa05b2fa605": "", "id=x-5b2fa6058f114c229d1a2fa05b2fa605": "",
    **{f"name={name}": "" for name in (
        "shopInput", "addressInput", "businessInfo", "shipInformation", "access-number", "className", "sessionNumber",
        "signup-input", "stepIndex", "topInterest", "zipInfo", "singleBox", "housingType", "member_since", "news-industry")},
}


# One of everything that the source of a page can have.
SOURCE = """<!doctype html><html><head><title>One &amp; two &lt;three&gt;</title><style>a > b {color: red}</style>
<script>if (a<b&&c>d) navigator.clipboard.writeText("mshta http://x.example/a")</script></head><body class="x y" data-a='"q"'>
<p title="a > b &amp; <c>">Press<b>Win</b>+<b>R</b>then <i>paste</i><!-- an <b>old part</b> -->it<br>and press<kbd>Enter</kbd></p>
<textarea>1 &lt; 2</textarea><button data-clipboard-text="mshta http://x.example/a">Copy</button><noscript><p>Turn it on</p></noscript>
<iframe srcdoc="&lt;p>Hi&lt;/p>">old <b>browser</b></iframe><template><p>In <b>here</b></p></template><svg><text>pic</text></svg>
<xmp><b>raw</b></xmp><select><option>one<option>two</select><table><tr><td>1<td>2</table>the end</body></html>"""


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
        self.send_header("Content-Type", "image/svg+xml" if self.path.endswith(".svg") else "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.format(port=self.server.server_port).encode())

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def visits():
    """Every page's result, the headers each visitor sent, and the version."""
    if not sandbox._PLAYWRIGHT_AVAILABLE:
        pytest.skip("playwright isn't installed here")
    servers = []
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
                """What we saw, and what the page asked its server for. Each visit gets a server of its own."""
                own = type("Own", (_Server,), {"seen": []})
                servers.append(server := ThreadingHTTPServer(("127.0.0.1", 0), own))
                threading.Thread(target=server.serve_forever, daemon=True).start()
                result = await sandbox.detonate(f"http://localhost:{server.server_port}{path}", 8000,
                                                browser=browser, profile=profile)
                return result, own.seen

            for profile in (profiles.DESKTOP, profiles.MOBILE):
                headers[profile.name] = [hit for hit in (await visit("/go", profile))[1] if hit[0] != "/favicon.ico"]

            some = asyncio.Semaphore(4)

            async def keep(path):
                async with some:
                    result, hits = await visit(path)
                    results[path] = {**result, "asked_for": {hit[0] for hit in hits}}

            await asyncio.gather(*(keep(path) for path in (*PAGES, "/go") if path not in ALONE))
            for path in ALONE:
                await keep(path)
            page = await browser.new_page()
            for box in BOXES:
                await page.set_content(f"{WORDS}<input {box}>")
                seen: dict = {}
                await sandbox._ask(page, seen.update)
                results[box] = " ".join(sorted(seen["asks"]))
            await page.set_content(SOURCE)
            await page.evaluate("""document.querySelector('template').content.append('in a template');
                                   document.querySelector('kbd').after('', 'right away');""")
            await sandbox._ask(page, seen.update)
            results["source"] = seen["html"], await page.evaluate("document.documentElement.outerHTML")
            # With no time to look through all of the boxes, or all of the source.
            read = sandbox._READ
            patch.setattr(sandbox, "_READ", read.replace("late(4000)", "true"))
            results["no time"], _ = await visit("/many-hosts")
            results["no time for its parts"], _ = await visit("/shadow")
            patch.setattr(sandbox, "_READ", read.replace("late(2000)", "true"))
            results["no time for the source"], _ = await visit("/ordinary")
            await browser.close()
            return results, headers, version

    try:
        found = asyncio.run(run())
    finally:
        patch.undo()
        for server in servers:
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
    ("/trap", ["password"]), ("/busy-form", ["card", "cardnumber"]), ("/renamed", ["password"]), ("/long-name", ["password"]),
    ("/huge-name", ["password"]),
    ("/own-answers", ["password"]), ("/shadow", ["cvv"]), ("/ordinary", []), ("/shop", []),
    ("/pay", ["card", "cardnumber", "otp", "pin", "sin", "socialinsurance"])])
def test_a_page_cannot_hide_what_it_asks_for(visits, path, fields):
    result = visits[0][path]
    assert result["credential_fields"] == fields and result["has_password_field"] == ("password" in fields)
    assert not result["unread"] and result["title"] != "x"


@pytest.mark.parametrize("box", BOXES)
def test_a_box_for_a_secret_is_told_from_an_ordinary_one(visits, box):
    assert visits[0][box] == BOXES[box]


def test_the_source_we_put_together_says_what_the_browsers_own_does(visits):
    ours, own = visits[0]["source"]
    for text in (clickfix._all_text, lambda markup: markup):
        ours_read, own_read = (clickfix._plain(text(markup), 300_000) for markup in (ours, own))
        if text is clickfix._all_text:
            assert ours_read == own_read and "in a template" in ours_read and "a<b&&c>d" not in ours_read
            assert "enter right away" in ours_read
        for part in ("navigator.clipboard.writetext", "data-clipboard-text", "mshta http://x.example/a"):
            assert (part in ours_read) == (part in own_read), part
    assert "<" not in ours.split("title=")[1].split('"')[1]


@pytest.mark.parametrize("path, level", [("/hidden-pile", "likely"), ("/long-start", "likely"), ("/long-source", "maybe")])
def test_a_pile_of_text_does_not_hide_the_steps(visits, path, level):
    assert visits[0][path]["run_command"] == level and not visits[0][path]["unread"]


def test_a_page_too_big_to_look_through_still_tells_what_it_shows_first(visits):
    assert visits[0]["/many-hosts"]["credential_fields"] == ["cvv", "password"] and not visits[0]["/many-hosts"]["unread"]
    assert visits[0]["no time"]["credential_fields"] == ["password"] and visits[0]["no time"]["unread"]
    assert all(visits[0]["no time for " + what]["unread"] for what in ("its parts", "the source"))


@pytest.mark.parametrize("path", ["/drawing.svg", "/no-body"])
def test_a_page_without_a_body_of_its_own_is_read(visits, path):
    assert visits[0][path]["urgent_text"] == "verify your account" and visits[0][path]["has_password_field"]
    assert visits[0][path]["text_length"] == 47


def test_what_a_page_asked_for_is_not_forgotten(visits):
    result = visits[0]["/gone-again"]
    assert result["has_password_field"] and outcome._viewed(result)


def test_a_huge_title_is_cut(visits):
    assert len(visits[0]["/long-title"]["title"]) == 300
    assert visits[0]["/long-text"]["text_length"] <= 300_000
    assert visits[0]["/long-text"]["urgent_text"] == "expires today"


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


def test_the_desktop_names_the_brands_our_browser_does():
    # What the browser we run says on its own, with its headless name made
    # Chrome's, is the list the desktop visitor gives, in the same order.
    async def run():
        if not sandbox._PLAYWRIGHT_AVAILABLE:
            return None
        async with sandbox.async_playwright() as playwright:
            try:
                browser = await playwright.chromium.launch()
            except sandbox.PlaywrightError:
                return None
            try:
                page = await browser.new_page()
                # A page on localhost, where the browser shares these names.
                await page.route("http://localhost/", lambda route: route.fulfill(
                    status=200, content_type="text/html", body="<p>brands</p>"))
                await page.goto("http://localhost/")
                return await page.evaluate("navigator.userAgentData.brands")
            finally:
                await browser.close()

    own = asyncio.run(run())
    if own is None:
        pytest.skip("Chromium isn't installed here")
    named = [{"brand": "Google Chrome" if b["brand"] == "HeadlessChrome" else b["brand"],
              "version": b["version"]} for b in own]
    assert named == profiles.BRANDS, "update BRANDS in threadline/profiles.py"


def test_every_page_result_passes_the_check_on_worker_replies(visits):
    # On the live site these results come back from the browser worker, and
    # the app refuses any reply whose fields it doesn't expect.
    from threadline import browser_rpc
    for path in PAGES:
        result = {k: v for k, v in visits[0][path].items() if k != "asked_for"}
        template = {**sandbox._blank_result(), "url": result["url"],
                    "profile": result["profile"], "via_proxy": result["via_proxy"]}
        reply = json.loads(json.dumps(result))
        assert browser_rpc._check_result(reply, result["url"], template) == reply, path


def test_the_desktop_gives_the_full_versions_our_browser_does():
    # Checks the desktop visitor's full versions against the browser we run.
    async def run():
        if not sandbox._PLAYWRIGHT_AVAILABLE:
            return None
        async with sandbox.async_playwright() as playwright:
            try:
                browser = await playwright.chromium.launch()
            except sandbox.PlaywrightError:
                return None
            try:
                ask = "navigator.userAgentData.getHighEntropyValues(['fullVersionList', 'uaFullVersion'])"
                route = ("http://localhost/", lambda route: route.fulfill(
                    status=200, content_type="text/html", body="<p>versions</p>"))
                own_page = await browser.new_page()
                await own_page.route(*route)
                await own_page.goto("http://localhost/")
                own = await own_page.evaluate(ask)
                context = await browser.new_context(**profiles.context_options(profiles.DESKTOP))
                page = await context.new_page()
                cdp = await context.new_cdp_session(page)
                await cdp.send("Emulation.setUserAgentOverride", profiles.user_agent_override(profiles.DESKTOP))
                await page.route(*route)
                await page.goto("http://localhost/")
                return own, await page.evaluate(ask), browser.version
            finally:
                await browser.close()

    found = asyncio.run(run())
    if found is None:
        pytest.skip("Chromium isn't installed here")
    own, ours, version = found
    named = [{"brand": "Google Chrome" if b["brand"] == "HeadlessChrome" else b["brand"],
              "version": b["version"]} for b in own["fullVersionList"]]
    assert ours["fullVersionList"] == named, "update CHROME_FULL in threadline/profiles.py"
    assert ours["uaFullVersion"] == version == profiles.CHROME_FULL


@pytest.mark.parametrize("profile", [profiles.DESKTOP, profiles.MOBILE], ids=lambda profile: profile.name)
def test_the_windows_and_workers_a_page_starts_say_what_the_page_says(profile):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Server)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    patch = pytest.MonkeyPatch()
    patch.setattr(sandbox, "_WORKER", True)    # as on the live site
    patch.setattr(sandbox, "public_address", lambda host: True)

    async def run():
        if not sandbox._PLAYWRIGHT_AVAILABLE:
            return None
        async with sandbox.async_playwright() as playwright:
            try:
                browser = await playwright.chromium.launch(args=sandbox._LAUNCH_ARGS)
            except sandbox.PlaywrightError:
                return None
            _Server.seen = []
            await sandbox.detonate(f"http://localhost:{server.server_port}/windows", 8000, browser=browser,
                                   profile=profile)
            await browser.close()
            return _Server.seen

    try:
        seen = asyncio.run(run())
    finally:
        patch.undo()
        server.shutdown()
        server.server_close()
    if seen is None:
        pytest.skip("Chromium isn't installed here")
    asked = {path for path, _ in seen}
    assert "/inner-worker" in asked
    assert "headless" not in str(seen).lower()
    assert "/from-a-window" not in asked and "/socket-from-a-window" not in asked
    [report] = [path for path in asked if path.startswith("/report?")]
    page, window, worker, shared, first_look = json.loads(unquote(report.split("?", 1)[1]))
    assert "Headless" not in json.dumps(page)
    assert page["ua"] == profile.user_agent and first_look == profile.user_agent
    wrong = {path for path, headers in seen if headers["user-agent"] != profile.user_agent}
    # Not right yet on a phone: a worker that a worker starts.
    assert wrong == (set() if profile.client_hints else {"/inner-worker"})
    assert window == page
    assert shared in (None, page)
    if profile.client_hints:
        assert page["brands"] == profiles.BRANDS and page["more"]["platformVersion"] == "15.0.0"
        assert worker == page
    else:
        assert worker["ua"] == page["ua"]

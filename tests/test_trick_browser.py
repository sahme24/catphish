"""Where the picture of a page shows the boxes that ask for a secret, in a real
browser on invented pages served from this machine. Every box has a colour of
its own, so the numbers can be compared with the picture itself. Skipped where
Chromium isn't installed."""

import asyncio
import base64
import io
import threading
import time
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from threadline import browser_rpc, browser_worker, profiles, sandbox

PIL = pytest.importorskip("PIL.Image")
from PIL import ImageChops  # noqa: E402

COLOURS = {"card": (255, 0, 255), "cvv": (0, 160, 0), "password": (0, 0, 255), "sin": (255, 0, 0)}
PHONE = "<meta name=viewport content='width=device-width, initial-scale=1'>"
WORDS = "<h1>Parcel desk</h1><p>Pay the small fee below and we will bring your parcel tomorrow.</p>"


def box(kind, names, style=""):
    r, g, b = COLOURS[kind]
    return (f"<input {names} style='all:unset;display:block;box-sizing:border-box;width:240px;height:44px;margin:12px 30px;"
            f"background:rgb({r},{g},{b});{style}'>")


CARD, CVV, PASSWORD, SIN = (box("card", "name=cardNumber"), box("cvv", "name=cvv"),
                            box("password", "type=password name=pw"), box("sin", "aria-label='Social insurance number'"))


def gap(height):
    return f"<div style='height:{height}px;background:linear-gradient(#eee,#ccc)'>.</div>"


def page(body, head=PHONE, attrs=""):
    return (f"<!doctype html><html {attrs}><head><title>Parcel desk</title>{head}<style>body{{margin:0;font:16px sans-serif}}"
            f"</style></head><body>{WORDS}{body}</body></html>")


BANNER = "<div style='position:fixed;left:0;right:0;bottom:0;height:{}px;background:#fc0;z-index:9'>We use cookies</div>"
PAGES = {
    "/first": page(CARD + gap(2000)),
    "/below": page(gap(1000) + CARD + gap(2000)),
    "/far": page(gap(4000) + CARD + gap(2000)),
    "/three": page(SIN + CARD + CVV + gap(300)),
    "/three-below": page(gap(850) + CARD + "<p>And</p>" + CVV + "<p>Then</p>" + SIN + gap(900)),
    "/end-of-page": page(gap(1000) + CARD),
    "/over-the-edge": page(gap(715) + CARD + gap(900)),
    "/twice": page(gap(100) + CARD + gap(50) + box("card", "name=cardNumber2", "background:#ff0") + gap(100)),
    # Nothing here is something a person sees.
    "/decoys": page("".join(box("card", "name=cardNumber", style) for style in (
        "display:none", "visibility:hidden", "opacity:0", "opacity:0.05", "width:1px;height:1px", "height:8px",
        "position:absolute;left:-999px", "position:absolute;left:5000px", "clip-path:inset(100%)"))
        + "<div style='opacity:0'>" + PASSWORD + "</div><div style='height:0;overflow:hidden'>" + CVV + "</div>"
        + "<input type=hidden name=cardNumber><input name=q style='width:200px;height:30px'>" + gap(300)),
    "/decoys-sideways": page("<div style='width:900px;height:9px'></div>" + gap(700) + "<div style='opacity:0'>" + PASSWORD
                             + "</div><div style='height:0;overflow:hidden'>" + CVV + "</div>" + gap(900)),
    "/decoys-rtl": page("<div style='width:900px;height:9px'></div>" + gap(700) + "<div style='height:0;overflow:hidden'>" + CVV
                        + "</div>" + gap(900), attrs="dir=rtl"),
    "/sideways-after-decoy": page("<div style='width:1500px;height:9px'></div>" + gap(100) + "<div style='height:0;overflow:hidden'>" + CVV
                                  + "</div>" + gap(850) + CARD + gap(1000)),
    "/decoys-and-one": page(box("password", "name=cardNumber", "opacity:0") + box("password", "name=cvv", "position:absolute;left:-999px")
                            + gap(300) + CARD + gap(300)),
    "/shadow": page(gap(200) + "<div id=a></div>" + gap(400) + "<script>const one = document.querySelector('#a').attachShadow({mode:'open'});"
                    "one.innerHTML = '<section></section>'; one.querySelector('section').attachShadow({mode:'open'}).innerHTML = `"
                    + CARD + "`;</script>"),
    "/wide": page(gap(500) + CARD + gap(2000), head=""),
    "/wide-below": page(gap(2600) + CARD + gap(2000), head=""),
    "/header": page("<div style='position:sticky;top:0;height:70px;background:#0cc;z-index:5'>Menu</div>" + gap(900) + CARD + gap(900)),
    "/header-far": page("<div style='position:sticky;top:0;height:70px;background:#0cc;z-index:5'>Menu</div>" + gap(3000) + CARD + gap(900)),
    "/moves-once": page("<div id=late></div>" + gap(300) + CARD + gap(900)
                        + "<script>setTimeout(() => late.style.height = '333px', 1000)</script>"),
    "/never-still": page("<div id=on></div>" + gap(100) + CARD + gap(2000) + "<script>let n = 0; setInterval(() => "
                         "{on.style.height = (n = (n + 17) % 400) + 'px'}, 15)</script>"),
    "/on-resize": page("<div id=on></div>" + gap(1000) + CARD + gap(2000) + "<script>addEventListener('resize', () => "
                       "{on.style.height = '200px'})</script>"),
    "/right-to-left": page(gap(200) + CARD + gap(1000), attrs="dir=rtl lang=ar"),
    "/right-to-left-below": page(gap(900) + CARD + gap(1000), attrs="dir=rtl lang=ar"),
    "/right-to-left-wide": page("<div style='width:900px;height:9px'></div>" + gap(200) + CARD + gap(1000), attrs="dir=rtl"),
    "/right-to-left-wide-below": page("<div style='width:900px;height:9px'></div>" + gap(1200) + CARD + gap(1000), attrs="dir=rtl"),
    "/sideways": page("<div style='width:900px;height:9px'></div>" + gap(900) + CARD + gap(1000)),
    "/zoomed": page(gap(400) + CARD + gap(1000), attrs="style='zoom:1.4'"),
    "/scaled": page("<div style='transform:scale(.8);transform-origin:0 0'>" + gap(1100) + CARD + "</div>" + gap(1000)),
    "/scrolled-down": page(gap(900) + CARD + gap(1000) + "<script>scrollTo(0, 700)</script>"),
    "/smooth": page(gap(3000) + CARD + gap(1000), attrs="style='scroll-behavior:smooth'"),
    "/banner": page(gap(560) + CARD + gap(2000) + BANNER.format(250)),
    "/banner-all": page(gap(200) + CARD + gap(2000) + "<div style='position:fixed;inset:0;background:#fc0;z-index:9'>We use cookies</div>"),
    "/own-scroll": page("<div style='position:fixed;inset:0;overflow:auto;background:#fff'>" + gap(1800) + CARD + gap(700) + "</div>"),
    "/window": page(gap(3000) + "<div style='position:fixed;left:20px;right:20px;top:120px;height:300px;background:#fff'>" + CARD + "</div>"),
    "/label-on-top": page("<div style='position:relative'>" + CARD + "<label style='position:absolute;left:40px;top:12px;width:200px;height:30px'>"
                          "Card number</label></div>" + gap(400)),
    "/no-box": page("<input name=q placeholder=Search>" + gap(2000)),
    "/ordinary": page("".join(f"<input {names} style='display:block;width:250px;height:40px'>" for names in (
        "name=giftCardNumber", "placeholder='Library card number'", "placeholder='Name on card'", "name=cardExpiry",
        "placeholder='PIN code' name=postal", "name=promo_code", "name=accountNumber", "name=business",
        "placeholder='Email discount code'", "placeholder='Teléfono sin espacios'", "type=search name=password",
        "name=cardHolder", "autocomplete=cc-exp", "name=tracking_number", "placeholder='Booking confirmation code'"))),
    # The letters in a picture that tell people from robots.
    "/robot-check": page("<img src='/captcha.php?n=1' alt='' style='display:block;width:160px;height:50px;background:#cde'>"
                         "<input placeholder='Verification code' style='display:block;width:250px;height:40px'>"),
    "/hangs-on-scroll": page(gap(900) + CARD + gap(900) + "<script>addEventListener('scroll', () => "
                             "{const end = Date.now() + 30000; while (Date.now() < end);})</script>"),
    "/reacts": page(gap(900) + CARD + gap(900) + "<script>setTimeout(() => {for (const what of ['scroll', 'resize'])"
                    " addEventListener(what, () => {console.error('eval(x)'); fetch('http://late.test/x').catch(() => 0);"
                    " location.hash = 'x'})}, 1500)</script>"),
    "/busy": page(CARD + gap(900) + "<script>setTimeout(() => {const end = Date.now() + 30000; while (Date.now() < end);}, 2600)</script>"),
}
LINKS_TO_KINDS = {
    "name=cardNumber": "card", "autocomplete=cc-number": "card", "placeholder='0000 0000 0000 0000'": "card",
    "placeholder='Numéro de carte'": "card", "aria-label='Credit card'": "card", "name=ccnumber": "card", "name=card": "card",
    "name=cvv2": "cvv", "type=password name=cvc": "cvv", "placeholder='Card security code'": "cvv", "autocomplete=cc-csc": "cvv",
    "type=password": "password", "name=passwd": "password", "placeholder='Mot de passe'": "password",
    "type=password autocomplete=one-time-code": "password",
    "name=otp": "code", "placeholder='One-time code'": "code", "autocomplete=one-time-code": "code", "placeholder='Sign-in code'": "code",
    "placeholder='SMS code'": "code", "name=otpPin": "code", "name=atmPin": "pin", "type=password name=pin": "pin",
    "placeholder='Enter your 4-digit PIN'": "pin", "name=ssn": "ssn", "placeholder='Social Security Number'": "ssn",
    "name=sin": "sin", "placeholder='SIN'": "sin", "placeholder='Social insurance number'": "sin",
    "placeholder=IBAN": "bank", "placeholder='Bank account number'": "bank", "placeholder='Wallet recovery phrase'": "phrase",
    "placeholder='Enter the 12 words of your wallet'": "phrase",
    "placeholder='Verification code sent to your e-mail'": "code", "placeholder='Code from your authenticator' name=mfaCode": "code",
    # Not the secret itself, or no secret at all.
    "placeholder='Tell us why in 24 words or less'": None, "placeholder='Choose a secret phrase to greet you'": None,
    "placeholder='Secret recovery phrase'": None, "placeholder='Words separated by commas'": None,     # nothing there is about a wallet
    "placeholder='Choose a secret phrase we greet you with in your wallet'": None, "placeholder='Wallet recovery phrase question: your first pet'": None,
    "type=password name=UserName": None, "type=password placeholder=Usuario": None, "type=email placeholder=Password": None,
    "type=password name=login_password placeholder='User ID or e-mail'": "password", "type=password name=user_pass": "password",
    # Most of these are the letters in a picture, or the number on a ticket.
    "placeholder='Enter the verification code'": None, "placeholder='Security code'": None, "placeholder='Confirmation code'": None,
    "placeholder='Booking confirmation code sent to your e-mail'": None, "placeholder='Security code on your ticket'": None,
    "placeholder='Last 4 digits of your SIN'": None, "placeholder='Last 3 digits of your SIN'": None, "placeholder='First 3 digits of your SIN'": None,
    "placeholder='Social insurance number (last three digits)'": None, "placeholder='Social Security number, first five'": None,
    "placeholder='Les 3 derniers chiffres de votre numéro d’assurance sociale'": None, "placeholder='Do you have a SIN? (yes/no)'": None,
    "placeholder='Member number' name=cardNumber": None, "name=ssnLast4": None, "name=ssn4": None, "placeholder=SSN maxlength=4": None,
    "placeholder='Last four digits of your card number'": None, "placeholder='Account number (last 4)'": None,
    "name=captcha placeholder='Security code'": None, "placeholder='Enter the code shown in the picture'": None,
    "placeholder='Type the letters you see in the image'": None,
    "placeholder='Card number ending in'": None, "placeholder='Últimos 4 dígitos del número de tarjeta'": None,
    "placeholder='Quatro últimos dígitos do número do cartão'": None, "placeholder='Letzte 4 Ziffern der Kartennummer'": None,
    "placeholder='Ultime 4 cifre' name=cardNumber": None, "placeholder='Número de tarjeta terminada en'": None,
    # Other cards, in the languages the box finder knows.
    "placeholder='Numéro de carte'  name=carte": "card", "placeholder='Número de tarjeta'": "card", "placeholder=Kartennummer": "card",
    "placeholder='Numéro de la carte de crédit'": "card", "placeholder='Número do cartão de débito'": "card",
    "placeholder='Numéro de carte de fidélité'": None, "placeholder='Numéro de carte cadeau'": None,
    "placeholder='Numéro de votre carte de la bibliothèque'": None, "placeholder='Numéro de la carte d’assurance maladie'": None,
    "placeholder='Número de tarjeta de regalo'": None, "placeholder='Número de tarjeta sanitaria'": None,
    "placeholder='Número do cartão de cidadão'": None, "placeholder='Kundenkarte: Kartennummer'": None, "placeholder='Geschenkkarte Kartennummer'": None,
}
# What stands around a box counts too.
AROUND = {
    "<h1>Connect your wallet</h1><textarea placeholder='Recovery phrase' {}></textarea>": ["phrase"],
    "<h1>Restore your crypto</h1><input placeholder='Typically 12 (sometimes 24) words separated by single spaces' {}>": ["phrase"],
    "<h1>Join our wallet giveaway</h1><label for=a>Tell us about you in 24 words</label><textarea id=a {}></textarea>": [],
    "<p>We sent a code to your phone.</p><input placeholder='Verification code' {}>": ["code"],
    "<p>We texted you.</p><input placeholder='Security code' {}>": ["code"],
    "<p>Type the letters: 7hK2q</p><input placeholder='Verification code' {}>": [],
    "<h1>Gift card balance</h1><input placeholder='Security code' {}>": [],
    "<p>The code is printed on your delivery slip.</p><input placeholder='Security code' {}>": [],
    "<input name=cardNumber {}><input placeholder='Security code' {}>": ["card", "cvv"],
    # Next to a card number it is the code on the card, unless it says it was sent.
    "<p>We send the receipt to your phone.</p><input name=cardNumber {}><input placeholder='Security code' {}>": ["card", "cvv"],
    "<input name=cardNumber {}><input placeholder='Security code sent to your phone' {}>": ["card", "code"],
    "<input name=cardNumber {}><input placeholder='Enter the security code we texted you' {}>": ["card", "code"],
    "<input name=cardNumber {}><input placeholder='Código de seguridad enviado a su teléfono' {}>": ["card", "code"],
    "<title>Perth Library</title><input placeholder='Card number' {}>": [],
    # The real password box is the one with dots, whatever the others are called.
    "<label for=pw>Your e-mail and password</label><input id=pw name=mail {}><input type=password name=pw2 {}>": ["password"],
    "<input type=password name=usuario {}><input type=password name=clave {}>": ["password"],
}

NOTHING = ["/decoys", "/decoys-sideways", "/decoys-rtl", "/no-box", "/ordinary", "/robot-check", "/banner-all"]


class _Server(BaseHTTPRequestHandler):
    def do_GET(self):
        body = PAGES.get(self.path)
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write((body or "").encode())

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def visits(tmp_path_factory):
    """{(path, profile name): result} and what each lone box was taken for."""
    if not sandbox._PLAYWRIGHT_AVAILABLE:
        pytest.skip("playwright isn't installed here")
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Server)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    patch = pytest.MonkeyPatch()
    patch.setattr(sandbox, "_WORKER", True)    # as on the live site
    patch.setattr(sandbox, "public_address", lambda host: True)
    patch.setattr(sandbox, "host_problem", lambda host: "")
    results, kinds, plain = {}, {}, {}

    async def run():
        async with sandbox.async_playwright() as playwright:
            try:
                browser = await playwright.chromium.launch()
            except sandbox.PlaywrightError:
                return False
            some = asyncio.Semaphore(6)

            async def visit(path, profile):
                async with some:
                    began = time.monotonic()
                    result = await sandbox.detonate(f"http://localhost:{server.server_port}{path}", 8000,
                                                    browser=browser, profile=profile, boxes=True)
                    results[path, profile.name] = {**result, "took": time.monotonic() - began}

            await asyncio.gather(*(visit(path, profile) for path in PAGES for profile in profiles.PROFILES.values()))
            async def look(path, profile):
                """What the picture is when nobody asked to look for anything."""
                async with some:
                    seen = await sandbox.detonate(f"http://localhost:{server.server_port}{path}", 8000, browser=browser, profile=profile)
                assert seen["traps"] == []
                plain[path, profile.name] = seen["screenshot"]

            await asyncio.gather(*(look(path, profile) for path in (*NOTHING, "/three", "/far") for profile in profiles.PROFILES.values()))
            page_ = await browser.new_page()
            for names in LINKS_TO_KINDS:
                await page_.set_content(f"{WORDS}<input {names} style='width:240px;height:44px'>")
                found = await sandbox._circled(page_, profiles.DESKTOP)
                kinds[names] = found and found[1][0]["kind"]
            for body in AROUND:
                await page_.set_content(body.replace("{}", "style='display:block;width:240px;height:44px'"))
                found = await sandbox._circled(page_, profiles.DESKTOP)
                kinds[body] = found[1] if found else []
            # Once more the way the live site does it: over the worker's socket,
            # where every reply is checked.
            @asynccontextmanager
            async def session():
                yield browser
            patch.setattr(sandbox, "browser_session", session)
            path = str(tmp_path_factory.mktemp("worker") / "b.sock")

            async def serve(reader, writer):
                await browser_worker._batch(reader, writer)
                writer.close()
            async with await asyncio.start_unix_server(serve, path, limit=browser_rpc.MAX_REQUEST):
                async with browser_rpc.connect(path) as client:
                    for name, boxes in (("over the socket", True), ("over the socket, not asked", False)):
                        results[name] = await client.visit(
                            f"http://localhost:{server.server_port}/three", 8000, profiles.MOBILE, "", sandbox._blank_result(), boxes=boxes)
            await browser.close()
            return True

    try:
        ran = asyncio.run(run())
    finally:
        patch.undo()
        server.shutdown()
        server.server_close()
    if not ran:
        pytest.skip("Chromium isn't installed here")
    return results, kinds, plain


def picture(result):
    return PIL.open(io.BytesIO(base64.b64decode(result["screenshot"]))).convert("RGB")


def where(image, colour):
    """The rectangle this colour fills in the picture, or None."""
    masks = [band.point([255 if abs(n - want) < 45 else 0 for n in range(256)])
             for band, want in zip(image.split(), colour)]
    return ImageChops.multiply(ImageChops.multiply(masks[0], masks[1]), masks[2]).getbbox()


def check_places(result, *kinds):
    """The boxes are exactly these, and each is where its colour is."""
    assert [trap["kind"] for trap in result["traps"]] == list(kinds), result["traps"]
    assert browser_rpc.check_traps(result["traps"]) is result["traps"]
    image = picture(result)
    per_pixel = 2 if result["profile"] == "mobile" else 1
    for trap in result["traps"]:
        x, y, w, h = trap["box"]
        said = (x * image.width, y * image.height, (x + w) * image.width, (y + h) * image.height)
        real = where(image, COLOURS[trap["kind"]])
        assert real and all(abs(a - b) <= 3 * per_pixel for a, b in zip(said, real)), (trap, said, real)
    return image


BOTH = ("mobile", "desktop")


@pytest.mark.parametrize("device", BOTH)
@pytest.mark.parametrize("path, kinds", [
    ("/first", "card"), ("/below", "card"), ("/far", "card"), ("/three", "sin card cvv"), ("/three-below", "card"),
    ("/end-of-page", "card"), ("/over-the-edge", "card"), ("/twice", "card"), ("/decoys-and-one", "card"), ("/shadow", "card"), ("/wide", "card"),
    ("/wide-below", "card"), ("/header", "card"), ("/header-far", "card"), ("/moves-once", "card"), ("/on-resize", "card"),
    ("/right-to-left", "card"), ("/right-to-left-below", "card"), ("/right-to-left-wide", "card"),
    ("/right-to-left-wide-below", "card"), ("/sideways", "card"), ("/sideways-after-decoy", "card"), ("/zoomed", "card"), ("/scaled", "card"),
    ("/scrolled-down", "card"), ("/smooth", "card"), ("/banner", "card"), ("/own-scroll", "card"), ("/window", "card"),
    ("/label-on-top", "card")])
def test_the_boxes_are_where_the_picture_shows_them(visits, path, kinds, device):
    result = visits[0][path, device]
    kinds = kinds.split()
    if path == "/three-below":    # the ones below the first come along when there is room
        kinds += [trap["kind"] for trap in result["traps"]][1:]
        assert kinds in (["card"], ["card", "cvv"], ["card", "cvv", "sin"])
    check_places(result, *kinds)


@pytest.mark.parametrize("device", BOTH)
@pytest.mark.parametrize("path", NOTHING)
def test_nothing_is_marked_that_a_person_does_not_see(visits, path, device):
    result = visits[0][path, device]
    assert result["traps"] == [] and not result["error"]
    assert picture(result).size == ((1170, 2532) if device == "mobile" else (1366, 768))
    assert result["screenshot"] == visits[2][path, device]    # as before


@pytest.mark.parametrize("device", BOTH)
def test_a_page_that_never_stands_still_is_right_or_not_marked(visits, device):
    result = visits[0]["/never-still", device]
    assert result["screenshot"]
    if result["traps"]:
        check_places(result, "card")


def test_the_size_of_the_picture(visits):
    results = {key: result for key, result in visits[0].items() if type(key) is tuple}
    sizes = {key: picture(result).size for key, result in results.items() if result["screenshot"]}
    assert sizes["/first", "mobile"] == (780, 1688) and sizes["/first", "desktop"] == (1366, 768)
    assert 1688 < sizes["/below", "mobile"][1] <= 3000 and 768 < sizes["/below", "desktop"][1] <= 1400
    assert sizes["/far", "mobile"] == (780, 1688) and sizes["/far", "desktop"] == (1366, 768)
    for (path, device), result in results.items():
        assert len(result["screenshot"] or "") <= browser_rpc.MAX_SHOT, path
        width, height = sizes.get((path, device), (0, 0))
        assert height <= (3000 if device == "mobile" and width == 780 else 2532 if device == "mobile" else 1400), path


def test_the_boxes_come_through_the_workers_socket(visits):
    check_places(visits[0]["over the socket"], "sin", "card", "cvv")
    assert visits[0]["over the socket"]["traps"] == visits[0]["/three", "mobile"]["traps"]


def test_nobody_asked_so_nothing_moves(visits):
    """Without being asked to look for boxes, a visit takes the first screen, as it always did."""
    results, _, plain = visits
    unasked = results["over the socket, not asked"]
    assert unasked["traps"] == [] and unasked["screenshot"] == plain["/three", "mobile"]
    for device in profiles.PROFILES:
        assert results["/far", device]["traps"] and results["/far", device]["screenshot"] != plain["/far", device]


def test_a_far_box_is_in_the_lower_half(visits):
    for device in BOTH:
        for path in ("/far", "/header-far", "/smooth"):
            assert 0.5 < visits[0][path, device]["traps"][0]["box"][1] < 0.9


@pytest.mark.parametrize("device", BOTH)
def test_what_scrolling_sets_off_does_not_count(visits, device):
    result = visits[0]["/reacts", device]
    check_places(result, "card")
    assert result["console_errors"] == result["third_party_hosts"] == result["blocked_hosts"] == []
    assert not any("script" in signal for signal in result["threat_signals"]) and "#" not in result["final_url"]


def test_a_page_that_hangs_costs_no_more_than_before(visits):
    for device in BOTH:
        result = visits[0]["/busy", device]
        assert result["traps"] == [] or result["screenshot"]
        assert result["took"] < 2 + sandbox._OBSERVE_S + sandbox._PICTURE_S + sandbox._CLEANUP_S + 2


@pytest.mark.parametrize("device", BOTH)
def test_a_page_that_hangs_when_it_is_scrolled_still_has_its_picture(visits, device):
    result = visits[0]["/hangs-on-scroll", device]
    assert result["traps"] == [] and not result["error"]
    assert picture(result).size == ((1170, 2532) if device == "mobile" else (1366, 768))


@pytest.mark.parametrize("names", LINKS_TO_KINDS)
def test_what_a_box_asks_for(visits, names):
    assert visits[1][names] == LINKS_TO_KINDS[names]


@pytest.mark.parametrize("body", AROUND)
def test_what_stands_around_a_box_counts(visits, body):
    assert [trap["kind"] for trap in visits[1][body]] == AROUND[body]


def test_the_circled_password_box_is_the_one_with_dots(visits):
    for body, traps in visits[1].items():
        if "<input type=password" in body:
            assert traps[0]["box"][1] * 768 > 40, body      # the second of the two

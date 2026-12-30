"""Sign in from the extension, for real, against the real app.

Runs app.py on this machine with a throwaway database, loads the unpacked
extension in Chromium with third-party cookies blocked, and opens Gmail- and
Outlook-like pages (Playwright routing). Once guest scans are used up, a
brand-new browser hits the limit, signs in from the card, comes
back to the mail tab, and the scan runs again by itself. Only Google's side
of sign-in, the AI and the link visits are faked. Nothing leaves the machine.

    python extension/test/signin_check.py [screenshot_dir]
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlparse

import uvicorn
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
EXT = ROOT / "extension"
sys.path.insert(0, str(ROOT))
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(tempfile.mkdtemp(prefix="catphish-signin-"))
OUT.mkdir(parents=True, exist_ok=True)
NAMES = re.compile(r"\b(Edge|Chrome|Chromium|Firefox|Brave|Safari|Opera|Claude|Anthropic)\b")

results = []


def check(name, cond, extra=""):
    results.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra and not cond else ""))


def walk(node):
    yield node
    for child in node.get("children", []) or []:
        yield from walk(child)
    for root in node.get("shadowRoots", []) or []:
        yield from walk(root)


def attrs(node):
    a = node.get("attributes") or []
    return dict(zip(a[0::2], a[1::2]))


class Card:
    """The CatPhish card on a mail page. Its shadow root is closed, so it is
    read through the DevTools protocol, as a person would see it."""

    def __init__(self, page):
        self.page, self.cdp = page, page.context.new_cdp_session(page)

    def nodes(self):
        root = self.cdp.send("DOM.getDocument", {"depth": -1, "pierce": True})["root"]
        host = next((n for n in walk(root) if attrs(n).get("data-catphish") == "badge"), None)
        shadow = (host or {}).get("shadowRoots") or [None]
        return list(walk(shadow[0])) if shadow[0] else []

    def find(self, pred):
        return next((n for n in self.nodes() if n.get("nodeType") == 1 and pred(attrs(n), n)), None)

    @staticmethod
    def text_of(node):
        return "".join(n.get("nodeValue", "") for n in walk(node) if n.get("nodeType") == 3)

    def click(self, node):
        # A long card scrolls inside: bring the target into view first.
        self.cdp.send("DOM.scrollIntoViewIfNeeded", {"backendNodeId": node["backendNodeId"]})
        self.page.wait_for_timeout(150)
        q = self.cdp.send("DOM.getBoxModel", {"backendNodeId": node["backendNodeId"]})["model"]["border"]
        self.page.mouse.click(sum(q[0::2]) / 4, sum(q[1::2]) / 4)

    def badge(self):
        return self.find(lambda a, n: "badge" in a.get("class", "").split())

    def button(self, label):
        return self.find(lambda a, n: n["nodeName"] == "BUTTON" and self.text_of(n) == label)

    def text(self):
        card = self.find(lambda a, n: a.get("role") == "dialog")
        return self.text_of(card) if card is not None and "hidden" not in attrs(card) else ""

    def wait_for(self, words, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            if words in self.text():
                return True
            self.page.wait_for_timeout(150)
        return False


def guest_scan(api):
    request = urllib.request.Request(api + "/api/scan", method="POST",
                                     data=json.dumps({"raw": "Hello, are we still on for Friday?"}).encode(),
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code


MAIL = []
# Each code the website was asked to swap for the extension's session.
REDEEMED = []


def run(directory):
    os.environ.update({"REPORTIT_DB_PATH": str(directory / "throwaway.db"), "REPORTIT_SANDBOX": "off",
                       "REPORTIT_SCAM_LISTS": "off", "GOOGLE_CLIENT_ID": "sample-client",
                       "GOOGLE_CLIENT_SECRET": "sample-secret"})
    os.environ.pop("OAUTH_REDIRECT_URL", None)
    import app
    from threadline import db, email_signin, outcome, scanner, sms

    app._CANONICAL_HOST = None
    redeem = app._redeem_extension_code
    app._redeem_extension_code = lambda code, verifier: (REDEEMED.append(code), redeem(code, verifier))[1]
    app.ai.is_configured = app.agent.is_configured = lambda: True
    scanner.reputation_findings = sms.reputation_findings = lambda *args, **kwargs: []
    app.ai.analyze_case = lambda *args, **kwargs: {
        "summary": "The sender's address imitates PayPal and the link goes to a look-alike site.",
        "actions": ["Don't use the link. Open PayPal's app yourself."], "confidence": "HIGH", "risk_score": 88}

    async def no_visits(case, offline, on_result=None):
        return []
    app._detonate_case = no_visits
    # Google's sign-in page, faked on this server so the browser never leaves
    # the machine: it sends the browser straight back to the callback.
    from fastapi.responses import RedirectResponse as _Back
    app._GOOGLE_AUTH_URL = "/fake-google"
    app.app.add_api_route("/fake-google", lambda state: _Back(
        "/auth/google/callback?code=sample&state=" + state), methods=["GET"])
    # Google's side of sign-in only. Every other request would fail loudly.
    google = {"aud": "sample-client", "email_verified": True, "email": "sam@example.org", "sub": "sam"}
    # The mail server, faked: each sign-in email is kept here.
    from threadline import mailer
    class Sink:
        def __init__(self, *args, **kwargs):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *exc):
            return False
        def login(self, *args):
            pass
        def send_message(self, message):
            MAIL.append(message)
    mailer.smtplib.SMTP_SSL = Sink
    # The walk signs the same address in by email twice within a minute. The
    # wait between codes has its own tests in tests/test_email_signin.py.
    email_signin.RESEND_SECONDS = 0
    app.http = SimpleNamespace(
        post=lambda url, **kw: SimpleNamespace(json=lambda: {"id_token": "sample"}) if url == app._GOOGLE_TOKEN_URL else 1 / 0,
        get=lambda url, **kw: SimpleNamespace(json=lambda: google) if url == app._GOOGLE_TOKENINFO_URL else 1 / 0)

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        api = f"http://127.0.0.1:{sock.getsockname()[1]}"
        os.environ.update({"REPORTIT_SMTP_USER": "robot@example.org", "REPORTIT_SMTP_PASSWORD": "sample",
                           "REPORTIT_PUBLIC_URL": api})
        server = uvicorn.Server(uvicorn.Config(app.app, log_level="error"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.05)
        try:
            # Guest scans are used up first.
            used = [guest_scan(api) for _ in range(app._ANON_DAILY_LIMIT + 1)]
            check("guest scans are used up before this browser starts",
                  used[-1] == 429 and all(code == 200 for code in used[:-1]), used)
            exercise(directory, api, db, outcome, scanner)
        finally:
            server.should_exit = True
            thread.join(5)


def exercise(directory, api, db, outcome, scanner):
    manifest = json.loads((EXT / "manifest.json").read_text())
    build = directory / "unpacked"
    with zipfile.ZipFile(EXT / "dist" / f"catphish-{manifest['version']}.zip") as package:
        package.extractall(build)
    for path in ("background/service-worker.js", "welcome/welcome.js", "manifest.json"):
        file = build / path
        file.write_text(file.read_text().replace(
            "https://catphishai.com", "http://127.0.0.1" if path == "manifest.json" else api))
    profile = directory / "browser"
    (profile / "Default").mkdir(parents=True)
    (profile / "Default" / "Preferences").write_text(
        json.dumps({"profile": {"cookie_controls_mode": 1, "block_third_party_cookies": True}}))

    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(
            profile, channel="chromium", headless=True, viewport={"width": 1280, "height": 800},
            args=[f"--disable-extensions-except={build}", f"--load-extension={build}"])
        worker = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker")
        base = worker.url.split("/background/")[0]
        # Nothing may leave the machine: any request to Google is a failure.
        outside = []
        def from_google(url):
            host = urlparse(url).hostname or ""
            return (host == "google.com" or host.endswith(".google.com")) and host != "mail.google.com"
        ctx.on("request", lambda request: outside.append(request.url) if from_google(request.url) else None)
        ctx.route("https://mail.google.com/**", lambda route: route.fulfill(
            status=200, content_type="text/html", body=(HERE / "gmail-fixture.html").read_text()))
        ctx.route("https://outlook.live.com/**", lambda route: route.fulfill(
            status=200, content_type="text/html", body=(HERE / "outlook-fixture.html").read_text()))
        for _ in range(30):
            if any("welcome" in tab.url for tab in ctx.pages):
                break
            time.sleep(0.1)
        for tab in [t for t in ctx.pages if "welcome" in t.url]:
            tab.close()

        def sign_in_and_retry(page, card, provider):
            card.click(card.badge())
            if card.wait_for("Agree and scan", 5):
                page.wait_for_timeout(400)  # The card finishes opening first.
                card.click(card.button("Agree and scan"))
            check(f"{provider}: out of guest scans, the card says 'Sign in free to keep scanning'",
                  card.wait_for("Sign in free to keep scanning"), card.text())
            page.wait_for_timeout(300)
            text = card.text()
            check(f"{provider}: no scan count, nothing about how scans are counted, no error",
                  not re.search(r"network|IP|device|tomorrow|a day|\d+ (free |guest |AI )*scans?|didn't finish", text), text)
            page.screenshot(path=str(OUT / f"{provider}-1-guest-limit.png"))
            scans = db_scans(db)
            with ctx.expect_page() as opening:
                card.click(card.button("Sign in free for more scans"))
            signin = opening.value
            signin.wait_for_url("**/login?from=extension*")
            signin.screenshot(path=str(OUT / f"{provider}-2-sign-in-tab.png"))
            signin.get_by_text("Continue with Google").click()
            signin.wait_for_url("**/auth/extension/connect*")
            check(f"{provider}: signed in, one click connects the extension",
                  signin.get_by_role("button").count() == 1)
            signin.get_by_role("button", name="Connect CatPhish to this browser").click()
            try:
                signin.wait_for_event("close", timeout=10000)
                closed = True
            except Exception:
                closed = False
            check(f"{provider}: the sign-in tab closes itself", closed, "" if closed else signin.url)
            check(f"{provider}: back on the mail tab, no website tab left open",
                  page.evaluate("document.visibilityState") == "visible"
                  and not [t for t in ctx.pages if t.url.startswith(api)], [t.url for t in ctx.pages])
            retried = card.wait_for("Risk score", 25)
            check(f"{provider}: the scan runs again by itself, signed in", retried and len(db_scans(db)) == len(scans) + 1,
                  card.text())
            page.screenshot(path=str(OUT / f"{provider}-3-signed-in-result.png"))
            text = card.text()
            score = int(re.search(r"(\d+) out of 100", text).group(1)) if "out of 100" in text else None
            verdict, saved = db_scans(db)[-1] if db_scans(db) else (None, None)
            label = outcome.LABELS[outcome.from_verdict(verdict)] if verdict else ""
            check(f"{provider}: the card's score and result agree with the saved scan ({score}, {label})",
                  score == saved and label and label in text and scanner._verdict(saved)[0] == verdict,
                  (score, saved, verdict, label, text[:200]))
            token = worker.evaluate("chrome.storage.local.get('account')").get("account", {}).get("token")
            check(f"{provider}: the extension keeps its own sign-in", bool(token))
            return token

        # Gmail.
        gmail = ctx.new_page()
        gmail.goto("https://mail.google.com/mail/u/0/#inbox")
        gmail.wait_for_timeout(600)
        gmail.evaluate("openThread('A')")
        gmail.wait_for_timeout(600)
        sign_in_and_retry(gmail, Card(gmail), "gmail")

        # The browser keeps the website's cookie from the extension: still signed in.
        ctx.clear_cookies()
        card = Card(gmail)
        card.click(card.button("Scan again"))
        check("with no cookies at all, the next scan is still signed in",
              card.wait_for("View scan history", 25), card.text())
        check("no cookies were left in the browser", not ctx.cookies())

        # Signed out of the extension, the same on Outlook.
        worker.evaluate("chrome.storage.local.remove('account')")
        outlook = ctx.new_page()
        outlook.goto("https://outlook.live.com/mail/0/id/AAQkAGI2Z?ItemID=AAQkAGI2Z")
        outlook.wait_for_timeout(800)
        sign_in_and_retry(outlook, Card(outlook), "outlook")

        # Signing out of the extension in the popup, while the website stays
        # signed in: the next scan is a guest scan, not saved to the account.
        signout = ctx.new_page()
        signout.goto(base + "/popup/popup.html")
        signout.locator("#signOut").click()
        signout.locator("#account").wait_for(state="hidden")
        signout.close()
        check("signed out of the extension, the website stays signed in",
              any(c["name"] == "__session" for c in ctx.cookies()))
        saved = len(db_scans(db))
        card = Card(outlook)
        card.click(card.button("Scan again"))
        check("after signing out, the next scan is a guest scan",
              card.wait_for("Sign in free to keep scanning", 25) and len(db_scans(db)) == saved, card.text())

        # Signing in again while the website is signed in: one click on
        # "Connect", then the tab closes and the scan runs again, signed in.
        with ctx.expect_page() as opening:
            card.click(card.button("Sign in free for more scans"))
        connect = opening.value
        connect.wait_for_url("**/auth/extension/connect*")
        connect.screenshot(path=str(OUT / "connect-1-page.png"))
        check("signed in on the website: the extension asks for one click to connect",
              connect.get_by_role("button").count() == 1
              and "Connect CatPhish to this browser" in connect.locator("body").inner_text())
        connect.get_by_role("button", name="Connect CatPhish to this browser").click()
        try:
            connect.wait_for_event("close", timeout=10000)
            closed = True
        except Exception:
            closed = False
        check("after Connect, the tab closes itself", closed, "" if closed else connect.url)
        check("after Connect, the scan runs again by itself, signed in",
              card.wait_for("Risk score", 25) and len(db_scans(db)) == saved + 1, card.text())

        # Email sign-in, signed out of the extension and the website. The link
        # in the email opens in a tab of its own, as it does from a mailbox.
        signout = ctx.new_page()
        signout.goto(base + "/popup/popup.html")
        signout.locator("#signOut").click()
        signout.locator("#account").wait_for(state="hidden")
        signout.close()
        ctx.clear_cookies()
        card.click(card.button("Scan again"))
        check("email: signed out, the card asks to sign in",
              card.wait_for("Sign in free to keep scanning", 25), card.text())
        saved = len(db_scans(db))
        with ctx.expect_page() as opening:
            card.click(card.button("Sign in free for more scans"))
        signin = opening.value
        signin.wait_for_url("**/login?from=extension*")
        signin.locator("#emailInput").fill("ada@example.org")
        signin.locator("#emailBtn").click()
        signin.locator("#emailSent").wait_for()
        for _ in range(50):  # The email goes out just after the reply.
            if MAIL:
                break
            signin.wait_for_timeout(100)
        found = re.search(r"\S+/auth/email/verify#token=[A-Za-z0-9_-]+", mail_text(MAIL[-1]) if MAIL else "")
        check("email: a sign-in link was sent", bool(found), "mail" if MAIL else "no mail")
        # Pages that open the finished address with codes of their own leave
        # the sign-in waiting, and the real code still works after them.
        stray = ctx.new_page()
        asked = len(REDEEMED)
        for letter in "wxyz":
            stray.goto(api + "/auth/extension/done#" + letter * 32)
            stray.wait_for_timeout(800)
        waiting = worker.evaluate("chrome.storage.session.get('signin')").get("signin")
        check("email: four stray finished pages leave the sign-in waiting",
              bool(waiting) and {c[0] for c in REDEEMED[asked:]} == set("wxyz"), (waiting, REDEEMED[asked:]))
        # A second click while the sign-in tab is open goes back to it.
        tabs = len(ctx.pages)
        card.click(card.button("Sign in free for more scans"))
        signin.wait_for_timeout(800)
        again = worker.evaluate("chrome.storage.session.get('signin')").get("signin")
        active = worker.evaluate("id => chrome.tabs.get(id).then(t => t.active)", waiting["tabId"])
        check("email: a second click goes back to the sign-in tab, opens no other and keeps the sign-in",
              len(ctx.pages) == tabs and active and again and again.get("verifier") == waiting.get("verifier"),
              (len(ctx.pages), tabs, active))
        stray.close()
        # The person reads the email in the sign-in tab itself.
        signin.goto("https://mail.google.com/mail/u/0/#inbox")
        mailed = ctx.new_page()
        mailed.goto(found.group(0))
        mailed.locator("#signIn").click()
        mailed.wait_for_url("**/auth/extension/connect*")
        mailed.screenshot(path=str(OUT / "email-1-connect.png"))
        check("email: signed in, one click connects the extension",
              mailed.get_by_role("button").count() == 1)
        mailed.get_by_role("button", name="Connect CatPhish to this browser").click()
        try:
            mailed.wait_for_event("close", timeout=10000)
            closed = True
        except Exception:
            closed = False
        check("email: the link's tab closes itself", closed, "" if closed else mailed.url)
        signin.wait_for_timeout(1500)
        check("email: the sign-in tab, now showing the mailbox, stays open", not signin.is_closed())
        signin.close()
        check("email: the scan runs again by itself, signed in",
              card.wait_for("Risk score", 25) and len(db_scans(db)) == saved + 1, card.text())
        token = worker.evaluate("chrome.storage.local.get('account')").get("account", {}).get("token")
        check("email: the extension keeps its own sign-in", bool(token))
        check("email: nothing is left waiting after signing in",
              not worker.evaluate("chrome.storage.session.get('signin')").get("signin"))
        # A sign-in that ran out of time is dropped the next time it is looked at.
        worker.evaluate("chrome.storage.session.set({signin: {tabId: -1, verifier: 'v', at: Date.now() - 16 * 60 * 1000}})")
        stray = ctx.new_page()
        stray.goto(api + "/auth/extension/done#" + "y" * 32)
        for _ in range(50):
            if not worker.evaluate("chrome.storage.session.get('signin')").get("signin"):
                break
            stray.wait_for_timeout(100)
        check("an expired sign-in is dropped when next looked at",
              not worker.evaluate("chrome.storage.session.get('signin')").get("signin"))
        # However many codes the website turns down, a page can't end a
        # sign-in that is waiting.
        worker.evaluate("chrome.storage.session.set({signin: {tabId: -1, verifier: 'v'.repeat(43), at: Date.now()}})")
        left, asked = [], len(REDEEMED)
        for letter in "abcdefg":
            stray.goto(api + "/auth/extension/done#" + letter * 32)
            stray.wait_for_timeout(800)
            left.append(bool(worker.evaluate("chrome.storage.session.get('signin')").get("signin")))
        check("turned-down codes never end a waiting sign-in",
              all(left) and set("abcdefg") <= {c[0] for c in REDEEMED[asked:]}, (left, REDEEMED[asked:]))
        worker.evaluate("chrome.storage.session.remove('signin')")
        stray.close()

        # Email sign-in finished by typing the code on the sign-in page.
        signout = ctx.new_page()
        signout.goto(base + "/popup/popup.html")
        signout.locator("#signOut").click()
        signout.locator("#account").wait_for(state="hidden")
        signout.close()
        ctx.clear_cookies()
        card.click(card.button("Scan again"))
        check("email code: signed out, the card asks to sign in",
              card.wait_for("Sign in free to keep scanning", 25), card.text())
        saved = len(db_scans(db))
        sent = len(MAIL)
        with ctx.expect_page() as opening:
            card.click(card.button("Sign in free for more scans"))
        signin = opening.value
        signin.wait_for_url("**/login?from=extension*")
        signin.locator("#emailInput").fill("ada@example.org")
        signin.locator("#emailBtn").click()
        signin.locator("#codeInput").wait_for()
        for _ in range(50):  # The email goes out just after the reply.
            if len(MAIL) > sent:
                break
            signin.wait_for_timeout(100)
        digits = re.match(r"^Your CatPhish sign-in code: ([0-9]{6})$", MAIL[-1]["Subject"] if len(MAIL) > sent else "")
        check("email code: a code was sent", bool(digits))
        signin.locator("#codeInput").fill(digits.group(1))  # Six digits send it.
        signin.wait_for_url("**/auth/extension/connect*")
        signin.screenshot(path=str(OUT / "email-code-1-connect.png"))
        check("email code: signed in, one click connects the extension",
              signin.get_by_role("button").count() == 1)
        signin.get_by_role("button", name="Connect CatPhish to this browser").click()
        try:
            signin.wait_for_event("close", timeout=10000)
            closed = True
        except Exception:
            closed = False
        check("email code: the sign-in tab closes itself", closed, "" if closed else signin.url)
        check("email code: the scan runs again by itself, signed in",
              card.wait_for("Risk score", 25) and len(db_scans(db)) == saved + 1, card.text())

        # The pages people see around sign-in, at three widths.
        welcome = ctx.new_page()
        welcome.goto(base + "/welcome/welcome.html")
        welcome.wait_for_timeout(400)
        check("welcome page knows the extension is signed in", welcome.locator("#signedIn").is_visible())
        popup = ctx.new_page()
        popup.goto(base + "/popup/popup.html")
        popup.wait_for_timeout(400)
        check("popup shows it is signed in, with Sign out", popup.locator("#account").is_visible())
        # Signed out of the website, so the sign-in page stays put.
        ctx.clear_cookies()
        login = ctx.new_page()
        login.goto(api + "/login?from=extension")
        login.wait_for_timeout(500)
        check("the sign-in page opened from the extension says the tab closes by itself",
              "/login" in login.url and "closes by itself" in login.locator(".lead").inner_text(), login.url)
        for name, view in (("welcome", welcome), ("popup", popup), ("login", login)):
            found = NAMES.findall(view.locator("body").inner_text())
            check(f"{name}: names no browser and no AI company", not found, found)
            for width in (360, 768, 1440):
                view.set_viewport_size({"width": width, "height": 900})
                view.wait_for_timeout(150)
                fits = view.evaluate("document.documentElement.scrollWidth <= innerWidth")
                check(f"{name} fits at {width}px", fits)
                view.screenshot(path=str(OUT / f"{name}-{width}.png"), full_page=True)
        # Signing out from the toolbar while the welcome tab is still open.
        signout = ctx.new_page()
        signout.goto(base + "/popup/popup.html")
        signout.locator("#signOut").click()
        signout.locator("#account").wait_for(state="hidden")
        signout.close()
        welcome.wait_for_timeout(400)
        check("after signing out, the open welcome page offers sign-in again, no reload",
              welcome.locator("#signIn").is_visible() and not welcome.locator("#signedIn").is_visible())
        welcome.screenshot(path=str(OUT / "welcome-signed-out.png"), full_page=True)
        check("no request left this machine for Google", not outside, outside)
        ctx.close()


def mail_text(message):
    """The plain text of a sign-in email."""
    body = message.get_body(("plain",)) if message.is_multipart() else message
    return body.get_content()


def db_scans(db):
    with db._connect() as conn:
        return [(row["verdict"], row["score"]) for row in
                conn.execute("SELECT verdict, score FROM scans WHERE user_id IS NOT NULL ORDER BY id")]


if __name__ == "__main__":
    subprocess.run([str(EXT / "package.sh")], check=True)
    with tempfile.TemporaryDirectory() as temp:
        run(Path(temp))
    failed = [name for name, ok in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed. Screenshots: {OUT}")
    sys.exit(1 if failed else 0)

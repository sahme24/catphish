"""Load the unpacked CatPhish extension against Gmail- and Outlook-like pages.

Not part of the pytest suite (it needs Playwright's Chromium, which CI does
not install for this). Run it by hand after changing content/mail.js:

    pip install playwright && python -m playwright install chromium
    python extension/test/badge_check.py [screenshot_dir]

It serves gmail-fixture.html at https://mail.google.com and
outlook-fixture.html at https://outlook.live.com (Playwright routing), points
the extension at a local stub of POST /api/scan, and checks placement, the
no-auto-scan rule, the card, every error state, caching, scrolling, resizing,
keyboard use and both providers. Screenshots go to screenshot_dir when given.
"""
import base64
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent
FIXTURE = (HERE / "gmail-fixture.html").read_text()
SHOTS = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(tempfile.mkdtemp(prefix="catphish-badge-"))
SHOTS.mkdir(parents=True, exist_ok=True)

STATE = {"mode": "malicious", "calls": [], "answers": [], "markers": [], "microsoft": False, "config": [],
         "auth": [], "cookies": [], "challenges": [], "swaps": [], "logouts": []}
# The stub's side of signing in the extension: one code, one session.
SIGNIN = {"code": "sample-one-time-code-0123", "token": "sample-extension-session-0123456789"}

REFRESH = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
ADVICE = {
    "likely_scam": "Don't click or reply. Open the company's site yourself to check.",
    "cant_confirm": "Call the person or company on a number you already have before you act.",
    "nothing_found": "That's not a guarantee. If it asks for money or a password, check another way first.",
}
# "10 AI scans", "3 free scans", "a day", "scans left": nobody is told how many
# scans they get, only when today's are used up. Links opened are no scan count.
COUNT = re.compile(r"\b(\d+|three|ten) (free |guest |AI |daily )*scans?\b|\ba day\b|\bscans? left\b|\b\d+ left\b", re.I)
LABELS = {"likely_scam": "Likely scam", "cant_confirm": "Be careful", "nothing_found": "Nothing found"}


def shown(key, ai, opened, sender="Sender detail for td-check.example."):
    """The fields the server adds to every result (threadline/outcome.py)."""
    return {
        "outcome": {"key": key, "label": LABELS[key], "advice": ADVICE[key]},
        "verdict_label": LABELS[key],
        "checks": [{"name": "Sender", "status": "hit" if key == "likely_scam" else "done", "detail": sender},
                   {"name": "Opening the links", "status": opened[0], "detail": opened[1]},
                   {"name": "AI review", "status": ai[0], "detail": ai[1]}],
        "left_device": [{"to": "CatPhish's server", "what": "The message and who sent it. We don't keep the message."},
                        {"to": "Our AI" if ai[0] in ("done", "hit") else "AI",
                         "what": "A filtered excerpt." if ai[0] in ("done", "hit") else "Nothing went to an AI."}],
    }


AI_HIT = ("hit", "Our AI read a filtered copy of the message and saw warning signs.")
AI_DONE = ("done", "Our AI read a filtered copy of the message and saw no clear warning signs.")
OPENED = ("done", "Opened 1 link in a separate browser. Nothing bad seen.")
NOT_OPENED = ("skipped", "Basic scans don't open links.")
RESPONSES = {
    "demo": (200, {
        "case_id": "demo", "verdict": "MALICIOUS", "score": 91, "tier": "signed_in",
        **shown("likely_scam", AI_HIT, OPENED, "The button goes to a different website."),
        "urls": [{"domain": "td-check.example"}],
        "sandbox": [{"final_url": "https://td-check.example/account", "landed_on": "td-check.example"}],
        "ai_opinion": {"summary": "The email asks for your bank password on a site outside the sender’s domain."},
        "findings": [
            {"severity": "bad", "title": "Different website", "detail": "The button goes to td-check.example instead of td-alerts.example."},
            {"severity": "bad", "title": "Password request", "detail": "The linked page asks you to sign in."},
            {"severity": "warn", "title": "Urgent deadline", "detail": "You’re given just 24 hours to respond."},
        ],
        "recommendations": ["Avoid the link. Open your bank’s app directly or call the number on your card."],
    }),
    "malicious": (200, {
        "case_id": "c0ffee", "verdict": "MALICIOUS", "score": 91, "tier": "signed_in", "kind": "email",
        **shown("likely_scam", AI_HIT, OPENED),
        "sandbox": [{"final_url": "https://example.org"}, {"error": "skipped", "landed_on": "example.net"},
                    {"final_url": "https://example.com", "bot_blocked": True}],
        "findings": [
            {"severity": "ok", "title": "SPF passed", "detail": "", "weight": 0},
            {"severity": "warn", "title": "Urgent deadline", "detail": "Says your account closes in 24 hours.", "weight": 10},
            {"severity": "bad", "title": "Look-alike domain", "detail": "paypa1 swaps the letter l for the number 1.", "weight": 40},
            {"severity": "bad", "title": "<img src=x onerror=\"window.__pwned=2\">Link hides its target", "detail": "Shown text and real address differ.", "weight": 30},
            {"severity": "info", "title": "Sent from a new domain", "detail": "Registered 3 days ago.", "weight": 5},
        ],
        "recommendations": ["Don't click any links, download attachments, or reply.", "Report it."],
        "verification_step": "If in doubt, open the official app yourself.",
        "action_plan": {
            "scam_type": "account", "scam_label": "Password or account security message",
            "headings": {"wants": "What this message wants you to do",
                         "next_steps": "What to do in the next 5 minutes", "dont": "What NOT to do",
                         "if_clicked": "If you already clicked, replied or paid", "contacts": "Who to contact"},
            "wants": "Get you to type your password into a fake sign-in page.",
            "next_steps": ["Stop. Don't sign in from this message."],
            "dont": ["Don't share a sign-in code with anyone."],
            "if_clicked": ["Change your password now, from a device you trust."],
            "contacts": [{"who": "The company's official support", "how": "Find it in the app."}],
            "verify": "If in doubt, open the official app yourself.",
        },
    }),
    "clean": (200, {"case_id": "c1ea7", "verdict": "LIKELY CLEAN", "score": 4, "tier": "anonymous",
                    **shown("nothing_found", AI_DONE, OPENED),
                    "findings": [{"severity": "ok", "title": "Sender matches the signature", "detail": "", "weight": 0}],
                    "recommendations": ["No action needed."]}),
    # "Nothing found by our checks": the server sends a neutral tone.
    "checks_only": (200, {"case_id": "c0ec5", "verdict": "LIKELY CLEAN", "score": 4, "tier": "anonymous",
                          **shown("nothing_found", ("failed", "The AI review didn't answer."), OPENED),
                          "outcome": {"key": "nothing_found", "label": "Nothing found by our checks",
                                      "advice": "The AI review didn't run on this one.", "tone": "neutral"}}),
    # A guest scan the AI didn't review, such as when the shared budget is spent.
    "guest_basic": (200, {"case_id": "ba51c", "verdict": "LIKELY CLEAN", "score": 4, "tier": "anonymous",
                          **shown("cant_confirm", ("skipped", "Basic scans don't include it."), NOT_OPENED)}),
    "full": (200, {"case_id": "f011", "verdict": "LIKELY CLEAN", "score": 4, "tier": "signed_in",
                   "urls": [{"domain": "example.org"}], "sandbox": [{"final_url": "https://example.org"}],
                   **shown("nothing_found", AI_DONE, OPENED),
                   "ai_opinion": {"summary": "This is a routine invitation."}}),
    # The rules flagged it and the AI lowered it: the stored verdict is low,
    # the result isn't.
    "lowered": (200, {"case_id": "10wered", "verdict": "LIKELY CLEAN", "score": 12, "tier": "signed_in",
                      **shown("cant_confirm", AI_DONE, OPENED), "kind": "sms",
                      "ai_opinion": {"summary": "Probably ordinary."}}),
    "over_limit": (200, {"case_id": "0ver", "verdict": "LIKELY CLEAN", "score": 4, "tier": "signed_in",
                         **shown("cant_confirm", ("skipped", "You've used today's AI scans."), NOT_OPENED),
                         "ai_status": "limit_reached", "uses_left": 0, "refresh_at": REFRESH}),
    # A server from before 1.7: no outcome, checks or left_device.
    "old_server": (200, {"case_id": "01d", "verdict": "LIKELY CLEAN", "score": 4, "tier": "signed_in",
                         "urls": [], "ai_opinion": {"summary": "This is a routine invitation."}}),
    # An older server with no result of its own: the stored verdict is
    # milder than the score it sends. The card must follow the score.
    "old_server_mild": (200, {"case_id": "01dm", "verdict": "LIKELY CLEAN", "score": 60, "tier": "signed_in",
                              "urls": [], "ai_opinion": {"summary": "Looks routine."}}),
    "old_server_middle": (200, {"case_id": "01dn", "verdict": "LIKELY CLEAN", "score": 30, "tier": "signed_in",
                                "urls": [], "ai_opinion": {"summary": "Looks routine."}}),
    "skipped": (200, {"case_id": "5a19", "verdict": "LIKELY CLEAN", "score": 4, "tier": "signed_in",
                      "verdict_label": "Nothing found",
                      "urls": [], "ai_skipped": True}),
    "declined": (200, {"verdict": "LIKELY CLEAN", "score": 4, "tier": "signed_in", "urls": [],
                       "ai_opinion": {"summary": "The AI analyst declined to review this case. Automated checks only."}}),
    # Links that stopped at a sign-in page or didn't open. The server sends a
    # plain note; the raw error and the page's own words must never show.
    "walled": (200, {"case_id": "wa11", "verdict": "SUSPICIOUS", "score": 30, "tier": "signed_in", "kind": "email",
                     **shown("cant_confirm", AI_DONE, OPENED),
                     "urls": [{"domain": "login.example"}, {"domain": "gone.example"}, {"domain": "reset.example"}],
                     "sandbox": [
                         {"final_url": "https://login.example/signin", "landed_on": "login.example",
                          "note": "This link asks you to sign in, so we didn't go further.",
                          "threat_signals": ["Page says: Enter your password to continue"]},
                         {"error": "net::ERR_NAME_NOT_RESOLVED at https://gone.example/x", "landed_on": "gone.example",
                          "note": "We couldn't find this website. The link may be old or mistyped."},
                         {"error": "net::ERR_CONNECTION_RESET at https://reset.example/", "landed_on": "reset.example"}],
                     "ai_opinion": {"summary": "Probably ordinary."}}),
    "invalid": (200, {"message": "Scan interrupted"}),
    "rate_limit": (429, {"detail": {"message": "You've used your 10 free scans for today.", "refresh_at": REFRESH}}),
    "guest": (429, {"detail": {"message": "You've used your 3 free guest scans for today.", "needs_auth": True, "refresh_at": REFRESH}}),
    "busy": (429, {"detail": {"message": "The scanner is busy. Try again shortly."}}),
    "auth": (401, {"detail": "Sign in to CatPhish to scan."}),
    "server": (500, {"detail": "Internal Server Error"}),
    "too_large": (413, {"detail": "That message is too large to scan (1.5 MB limit)."}),
}


class Stub(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def cors(self):
        origin = self.headers.get("Origin") or "*"
        if "\r" in origin or "\n" in origin:
            return
        self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Methods", "POST")

    def do_OPTIONS(self):
        self.send_response(204)
        self.cors()
        self.end_headers()

    # The welcome page asks whether Microsoft sign-in is set up. Sign-in from
    # the extension opens /auth/extension, which here stands for someone
    # already signed in on the website and ends on the done page at once.
    def do_GET(self):
        if self.path.startswith("/auth/extension"):
            query = dict(part.split("=", 1) for part in self.path.partition("?")[2].split("&") if "=" in part)
            if self.path.startswith("/auth/extension/done"):
                page = b"<!doctype html><title>Signed in</title><p>You're signed in."
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page)
                return
            STATE["challenges"].append(query.get("challenge", ""))
            self.send_response(302)
            self.send_header("Location", "/auth/extension/done#" + SIGNIN["code"])
            self.end_headers()
            return
        STATE["config"].append((self.path, self.headers.get("Cookie")))
        if self.path != "/api/config":
            self.send_response(404)
            self.end_headers()
            return
        broken = STATE["microsoft"] == "broken"
        data = b"<html>not json</html>" if broken else json.dumps({"microsoft": STATE["microsoft"]}).encode()
        self.send_response(200)
        self.cors()
        self.send_header("Content-Type", "text/html" if broken else "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/api/extension/session":
            digest = hashlib.sha256(str(body.get("verifier", "")).encode()).digest()
            challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
            STATE["swaps"].append((body.get("code"), self.headers.get("Origin"), self.headers.get("Cookie")))
            good = body.get("code") == SIGNIN["code"] and challenge in STATE["challenges"]
            data = json.dumps({"token": SIGNIN["token"]} if good else {"detail": "Sign-in expired."}).encode()
            self.send_response(200 if good else 400)
            self.cors()
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if self.path == "/api/logout":
            STATE["logouts"].append(self.headers.get("Authorization"))
            data = b'{"ok": true}'
            self.send_response(200)
            self.cors()
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if self.path == "/api/feedback":
            STATE["answers"].append(body)
            data = b'{"ok": true}'
            self.send_response(200)
            self.cors()
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        STATE["calls"].append(body)
        STATE["markers"].append(self.headers.get("X-CatPhish-Guest-AI"))
        STATE["auth"].append(self.headers.get("Authorization"))
        STATE["cookies"].append(self.headers.get("Cookie"))
        time.sleep(0.7)
        if STATE["mode"] == "drop":
            self.close_connection = True
            self.connection.close()
            return
        # Like a browser that keeps the website's cookie from the extension:
        # only the extension's own session counts here, never a cookie.
        signed_in = self.headers.get("Authorization") == "Bearer " + SIGNIN["token"]
        status, payload = RESPONSES["full" if signed_in and STATE["mode"] == "guest" else STATE["mode"]]
        data = json.dumps(payload).encode()
        mime = "application/json"
        if STATE["mode"] == "demo":
            mime = "application/x-ndjson"
            frames = [{"type": "sandbox_url_result", "data": {"screenshot": STATE["capture"]}},
                      {"type": "scan_complete", "data": payload}]
            data = "".join(json.dumps(frame) + "\n" for frame in frames).encode()
        self.send_response(status)
        self.cors()
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except (ConnectionResetError, BrokenPipeError):
            pass  # Withdrawing consent cancels the active request.


server = ThreadingHTTPServer(("127.0.0.1", 0), Stub)
threading.Thread(target=server.serve_forever, daemon=True).start()
API = f"http://127.0.0.1:{server.server_port}"

results = []


def check(name, cond, extra=""):
    results.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra and not cond else ""))


for ending in ("\r", "\n", "\r\n", "\r\n "):
    sent = {}
    Stub.cors(SimpleNamespace(headers={"Origin": "https://example.org" + ending}, send_header=sent.__setitem__))
    check(f"stub omits a multiline origin ({ending!r})", "Access-Control-Allow-Origin" not in sent)


def strip_foot(view):
    """Where the strip under the open message ends."""
    return view.evaluate("document.querySelector('catphish-strip')?.getBoundingClientRect().bottom ?? 0")


def walk(node):
    yield node
    for child in node.get("children", []) or []:
        yield from walk(child)
    for sr in node.get("shadowRoots", []) or []:
        yield from walk(sr)


def attrs(node):
    a = node.get("attributes") or []
    return dict(zip(a[0::2], a[1::2]))


# Exercise the upload archive. Redirect the API in a disposable copy only.
subprocess.run([str(SOURCE / "package.sh")], check=True)
version = json.loads((SOURCE / "manifest.json").read_text())["version"]
with sync_playwright() as p, tempfile.TemporaryDirectory() as profile:
    EXT = Path(profile) / "unpacked"
    with zipfile.ZipFile(SOURCE / "dist" / f"catphish-{version}.zip") as package:
        package.extractall(EXT)
    worker = EXT / "background/service-worker.js"
    prod = "https://catphishai.com"
    assert prod in worker.read_text()
    worker.write_text(worker.read_text().replace(prod, API))
    hello_js = EXT / "welcome/welcome.js"
    assert prod + "/api/config" in hello_js.read_text()
    hello_js.write_text(hello_js.read_text().replace(prod, API))
    manifest = EXT / "manifest.json"
    manifest.write_text(manifest.read_text().replace(prod, "http://127.0.0.1"))
    # Third-party cookies blocked, as in Brave and in strict browser settings.
    (Path(profile) / "Default").mkdir()
    (Path(profile) / "Default" / "Preferences").write_text(
        json.dumps({"profile": {"cookie_controls_mode": 1, "block_third_party_cookies": True}}))
    ctx = p.chromium.launch_persistent_context(
        profile, channel="chromium", headless=True, viewport={"width": 1280, "height": 800},
        args=[f"--disable-extensions-except={EXT}", f"--load-extension={EXT}"])
    sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker")
    base = sw.url.split("/background/")[0]

    # The welcome page opens once, on install only.
    for _ in range(30):
        opened = [tab for tab in ctx.pages if tab.url == base + "/welcome/welcome.html"]
        if opened:
            break
        ctx.pages[0].wait_for_timeout(100)
    check("welcome page opens once after install", len(opened) == 1, [tab.url for tab in ctx.pages])
    if opened:
        hello = opened[0]
        check("welcome page sends nothing by itself", not STATE["calls"])
        first, second = hello.locator("#signIn").bounding_box(), hello.locator("#skip").bounding_box()
        check("skipping is as easy as signing in", (first["width"], first["height"]) == (second["width"], second["height"]), (first, second))
        for scheme, ink in (("dark", "rgb(246, 246, 246)"), ("light", "rgb(15, 15, 15)")):
            hello.emulate_media(color_scheme=scheme)
            check(f"welcome page follows a {scheme} setting", hello.evaluate("getComputedStyle(document.body).color") == ink)
        check("welcome links", hello.locator("#signIn").get_attribute("href") == "https://catphishai.com/login?next=/scan"
              and hello.locator("#signInMicrosoft").get_attribute("href") == "https://catphishai.com/auth/microsoft"
              and hello.locator("#skip").get_attribute("href") == "https://catphishai.com/scan")
        def settled(count, hit=None):
            # Waits until the welcome page's settings request has been answered.
            for _ in range(60):
                if len(STATE["config"]) > count or (hit and hit[0]):
                    break
                hello.wait_for_timeout(50)
            hello.wait_for_timeout(100)

        settled(0)
        check("Microsoft stays hidden while the server hasn't set it up", not hello.locator("#signInMicrosoft").is_visible())
        check("without Microsoft, Google and skipping share one row", abs(first["y"] - second["y"]) < 1, (first, second))
        # A cookie for the test server, so the next check would see it if it were sent.
        ctx.add_cookies([{"name": "__session", "value": "test", "url": API}])
        before = len(STATE["config"])
        hello.reload()
        settled(before)
        check("welcome page asks only for the settings, without cookies",
              len(STATE["config"]) > before and all(c == ("/api/config", None) for c in STATE["config"]), STATE["config"])
        ctx.clear_cookies()
        for broken in ("broken", "down"):
            STATE["microsoft"] = broken
            aborted = [False]
            if broken == "down":
                def refuse(route):
                    aborted[0] = True
                    route.abort()
                hello.route(API + "/api/config", refuse)
            before = len(STATE["config"])
            hello.reload()
            settled(before, aborted)
            check(f"Microsoft stays hidden when the settings are {broken}", not hello.locator("#signInMicrosoft").is_visible())
        hello.unroute(API + "/api/config")
        STATE["microsoft"] = True
        hello.reload()
        hello.locator("#signInMicrosoft").wait_for(state="visible", timeout=3000)
        first, third = hello.locator("#signIn").bounding_box(), hello.locator("#signInMicrosoft").bounding_box()
        check("Microsoft sits under Google once it is set up", third["y"] > first["y"] and abs(third["x"] - first["x"]) < 1, (first, third))
        named = re.findall(r"\b(Edge|Chrome|Chromium|Firefox|Brave|Safari|Opera)\b", hello.locator("body").inner_text())
        check("welcome page names no browser, so it reads right in any of them", not named, named)
        rows = [row.inner_text().split("\t") for row in hello.locator("tbody tr").all()]
        check("welcome page says what an account adds", rows == [
            ["More AI scans", "Yes", "No"], ["Basic scans with no daily limit", "Yes", "No"],
            ["Scan history", "Yes", "No"], ["Investigate deeper", "Yes", "No"]], rows)
        words = hello.locator("body").inner_text()
        check("welcome page gives no scan count", "It gives you more AI scans" in words and not COUNT.search(words),
              COUNT.search(words))
        for name, size in (("desktop", (1280, 900)), ("phone", (390, 844)), ("narrow", (320, 640))):
            hello.set_viewport_size({"width": size[0], "height": size[1]})
            check(f"welcome page fits a {name} screen", hello.evaluate("document.documentElement.scrollWidth <= innerWidth"))
            hello.screenshot(path=str(SHOTS / f"welcome-{name}.png"), full_page=True)
        hello.close()
    for reason in ("update", "chrome_update"):
        sw.evaluate("reason => chrome.runtime.onInstalled.dispatch({reason})", reason)
    ctx.pages[0].wait_for_timeout(500)
    check("no welcome page on an update", not [tab for tab in ctx.pages if "welcome" in tab.url])
    # The same event with "install" does open it, so the check above can fail.
    with ctx.expect_page() as again:
        sw.evaluate("chrome.runtime.onInstalled.dispatch({reason: 'install'})")
    again.value.close()
    popup_url = sw.url.split("/background/")[0] + "/popup/popup.html"
    for path in ("/popup/popup.html", "/warning/warning.html?from=https%3A%2F%2Fexample.com%2F"):
        view = ctx.new_page()
        view.goto(base + path)
        view.wait_for_timeout(300)
        named = re.findall(r"\b(Edge|Chrome|Chromium|Firefox|Brave|Safari|Opera)\b", view.locator("body").inner_text())
        check(f"{path.split('?')[0]} names no browser", not named, named)
        view.close()

    # The toolbar popup fits Chrome's 600px popup height in its start screens,
    # with room to spare, and the warning page's brand label is readable.
    def height(view):
        view.wait_for_timeout(250)
        return view.evaluate("document.fonts.ready.then(() => "
                             "Math.ceil(document.documentElement.getBoundingClientRect().height))")
    contrast = """() => {
      const lum = c => { const [r, g, b] = c.match(/[\\d.]+/g).slice(0, 3).map(Number).map(v => {
        v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; });
        return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
      const [a, b] = [lum(getComputedStyle(document.querySelector('.brand')).color),
                      lum(getComputedStyle(document.querySelector('.card')).backgroundColor)].sort((x, y) => y - x);
      return (a + 0.05) / (b + 0.05);
    }"""
    for scheme in ("dark", "light"):
        view = ctx.new_page()
        view.set_viewport_size({"width": 360, "height": 600})
        view.emulate_media(color_scheme=scheme)
        view.goto(popup_url)
        sizes = {"start": height(view)}
        view.evaluate("signInFree(false)")
        sizes["guest limit"] = height(view)
        view.evaluate("""async () => {
          await chrome.storage.local.set({scanConsent: CatPhishPrivacy.version, account: {token: 'x'.repeat(43)}});
          await chrome.storage.session.set({recentScans: [{id: 'a', label: 'Your parcel', verdict: 'malicious'},
            {id: 'b', label: 'Outlook message', verdict: 'clean', answer: "We couldn't read this email", checksOnly: true}]}); }""")
        view.reload()
        sizes["signed in with recent scans"] = height(view)
        check(f"popup start screens fit in 600px with room to spare ({scheme})",
              max(sizes.values()) <= 590 and view.locator("#account").is_visible()
              and view.locator("#recent").is_visible(), sizes)
        view.locator("#recent summary").click()
        rows = view.locator("#recentList li")
        check(f"popup lists recent scans with the answer they got ({scheme})",
              "Likely scam" in rows.nth(0).inner_text() and "We couldn't read this email" in rows.nth(1).inner_text()
              and view.evaluate("document.documentElement.scrollWidth <= innerWidth"), view.locator("#recentList").inner_text())
        view.evaluate("""async () => { await chrome.storage.local.remove(['scanConsent', 'account']);
          await chrome.storage.session.remove('recentScans'); }""")
        view.goto(base + "/warning/warning.html?from=https%3A%2F%2Fexample.com%2F")
        ratio = view.evaluate(contrast)
        check(f"warning page brand label meets 4.5:1 contrast ({scheme})", ratio >= 4.5, round(ratio, 2))
        view.close()

    ctx.route("https://mail.google.com/**", lambda route: route.fulfill(
        status=200, content_type="text/html", body=FIXTURE))
    page = ctx.new_page()
    console = []
    page.on("console", lambda m: console.append(m.text))
    page.on("pageerror", lambda e: console.append(f"pageerror: {e}"))
    page.goto("https://mail.google.com/mail/u/0/#inbox")
    page.wait_for_timeout(600)
    cdp = ctx.new_cdp_session(page)

    def shadow_nodes():
        root = cdp.send("DOM.getDocument", {"depth": -1, "pierce": True})["root"]
        host = next((n for n in walk(root) if attrs(n).get("data-catphish") == "badge"), None)
        if not host:
            return None, []
        sr = (host.get("shadowRoots") or [None])[0]
        return host, (list(walk(sr)) if sr else [])

    def find(nodes, pred):
        return next((n for n in nodes if n.get("nodeType") == 1 and pred(attrs(n), n)), None)

    def text_of(node):
        return "".join(n.get("nodeValue", "") for n in walk(node) if n.get("nodeType") == 3)

    def box(node):
        try:
            q = cdp.send("DOM.getBoxModel", {"backendNodeId": node["backendNodeId"]})["model"]["border"]
        except Exception:
            return None
        xs, ys = q[0::2], q[1::2]
        return {"left": min(xs), "top": min(ys), "right": max(xs), "bottom": max(ys)}

    def host_display():
        return page.evaluate("document.querySelector('[data-catphish]')?.style.display ?? null")

    def badge():
        _, nodes = shadow_nodes()
        return find(nodes, lambda a, n: "badge" in a.get("class", "").split())

    def card():
        _, nodes = shadow_nodes()
        return find(nodes, lambda a, n: a.get("role") == "dialog")

    def card_open():
        c = card()
        return c is not None and "hidden" not in attrs(c)

    def click_badge():
        b = box(badge())
        page.mouse.click((b["left"] + b["right"]) / 2, (b["top"] + b["bottom"]) / 2)

    def click_button(label):
        node = find(shadow_nodes()[1], lambda a, n: n["nodeName"] == "BUTTON" and text_of(n) == label)
        b = box(node)
        page.mouse.click((b["left"] + b["right"]) / 2, (b["top"] + b["bottom"]) / 2)

    def visible_body_rect():
        return page.evaluate("""() => {
          const b = [...document.querySelectorAll('[data-message-id] .a3s')].filter(e => e.getClientRects().length && !e.closest('[role=dialog]')).pop();
          const r = b.getBoundingClientRect(); const m = document.getElementById('main').getBoundingClientRect();
          return {right: Math.min(r.right, m.right), bottom: Math.min(r.bottom, m.bottom), top: r.top, rawBottom: r.bottom};
        }""")

    # 1. Inbox: nothing built, nothing sent.
    check("no badge UI on the inbox view", host_display() in (None, "none"), host_display())
    check("no network on page load", len(STATE["calls"]) == 0)

    # 2. Compose window with quoted message body: no badge.
    page.evaluate("openCompose()")
    page.wait_for_timeout(400)
    check("no badge for a compose window", host_display() in (None, "none"), host_display())
    page.evaluate("closeCompose()")

    # 3. Open a thread: badge bottom-right of the open (last expanded) message body.
    page.evaluate("openThread('A')")
    page.wait_for_timeout(500)
    check("badge shown when a message is open", host_display() == "block", host_display())
    b = box(badge())
    body = visible_body_rect()
    check("badge is ~30px round", b and abs((b["right"] - b["left"]) - 30) < 1, b)
    check("badge right edge 10px inside the body's right edge", b and abs(b["right"] - (body["right"] - 10)) <= 2, (b, body))
    check("badge sits just under the message, 10px above the end of its strip",
          b and b["top"] >= body["rawBottom"] and abs(b["bottom"] - (strip_foot(page) - 10)) <= 2, (b, body))
    ba = attrs(badge())
    check("badge is a button with the right aria-label", badge()["nodeName"] == "BUTTON" and ba.get("aria-label") == "Check this email with CatPhish", ba)
    hit = page.evaluate(f"document.elementFromPoint({(b['left']+b['right'])/2}, {(b['top']+b['bottom'])/2})?.getAttribute('data-catphish')")
    check("badge is on top at its position", hit == "badge", hit)
    check("opening a message sends nothing", len(STATE["calls"]) == 0)
    page.screenshot(path=str(SHOTS / "1-badge-idle.png"))

    # 4. Click: spinner, then verdict colour + score + card.
    STATE["mode"] = "malicious"
    click_badge()
    page.wait_for_timeout(250)
    check("first click asks before scanning", card_open() and "Before your first scan" in text_of(card()) and not STATE["calls"])
    check("disclosure explains recipients", "our AI provider" in text_of(card()) and "Anthropic" not in text_of(card()) and "Claude" not in text_of(card()) and "Threat services" in text_of(card()))
    check("disclosure covers every guest scan", "Every guest scan, not only the first each day, can send a filtered excerpt" in text_of(card())
          and "to our AI provider" in text_of(card()) and "open links in a separate browser on our server" in text_of(card()), text_of(card()))
    page.screenshot(path=str(SHOTS / "1b-consent.png"))
    click_button("Cancel")
    page.wait_for_timeout(200)
    check("decline sends nothing", not card_open() and not STATE["calls"])
    page.evaluate("""() => {
        const hidden = document.createElement("a");
        hidden.href = "https://private.example/hidden";
        hidden.style.display = "none";
        document.querySelector(".a3s").append(hidden);
    }""")
    click_badge()
    page.wait_for_timeout(250)
    click_button("Agree and scan")
    page.wait_for_timeout(250)
    check("badge shows scanning state", "scanning" in attrs(badge()).get("class", ""), attrs(badge()))
    page.screenshot(path=str(SHOTS / "2-badge-scanning.png"))
    page.wait_for_timeout(1200)
    check("one scan request sent on click", len(STATE["calls"]) == 1, len(STATE["calls"]))
    check("agreeing to the new text sends its marker", STATE["markers"] == ["extension-v4"], STATE["markers"])
    raw = STATE["calls"][0].get("raw", "") if STATE["calls"] else ""
    check("request carries sender, subject, body, links", all(s in raw for s in [
        "From: PayPal Security <security@paypa1-alerts.example>", "Subject: Your account is on hold",
        "unusual activity", "https://paypa1-login.example/verify"]), raw[:300])
    check("hidden links not sent", "private.example" not in raw)
    check("the reader's own address is never sent as the sender or Reply-To",
          "reader@mailbox.example" not in raw and "Reply-To:" not in raw, raw[:300])
    check("collapsed earlier message is not what was scanned", "Earlier message" not in raw)
    check("badge takes the malicious colour", "malicious" in attrs(badge()).get("class", ""), attrs(badge()))
    check("badge shows a mark, not a number", "!" in text_of(badge()) and "91" not in text_of(badge()), text_of(badge()))
    check("badge label says the result in words", attrs(badge()).get("aria-label") == "CatPhish: Likely scam. Show details", attrs(badge()))
    check("card opened", card_open())
    ctext = text_of(card())
    for s in ["Likely scam", ADVICE["likely_scam"], "Look-alike domain", "Urgent deadline",
              "Check safely", "What this message wants you to do", "What to do in the next 5 minutes",
              "What NOT to do", "If you already clicked, replied or paid", "Who to contact",
              "What we checked", "Opened 1 link in a separate browser", "What left your device",
              "A filtered excerpt.", "Was this right?", "View scan history", "A second opinion"]:
        check(f"card shows '{s}'", s in ctext, ctext[:400])
    check("card shows top 3 reasons only (bad first)", ctext.count("Sent from a new domain") == 0 and "SPF passed" not in ctext)
    check("server HTML is rendered as text, not markup", "<img src=x" in ctext)
    check("no script ran from email or server strings", page.evaluate("window.__pwned") is None)
    ca = attrs(card())
    check("card is a labelled dialog", ca.get("role") == "dialog" and ca.get("aria-labelledby") == "cp-title")
    title = find(shadow_nodes()[1], lambda a, n: a.get("id") == "cp-title")
    check("headline has no number", text_of(title) == "Likely scam", text_of(title))
    score = find(shadow_nodes()[1], lambda a, n: n["nodeName"] == "DETAILS" and "91 out of 100" in text_of(n))
    check("the number sits in closed details", score and "open" not in attrs(score) and ctext.count("91") == 1, ctext)
    full = find(shadow_nodes()[1], lambda a, n: n["nodeName"] == "A" and "View scan history" in text_of(n))
    check("View scan history links to the site in a new tab", full and attrs(full).get("href", "").startswith(API) and attrs(full).get("target") == "_blank" and "noopener" in attrs(full).get("rel", ""), full and attrs(full))
    # The badge rests under the message, so a tall card needs a tall window to
    # open below it.
    page.set_viewport_size({"width": 1280, "height": 900})
    page.wait_for_timeout(300)
    cb, bb = box(card()), box(badge())
    room_above = bb["top"] - 10 - 8 >= cb["bottom"] - cb["top"]
    placed = (cb["bottom"] <= bb["top"]) if room_above else (cb["top"] >= bb["bottom"])
    check("card anchored to the badge (above when it fits, else below), right-aligned", cb and placed and abs(cb["right"] - bb["right"]) <= 2, (cb, bb))
    page.screenshot(path=str(SHOTS / "3-card-malicious.png"))
    page.set_viewport_size({"width": 1280, "height": 800})
    page.wait_for_timeout(300)
    cb, bb = box(card()), box(badge())
    check("card with no room above or below the badge: against the top of the window",
          bb["top"] - 18 < cb["bottom"] - cb["top"] and abs(cb["top"] - 8) <= 1, (cb, bb))

    def style(node):
        object_id = cdp.send("DOM.resolveNode", {"backendNodeId": node["backendNodeId"]})["object"]["objectId"]
        return cdp.send("Runtime.callFunctionOn", {"objectId": object_id, "returnByValue": True, "functionDeclaration":
            "function() { const s = getComputedStyle(this); return [s.color, s.backgroundColor, s.direction, s.fontSize]; }"})["result"]["value"]

    # The page's styles stay out, ours stay in, and the card follows the system.
    before, heading = style(card()), page.evaluate("getComputedStyle(document.querySelector('h2.hP')).fontSize")
    page.evaluate("""() => {
        document.documentElement.dir = "rtl";
        const sheet = document.createElement("style");
        sheet.id = "leak";
        sheet.textContent = `:root, * { --ink: lime; --panel: red; --accent: lime; }
            h2, p, button, summary, .card, .badge { color: lime !important; font-size: 40px !important; }`;
        document.head.append(sheet);
    }""")
    check("page styles and a right-to-left page don't reach the card", style(card()) == before and before[2] == "ltr", (before, style(card())))
    page.evaluate("document.getElementById('leak').remove(); document.documentElement.removeAttribute('dir')")
    check("our styles don't reach the page", page.evaluate("getComputedStyle(document.querySelector('h2.hP')).fontSize") == heading
          and page.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--ink')") == "")
    for scheme, colours in (("dark", ["rgb(246, 246, 246)", "rgb(10, 10, 10)"]), ("light", ["rgb(15, 15, 15)", "rgb(255, 255, 255)"])):
        page.emulate_media(color_scheme=scheme)
        check(f"card follows a {scheme} setting", style(card())[:2] == colours, style(card()))

    # 5. Esc closes and returns focus to the badge; Enter reopens without rescanning.
    page.keyboard.press("Escape")
    page.wait_for_timeout(150)
    check("Esc closes the card", not card_open())
    page.keyboard.press("Enter")
    page.wait_for_timeout(200)
    check("Enter on the focused badge reopens the card", card_open())
    check("reopening uses the result, no new request", len(STATE["calls"]) == 1)
    page.keyboard.press("Tab")
    page.keyboard.press("Tab")
    page.keyboard.press("Tab")
    page.keyboard.press("Tab")
    page.wait_for_timeout(100)
    check("Tab stays inside the card", card_open() and page.evaluate("document.activeElement?.getAttribute('data-catphish')") == "badge")
    page.mouse.click(400, 300)
    page.wait_for_timeout(150)
    check("click outside closes the card", not card_open())
    page.keyboard.press("Escape")

    # 6. Navigate away and back: verdict colour immediately, no rescan.
    page.evaluate("openInbox()")
    page.wait_for_timeout(400)
    check("badge hidden after leaving the message", host_display() == "none", host_display())
    page.evaluate("openThread('A')")
    page.wait_for_timeout(400)
    check("reopened message keeps its result", "Likely scam" in attrs(badge()).get("aria-label", ""))
    check("reopened message shows cached verdict colour", "malicious" in attrs(badge()).get("class", ""))
    check("no rescan on reopen", len(STATE["calls"]) == 1)

    # 7. Error states.
    def scan_thread(key, mode):
        STATE["mode"] = mode
        page.evaluate(f"openThread('{key}')")
        page.wait_for_timeout(400)
        click_badge()
        page.wait_for_timeout(1300)
        return text_of(card()) if card_open() else ""

    t = scan_thread("B", "rate_limit")
    check("rate limit card with unlock time", "Daily scan limit reached" in t and
          ("Your next scan unlocks at " in t or "Your next scan unlocks tomorrow at " in t)
          and "at tomorrow" not in t, t)
    check("rate limit card gives no scan count, whatever the server says",
          "You've used today's scans." in t and not COUNT.search(t), t)
    page.screenshot(path=str(SHOTS / "4-card-rate-limit.png"))
    page.keyboard.press("Escape")

    # Fresh page session for each remaining error state, so each message starts idle.
    def fresh_scan(key, mode):
        sw.evaluate("chrome.storage.session.clear()")
        page.reload()
        page.wait_for_timeout(500)
        return scan_thread(key, mode)

    t = fresh_scan("B", "guest")
    check("out of guest scans: asks to sign in, in the website's words, with one button",
          "You've used today's guest scans" in t and "Sign in free to keep scanning." in t
          and "Sign in free for more scans" in t and "didn't finish" not in t, t)
    counted = [w for w in ("network", "IP address", "device", "tomorrow", "Wi-Fi", "More guest scans") if w in t]
    check("out of guest scans: no scan count, and nothing about how scans are counted",
          not counted and not COUNT.search(t), (counted, t))
    check("guest limit card has no maker's note", "CatPhish is free for everyone" not in t
          and "catphish.support@gmail.com" not in t, t)
    check("out of guest scans: no error colour on the badge", "error" not in attrs(badge()).get("class", "")
          and "malicious" not in attrs(badge()).get("class", ""), attrs(badge()))
    page.screenshot(path=str(SHOTS / "5-card-guest-limit.png"))

    # One click signs in. The sign-in tab closes itself, the mail tab comes
    # back, and the scan that hit the limit runs again, signed in. Cookies
    # never decide it: the stub ignores them, like Brave keeping the site's
    # cookie from the extension.
    before = len(STATE["calls"])
    with ctx.expect_page() as opening:
        click_button("Sign in free for more scans")
    signin = opening.value
    try:
        signin.wait_for_event("close", timeout=8000)
        closed = True
    except Exception:
        closed = False
    check("sign-in tab closes itself once signed in", closed, signin.url if not closed else "")
    for _ in range(40):
        if len(STATE["calls"]) > before and card_open() and "routine invitation" in text_of(card()):
            break
        page.wait_for_timeout(100)
    t = text_of(card()) if card_open() else ""
    check("the refused scan runs again by itself, signed in", len(STATE["calls"]) == before + 1
          and "This is a routine invitation." in t and STATE["auth"][-1] == "Bearer " + SIGNIN["token"], (t, STATE["auth"][-2:]))
    check("the mail tab is in front again", page.evaluate("document.visibilityState") == "visible")
    check("sign-in code swapped once, from the extension, without cookies", len(STATE["swaps"]) == 1
          and STATE["swaps"][0][0] == SIGNIN["code"] and str(STATE["swaps"][0][1]).startswith("chrome-extension://")
          and STATE["swaps"][0][2] is None, STATE["swaps"])
    check("the secret never leaves the extension", all(len(c) == 43 for c in STATE["challenges"])
          and "verifier" not in json.dumps(sw.evaluate("chrome.storage.session.get(null)")))
    page.screenshot(path=str(SHOTS / "5b-card-signed-in-retry.png"))

    # Signing out in the popup ends the extension's session on the server,
    # and its scans then carry no website cookie until the next sign-in.
    ctx.add_cookies([{"name": "__session", "value": "test", "url": API}])
    fresh_scan("B", "guest")  # Signed in, so the stub answers with a full result.
    sent_before = STATE["cookies"][-1]
    view = ctx.new_page()
    view.goto(popup_url)
    view.locator("#signOut").click()
    view.locator("#account").wait_for(state="hidden")
    check("signing out ends the extension's session on the server",
          STATE["logouts"][-1:] == ["Bearer " + SIGNIN["token"]], STATE["logouts"])
    fresh_scan("B", "guest")
    check("after signing out, scans carry neither the session nor the website cookie",
          sent_before and STATE["cookies"][-1] is None and STATE["auth"][-1] is None,
          (sent_before, STATE["cookies"][-1], STATE["auth"][-1]))
    # Signing in again brings the website cookie back. A double click opens one tab.
    asked = len(STATE["challenges"])
    view.evaluate("""() => { chrome.runtime.sendMessage({type: "SIGN_IN"});
                             chrome.runtime.sendMessage({type: "SIGN_IN"}); }""")
    for _ in range(50):
        if sw.evaluate("chrome.storage.local.get('account')").get("account"):
            break
        page.wait_for_timeout(100)
    page.wait_for_timeout(500)
    check("a double click on sign in opens one sign-in tab", len(STATE["challenges"]) == asked + 1,
          STATE["challenges"][asked:])
    fresh_scan("B", "guest")
    check("signed in again, scans carry the website cookie again", STATE["cookies"][-1] is not None
          and STATE["auth"][-1] == "Bearer " + SIGNIN["token"], (STATE["cookies"][-1], STATE["auth"][-1]))
    view.close()
    ctx.clear_cookies()

    # A sign-in the server no longer knows is forgotten, so the popup and the
    # card agree. A busy server signs nobody out.
    stale = "y" * 43
    for mode, forgotten in (("guest", True), ("auth", True), ("busy", False)):
        sw.evaluate("t => chrome.storage.local.set({account: {token: t}})", stale)
        fresh_scan("B", mode)
        kept = sw.evaluate("chrome.storage.local.get('account')").get("account")
        check(f"an expired sign-in is {'forgotten' if forgotten else 'kept'} on a {mode} reply",
              (kept is None) == forgotten, kept)
    # The rest of the run is a guest again.
    sw.evaluate("chrome.storage.local.remove(['account', 'signedOut'])")

    t = fresh_scan("B", "busy")
    check("capacity limit offers retry without daily limit claim", "Try again" in t and "Daily scan limit" not in t, t)
    t = fresh_scan("B", "checks_only")
    check("Nothing found by our checks is grey, never the green",
          "checks-only" in attrs(badge()).get("class", "") and "Nothing found by our checks" in t, attrs(badge()))
    t = fresh_scan("B", "server")
    check("server error card with Try again", "The scan didn't finish" in t and "Try again" in t
          and "Internal Server Error" not in t, t)
    page.screenshot(path=str(SHOTS / "6-card-server-error.png"))
    before = len(STATE["calls"])
    STATE["mode"] = "clean"
    retry = find(shadow_nodes()[1], lambda a, n: n["nodeName"] == "BUTTON" and text_of(n) == "Try again")
    rb = box(retry)
    page.mouse.click((rb["left"] + rb["right"]) / 2, (rb["top"] + rb["bottom"]) / 2)
    page.wait_for_timeout(1300)
    check("Try again rescans", len(STATE["calls"]) == before + 1)
    check("guest low score takes the clean colour", "clean" in attrs(badge()).get("class", "")
          and "checks-only" not in attrs(badge()).get("class", ""), attrs(badge()))
    t = text_of(card())
    check("guest AI scan lists the AI review and the links", "saw no clear warning signs" in t and "Opened 1 link" in t and "View scan history" not in t, t)
    check("nothing found is never a promise", "Nothing found" in t and "That's not a guarantee" in t, t)
    check("guest result says what an account adds, without a scan count",
          "Sign in for more scans and deeper investigations." in t and not COUNT.search(t), t)
    page.screenshot(path=str(SHOTS / "7-card-clean.png"))

    page.reload()
    page.wait_for_timeout(500)
    page.evaluate("openThread('B')")
    page.wait_for_timeout(500)
    check("after a Gmail reload the session cache restores the verdict, no request", "clean" in attrs(badge()).get("class", "") and len(STATE["calls"]) == before + 1, attrs(badge()))

    # A result saved by 1.7.0, written out here in its stored shape.
    sw.evaluate("""entry => chrome.storage.session.get(null).then(all => {
        const key = Object.keys(all).find(k => k.startsWith("v2:"));
        return chrome.storage.session.set({[key]: {timestamp: Date.now(), data: entry}});
    })""", {"id": "01d", "tier": "anonymous", "verdict": "suspicious", "label": "Can't confirm",
            "advice": ADVICE["cant_confirm"], "score": 33, "coverage": "", "verify": "Call them.", "plan": None,
            "checks": [{"name": "Sender", "status": "done", "detail": ""}], "cached": True})
    page.reload()
    page.wait_for_timeout(500)
    page.evaluate("openThread('B')")
    page.wait_for_timeout(500)
    click_badge()
    page.wait_for_timeout(200)
    t = text_of(card())
    check("a result saved by 1.7.0 still opens", card_open() and "Can't confirm" in t and "Sender" in t
          and "Saved result" in t and "undefined" not in t and len(STATE["calls"]) == before + 1, t)

    t = fresh_scan("B", "old_server_mild")
    check("without the server's result, a score of 60 is never 'Nothing found'", "Likely scam" in t
          and "Nothing found" not in t and "60 out of 100" in t and "malicious" in attrs(badge()).get("class", ""), t)
    t = fresh_scan("B", "old_server_middle")
    check("without the server's result, a score of 30 reads 'Be careful'", "Be careful" in t
          and "30 out of 100" in t and "suspicious" in attrs(badge()).get("class", ""), t)
    t = fresh_scan("B", "walled")
    check("a link behind a sign-in page gets the server's plain note", "This link asks you to sign in, so we didn't go further." in t
          and "We couldn't find this website. The link may be old or mistyped." in t, t)
    check("never a raw error or the page's own words", "ERR_" not in t and "net::" not in t
          and "Enter your password" not in t and "Could not inspect" in t, t)
    t = fresh_scan("B", "guest_basic")
    check("guest result lists what was skipped", "Basic scans don't open links." in t and "Basic scans don't include it." in t
          and "Nothing went to an AI." in t and "View scan history" not in t, t)
    check("no AI review, no Nothing found", "Be careful" in t and "Nothing found" not in t, t)

    # Tall card above a badge low in the pane: open thread C (long), scan, card above.
    sw.evaluate("chrome.storage.session.clear()")
    STATE["mode"] = "malicious"
    page.evaluate("openThread('C')")
    page.wait_for_timeout(400)
    click_badge()
    page.wait_for_timeout(1300)
    cb, bb = box(card()), box(badge())
    check("card opens above a badge low in the pane", cb and cb["bottom"] <= bb["top"] and abs(cb["right"] - bb["right"]) <= 2, (cb, bb))
    page.screenshot(path=str(SHOTS / "3b-card-above.png"))
    page.keyboard.press("Escape")

    # A short card above the badge moves up when a section opens, not over the badge.
    # A saved result is the short one.
    fresh_scan("C", "old_server")
    page.reload()
    page.wait_for_timeout(500)
    page.evaluate("openThread('C')")
    page.wait_for_timeout(400)
    click_badge()
    page.wait_for_timeout(250)
    short = box(card())
    summary = box(find(shadow_nodes()[1], lambda a, n: n["nodeName"] == "SUMMARY" and text_of(n) == "Risk score"))
    page.mouse.click(summary["left"] + 20, (summary["top"] + summary["bottom"]) / 2)
    page.wait_for_timeout(250)
    cb, bb = box(card()), box(badge())
    check("opening a section keeps the card above the badge", cb["bottom"] - cb["top"] > short["bottom"] - short["top"]
          and cb["bottom"] <= bb["top"], (short, cb, bb))
    page.keyboard.press("Escape")

    t = fresh_scan("B", "drop")
    check("offline card when the server can't be reached", "Can't reach CatPhish" in t and "Try again" in t, t)

    t = fresh_scan("B", "too_large")
    check("too-large card", "This email is too large to scan" in t, t)

    page.reload()
    page.wait_for_timeout(500)
    n0 = len(STATE["calls"])
    t = scan_thread("E", "malicious")
    check("empty message: 'Nothing to scan', nothing sent", "Nothing to scan" in t and len(STATE["calls"]) == n0, t)
    page.keyboard.press("Escape")

    # 8. Long message: badge rides the bottom of the reading pane, then the message end.
    page.evaluate("openThread('C')")
    page.wait_for_timeout(400)
    b = box(badge())
    main = page.evaluate("(() => { const r = document.getElementById('main').getBoundingClientRect(); return {bottom: r.bottom, right: r.right}; })()")
    body = visible_body_rect()
    check("long message: badge pinned to bottom of visible pane", abs(b["bottom"] - (min(body["rawBottom"], main["bottom"]) - 10)) <= 2, (b, main, body))
    page.evaluate("document.getElementById('main').scrollTop = 1e6")
    page.wait_for_timeout(200)
    b2 = box(badge())
    body = visible_body_rect()
    check("after scrolling to the end: badge just under the message", b2["top"] >= body["rawBottom"] - 0.5
          and abs(b2["bottom"] - (strip_foot(page) - 10)) <= 2, (b2, body))
    page.screenshot(path=str(SHOTS / "8-long-message-scrolled.png"))

    # 9. Window resize follows.
    page.set_viewport_size({"width": 900, "height": 700})
    page.wait_for_timeout(300)
    b3 = box(badge())
    body = visible_body_rect()
    check("resize: badge follows the body's right edge", abs(b3["right"] - (body["right"] - 10)) <= 2, (b3, body))

    # 10. Reduced motion: spinner animation off.
    page.emulate_media(reduced_motion="reduce")
    sheet_ok = page.evaluate("matchMedia('(prefers-reduced-motion: reduce)').matches")
    check("reduced-motion media emulated", sheet_ok)

    t = fresh_scan("B", "full")
    check("signed-in full scan explains both checks", "Opened 1 link" in t and "saw no clear warning signs" in t and "routine invitation" in t and "Nothing found" in t and "Check safely" in t and "AI scans a day?" not in t, t)
    t = fresh_scan("B", "lowered")
    check("a message the AI lowered says Be careful", "Be careful" in t and ADVICE["cant_confirm"] in t and "Nothing found" not in t, t)
    check("a lowered message takes the amber colour", "suspicious" in attrs(badge()).get("class", ""), attrs(badge()))

    # "Was this right?": No asks once more, and only the answer is sent.
    def answer(label):
        button = find(shadow_nodes()[1], lambda a, n: n["nodeName"] == "BUTTON" and text_of(n) == label)
        cdp.send("DOM.scrollIntoViewIfNeeded", {"backendNodeId": button["backendNodeId"]})
        click_button(label)
        page.wait_for_timeout(300)
        return text_of(card())

    n0 = len(STATE["calls"])
    t = answer("No")
    check("No asks what it really was, before sending", "What was it really?" in t and not STATE["answers"], STATE["answers"])
    page.screenshot(path=str(SHOTS / "9-card-feedback.png"))
    t = answer("A real message")
    check("answer is confirmed", "We saved your answer, not the message." in t and "What was it really?" not in t, t)
    page.evaluate("window.__keys = 0; document.addEventListener('keydown', () => { window.__keys++; })")
    page.keyboard.press("#")
    check("after an answer, keys still stay out of the inbox's shortcuts", page.evaluate("window.__keys") == 0)
    check("the answer carries no message content", STATE["answers"] == [{
        "case_id": "10wered", "verdict": "LIKELY CLEAN", "outcome": "cant_confirm", "kind": "sms",
        "rating": "wrong", "correct_label": "legit"}] and len(STATE["calls"]) == n0, STATE["answers"])

    # The rating question: after a week and 5 scans, never under a warning.
    def usage(**change):
        sw.evaluate("change => chrome.storage.local.set({usage: change})", change)

    def used():
        return sw.evaluate("chrome.storage.local.get('usage').then(all => all.usage)")

    asks, week = "Enjoying CatPhish?", 8 * 86400000
    old = int(time.time() * 1000) - week
    before = used()["scans"]
    t = fresh_scan("B", "full")
    check("a new user isn't asked for a rating, and scans are counted", asks not in t and used()["scans"] == before + 1, used())
    usage(scans=3, since=old)
    check("no rating question before 5 scans", asks not in fresh_scan("B", "full"))
    usage(scans=40, since=int(time.time() * 1000))
    check("no rating question in the first week", asks not in fresh_scan("B", "full"))
    usage(scans=40, since=old)
    check("no rating question under a warning", asks not in fresh_scan("B", "malicious") + fresh_scan("B", "lowered"))
    t = fresh_scan("B", "full")
    check("then it asks, after a Nothing found result", asks in t and "Rate CatPhish" in t and "No thanks" in t, t)
    link = find(shadow_nodes()[1], lambda a, n: n["nodeName"] == "A" and text_of(n) == "Rate CatPhish")
    check("the rating link is the store's", "odannfdijmddamkgnfgodpklipcpimoo/reviews" in attrs(link)["href"], attrs(link))
    cdp.send("DOM.scrollIntoViewIfNeeded", {"backendNodeId": link["backendNodeId"]})
    page.screenshot(path=str(SHOTS / "9b-card-rating.png"))
    calls, answers = len(STATE["calls"]), len(STATE["answers"])
    t = answer("No thanks")
    check("No thanks ends it and sends nothing", "We won't ask again." in t and asks not in t and used()["done"]
          and (len(STATE["calls"]), len(STATE["answers"])) == (calls, answers), (t, used()))
    check("it never asks again", asks not in fresh_scan("B", "full"))
    usage(scans=40, since=old)
    check("ignored, it stops after 3 times", [asks in fresh_scan("B", "full") for _ in range(4)] == [True, True, True, False], used())
    usage(scans=40, since=old)

    t = fresh_scan("B", "over_limit")
    check("over the daily limit: a result and the reason, no maker's note",
          "Be careful" in t and "this was a basic scan" in t and "Basic scans keep going with no daily limit." in t
          and "AI scans are back at" in t and "CatPhish is free for everyone" not in t, t)
    check("over the daily limit: no scan count", "You've used today's AI scans" in t and not COUNT.search(t), t)
    page.screenshot(path=str(SHOTS / "10-card-over-limit.png"))
    answer("Yes")
    check("Yes is sent at once", STATE["answers"][-1]["rating"] == "accurate" and STATE["answers"][-1]["correct_label"] == "", STATE["answers"])
    t = fresh_scan("B", "old_server")
    check("an older server still gives a result and its coverage", "Nothing found" in t and "AI analysis: complete" in t and "undefined" not in t, t)
    t = fresh_scan("B", "skipped")
    check("older server: explicit AI skip and no links", "no links found" in t and "AI analysis: skipped" in t, t)
    check("older server: no AI review is never Nothing found", "Be careful" in t and "Nothing found" not in t, t)
    t = fresh_scan("B", "declined")
    check("older server: AI refusal does not imply full analysis", "AI analysis: declined" in t, t)
    t = fresh_scan("B", "invalid")
    check("invalid API result never labelled clean", "valid verdict" in t and "Nothing found" not in t and "clean" not in t.lower(), t)

    # Use the actual toolbar document and worker. Neither a direct scan message
    # nor a stale Gmail tab can skip a withdrawal.
    popup = ctx.new_page()
    popup.goto(popup_url)
    popup.locator("#withdraw").click()
    popup.get_by_text("Consent withdrawn", exact=False).wait_for()
    check("withdrawal clears browser results", not sw.evaluate("chrome.storage.session.get(null)"))
    check("withdrawal closes open Gmail result", not card_open())
    n0 = len(STATE["calls"])
    response = popup.evaluate("""chrome.runtime.sendMessage({type: "SCAN_TEXT", payload: {text: "Blocked"}})""")
    check("worker rejects unconsented scans", response.get("kind") == "consent" and len(STATE["calls"]) == n0, response)
    check("popup hides an empty list of recent scans", popup.locator("#recent").is_hidden())
    # The picture is chosen with the browser's own control, kept for keyboards
    # and screen readers, and shown as a row with its name.
    popup.get_by_label("Add a screenshot").set_input_files(
        {"name": "parcel-text.png", "mimeType": "image/png", "buffer": b"png"})
    check("popup names the chosen screenshot", popup.locator(".picker label").inner_text().strip() == "parcel-text.png"
          and popup.locator("#scanButton").inner_text() == "Check a screenshot")
    popup.get_by_role("button", name="Remove screenshot").click()
    check("popup removes the screenshot and keeps the keyboard there",
          popup.evaluate("document.activeElement.id + document.activeElement.files.length") == "scanImage0"
          and popup.locator("#scanInput").is_enabled())
    popup.locator("#scanInput").fill("A private invitation")
    popup.locator("#scanButton").click()
    popup.locator("#consent").wait_for()
    check("popup asks after withdrawal", len(STATE["calls"]) == n0)
    popup.locator("#cancel").click()
    check("popup cancel sends nothing", len(STATE["calls"]) == n0 and popup.locator("#consent").is_hidden())
    STATE["mode"] = "guest_basic"
    popup.locator("#scanButton").click()
    popup.locator("#accept").click()
    popup.locator("#resultBox").wait_for()
    t = popup.locator("#resultBox").inner_text()
    check("popup shows the result, the checks and what left", "Be careful" in t and "Basic scans don't open links." in t and "What left your device" in t and "4 out of 100" not in t, t)
    check("popup approval sends only pasted text", len(STATE["calls"]) == n0 + 1 and STATE["calls"][-1]["raw"] == "A private invitation")
    check("recent scans exclude pasted text", "private invitation" not in str(sw.evaluate("chrome.storage.session.get(null)")))
    popup.locator("#recent summary").click()
    check("popup folds recent scans away until asked", popup.locator("#recentList").inner_text().split("\n")[0] == "Message"
          and "Be careful" in popup.locator("#recentList").inner_text())
    STATE["mode"] = "guest"
    popup.locator("#scanButton").click()
    popup.get_by_role("button", name="Sign in free for more scans").wait_for()
    t = popup.locator("#resultBox").inner_text()
    check("popup, out of guest scans: asks to sign in, with no scan count",
          "You've used today's guest scans" in t and "Sign in free to keep scanning." in t and not COUNT.search(t), t)
    popup.screenshot(path=str(SHOTS / "12c-popup-guest-limit.png"))
    STATE["mode"] = "full"
    popup.locator("#scanButton").click()
    popup.get_by_text("saw no clear warning signs", exact=False).wait_for()
    check("popup full scan explains AI and links", "Opened 1 link" in popup.locator("#resultBox").inner_text())
    popup.get_by_role("link", name="Rate CatPhish").wait_for()
    popup.locator(".cp-ask").last.scroll_into_view_if_needed()
    popup.screenshot(path=str(SHOTS / "12b-popup-rating.png"))
    # Aborted, not faked: Chromium quits when a stand-in page loads there.
    visited = []
    ctx.route("https://chromewebstore.google.com/**", lambda route: (visited.append(route.request.url), route.abort()))
    with ctx.expect_page() as store:
        popup.get_by_role("link", name="Rate CatPhish").click()
    check("the popup opens the store and won't ask again", used()["done"] and visited and visited[0].endswith("/reviews"), (used(), visited))
    store.value.close()
    popup.get_by_role("button", name="Not sure").click()
    popup.get_by_text("We saved your answer", exact=False).wait_for()
    check("popup sends Not sure", STATE["answers"][-1]["rating"] == "unsure", STATE["answers"][-1])
    popup.locator("#scanButton").click()
    popup.wait_for_timeout(150)
    popup.locator("#withdraw").click()
    popup.get_by_text("Consent withdrawn", exact=False).wait_for()
    popup.wait_for_timeout(950)
    check("withdrawing during a scan discards the pending result",
          len(STATE["calls"]) == n0 + 4 and not sw.evaluate("chrome.storage.session.get(null)"))
    popup.close()
    page.bring_to_front()
    page.wait_for_timeout(400)
    click_badge()
    page.wait_for_timeout(250)
    check("Gmail asks again after popup withdrawal", "Before your first scan" in text_of(card()) and len(STATE["calls"]) == n0 + 4)

    # 1.8 stored consent 3, before Gmail scans sent the whole email, 1.6 and
    # 1.7.0 stored 2, for AI on the first guest scan only, and 1.5 stored 1.
    # All are asked again, and nothing is sent until they agree.
    STATE["mode"] = "clean"
    changed = "What a scan can send has changed"
    consent = "chrome.storage.local.get('scanConsent').then(all => all.scanConsent)"
    page.keyboard.press("Escape")
    n0 = len(STATE["calls"])
    for old in (1, 2, 3):
        sw.evaluate("old => chrome.storage.local.set({scanConsent: old})", old)
        page.reload()
        page.wait_for_timeout(500)
        page.evaluate("openThread('B')")
        page.wait_for_timeout(400)
        click_badge()
        page.wait_for_timeout(300)
        t = text_of(card()) if card_open() else ""
        check(f"consent {old}: the inbox asks again and says why", changed in t and "Every guest scan" in t and len(STATE["calls"]) == n0, t)
        page.screenshot(path=str(SHOTS / "11-card-asked-again.png"))
        click_button("Cancel")
        page.wait_for_timeout(900)
        check(f"consent {old}: Cancel closes the box and sends nothing", not card_open() and len(STATE["calls"]) == n0)
        click_badge()
        page.wait_for_timeout(300)
        page.keyboard.press("Escape")
        page.wait_for_timeout(900)
        check(f"consent {old}: Escape closes the box and sends nothing", not card_open() and len(STATE["calls"]) == n0)

        popup = ctx.new_page()
        popup.goto(popup_url)
        for message in ({"type": "SCAN_TEXT", "payload": {"text": "Blocked"}},
                        {"type": "SCAN_EMAIL", "payload": {"sender": "a@b.example", "bodySnippet": "Blocked"}},
                        {"type": "INVESTIGATE", "case": {"evidence": "{}"}}):
            response = popup.evaluate("""message => new Promise(resolve => {
                const port = chrome.runtime.connect({name: "catphish-v2"});
                port.onMessage.addListener(resolve);
                port.postMessage(message);
            })""", message)
            check(f"consent {old}: the worker refuses {message['type']}",
                  response.get("kind") == "consent" and len(STATE["calls"]) == n0, response)
        popup.locator("#scanInput").fill("A private invitation")
        popup.locator("#scanButton").click()
        popup.locator("#consent").wait_for()
        check(f"consent {old}: the popup asks again and says why", popup.locator("#privacyTitle").inner_text() == changed
              and "Every guest scan" in popup.locator("#disclosure").inner_text() and len(STATE["calls"]) == n0)
        popup.screenshot(path=str(SHOTS / "12-popup-asked-again.png"))
        # Chrome cuts a toolbar popup off at 600px.
        bottom = popup.locator("#accept").bounding_box()
        check(f"consent {old}: both buttons fit in the toolbar popup", bottom["y"] + bottom["height"] <= 600, bottom)
        popup.locator("#cancel").click()
        popup.wait_for_timeout(900)
        check(f"consent {old}: popup Cancel closes the box and sends nothing", popup.locator("#consent").is_hidden()
              and popup.locator("#scanInput").input_value() == "A private invitation" and len(STATE["calls"]) == n0)
        popup.close()
        page.bring_to_front()
        check(f"consent {old}: cancelling agrees to nothing", sw.evaluate(consent) == old, sw.evaluate(consent))
    click_badge()
    page.wait_for_timeout(300)
    click_button("Agree and scan")
    page.wait_for_timeout(1300)
    check("agreeing again saves the new consent and scans once", sw.evaluate(consent) == 4 and len(STATE["calls"]) == n0 + 1
          and STATE["markers"][-1] == "extension-v4", (sw.evaluate(consent), STATE["markers"][-1]))

    # Gmail: the whole email from "Show original", with attachment contents
    # emptied in the browser, so the server's spam filter can read it.
    original = "\r\n".join([
        "Received: from mx.example.net by mx.google.com; Tue, 15 Dec 2026 10:00:00 +0000",
        "Message-ID: <whole@example.net>", "Date: Tue, 15 Dec 2026 10:00:00 +0000",
        "From: Shop <news@example.net>", "Subject: Your order",
        'Content-Type: multipart/mixed; boundary="b1"', "",
        "--b1", "Content-Type: text/plain", "", "Thanks for your order.",
        "--b1", 'Content-Type: application/pdf; name="invoice.pdf"',
        'Content-Disposition: attachment; filename="invoice.pdf"', "", "PRIVATEPDFBYTES",
        "--b1--", ""])
    asked = []

    def show_original(route):
        asked.append(route.request.url)
        route.fulfill(status=200, content_type="text/html",
                      body="<html><body><pre id=raw_message_text>" + original.replace("<", "&lt;")
                      + "</pre></body></html>")

    ctx.route("https://mail.google.com/mail/u/0/?view=om*", show_original)
    page.keyboard.press("Escape")
    page.evaluate("openThread('G')")
    page.wait_for_timeout(900)
    n0 = len(STATE["calls"])
    click_badge()
    page.wait_for_timeout(1500)
    sent = STATE["calls"][-1].get("raw", "") if len(STATE["calls"]) > n0 else ""
    check("Gmail asks for this message's original", asked and "permmsgid=msg-f%3A1786430192374615" in asked[0], asked)
    check("the scan sends the whole email, headers included", sent.startswith("Received: from mx.example.net")
          and "Message-ID: <whole@example.net>" in sent and "Thanks for your order." in sent, sent[:200])
    check("attachment contents never leave the browser", "PRIVATEPDFBYTES" not in sent
          and 'filename="invoice.pdf"' in sent, sent[-300:])
    ctx.unroute("https://mail.google.com/mail/u/0/?view=om*")
    sw.evaluate("chrome.storage.local.remove('scanConsent')")

    # Store images use the real extension against a labelled synthetic email.
    ctx.route("https://mail.google.com/demo", lambda route: route.fulfill(
        status=200, content_type="text/html", body=(HERE / "store-fixture.html").read_text()))
    page.emulate_media(color_scheme="dark")
    page.set_viewport_size({"width": 1280, "height": 800})
    page.goto("https://mail.google.com/demo")
    page.wait_for_timeout(500)
    click_badge()
    page.wait_for_timeout(300)
    check("store demo shows real consent card", "Before your first scan" in text_of(card()))
    page.screenshot(path=str(SHOTS / "store-consent.png"))
    preview = ctx.new_page()
    preview.set_viewport_size({"width": 560, "height": 210})
    preview.set_content("""<body style="margin:0;background:#edf3f9;font:18px system-ui;color:#1b335c">
        <header style="padding:14px;background:#1b335c;color:white">TD BANK · DEMONSTRATION PAGE</header>
        <main style="margin:24px"><b>Account verification</b><p>We need you to confirm your password.</p>
        <div style="padding:8px 12px;background:white;color:#61708a">Password</div></main>""")
    STATE["capture"] = base64.b64encode(preview.screenshot(type="jpeg")).decode()
    preview.close()
    page.bring_to_front()
    STATE["mode"] = "demo"
    click_button("Agree and scan")
    page.wait_for_timeout(1400)
    check("store demo shows real result card", "Password request" in text_of(card()))
    summary = find(shadow_nodes()[1], lambda a, n: n["nodeName"] == "SUMMARY" and "Screenshot" in text_of(n))
    check("demo capture is attached to the loaded domain", summary and "td-check.example" in text_of(summary))
    cdp.send("DOM.scrollIntoViewIfNeeded", {"backendNodeId": summary["backendNodeId"]})
    bounds = box(summary)
    page.mouse.click(bounds["left"] + 6, bounds["top"] + 9)
    page.wait_for_timeout(160)
    capture = find(shadow_nodes()[1], lambda a, n: n["nodeName"] == "IMG" and "Screenshot of" in a.get("alt", ""))
    check("sandbox capture renders as a JPEG with no external image request",
          capture and attrs(capture)["src"].startswith("data:image/jpeg;base64,") and box(capture))
    cache = str(sw.evaluate("chrome.storage.session.get(null)"))
    check("inbox cache excludes the capture and full URL", "/9j/" not in cache and "td-check.example" not in cache)
    cdp.send("DOM.scrollIntoViewIfNeeded", {"backendNodeId": find(shadow_nodes()[1], lambda a, n: a.get("id") == "cp-title")["backendNodeId"]})
    page.wait_for_timeout(150)
    page.screenshot(path=str(SHOTS / "store-verdict.png"))

    # 11. Outlook on the web: the same badge against OWA-style markup.
    ctx.route("https://outlook.live.com/**", lambda route: route.fulfill(
        status=200, content_type="text/html", body=(HERE / "outlook-fixture.html").read_text()))
    opage = ctx.new_page()
    oconsole = []
    opage.on("console", lambda m: oconsole.append(m.text))
    opage.on("pageerror", lambda e: oconsole.append(f"pageerror: {e}"))
    o0 = len(STATE["calls"])
    opage.goto("https://outlook.live.com/mail/0/id/AAQkAGI2Z?ItemID=AAQkAGI2Z")
    opage.wait_for_timeout(700)
    ocdp = ctx.new_cdp_session(opage)

    def oshadow_nodes():
        root = ocdp.send("DOM.getDocument", {"depth": -1, "pierce": True})["root"]
        host = next((n for n in walk(root) if attrs(n).get("data-catphish") == "badge"), None)
        if not host:
            return None, []
        sr = (host.get("shadowRoots") or [None])[0]
        return host, (list(walk(sr)) if sr else [])

    def ofind(nodes, pred):
        return next((n for n in nodes if n.get("nodeType") == 1 and pred(attrs(n), n)), None)

    def otext(node):
        return "".join(n.get("nodeValue", "") for n in walk(node) if n.get("nodeType") == 3)

    def obox(node):
        try:
            q = ocdp.send("DOM.getBoxModel", {"backendNodeId": node["backendNodeId"]})["model"]["border"]
        except Exception:
            return None
        xs, ys = q[0::2], q[1::2]
        return {"left": min(xs), "top": min(ys), "right": max(xs), "bottom": max(ys)}

    def ohost_display():
        return opage.evaluate("document.querySelector('[data-catphish]')?.style.display ?? null")

    def obadge():
        _, nodes = oshadow_nodes()
        return ofind(nodes, lambda a, n: "badge" in a.get("class", "").split())

    def ocard():
        _, nodes = oshadow_nodes()
        return ofind(nodes, lambda a, n: a.get("role") == "dialog")

    def oclick_badge():
        b = obox(obadge())
        opage.mouse.click((b["left"] + b["right"]) / 2, (b["top"] + b["bottom"]) / 2)

    check("Outlook: badge shown for the open message", ohost_display() == "block", ohost_display())
    check("Outlook: opening a message sends nothing", len(STATE["calls"]) == o0)
    b = obox(obadge())
    body = opage.evaluate("""() => {
      const r = document.querySelector('[data-app-section="MessageBody"]').getBoundingClientRect();
      return {right: r.right, bottom: r.bottom};
    }""")
    check("Outlook: badge sits just under the message, at its right",
          b and abs(b["right"] - (body["right"] - 10)) <= 2 and b["top"] >= body["bottom"]
          and abs(b["bottom"] - (strip_foot(opage) - 10)) <= 2, (b, body))

    STATE["mode"] = "malicious"
    oclick_badge()
    opage.wait_for_timeout(1400)
    check("Outlook: one scan request sent", len(STATE["calls"]) == o0 + 1, len(STATE["calls"]))
    raw = STATE["calls"][-1].get("raw", "") if STATE["calls"] else ""
    check("Outlook: request carries sender, subject, body, visible links", all(s in raw for s in [
        "From: Acme Billing <billing@acme-payments.example>", "Subject: Your account is on hold",
        "unusual activity", "https://acme-payments.example/verify"]), raw[:300])
    check("Outlook: hidden links not sent", "private.example" not in raw)
    check("Outlook: the reader's own address in the To line is never sent",
          "reader@mailbox.example" not in raw, raw[:300])
    check("Outlook: badge takes the malicious colour", "malicious" in attrs(obadge()).get("class", ""), attrs(obadge()))
    check("Outlook: card opened", ocard() is not None and "hidden" not in attrs(ocard()))
    keys = sw.evaluate("chrome.storage.session.get(null)") or {}
    check("Outlook: cached under an outlook-prefixed id",
          any("outlook:AAQkAGI2Z" in k for k in keys), list(keys))
    recent = (keys.get("recentScans") or [])
    check("Outlook: recent scan labelled by provider",
          any(r.get("label") == "Outlook message" for r in recent), recent)

    opage.keyboard.press("Escape")
    opage.evaluate("openList()")
    opage.wait_for_timeout(500)
    check("Outlook: badge hidden on the message list", ohost_display() in (None, "none"), ohost_display())
    opage.evaluate("openMessage()")
    opage.wait_for_timeout(600)
    check("Outlook: reopened message restores the cached verdict", "malicious" in attrs(obadge()).get("class", ""))
    check("Outlook: no rescan on reopen", len(STATE["calls"]) == o0 + 1)

    opage.evaluate("openComposeOnly()")
    opage.wait_for_timeout(500)
    check("Outlook: no badge for a compose window", ohost_display() in (None, "none"), ohost_display())

    opage.goto("https://outlook.live.com/mail/0/id/BBQkAGI2Z?ItemID=BBQkAGI2Z&m=B")
    opage.wait_for_timeout(700)
    check("Outlook: badge shown after opening a second message", ohost_display() == "block", ohost_display())
    sw.evaluate("chrome.storage.local.set({scanConsent: 2})")
    opage.wait_for_timeout(200)
    for label in ("Cancel", "Agree and scan"):
        oclick_badge()
        opage.wait_for_timeout(300)
        check(f"Outlook: an older consent is asked again ({label})", "hidden" not in attrs(ocard())
              and changed in otext(ocard()) and len(STATE["calls"]) == o0 + 1, otext(ocard()))
        b = obox(ofind(oshadow_nodes()[1], lambda a, n: n["nodeName"] == "BUTTON" and otext(n) == label))
        opage.mouse.click((b["left"] + b["right"]) / 2, (b["top"] + b["bottom"]) / 2)
        if label == "Cancel":
            opage.wait_for_timeout(900)
            check("Outlook: Cancel closes the box and sends nothing", "hidden" in attrs(ocard()) and len(STATE["calls"]) == o0 + 1)
    opage.wait_for_timeout(1400)
    check("Outlook: second message scanned once", len(STATE["calls"]) == o0 + 2, len(STATE["calls"]))
    raw = STATE["calls"][-1].get("raw", "") if STATE["calls"] else ""
    check("Outlook: second message extracts its own fields", all(s in raw for s in [
        "From: Contoso <billing@contoso.example>", "Subject: Invoice due",
        "https://contoso-billing.example/pay"]), raw[:300])
    keys = sw.evaluate("chrome.storage.session.get(null)") or {}
    check("Outlook: second message uses its own cache id",
          any("outlook:BBQkAGI2Z" in k for k in keys), list(keys))

    # The reading pane as Outlook really draws it (see the fixture's m=C).
    opage.goto("https://outlook.live.com/mail/0/id/CCQkAGI2Z?ItemID=CCQkAGI2Z&m=C")
    opage.wait_for_timeout(700)
    oclick_badge()
    opage.wait_for_timeout(1400)
    check("Outlook (real layout): one scan sent", len(STATE["calls"]) == o0 + 3, len(STATE["calls"]))
    raw = STATE["calls"][-1].get("raw", "") if STATE["calls"] else ""
    check("Outlook (real layout): the sender comes from the From line, not the To line",
          "From: Flying Squirrel Sports <info@flyingsquirrelsports.example>" in raw
          and "reader@mailbox.example" not in raw, raw[:300])
    opage.close()

    # 12. The badge rests in an empty strip of our own under the open message, so
    # the message's end is never stuck under it. The page's own elements are
    # never restyled, and nothing else on the page is read.
    sw.evaluate("chrome.storage.session.clear()")
    sw.evaluate("chrome.storage.local.set({scanConsent: 4})")
    STATE["mode"] = "malicious"
    # What the badge, and its mark once there is a result, lie on.
    under_js = """boxes => {
      const hit = r => r.width > 1 && boxes.some(b => r.right > b.left + 0.5 && r.left < b.right - 0.5
        && r.bottom > b.top + 0.5 && r.top < b.bottom - 0.5);
      const found = [];
      const texts = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      const range = document.createRange();
      for (let node; (node = texts.nextNode());) {
        if (!node.nodeValue.trim() || !node.parentElement.checkVisibility({visibilityProperty: true})) continue;
        range.selectNodeContents(node);
        if ([...range.getClientRects()].some(hit)) found.push(node.nodeValue.trim().slice(-30));
      }
      for (const el of document.querySelectorAll('a[href], button, [role="button"], input, [contenteditable="true"]')) {
        if (el.checkVisibility({visibilityProperty: true}) && [...el.getClientRects()].some(hit)) found.push(el.tagName);
      }
      return found;
    }"""
    strip_errors = []

    def open_at(url, size, script=None):
        pg = ctx.new_page()
        pg.on("pageerror", lambda e: strip_errors.append(str(e)))
        pg.set_viewport_size({"width": size[0], "height": size[1]})
        pg.goto(url)
        if script:
            pg.evaluate(script)
        pg.wait_for_timeout(700)
        return pg, ctx.new_cdp_session(pg)

    def shadow(session):
        root = session.send("DOM.getDocument", {"depth": -1, "pierce": True})["root"]
        return list(walk(next(n for n in walk(root) if attrs(n).get("data-catphish") == "badge")))

    def shape(session, node):
        q = session.send("DOM.getBoxModel", {"backendNodeId": node["backendNodeId"]})["model"]["border"]
        return {"left": min(q[0::2]), "top": min(q[1::2]), "right": max(q[0::2]), "bottom": max(q[1::2])}

    def parts(session):
        """The badge's box, then the mark's once it shows."""
        return [shape(session, node) for node in shadow(session)
                if set(attrs(node).get("class", "").split()) & {"badge", "mark"} and "hidden" not in attrs(node)]

    def under(pg, session):
        return pg.evaluate(under_js, parts(session))

    def wait_until_clear(pg, session):
        pg.wait_for_timeout(400)
        return under(pg, session)

    def strips(pg):
        return pg.evaluate("document.querySelectorAll('catphish-strip').length")

    def below(pg, session, selector):
        """Under the message, at its right edge."""
        b = parts(session)[0]
        body = pg.evaluate("s => document.querySelector(s).getBoundingClientRect().toJSON()", selector)
        return abs(b["right"] - (body["right"] - 10)) <= 2 and b["top"] >= body["bottom"] - 0.5

    def above(pg, session, selector):
        """Between the message and what the page put under it."""
        top = pg.evaluate("s => document.querySelector(s).getBoundingClientRect().top", selector)
        return parts(session)[0]["bottom"] <= top + 0.5

    def links_take_clicks(pg, selector):
        """The start, middle and end of every link shown in the message."""
        return pg.evaluate("""s => [...document.querySelectorAll(s + ' a[href]')].filter(a => a.checkVisibility()).every(a => {
          const r = [...a.getClientRects()].pop();
          return r && r.width > 2 && [1, r.width / 2, r.width - 1].every(
            dx => document.elementFromPoint(r.left + dx, r.top + r.height / 2)?.closest('a') === a); })""", selector)

    def takes_the_click(pg, session):
        b = parts(session)[0]
        return pg.evaluate(f"document.elementFromPoint({(b['left'] + b['right']) / 2}, "
                           f"{(b['top'] + b['bottom']) / 2})?.getAttribute('data-catphish')") == "badge"

    def click_the_badge(pg, session):
        b = parts(session)[0]
        pg.mouse.click((b["left"] + b["right"]) / 2, (b["top"] + b["bottom"]) / 2)
        pg.wait_for_timeout(1600)
        pg.keyboard.press("Escape")
        pg.wait_for_timeout(300)

    def to_the_end(pg, pane):
        pg.evaluate("s => { document.querySelector(s).scrollTop = 1e6; }", pane)
        pg.wait_for_timeout(300)

    owa, owa_body = "https://outlook.live.com/mail/0/id/{0}?ItemID={0}{1}", '[data-app-section="MessageBody"]'
    gmail, gmail_body = "https://mail.google.com/mail/u/0/#inbox", "[data-message-id] .a3s"
    last_letter = """() => { const a = document.querySelector('[data-app-section="MessageBody"] a'), t = a.firstChild;
      const r = document.createRange(); r.setStart(t, t.length - 1); r.setEnd(t, t.length); const box = r.getClientRects()[0];
      return document.elementFromPoint(box.right - 1, box.bottom - 2) === a; }"""

    def gmail_message(html, key="A", extra=""):
        """Real mail has no space kept free at the right of a message, so its
        words can end where the badge sits."""
        return (f"openThread('{key}'); const b = document.querySelector('[data-message-id] .a3s');"
                f"b.style.paddingRight = '0'; b.innerHTML = `{html}`; {extra}")

    note = '<p style="margin:0">Your parcel is held.</p>'
    at_the_corner = gmail_message(note + '<p style="margin:0;text-align:right">'
                                  '<a href="https://example.com/pay">Pay the fee today</a></p>')

    # 1280x800 at 200% zoom is a 640x400 window.
    zoomed, session = open_at(owa.format("narrow1", ""), (640, 400))
    check("200% zoom, Outlook: no words or links under the badge", under(zoomed, session) == [], under(zoomed, session))
    check("200% zoom, Outlook: the last letter of the link takes the click", zoomed.evaluate(last_letter))
    check("200% zoom, Outlook: the badge is under the message and takes clicks",
          below(zoomed, session, owa_body) and takes_the_click(zoomed, session), parts(session))
    check("one strip is added for the badge", strips(zoomed) == 1, strips(zoomed))
    zoomed.screenshot(path=str(SHOTS / "13-zoomed-outlook.png"))
    for tabs in range(12):
        zoomed.keyboard.press("Tab")
        if zoomed.evaluate("document.activeElement?.getAttribute('data-catphish')") == "badge":
            break
    zoomed.keyboard.press("Enter")
    zoomed.wait_for_timeout(1600)
    dialog = next(n for n in shadow(session) if attrs(n).get("role") == "dialog")
    check("200% zoom: the badge is reached and pressed from the keyboard", tabs < 11 and "hidden" not in attrs(dialog), tabs)
    zoomed.keyboard.press("Escape")
    zoomed.wait_for_timeout(300)
    check("200% zoom: with a result, neither the badge nor its mark covers anything",
          len(parts(session)) == 2 and under(zoomed, session) == [] and below(zoomed, session, owa_body),
          (under(zoomed, session), parts(session)))
    zoomed.screenshot(path=str(SHOTS / "13b-zoomed-outlook-result.png"))
    zoomed.evaluate("openList()")
    zoomed.wait_for_timeout(500)
    check("leaving the message takes the strip away", strips(zoomed) == 0, strips(zoomed))
    zoomed.close()

    for name, key, size in (("500x700", "B", (500, 700)), ("700x500", "C", (700, 500))):
        narrow, session = open_at(owa.format("narrow" + key, "&m=" + key), size)
        check(f"narrow window {name}, Outlook: nothing under the badge", under(narrow, session) == [], under(narrow, session))
        narrow.close()

    for name, size in (("1280x800", (1280, 800)), ("640x400", (640, 400))):
        thread, session = open_at(gmail, size, at_the_corner)
        check(f"Gmail {name}, words that end at the corner: nothing under the badge",
              under(thread, session) == [] and below(thread, session, gmail_body), under(thread, session))
        thread.screenshot(path=str(SHOTS / f"13c-gmail-{name}.png"))
        thread.close()

    # One line, with reply buttons right under it.
    reply = """openThread('B'); const b = document.querySelector('[data-message-id] .a3s'); b.style.padding = '0';
      b.insertAdjacentHTML('afterend', '<div style="text-align:right"><button>Reply</button></div>');"""
    thread, session = open_at(gmail, (640, 400), reply)
    check("a one-line message: the badge stays off the reply button under it", under(thread, session) == [],
          under(thread, session))
    thread.screenshot(path=str(SHOTS / "13d-gmail-reply-button.png"))
    thread.close()

    # A message that ends at the foot of the pane can be scrolled clear.
    probe, session = open_at(gmail, (640, 800), at_the_corner)
    end = probe.evaluate("s => document.querySelector(s).lastElementChild.getBoundingClientRect().bottom + 8", gmail_body)
    probe.close()
    low, session = open_at(gmail, (640, int(end) + 16), at_the_corner)
    low.screenshot(path=str(SHOTS / "13e-gmail-ends-at-the-foot.png"))
    to_the_end(low, "#main")
    check("ends at the foot of the pane: scrolled down, nothing is under the badge",
          under(low, session) == [] and below(low, session, gmail_body) and links_take_clicks(low, gmail_body),
          under(low, session))
    low.screenshot(path=str(SHOTS / "13f-gmail-scrolled-clear.png"))
    low.close()

    # A long message keeps the badge at the foot of the pane while you scroll,
    # and ends clear of it.
    long_text = """const doc = document.querySelector('[data-app-section="MessageBody"] [role="document"]');
      doc.innerHTML = '<p>Please read this notice about your account before the end of the week.</p>'.repeat(12)
        + '<p style="margin:0;text-align:right"><a href="https://example.com/pay">Confirm your account</a></p>';"""
    longer, session = open_at(owa.format("narrowlong", ""), (640, 400), long_text)
    height = longer.evaluate("document.getElementById('pane').scrollHeight")
    end = height - 400
    trace = []
    for top in [*range(0, end, 40), *range(end - 60, end + 1, 8)]:
        longer.evaluate(f"document.getElementById('pane').scrollTop = {top}")
        longer.wait_for_timeout(60)
        trace.append((top, parts(session)[0]["top"], min(400, strip_foot(longer)) - 40,
                      longer.evaluate("document.getElementById('pane').scrollHeight")))
    check("scrolling a long message: the badge rides the foot of the pane, then rests under the message",
          all(abs(y - rest) <= 1 for _, y, rest, _ in trace), [t for t in trace if abs(t[1] - t[2]) > 1][:5])
    check("scrolling a long message: nothing on the page changes size", {t[3] for t in trace} == {height},
          sorted({t[3] for t in trace}))
    to_the_end(longer, "#pane")
    check("scrolled to the end of a long message: nothing under the badge", under(longer, session) == []
          and links_take_clicks(longer, owa_body), under(longer, session))
    longer.close()

    # An unsent reply under the message is neither changed nor read. The second
    # part of this looks from inside the content script's own world.
    draft = """openThread('B'); const b = document.querySelector('[data-message-id] .a3s'); b.style.padding = '0';
      b.insertAdjacentHTML('afterend', '<div id="draft" contenteditable="true" style="text-align:right">See you at noon, not sent yet</div>');"""
    thread, session = open_at(gmail, (640, 400), draft)
    written = thread.evaluate("document.getElementById('draft').outerHTML")
    worlds = []
    session.on("Runtime.executionContextCreated", lambda event: worlds.append(event["context"]))
    session.send("Runtime.enable")
    thread.wait_for_timeout(300)
    world = next(w for w in worlds if w.get("auxData", {}).get("type") == "isolated" and "CatPhish" in w.get("name", ""))

    def in_extension(expression):
        return session.send("Runtime.evaluate", {"expression": expression, "contextId": world["id"],
                                                 "returnByValue": True})["result"].get("value")

    in_extension("""(() => {
      window.__reads = [];
      const seen = (node, how) => { const d = document.getElementById('draft');
        if (d && node instanceof Node && d.contains(node)) window.__reads.push(how); };
      for (const [proto, name] of [[Node.prototype, 'textContent'], [Node.prototype, 'nodeValue'], [CharacterData.prototype, 'data'],
                                   [HTMLElement.prototype, 'innerText'], [Element.prototype, 'innerHTML']]) {
        const own = Object.getOwnPropertyDescriptor(proto, name);
        Object.defineProperty(proto, name, {configurable: true, set: own.set, get() { seen(this, name); return own.get.call(this); }});
      }
      for (const [owner, name] of [[Element.prototype, 'getBoundingClientRect'], [Element.prototype, 'getClientRects'],
                                   [Element.prototype, 'querySelectorAll'], [Range.prototype, 'selectNodeContents'],
                                   [Document.prototype, 'createTreeWalker'], [window, 'getComputedStyle']]) {
        const real = owner[name];
        owner[name] = function (...args) { seen(args[0] instanceof Node ? args[0] : this, name); return real.apply(this, args); };
      }
      document.getElementById('draft').textContent;
    })()""")
    sees = in_extension("window.__reads.splice(0).length")
    thread.set_viewport_size({"width": 600, "height": 420})
    thread.wait_for_timeout(500)
    click_the_badge(thread, session)
    reads = in_extension("window.__reads")
    check("an unsent reply under the message is never read", sees > 0 and reads == [], (sees, reads))
    check("an unsent reply is left as it was, and stays off the badge", under(thread, session) == []
          and thread.evaluate("document.getElementById('draft').outerHTML") == written, under(thread, session))
    thread.close()

    # Laid out so that added room inside the message would squeeze it: a link
    # beside other words, and a wide table in a box that cuts off what sticks out.
    flex = gmail_message(note + '<div style="display:flex;overflow:hidden"><span style="flex:0 0 330px">Track it here:</span>'
                         '<a href="https://example.com/flexpay" style="flex:1 1 0;min-width:0;overflow:hidden;'
                         'text-align:right">Pay</a></div>')
    table = gmail_message(note + '<div id="wrap" style="overflow:hidden"><table id="news" style="width:352px" cellpadding="0" '
                          'cellspacing="0"><tr><td style="text-align:right"><a href="https://example.com/news">Read more</a>'
                          '</td></tr></table></div>')
    for name, script in (("flex", flex), ("table", table)):
        probe, session = open_at(gmail, (640, 800), script)
        end = probe.evaluate("s => document.querySelector(s).lastElementChild.getBoundingClientRect().bottom + 8", gmail_body)
        probe.close()
        tight, session = open_at(gmail, (640, int(end) + 22), script)
        if name == "flex":
            width = tight.evaluate("document.querySelector('a[href$=flexpay]').getBoundingClientRect().width")
            calls = len(STATE["calls"])
            click_the_badge(tight, session)
            raw = STATE["calls"][-1].get("raw", "") if len(STATE["calls"]) > calls else ""
            check("a link squeezed between other words keeps its size and is still checked",
                  width >= 20 and "https://example.com/flexpay" in raw, (width, raw[-200:]))
        else:
            cut = """() => [document.getElementById('wrap').getBoundingClientRect().width,
              document.getElementById('news').getBoundingClientRect().width]"""
            sizes = [tight.evaluate(cut)]
            for size in ((1280, 800), (640, int(end) + 22)):
                tight.set_viewport_size({"width": size[0], "height": size[1]})
                tight.wait_for_timeout(400)
                sizes.append(tight.evaluate(cut))
            check("a wide newsletter table keeps its width and is never cut off",
                  all(table_width == 352 and wrap >= table_width for wrap, table_width in sizes), sizes)
        tight.close()

    # After the window changes size, and after things arrive late, the badge is
    # still under the message and every link takes its own click.
    thread, session = open_at(gmail, (1280, 800), at_the_corner)
    thread.set_viewport_size({"width": 640, "height": 800})
    found = wait_until_clear(thread, session)
    check("after the window is made narrow: nothing under the badge, links take clicks",
          found == [] and below(thread, session, gmail_body) and links_take_clicks(thread, gmail_body), found)

    def still_clear(name):
        found = wait_until_clear(thread, session)
        check(f"{name}: the badge follows, and the links take their clicks",
              found == [] and below(thread, session, gmail_body) and links_take_clicks(thread, gmail_body),
              (found, parts(session)))

    thread.evaluate("""document.querySelector('.kv').insertAdjacentHTML('beforeend',
      '<div id="more" style="height:90px">The earlier message, opened.</div>')""")
    still_clear("an earlier message opens")
    thread.evaluate("""document.getElementById('more').insertAdjacentHTML('afterend',
      '<div id="folded" style="display:none;height:60px">Quoted text</div>')""")
    thread.wait_for_timeout(400)
    thread.evaluate("document.getElementById('folded').style.display = 'block'")
    still_clear("quoted text above unfolds")
    thread.evaluate("""const picture = document.createElement('img'); picture.id = 'late'; picture.style.display = 'block';
      document.querySelector('.kv').append(picture);""")
    thread.wait_for_timeout(400)
    thread.evaluate("""document.getElementById('late').src =
      'data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg" width="40" height="80"/>'""")
    still_clear("a picture above arrives late")
    thread.evaluate("""document.querySelector('[data-message-id] .a3s').insertAdjacentHTML('afterend',
      '<div id="forward" style="text-align:right"><a href="https://example.com/forward">Forward</a></div>')""")
    still_clear("a Forward button is added under the message")
    check("the badge stays between the message and the Forward button", above(thread, session, "#forward"), parts(session))
    thread.screenshot(path=str(SHOTS / "13g-gmail-after-late-content.png"))
    thread.evaluate("""document.querySelector('[data-message-id] .a3s').insertAdjacentHTML('afterend',
      '<div id="files" style="text-align:right">' + '<a href="https://example.com/file">Attached file</a><br>'.repeat(60)
      + '</div>')""")
    still_clear("a long list of files is added right under the message")
    check("the badge stays between the message and the files, on none of them", above(thread, session, "#files")
          and strips(thread) == 1, (parts(session), strips(thread)))
    thread.evaluate("openInbox()")
    thread.wait_for_timeout(500)
    check("back at the inbox: no strip left", strips(thread) == 0, strips(thread))
    thread.close()

    # A row of boxes, or a box of fixed height, around the message: the strip
    # goes after it, so nothing is squeezed or cut off.
    for name, layout in (("side by side with its sender", "a.style.display = 'flex';"),
                         ("in a box of fixed height", "a.style.boxSizing = 'border-box'; a.style.height = a.offsetHeight + 'px';"
                                                          " a.style.overflow = 'hidden';")):
        script = at_the_corner + " const a = b.parentElement; " + layout
        boxed, session = open_at(gmail, (900, 700), script)
        inside = boxed.evaluate("document.querySelector('catphish-strip')?.parentElement.classList.contains('adn')")
        check(f"a message {name}: the strip goes after that box, and nothing is under the badge",
              inside is False and under(boxed, session) == [], (inside, under(boxed, session)))
        boxed.close()

    # The page's own elements are never restyled.
    zoomed, session = open_at(owa.format("narrow3", ""), (1280, 800))
    zoomed.evaluate("""window.__restyled = [];
      new MutationObserver(records => records.forEach(r => window.__restyled.push(r.target.tagName)))
        .observe(document.getElementById('pane'), {subtree: true, attributes: true, attributeFilter: ['style']});""")
    for size in ((640, 400), (500, 700), (1280, 800), (640, 400)):
        zoomed.set_viewport_size({"width": size[0], "height": size[1]})
        zoomed.wait_for_timeout(300)
    restyled = zoomed.evaluate("""[window.__restyled.length,
      document.querySelectorAll('#pane [style]:not(catphish-strip)').length]""")
    check("resizing restyles nothing of the page's", restyled == [0, 1], restyled)
    zoomed.evaluate("""document.querySelector('[data-app-section="MessageBody"]').style.paddingBottom = '17px'""")
    zoomed.wait_for_timeout(300)
    zoomed.evaluate("openList()")
    zoomed.wait_for_timeout(500)
    left = zoomed.evaluate("""document.querySelector('[data-app-section="MessageBody"]').getAttribute('style')""")
    check("the message's own spacing is what the page left there", left == "padding-bottom: 17px;", left)
    zoomed.close()
    check("no page errors with the strip", not strip_errors, strip_errors)

    check("every scan carried the new marker", len(STATE["markers"]) == len(STATE["calls"])
          and set(STATE["markers"]) == {"extension-v4"}, STATE["markers"])
    errors = [c for c in console if "pageerror" in c or "Uncaught" in c]
    check("no page errors from the content script", not errors, errors)
    oerrors = [c for c in oconsole if "pageerror" in c or "Uncaught" in c]
    check("no page errors on the Outlook page", not oerrors, oerrors)
    ctx.close()

server.shutdown()
failed = [n for n, ok in results if not ok]
print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
sys.exit(1 if failed else 0)

"""Exercise the built extension with real streaming HTTP and session code.

Run from the repository root with Python. All external services and browser
visits are replaced by deterministic fixtures. No live mailbox is opened.
"""
import asyncio
import base64
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

import uvicorn
from PIL import Image
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
EXT = ROOT / "extension"
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else None


def run(directory):
    os.environ["REPORTIT_DB_PATH"] = str(directory / "test.db")
    os.environ["REPORTIT_SANDBOX"] = "off"
    os.environ["REPORTIT_SCAM_LISTS"] = "off"
    os.environ["GOOGLE_CLIENT_ID"] = "sample-client"
    os.environ["GOOGLE_CLIENT_SECRET"] = "sample-secret"
    os.environ.pop("OAUTH_REDIRECT_URL", None)
    import app
    from threadline import scanner, sms

    app._CANONICAL_HOST = None
    app.ai.is_configured = app.agent.is_configured = app.ocr.is_available = lambda: True
    app.ocr.try_text = lambda data: "Sample image text https://sample.example/offer"
    scanner.reputation_findings = sms.reputation_findings = lambda *args, **kwargs: []
    sample = io.BytesIO()
    Image.new("RGB", (400, 120), (80, 93, 154)).save(sample, "JPEG")
    jpeg = base64.b64encode(sample.getvalue()).decode()
    url = "https://sample.example/offer"
    opened = []
    calls = []
    seen = threading.Event()  # cleared while the check waits for "Opening 1 of 1 link"
    seen.set()

    async def visit(link, kind):
        opened.append(link)
        return {"final_url": link, "url": link, "landed_on": "sample.example",
                "screenshot": jpeg, "error": "", "title": "Sample",
                "redirects": [{"from": "https://start.example/secret", "to": link, "status": 302}]}

    async def batch(case, offline, on_result):
        assert not offline
        await on_result(None, {"_starting": 1, "_total": len(case.urls)})
        # Hold the link open until the page has shown it: a fixed pause is
        # missed on a slow machine.
        await asyncio.to_thread(seen.wait, 10)
        result = await visit(case.urls[0].url, case.kind)
        await on_result(case.urls[0], result)
        return [result]

    opinion = {"summary": "A synthetic review.", "actions": ["Call independently."],
               "confidence": "HIGH", "risk_score": 65}

    async def investigate(case, open_page, on_step, **kwargs):
        calls.append(case)
        assert jpeg not in str(case)
        await open_page(url)
        step = {"tool": "domain_age", "outcome": "Sample finding", "failed": False}
        await on_step(step)
        await asyncio.sleep(0.3)
        return {"opinion": {**opinion, "summary": "A deeper review.", "risk_score": 91},
                "steps": [step]}

    app.agent.investigate = investigate
    app.ai.analyze_case = lambda *args, **kwargs: opinion
    app._detonate_case = batch
    app._agent_open_page = visit
    # Google's sign-in page, faked on this server so the browser never leaves
    # the machine: it sends the browser straight back to the callback.
    from fastapi.responses import RedirectResponse as _Back
    app._GOOGLE_AUTH_URL = "/fake-google"
    app.app.add_api_route("/fake-google", lambda state: _Back(
        "/auth/google/callback?code=sample&state=" + state), methods=["GET"])
    # Google's side of sign-in, faked: the code swap and the account check.
    google = {"aud": "sample-client", "email_verified": True, "email": "demo@example.org", "sub": "sample"}
    app.http = SimpleNamespace(
        post=lambda url, **kw: SimpleNamespace(json=lambda: {"id_token": "sample"}) if url == app._GOOGLE_TOKEN_URL else 1 / 0,
        get=lambda url, **kw: SimpleNamespace(json=lambda: google) if url == app._GOOGLE_TOKENINFO_URL else 1 / 0)
    user = app.db.upsert_google_user("demo@example.org", "Demo", "sample")
    token = app.db.create_session(user["id"])
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        api = f"http://127.0.0.1:{sock.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(app.app, log_level="error"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(0.05)
            assert server.started
            with patch("requests.sessions.Session.send", side_effect=AssertionError("external request")):
                exercise(directory, api, token, sample.getvalue(), opened, calls, seen)
        finally:
            server.should_exit = True
            thread.join(5)


def app_db():
    from threadline import db
    return db


def exercise(directory, api, token, sample, opened, calls, seen):
    from threadline import ai
    # The AI's score warns, so our line comes before its words (threadline/ai.py).
    review = f"{ai.NOTE} A synthetic review."
    manifest = json.loads((EXT / "manifest.json").read_text())
    build = directory / "unpacked"
    with zipfile.ZipFile(EXT / "dist" / f"catphish-{manifest['version']}.zip") as z:
        z.extractall(build)
    for path, base in (("background/service-worker.js", api), ("manifest.json", "http://127.0.0.1")):
        file = build / path
        file.write_text(file.read_text().replace("https://catphishai.com", base))

    # Third-party cookies blocked, as in Brave and in strict browser settings.
    prefs = directory / "browser" / "Default" / "Preferences"
    prefs.parent.mkdir(parents=True, exist_ok=True)
    prefs.write_text(json.dumps({"profile": {"cookie_controls_mode": 1, "block_third_party_cookies": True}}))
    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(
            directory / "browser", channel="chromium", headless=True,
            args=[f"--disable-extensions-except={build}", f"--load-extension={build}"])
        worker = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker")
        page = ctx.new_page()
        page.set_default_timeout(6500)
        page.goto(worker.url.split("/background/")[0] + "/popup/popup.html")
        worker.evaluate("chrome.storage.local.set({scanConsent:2})")
        page.locator("#scanInput").fill("Please confirm your password https://sample.example/offer")
        page.locator("#scanButton").click()
        page.locator("#consent").wait_for()
        assert not opened
        seen.clear()
        page.locator("#accept").click()
        page.get_by_text("Opening 1 of 1 link", exact=False).wait_for()
        seen.set()
        page.get_by_text(review, exact=True).wait_for()
        sent = page.locator(".cp-evidence").inner_text()
        assert "Opened 1 link in a separate browser" in sent and "The linked websites" in sent and "Our AI provider" in sent
        assert not page.get_by_text("Investigate deeper").count()
        assert "account or payment" in page.locator(".cp-evidence").inner_text()
        page.locator(".cp-evidence summary", has_text="Screenshot").click()
        page.wait_for_function("document.querySelector('.cp-evidence img')?.naturalWidth === 400")
        assert len(opened) == 1
        trace = page.locator(".cp-evidence").inner_text()
        assert "start.example → sample.example" in trace and "/secret" not in trace
        assert any(c["name"] == "__guest_ai" for c in ctx.cookies())
        print("PASS renewed consent, guest stream, local checks, capture and cookie")
        for done in (2, 3):
            seen.clear()
            page.locator("#scanButton").click()
            page.get_by_text("Opening 1 of 1 link", exact=False).wait_for()
            seen.set()
            page.get_by_text(review, exact=True).wait_for()
            assert len(opened) == done
        print("PASS all three guest scans get the AI review and open the link")
        page.locator("#scanButton").click()
        page.get_by_text("Sign in free to keep scanning").wait_for()
        offer = page.locator("#resultBox").inner_text()
        assert len(opened) == 3
        assert not page.locator(".cp-evidence").count()
        assert "error" not in page.locator("#resultBox").get_attribute("class")
        for word in ("network", "IP", "device", "a day", "tomorrow", "Wi-Fi", "3", "10"):
            assert word not in offer, (word, offer)
        print("PASS a fourth guest scan offers a free sign-in, with no error and no counting rules")

        # Sign in from the popup: a tab opens next to it, Google answers, one
        # click on Connect, the tab closes itself and the refused check runs
        # again on its own.
        with ctx.expect_page() as opening:
            page.get_by_role("button", name="Sign in free for more scans").click()
        signin = opening.value
        signin.wait_for_url("**/login?from=extension*")
        assert "this tab closes by itself" in signin.locator(".lead").inner_text()
        signin.get_by_text("Continue with Google").click()
        signin.wait_for_url("**/auth/extension/connect*")
        signin.get_by_role("button", name="Connect CatPhish to this browser").click()
        try:
            signin.wait_for_event("close", timeout=8000)
        except Exception:
            print("sign-in tab stuck at", signin.url,
                  worker.evaluate("chrome.storage.session.get(null)"),
                  worker.evaluate("chrome.storage.local.get(null)"))
            raise
        page.get_by_text(review, exact=True).wait_for()
        assert len(opened) == 4
        assert page.locator("#account").is_visible()
        stored = worker.evaluate("chrome.storage.local.get('account')")["account"]["token"]
        assert stored and stored != token
        assert "verifier" not in str(worker.evaluate("chrome.storage.session.get(null)"))
        print("PASS sign-in tab closes itself and the refused check runs again, signed in")

        # The browser keeps the website's cookie from the extension: the
        # extension is still signed in with its own session.
        ctx.clear_cookies()
        page.locator("#scanInput").fill("")
        page.locator("#scanImage").set_input_files(
            {"name": "personal-name.jpg", "mimeType": "image/jpeg", "buffer": sample})
        page.locator("#scanButton").click()
        page.get_by_text("Investigate deeper").wait_for()
        assert len(opened) == 5
        assert not ctx.cookies()
        page.get_by_text("Investigate deeper").click()
        page.get_by_text("Sample finding", exact=False).wait_for()
        page.get_by_text("A deeper review.").wait_for()
        page.locator(".cp-evidence summary", has_text="Risk score").click()
        assert page.get_by_text("91 out of 100", exact=False).is_visible()
        assert page.locator("#resultBox .badge").inner_text() == "Likely scam"
        page.get_by_role("button", name="Yes").click()
        page.get_by_text("We saved your answer", exact=False).wait_for()
        assert len(calls) == 1 and len(opened) == 6
        assert page.locator(".cp-evidence img").count() == 2
        assert not page.locator(".cp-evidence a").count()
        session = str(worker.evaluate("chrome.storage.session.get(null)"))
        for term in ("sample.example", "personal-name", "body_preview", "screenshot", "/9j/"):
            assert term not in session
        print("PASS with no cookies at all: screenshot upload, signed-in deep stream, both captures, no raw cache")
        if OUT:
            OUT.mkdir(parents=True, exist_ok=True)
            page.locator("body").screenshot(path=str(OUT / "deep.png"))
        page.locator("#withdraw").click()
        page.get_by_text("Consent withdrawn", exact=False).wait_for()
        assert not worker.evaluate("chrome.storage.session.get(null)")
        assert not page.locator(".cp-evidence img").count()
        page.locator("#signOut").click()
        page.locator("#account").wait_for(state="hidden")
        assert not worker.evaluate("chrome.storage.local.get('account')")
        assert app_db().user_for_session(stored, "extension") is None and app_db().user_for_session(token)
        print("PASS sign out ends only the extension's session")
        ctx.close()


if __name__ == "__main__":
    subprocess.run([str(EXT / "package.sh")], check=True)
    with tempfile.TemporaryDirectory() as temp:
        run(Path(temp))

"""The scan page runs our own files and the scripts written in the page itself,
and nothing that was slipped into it."""

import base64
import hashlib
import os
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app as app_module
from test_scan_page_browser import EMAIL, PHONE, SHOT, TEXT, result, scan_page, site  # noqa: F401  (three of them are fixtures)

STATIC = Path(__file__).resolve().parents[1] / "static"
# Everything the browser refuses to run, load or connect to is written down.
WATCH = """window.refused = [];
document.addEventListener('securitypolicyviolation', e => refused.push(e.effectiveDirective + ' ' + (e.blockedURI || '') + ' ' + (e.sample || '')));"""


def _rule(path):
    reply = TestClient(app_module.app).get(path)
    assert reply.status_code == 200
    return dict(part.strip().split(" ", 1) for part in reply.headers["content-security-policy"].split(";") if " " in part.strip()), reply.text


def test_only_the_pages_own_scripts_are_named():
    rule, page = _rule("/scan")
    written = [code.split("</script>")[0] for code in page.split("<script>")[1:]]
    want = {"'sha256-" + base64.b64encode(hashlib.sha256(code.encode()).digest()).decode() + "'" for code in written}
    # Two of its own, and two that come with the bar at the top (threadline/pages.py).
    assert len(want) == 4 and set(rule["script-src"].split()) == {"'self'"} | want
    # Every script is found: no other spelling of the tag, and none inside a comment.
    tags = re.findall(r"<script\b[^>]*>", page, re.I)
    assert len(tags) == 4 + len(re.findall(r'<script src="/static/[\w./?=-]+"></script>', page))
    assert not re.search(r"<script", "".join(re.findall(r"<!--.*?-->", page, re.S)), re.I)
    others, _ = _rule("/privacy")
    assert {k: v for k, v in rule.items() if k != "script-src"} == {k: v for k, v in others.items() if k != "script-src"}


@pytest.mark.parametrize("path", ["/static/scan.html", "/static//scan.html", "/static/icons/../scan.html", "/static/scan.html/", "/static/%73can.html"])
def test_the_page_has_no_second_address_with_an_older_rule(path):
    client = TestClient(app_module.app, follow_redirects=False)
    reply = client.get(path)
    assert reply.status_code == 307 and reply.headers["location"] == "/scan", path
    assert client.get("/static/404.html").status_code == client.get("/static/shared.js").status_code == 200


def test_a_changed_page_gets_a_new_rule(tmp_path, monkeypatch):
    page = tmp_path / "scan.html"
    monkeypatch.setattr(app_module, "STATIC", tmp_path)
    seen = []
    for number, words in enumerate(("one()", "two()"), 1):
        page.write_text(f"<!doctype html><script>{words}</script>")
        os.utime(page, ns=(number * 10**9, number * 10**9))
        rule, _ = _rule("/scan")
        seen.append(rule["script-src"])
        assert base64.b64encode(hashlib.sha256(words.encode()).digest()).decode() in seen[-1]
    assert seen[0] != seen[1]


def test_nothing_on_the_page_needs_a_script_in_a_tag():
    """A script written into a button would be refused, and the button would do nothing."""
    for name in ("scan.html", "shared.js", "local-time.js", "trick.js", "warn.js"):
        assert not re.search(r"""<[a-z][^<>]*\son[a-z]+\s*=""", (STATIC / name).read_text(encoding="utf-8")), name


@pytest.fixture
def watched(scan_page):  # noqa: F811
    def go(*plan, **options):
        page = scan_page(*plan, **options)
        page.add_init_script(WATCH)
        page.broken = []
        page.on("pageerror", lambda error: page.broken.append(str(error)))
        page.reload(wait_until="networkidle")
        return page
    return go


def _clean(page):
    assert page.evaluate("refused") == [] and page.broken == []


@pytest.mark.parametrize("plan", ["done", "refuse"])
def test_a_whole_check_runs_with_nothing_refused(watched, result, plan):  # noqa: F811
    page = watched(plan, answers=[{"json": result}])
    page.click(".theme-toggle")
    assert page.evaluate("document.documentElement.dataset.theme") == "light"
    page.click(".announce .dismiss")
    assert page.locator(".announce").count() == 0
    page.click("#modeSms")
    assert page.locator("#modeSms").get_attribute("aria-pressed") == "true" and page.locator("#smsSender").is_visible()
    page.click("#modeEmail")
    assert not page.locator("#smsSender").is_visible()
    page.fill("#rawInput", EMAIL)
    page.click("#analyze")
    page.locator("#results").wait_for()
    for button, ending in (("#exportBtn", ".md"), ("#exportJson", ".json")):
        with page.expect_download() as download:
            page.click(button)
        assert download.value.suggested_filename.endswith(ending)
    page.route("**/api/feedback", lambda route: route.fulfill(json={"ok": True}))
    page.click("#fbGood")
    page.get_by_text("Thanks. We saved your answer").wait_for()
    page.click("#newCase")
    assert page.locator("#rawInput").is_visible()
    _clean(page)


def test_a_phone_checks_a_picture_and_a_copied_text(watched, result):  # noqa: F811
    page = watched("done", user_agent=PHONE, viewport={"width": 375, "height": 700},
                   permissions=["clipboard-read", "clipboard-write"])
    page.route("**/api/scan/image", lambda route: route.fulfill(json=result))
    page.set_input_files("#quickFile", SHOT)
    page.locator("#results").wait_for()
    page.click("#newCase")
    page.evaluate("words => navigator.clipboard.writeText(words)", TEXT)
    page.click("#quickPaste")
    page.locator("#results").wait_for()
    _clean(page)


def test_what_is_slipped_into_the_page_never_runs(watched):
    page = watched("done")
    page.evaluate("""() => {
      window.ran = [];
      document.body.insertAdjacentHTML('beforeend', '<img src="data:x" onerror="ran.push(1)"><a id="trap" href="javascript:ran.push(2)">x</a>');
      const inline = document.createElement('script'); inline.textContent = 'ran.push(3)'; document.body.append(inline);
      const other = document.createElement('script'); other.src = 'data:text/javascript,ran.push(4)'; document.body.append(other);
      document.getElementById('trap').click();
    }""")
    page.wait_for_timeout(400)
    assert page.evaluate("ran") == []
    assert len(page.evaluate("refused")) >= 4


def test_signing_out_and_the_top_bar_work_on_every_page(site):  # noqa: F811
    browser, base = site
    context = browser.new_context()
    context.set_default_timeout(8000)
    page = context.new_page()
    page.route("**/api/me", lambda route: route.fulfill(json={"user": {"name": "Sam", "email": "sam@mail.example"}}))
    out = []
    page.route("**/api/logout", lambda route: (out.append(1), route.fulfill(json={"ok": True})))
    paths = ("/", "/faq", "/scan", "/privacy", "/terms", "/guides")
    for path in paths:
        page.goto(base + path, wait_until="networkidle")
        before = page.evaluate("document.documentElement.dataset.theme")
        page.click(".theme-toggle")
        assert page.evaluate("document.documentElement.dataset.theme") != before, path
        with page.expect_navigation(url=base + "/", wait_until="networkidle"):
            page.click("#topbar .sign-out")
    assert len(out) == len(paths)
    context.close()

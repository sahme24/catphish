"""Nobody is told how many scans they have left, only when today's are used up
(owner decision, 26 Dec 2026). Skipped where Playwright or Chromium isn't installed."""

import re
from pathlib import Path

import pytest

from test_scan_page_browser import PHONE, TEXT, result, scan_page, site  # noqa: F401  (three of them are fixtures)
from threadline import db

STATIC = Path(__file__).resolve().parents[1] / "static"
GUEST_OUT = "You've used today's guest scans. Sign in free to keep scanning."
# "3 OF 3", "2 LEFT", "10 AI scans", "3 free scans", "10 a day", "scans left". A risk score "of 100" is no count.
COUNT = re.compile(r"\b\d+ of (?!100\b)\d+\b|\b\d+ left\b|\b\d+ (free |guest |ai |deep |daily )*(scans?|investigations?)\b"
                   r"|\b\d+ a day\b|\b(scans?|investigations?) left\b", re.I)
# When the allowances come back, as the server says it. Never a fixed day: once that day has gone by,
# the page shows its date as well as the time, and a date has numbers in it.
RESET = db.next_reset()
OPINION = {"risk_score": 92, "confidence": "HIGH", "summary": "Not from the tax office.", "actions": []}
DEVICES = pytest.mark.parametrize("device", [
    {}, {"user_agent": PHONE, "viewport": {"width": 390, "height": 844}, "has_touch": True}], ids=["computer", "phone"])


@pytest.fixture
def visit(scan_page, site):  # noqa: F811
    """The scan page as somebody with this many scans left sees it."""
    def go(left, *, account=False, device=None, after=None, refused=False, ai=True):
        answers = [{"status": 429, "json": {"detail": {"message": GUEST_OUT, "needs_auth": True,
                                                       "refresh_at": RESET}}}]
        # On Android the worker can take over between visits, bypassing the
        # test's replies for this guest's account and available scans.
        page = scan_page("refuse" if refused else "done", answers=answers, service_workers="block", **(device or {}))
        user = {"id": 7, "name": "Tester", "email": "tester@example.com"} if account else None
        page.route("**/api/me", lambda route: route.fulfill(json={"user": user}))
        page.route("**/api/config", lambda route: route.fulfill(json={
            "ai": True, "deep": True, "guest_ai_available": ai, "anon_scans_left": left, "anon_daily_limit": 3,
            "ai_daily_limit": 10, "deep_daily_limit": 2, "openrouter_models": []}))
        page.stats = {"ai_uses_left": left, "ai_limit": 10, "deep_uses_left": 2 if left else 0,
                      "ai_refresh_at": RESET}
        page.route("**/api/my/stats", lambda route: route.fulfill(json=page.stats))
        page.goto(site[1] + "/scan", wait_until="networkidle")
        extra = {"tier": "account", "uses_left": after} if account else {"tier": "anonymous", "anon_scans_left": after}
        page.evaluate("extra => Object.assign(answer, extra)", {**extra, "ai_opinion": OPINION, "ai_status": "included"})
        return page
    return go


def _check(page):
    if page.locator("#quickType").is_visible():
        page.click("#quickType")
    page.fill("#rawInput", TEXT)
    page.click("#analyze")


def _counts(page):
    """Every count in what can be read, and in what appears on hovering."""
    words = page.evaluate("""() => [document.querySelector('main').innerText,
      ...[...document.querySelectorAll('main [title]')].filter(el => el.checkVisibility()).map(el => el.title)].join('\\n')""")
    assert len(words) > 200, "the page is empty"
    return [found.group() for found in COUNT.finditer(words)]


@DEVICES
def test_a_guest_with_scans_left_reads_no_count(visit, device):
    page = visit(3, device=device, after=1)
    assert _counts(page) == []
    assert not page.locator("#guestNotice").is_visible()    # while scans are left there is nothing to say
    _check(page)
    page.locator("#results").wait_for()
    assert _counts(page) == []
    assert page.locator("#scanAnother").is_visible() and not page.locator("#guestUpgradeMeta").is_visible()
    page.click("#scanAnother")
    assert _counts(page) == []


@DEVICES
def test_an_account_with_scans_left_reads_no_count(visit, device):
    page = visit(10, account=True, device=device, after=9)
    assert _counts(page) == []
    assert not page.locator("#intakeLimit").is_visible() and not page.locator("#guestNotice").is_visible()
    _check(page)
    page.locator("#results").wait_for()
    assert page.locator("#aiSummary").is_visible() and page.locator("#deepPanel").is_visible()
    assert _counts(page) == []


@DEVICES
def test_the_last_guest_scan_asks_to_sign_in(visit, device):
    page = visit(1, device=device, after=0)
    _check(page)
    panel = page.locator("#guestUpgradePanel")
    panel.wait_for()
    assert panel.locator("p").inner_text() == GUEST_OUT
    assert panel.locator("a").inner_text() == "Sign in free for more scans"
    assert panel.locator("a").get_attribute("href") == "/login?next=/scan"
    assert not page.locator("#scanAnother").is_visible() and _counts(page) == []


@DEVICES
def test_a_guest_who_comes_back_out_of_scans_sees_it_first(visit, device):
    page = visit(0, device=device)
    note, button = page.locator("#guestNotice"), page.locator("#guestLogin")
    assert page.locator("#guestIntro").inner_text() == GUEST_OUT and _counts(page) == []
    assert button.inner_text() == "Sign in free for more scans"
    assert button.get_attribute("href") == "/login?next=/scan"
    box, inside = note.bounding_box(), button.bounding_box()
    assert inside["y"] + inside["height"] <= box["y"] + box["height"] - 8, "the button stands clear of the edge"
    start = page.locator("#quickPaste" if device else "#rawInput").bounding_box()
    assert box["y"] + box["height"] <= start["y"], "said before the place to start a check"


def _pasted(page):
    """A short paste, which the page takes for a text message and says so."""
    page.evaluate("""() => { const box = document.querySelector('#rawInput');
      box.value = 'Your parcel is held. Pay the fee at https://parcel.example/pay';
      box.dispatchEvent(new InputEvent('input', {bubbles: true, inputType: 'insertFromPaste'})); }""")


@pytest.mark.parametrize("left", [1, 0])
def test_a_guest_is_offered_another_check_only_while_one_is_left(visit, left):
    page = visit(1, after=left)
    _pasted(page)
    page.click("#analyze")
    page.locator("#results").wait_for()
    assert page.locator("#kindNote").is_visible()
    assert [page.locator(spot).is_visible() for spot in ("#newCase", "#kindEmail", "#scanAnother")] == [bool(left)] * 3


def test_a_new_box_has_the_email_switch_again(visit):
    """Put away with the last result, not for good: a link with text opens a new box."""
    page = visit(1, after=0)
    _pasted(page)
    page.click("#analyze")
    page.locator("#results").wait_for()
    page.evaluate("location.hash = '#text=hello'")
    page.locator("#intake").wait_for()
    page.click("#modeEmail")
    _pasted(page)
    assert page.locator("#kindNote").is_visible() and page.locator("#kindEmail").is_visible()


def test_a_refused_guest_reads_it_once(visit):
    """The page was opened with a scan left, and another tab used it."""
    page = visit(1, refused=True)
    _check(page)
    error = page.locator("#error")
    error.locator("a").wait_for()
    assert error.locator("a").inner_text() == "Sign in free" and GUEST_OUT in error.inner_text()
    assert "No account needed" not in page.locator("#intake").inner_text()


@DEVICES
def test_an_account_out_of_ai_scans_reads_one_calm_line(visit, device):
    page = visit(1, account=True, device=device, after=0)
    assert not page.locator("#intakeLimit").is_visible()
    _check(page)
    page.locator("#results").wait_for()
    page.stats.update(ai_uses_left=0)
    page.click("#newCase")
    page.locator("#intakeLimit").wait_for()
    said = page.locator("#intakeLimit p").first.inner_text()
    assert said.startswith("You've used today's AI scans. Basic checks keep running. AI scans are back at ")
    assert _counts(page) == []


def test_a_basic_scan_after_that_says_so_without_a_count(visit):
    page = visit(0, account=True)
    page.evaluate("Object.assign(answer, {ai_opinion: null, ai_status: 'limit_reached'})")
    _check(page)
    page.locator("#resultLimit").wait_for()
    assert "You've used today's AI scans, so this was a basic scan" in page.locator("#resultLimit").inner_text()
    assert page.locator("#deepError").inner_text() == "No deep investigations left today."


def test_when_guest_ai_is_off_the_page_says_so_and_offers_an_account(visit):
    page = visit(3, ai=False)
    assert "Guest AI review is not available right now" in page.locator("#guestIntro").inner_text()
    assert page.locator("#guestLogin").is_visible() and _counts(page) == []


def test_the_chip_for_your_own_key_comes_and_goes(visit):
    page = visit(5, account=True)
    chip = page.locator("#ownKeyChip")
    assert not chip.is_visible()
    page.click("#ownKeyCard summary")
    page.fill("#ownKeyInput", "sk-ant-" + "a" * 60)
    page.click("#ownKeySave")
    assert chip.inner_text() == "AI BILLED TO YOUR KEY"
    page.click("#ownKeyRemove")
    assert not chip.is_visible() and _counts(page) == []


def test_the_sign_in_page_and_the_search_words_name_no_count():
    login = (STATIC / "auth.html").read_text(encoding="utf-8")
    assert "Sign in for more scans and a saved history of your checks." in login
    about = re.search(r'<meta name="description" content="([^"]+)"', (STATIC / "scan.html").read_text(encoding="utf-8"))
    assert about and not COUNT.search(about[1]) and not re.search(r"\b\d+ (AI )?scans", login)


STATS = {"scans": 12, "email": 8, "sms": 4, "likely_scam": 3, "cant_confirm": 2, "nothing_found": 7,
         "ai_enabled": True, "ai_limit": 10, "ai_refresh_at": RESET,
         "deep_uses_left": 2, "deep_refresh_at": None, "recent": [], "instance": {}}


@DEVICES
@pytest.mark.parametrize("left", [7, 0], ids=["ready", "used-up"])
def test_the_dashboard_says_whether_ai_scans_are_there_never_how_many(site, device, left):  # noqa: F811
    browser, base = site
    context = browser.new_context(**{"viewport": {"width": 1280, "height": 800}, **device})
    try:
        page = context.new_page()
        page.route("**/api/me", lambda route: route.fulfill(json={"user": {"id": 7, "name": "Tester",
                                                                             "email": "tester@example.com"}}))
        page.route("**/api/my/stats", lambda route: route.fulfill(json={**STATS, "ai_uses_left": left}))
        page.goto(base + "/dashboard", wait_until="networkidle")
        page.wait_for_function("document.getElementById('uAi').textContent !== '-'")
        tile = page.locator(".tile", has=page.locator("#uAi")).inner_text()
        if left:
            assert "Ready" in tile and "Your scans get an AI review." in tile, tile
        else:
            assert "Used up" in tile and "Basic checks keep running." in tile and "Back at " in tile, tile
        assert not re.search(r"\d", re.sub(r"\b\d{1,2}:\d{2}\b", "", tile)), tile   # a clock time, never a count
        assert "free" not in tile.lower() and not COUNT.search(page.locator("main").inner_text())
    finally:
        context.close()


@pytest.mark.parametrize("name", ["static/index.html", "static/faq.html", "static/dashboard.html", "static/architecture.html", "docs/how-it-works.md"])
def test_the_other_pages_people_read_name_no_count(name):
    text = (STATIC.parent / name).read_text(encoding="utf-8")
    assert not re.search(r"free tier|no account needed", text, re.I)
    assert not [found.group() for found in COUNT.finditer(text)]
    assert not re.search(r"\b(\d+|three|ten) (daily )?(guest |AI )?scans|scans left today|on all \d+", text, re.I)

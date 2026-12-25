"""The "Try it here" example phone visitors get on the home page."""

import json
import re
from pathlib import Path

import pytest

from threadline import outcome
from threadline.sms import scan_sms
from test_site_pages_browser import UA, WORDS_UNDER, site, the_moment, until  # noqa: F401  (site is a fixture)

PAGE = (Path(__file__).resolve().parent.parent / "static" / "index.html").read_text()
MARKUP = PAGE.split('id="phoneDemo"', 1)[1].split("</section>", 1)[0]
SCRIPT = PAGE.split("(function pocketDemo()", 1)[1].split("\n})();", 1)[0]

PHONES = {
    "android": ("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/131.0.0.0 Mobile Safari/537.36"),
    "iphone": ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 "
               "(KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"),
}
ANSWERS = ["Likely scam", "Likely scam", "Nothing found by our checks"]

# The messages as they are written in the page. The link is in two parts, with
# a smudge between them where the rest of the address would be.
_TEXT = r'"((?:[^"\\]|\\.)*)"'
MESSAGES = [
    {"body": m[1], "link": (m[2], m[3]), "tone": m[4], "answer": m[5], "advice": m[6]}
    for m in re.finditer(r'body: %s,\s+(?:link: \[%s, %s\], )?tone: %s, answer: %s,\s+advice: %s,'
                         % ((_TEXT,) * 6), SCRIPT)
]

# What each row says, and what the real check has to have found for it.
_CLICK = ["x", "Links", "The address ends in .click, which scammers often use."]
ROWS = [
    [["x", "Wording", "Rushes you and asks for your password."],
     ["x", "Common scam", "An account problem with a link to a site we don't know."], _CLICK],
    [["x", "Wording", "Pushes you to pay within 24 hours."],
     ["x", "Common scam", "A parcel problem with a link to a site we don't know."], _CLICK],
    [["y", "Wording", "No pressure and no requests for private details."], ["y", "Links", "None in this message."]],
]
REASONS = [
    ["Urgency and pressure", "confirm your password", "problem with your account", "isn't a site we know", "TLD .click"],
    ["within 24 hours", "about a parcel", "isn't a site we know", "TLD .click"],
    [],
]
for _message, _found in zip(MESSAGES, re.findall(r"rows: (\[\[.*?\]\])", SCRIPT, re.S)):
    _message["rows"] = json.loads(_found)


# Anything in the example, in the state it is in now, that is hard to use.
PROBLEMS = """() => {
  const demo = document.getElementById('phoneDemo'), out = [];
  const seen = el => el.offsetParent !== null;
  for (const el of demo.querySelectorAll('button, a')) {
    const r = el.getBoundingClientRect();
    if (seen(el) && (r.width < 44 || r.height < 44)) out.push(`small: ${el.textContent.trim()} ${r.width}x${r.height}`);
  }
  for (const el of demo.querySelectorAll('*')) {
    // .top: the close button's tap area reaches into the card's padding on purpose.
    if (seen(el) && !el.closest('svg, .say, .ghost, .preview') && !el.matches('.top') && el.scrollWidth > el.clientWidth + 1 && el.clientWidth)
      out.push(`cut off: ${el.className || el.tagName}`);
  }
  if (document.documentElement.scrollWidth > innerWidth) out.push('the page scrolls sideways');
  return out;
}"""


def _phone(browser, base, device="android", width=390, height=844, **options):
    context = browser.new_context(user_agent=PHONES[device], viewport={"width": width, "height": height},
                                  is_mobile=True, has_touch=True, **options)
    page = context.new_page()
    page.problems = []
    page.on("pageerror", lambda error: page.problems.append(str(error)))
    page.goto(base + "/", wait_until="networkidle")
    return page


def test_the_words_are_honest_about_phones():
    assert "made-up examples, so nothing is sent" in MARKUP
    assert "take a screenshot, then tap Check a screenshot" in MARKUP and "Check it</span>" in MARKUP
    # The cat's button lives in a browser extension, which phones don't have.
    assert "cat-badge" not in MARKUP and "inbox" not in re.sub(r'class="[^"]*"', "", MARKUP).lower()


@pytest.mark.parametrize("hidden", ["x7", "northlane", "abc123"])
@pytest.mark.parametrize("index", range(3))
def test_every_answer_is_the_one_the_real_check_gives(index, hidden):
    assert len(MESSAGES) == SCRIPT.count("body: ") == 3
    message = MESSAGES[index]
    text = message["body"]
    if message["link"][0]:
        text += " " + hidden.join(message["link"])
    case = scan_sms(text, offline=True)
    real = outcome.describe(outcome.for_score(case.score))
    assert {k: message[k] for k in ("answer", "advice", "tone")} == {
        "answer": real["label"], "advice": real["advice"], "tone": real["tone"]}
    assert message["rows"] == ROWS[index]
    reasons = " | ".join(f"{f.title}: {f.detail}" for f in case.findings if f.weight)
    assert bool(reasons) == (message["tone"] == "bad")
    for needed in REASONS[index]:
        assert needed in reasons


def test_no_full_address_is_printed():
    for message in MESSAGES:
        before, after = message["link"]
        assert (before is None and after is None) or (before.endswith("-") and after.startswith("."))
    assert not re.search(r"[a-z0-9-]\.click", MARKUP + SCRIPT)
    assert re.findall(r"@[\w.-]+", SCRIPT) == ["@marlbrook-help.example"]


def test_one_example_is_an_email_and_two_are_texts():
    """test_drawn_answers.py runs the email the ways a phone can send one."""
    assert re.findall(r'from: "([^"]+)"(.*?)body:', SCRIPT, re.S)[0][0] == "Marlbrook Bank"
    assert ['subject: "' in top for top in re.findall(r"\{ from: (.*?)body:", SCRIPT, re.S)] == [True, False, False]


def test_the_email_looks_and_opens_like_one(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, "iphone", reduced_motion="reduce")
    rows = page.locator("#phoneList button")
    assert rows.first.inner_text().split("\n")[:4] == ["Marlbrook Bank", "10:32", "Email", "Your account is locked"]
    assert all("Text message" in rows.nth(i).inner_text() for i in (1, 2))
    rows.first.tap()
    opened = page.locator("#phoneMessage")
    assert opened.get_by_role("heading", name="Your account is locked").is_visible()
    assert opened.get_by_text("alerts@marlbrook-help.example").is_visible() and opened.locator(".bubble").count() == 0
    page.locator("#phoneCheck").tap()
    page.locator("#phoneCard").wait_for(state="visible")
    assert page.locator("#phoneCard > .about").inner_text() == "Email from Marlbrook Bank"
    page.context.close()


@pytest.mark.parametrize("device", PHONES)
def test_an_iphone_gets_a_link_to_its_own_steps(site, device):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, device)
    steps, how = page.locator('#heroCtas a[href="/iphone"]'), page.locator("#howLink")
    assert (steps.is_visible(), how.is_visible()) == (device == "iphone", device != "iphone")
    assert (steps if device == "iphone" else how).bounding_box()["height"] >= 44
    page.context.close()


@pytest.mark.parametrize("width, height", [(320, 460), (360, 560), (390, 844), (430, 932)])
def test_the_first_screen_says_what_it_is_for(site, width, height):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, "iphone", width, height)
    words = page.locator(".hero-lead b")
    assert words.inner_text() == "For texts, emails and chats."
    assert words.bounding_box()["y"] + words.bounding_box()["height"] < min(height, page.locator("#askShot").bounding_box()["y"])
    page.context.close()


def test_no_answer_claims_a_check_copied_text_cannot_have():
    assert '"Sender"' not in SCRIPT and "mail records" not in SCRIPT
    # Nor the lookups and the AI review that these answers were made without.
    assert '"AI review"' not in SCRIPT and "days ago" not in SCRIPT and "Scam lists" not in SCRIPT


def test_the_example_has_no_way_to_send_anything():
    for word in ("fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon", "localStorage", "clipboard"):
        assert word not in SCRIPT


@pytest.mark.parametrize("device", PHONES)
@pytest.mark.parametrize("width", [360, 390, 430])
def test_every_message_can_be_checked_by_touch(site, device, width):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, device, width)
    requests = []
    page.on("request", lambda request: requests.append(request.url))
    demo, rows = page.locator("#phoneDemo"), page.locator("#phoneList button")
    assert demo.is_visible() and not page.locator("#demo").is_visible()
    assert "next-step" in rows.first.get_attribute("class")
    answers, heights = [], {demo.bounding_box()["height"]}
    assert page.evaluate(PROBLEMS) == []
    for index in range(rows.count()):
        rows.nth(index).tap()
        assert page.locator("#phoneMessage").is_visible() and not rows.first.is_visible()
        assert page.evaluate(PROBLEMS) == []
        heights.add(demo.bounding_box()["height"])
        page.locator("#phoneCheck").tap()
        page.locator("#phoneCard").wait_for(state="visible")
        page.wait_for_timeout(450)   # the card slides in
        assert page.evaluate(PROBLEMS) == []
        heights.add(demo.bounding_box()["height"])
        answers.append(page.locator("#phoneAnswer").inner_text())
        assert page.locator("#phoneCard li").count() == (2 if index == 2 else 3)
        page.locator("#phoneAgain").tap()
        assert rows.first.is_visible() and not page.locator("#phoneCard").is_visible()
    assert answers == ANSWERS
    assert demo.locator(".next-step").count() == 0
    # Same height in every step, so the page below never jumps.
    assert len(heights) == 1, heights
    assert requests == [] and page.problems == []
    page.context.close()


def test_it_works_from_a_keyboard_and_focus_follows(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base)
    focused = "document.activeElement.id || document.activeElement.textContent"
    page.locator("#phoneList button").first.focus()
    page.keyboard.press("Enter")
    assert page.evaluate(focused) == "Your account is locked"
    page.keyboard.press("Tab")
    assert page.evaluate(focused) == "phoneCheck"
    page.keyboard.press("Enter")
    assert page.locator("#phoneSay").inner_text() == "Checking this message\u2026"
    assert page.evaluate(focused) == "phoneCheck"    # still there while it checks
    page.locator("#phoneCard").wait_for(state="visible")
    assert page.evaluate(focused) == "phoneAnswer"
    page.keyboard.press("Shift+Tab")
    assert page.evaluate(focused) == "phoneClose"
    page.keyboard.press("Enter")
    assert page.evaluate(focused) == "phoneCheck" and page.locator("#phoneMessage").is_visible()
    page.keyboard.press("Shift+Tab")
    page.keyboard.press("Enter")
    assert page.evaluate(focused).startswith("Marlbrook Bank")
    page.context.close()


def test_screen_readers_get_names(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, reduced_motion="reduce")
    demo = page.get_by_role("group", name="Try it here")
    assert demo.get_by_role("list", name="Example messages").get_by_role("button").count() == 3
    demo.get_by_role("button", name="Maya Chen").tap()
    demo.get_by_role("button", name="Check it").tap()
    card = demo.get_by_role("group", name="Nothing found by our checks")
    card.wait_for()
    assert card.get_by_role("img", name="OK").count() == 2
    assert card.get_by_role("button", name="Close the answer").count() == 1
    page.context.close()


def test_reduced_motion_stops_the_slide_and_the_pulse(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, reduced_motion="reduce")
    assert page.evaluate("getComputedStyle(document.querySelector('#phoneList .next-step'), '::before').animationName") == "none"
    page.locator("#phoneList button").first.tap()
    page.locator("#phoneCheck").tap()
    page.locator("#phoneCard").wait_for(state="visible")
    assert page.evaluate("parseFloat(getComputedStyle(document.getElementById('phoneCard')).animationDuration)") < 0.01
    page.context.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_buttons_stay_readable_after_a_tap(site, theme):  # noqa: F811
    """A phone keeps the hover look on the button that was tapped last."""
    browser, base = site
    page = _phone(browser, base)
    page.evaluate("theme => { document.documentElement.dataset.theme = theme; }", theme)
    contrast = """el => {
      const light = c => { const [r, g, b] = c.match(/[\\d.]+/g).map(v => v / 255).map(v => v <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4);
        return .2126 * r + .7152 * g + .0722 * b; };
      const s = getComputedStyle(el), a = light(s.color), see = s.backgroundColor.startsWith("rgba");
      const b = light(see ? "rgb(240, 130, 40)" : s.backgroundColor);
      return (Math.max(a, b) + .05) / (Math.min(a, b) + .05); }"""
    page.locator("#phoneList button").first.tap()
    page.locator("#phoneCheck").hover()
    page.wait_for_timeout(400)
    assert page.locator("#phoneCheck").evaluate(contrast) > 4.5
    page.locator("#phoneCheck").tap()
    page.locator("#phoneCard").wait_for(state="visible")
    for button in page.locator("#phoneNext .btn").all():
        button.hover()
        page.wait_for_timeout(400)
        assert button.evaluate(contrast) > 4.5
    page.context.close()


@pytest.mark.parametrize("width, height", [(820, 1180), (844, 390)])
def test_a_double_tap_does_not_leave_the_page(site, width, height):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, width=width, height=height, reduced_motion="reduce")
    page.locator("#phoneList button").first.tap()
    box = page.locator("#phoneCheck").evaluate("el => { el.scrollIntoView({block: 'center', behavior: 'instant'}); "
                                               "const r = el.getBoundingClientRect(); return [r.right - 40, r.top + r.height / 2]; }")
    page.touchscreen.tap(*box)
    page.touchscreen.tap(*box)
    page.locator("#phoneCard").wait_for(state="visible")
    page.wait_for_timeout(300)
    assert page.url == base + "/"
    page.context.close()


@pytest.mark.parametrize("width, scale", [(320, 1), (320, 2), (700, 1), (759, 1), (760, 1), (820, 1)])
def test_nothing_is_cut_off_at_odd_sizes(site, width, scale):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, width=width, reduced_motion="reduce")
    page.evaluate("""scale => { const all = [...document.querySelectorAll('#phoneDemo *')];
        const sizes = all.map(el => parseFloat(getComputedStyle(el).fontSize) * scale);
        if (scale > 1) all.forEach((el, i) => { el.style.fontSize = sizes[i] + 'px'; }); }""", scale)
    for index in range(3):
        page.locator("#phoneList button").nth(index).tap()
        page.locator("#phoneCheck").tap()
        page.locator("#phoneCard").wait_for(state="visible")
        problems = page.evaluate(PROBLEMS)
        assert problems == [], (index, problems)
        page.locator("#phoneAgain").tap()
    page.context.close()


def test_the_floating_button_stays_off_the_example(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, reduced_motion="reduce")
    pill = page.locator("#floatCta")
    page.locator("#phoneDemo").evaluate("el => el.scrollIntoView({block: 'center', behavior: 'instant'})")
    page.wait_for_timeout(300)
    assert pill.get_attribute("aria-hidden") == "true"
    page.locator("#answers").evaluate("el => el.scrollIntoView({block: 'start', behavior: 'instant'})")
    page.wait_for_timeout(300)
    assert pill.get_attribute("aria-hidden") == "false"
    page.context.close()


def test_the_page_does_not_jump_while_loading(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base)
    page.locator("#phoneDemo").scroll_into_view_if_needed()
    moved = page.evaluate("""() => new Promise(done => {
      let sum = 0;
      new PerformanceObserver(list => { for (const e of list.getEntries()) sum += e.value; })
        .observe({type: 'layout-shift', buffered: true});
      setTimeout(() => done(sum), 300);
    })""")
    assert moved < 0.1
    page.context.close()


def test_large_text_is_never_cut_off(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, width=360, reduced_motion="reduce")
    page.evaluate("""() => { for (const el of document.querySelectorAll('#phoneDemo *'))
        el.style.fontSize = parseFloat(getComputedStyle(el).fontSize) * 1.4 + 'px'; }""")
    page.locator("#phoneList button").nth(1).tap()
    page.locator("#phoneCheck").tap()
    page.locator("#phoneCard").wait_for(state="visible")
    card, frame = page.locator("#phoneCard").bounding_box(), page.locator("#phoneDemo .window").bounding_box()
    last = page.locator("#phoneCard li").last.bounding_box()
    assert last["y"] + last["height"] <= frame["y"] + frame["height"] + 1
    assert card["height"] <= frame["height"] + 1
    page.context.close()


@pytest.mark.parametrize("width", [390, 1000, 1440])
def test_computers_keep_the_inbox_example_only(site, width):  # noqa: F811
    browser, base = site
    page = browser.new_page(viewport={"width": width, "height": 900}, user_agent=UA["chrome"])
    page.goto(base + "/", wait_until="networkidle")
    assert page.locator("#demo").is_visible() and not page.locator("#phoneDemo").is_visible()
    assert page.locator("#phoneList button").count() == 0
    page.close()


def test_it_plays_by_itself_until_the_first_touch(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base)
    demo = page.locator("#phoneDemo")
    demo.evaluate("el => el.scrollIntoView({block: 'center', behavior: 'instant'})")
    before = page.evaluate("scrollY")
    page.locator("#phoneCard").wait_for(state="visible")
    # It never takes the focus, moves the page or speaks to a screen reader.
    assert page.evaluate("document.activeElement === document.body") and page.evaluate("scrollY") == before
    assert page.locator("#phoneSay").inner_text() == ""
    assert demo.locator(".ghost.on").inner_text() == ""
    page.locator("#phoneAgain").tap()
    page.wait_for_timeout(2500)
    assert demo.locator(".ghost.on").count() == 0
    assert page.locator("#phoneList button").first.is_visible()
    assert page.problems == []
    page.context.close()


@pytest.mark.parametrize("width", [320, 360, 390])
def test_the_finger_never_covers_a_word(site, width):  # noqa: F811
    """Not even the words a tap brings: they come once the finger has lifted."""
    browser, base = site
    page = _phone(browser, base, width=width)
    page.evaluate(WORDS_UNDER)
    page.locator("#phoneDemo").evaluate("el => el.scrollIntoView({block: 'center', behavior: 'instant'})")
    until(page, "presses >= 4")
    assert page.evaluate("under") == []
    page.context.close()


def _playing(browser, base):
    page = _phone(browser, base)
    page.locator("#phoneDemo").evaluate("el => el.scrollIntoView({block: 'center', behavior: 'instant'})")
    page.locator("#phoneMessage .subject").wait_for(state="visible")
    return page


def test_it_goes_on_from_an_open_message_after_scrolling_away(site):  # noqa: F811
    browser, base = site
    page = _playing(browser, base)
    page.evaluate("scrollTo({top: 0, behavior: 'instant'})")
    # Not "the finger is gone": it also lifts by itself after every tap.
    page.locator("#phoneDemo:not(.playing)").wait_for(state="attached")
    page.locator("#phoneDemo").evaluate("el => el.scrollIntoView({block: 'center', behavior: 'instant'})")
    # Back to the list first, so it never presses a row nobody can see.
    assert the_moment(page, "document.querySelector('#phoneDemo .ghost').classList.contains('down')", UNDER_FINGER) == ["phoneBack"]
    page.locator("#phoneList").wait_for(state="visible")
    page.locator("#phoneMessage .subject").wait_for(state="visible")
    assert page.problems == []
    page.context.close()


# The buttons under the middle of the finger. It may sit just past a short one.
UNDER_FINGER = """[...document.querySelectorAll('#phoneDemo button')].filter(button => {
  const f = document.querySelector('#phoneDemo .ghost i').getBoundingClientRect(), b = button.getBoundingClientRect();
  const x = f.left + f.width / 2, y = f.top + f.height / 2;
  return b.width && x > b.left && x < b.right + f.width && y > b.top && y < b.bottom;
}).map(button => button.id || button.querySelector('b').textContent)"""


def test_a_swipe_over_it_is_not_a_tap(site):  # noqa: F811
    browser, base = site
    page = _playing(browser, base)
    box = page.locator("#phoneDemo").bounding_box()
    page.context.new_cdp_session(page).send("Input.synthesizeScrollGesture", {
        "x": 200, "y": box["y"] + 300, "yDistance": -60, "gestureSourceType": "touch", "speed": 600})
    assert page.locator("#phoneDemo.playing").count() == 0
    page.locator("#phoneDemo.playing").wait_for(state="attached")
    page.locator("#phoneCard").wait_for(state="visible")
    assert page.problems == []
    page.context.close()


def test_nothing_changes_once_somebody_is_there(site):  # noqa: F811
    browser, base = site
    page = _playing(browser, base)
    the_moment(page, "document.querySelector('#phoneCheck').hasAttribute('aria-disabled')", "document.querySelector('#phoneBack').focus()")
    page.wait_for_timeout(1800)
    assert page.locator("#phoneReader").is_visible() and not page.locator("#phoneCard").is_visible()
    assert page.evaluate("document.activeElement.id") == "phoneBack"
    assert page.locator("#phoneCheck").inner_text() == "Check it"
    assert page.locator("#phoneCheck").get_attribute("aria-disabled") is None
    page.locator("#phoneCheck").tap()
    page.locator("#phoneCard").wait_for(state="visible")
    assert page.problems == []
    page.context.close()

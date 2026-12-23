"""The "Try it here" example phone visitors get on the home page."""

import re
from pathlib import Path

import pytest

from threadline import outcome
from threadline.sms import scan_sms
from test_site_pages_browser import UA, site  # noqa: F401  (site is a fixture)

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
    if (seen(el) && !el.closest('svg, .say, .tap, .preview') && !el.matches('.top') && el.scrollWidth > el.clientWidth + 1 && el.clientWidth)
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
    assert "copy it first" in MARKUP and "Paste and check" in MARKUP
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


def test_no_full_address_is_printed():
    for message in MESSAGES:
        before, after = message["link"]
        assert (before is None and after is None) or (before.endswith("-") and after.startswith("."))
    assert not re.search(r"[a-z0-9-]\.click", MARKUP + SCRIPT)
    assert re.findall(r"[\w.-]+@[\w.-]+", SCRIPT) == ["alerts@northfie1d-bank.example"]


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
    assert page.locator("#phoneList .tap").is_visible()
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
    assert page.locator("#phoneList .tap").count() == 0
    # Same height in every step, so the page below never jumps.
    assert len(heights) == 1, heights
    assert requests == [] and page.problems == []
    page.context.close()


def test_it_works_from_a_keyboard_and_focus_follows(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base)
    focused = "document.activeElement.id || document.activeElement.textContent"
    page.locator("#phoneList button").nth(1).focus()
    page.keyboard.press("Enter")
    assert page.evaluate(focused) == "Your account is locked"
    page.keyboard.press("Tab")
    assert page.evaluate(focused) == "phoneCheck"
    page.keyboard.press("Enter")
    assert page.locator("#phoneSay").inner_text() == "Checking this message\u2026"
    page.locator("#phoneCard").wait_for(state="visible")
    assert page.evaluate(focused) == "phoneAnswer"
    page.keyboard.press("Shift+Tab")
    assert page.evaluate(focused) == "phoneClose"
    page.keyboard.press("Enter")
    assert page.evaluate(focused) == "phoneCheck" and page.locator("#phoneMessage").is_visible()
    page.keyboard.press("Shift+Tab")
    page.keyboard.press("Enter")
    assert page.evaluate(focused).startswith("Northfield Bank")
    page.context.close()


def test_screen_readers_get_names(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, reduced_motion="reduce")
    demo = page.get_by_role("group", name="Try it here")
    assert demo.get_by_role("list", name="Example messages").get_by_role("button").count() == 3
    demo.get_by_role("button", name="Maya Chen").tap()
    demo.get_by_role("button", name="Paste and check").tap()
    card = demo.get_by_role("group", name="Nothing found by our checks")
    card.wait_for()
    assert card.get_by_role("img", name="OK").count() == 2
    assert card.get_by_role("button", name="Close the answer").count() == 1
    page.context.close()


def test_reduced_motion_stops_the_slide_and_the_pulse(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, reduced_motion="reduce")
    assert page.evaluate("getComputedStyle(document.querySelector('#phoneList .tap'), '::before').animationName") == "none"
    page.locator("#phoneList button").first.tap()
    page.locator("#phoneCheck").tap()
    page.locator("#phoneCard").wait_for(state="visible")
    assert page.evaluate("parseFloat(getComputedStyle(document.getElementById('phoneCard')).animationDuration)") < 0.01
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

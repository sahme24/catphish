"""The example inbox "Try it here" on the front page, on computers.
Skipped where Playwright or Chromium isn't installed."""

import re
from pathlib import Path

import pytest

from test_home_phone_demo import PHONES
from test_site_pages_browser import UA, site, until  # noqa: F401  (site is a fixture)

STATIC = Path(__file__).resolve().parent.parent / "static"
SCRIPT = (STATIC / "art" / "try-it-here.js").read_text()
FILES = ("try-it-here.js", "try-it-here.css")
MOVED = """() => new Promise(done => {
  let sum = 0;
  new PerformanceObserver(list => { for (const e of list.getEntries()) sum += e.value; }).observe({type: 'layout-shift', buffered: true});
  setTimeout(() => done(sum), 300);
})"""


def _visit(browser, base, **options):
    """The front page before anybody scrolled. page.asked are the files of the example it asked for."""
    options.setdefault("viewport", {"width": 1280, "height": 800})
    options.setdefault("user_agent", UA["chrome"])
    page = browser.new_context(**options).new_page()
    page.problems, page.asked = [], []
    page.on("pageerror", lambda error: page.problems.append(str(error)))
    page.on("request", lambda request: page.asked.extend(name for name in FILES if name in request.url))
    page.goto(base + "/", wait_until="networkidle")
    return page


def _on_screen(browser, base, **options):
    options.setdefault("viewport", {"width": 1280, "height": 900})
    page = _visit(browser, base, **options)
    page.locator("#demo").evaluate("el => el.scrollIntoView({block: 'center', behavior: 'instant'})")
    page.locator("#demoList button").first.wait_for(state="attached")
    return page


def test_it_is_right_above_what_the_answer_means():
    page = (STATIC / "index.html").read_text()
    main = page.split("<main")[1]
    assert main.index('id="demo"') < main.index('<section id="answers"') < main.index('<section id="checks"')
    assert "These are made-up examples, so nothing is sent." in main
    assert all(address.endswith(".example") for address in re.findall(r'address: "([^"]+)"', SCRIPT))
    for word in ("fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon", "localStorage", "clipboard"):
        assert word not in SCRIPT
    assert not re.search("claude|anthropic|\u2014", SCRIPT, re.I)


@pytest.mark.parametrize("width", [800, 1000, 1240, 1280, 1920])
def test_it_arrives_with_the_first_scroll_and_moves_nothing(site, width):  # noqa: F811
    browser, base = site
    page = _visit(browser, base, viewport={"width": width, "height": 800}, reduced_motion="reduce")
    box = "[document.getElementById('demo').offsetHeight, document.documentElement.scrollHeight]"
    before = page.evaluate(box)
    assert page.locator("#demoMail").inner_text() == ""
    if page.evaluate("document.getElementById('demo').getBoundingClientRect().top >= innerHeight"):
        assert page.asked == []
    page.mouse.move(width / 2, 400)
    page.mouse.wheel(0, 300)
    page.locator("#demoCat").wait_for(state="visible")
    assert sorted(page.asked) == sorted(FILES)
    assert page.evaluate(box) == before
    page.locator("#demoCat").click()
    page.locator("#demoCard").wait_for(state="visible")
    assert page.evaluate(box) == before
    if browser.browser_type.name == "chromium":
        assert page.evaluate(MOVED) < 0.005
    assert page.problems == []
    page.context.close()


def test_a_link_further_down_the_page_still_lands_there(site):  # noqa: F811
    browser, base = site
    page = _visit(browser, base)
    page.goto(base + "/#checks", wait_until="networkidle")
    until(page, "Math.abs(document.getElementById('checks').getBoundingClientRect().top) < 40")
    page.wait_for_timeout(1000)   # Safari loses the place when it reloads during the scroll, with or without the example
    page.reload(wait_until="networkidle")
    until(page, "Math.abs(document.getElementById('checks').getBoundingClientRect().top) < 40")
    page.context.close()


@pytest.mark.parametrize("device", PHONES)
def test_a_phone_never_asks_for_it(site, device):  # noqa: F811
    browser, base = site
    phone = {"is_mobile": True} if browser.browser_type.name != "firefox" else {}
    page = _visit(browser, base, user_agent=PHONES[device], viewport={"width": 390, "height": 844}, has_touch=True, **phone)
    page.evaluate("scrollTo({top: document.body.scrollHeight, behavior: 'instant'})")
    page.wait_for_timeout(500)
    assert page.asked == [] and not page.locator("#demo").is_visible()
    # The first section has no line above it, as before.
    assert page.evaluate("getComputedStyle(document.getElementById('answers')).borderTopWidth") == "0px"
    page.context.close()


@pytest.mark.parametrize("name", FILES)
def test_no_empty_box_stays_when_it_cannot_be_fetched(site, name):  # noqa: F811
    browser, base = site
    page = _visit(browser, base)
    page.route(f"**/{name}*", lambda route: route.abort())
    page.mouse.move(600, 400)
    page.mouse.wheel(0, 300)
    page.locator("#demo").wait_for(state="detached")
    assert page.problems == []
    page.context.close()


@pytest.mark.parametrize("height", [425, 450, 500, 800])
def test_the_floating_button_never_lies_over_it(site, height):  # noqa: F811
    """Also on a short window, where the button reaches above the lowest part that used to count."""
    browser, base = site
    page = _on_screen(browser, base, viewport={"width": 1280, "height": height}, reduced_motion="reduce")
    pill = page.locator("#floatCta")
    page.wait_for_timeout(600)
    assert pill.get_attribute("aria-hidden") == "true"

    def put_the_end_at(y):
        page.evaluate("y => scrollTo({top: document.getElementById('demo').getBoundingClientRect().bottom + scrollY - y, behavior: 'instant'})", y)
        page.wait_for_timeout(600)

    for now in (height, 450) if height == 800 else (height,):
        page.set_viewport_size({"width": 1280, "height": now})
        page.wait_for_timeout(300)
        # The last pixels of the example are where the button would be.
        top = pill.evaluate("el => innerHeight - parseFloat(getComputedStyle(el).bottom) - el.offsetHeight")
        put_the_end_at(top + 2)
        assert pill.get_attribute("aria-hidden") == "true", now
        # Past it, the button is there next to the answers.
        put_the_end_at(now * 0.7)
        until(page, "document.getElementById('floatCta').getAttribute('aria-hidden') === 'false'")
        page.wait_for_timeout(600)
        assert pill.bounding_box()["y"] > page.locator("#demo").bounding_box()["y"] + page.locator("#demo").bounding_box()["height"]
    page.context.close()


# True if the pulse touches the words of its row.
PULSE_ON_WORDS = """() => {
  const row = document.querySelector('#demoList .next-step'), box = row.getBoundingClientRect();
  const dot = getComputedStyle(row, '::after'), left = box.right - parseFloat(dot.right) - parseFloat(dot.width);
  const words = document.createRange();
  words.selectNodeContents(row.querySelector('.line.first'));
  return words.getBoundingClientRect().right > left;
}"""


@pytest.mark.parametrize("width", [500, 700, 780, 900, 1000, 1101, 1241, 1280, 1440])
def test_the_example_inbox_answers_every_email(site, width):  # noqa: F811
    """Open each example, select the cat, read the answer. Nothing is sent."""
    browser, base = site
    page = _on_screen(browser, base, viewport={"width": width, "height": 900}, reduced_motion="reduce")
    scans = []
    page.on("request", lambda request: scans.append(request.url))
    card, cat, rows = page.locator("#demoCard"), page.locator("#demoCat"), page.locator("#demoList button")
    # The bank's email is open, so the answer is one click on the cat away.
    assert _open_email(page) == "Your account is locked" and not card.is_visible()
    # A round pulse leads to the cat, from a list to an email first, then goes away.
    step = page.locator("#demo .next-step")
    assert step.count() == 1 and step.get_attribute("id") == "demoCat"
    if page.locator("#demoBack").is_visible():
        page.locator("#demoBack").click()
        assert page.locator("#demoList .next-step").is_visible() and step.count() == 1
        assert page.evaluate(PULSE_ON_WORDS) is False
        rows.nth(2).click()
    assert step.count() == 1 and step.get_attribute("id") == "demoCat"
    cat.click()
    card.wait_for(state="visible")
    assert step.count() == 0
    answers, tall = [], page.locator("#demo").bounding_box()["height"]
    for index in range(rows.count()):
        if page.locator("#demoBack").is_visible():
            page.locator("#demoBack").click()
        rows.nth(index).click()
        assert cat.is_visible() and not card.is_visible()
        cat.click()
        card.wait_for(state="visible")
        answers.append(card.locator(".answer").inner_text())
        # Every answer fits in the box as it is, so the page below never moves.
        assert page.locator("#demo").bounding_box()["height"] == tall, (width, index)
        # The answer stays inside the mail window and off the email's words.
        box, frame = card.bounding_box(), page.locator("#demoMail").bounding_box()
        assert box["y"] >= frame["y"] and box["x"] >= frame["x"]
        for text in page.locator("#demoMessage p, #demoMessage .from span").all():
            t = text.bounding_box()
            assert (t["x"] + t["width"] <= box["x"] or t["y"] + t["height"] <= box["y"]), (width, index)
    assert answers == ["Likely scam", "Nothing found", "Likely scam", "Likely scam", "Nothing found"]
    page.locator("#demoClose").click()
    assert cat.is_visible() and not card.is_visible()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert page.problems == [] and scans == []
    page.context.close()


def the_moment(page, when, js):
    """Runs js in the page the moment `when` comes true. The example moves on
    by itself, so a slow computer that looks first and acts second is too late."""
    return page.evaluate("""() => new Promise((done, fail) => {
      const look = () => { if (%s) { seen.disconnect(); done(%s); } };
      const seen = new MutationObserver(look);
      seen.observe(document.body, {subtree: true, childList: true, attributes: true});
      setTimeout(() => fail(new Error('never came')), 20000);
      look();
    })""" % (when, js))


def _open_email(page):
    return page.locator("#demoMessage .subject").inner_text()


@pytest.mark.parametrize("width", [1000, 1280])
def test_the_example_inbox_plays_by_itself(site, width):  # noqa: F811
    """The cat's paw selects the cat, then opens the next email, without a word on it."""
    browser, base = site
    page = _on_screen(browser, base, viewport={"width": width, "height": 900})
    ghost = page.locator("#demo .ghost.on")
    ghost.wait_for(state="attached")
    assert ghost.inner_text() == "" and ghost.get_attribute("aria-hidden") == "true"
    assert page.evaluate("getComputedStyle(document.querySelector('.ghost')).pointerEvents") == "none"
    page.locator("#demoCard").wait_for(state="visible")
    page.locator("#demoMessage .subject", has_text="Notes from today").wait_for(state="attached")
    # Nobody asked, so it takes no focus and a screen reader isn't told.
    assert page.evaluate("document.activeElement === document.body")
    assert page.locator("#demoCard").get_attribute("aria-live") == "off"
    assert page.locator("#demo .next-step").count() == 0
    assert page.problems == []
    page.context.close()


def test_the_visitor_takes_the_example_over(site):  # noqa: F811
    browser, base = site
    page = _on_screen(browser, base)
    ghost, step = page.locator("#demo .ghost.on"), page.locator("#demo .next-step")
    ghost.wait_for(state="attached")
    # The page moving under a resting mouse isn't the visitor.
    page.evaluate("""() => document.querySelector('#demo').dispatchEvent(
        new PointerEvent('pointermove', {pointerType: 'mouse', movementX: 0, movementY: 0, bubbles: true}))""")
    assert ghost.count() == 1
    box = page.locator("#demo").bounding_box()
    page.mouse.move(box["x"] + 300, box["y"] + 60)
    page.mouse.move(box["x"] + 340, box["y"] + 90)
    page.locator("#demo .ghost:not(.on)").wait_for(state="attached")
    step.wait_for(state="attached")
    assert page.locator("#demoCard").get_attribute("aria-live") is None
    # It goes on when the mouse leaves without a click, and never after one.
    page.mouse.move(box["x"] + 300, box["y"] - 40)
    ghost.wait_for(state="attached")
    page.locator("#demoList button").nth(4).click()
    page.mouse.move(box["x"] + 300, box["y"] - 40)
    page.wait_for_timeout(2500)
    assert ghost.count() == 0 and _open_email(page) == "Your order has shipped"
    assert step.get_attribute("id") == "demoCat"
    assert page.problems == []
    page.context.close()


def test_a_click_without_a_pointer_takes_it_over_too(site):  # noqa: F811
    # What voice control and some screen readers send.
    browser, base = site
    page = _on_screen(browser, base)
    page.locator("#demo .ghost.on").wait_for(state="attached")
    page.locator("#demoList button").nth(4).dispatch_event("click")
    page.wait_for_timeout(3000)
    assert page.locator("#demo .ghost.on").count() == 0 and _open_email(page) == "Your order has shipped"
    page.context.close()


def test_the_example_waits_for_the_visitor(site):  # noqa: F811
    """A visitor who steps in while it is checking gets the button back, not an answer nobody asked for."""
    browser, base = site
    page = _on_screen(browser, base)
    the_moment(page, "document.querySelector('#demoCat').getAttribute('aria-disabled') === 'true'",
               "document.querySelectorAll('#demoList button')[4].focus()")
    page.wait_for_timeout(1500)
    assert page.locator("#demo .ghost.on").count() == 0
    assert page.locator("#demoCat").is_enabled() and not page.locator("#demoCard").is_visible()
    assert page.evaluate("document.activeElement === document.querySelectorAll('#demoList button')[4]")
    page.context.close()


def test_the_example_stops_off_screen(site):  # noqa: F811
    browser, base = site
    page = _on_screen(browser, base)
    page.locator("#demoCard").wait_for(state="visible")
    page.evaluate("scrollTo({top: 0, behavior: 'instant'})")
    page.locator("#demo:not(.playing)").wait_for(state="attached")
    before = page.locator("#demoMail").inner_text()
    page.wait_for_timeout(2500)
    assert page.locator("#demoMail").inner_text() == before
    page.context.close()


# Notes every word the cat's paw or its arm lies on, in every frame, and counts the taps. `there` are the frames of a tap
# in which the paw really is where it taps.
WORDS_UNDER = """() => {
  const demo = [...document.querySelectorAll('.stage')].find(el => el.checkVisibility()), ghost = demo.querySelector('.ghost'), paw = ghost.querySelector('path');
  window.presses = 0; window.under = []; window.there = 0;
  paw.style.pointerEvents = 'fill';     // so the browser can be asked what lies at a point
  let down = false;
  (function look() {
    const was = down, at = paw.getBoundingClientRect(), tip = ghost.getBoundingClientRect();
    down = ghost.classList.contains('down');
    if (was && !down) presses++;
    if (down && document.elementFromPoint(tip.left, tip.top) === paw) there++;
    const words = document.createTreeWalker(demo, NodeFilter.SHOW_TEXT);
    for (let node; ghost.classList.contains('on') && (node = words.nextNode());) {
      if (!node.data.trim() || !node.parentElement.checkVisibility() || under.includes(node.data)) continue;
      // Without what an ellipsis cuts off.
      const range = document.createRange(), shown = node.parentElement.getBoundingClientRect(), end = shown.right - parseFloat(getComputedStyle(node.parentElement).paddingRight);
      range.selectNodeContents(node);
      const lies = [...range.getClientRects()].some(b => {
        if (b.top > shown.bottom - 4) return false;
        for (let x = Math.max(b.left + 1, at.left); x < Math.min(b.right, end, at.right); x += 4)
          for (const y of [b.top + 3, (b.top + b.bottom) / 2, b.bottom - 3])
            if (y > at.top && y < at.bottom && document.elementFromPoint(x, y) === paw) return true;
      });
      if (lies) under.push(node.data);
    }
    requestAnimationFrame(look);
  })();
}"""


@pytest.mark.parametrize("width", [500, 800, 1000, 1240, 1360])
def test_the_paw_never_covers_a_word(site, width):  # noqa: F811
    """Neither on its way in and out nor while it taps, and it taps where it says."""
    browser, base = site
    page = _on_screen(browser, base, viewport={"width": width, "height": 900})
    page.evaluate(WORDS_UNDER)
    until(page, "presses >= 4")
    assert page.evaluate("under") == [] and page.evaluate("there") > 0
    page.context.close()


def test_the_paw_stays_away_when_the_words_leave_no_room(site):  # noqa: F811
    """With very large words it may find no way in. The example plays on without it."""
    browser, base = site
    page = _on_screen(browser, base, viewport={"width": 500, "height": 900})
    page.add_style_tag(content="#demo .inbox .line, #demo .inbox .line * { font-size: 40px !important; line-height: 1 !important; white-space: normal !important; overflow: visible !important }")
    page.evaluate(WORDS_UNDER)
    until(page, "presses >= 4")
    assert page.evaluate("under") == []
    assert page.problems == []
    page.context.close()


def test_the_cats_eyes_follow_the_mouse(site):  # noqa: F811
    browser, base = site
    page = _on_screen(browser, base)
    box, eyes = page.locator("#demo").bounding_box(), page.locator("#demoEyes")
    seen = set()
    for x in (40, box["width"] - 20):
        page.mouse.move(box["x"] + x, box["y"] + 40)
        page.mouse.move(box["x"] + x, box["y"] + 60)
        seen.add(eyes.evaluate("el => el.style.transform"))
    assert len(seen) == 2 and "" not in seen
    page.context.close()


# Every hop the page asks for: how long, and how high each jump goes.
NOTE_HOPS = """() => {
  window.hops = [];
  const animate = Element.prototype.animate;
  Element.prototype.animate = function (frames, time) {
    if (this.closest('.peek')) window.hops.push({ time, moves: [...new Set(frames.flatMap(f => Object.keys(f)))].sort(),
      high: frames.map(f => -parseFloat(f.transform.slice(11))).filter(Boolean) });
    return animate.call(this, frames, time);
  };
}"""
STILL = "!document.querySelector('.peek svg').getAnimations().length"


def _over_the_cat(page):
    cat = page.locator(".peek").bounding_box()
    page.mouse.move(cat["x"] + cat["width"] / 2, cat["y"] + cat["height"] / 2)


@pytest.mark.parametrize("motion", ["no-preference", "reduce"])
def test_the_cat_hops_when_it_is_first_seen_and_for_the_mouse(site, motion):  # noqa: F811
    browser, base = site
    page = _visit(browser, base, viewport={"width": 1280, "height": 900}, reduced_motion=motion)
    page.evaluate(NOTE_HOPS)
    see = "el => el.scrollIntoView({block: 'center', behavior: 'instant'})"
    page.locator("#demo").evaluate(see)
    page.locator("#demoList button").first.wait_for(state="attached")
    def hops():
        return page.evaluate("window.hops")

    if motion == "reduce":
        page.wait_for_timeout(600)
        _over_the_cat(page)
        page.wait_for_timeout(600)
        assert hops() == [] and page.evaluate(STILL)
        page.context.close()
        return
    until(page, "window.hops.length === 1")
    assert hops() == [{"time": 900, "moves": ["easing", "transform"], "high": [16, 10]}]
    until(page, STILL)
    # The first time only.
    page.evaluate("scrollTo(0, 0)")
    page.wait_for_timeout(300)
    page.locator("#demo").evaluate(see)
    page.wait_for_timeout(600)
    assert len(hops()) == 1
    # One smaller hop for the mouse, and no more while it rests there.
    _over_the_cat(page)
    until(page, "window.hops.length === 2")
    until(page, STILL)
    page.mouse.move(*page.evaluate("(r => [r.x + r.width / 2 + 3, r.y + r.height / 2])(document.querySelector('.peek').getBoundingClientRect())"))
    page.wait_for_timeout(600)
    assert hops()[1:] == [{"time": 360, "moves": ["easing", "transform"], "high": [7]}]
    page.mouse.move(40, 40)
    _over_the_cat(page)
    until(page, "window.hops.length === 3")
    # At the top of a hop the drawing still ends behind the mail.
    assert page.evaluate("""() => { const svg = document.querySelector('.peek svg'); svg.style.transform = 'translateY(-16px)';
      return svg.querySelector('path').getBoundingClientRect().bottom - document.getElementById('demoMail').getBoundingClientRect().top; }""") > 8
    assert page.problems == []
    page.context.close()


def test_less_motion_means_no_moving_paw(site):  # noqa: F811
    browser, base = site
    page = _on_screen(browser, base, reduced_motion="reduce")
    page.wait_for_timeout(1500)
    assert page.locator("#demo .ghost.on").count() == 0
    cat = page.locator("#demoCat")
    assert "next-step" in cat.get_attribute("class")
    assert cat.evaluate("el => getComputedStyle(el, '::before').animationName") == "none"
    # The eyes don't follow the mouse either.
    box = page.locator("#demo").bounding_box()
    page.mouse.move(box["x"] + 40, box["y"] + 40)
    page.mouse.move(box["x"] + box["width"] - 20, box["y"] + 60)
    assert page.locator("#demoEyes").evaluate("el => el.style.transform") == ""
    page.context.close()


FOCUS = "document.activeElement.id || document.activeElement.tagName"
ROW = "[...document.querySelectorAll('#demoList button')].indexOf(document.activeElement)"
ON_THE_SCREEN = "(box => box.top > -1 && box.bottom < innerHeight + 1)(document.activeElement.getBoundingClientRect())"
ON_THE_SUBJECT = "document.activeElement.matches('#demoMessage .subject')"


@pytest.mark.parametrize("width, letters", [(500, 16), (1000, 16), (1240, 16), (1280, 32)])
def test_the_keyboard_stays_in_the_example_with_one_pane(site, width, letters):  # noqa: F811
    """Opening an email hides the list and going back hides the email: the focus goes along, both ways."""
    browser, base = site
    if letters != 16 and browser.browser_type.name != "chromium":
        pytest.skip("Only Chromium lets a test change this setting")
    page = _on_screen(browser, base, viewport={"width": width, "height": 600 if width == 500 else 900}, reduced_motion="reduce")
    if letters != 16:
        session = page.context.new_cdp_session(page)
        session.send("Page.enable")
        session.send("Page.setFontSizes", {"fontSizes": {"standard": letters, "fixed": letters}})
        page.reload(wait_until="networkidle")
        page.locator("#demo").evaluate("el => el.scrollIntoView({block: 'center', behavior: 'instant'})")
        page.locator("#demoList button").first.wait_for(state="attached")
    rows, ring = page.locator("#demoList button"), "document.activeElement.matches(':focus-visible')"
    page.locator("#demoBack").press("Enter")        # the bank's email is open at first
    assert page.evaluate(ROW) == 2
    rows.nth(3).press("Enter")
    # On the email that was opened, so it is in view: the cat is next, the way back before it.
    assert page.evaluate(ON_THE_SUBJECT) and page.evaluate(ring) and page.evaluate(ON_THE_SCREEN)
    page.keyboard.press("Tab")
    assert page.evaluate(FOCUS) == "demoCat"
    page.keyboard.press("Shift+Tab")
    assert page.evaluate(FOCUS) == "demoBack"
    page.keyboard.press("Enter")
    assert page.evaluate(ROW) == 3 and page.evaluate(ring) and page.evaluate(ON_THE_SCREEN)
    # Also with the way back at the bottom edge of the window, where the row would be below it.
    rows.nth(4).press("Enter")
    page.keyboard.press("Shift+Tab")
    page.evaluate("() => scrollBy({top: document.getElementById('demoBack').getBoundingClientRect().bottom - innerHeight, behavior: 'instant'})")
    page.keyboard.press("Enter")
    assert page.evaluate(ROW) == 4 and page.evaluate(ring) and page.evaluate(ON_THE_SCREEN)
    # A click with the mouse shows no ring anywhere, and the page stays where it is.
    rows.nth(0).scroll_into_view_if_needed()
    at = page.evaluate("scrollY")
    rows.nth(0).click()
    assert not page.evaluate(ring) and page.evaluate("scrollY") == at
    assert page.problems == []
    page.context.close()


def test_the_keyboard_keeps_its_place_while_the_cat_checks(site):  # noqa: F811
    browser, base = site
    page = _on_screen(browser, base)
    page.locator("#demoCat").focus()
    page.evaluate("""() => {
      const cat = document.getElementById('demoCat');
      window.held = []; window.turns = 0;
      new MutationObserver(records => {
        if (cat.textContent.includes('Checking')) setTimeout(() => held.push(document.activeElement.id || document.activeElement.tagName), 100);
        turns += records.filter(record => record.attributeName === 'aria-disabled').length;
      }).observe(cat, {subtree: true, childList: true, attributes: true});
    }""")
    page.keyboard.press("Enter")
    page.locator("#demoCard.bad").wait_for(state="visible")
    # The bank's email has a link, so the cat makes way for the card that opens it, and the keyboard goes along.
    assert set(page.evaluate("held")) == {"demoClose"}
    assert page.evaluate(FOCUS) == "demoClose"
    # Asked again while it checks, it goes on with the check it has.
    page.keyboard.press("Enter")
    page.evaluate("() => { turns = 0; const cat = document.getElementById('demoCat'); cat.click(); cat.click(); }")
    page.locator("#demoCard.bad").wait_for(state="visible")
    assert page.evaluate("turns") == 2
    assert page.problems == []
    page.context.close()


def test_the_answer_comes_into_view_for_the_keyboard_and_takes_nothing_back(site):  # noqa: F811
    browser, base = site
    page = _on_screen(browser, base, viewport={"width": 1100, "height": 425})
    cat, card = page.locator("#demoCat"), page.locator("#demoCard")
    cat.focus()
    page.keyboard.press("Enter")
    card.wait_for(state="visible")
    assert page.evaluate(FOCUS) == "demoClose" and page.evaluate(ON_THE_SCREEN)
    page.keyboard.press("Enter")   # close it again, with the cat still in view
    assert page.evaluate(FOCUS) == "demoCat" and page.evaluate(ON_THE_SCREEN)
    # Somebody who moves on while the cat looks isn't pulled back to the answer.
    page.keyboard.press("Enter")
    page.keyboard.press("Shift+Tab")
    moved = page.evaluate(FOCUS)
    card.wait_for(state="visible")
    assert moved != "demoClose" and page.evaluate(FOCUS) == moved
    assert page.problems == []
    page.context.close()


# Every change of the card while it looks: its class, the step it is at and the picture's stage.
NOTE_LOOKING = """() => {
  const card = document.getElementById('demoCard');
  window.seen = []; window.began = performance.now(); window.ended = 0;
  new MutationObserver(() => {
    const now = [card.hidden ? 'hidden' : card.className, document.querySelector('#demoCard .steps .now')?.textContent || '',
      document.querySelector('#demoCard .shot').dataset.at ?? ''].join('|');
    if (seen[seen.length - 1] !== now) seen.push(now);
    if (!ended && card.classList.contains('bad')) ended = performance.now();
  }).observe(card, {subtree: true, childList: true, attributes: true});
}"""


def test_the_pages_the_agent_opens_are_drawn_here():
    """The pages the AI agent opens are drawn in the script: made-up addresses, nothing fetched."""
    urls = re.findall(r'url: "([^"]+)"', SCRIPT)
    assert urls == ["parcel-desk.example/pay", "td-b4nk.example/verify"]
    assert all(url.split("/")[0].endswith(".example") for url in urls)
    for word in ("<img", "url(", "src=", "srcset"):
        assert word not in SCRIPT
    assert re.findall(r"https?://[^\s\"']+", SCRIPT) == ["http://www.w3.org/2000/svg"]
    words = " ".join(re.findall(r'(?:saw|what): "([^"]+)"', SCRIPT) + re.findall(r'\["([^"]+)", \d+\]', SCRIPT))
    assert "AI agent" in SCRIPT and "separate browser" in words and "screenshot" in words
    assert not re.search("[\u2013\u2014]|--|score|free tier|threshold", words, re.I)


@pytest.mark.parametrize("width", [1280, 900])
def test_the_ai_agent_opens_the_link_and_shows_what_it_saw(site, width):  # noqa: F811
    """On an email with a link the card shows each step, the page the agent opened and what it saw on it."""
    browser, base = site
    page = _on_screen(browser, base, viewport={"width": width, "height": 900})
    scans = []
    page.on("request", lambda request: scans.append(request.url))
    card, cat, rows = page.locator("#demoCard"), page.locator("#demoCat"), page.locator("#demoList button")
    for index, url, words in ((2, "td-b4nk.example/verify", "Verify your account"), (0, "parcel-desk.example/pay", "Customs fee due")):
        if page.locator("#demoBack").is_visible():
            page.locator("#demoBack").click()
        rows.nth(index).click()
        page.evaluate(NOTE_LOOKING)
        cat.click()
        # The card opens at once and says what it is doing, as the extension does.
        assert card.is_visible() and "looking" in card.get_attribute("class")
        page.locator("#demoCard.bad").wait_for()
        seen, took = page.evaluate("seen"), page.evaluate("ended - began")
        steps = [step.split("|")[1] for step in seen if step.startswith("result-card looking")]
        assert [s for i, s in enumerate(steps) if s and s not in steps[:i]] == [
            "Checking the sender and the wording", "AI agent opening the link in a separate browser",
            "Taking a screenshot and reading the page"], seen
        assert 1200 <= took <= 3000, took
        shot = card.locator(".shot")
        assert shot.is_visible() and card.locator(".steps").is_hidden()
        assert shot.locator(".shot-url").inner_text() == url
        assert words in shot.locator(".shot-page").inner_text()
        assert shot.locator("figcaption").inner_text().startswith("What the AI agent saw:")
        assert url in shot.locator(".shot-window").get_attribute("aria-label")
        # All of it can be read in the card, with nothing to scroll.
        assert card.evaluate("el => el.scrollHeight <= el.clientHeight + 1"), width
        page.locator("#demoClose").click()
    # An ordinary email stays calm: no steps, no screenshot.
    if page.locator("#demoBack").is_visible():
        page.locator("#demoBack").click()
    rows.nth(1).click()
    cat.click()
    assert not card.is_visible()
    page.locator("#demoCard.ok").wait_for()
    assert card.locator(".shot").is_hidden() and card.locator(".steps").is_hidden()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert page.problems == [] and scans == []
    page.context.close()


@pytest.mark.parametrize("how", ["another email", "close"])
def test_a_check_stops_when_the_visitor_moves_on(site, how):  # noqa: F811
    browser, base = site
    page = _on_screen(browser, base, viewport={"width": 1280, "height": 900})
    card = page.locator("#demoCard")
    page.locator("#demoCat").click()
    page.locator("#demoCard.looking .steps .now").wait_for()
    if how == "close":
        page.locator("#demoClose").click()
    else:
        page.locator("#demoList button").nth(1).click()
    page.wait_for_timeout(2200)
    assert not card.is_visible() and page.locator("#demoCat").is_visible()
    assert page.locator("#demoCat").get_attribute("aria-disabled") is None
    assert _open_email(page) == ("Your account is locked" if how == "close" else "Notes from today's meeting")
    assert page.problems == []
    page.context.close()


def test_less_motion_shows_the_screenshot_at_once(site):  # noqa: F811
    browser, base = site
    page = _on_screen(browser, base, viewport={"width": 1280, "height": 900}, reduced_motion="reduce")
    page.evaluate(NOTE_LOOKING)
    page.locator("#demoCat").click()
    page.locator("#demoCard.bad").wait_for()
    assert not any("looking" in step for step in page.evaluate("seen"))
    assert page.evaluate("ended - began") < 400
    assert page.locator("#demoCard .shot").is_visible()
    names = page.locator("#demoCard .shot-page").evaluate("el => getComputedStyle(el, '::after').animationName")
    assert names == "none"
    page.context.close()

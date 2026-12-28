"""The email and text examples on the front page."""

import re
from pathlib import Path

import pytest

from test_site_pages_browser import site, until  # noqa: F401  (site is a fixture)

PAGE = (Path(__file__).resolve().parent.parent / "static" / "index.html").read_text()
SCRIPT = PAGE.split("(function layersPicture()", 1)[1].split("\n})();", 1)[0]

PHONES = {
    "android": ("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/131.0.0.0 Mobile Safari/537.36"),
    "iphone": ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 "
               "(KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"),
}
# Anything in the example, in the state it is in now, that is hard to use.
PROBLEMS = """() => {
  const demo = document.getElementById('layers'), out = [];
  const seen = el => el.offsetParent !== null;
  for (const el of demo.querySelectorAll('button, a.btn')) {
    const r = el.getBoundingClientRect();
    if (seen(el) && (r.width < 44 || r.height < 44)) out.push(`small: ${el.textContent.trim()} ${r.width}x${r.height}`);
  }
  for (const el of demo.querySelectorAll('*')) {
    if (seen(el) && !el.closest('svg') && el.scrollWidth > el.clientWidth + 1 && el.clientWidth)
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


def test_the_page_has_only_the_three_sections_and_one_picture():
    assert re.findall(r'<section id="([^"]+)"', PAGE.split("<main")[1]) == ["answers", "checks", "trust"]
    assert "sheet-art" not in PAGE and "URLSearchParams" not in SCRIPT
    assert "Made-up example" in PAGE
    for word in ("fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon", "localStorage", "clipboard"):
        assert word not in SCRIPT


@pytest.mark.parametrize("device", PHONES)
def test_a_phone_gets_a_link_to_its_own_steps(site, device):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, device)
    steps = page.locator("#heroCtas .hero-more:visible")
    assert steps.count() == 1 and steps.bounding_box()["height"] >= 44
    path = "/iphone" if device == "iphone" else "/faq#android"
    assert steps.get_attribute("href") == path
    steps.tap()
    page.wait_for_url(base + path)
    if device == "android":
        assert page.locator("#android[open] #installHow").is_visible()
        assert "Add to Home screen" in page.locator("#installHow").inner_text()
        assert "Check it" in page.locator("#android").inner_text()
        assert not page.locator("#installBtn").is_visible()
        page.evaluate("""() => {
          CatPhish.installPrompt = {prompt() {}, userChoice: Promise.resolve({outcome: "dismissed"})};
          document.dispatchEvent(new Event("catphish:installable"));
        }""")
        page.locator("#installBtn").tap()
        assert page.locator("#installHow").is_visible() and not page.locator("#installBtn").is_visible()
    page.context.close()


@pytest.mark.parametrize("width, height", [(320, 460), (360, 560), (390, 844), (430, 932)])
def test_the_first_screen_says_what_it_is_for(site, width, height):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, "iphone", width, height)
    words = page.locator(".hero-lead b")
    assert words.inner_text() == "Spot scams in texts, emails, chats."
    assert words.bounding_box()["y"] + words.bounding_box()["height"] < min(height, page.locator("#askShot").bounding_box()["y"])
    page.context.close()


@pytest.mark.parametrize("device", PHONES)
@pytest.mark.parametrize("width", [360, 390, 430])
def test_every_message_can_be_checked_by_touch(site, device, width):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, device, width)
    requests = []
    page.on("request", lambda request: requests.append(request.url))
    group = page.get_by_role("group", name="Example message")
    layers = page.locator("#layers")
    assert layers.locator("li .wave").count() == layers.locator("li h3").count() == 7
    for kind in ("Text", "Email"):
        button = group.get_by_role("button", name=kind)
        button.tap()
        assert group.get_by_role("button", pressed=True).inner_text() == kind
        slip = layers.locator(".slip").inner_text()
        assert "TD Bank" in slip
        assert ("alerts@td-help.example" in slip) == (kind == "Email")
        assert ("+1 (555)" in slip) == (kind == "Text")
        assert ("SPF" in layers.inner_text()) == (kind == "Email")
        assert ("short code" in layers.inner_text()) == (kind == "Text")
        assert layers.locator(".end .answer").inner_text() == "Likely scam"
        assert page.evaluate(PROBLEMS) == []
    assert requests == [] and page.problems == []
    page.context.close()


def test_keyboard_and_reduced_motion(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, reduced_motion="reduce")
    page.locator(".pick button").first.focus()
    page.keyboard.press("Tab")
    page.keyboard.press("Enter")
    assert page.locator(".pick button:focus").inner_text() == "Text"
    assert page.locator("#layers").get_attribute("data-kind") == "text"
    assert page.locator("#layers .wait").count() == 0
    page.context.close()


def test_the_line_reaches_the_fish_once(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base)
    assert page.locator(".end.wait").count() == 1
    page.locator(".end").scroll_into_view_if_needed()
    until(page, "document.querySelectorAll('#layers .wait').length === 0")
    assert page.locator(".end .fish").is_visible()
    assert page.locator("#floatCta").get_attribute("aria-hidden") == "true"
    page.evaluate("scrollTo({top: 0, behavior: 'instant'})")
    page.wait_for_timeout(300)
    assert page.locator("#layers .wait").count() == 0
    page.context.close()


@pytest.mark.parametrize("width, scale", [(320, 1), (320, 2), (360, 1.4), (700, 1), (759, 1), (760, 1), (820, 1)])
def test_nothing_is_cut_off_at_odd_sizes(site, width, scale):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, width=width, reduced_motion="reduce")
    page.evaluate("""scale => { const all = [...document.querySelectorAll('#layers *')];
        const sizes = all.map(el => parseFloat(getComputedStyle(el).fontSize) * scale);
        if (scale > 1) all.forEach((el, i) => { el.style.fontSize = sizes[i] + 'px'; }); }""", scale)
    for button in page.locator(".pick button").all():
        button.tap()
        assert page.evaluate(PROBLEMS) == []
    page.context.close()


def test_the_floating_button_stays_off_the_example(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, reduced_motion="reduce")
    pill = page.locator("#floatCta")
    page.locator("#layers").evaluate("el => el.scrollIntoView({block: 'center', behavior: 'instant'})")
    page.wait_for_timeout(300)
    assert pill.get_attribute("aria-hidden") == "true"
    page.locator("#answers").evaluate("el => el.scrollIntoView({block: 'start', behavior: 'instant'})")
    page.wait_for_timeout(300)
    assert pill.get_attribute("aria-hidden") == "false"
    page.context.close()


def test_the_page_does_not_jump_while_loading(site):  # noqa: F811
    browser, base = site
    page = _phone(browser, base)
    page.locator("#layers").scroll_into_view_if_needed()
    moved = page.evaluate("""() => new Promise(done => {
      let sum = 0;
      new PerformanceObserver(list => { for (const e of list.getEntries()) sum += e.value; })
        .observe({type: 'layout-shift', buffered: true});
      setTimeout(() => done(sum), 300);
    })""")
    assert moved < 0.1
    page.context.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_buttons_stay_readable_after_a_tap(site, theme):  # noqa: F811
    browser, base = site
    page = _phone(browser, base, reduced_motion="reduce")
    page.evaluate("theme => { document.documentElement.dataset.theme = theme; }", theme)
    contrast = r"""el => {
      const light = c => { const [r, g, b] = c.match(/[\d.]+/g).map(v => v / 255).map(v => v <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4);
        return .2126 * r + .7152 * g + .0722 * b; };
      const s = getComputedStyle(el), a = light(s.color);
      const b = light(s.backgroundColor.startsWith("rgba") ? getComputedStyle(document.body).backgroundColor : s.backgroundColor);
      return (Math.max(a, b) + .05) / (Math.min(a, b) + .05); }"""
    for button in page.locator(".pick button").all():
        button.tap()
        page.wait_for_timeout(200)
        for choice in page.locator(".pick button").all():
            assert choice.evaluate(contrast) > 4.5
    page.context.close()

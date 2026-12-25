"""The page behind a scam link, on the result page: what is circled, what is
said about it, and the replay in which the cat's paw taps the link."""

import base64
import copy
import io
import json

import pytest
from PIL import Image, ImageDraw

from test_scan_page_browser import TEXT, result, scan_page, site  # noqa: F401  (three of them are fixtures)

HOST = "gov.uk-refund.example"
LONG = "Your refund is ready. " * 20 + "It ends tonight. Claim it here: https://" + HOST + "/claim or call us."
BOXES = {"card": (30, 520, 330, 44), "cvv": (30, 620, 120, 44)}


def _picture(width, height):
    page = Image.new("RGB", (width, height), "#FFFFFF")
    pen = ImageDraw.Draw(page)
    pen.rectangle((0, 0, width, 50), fill="#0B0C0C")
    for left, top, wide, high in BOXES.values():
        pen.rectangle((left, top, left + wide, top + high), outline="#0B0C0C", width=2)
    out = io.BytesIO()
    page.save(out, "JPEG", quality=80)
    return base64.b64encode(out.getvalue()).decode()


def _trick(width=390, height=900):
    marks = [{"on": "address", "text": "This isn’t the UK government’s address. The real one ends in gov.uk.", "strong": "gov.uk"},
             {"on": "card", "text": "This box asks for your card number. Whoever made this page gets it.", "strong": "card number"},
             {"on": "cvv", "text": "This box asks for the code on the back of your card."}]
    for mark in marks[1:]:
        left, top, wide, high = BOXES[mark["on"]]
        mark["box"] = [left / width, top / height, wide / width, high / height]
    return {"address": HOST, "site": "uk-refund.example", "marks": marks, "share": True}


def _link(**more):
    return {"url": f"https://{HOST}/claim", "landed_on": HOST, "domain": HOST, "title": "Pay", "threat_level": "malicious",
            "threat_signals": ["Asks for card details"], "observations": [], "error": "", "note": "",
            "personal": False, "unread": False, **more}


@pytest.fixture
def scam(result):  # noqa: F811
    """A finished check of a scam text: one harmless link, and one that was opened and is part of the scam."""
    c = copy.deepcopy(result)
    c["outcome"] = {"key": "likely_scam", "label": "Likely scam", "advice": "Don't click or reply.", "tone": "bad"}
    c["verdict_label"] = "Likely scam"
    c["body_preview"] = LONG
    c["urls"] = [{**c["urls"][0], "url": f"https://{HOST}/claim", "defanged": f"hxxps://{HOST.replace('.example', '[.]example')}/claim", "domain": HOST}]
    c["sandbox"] = [_link(url="https://parcel.example/", landed_on="parcel.example", threat_level="none", trick=None), _link(trick=_trick())]
    c["sandbox_screenshots"] = [{"url": f"https://{HOST}/claim", "landed_on": HOST, "screenshot": _picture(390, 900)}]
    return c


@pytest.fixture
def show(scan_page):  # noqa: F811
    def go(case, text=TEXT, calm=True, width=393, height=760, clock=False, **options):
        page = scan_page("refuse", answers=[{"json": case}], viewport={"width": width, "height": height},
                         reduced_motion="reduce" if calm else "no-preference", **options)
        if clock:       # from now on time only passes when the test says so
            page.clock.install()
            page.clock.pause_at(page.evaluate("Date.now()") + 1000)
        page.broken = []
        page.on("pageerror", lambda error: page.broken.append(str(error)))
        page.fill("#rawInput", text)
        page.click("#analyze")
        page.locator("#results").wait_for()
        return page
    return go


PLACES = """() => {
  const box = e => { const r = e.getBoundingClientRect(); return [r.left, r.top, r.width, r.height]; };
  return {picture: box(document.querySelector('.tk-pic img')), stage: box(document.querySelector('.tk-stage')),
          rings: [...document.querySelectorAll('.tk-ring')].map(box), list: box(document.querySelector('.tk-list')),
          wide: document.documentElement.scrollWidth - innerWidth};
}"""


@pytest.mark.parametrize("width, height", [(320, 480), (360, 640), (393, 760), (430, 932), (768, 1024), (1280, 800)])
def test_the_circles_lie_on_what_they_talk_about(show, scam, width, height):
    page = show(scam, width=width, height=height)
    page.locator("#trickPanel").scroll_into_view_if_needed()
    at = page.evaluate(PLACES)
    left, top, wide, high = at["picture"]
    for ring, (x, y, w, h) in zip(at["rings"][1:], BOXES.values(), strict=True):
        scale = wide / 390
        want = [left + x * scale - 1, top + y * scale - 1, w * scale + 2, h * scale + 2]     # on its edge, off its label
        assert ring == pytest.approx(want, abs=1.5)
    stage = at["stage"]
    for ring in at["rings"]:      # every circle can be seen
        assert ring[0] >= stage[0] - 1 and ring[0] + ring[2] <= stage[0] + stage[2] + 1
        assert ring[1] >= stage[1] - 1 and ring[1] + ring[3] <= stage[1] + stage[3] + 1
    assert at["wide"] <= 0 and wide <= 392
    assert (at["list"][0] > stage[0] + stage[2]) == (width == 1280)
    assert not page.broken


def test_it_stands_right_under_the_verdict_and_says_what_is_wrong(show, scam):
    page = show(scam)
    panel = page.locator("#trickPanel")
    said = panel.inner_text()
    assert "What’s behind the link" in said and "We opened it for you, so you don’t have to." in said
    assert [item.inner_text().split("\n")[-1] for item in panel.locator("li").all()] == [m["text"] for m in _trick()["marks"]]
    assert panel.locator("li b").all_inner_texts() == ["gov.uk", "card number"]
    assert panel.locator(".tk-address").inner_text() == HOST and panel.locator(".tk-address b").inner_text() == "uk-refund.example"
    assert panel.locator(".tk-pic img").get_attribute("alt") == "The page behind the link"     # its address stands right above it
    order = page.evaluate("['scanCoverage', 'trickPanel', 'checkPanel', 'planPanel'].map(id => document.getElementById(id).getBoundingClientRect().top)")
    assert order == sorted(order)


@pytest.mark.parametrize("change", ["careful", "no trick", "no picture", "broken picture"])
def test_nothing_is_circled_without_a_clear_scam_page(show, scam, change):
    if change == "careful":
        scam["outcome"]["key"] = "cant_confirm"
    if change == "no trick":
        scam["sandbox"][1]["trick"] = None
    if change == "no picture":
        scam["sandbox_screenshots"] = []
    if change == "broken picture":
        scam["sandbox_screenshots"][0]["screenshot"] = "/9j/AAAA"
    page = show(scam)
    page.locator("#trickPanel").wait_for(state="hidden")
    assert page.locator(".tk-stage").count() == 0
    assert page.locator("#sandboxShots .shot").count() == 2 and not page.broken


@pytest.mark.parametrize("seen, said", [
    ("Opened 1 link in a separate browser. Nothing bad seen.", "Opened 1 link in a separate browser. See the fake page above."),
    ("Opened 2 of 3 links in a separate browser. Nothing bad seen. Small sign, not enough to warn about: a copied logo.",
     "Opened 2 of 3 links in a separate browser. See the fake page above. Also: a copied logo.")])
def test_the_checks_do_not_say_the_opposite(show, scam, seen, said):
    """The page can be spotless and still be the fake one."""
    scam["checks"] = [{"name": "Links", "status": "done", "detail": "Nothing bad seen."},
                      {"name": "Opening the links", "status": "done", "detail": seen}]
    row = show(scam).locator("#checkPanel li", has_text="Opening the links")
    assert row.locator("span").inner_text() == said
    assert row.get_attribute("class") == "hit" and row.locator("i").get_attribute("aria-label") == "Warning sign"
    for picture in ("", "/9j/AAAA"):      # nothing above: the words stay as they were
        scam["sandbox_screenshots"][0]["screenshot"] = picture
        page = show(scam)
        page.locator("#trickPanel").wait_for(state="hidden")
        assert page.locator("#checkPanel li.done span").all_inner_texts() == ["Nothing bad seen.", seen]


def test_the_next_message_starts_without_the_last_ones_picture(show, scam, result):  # noqa: F811
    page = show(scam)
    assert page.locator("#trickPanel").is_visible()
    page.route("**/api/scan", lambda route: route.fulfill(json=result))
    page.click("#newCase")
    page.fill("#rawInput", "Lunch at noon?")
    page.click("#analyze")
    page.locator("#results").wait_for()
    assert not page.locator("#trickPanel").is_visible() and page.locator(".tk-stage").count() == 0


def test_a_live_check_shows_it_too(show, scam, scan_page):  # noqa: F811
    """Over the live connection the pictures come first and the circles with the final answer."""
    page = scan_page("line", viewport={"width": 393, "height": 760}, reduced_motion="reduce")
    page.evaluate("""([links, done]) => {
      window.WebSocket = class {
        constructor() { Promise.resolve().then(() => this.onopen()); }
        send() { for (const m of [...links.map(data => ({type: "sandbox_url_result", data})), {type: "scan_complete", data: done}])
          Promise.resolve().then(() => this.onmessage({data: JSON.stringify(m)})); }
        close() {} }; }""", [
        [_link(url="hxxps://parcel[.]example/", landed_on="parcel.example", threat_level="none", screenshot=None),
         _link(url=scam["urls"][0]["defanged"], screenshot=scam["sandbox_screenshots"][0]["screenshot"])],
        {k: v for k, v in scam.items() if k != "sandbox_screenshots"}])
    page.fill("#rawInput", TEXT)
    page.click("#analyze")
    page.locator("#trickPanel li").first.wait_for()
    assert page.locator(".tk-ring").count() == 3


def test_it_never_goes_into_an_export_or_a_later_request(show, scam):
    page = show(scam)
    kept = page.evaluate("JSON.stringify(currentCase)")
    assert '"trick"' not in kept and "Whoever made this page" not in kept
    assert json.loads(kept)["sandbox"][1]["landed_on"] == HOST


def _until(page, there, most=40):
    """Turns the page's clock on until something is there, so nobody waits for a replay in real time."""
    for _ in range(most * 5):
        if page.locator(there).count():
            return
        page.clock.run_for(200)
    raise AssertionError(f"{most} seconds went by without {there}")


def test_the_replay_starts_once_it_is_seen_and_ends_as_it_began(show, scam):
    page = show(scam, calm=False, clock=True)
    page.wait_for_timeout(300)
    assert page.locator(".tk-stage.playing").count() == 0       # still below the first screen
    page.locator(".tk-stage").evaluate("e => e.scrollIntoView({block: 'center'})")
    page.locator(".tk-stage.playing").wait_for()
    start = page.locator(".tk-start")
    said = start.inner_text().replace("\n", " ")                 # the end of a long message, from the start of a sentence
    assert said.startswith("…Your refund is ready. ") and said.endswith(". It ends tonight. Claim it here: " + HOST + "/claim")
    assert len(said) < 200
    for hidden in (".tk-start", ".tk-paw"):
        assert page.locator(hidden).get_attribute("aria-hidden") == "true"
    _until(page, ".tk-typed")
    _until(page, ".tk-stage:not(.playing)", most=25)
    assert page.locator(".tk-start, .tk-paw, .tk-typed").count() == 0
    assert page.locator(".tk-ring").count() == 3 and page.locator(".tk-list .now").count() == 0
    page.clock.run_for(5000)
    assert page.locator(".tk-stage.playing").count() == 0       # only once by itself
    page.get_by_role("button", name="Play it again").click()
    page.locator(".tk-stage.playing").wait_for()
    page.get_by_role("button", name="Stop").click()
    page.locator(".tk-stage:not(.playing)").wait_for()
    assert page.locator(".tk-start, .tk-paw").count() == 0 and page.locator(".tk-ring").count() == 3
    page.get_by_role("button", name="Play it again").click()
    page.locator(".tk-stage.playing").wait_for()
    page.evaluate("scrollTo(0, document.documentElement.scrollHeight)")      # gone from the screen: it ends
    page.locator(".tk-stage:not(.playing)").wait_for()
    assert not page.broken


@pytest.mark.parametrize("width, height", [(360, 640), (390, 760), (430, 932), (1280, 800)])
def test_the_sentence_it_is_about_is_on_the_screen(show, scam, width, height):
    """With the picture at the top of the screen, as somebody reading along has it."""
    page = show(scam, calm=False, width=width, height=height, clock=True)
    page.locator(".tk-stage").evaluate("e => scrollBy({top: e.getBoundingClientRect().top - 60, behavior: 'instant'})")
    page.locator(".tk-stage.playing").wait_for()
    for number in "123":
        _until(page, f".tk-list .now .tk-no:text-is('{number}')", most=15)
        top, bottom = page.locator(".tk-list .now").evaluate("e => { const r = e.getBoundingClientRect(); return [r.top, r.bottom]; }")
        assert top > 0 and bottom <= height, number
    _until(page, ".tk-stage:not(.playing)", most=15)
    order = page.evaluate("[...document.querySelectorAll('.tk-list li')].map(e => e.getBoundingClientRect().top)")
    assert order == sorted(order) and not page.broken


def test_less_motion_means_no_replay(show, scam):
    page = show(scam)
    page.locator(".tk-stage").evaluate("e => e.scrollIntoView({block: 'center'})")
    page.wait_for_timeout(500)
    assert page.locator(".tk-stage.playing, .tk-start").count() == 0
    assert not page.get_by_role("button", name="Play it again").is_visible()


SHORT = "https://bit.ly/3abcd"


@pytest.mark.parametrize("kind, preview, link, before, shown", [
    ("sms", f"Pay now: {HOST}/claim", "", "Pay now:", HOST + "/claim"),
    ("sms", f"https://{HOST}/claim is your link", "", "", HOST + "/claim"),
    ("sms", "The link was cut off", "", "", HOST),
    ("sms", f"<img src=x onerror=alert(1)> tap https://{HOST}/claim", "", "<img src=x onerror=alert(1)> tap", HOST + "/claim"),
    # What was tapped is the link in the message, not where it ended.
    ("sms", f"Pay now: {SHORT} or lose it", SHORT, "Pay now:", "bit.ly/3abcd"),
    ("sms", f"Pay now: {SHORT}{'x' * 60}", SHORT + "x" * 60, "Pay now:", "bit.ly/…"),
    ("email", f"Pay here https://{HOST}/claim", "", "Your card was refused", "The link in this email"),
])
def test_the_replay_shows_the_messages_own_words(show, scam, kind, preview, link, before, shown):
    scam.update(kind=kind, body_preview=preview, headers={**scam["headers"], "subject": "Your card was refused"})
    if link:
        scam["urls"] = [{**scam["urls"][0], "url": link, "defanged": link.replace("bit.ly", "bit[.]ly"), "domain": "bit.ly"}]
        scam["sandbox"][1]["url"] = scam["sandbox_screenshots"][0]["url"] = link
    page = show(scam, calm=False)
    page.locator(".tk-stage").evaluate("e => e.scrollIntoView({block: 'center'})")
    said = page.locator(".tk-start p")
    said.wait_for()
    assert said.evaluate("e => [e.firstChild.nodeType === 3 ? e.firstChild.data : '', e.querySelector('b').textContent, e.children.length]") == [before, shown, 1]


def test_a_computers_page_is_shown_around_its_box(show, scam):
    wide = {"card": (700, 500, 380, 48)}
    page_picture = Image.new("RGB", (1280, 800), "#FFFFFF")
    ImageDraw.Draw(page_picture).rectangle((700, 500, 1080, 548), outline="#000000", width=2)
    out = io.BytesIO()
    page_picture.save(out, "JPEG")
    x, y, w, h = wide["card"]
    trick = {**_trick(), "marks": [{"on": "card", "text": "This box asks for your card number.", "box": [x / 1280, y / 800, w / 1280, h / 800]}]}
    scam["sandbox"][1]["trick"] = trick
    scam["sandbox_screenshots"][0]["screenshot"] = base64.b64encode(out.getvalue()).decode()
    for width in (360, 1280):
        page = show(scam, width=width)
        page.locator("#trickPanel").scroll_into_view_if_needed()
        at = page.evaluate(PLACES)
        [ring], stage = at["rings"], at["stage"]
        assert ring[0] >= stage[0] - 1 and ring[0] + ring[2] <= stage[0] + stage[2] + 1
        assert ring[1] >= stage[1] and ring[1] + ring[3] <= stage[1] + stage[3]
        assert ring[2] >= 150 and at["wide"] <= 0


@pytest.mark.parametrize("width", [393, 1280])
def test_boxes_in_two_columns_of_a_computers_page_are_both_in_sight(show, scam, width):
    """The page is as long as it is wide, and still a computer's."""
    wide = Image.new("RGB", (1366, 1400), "#FFFFFF")
    out = io.BytesIO()
    wide.save(out, "JPEG")
    boxes = {"card": (60, 300, 380, 48), "password": (930, 700, 380, 48)}
    scam["sandbox"][1]["trick"] = {**_trick(), "marks": [
        {"on": on, "text": "This box asks for something.", "box": [x / 1366, y / 1400, w / 1366, h / 1400]} for on, (x, y, w, h) in boxes.items()]}
    scam["sandbox_screenshots"][0]["screenshot"] = base64.b64encode(out.getvalue()).decode()
    page = show(scam, width=width)
    page.locator("#trickPanel").scroll_into_view_if_needed()
    at = page.evaluate(PLACES)
    stage = at["stage"]
    assert len(at["rings"]) == 2 and at["wide"] <= 0
    for ring in at["rings"]:
        assert ring[0] >= stage[0] - 1 and ring[0] + ring[2] <= stage[0] + stage[2] + 1
        assert ring[1] >= stage[1] and ring[1] + ring[3] <= stage[1] + stage[3]

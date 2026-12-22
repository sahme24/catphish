"""A link that stops at a sign-in page or doesn't open gets one calm sentence:
never the browser's error, never the page's own message."""

import asyncio

import pytest

from growth import growth
from threadline import agent, link_notes, sandbox


def page(**fields):
    result = sandbox._blank_result()
    result.update({"url": "https://short.example/x", "final_url": "https://short.example/x",
                   "landed_on": "short.example"})
    result.update(fields)
    return result


@pytest.mark.parametrize("final_url, title", [
    ("https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=1",
     "Sign in to your account"),
    # Microsoft's own "use your work or school account" message is never shown.
    ("https://login.microsoftonline.com/abc/saml2",
     "You can't sign in here with a personal account. Use your work or school account instead."),
    ("https://login.live.com/login.srf", ""),
    ("https://accounts.google.com/v3/signin/identifier?continue=x", "Sign in - Google Accounts"),
    ("https://acme.okta.com/app/x/sso/saml", "Acme - Sign In"),
])
def test_known_sign_in_pages_get_the_sign_in_note(final_url, title):
    result = page(final_url=final_url, title=title, unread=True)
    assert link_notes.note(result) == link_notes.SIGN_IN


def test_a_shared_file_that_needs_a_work_account_says_sign_in():
    # A OneDrive or SharePoint link sends a visitor to the Microsoft sign-in.
    result = page(url="https://contoso.sharepoint.com/:b:/s/x",
                  final_url="https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/authorize",
                  title="Sign in to your account")
    assert link_notes.note(result) == link_notes.SIGN_IN


def test_a_plain_login_page_on_a_site_says_sign_in():
    result = page(final_url="https://portal.example.org/users/sign_in", title="Portal",
                  has_password_field=True, credential_fields=["password"])
    assert link_notes.note(result) == link_notes.SIGN_IN
    assert link_notes.note(page(status=401)) == link_notes.SIGN_IN


def test_a_password_field_alone_is_not_called_a_sign_in_wall():
    result = page(final_url="https://shop.example/checkout", title="Checkout",
                  has_password_field=True)
    assert link_notes.note(result) == ""


@pytest.mark.parametrize("error, expected", [
    ("timeout", link_notes.TIMEOUT),
    ("net::ERR_TIMED_OUT at https://short.example/x", link_notes.TIMEOUT),
    ("net::ERR_NAME_NOT_RESOLVED at https://short.example/x", link_notes.NO_SITE),
    ("net::ERR_CONNECTION_REFUSED at https://short.example/x", link_notes.UNREACHABLE),
    # What the isolated browser sends back.
    ("navigation failed: name not resolved", link_notes.NO_SITE),
    ("navigation failed: timed out", link_notes.TIMEOUT),
    ("navigation failed: connection failed", link_notes.UNREACHABLE),
    # Our own failures don't blame the website.
    ("navigation failed", link_notes.NOT_OPENED),
    ("RuntimeError", link_notes.NOT_OPENED),
    ("blocked: the link leads to a private network address", link_notes.PRIVATE),
    ("blocked: the link's address could not be checked before using the proxy",
     link_notes.UNCHECKED),
])
def test_failures_are_worded_plainly(error, expected):
    words = link_notes.note(page(error=error))
    assert words == expected
    assert "net::" not in words and "ERR_" not in words and "Error" not in words


@pytest.mark.parametrize("status, expected", [
    (404, link_notes.NOT_FOUND), (410, link_notes.NOT_FOUND),
    (403, link_notes.REFUSED), (502, link_notes.SITE_TROUBLE), (200, ""),
])
def test_page_status_is_worded_plainly(status, expected):
    assert link_notes.note(page(status=status, title="404 Not Found")) == expected


def test_no_note_where_the_page_already_says_enough():
    assert link_notes.note(page(error="skipped")) == ""
    assert link_notes.note(page(error="unavailable")) == ""
    assert link_notes.note(page(title="Welcome")) == ""
    # A page with warning signs keeps its warning, even on a sign-in address.
    flagged = page(final_url="https://evil.example/login", has_password_field=True,
                   threat_level="malicious", status=404)
    assert link_notes.note(flagged) == ""
    assert link_notes.note(page(threat_level="unverified", status=403)) == ""
    assert link_notes.note(None) == ""


def test_every_note_is_calm_and_never_blames_catphish():
    for words in (link_notes.SIGN_IN, link_notes.TIMEOUT, link_notes.NOT_FOUND,
                  link_notes.NO_SITE, link_notes.REFUSED, link_notes.SITE_TROUBLE,
                  link_notes.UNREACHABLE, link_notes.NOT_OPENED, link_notes.PRIVATE,
                  link_notes.UNCHECKED):
        assert words.endswith(".") and "error" not in words.lower()
        assert "CatPhish" not in words and "\u2014" not in words


def test_detonate_bounded_always_writes_its_own_note(monkeypatch):
    # Whatever a visit returns, the note comes from our own wording.
    async def fake(url, **kwargs):
        result = page(url=url, final_url="https://login.microsoftonline.com/x",
                      title="We can't open this. Use your work or school account.")
        result["note"] = "anything the worker sent"
        return result

    monkeypatch.setattr(sandbox, "detonate", fake)
    result = asyncio.run(sandbox.detonate_bounded("https://short.example/x", timeout_ms=1000))
    assert result["note"] == link_notes.SIGN_IN


def test_detonate_bounded_names_a_visit_that_ran_out_of_time(monkeypatch):
    async def slow(url, **kwargs):
        await asyncio.sleep(5)

    monkeypatch.setattr(sandbox, "detonate", slow)
    monkeypatch.setattr(sandbox, "_LINK_GRACE_S", 0)
    result = asyncio.run(sandbox.detonate_bounded("https://short.example/x", timeout_ms=10))
    assert result["error"] == "timeout" and result["note"] == link_notes.TIMEOUT


def test_investigation_steps_use_plain_words():
    async def wall(url):
        return page(url=url, final_url="https://login.microsoftonline.com/x",
                    landed_on="microsoftonline.com",
                    title="You can't open this. Sign in with your work or school account.")

    async def broken(url):
        return page(url=url, error="net::ERR_CONNECTION_RESET at https://click.mailer.example/abc")

    for open_page, expected, failed in ((wall, link_notes.SIGN_IN, False),
                                        (broken, link_notes.UNREACHABLE, True)):
        _, step, _ = asyncio.run(agent.run_tool(
            "open_in_sandbox", {"url": "https://click.mailer.example/abc"},
            ["mailer.example"], open_page))
        assert step["outcome"] == expected and step["failed"] is failed
        assert "work or school" not in step["outcome"] and "ERR_" not in step["outcome"]


def test_pictures_that_only_repeat_the_page_message_are_dropped():
    wall = page(final_url="https://login.microsoftonline.com/x", title="Sign in to your account")
    assert link_notes.hide_picture(wall)
    assert link_notes.hide_picture(page(status=404))
    assert link_notes.hide_picture(page(status=503))
    # An ordinary site's login page keeps its picture: it helps spot a copy.
    own_login = page(final_url="https://portal.example.org/login", has_password_field=True)
    assert link_notes.note(own_login) == link_notes.SIGN_IN and not link_notes.hide_picture(own_login)
    assert not link_notes.hide_picture(page(title="Welcome"))
    assert not link_notes.hide_picture(page(final_url="https://login.microsoftonline.com/x",
                                            threat_level="suspicious"))


def test_detonate_bounded_drops_the_picture_of_a_provider_sign_in(monkeypatch):
    async def fake(url, **kwargs):
        return page(url=url, final_url="https://accounts.google.com/v3/signin", screenshot="/9j/AAAA")

    monkeypatch.setattr(sandbox, "detonate", fake)
    result = asyncio.run(sandbox.detonate_bounded("https://short.example/x", timeout_ms=1000))
    assert result["note"] == link_notes.SIGN_IN and result["screenshot"] is None


@pytest.mark.parametrize("status", [403, 404, 503])
@pytest.mark.parametrize("form", [{"has_password_field": True},
                                  {"credential_fields": ["card", "cvv"]},
                                  {"form_targets": ["collect.example"]}])
def test_a_page_with_a_form_keeps_its_picture_and_title(status, form):
    result = page(status=status, title="Verify your account", **form)
    assert link_notes.note(result) == ""
    assert not link_notes.hide_picture(result)


def test_error_kind_names_only_fixed_categories():
    assert link_notes.error_kind("net::ERR_NAME_NOT_RESOLVED at https://x.example/?q=secret") == "name not resolved"
    assert link_notes.error_kind("net::ERR_TIMED_OUT") == "timed out"
    assert link_notes.error_kind("net::ERR_CONNECTION_RESET") == "connection failed"
    assert link_notes.error_kind("proxy said: user:pass@host") == ""
    assert link_notes.error_kind("page said (https://x.example/timeout timed out") == "timed out"
    assert link_notes.error_kind("page said (https://x.example/timeout") == ""


def test_time_grows_with_the_length_of_a_browser_error():
    assert growth(link_notes.error_kind, "a" * 4_000, "a" * 32_000) < 3


def test_the_isolated_browser_still_says_a_website_was_not_found(monkeypatch):
    if not sandbox._PLAYWRIGHT_AVAILABLE:
        pytest.skip("playwright isn't installed here")
    monkeypatch.setattr(sandbox, "_WORKER", True)
    monkeypatch.setattr(sandbox, "host_problem", lambda host: "")
    monkeypatch.setattr(sandbox, "public_address", lambda host: True)

    async def run():
        async with sandbox.async_playwright() as playwright:
            try:
                browser = await playwright.chromium.launch()
            except sandbox.PlaywrightError:
                return None
            try:
                return await sandbox.detonate_bounded("http://no-such-site.invalid/", 8000,
                                                      browser=browser, consented=True)
            finally:
                await browser.close()

    result = asyncio.run(run())
    if result is None:
        pytest.skip("Chromium isn't installed here")
    assert result["error"] == "navigation failed: name not resolved"
    assert result["note"] == link_notes.NO_SITE


@pytest.mark.parametrize("status", [403, 404, 503])
@pytest.mark.parametrize("fields", [{"input_count": 1},            # an email-only form
                                    {"input_count": 4},            # phone and address
                                    {"iframe_count": 1}])          # a form inside a frame
def test_a_page_with_any_fields_or_frames_keeps_its_picture_and_title(status, fields):
    result = page(status=status, title="Confirm your delivery", **fields)
    assert link_notes.note(result) == ""
    assert not link_notes.hide_picture(result)


def test_reading_a_page_counts_every_visible_field():
    if not sandbox._PLAYWRIGHT_AVAILABLE:
        pytest.skip("playwright isn't installed here")
    html = ("<form><input type=email name=e><input type=tel><textarea></textarea>"
            "<select><option>ON</option></select><input type=hidden name=t>"
            "<input type=submit><input style='display:none'></form><iframe></iframe>")

    async def run():
        async with sandbox.async_playwright() as playwright:
            try:
                browser = await playwright.chromium.launch()
            except sandbox.PlaywrightError:
                return None
            try:
                tab = await browser.new_page()
                await tab.set_content(html)
                return await sandbox._observe_page(tab)
            finally:
                await browser.close()

    seen = asyncio.run(run())
    if seen is None:
        pytest.skip("Chromium isn't installed here")
    assert seen["input_count"] == 4 and seen["iframe_count"] == 1


@pytest.mark.parametrize("error, expected", [
    ("net::ERR_NAME_NOT_RESOLVED at https://shop.example/session-timeout", link_notes.NO_SITE),
    ("net::ERR_CONNECTION_REFUSED at https://name-not-resolved.example/", link_notes.UNREACHABLE),
    ("Navigation to https://x.example/timeout was interrupted", link_notes.NOT_OPENED),
])
def test_the_link_address_never_decides_the_wording(error, expected):
    assert link_notes.note(page(error=error)) == expected


@pytest.mark.parametrize("fields", [{"input_count": 1, "search_field_count": 1},
                                    {"input_count": 2, "search_field_count": 2},
                                    {"iframe_count": 2, "sized_iframe_count": 0},
                                    {"input_count": 1, "search_field_count": 1,
                                     "iframe_count": 1, "sized_iframe_count": 0}])
def test_a_page_that_isnt_there_keeps_its_note_with_a_search_box_or_hidden_frame(fields):
    result = page(status=404, title="Page not found", **fields)
    assert link_notes.note(result) == link_notes.NOT_FOUND
    assert link_notes.hide_picture(result)


@pytest.mark.parametrize("fields", [{"input_count": 2, "search_field_count": 1},
                                    {"input_count": 3, "search_field_count": 3},
                                    {"iframe_count": 1, "sized_iframe_count": 1},
                                    {"iframe_count": 1},                       # not read that far
                                    {"iframe_count": 1, "sized_iframe_count": None}])
def test_other_fields_or_a_frame_with_room_still_keep_the_picture(fields):
    result = page(status=404, title="Page not found", **fields)
    assert link_notes.note(result) == ""
    assert not link_notes.hide_picture(result)


def _observe(html):
    async def run():
        if not sandbox._PLAYWRIGHT_AVAILABLE:
            return None
        async with sandbox.async_playwright() as playwright:
            try:
                browser = await playwright.chromium.launch()
            except sandbox.PlaywrightError:
                return None
            try:
                tab = await browser.new_page()
                await tab.set_content(html)
                return await sandbox._observe_page(tab)
            finally:
                await browser.close()

    seen = asyncio.run(run())
    if seen is None:
        pytest.skip("Chromium isn't installed here")
    return seen


def test_reading_a_page_tells_search_boxes_and_empty_frames_apart():
    seen = _observe("<h1>Page not found</h1><form role=search><input name=q></form>"
                    "<input type=search name=s>"
                    "<iframe width=0 height=0 style='display:none'></iframe>"
                    "<iframe style='width:0;height:0;border:0'></iframe>")
    assert seen["input_count"] == 2 and seen["search_field_count"] == 2
    assert seen["iframe_count"] == 2 and seen["sized_iframe_count"] == 0
    assert link_notes.note(page(status=404, **seen)) == link_notes.NOT_FOUND


def test_only_search_boxes_count_as_search_boxes():
    seen = _observe("<form role=search><input type=email name=e><input type=tel name=p>"
                    "<select><option>ON</option></select></form>")
    assert seen["input_count"] == 3 and seen["search_field_count"] == 0
    assert link_notes.note(page(status=404, **seen)) == ""


def test_a_search_area_full_of_fields_still_keeps_the_picture():
    seen = _observe("<body role=search><input name=a><input name=b><input name=c></body>")
    assert seen["input_count"] == 3 and seen["search_field_count"] == 1
    assert link_notes.note(page(status=404, **seen)) == ""


def test_two_text_boxes_in_a_search_area_keep_the_picture():
    seen = _observe("<form role=search><input name=full_name><input name=phone_number></form>")
    assert seen["input_count"] == 2 and seen["search_field_count"] == 1
    assert link_notes.note(page(status=404, **seen)) == ""


def test_a_frame_sized_by_its_style_counts():
    seen = _observe("<iframe width=0 height=0 style='width:100vw;height:100vh'></iframe>"
                    "<iframe width=0 style='width:300px'></iframe>")
    assert seen["iframe_count"] == 2 and seen["sized_iframe_count"] == 2
    assert link_notes.note(page(status=404, **seen)) == ""


def test_a_type_with_spaces_is_not_a_search_box():
    seen = _observe("<input type=' search ' name=q>")
    assert seen["input_count"] == 1 and seen["search_field_count"] == 0


def test_reading_a_page_counts_frames_with_room_and_other_fields():
    seen = _observe("<input type=search><input type=email><iframe></iframe>"
                    "<iframe style='display:none'></iframe>")
    assert seen["input_count"] == 2 and seen["search_field_count"] == 1
    assert seen["iframe_count"] == 2 and seen["sized_iframe_count"] == 2
    assert link_notes.note(page(status=404, **seen)) == ""


def test_reading_a_page_counts_old_style_frames():
    seen = _observe("<frameset cols='50%,50%'><frame src='about:blank'><frame src='about:blank'></frameset>")
    assert seen["iframe_count"] == 2 and seen["sized_iframe_count"] == 2
    assert link_notes.note(page(status=404, **seen)) == ""


def test_a_search_box_by_type_counts_outside_a_search_area():
    seen = _observe("<input type=search name=q>")
    assert seen["input_count"] == 1 and seen["search_field_count"] == 1
    assert link_notes.note(page(status=404, **seen)) == link_notes.NOT_FOUND


def test_a_text_box_in_a_search_element_is_a_search_box():
    seen = _observe("<search><input name=q></search>")
    assert seen["input_count"] == 1 and seen["search_field_count"] == 1
    assert link_notes.note(page(status=404, **seen)) == link_notes.NOT_FOUND

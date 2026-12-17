"""Outlook wraps links in a Microsoft address. We judge where they really go."""

from urllib.parse import quote

import pytest

from threadline.privacy import model_text
from threadline.scanner import scan
from threadline.sms import scan_sms
from threadline.urlscan import defang_text, extract_urls, unwrap_safe_link

REAL = "https://paypa1-login.example/verify?a=1&b=2"


def wrapped(url=REAL, host="nam01.safelinks.protection.outlook.com", scheme="https", more=""):
    return (f"{scheme}://{host}/?url={quote(url, safe='')}{more}"
            "&data=05%7C02%7Cjo%40home.example%7Cabc123&sdata=Zm9v%3D&reserved=0")


@pytest.mark.parametrize("url", [
    wrapped(),
    wrapped(host="eur02.safelinks.protection.outlook.com"),
    wrapped(host="NAM01.SafeLinks.Protection.Outlook.com"),
    wrapped(scheme="http"),
    wrapped(wrapped()),                                  # forwarded, so wrapped again
])
def test_the_real_link_is_found(url):
    assert unwrap_safe_link(url) == REAL


@pytest.mark.parametrize("url", [
    REAL,
    wrapped(host="safelinks.protection.outlook.com.evil.example"),
    wrapped(host="evilsafelinks.protection.outlook.com"),
    wrapped(host="nam01.safelinks.protection.outlook.com@evil.example"),
    wrapped("javascript:alert(1)"),
    wrapped("file:///etc/passwd"),
    wrapped("not a link"),
    wrapped("https://"),
    wrapped("https://[broken"),
    wrapped(more="&url=https%3A%2F%2Fother.example"),    # two targets: don't guess
    "https://nam01.safelinks.protection.outlook.com/",
    "https://nam01.safelinks.protection.outlook.com/?url=",
    "https://[broken",
])
def test_anything_else_stays_as_it_is(url):
    assert unwrap_safe_link(url) == url


def test_decoding_adds_nothing_a_link_can_not_hold():
    url = "https://a.example/x\r\nHost: b\"'<script>\x00"
    assert unwrap_safe_link(wrapped(url)) == (
        "https://a.example/x%0D%0AHost:%20b%22%27%3Cscript%3E%00")


def test_it_stops_after_a_few_layers():
    url = REAL
    for _ in range(12):
        url = wrapped(url)
    assert unwrap_safe_link(url).startswith("https://nam01.safelinks")


def test_links_are_unwrapped_and_listed_once():
    page = f'<a href="{wrapped().replace("&", "&amp;")}">Sign in</a>'
    assert extract_urls("Sign in: " + REAL, page) == [(REAL, "Sign in")]


def email(body, html=""):
    kind = "text/html" if html else "text/plain"
    return (f"From: PayPal <service@mail.example>\nTo: jo@home.example\nSubject: Account\n"
            f"Content-Type: {kind}\n\n{html or body}")


def test_a_wrapped_scam_link_scores_the_same_as_the_plain_one():
    plain = scan(email("Verify your account: " + REAL), offline=True)
    hidden = scan(email("Verify your account: " + wrapped()), offline=True)
    assert [u.domain for u in hidden.urls] == ["paypa1-login.example"]
    assert hidden.score == plain.score
    assert hidden.rules_verdict == plain.rules_verdict


@pytest.mark.parametrize("show", [str, wrapped])    # Outlook can wrap the words too
def test_an_honest_wrapped_link_is_not_called_misleading(show):
    url = "https://www.club.example/minutes"
    case = scan(email("", f'<a href="{wrapped(url)}">{show(url)}</a>'), offline=True)
    assert [u.flags for u in case.urls] == [[]]


def test_a_wrapped_link_that_lies_about_where_it_goes_is_still_caught():
    case = scan(email("", f'<a href="{wrapped()}">https://www.paypal.com/</a>'), offline=True)
    assert any("link text shows paypal.com" in flag for u in case.urls for flag in u.flags)


def test_microsofts_wrapper_is_not_a_warning_by_itself():
    case = scan(email("The minutes are up: " + wrapped("https://www.club.example/minutes")),
                offline=True)
    assert not [f for f in case.findings if f.category == "url" and f.severity in ("bad", "warn")]


def test_the_readers_address_is_not_kept_with_the_link():
    case = scan(email("See " + wrapped()), offline=True)
    assert all("jo%40home" not in u.url and "jo@home" not in u.url for u in case.urls)


def test_a_text_message_gets_the_same_treatment():
    case = scan_sms("Your account is locked: " + wrapped(), offline=True)
    assert [u.domain for u in case.urls] == ["paypa1-login.example"]


@pytest.mark.parametrize("as_quoted", [str, defang_text])
def test_the_ai_reads_the_real_website_name_and_nothing_more(as_quoted):
    seen = model_text(as_quoted("Sign in at " + wrapped() + " today"))
    assert seen == "Sign in at hxxps://paypa1-login[.]example today"

"""Outlook wraps links in a Microsoft address. We judge where they really go."""

import html
from urllib.parse import quote, urlsplit

import pytest

from threadline.privacy import is_sensitive_link, model_text
from threadline.scanner import scan
from threadline.sms import scan_sms
from threadline.urlscan import (
    defang_text, extract_urls, unwrap_safe_link, unwrap_safe_links,
)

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
        "https://a.example/xHost:%20b%22%27%3Cscript%3E")


def test_it_stops_after_a_few_layers():
    url = REAL
    for _ in range(12):
        url = wrapped(url)
    assert urlsplit(unwrap_safe_link(url)).hostname == "nam01.safelinks.protection.outlook.com"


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


@pytest.mark.parametrize("words", ["", "Your account is locked: ", "Canada Post: your parcel is held ",
                                   "Activate your account:"])
@pytest.mark.parametrize("link", [wrapped(), " " + wrapped()[len("https://"):], wrapped(wrapped())])
def test_a_text_message_scores_the_same_wrapped_or_not(words, link):
    plain, hidden = scan_sms(words + REAL, offline=True), scan_sms(words + link, offline=True)
    assert [u.url for u in hidden.urls] == [REAL]
    assert hidden.score == plain.score
    assert [f.title for f in hidden.findings] == [f.title for f in plain.findings]


def test_an_email_gives_the_same_findings_wrapped_or_not():
    words = "Your mailbox is full. Sign in within 24 hours or lose your email: "
    plain, hidden = (scan(email(words + link), offline=True) for link in (REAL, wrapped()))
    assert [f.title for f in hidden.findings] == [f.title for f in plain.findings]


def test_the_words_around_a_link_are_kept():
    text = f"First ({wrapped()}), then {wrapped('https://b.example/x')}. Ask nam01 or me."
    assert unwrap_safe_links(text) == f"First ({REAL}), then https://b.example/x. Ask nam01 or me."
    fake = "See evil-nam01.safelinks.protection.outlook.com.evil.example/?url=https%3A%2F%2Fa.example"
    assert unwrap_safe_links(fake) == fake


def test_an_ipv6_address_is_read():
    assert unwrap_safe_link(wrapped("http://[2001:db8::1]/a")) == "http://[2001:db8::1]/a"


@pytest.mark.parametrize("url", ["https://club.example/events(2026)/members/jo",
                                 "https://club.example/a]b/c", "https://club.example/a.b,c;d"])
def test_a_text_reads_exactly_as_much_of_the_link_as_it_would_unwrapped(url):
    plain, hidden = scan_sms("See " + url, offline=True), scan_sms("See " + wrapped(url), offline=True)
    assert [u.url for u in hidden.urls] == [u.url for u in plain.urls]


def test_a_wrapped_link_right_after_a_colon_is_found():
    case = scan_sms("See:" + wrapped()[len("https://"):], offline=True)
    assert [u.url for u in case.urls] == [REAL]


def test_a_wrapped_link_inside_another_link_is_left_alone():
    outer = "https://club.example/share?next=" + wrapped("https://news.example/")
    assert unwrap_safe_links("See " + outer) == "See " + outer
    assert [u.url for u in scan_sms(outer, offline=True).urls] == [outer]


@pytest.mark.parametrize("read", [
    lambda text: extract_urls(text, ""),
    lambda text: extract_urls("", "<p>" + html.escape(text) + "</p>"),
    lambda text: [u.url for u in scan_sms(text, offline=True).urls],
    model_text,
], ids=["email text", "email page", "text message", "what the AI reads"])
@pytest.mark.parametrize("before", ["See ", "See:", "("])
@pytest.mark.parametrize("url", ["https://club.example/x)secret", "https://club.example/a]b", REAL])
def test_wrapped_and_plain_read_the_same_everywhere(read, before, url):
    plain = read(before + url + " now")
    assert read(before + wrapped(url) + " now") == plain
    assert read(before + wrapped(url)[len("https://"):] + " now") == plain


@pytest.mark.parametrize("as_quoted", [str, defang_text])
def test_the_ai_reads_the_real_website_name_and_nothing_more(as_quoted):
    seen = model_text(as_quoted("Sign in at " + wrapped() + " today"))
    assert seen == "Sign in at hxxps://paypa1-login[.]example today"


@pytest.mark.parametrize("n", [1_400, 4_000])
def test_wide_spaces_in_a_link_too_long_to_open_take_little_room(n):
    inner = "https://h0.top/" + "\u3000" * n + "y"
    got = unwrap_safe_link(wrapped(inner))
    assert 4096 < len(got) <= 3 * len(inner) and is_sensitive_link(got)


@pytest.mark.parametrize("n", [300, 1_300])
def test_wide_spaces_are_written_as_a_browser_writes_them(n):
    inner = "https://h0.top/" + "\u3000" * n + "y"
    assert unwrap_safe_link(wrapped(inner)) == "https://h0.top/" + quote("\u3000") * n + "y"

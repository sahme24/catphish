"""Every link is checked at the site it really opens (threadline/urlscan.py, as_opened).

The addresses in OPENS were read by Chromium itself: `new URL(link).hostname`.
test_a_real_browser_agrees asks it again wherever a browser is installed.
"""

import socket
import threading

import pytest

from threadline import feeds, redirects, urlscan
from threadline.email_picture import calls_the_company
from threadline.open_link import is_known_page
from threadline.privacy import is_sensitive_link, may_ask_to_open, model_text
from threadline.scanner import scan
from threadline.sms import scan_sms
from threadline.urlscan import UNPARSEABLE, USERINFO, _safe_urlparse, analyze_url, defang_text, extract_urls, follow

LOOKALIKE = "address disguised with look-alike characters"

# link, the site a browser opens
OPENS = [
    (r"https://evil.example\a.paypal.com/track", "evil.example"),
    (r"https://evil.example.net\.paypal.com/x", "evil.example.net"),
    (r"https://evil.example:443\@paypal.com/", "evil.example"),
    (r"https://paypal.com\@evil.example/", "paypal.com"),
    (r"https:\\evil.example", "evil.example"),
    (r"https:/\evil.example", "evil.example"),
    (r"https:\/evil.example/a", "evil.example"),
    ("https:////evil.example/", "evil.example"),
    ("https:/evil.example/a", "evil.example"),
    ("https:evil.example", "evil.example"),
    ("HTTPS:evil.example", "evil.example"),
    ("https://evil%2Eexample/", "evil.example"),
    ("https://%65vil.example/", "evil.example"),
    ("https://%F0%9D%90%9A.example/", "a.example"),
    ("https://evil\u3002example/", "evil.example"),
    ("https://evil\uff0eexample/", "evil.example"),
    ("https://evil\uff61example/", "evil.example"),
    ("https://\uff45\uff56\uff49\uff4c.example/", "evil.example"),
    ("https://ev\u00adil.example/", "evil.example"),
    ("https://ev\u200bil.example/", "evil.example"),
    ("  https://ev\til.example/\n", "evil.example"),
    ("https://a.paypal.com@evil.example\\x@paypal.com/", "evil.example"),
    ("https://a@b@evil.example/", "evil.example"),
    ("https://\u2100@evil.example/", "evil.example"),
    ("https://a[b@evil.example/", "evil.example"),
    ("https://evil.example?@paypal.com/", "evil.example"),
    ("https://evil.example#@paypal.com/", "evil.example"),
    ("https://evil.example?a\\@paypal.com/", "evil.example"),
    ("http://0x7f.1/", "127.0.0.1"),
    ("http://0x7F.0.0.1./", "127.0.0.1"),
    ("http://2130706433/", "127.0.0.1"),
    ("http://0177.0.0.1/", "127.0.0.1"),
    ("http://127.1/", "127.0.0.1"),
    ("http://%31%32%37.1/", "127.0.0.1"),
    ("http://+1", "+1"),
    ("https://a..b.example/", "a..b.example"),
    ("https://evil_x.example/", "evil_x.example"),
    ("https://a%20b.evil%2Eexample/", "a%20b.evil.example"),
    ("https://[::1]/", "[::1]"),
]
# No browser opens these.
NOWHERE = ["https://evil.example%2F.paypal.com/", "https://evil.example%5C.paypal.com/", "https://evil.example%40paypal.com/",
           "https://evil.example%00.paypal.com/", "https://evil.example\uff0f.paypal.com/", "http://1.2.3.4.5/", "http://256.1.1.1/",
           "http://4294967296/", "http://08.1.1.1/", "http://" + "1" * 5000 + "/", "https://", "https:\\\\"]
# Written the usual way, or not a web link at all.
UNCHANGED = ["https://shop.example", "https://shop.example/a?b=c\\d#e\\f", "HTTPS://Shop.Example/A", "http://shop.example:8080/x//y",
             "https://anna@shop.example/", "https://m\u00fcller.example/", "https://stra\u00dfe.example/", "http://192.168.10.20/a",
             "https://site.top./x", "http://", "", "mailto:a\\b@shop.example", "//shop.example\\x", "tel:+1"]


def email(link, kind="plain"):
    body = f"Please confirm your details here: {link}" if kind == "plain" else f'<p>Please confirm your details <a href="{link}">here</a></p>'
    return (f"From: PayPal <service@paypal.com>\nSubject: Your account is limited\nMIME-Version: 1.0\n"
            f"Content-Type: text/{kind}; charset=utf-8\n\n{body}\n").encode()


@pytest.mark.parametrize("link, site", OPENS)
def test_a_link_is_read_at_the_site_it_opens(link, site):
    assert _safe_urlparse(link).hostname == site.strip("[]")
    info = analyze_url(link)
    assert _safe_urlparse(info.url).hostname == site.strip("[]")
    assert info.domain == urlscan._registered_domain(site.strip("[]"))
    assert info.defanged == analyze_url(info.url).defanged
    assert is_sensitive_link(link) == is_sensitive_link(info.url)
    assert urlscan.as_opened(info.url) == info.url
    assert info.url == link or not may_ask_to_open(link)


def test_a_very_long_name_is_read_too():
    # Some browsers give up on it, and others don't.
    assert analyze_url("https://" + "\u00ad" * 3000 + "evil.example/").domain == "evil.example"


@pytest.mark.parametrize("link", NOWHERE + UNCHANGED)
def test_other_addresses_stay_as_they_are(link):
    assert urlscan.as_opened(link) == link


def test_a_real_browser_agrees():
    sync_playwright = pytest.importorskip("playwright.sync_api").sync_playwright
    ask = "links => links.map(l => { try { return new URL(l).hostname } catch { return '' } })"
    found = []

    def run():      # a thread of its own: the test before may have left a loop running
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch()
                found.append(browser.new_page().evaluate(ask, [link for link, _ in OPENS] + NOWHERE))
                browser.close()
        except Exception as e:
            found.append(e)

    thread = threading.Thread(target=run)
    thread.start()
    thread.join()
    if isinstance(found[0], Exception):
        pytest.skip("no browser here")
    assert found[0] == [site for _, site in OPENS] + [""] * len(NOWHERE)


@pytest.mark.parametrize("kind", ["plain", "html"])
@pytest.mark.parametrize("link, usual", [
    (r"https://evil.example\a.paypal.com/track", "https://evil.example/a.paypal.com/track"),
    (r"https://evil.example.net\.paypal.com/x", "https://evil.example.net/.paypal.com/x"),
    (r"https://evil.example\fonts.googleapis.com/x", "https://evil.example/fonts.googleapis.com/x"),
    (r"https:\\evil.example/x", "https://evil.example/x"),
    ("https://evil%2Eexample/x", "https://evil.example/x"),
    ("https://evil\u3002example/x", "https://evil.example/x")])
def test_an_email_gets_the_answer_of_the_site_it_leads_to(link, usual, kind):
    odd, plain = scan(email(link, kind), offline=True), scan(email(usual, kind), offline=True)
    assert [(u.url, u.domain, u.defanged) for u in odd.urls] == [(u.url, u.domain, u.defanged) for u in plain.urls] != []
    assert odd.score >= plain.score and "[.]paypal" not in odd.urls[0].defanged and "paypal[.]com" not in odd.urls[0].defanged


@pytest.mark.parametrize("link", [r"https://evil.example\a.paypal.com/track", r"https:\\evil.example/x", "https://evil%2Eexample/x"])
def test_a_text_gets_the_answer_of_the_site_it_leads_to(link):
    [found] = scan_sms(f"PayPal: your account is limited, confirm at {link}", offline=True).urls
    assert found.domain == "evil.example" and found.url.startswith("https://evil.example/")
    assert "evil[.]example/" in found.defanged


@pytest.mark.parametrize("href", [r"https:/\evil.example/x", "https:evil.example/x", "https:////evil.example/x", " https://evil.example/x",
                                  "ht\ntps://evil.example/x"])
def test_a_button_is_read_however_its_link_is_written(href):
    links = extract_urls("", f'<a href="{href}">https://paypal.com</a>')
    assert ("evil.example", "https://paypal.com") in [(analyze_url(url).domain, text) for url, text in links]


def test_a_forwarding_page_is_followed_to_the_real_site():
    assert follow(r"https://www.google.com\url?q=https://evil.example/").end == "https://evil.example/"
    assert follow("https://www.google.com/url?q=https://evil%252Eexample/").end == "https://evil.example/"
    assert follow(r"https://evil.example\.google.com/url?q=https://paypal.com/").end == "https://evil.example/.google.com/url?q=https://paypal.com/"
    wrapped = "https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%5Ca.paypal.com%2Fx&data=1"
    assert analyze_url(wrapped).domain == analyze_url(urlscan.unwrap_safe_link(wrapped)).domain == "evil.example"


def test_warnings_about_how_a_link_is_written_stay():
    for link in ("https:///evil.example/", "https:/evil.example/", r"https:\\evil.example", "https://a[b@evil.example/"):
        assert UNPARSEABLE in analyze_url(link).flags
    assert UNPARSEABLE not in analyze_url("https://evil.example/").flags
    assert USERINFO in analyze_url(r"https://office\@evil.example/").flags
    assert LOOKALIKE in analyze_url("https://\uff45vil.example/").flags
    assert LOOKALIKE in analyze_url("https://www.google.com/url?q=https://\uff45vil.example/").flags
    assert LOOKALIKE in scan(email("https://\uff45vil.example/"), offline=True).urls[0].flags
    assert USERINFO in analyze_url(r"https://a.paypal.com@evil.example\x").flags


def test_what_people_and_the_ai_see_names_the_real_site():
    assert defang_text(r"See https://evil.example\a.paypal.com/x now") == "See hxxps://evil[.]example/a.paypal.com/x now"
    assert defang_text("See https://shop.example/x\\y now") == "See hxxps://shop[.]example/x/y now"
    assert model_text(r"See https://evil.example\a.paypal.com/x now") == "See hxxps://evil[.]example now"
    assert model_text(r"See https:\\evil.example/x now") == "See hxxps://evil[.]example now"
    assert not is_known_page(r"https://evil.example\.paypal.com/")
    assert not calls_the_company(r"Call us at paypal.com, see https://evil.example\paypal.com for help")


@pytest.mark.parametrize("page, link, leads", [
    ("https://start.example/a/b", r"\\evil.example/x", "https://evil.example/x"),
    ("https://start.example/a/b", r"/\evil.example/x", "https://evil.example/x"),
    ("https://start.example/a/b", r"https:\\evil.example/x", "https://evil.example/x"),
    ("https://start.example/a/b", r"https://evil.example\.start.example/x", "https://evil.example/.start.example/x"),
    ("https://start.example/a/b", "http:evil.example/x", "http://evil.example/x"),
    ("https://start.example/a/b", "https:next", "https://start.example/a/next"),
    ("https://start.example/a/b", "https:next:1", "https://start.example/a/next:1"),
    ("https://start.example/a/b", "https:/next", "https://start.example/next"),
    ("https://start.example/a/b", r"\next?a\b", r"https://start.example/next?a\b"),
    ("https://start.example/a/b", "//evil.example/x", "https://evil.example/x"),
    ("https://start.example/a/b", "//a[b@evil.example/x", "https://a%5Bb@evil.example/x"),
    ("https://start.example/a/b", "?q=1", "https://start.example/a/b?q=1"),
    ("https://start.example/a/b", "mailto:a@shop.example", "mailto:a@shop.example")])
def test_a_redirect_leads_where_a_browser_goes(page, link, leads):
    assert urlscan.leads_to(page, link) == leads
    assert redirects.page_redirect(f"<script>location.href='{link}'</script>", page) == ("script", leads)


@pytest.mark.parametrize("link", ["http://0x7f.1/", "http://2130706433/", "http://0177.0.0.1/", r"http://127.0.0.1\.shop.example/",
                                  "http://127%2E0.0.1/", "http://127\u30020.0.1/"])
def test_an_address_inside_is_never_asked(link):
    trace = redirects.trace_redirects(link)
    assert trace["stopped"] == "blocked" and trace["hops"][0]["url"] == trace["final_url"] == "http://127.0.0.1/" + link.partition("\\")[2]


def test_the_name_that_is_looked_up_is_the_browsers(monkeypatch):
    asked = []
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *_: asked.append(host) or [(2, 1, 6, "", ("93.184.215.14", 0))])
    assert redirects.host_problem("stra\u00dfe.example") == "" and asked == ["xn--strae-oqa.example"]
    assert feeds._host("stra\u00dfe.example") == "xn--strae-oqa.example" and feeds._host("b\u00fccher.example") == "xn--bcher-kva.example"
    assert redirects.host_problem("\ufffd.example") == redirects.MALFORMED

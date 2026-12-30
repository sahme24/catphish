"""Every link is checked at the site it really opens (threadline/urlscan.py, as_opened).

The addresses in OPENS were read by Chromium itself: `new URL(link).hostname`.
test_a_real_browser_agrees asks it again wherever a browser is installed.
"""

import re
import socket
import threading
import time
from html.parser import HTMLParser
from urllib.parse import quote

import pytest

from threadline import feeds, redirects, reputation, urlscan
from threadline.ai import case_brief
from threadline.email_picture import calls_the_company
from threadline.open_link import choices, is_known_page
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
    ("https://\uff0565vil.example/x", "evil.example"),
    ("https://\ufe6a65vil.example/x", "evil.example"),
    ("https://\uff05\uff16\uff15vil.example/", "evil.example"),
    ("https://%EF%BC%8565vil.example/", "evil.example"),
    ("https://\uff0545vil\uff052Eexample/", "evil.example"),
    ("https://\uff0531\uff0532\uff0537.1/", "127.0.0.1"),
    ("https://a\uff0520b.example/", "a%20b.example"),
    ("https://m\u00fcller.\uff0565vil.example/", "xn--mller-kva.evil.example"),
    ("https://m\u00fcller\uff0565.example/", "xn--mllere-65a.example"),
]
# No browser opens these.
NOWHERE = ["https://evil.example%2F.paypal.com/", "https://evil.example%5C.paypal.com/", "https://evil.example%40paypal.com/",
           "https://evil.example%00.paypal.com/", "https://\uff052565vil.example/",
           "https://a\uff052Fb.example/", "https://a\uff0540b.example/", "https://a\uff05.example/", "https://a\uff05C3\uff05BCb.example/", "https://evil.example\uff0f.paypal.com/", "http://1.2.3.4.5/", "http://256.1.1.1/",
           "http://4294967296/", "http://08.1.1.1/", "http://" + "1" * 5000 + "/", "https://", "https:\\\\"]
# Written the usual way, or not a web link at all.
UNCHANGED = ["https://shop.example", "https://shop.example/a?b=c\\d#e\\f", "HTTPS://Shop.Example/A", "http://shop.example:8080/x//y",
             "https://anna@shop.example/", "https://m\u00fcller.example/", "https://stra\u00dfe.example/", "http://192.168.10.20/a",
             "https://site.top./x", "http://", "", "mailto:a\\b@shop.example", "//shop.example\\x", "tel:+1"]


def how_busy():
    """How much slower than usual this machine is right now: the same work of
    Python's own, which takes 0.1 second when nothing else runs. Never under 1."""
    start = time.process_time()
    HTMLParser().feed('<p>Hi</p> <a href="https://shop.example/a?b=c">x</a>\n' * 6000)
    return max(1, (time.process_time() - start) / 0.1)


def within(seconds, run):
    """What `run` gives, if it takes no longer than this on a machine with nothing else to
    do. The fastest of three tries counts, each without what the last one kept."""
    best = float("inf")
    for _ in range(3):
        for kept in vars(urlscan).values():
            if hasattr(kept, "cache_clear"):
                kept.cache_clear()
        busy, start = how_busy(), time.process_time()
        gives = run()
        took = time.process_time() - start
        best = min(best, took / ((busy + how_busy()) / 2))
        if best < seconds:
            break
    assert best < seconds
    return gives


def email(link, kind="plain"):
    body = f"Please confirm your details here: {link}" if kind == "plain" else f'<p>Please confirm your details <a href="{link}">here</a></p>'
    return (f"From: PayPal <service@paypal.com>\nSubject: Your account is limited\nMIME-Version: 1.0\n"
            f"Content-Type: text/{kind}; charset=utf-8\n\n{body}\n").encode()


@pytest.mark.parametrize("link, site", OPENS)
def test_a_link_is_read_at_the_site_it_opens(link, site):
    assert _safe_urlparse(link).hostname == site.strip("[]")
    info = analyze_url(link)
    assert _safe_urlparse(info.goes_to or info.url).hostname == site.strip("[]")
    assert info.domain == urlscan._registered_domain(site.strip("[]"))
    assert info.defanged == analyze_url(info.url).defanged
    assert is_sensitive_link(link) == is_sensitive_link(info.url)
    # One that was no link at all as written is kept that way, so nothing opens it.
    assert info.url == (urlscan.as_opened(link) if urlscan._has_a_site(link) else link)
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
    assert [(u.goes_to or u.url, u.domain, u.defanged) for u in odd.urls] == [(u.url, u.domain, u.defanged) for u in plain.urls] != []
    assert odd.score >= plain.score and "[.]paypal" not in odd.urls[0].defanged and "paypal[.]com" not in odd.urls[0].defanged


@pytest.mark.parametrize("link", [r"https://evil.example\a.paypal.com/track", r"https:\\evil.example/x", "https://evil%2Eexample/x"])
def test_a_text_gets_the_answer_of_the_site_it_leads_to(link):
    [found] = scan_sms(f"PayPal: your account is limited, confirm at {link}", offline=True).urls
    assert found.domain == "evil.example" and (found.goes_to or found.url).startswith("https://evil.example/")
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


WRAPPER = "https://nam01.safelinks.protection.outlook.com/?url={}&data=1"
# None of these is a link until its first slashes are put right.
NO_LINK_YET = [r"https:\\club.example\approve\7731", r"https:/\club.example/approve/7731", "https:///club.example/approve/7731"]
ONE_SLASH = ["https:/club.example/approve/7731", "https:club.example/approve/7731"]


def never_opened(case, monkeypatch):
    """Nothing asks for a link of this message by itself, or offers it to anyone."""
    asked = []
    monkeypatch.setenv("URLHAUS_API_KEY", "key")
    monkeypatch.setattr(redirects, "is_enabled", lambda: True)
    monkeypatch.setattr(reputation, "_urlhaus", lambda url, key: asked.append(url))
    monkeypatch.setattr(reputation, "_age_finding", lambda domain: asked.append(domain))
    monkeypatch.setattr(redirects, "trace_url", lambda url, kind="email": asked.append(url))
    reputation.reputation_findings("", case.urls)
    return (all(is_sensitive_link(u.url) and not may_ask_to_open(u.url) for u in case.urls)
            and choices(case, 5) == [] and set(asked) == {u.domain for u in case.urls})


@pytest.mark.parametrize("link, kind", [
    *[(link, kind) for link in NO_LINK_YET for kind in ("plain", "html", "text")],
    *[(link, "html") for link in ONE_SLASH],
    *[(WRAPPER.format(quote(link, safe="")), kind) for link in NO_LINK_YET + ONE_SLASH for kind in ("plain", "html", "text")],
    *[("https://www.google.com/url?q=" + quote(link, safe=""), kind) for link in NO_LINK_YET + ONE_SLASH for kind in ("plain", "html", "text")],
    (r"https:\\www.google.com\url?q=https://club.example/approve/7731", "plain")])
def test_what_was_no_link_as_written_is_shown_but_never_opened(link, kind, monkeypatch):
    case = scan_sms(f"Please approve: {link}", offline=True) if kind == "text" else scan(email(link, kind), offline=True)
    assert {u.domain for u in case.urls} == {"club.example"}
    assert all(UNPARSEABLE in u.flags and _safe_urlparse(u.goes_to).hostname == "club.example" for u in case.urls)
    if link in NO_LINK_YET + ONE_SLASH:
        assert all(u.defanged.startswith("hxxps://club[.]example/approve") for u in case.urls)
    assert never_opened(case, monkeypatch)
    assert redirects.trace_redirects(case.urls[0].url)["stopped"] == "sensitive"


def test_a_usual_link_is_still_opened():
    for link in ("https://club.example/a", r"https://club.example\a", "https://www.google.com/url?q=https://club.example/a",
                 WRAPPER.format("https%3A%2F%2Fclub.example%2Fa")):
        [info] = scan(email(link), offline=True).urls
        assert not is_sensitive_link(info.url) and UNPARSEABLE not in info.flags


@pytest.mark.parametrize("tag", ['<a href="{}">Verify</a>', '<a href="{}">Verify', '<a href="{}"><b>Verify</b></a><p>Bye</p>', '<img src="{}">'])
@pytest.mark.parametrize("address", [r"https:\\shop.example&#9;.other.example/verify", "https://shop.example&#9;.other.example/verify",
                                     "https://shop.example\n.other.example/verify", "https://shop.example&Tab;.other.example/verify",
                                     "https://shop.example&NewLine;.other.example/verify", "hxxps://shop.example\r\n.other.example/verify"])
def test_a_button_leads_to_one_site(address, tag):
    links, pictures = urlscan.collect_urls("", "<p>Hello</p>" + tag.format(address))
    assert [_safe_urlparse(url).hostname for url in links] == ["shop.example.other.example"]
    assert pictures == (set(links) if "img" in tag else set())


def test_the_same_address_elsewhere_on_a_page_still_counts():
    page = '<a href="https://shop.example&#9;.other.example/verify">Verify</a> or https://shop.example'
    assert {analyze_url(url).url for url in urlscan.collect_urls("", page)[0]} == {
        "https://shop.example.other.example/verify", "https://shop.example"}
    assert set(urlscan.collect_urls("", '<a href="https://shop.example/a\n b">x</a>')[0]) == {"https://shop.example/a b", "https://shop.example/a"}


class Reply:
    """A site that sends everyone on to `then`."""
    raw = None

    def __init__(self, then):
        self.status_code, self.headers = (302, {"Location": then}) if then else (200, {"Content-Type": "text/plain"})

    def close(self):
        pass


@pytest.mark.parametrize("through_proxy", [False, True])
@pytest.mark.parametrize("link, then", [
    ("https://start.example/", r"\\shop.example:8443\p"), ("https://start.example/", "http://shop.example:22/"),
    ("https://start.example/", "https://shop.example:0/"), ("https://start.example/", "https://shop.example:99999/"),
    ("https://shop.example:8443/p", ""), ("http://shop.example:8080/", "")])
def test_only_the_usual_ports_are_ever_asked(link, then, through_proxy, monkeypatch):
    sent = []
    monkeypatch.setattr(redirects, "host_problem", lambda host: "")
    monkeypatch.setattr(redirects._TraceSession, "get", lambda self, url, **_: sent.append(url) or Reply(then if "start" in url else ""))
    if through_proxy:
        monkeypatch.setenv("REPORTIT_SANDBOX_PROXY_URL", "http://127.0.0.1:9")
    trace = redirects.trace_redirects(link)
    assert sent == (["https://start.example/"] if then else [])
    assert trace["stopped"] == "error" and trace["error"] == "not followed: " + redirects.OTHER_PORT


@pytest.mark.parametrize("port", ["", ":", ":80", ":443"])
def test_the_usual_ports_are_asked(port, monkeypatch):
    sent = []
    monkeypatch.setattr(redirects, "host_problem", lambda host: "")
    monkeypatch.setattr(redirects._TraceSession, "get", lambda self, url, **_: sent.append(url) or Reply(""))
    assert redirects.trace_redirects(f"https://shop.example{port}/")["stopped"] == "landed" and len(sent) == 1


@pytest.mark.parametrize("written, read", [
    ("hxxps://shop[.]example/a", "https://shop.example/a"), ("hxxp[:]//shop[.]example", "http://shop.example"),
    ("https://hxxp.example/verify", "https://hxxp.example/verify"), ("hxxps://hxxp.example/hxxp", "https://hxxp.example/hxxp"),
    ("https://shop.example/hxxp://a", "https://shop.example/hxxp://a"), ("https://hxxp:1@shop.example/", "https://hxxp:1@shop.example/"),
    ("hxxps:/shop.example", "https:/shop.example"), ("hxxp.example", "hxxp.example"),
    ("See hxxps://hxxp[.]example, [hxxp://a.example](hxxp://b.example) and hxxp.example",
     "See https://hxxp.example, [http://a.example](http://b.example) and hxxp.example")])
def test_a_site_keeps_its_own_name(written, read):
    assert urlscan.refang(written) == read


def test_a_site_called_hxxp_is_named_everywhere():
    for link in ("https://hxxp.example/verify", "hxxps://hxxp.example/verify"):
        cases = scan(email(link), offline=True), scan(email(link, "html"), offline=True), scan_sms(f"Go to {link} now", offline=True)
        assert [u.domain for case in cases for u in case.urls] == ["hxxp.example"] * 3
    assert defang_text("See https://http.example/a and HTTPS://http.example/ and hxxps://http.example/") == \
        "See hxxps://http[.]example/a and HTTPS://http[.]example/ and hxxps://http[.]example/"
    assert analyze_url("HTTPS://http.example/").defanged == "HTTPS://http[.]example/"


@pytest.mark.parametrize("page, link, leads", [
    ("https://start.example/a/b", "//shop.example ?", "https://shop.example%20"),
    ("https://start.example/a/b", "https://shop.example #", "https://shop.example%20"),
    ("https://start.example/a/b", "//shop.example?", "https://shop.example"),
    ("https://start.example/a/b", r"foo\\bar", "https://start.example/a/foo//bar"),
    ("https://start.example/a/b", "foo//bar?x", "https://start.example/a/foo//bar?x"),
    ("https://start.example/a//b/c", "../d", "https://start.example/a//d"),
    ("https://start.example//x/y", "z", "https://start.example//x/z"),
    ("https://start.example", "z", "https://start.example/z"),
    ("https://start.example/a/b", "./c/../d", "https://start.example/a/d")])
def test_a_redirect_leads_to_the_exact_page(page, link, leads):
    assert urlscan.as_opened(urlscan.leads_to(page, link)) == leads


def test_a_name_too_long_to_exist_takes_no_time():
    long = "".join(map(chr, range(0x4e00, 0x4e00 + 4000)))
    name = long + ".example"
    assert within(1, lambda: (urlscan.ascii_name(name), feeds._host(name), redirects.host_problem(name), feeds._url_host(f"https://{name}/"))) == (
        "", "", redirects.MALFORMED, "")
    name = "\u00fc" * 40 + ".example"
    assert urlscan.ascii_name(name).startswith("xn--") and feeds._host(name) == urlscan.ascii_name(name)
    assert urlscan.ascii_name("\u00ad" * 3000 + "shop.example") == "shop.example"


def test_a_name_that_grows_when_it_is_read_takes_no_time():
    long, limit = "\ufdfa" * 29_000, 4      # seconds
    within(limit, lambda: scan(email(f"https://{long}.com", "html"), offline=True))
    within(limit, lambda: scan_sms(f"See https://{long}.com", offline=True))
    # Longer than any name, though each part is short.
    assert urlscan.ascii_name("\u00fc." * 200 + "example") == feeds._host("\u00fc." * 200 + "example") == ""
    assert urlscan.ascii_name("\u00fc." * 60 + "example").startswith("xn--tda.xn--tda.")
    assert analyze_url("https://" + "\u00ad" * 3000 + "\u00fc.example/").domain == "\u00fc.example"


def test_a_name_nobody_can_read_gets_the_warning():
    for link in ("https://\uff0565vil.example/x", "https://\ufe6a65vil.example/x", "https://bit\uff052Ely/abc"):
        assert LOOKALIKE in analyze_url(link).flags
        assert LOOKALIKE in scan(email(link), offline=True).urls[0].flags
    [info] = scan(email("https://bit\uff052Ely/abc"), offline=True).urls
    assert (info.domain, info.defanged) == ("bit.ly", "hxxps://bit[.]ly/abc") and any("shortener" in flag for flag in info.flags)
    assert LOOKALIKE not in analyze_url("https://shop.example/50\uff05-off").flags


@pytest.mark.parametrize("start", ["//", r"\\", r"/\ ".strip(), r"\/", " //", "/\t/", "///"])
@pytest.mark.parametrize("tag", ['<a href="{}">Sign in</a>', '<a href="{}">Sign in', '<map><area href="{}"></map>'])
def test_a_button_without_its_https_counts_too(start, tag):
    usual = scan(email("https://paypa1-login.top/a", "html"), offline=True)
    page = email("", "html").replace(b'<a href="">here</a>', tag.format(start + "paypa1-login.top/a").encode())
    case = scan(page, offline=True)
    assert [u.domain for u in case.urls] == ["paypa1-login.top"] and case.score >= usual.score > 0
    assert set(usual.urls[0].flags) <= set(case.urls[0].flags)
    assert is_sensitive_link(case.urls[0].url) == (start.strip() not in ("//", "/\t/"))
    assert urlscan.collect_urls("", '<a href="/a/b">x</a><a href="a//shop.example">x</a><a href="//">x</a>')[0] == {}


@pytest.mark.parametrize("kind", ["plain", "html", "text"])
@pytest.mark.parametrize("start", [r"https:\\", r"https:/\ ".strip(), "https:///", r"hxxps:\\"])
def test_an_outlook_link_is_unwrapped_however_it_is_written(start, kind, monkeypatch):
    link = start + WRAPPER.format("https%3A%2F%2Fclub.example%2Fa").removeprefix("https://") + "&data=anna%40home.example"
    case = scan_sms(f"Please approve: {link}", offline=True) if kind == "text" else scan(email(link, kind), offline=True)
    assert [(u.domain, u.defanged) for u in case.urls] == [("club.example", "hxxps://club[.]example/a")]
    assert UNPARSEABLE in case.urls[0].flags and "anna" not in case.urls[0].url + case.urls[0].goes_to
    assert never_opened(case, monkeypatch)
    # Without its https it is an ordinary link.
    [info] = scan(email(WRAPPER.format("https%3A%2F%2Fclub.example%2Fa").removeprefix("https://")), offline=True).urls
    assert info.url == "https://club.example/a" and not is_sensitive_link(info.url)


WIDE, GROWS, FOREIGN = "\uff05", "\ufdfa", "\u4e2d"


def many(make, size):
    return "".join(make(i) for i in range(size // len(make(0)) + 1))


@pytest.mark.parametrize("make, kind", [
    (lambda i: "https://" + GROWS * 110 + f"{i}.com ", "text"),
    (lambda i: f"https:\\\\n.safelinks.protection.outlook.com/?url=https:/h{i}.co ", "plain"),
    (lambda i: f'<img src="https:\\\\h{i}&#9;x.example">', "html"),
    (lambda i: f"<a href=\\\\h{i}>", "html"),
    (lambda i: f"<a href=\\\\h{i}.co>", "html")])
def test_a_message_full_of_odd_links_takes_no_time(make, kind):
    message = many(make, 98_000 if kind == "text" else 1_480_000)
    within(5, lambda: scan_sms(message, offline=True) if kind == "text" else scan(
        f"From: a@b.example\nSubject: x\nContent-Type: text/{kind}; charset=utf-8\n\n{message}".encode(), offline=True))


@pytest.mark.parametrize("make", [
    lambda i: "https://" + FOREIGN * 1900 + f"{i}.com ",
    lambda i: "https://" + GROWS * 110 + f"{i}.com ",
    lambda i: "https://" + WIDE * 200 + f"{i}.com "])
def test_the_links_in_a_message_full_of_long_names_are_found_quickly(make):
    message = many(make, 1_480_000)
    assert within(1, lambda: urlscan.collect_urls(message, ""))[0]


def read_links(body):
    return scan(f"From: Anna <anna@shop.example>\nSubject: Files\nMIME-Version: 1.0\n"
                f"Content-Type: text/html; charset=utf-8\n\n<p>Hello, see {body}</p>\n".encode(), offline=True)


@pytest.mark.parametrize("href", [r"\\fileserver\share\a.xlsx", r"\\fileserver", r"\\FILES01\a.b\c.pdf", "//fileserver/a.b", r"\\server@SSL\share\a.b"])
def test_a_shared_folder_at_work_is_no_website(href):
    for tag in ('<a href="{}">the file</a>', '<a href="{}">the file'):
        case = read_links(tag.format(href))
        assert case.urls == [] and case.score == 0


@pytest.mark.parametrize("href, site", [
    (r"\\files.example.com\x", "example.com"), (r"\\203.0.113.5\x", "203.0.113.5"), (r"\\3405803781\x", "203.0.113.5"),
    (r"\\files%2Eexample%2Ecom\x", "example.com"), (r"\\files.example.com@SSL\share\a.xlsx", "ssl")])
def test_a_folder_on_the_internet_still_gets_a_warning(href, site):
    [info] = read_links(f'<a href="{href}">the file</a>').urls
    assert info.domain == site and UNPARSEABLE in info.flags and is_sensitive_link(info.url)


@pytest.mark.parametrize("kind", ["plain", "html", "text"])
def test_an_outlook_link_keeps_the_warning_of_the_link_inside(kind):
    inside = r"https://evil.example\@paypal.com/x"
    for link in (inside, WRAPPER.format(quote(inside, safe=""))):
        case = scan_sms(f"See {link}", offline=True) if kind == "text" else scan(email(link, kind), offline=True)
        [info] = case.urls
        assert (info.url, info.domain) == ("https://evil.example/@paypal.com/x", "evil.example") and USERINFO in info.flags


@pytest.mark.parametrize("link", [
    "https://www.google.com/url?q=hxxps://paypa1-login.example/a", "https://www.google.com/url?q=hxxps%3A%2F%2Fpaypa1-login.example%2Fa",
    "https://www.google.com/amp/s/hxxps://paypa1-login.example/a", WRAPPER.format("hxxps%3A%2F%2Fpaypa1-login.example%2Fa"),
    "https://abc.awstrack.me/L0/hxxps:%2F%2Fpaypa1-login.example%2Fa/1/2", "https://www.facebook.com/l.php?u=hxxp://paypa1-login.example/a"])
def test_a_link_made_safe_to_share_is_read_inside_another_one_too(link):
    for kind in ("plain", "html"):
        [info] = scan(email(link, kind), offline=True).urls
        assert info.domain == "paypa1-login.example" and any("impersonates" in flag for flag in info.flags)
    assert analyze_url("https://www.google.com/url?q=https://hxxp.example/hxxp").goes_to == "https://hxxp.example/hxxp"


def weight(body):
    return sum(f.weight for f in read_links(body).findings if f.category == "url")


def test_each_odd_link_to_a_site_counts():
    assert weight(r'<a href="https:\\club.example/x">https:///club.example/x</a>') == 20
    assert weight('<a href="https:/club.example/x">a</a> <a href="https:/club.example/y">b</a>') == 20
    # Once is a slip that anybody can make.
    assert weight(r'<a href="https:\\club.example/x">https:\\club.example/x</a>') == 10
    assert weight('<a href="https:/club.example/x">a</a> <a href="https:/club.example/x">b</a>') == 10
    links = [f'<a href="https:/club.example/{i}">a</a>' for i in range(6)]
    assert [weight(" ".join(links[:n])) for n in range(1, 7)] == [10, 20, 30, 40, 40, 40]
    # They come on top of what is wrong with the other links to it.
    assert weight('<a href="https:/club.top/x">a</a> <a href="https://club.top/y">b</a>') == 20
    assert weight('<a href="https:/paypa1-login.example/x">a</a> <a href="https://paypa1-login.example/y">b</a>') == 30


ONE_NAME = {"letters": "\u0430-", "codes": "%D0%B0-", "other letters": "\u00fc-"}


@pytest.mark.parametrize("unit", ONE_NAME.values(), ids=ONE_NAME)
def test_one_huge_name_takes_no_time(unit):
    link = "https:/" + unit * (1_480_000 // len(unit)) + "a.com"
    within(1, lambda: analyze_url(link))


def test_thousands_of_tiny_links_are_found_quickly():
    page = many(lambda i: f"<a href=//[::{i:x}]/url>x</a>", 1_480_000)
    within(3.5, lambda: urlscan.collect_urls("", page))


@pytest.mark.parametrize("name", [WIDE * 200, FOREIGN * 40], ids=["wide", "foreign"])
def test_links_spread_over_many_parts_are_found_quickly(name):
    size = len(name) + 30
    pages = ["".join(f'<img src="https://{name}{i}.{part}.com x">' for i in range(1000)) for part in range(1_480_000 // (1000 * size))]
    within(1.5, lambda: urlscan.collect_urls("", *pages))


@pytest.mark.parametrize("tag", ['<a href="{}">open it', '<map><area href="{}"></map>', '<form action="{}"><input type="submit"></form>'])
def test_a_link_to_click_is_read_with_care_among_any_others(tag):
    link, real = tag.format("https://paypal.com&#39;.paypa1-login.top/v"), "https://paypal.com'.paypa1-login.top/v"
    pictures = ["".join(f'<img src="https://cdn{i}.shop.example/a (1).png">' for i in range(n, n + 1500)) for n in (0, 1500)]
    for pages in ([link], [pictures[0] + link + pictures[1]], [pictures[0], link, pictures[1]]):
        assert real in urlscan.collect_urls("", *pages)[0]


@pytest.mark.parametrize("name", [
    "192.168.1.10", "10.0.0.5", "172.16.0.9", "172.31.255.1", "127.0.0.1", "169.254.10.1", "10.0.0.5:445", "192.168.1.10@SSL", "192.168.1.10@8080",
    "[::1]", "[fd12:3456::1]", "[fe80::1]", "nas.local", "files.internal", "NAS.LAN", "nas.home.arpa", "printer.home", "fs01.corp", "nas.local."])
@pytest.mark.parametrize("slashes", [r"\\ ".strip(), "//"])
def test_a_folder_on_the_home_network_is_no_website(slashes, name):
    case = read_links(" ".join(f'<a href="{slashes}{name}{slashes[0]}share{slashes[0]}{x}">the file</a>' for x in "ab"))
    assert case.urls == [] and case.score == 0


@pytest.mark.parametrize("name", [
    "corp.contoso.com", "172.32.0.1", "11.0.0.1", "192.169.0.1", "[2001:db8::1]", "010.0.0.1", "local.example", "nas.local.example", "10.0.0.1.example",
    "10.club.example", "home.arpa.example", "club.arpa", "evil.example@10.0.0.5", "evil.example@nas.local", "10.0.0.5@evil.example", "fc.club.example"])
def test_any_other_folder_with_a_dot_in_its_name_keeps_the_warning(name):
    [info] = read_links(rf'<a href="\\{name}\share\a">the file</a>').urls
    assert UNPARSEABLE in info.flags and is_sensitive_link(info.url)


@pytest.mark.parametrize("name", ["a" * 40 + ".paypa1-login-" + "b" * 40, "x" * 60 + "." + "y" * 60 + "." + "z" * 60 + ".paypa1-login"])
def test_a_long_name_written_in_codes_is_read(name):
    info = analyze_url("https://" + "".join(f"{WIDE}{ord(letter):02x}" for letter in name) + ".top/v")
    assert info.domain == name.rpartition(".")[2] + ".top" and any("impersonates" in flag for flag in info.flags)


@pytest.mark.parametrize("href", [
    "//club.example/x SECRET", r"\\club.example/x SECRET", " https://club.example/x SECRET", "https://club.example/x SECRET", "https:/club.example/x SECRET",
    "https://club.example/x\u00a0SECRET", "https://club.example/x'SECRET", "https://club.example/x&quot;SECRET", "https://club.example/x&lt;SECRET",
    "https://club.example/?q=x SECRET", "https://club.example/#x SECRET", "https://a.co'.club.example/SECRET"])
def test_nothing_of_a_link_but_its_site_is_told_to_the_ai(href):
    case = read_links(f'<a href="{href}">the file</a>')
    [info] = [info for info in case.urls if "SECRET" in info.url]
    assert info.domain == "club.example" and "SECRET" in info.defanged and not re.search(r"""[\s<>"']""", info.defanged)
    said = case_brief(case.to_dict())
    assert "SECRET" not in said and "club[.]example" in said


@pytest.mark.parametrize("unit", ["@1", "@ssl", "@1@ssl", "@"])
def test_a_folder_name_with_many_ats_takes_no_time(unit):
    folder = "//files" + unit * (20_000 // len(unit))
    within(1, lambda: [urlscan.collect_urls("", f'<a href="{folder}{end}">x</a>') for end in ("", "x", "!")])


@pytest.mark.parametrize("name, short", [
    ("files@SSL", "files"), ("files@ssl@8080", "files"), ("files@80@SSL", "files"), ("files", "files"), ("a@b@1", "a@b"), ("files@123456", "files@123456"),
    ("files@", "files@"), ("@ssl", ""), ("ssl", "ssl"), ("80", "80"), ("files@ssl.example", "files@ssl.example")])
def test_what_stands_after_a_folder_name(name, short):
    assert urlscan._without_share_port(name) == short


@pytest.mark.parametrize("start", ["https://paypa1-login.top/x", "https:/paypa1-login.top/x", "https://paypa1-login.top/?q="])
@pytest.mark.parametrize("sign", ["\u3000", " ", "'"])
def test_a_link_full_of_spaces_stays_short_where_it_is_shown(start, sign):
    link = start + sign * 100_000 + "y"
    info = analyze_url(link)
    assert info.domain == "paypa1-login.top" and "paypa1-login[.]top" in info.defanged
    assert len(info.defanged) < 10_000 and info.defanged.endswith("...") and not re.search(r"[\s']", info.defanged)
    assert is_sensitive_link(info.url) and not may_ask_to_open(info.url)


def test_the_site_is_shown_after_a_very_long_name():
    for name in ("\u3000" * 50_000, "paypal.com" + " " * 50_000, "a" * 50_000, "\u0430" * 50_000):
        info = analyze_url(f"https://{name}@paypa1-login.top/x y")
        assert info.domain == "paypa1-login.top" and "@paypa1-login[.]top/" in info.defanged and len(info.defanged) < 10_000
        assert USERINFO in info.flags and is_sensitive_link(info.url) and not may_ask_to_open(info.url)


def test_an_ordinary_long_link_is_shown_whole():
    link = "https://club.example/" + "a" * 20_000
    assert analyze_url(link).defanged == "hxxps://club[.]example/" + "a" * 20_000
    assert analyze_url("https://club.example/a b").defanged == "hxxps://club[.]example/a%20b"


def test_a_wrapped_link_full_of_spaces_takes_no_time():
    wrapper = r"https:\\nam01.safelinks.protection.outlook.com/?url=https:/h{}.top/" + "\u3000" * 1300
    page = "".join(f'<a href="{wrapper.format(i)}y">x</a>' for i in range(1100))
    found = within(3.3, lambda: urlscan.collect_urls("", page))[0]
    assert max(map(len, found)) < 5000 and len({re.search(r"h\d+\.top", url)[0] for url in found}) == 1100


def test_a_picture_with_an_odd_address_counts_as_a_slip():
    pictures = [rf'<img src="https:\\images.club.example\{i}.png">' for i in range(6)]
    assert [weight("".join(pictures[:n])) for n in (1, 2, 5, 6)] == [10, 20, 20, 20]
    backgrounds = "".join(rf'<table background="https:\\images.club.example\{i}.png"></table>' for i in range(5))
    assert weight(backgrounds) == 20
    # A link to click counts each time, and so does a picture that is one.
    links = "".join(rf'<a href="https:\\images.club.example\{i}.png">a</a>' for i in range(3))
    assert weight(links) == weight(links + "".join(pictures)) == 30


@pytest.mark.parametrize("wrapper", ["nam.safelinks.protection.outlook.com/?url=", "google.com/url?q=", "l.facebook.com/l.php?u="])
@pytest.mark.parametrize("start", ["https:\\\\", "https:/", "https:///"])
def test_an_odd_wrapper_counts_next_to_the_link_inside(start, wrapper):
    for site, inside in (("https://club.top/login", 10), ("https://paypa1-login.top/v", 20), ("https://club.example/x", 0)):
        link = start + wrapper + quote(site, safe="")
        assert weight(f'<a href="{link}">here</a>') == 10 + inside
        assert weight(f'<a href="https://{wrapper}{quote(site, safe="")}">here</a>') == inside
    # The same link in the text is read with the same care by every other check.
    text = f"See you Saturday. {start}{wrapper}{quote('https://club.top/login', safe='')}"
    case = scan(f"From: Anna <anna@shop.example>\nSubject: Hello\n\n{text}\n".encode(), offline=True)
    assert [u.domain for u in case.urls if u.flags] in (["club.top"], [])


@pytest.mark.parametrize("before", ["", " ", "\n", "\n  ", "\t ", "\r\n    ", " \n ", "\n \t "])
@pytest.mark.parametrize("after", ["", " ", "\n  "])
@pytest.mark.parametrize("link", ["https:/paypa1-login.top/x", r"https:\\paypa1-login.top/x", "//paypa1-login.top/x", "https:paypa1-login.top/x",
                                  "https://paypa1-login.top/x"])
def test_a_link_on_a_line_of_its_own_in_a_tag_is_read(before, after, link):
    page = f'<a href="{before}{link}{after}">here</a>'
    assert weight(page) == 20
    found = urlscan.collect_urls("", page)[0]
    assert len(found) == 1 and list(found.values()) == [["here"]]


def test_google_links_full_of_spaces_take_no_time():
    page = "".join(f'<a href="https:/www.google.com/url?q=https:/h{i}.top/{chr(0x3000) * 1300}y">x</a>' for i in range(1100))
    within(6, lambda: read_links(page))


OUTLOOK = "nam01.safelinks.protection.outlook.com/?url="


@pytest.mark.parametrize("start, spaces", [
    ("\n https://" + OUTLOOK + quote("https://" + OUTLOOK + quote("https://" + OUTLOOK, safe=""), safe=""), 700),
    ("\n https://" + OUTLOOK + quote("https://" + OUTLOOK + quote("https://" + OUTLOOK, safe=""), safe=""), 100),
    ("\n https://" + OUTLOOK + quote("https://" + OUTLOOK, safe=""), 300),
    ("https:///" + OUTLOOK + quote("https://" + OUTLOOK, safe=""), 300),
    ("https:\\\\" + OUTLOOK + quote("https://" + OUTLOOK, safe=""), 300),
    ("https:/\\" + OUTLOOK + quote("https://" + OUTLOOK, safe=""), 300),
    ("https:/" + OUTLOOK + quote("https://" + OUTLOOK, safe=""), 300)])
def test_links_wrapped_more_than_once_take_no_time(start, spaces):
    page = many(lambda i: f'<a href="{start}https:/h{i}.top/{chr(0x3000) * spaces}y">x</a>', 1_480_000)
    found = within(2.3, lambda: urlscan.collect_urls("", page))[0]
    assert any(analyze_url(url).domain == "h7.top" for url in list(found)[:20])


@pytest.mark.parametrize("start", ["https://", "\n https://", "https:/", "https:///", "https:\\\\"])
def test_forwarded_links_full_of_backslashes_take_no_time(start):
    page = many(lambda i: f'<a href="{start}{OUTLOOK}https:/h{i}.top/{(chr(92) + chr(0x3000)) * 700}y">x</a>', 1_480_000)
    found = within(1.8, lambda: urlscan.collect_urls("", page))[0]
    assert any(analyze_url(url).domain == "h7.top" for url in list(found)[:20])


def test_links_wrapped_more_than_once_lead_to_the_same_place():
    for wide in ("", "\u3000" * 5, "'x\\ <b>\"", "%25&a=b#c", "+%2B%zz%e3"):
        link = f"https://club.top/a?b={wide}y"
        once = "https://" + OUTLOOK + quote(link, safe="")
        thrice = "https://" + OUTLOOK + quote("https://" + OUTLOOK + quote(once, safe=""), safe="")
        assert urlscan.unwrap_safe_link(thrice) == urlscan.unwrap_safe_link(once) == follow(thrice).end
        assert not re.search(r"""[\s<>"'\\]""", urlscan.unwrap_safe_link(thrice))


@pytest.mark.parametrize("name", ["paypal.com" + "\u200c" * 9000 + ".evil.top", "paypal.com" + "\u3000" * 9000 + ".evil.top"])
@pytest.mark.parametrize("start", ["https://", r"https:\\", "https://" + "a" * 9000 + "@"])
def test_the_end_of_a_long_name_is_always_shown(name, start):
    info = analyze_url(f"{start}{name}/a b" + " c" * 9000)
    assert re.search(r"[.\]]evil(\.|\[\.\])top/", info.defanged) and len(info.defanged) < 30_000
    assert not re.search(r"""[\s<>"']""", info.defanged) and is_sensitive_link(info.url) and not may_ask_to_open(info.url)


def test_a_check_of_time_allows_for_a_busy_machine_only(monkeypatch):
    def tries(*seconds, busy=1):
        clock = iter([at for took in seconds for at in (0, took)])
        monkeypatch.setitem(globals(), "how_busy", lambda: busy)
        monkeypatch.setattr(time, "process_time", lambda: next(clock))
        return within(2, lambda: "done")
    assert tries(1) == tries(9, 1) == tries(9, 9, 1) == tries(3, busy=2) == "done"
    for slow in (lambda: tries(3, 3, 3), lambda: tries(9, 9, 9, busy=2)):
        with pytest.raises(AssertionError):
            slow()


def test_a_google_link_is_decoded_no_more_often_than_a_browser_does():
    link = "https://www.google.com/url?q=h%09ttps://paypal.com%255C@paypa1-login.top/x"
    assert analyze_url(link).domain == "paypa1-login.top"

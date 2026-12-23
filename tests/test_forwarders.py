"""Big companies' forwarding pages (google.com/url?q=...) open any site. The site behind counts."""

import base64
import html
import time
from urllib.parse import quote

import pytest

from threadline import feeds, redirects
from threadline.models import case_from_dict
from threadline.open_link import targets
from threadline.privacy import model_text
from threadline.scanner import scan
from threadline.sms import scan_sms
from threadline.urlscan import GOOGLE_COPY, HIDES_TARGET, analyze_url, bare_links, extract_urls, unwrap_safe_link

REAL = "https://paypa1-login.example/verify?a=1&b=2"
Q = quote(REAL, safe="")
BING = "a1" + base64.urlsafe_b64encode(REAL.encode()).decode().rstrip("=")


def google(url, param="q", host="www.google.com", more="&sa=D&usg=AOvVaw2dHdLaBDQAhB6lB6A0Sybo"):
    return f"https://{host}/url?{param}={quote(url, safe='')}{more}"


FORWARDERS = {
    "google q": google(REAL),
    "google url": google(REAL, "url"),
    "google without www": google(REAL, host="google.com"),
    "google http": google(REAL).replace("https:", "http:", 1),
    "google capitals": google(REAL).replace("www.google.com", "WWW.Google.COM"),
    "google dot at the end": google(REAL, host="www.google.com."),
    "google port": google(REAL, host="www.google.com:443"),
    "google country": google(REAL, host="www.google.ca"),
    "google country, two parts": google(REAL, host="google.co.uk"),
    "google country, com first": google(REAL, host="www.google.com.br"),
    "google maps": google(REAL, host="maps.google.com"),
    "google search result": f"https://www.google.com/url?sa=t&q=cheap+shoes&url={Q}&usg=x",
    "google search for a site": f"https://www.google.com/url?sa=t&q=shoes.example&url={Q}&usg=x",
    "google letter code in the page": google(REAL).replace("/url", "/%75rl"),
    "google amp": "https://www.google.com/amp/s/" + REAL[8:],
    "google amp country": "https://google.co.jp/amp/s/" + REAL[8:],
    "google amp letter code": "https://google.com/amp/s/%70aypa1-login.example/verify?a=1&b=2",
    "youtube": f"https://www.youtube.com/redirect?event=video&q={Q}",
    "facebook": f"https://l.facebook.com/l.php?u={Q}&h=AT0",
    "facebook phone": f"https://lm.facebook.com/l.php?u={Q}",
    "facebook main site": f"https://www.facebook.com/l.php?u={Q}",
    "instagram": f"https://l.instagram.com/?u={Q}&e=AT0",
    "bing": f"https://www.bing.com/ck/a?!&&p=012ba5&ptn=3&u={BING}&ntb=1",
    "linkedin": f"https://www.linkedin.com/redir/redirect?url={Q}&urlhash=x",
    "linkedin safety": f"https://www.linkedin.com/safety/go?url={Q}&trk=x",
    "tumblr": f"https://t.umblr.com/redirect?z={Q}&t=x",
    "steam": f"https://steamcommunity.com/linkfilter/?url={Q}",
    "steam u": f"https://steamcommunity.com/linkfilter/?u={Q}",
    "duckduckgo": f"https://duckduckgo.com/l/?uddg={Q}",
    "slack": f"https://slack-redir.net/link?url={Q}",
    "google adverts": f"https://adclick.g.doubleclick.net/pcs/click?x&&adurl=//{quote(REAL[8:], safe='')}",
    "encoded twice": google(quote(REAL, safe="")),
    "encoded three times": google(quote(quote(REAL, safe=""), safe="")),
    "every letter encoded": "https://www.google.com/url?q=" + "".join(f"%{ord(c):02x}" for c in REAL),
    "google in google": google(google(REAL)),
    "facebook in google in outlook": "https://nam01.safelinks.protection.outlook.com/?url="
        + quote(google(f"https://l.facebook.com/l.php?u={Q}"), safe=""),
    "google amp of google": "https://www.google.com/amp/s/" + google(REAL)[8:],
}


@pytest.mark.parametrize("name", FORWARDERS)
def test_the_site_behind_is_found_and_judged(name):
    url = FORWARDERS[name]
    assert unwrap_safe_link(url) == REAL
    for body in ("Pay your parking fine: " + url, f'<p>Pay your <a href="{html.escape(url)}">parking fine</a></p>'):
        kind = "html" if "<" in body else "plain"
        case = scan(f"From: City <a@mail.example>\nContent-Type: text/{kind}\n\n{body}", offline=True)
        assert [u.domain for u in case.urls] == ["paypa1-login.example"]
        assert any("impersonates" in flag for flag in case.urls[0].flags)
    assert [u.url for u in scan_sms("Parking fine: " + url, offline=True).urls] == [REAL]


@pytest.mark.parametrize("url", [
    # Pages of these companies that send nobody on
    "https://www.google.com/search?q=" + Q, "https://www.google.com/maps?q=" + Q, "https://www.google.com/url",
    "https://www.google.com/url?q=", "https://www.google.com/url?q=cheap+shoes", "https://www.google.com/url?sa=t&usg=x",
    "https://www.google.com/amp/", "https://www.youtube.com/watch?v=abc&q=" + Q, "https://www.facebook.com/sharer.php?u=" + Q,
    "https://www.linkedin.com/shareArticle?url=" + Q, "https://www.bing.com/search?q=" + Q,
    "https://docs.google.com/url?q=" + Q, "https://sites.google.com/url?q=" + Q,
    "https://www.bing.com/ck/a?u=a1%FF%FF", "https://www.bing.com/ck/a?u=" + BING[2:],
    # Only web links
    google("javascript:alert(1)"), google("file:///etc/passwd"), google("ftp://files.example/a"), google("https://"),
    google("https://[broken"), google("mailto:jo@home.example"),
    # Somebody else's site that looks like one of them
    google(REAL, host="www.google.example"), google(REAL, host="google.com.evil.example"), google(REAL, host="mygoogle.com"),
    google(REAL, host="google.co"), google(REAL, host="www.google.com@evil.example"), google(REAL, host="me@www.google.com"),
    "https://evil.example/url?q=" + Q, "https://evil.example/google.com/url?q=" + Q])
def test_anything_else_stays_as_it_is(url):
    assert unwrap_safe_link(url) == url


def deep(times):
    url = REAL
    for _ in range(times):
        url = google(url)
    return url


@pytest.mark.parametrize("url", [
    f"https://www.google.com/url?q={Q}&url=https%3A%2F%2Fwww.riverclub.ca", f"https://www.google.com/url?q=https://riverclub.ca&q={Q}",
    f"https://l.facebook.com/l.php?u=https://riverclub.ca&u={Q}", deep(8),
    "https://www.google.com/url?q=https://good.github.io/&url=https://evil.github.io/",
    "https://www.google.com/url?" + "a=1&" * 300 + "q=" + Q, "https://www.google.com/url?a=" + "a" * 20_000 + "&q=" + Q])
def test_a_forwarder_nobody_can_read_is_a_warning(url):
    assert HIDES_TARGET in analyze_url(unwrap_safe_link(url)).flags
    assert any(f.weight >= 10 for f in scan_sms("Parking fine: " + url, offline=True).findings if f.category == "url")


HONEST = ["https://www.riverclub.ca/minutes", "https://docs.google.com/document/d/abc/edit", "https://www.cbc.ca/news/1.23"]


@pytest.mark.parametrize("real", HONEST)
@pytest.mark.parametrize("wrap", [
    google, lambda u: google(u, host="www.google.ca"),
    lambda u: "https://l.facebook.com/l.php?u=" + quote(u, safe="")])
def test_an_honest_forwarded_link_is_not_a_warning(real, wrap):
    for text in ("the minutes", real, wrap(real)):
        body = f'<p>Here are <a href="{html.escape(wrap(real))}">{html.escape(text)}</a></p>'
        case = scan("From: River Club <news@riverclub.ca>\nContent-Type: text/html\n\n" + body, offline=True)
        assert [(u.url, u.flags) for u in case.urls] == [(real, [])], text


@pytest.mark.parametrize("words", ["", "Your account is locked: ", "Unpaid parking ticket, pay today: "])
@pytest.mark.parametrize("name", ["google q", "facebook", "bing", "google in google"])
def test_a_forwarded_link_reads_the_same_as_the_plain_one(words, name):
    plain, hidden = (scan_sms(words + link, offline=True) for link in (REAL, FORWARDERS[name]))
    assert hidden.score == plain.score and [f.title for f in hidden.findings] == [f.title for f in plain.findings]


COPIES = ["https://www.google.com/amp/s/news.example/a", "https://google.co.jp/amp/s/news.example/a",
          "https://www.google.ca/amp/s/news.example/a", "https://www.google.ca/amp/news.example/a",
          google("https://www.google.com/amp/s/news.example/a"), "https://google.com/%61mp/s/news.example/a",
          "https://google.com/amp/s/" + google("https://news.example/a")[8:],
          "https://nam01.safelinks.protection.outlook.com/?url=" + quote("https://google.ca/amp/s/news.example/a", safe="")]


def link_weight(case):
    return sum(f.weight for f in case.findings if f.category == "url")


@pytest.mark.parametrize("url", COPIES)
def test_a_google_copy_of_a_page_is_a_small_sign(url):
    """As much as a short link: noted, never a warning by itself."""
    short = link_weight(scan_sms("See https://bit.ly/abc", offline=True))
    head = "From: a@b.example\nContent-Type: text/{}\n\n"
    page = f'<a href="{html.escape(url)}">the news</a>'
    for case in (scan_sms("See " + url, offline=True), scan_sms("See " + url[8:], offline=True) if "/url?" not in url[:40] else None,
                 scan(head.format("plain") + "See " + url, offline=True), scan(head.format("html") + page, offline=True)):
        if case and "safelinks" not in url:
            assert [u.domain for u in case.urls] == ["news.example"]
            assert GOOGLE_COPY in case.urls[0].flags and link_weight(case) in (short, short + 5) and case.score < 20
    assert "google" not in model_text("See " + url)


def test_a_google_copy_and_the_plain_link_are_listed_once():
    page = f'<a href="{COPIES[0]}">https://news.example/a</a> or <a href="https://news.example/a">here</a>'
    case = scan("From: a@b.example\nContent-Type: text/html\n\n" + page, offline=True)
    assert [(u.url, u.flags) for u in case.urls] == [("https://news.example/a", [GOOGLE_COPY])]


def test_other_forwarders_and_googles_own_pages_are_no_sign():
    for url in (google("https://news.example/a"), "https://l.facebook.com/l.php?u=https%3A%2F%2Fnews.example%2Fa",
                "https://www.google.ca/maps", "https://www.google.ca/amp/", "https://news.example/amp/s/a.example"):
        assert link_weight(scan_sms("See " + url, offline=True)) == 0, url


def test_a_link_without_https_is_read_too():
    for link in ("google.com/url?q=" + REAL, "www.google.com/url?q=" + Q, "l.facebook.com/l.php?u=" + Q):
        # "&b=2" belongs to Google's own address where the link isn't encoded.
        assert [u.domain for u in scan_sms("Pay here: " + link, offline=True).urls] == ["paypa1-login.example"], link
    assert bare_links("see google.com/maps") == ["https://google.com/maps"]


def test_a_forwarded_link_that_lies_about_where_it_goes_is_caught():
    page = f'<a href="{html.escape(google("https://evil.example/x"))}">https://www.paypal.com/</a>'
    case = scan("From: a@b.example\nContent-Type: text/html\n\n" + page, offline=True)
    assert any("link text shows paypal.com but points to evil.example" in flag for u in case.urls for flag in u.flags)


def test_everything_after_the_scan_works_with_the_real_site(monkeypatch):
    case = scan("From: a@b.example\n\nPay: " + FORWARDERS["google q"], offline=True)
    assert [u.url for u in targets(case.urls, 3)] == [REAL]                 # what the sandbox opens
    assert [u.url for u in case_from_dict(case.to_dict()).urls] == [REAL]    # a saved scan
    assert case.highlights and REAL in case.body_preview and REAL in case.highlights
    assert "google" not in model_text("Pay: " + FORWARDERS["google q"])     # what the AI reads
    asked = []
    monkeypatch.setattr(feeds, "check", lambda links: asked.extend(links) or {})
    scan("From: a@b.example\n\nPay: " + FORWARDERS["google q"], offline=True)
    assert asked == [REAL]


def test_a_chain_that_stops_on_a_forwarder_is_judged_by_the_site_behind():
    trace = {"start_url": "https://news.example/a", "final_url": FORWARDERS["google q"], "hops": [], "redirects": 1,
             "stopped": "landed", "cross_domain": True}
    for start in ("https://news.example/a", "https://www.google.com/share/a"):
        found = redirects.redirect_findings({**trace, "start_url": start, "cross_domain": "news" in start})
        assert any(f.title == "Redirect lands on a suspicious site" and "paypa1-login.example" in f.detail for f in found)
        assert redirects.landing_domain({**trace, "cross_domain": "news" in start}) == "paypa1-login.example"


def test_links_already_plain_are_listed_as_before():
    assert extract_urls("See https://www.google.com/maps and " + REAL) == [("https://www.google.com/maps", ""), (REAL, "")]


@pytest.mark.parametrize("url", [
    "https://www.google.com/url?q=" + "%25" * 33_000, "https://www.google.com/url?" + "q=https://a.example&" * 5_000,
    "https://www.google.com/amp/s/" + "a." * 50_000, "https://www.google.com/amp/" + "%2F" * 33_000,
    "https://www.google.com/amp/s/" + "www.google.com/amp/s/" * 4_700, "https://www.bing.com/ck/a?u=a1" + "A" * 100_000,
    "google.com/url?" * 6_600, "google" + ".com" * 25_000, "https://" + "%61" * 33_000 + ".google.com/url?q=x"])
def test_long_hostile_links_are_quick(url):
    start = time.process_time()
    analyze_url(unwrap_safe_link(url))
    extract_urls(url, f'<a href="{url}">{url}</a>')
    model_text(url)
    assert time.process_time() - start < 2

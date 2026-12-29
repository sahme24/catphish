"""Big companies' forwarding pages (google.com/url?q=...) open any site. The site behind counts."""

import base64
import html
import json
import time
from urllib.parse import quote

import pytest

from threadline import ai, feeds, redirects
from threadline.agent import allowed_domains
from threadline.models import case_from_dict
from threadline.open_link import targets
from threadline.privacy import _looks_personal, is_sensitive_link, model_text
from threadline.scanner import scan
from threadline.sms import scan_sms
from threadline.urlscan import GOOGLE_COPY, HIDES_TARGET, analyze_url, bare_links, extract_urls, follow, unwrap_safe_link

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
    "google search for a name": f"https://www.google.com/url?sa=t&q=river+club&url={Q}&usg=x",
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
    assert follow(url).end == REAL and not follow(url).hidden
    sent = unwrap_safe_link(url)        # what is opened, looked up and shown
    for body in ("Pay your parking fine: " + url, f'<p>Pay your <a href="{html.escape(url)}">parking fine</a></p>'):
        kind = "html" if "<" in body else "plain"
        case = scan(f"From: City <a@mail.example>\nContent-Type: text/{kind}\n\n{body}", offline=True)
        assert [(u.url, u.domain, u.goes_to) for u in case.urls] == [(sent, "paypa1-login.example", REAL)]
        assert any("impersonates" in flag for flag in case.urls[0].flags)
    assert [(u.url, u.domain) for u in scan_sms("Parking fine: " + url, offline=True).urls] == [(sent, "paypa1-login.example")]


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
    assert follow(url) == (url, (url,), False, False)


@pytest.mark.parametrize("value", [
    "https:\\\\evil.example\\x", "https:/evil.example/x", "https:evil.example/x", "https:///evil.example/x", "\\\\evil.example/x",
    "https://evil.example\\.paypal.com/x", "https://evil.example\\@paypal.com/x", " https://evil.exa\tmple/x", "HTTPS://evil.example/x"])
def test_an_address_is_read_the_way_a_browser_reads_it(value):
    assert analyze_url(google(value)).domain == "evil.example"


def test_a_copy_of_google_before_a_backslash_is_not_google():
    url = "https://evil\\.google.com/url?q=" + Q
    assert follow(url).end == url.replace("\\", "/")


def deep(times):
    url = REAL
    for _ in range(times):
        url = google(url)
    return url


@pytest.mark.parametrize("url", [
    f"https://www.google.com/url?q={Q}&url=https%3A%2F%2Fwww.riverclub.ca", f"https://www.google.com/url?q=https://riverclub.ca&q={Q}",
    f"https://l.facebook.com/l.php?u=https://riverclub.ca&u={Q}", deep(8),
    "https://www.google.com/url?q=https://good.github.io/&url=https://evil.github.io/",
    # Next to a link anybody can read, one that nobody can
    google("https://riverclub.ca") + "&url=https%3A%2F%2F%5Bbroken", google("https://[broken") + "&url=" + Q,
    "https://www.google.com/url?q=paypal.com&q=evil.example",
    # Next to a whole link, a site without https
    f"https://steamcommunity.com/linkfilter/?url=evil.example&u={Q}", f"https://www.google.com/url?url={Q}&q=evil.example/x",
    f"https://www.google.com/url?url={Q}&q=/amp/s/evil.example/x", f"https://www.google.com/url?url={Q}&q=evil%25252Eexample",
    f"https://l.facebook.com/l.php?u={Q}&u=3232235777", f"https://www.google.com/url?url={Q}&q=3232235777",
    # Up a folder: another page than it seems
    "https://www.google.com/amp/s/www.paypal.com/../../../url?q=" + Q, "https://www.google.com/amp/s/paypal.com/%2E%2e/%2e./x",
    "https://www.google.com/x/../url?q=" + Q, "https://www.facebook.com/a/../l.php?u=" + Q,
    "https://www.google.com/url?" + "a=1&" * 300 + "q=" + Q, "https://www.google.com/url?a=" + "a" * 20_000 + "&q=" + Q])
def test_a_forwarder_nobody_can_read_is_a_warning(url):
    assert HIDES_TARGET in analyze_url(url).flags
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
        assert all(u.flags == [] and (u.goes_to or u.url) == real for u in case.urls), text
        assert case.urls[0].url == wrap(real)


@pytest.mark.parametrize("words", ["", "Your account is locked: ", "Unpaid parking ticket, pay today: "])
@pytest.mark.parametrize("name", ["google q", "facebook", "bing", "google in google"])
def test_a_forwarded_link_reads_the_same_as_the_plain_one(words, name):
    plain, hidden = (scan_sms(words + link, offline=True) for link in (REAL, FORWARDERS[name]))
    links = [[(f.title, f.weight) for f in case.findings if f.category == "url"] for case in (plain, hidden)]
    assert links[0] == links[1] and links[0][0][1] == 20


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
    for case in (scan_sms("See " + url, offline=True), scan_sms("See " + url[8:], offline=True) if "google.com/amp" in url else None,
                 scan(head.format("plain") + "See " + url, offline=True), scan(head.format("html") + page, offline=True)):
        if case and "safelinks" not in url:
            assert [u.domain for u in case.urls] == ["news.example"]
            assert GOOGLE_COPY in case.urls[0].flags and link_weight(case) in (short, short + 5) and case.score < 20
    assert "google" not in model_text("See " + url)


def test_a_google_copy_and_the_plain_link_are_one_sign():
    page = f'<a href="{COPIES[0]}">https://news.example/a</a> or <a href="https://news.example/a">here</a>'
    case = scan("From: a@b.example\nContent-Type: text/html\n\n" + page, offline=True)
    assert [(u.url, u.flags) for u in case.urls] == [(COPIES[0], [GOOGLE_COPY]), ("https://news.example/a", [])]
    assert link_weight(case) == 10


def test_other_forwarders_and_googles_own_pages_are_no_sign():
    for url in (google("https://news.example/a"), "https://l.facebook.com/l.php?u=https%3A%2F%2Fnews.example%2Fa",
                "https://www.google.ca/maps", "https://www.google.ca/amp/", "https://news.example/amp/s/a.example"):
        assert link_weight(scan_sms("See " + url, offline=True)) == 0, url


def test_a_link_without_https_is_read_too():
    for link in ("google.com/url?q=" + REAL, "www.google.com/url?q=" + Q, "l.facebook.com/l.php?u=" + Q):
        # "&b=2" belongs to Google's own address where the link isn't encoded.
        assert "paypa1-login.example" in [u.domain for u in scan_sms("Pay here: " + link, offline=True).urls], link
    assert bare_links("see google.com/maps") == ["https://google.com/maps"]


def test_a_forwarded_link_that_lies_about_where_it_goes_is_caught():
    page = f'<a href="{html.escape(google("https://evil.example/x"))}">https://www.paypal.com/</a>'
    case = scan("From: a@b.example\nContent-Type: text/html\n\n" + page, offline=True)
    assert any("link text shows paypal.com but points to evil.example" in flag for u in case.urls for flag in u.flags)


def test_everything_after_the_scan_keeps_the_link_as_it_was_sent(monkeypatch):
    sent = FORWARDERS["google q"]
    case = scan("From: a@b.example\n\nPay: " + sent, offline=True)
    assert [u.url for u in targets(case.urls, 3)] == [sent]                 # what the sandbox opens
    assert case_from_dict(case.to_dict()).urls == case.urls                 # a saved scan
    assert sent in case.body_preview and sent in case.highlights
    # An investigation starts at the link in the message, never at the one inside it.
    assert allowed_domains(case.to_dict()) == ["google.com"]
    assert "google" not in model_text("Pay: " + FORWARDERS["google q"])     # what the AI reads
    asked = []
    monkeypatch.setattr(feeds, "check", lambda links: asked.extend(links) or {})
    scan("From: a@b.example\n\nPay: " + FORWARDERS["google q"], offline=True)
    assert asked == [sent, REAL]        # our own copies of the scam lists: nothing is sent


def test_a_chain_that_stops_on_a_forwarder_is_judged_by_the_site_behind():
    trace = {"start_url": "https://news.example/a", "final_url": FORWARDERS["google q"], "hops": [], "redirects": 1,
             "stopped": "landed", "cross_domain": True}
    # The scan already counted it if the message had the same forwarder.
    found = redirects.redirect_findings({**trace, "start_url": FORWARDERS["google url"], "cross_domain": False})
    assert not any(f.weight for f in found)
    for start in ("https://news.example/a", "https://www.google.com/share/a"):
        found = redirects.redirect_findings({**trace, "start_url": start, "cross_domain": "news" in start})
        assert any(f.title == "Redirect lands on a suspicious site" and "paypa1-login.example" in f.detail for f in found)
        assert redirects.landing_domain({**trace, "cross_domain": "news" in start}) == "paypa1-login.example"


def test_links_already_plain_are_listed_as_before():
    assert extract_urls("See https://www.google.com/maps and " + REAL) == [("https://www.google.com/maps", ""), (REAL, "")]


@pytest.mark.parametrize("url", [
    "https://www.google.com/url?url=https://a.example&q=" + "a" * 60_000 + ".", "https://www.google.com/url?q=" + "%25" * 33_000, "https://www.google.com/url?" + "q=https://a.example&" * 5_000,
    "https://www.google.com/amp/s/" + "a." * 50_000, "https://www.google.com/amp/" + "%2F" * 33_000,
    "https://www.google.com/amp/s/" + "www.google.com/amp/s/" * 4_700, "https://www.bing.com/ck/a?u=a1" + "A" * 100_000,
    "google.com/url?" * 6_600, "google" + ".com" * 25_000, "https://" + "%61" * 33_000 + ".google.com/url?q=x"])
def test_long_hostile_links_are_quick(url):
    start = time.process_time()
    analyze_url(url)
    is_sensitive_link(url)
    extract_urls(url, f'<a href="{url}">{url}</a>')
    model_text(url)
    assert time.process_time() - start < 2


def code(text):
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


# Every page and counter we can read, with the link to pass on to left open. Some
# without the long code of the real ones, which is personal by itself.
WRAPS = {name: (lambda u, url=url: url.replace(quote(Q, safe=""), quote(quote(u, safe=""), safe="")).replace(
    Q, quote(u, safe="")).replace(BING, "a1" + code(u))) for name, url in FORWARDERS.items() if Q in url or BING in url} | {
    "google amp": lambda u: "https://www.google.com/amp/s/" + u[8:],
    "amazon": lambda u: "https://a.r.us-east-1.awstrack.me/L0/" + quote(u, safe="") + "/1/0100/ab",
    "amazon, real": lambda u: "https://a.r.us-east-1.awstrack.me/L0/" + quote(u, safe="") + "/1/" + "0100018e9f1c" * 5 + "/ab",
    "postmark": lambda u: "https://click.pstmrk.it/3s/" + quote(u[8:], safe="") + "/ab/cd",
    "mailjet": lambda u: "https://xy.mjt.lu/lnk/AAA/1/bbb/" + code(u),
    "mandrill": lambda u: "https://mandrillapp.com/track/click/1/x?p=" + code(json.dumps({"p": json.dumps({"url": u})})),
}
PERSONAL = ["https://club.example/unsubscribe/4", "https://club.example/a?token=4", "https://club.example/a?to=jo@home.example",
            "https://club.example/reset-password", "https://club.example/" + "a1" * 20]
ONE_CLICK = ["https://club.example/rsvp/yes?m=48213", "https://club.example/leave/48213", "https://club.example/email/remove?c=8812",
             "https://club.example/approve/7731"]


@pytest.mark.parametrize("name", WRAPS)
def test_a_link_is_opened_as_it_was_sent_or_not_at_all(name):
    """No link is opened that wouldn't be without reading where it goes, and what
    is opened is never the address inside."""
    for real in ONE_CLICK + PERSONAL:
        url = WRAPS[name](real)
        assert follow(url, counters=True, unsure=True).end == real, url
        case = scan(f'From: a@b.example\nContent-Type: text/html\n\n<a href="{html.escape(url)}">Open</a>', offline=True)
        sent = unwrap_safe_link(url)
        assert [u.url for u in case.urls] == [sent] and case.urls[0].domain == ("mjt.lu" if name == "mailjet" else "club.example")
        assert [u.url for u in scan_sms("Open " + sent, offline=True).urls][0] == sent
        assert is_sensitive_link(url) or real not in PERSONAL
        assert _looks_personal(sent) <= is_sensitive_link(sent)      # what was skipped still is


def test_a_link_that_passes_on_to_a_personal_one_is_personal():
    """Also where the code hides it, and where only a page on the way is personal."""
    bing = WRAPS["bing"]
    for url in (WRAPS["mailjet"]("https://a.ca/otp/4"), bing("https://a.ca/otp/4"), bing("https://l.facebook.com/?otp=4&u=//a.ca/").replace("29rLm", "29r.Lm")):
        assert is_sensitive_link(url) and not _looks_personal(url), url
    assert not is_sensitive_link(WRAPS["mailjet"]("https://a.ca/map/4"))


def test_a_search_for_the_same_site_hides_nothing():
    url = f"https://www.google.com/url?sa=t&q=paypa1-login.example&url={Q}&usg=x"
    assert follow(url).end == REAL and not follow(url).hidden


def test_a_counter_with_two_places_is_not_read():
    bad, good = (code(json.dumps({"p": json.dumps({"url": u})})) for u in (REAL, "https://www.google.com/"))
    url = f"https://mandrillapp.com/track/click/1/paypa1-login.example?p={good}&p={bad}"
    assert follow(url, counters=True).end == url


def test_a_counter_that_goes_up_a_folder_is_not_read():
    url = "https://a.r.us-east-1.awstrack.me/L0/https:%2F%2Friverclub.ca%2F/1/../../../x"
    assert follow(url, counters=True).end == url


def test_a_text_that_names_a_company_is_judged_by_where_its_link_goes():
    link = "https://www.google.com/url?q=" + quote("https://account-review.example/x", safe="")
    case = scan_sms("PayPal: your account is limited. Verify now " + link, offline=True)
    assert case.score >= 20
    real = "https://www.google.com/url?q=" + quote("https://www.paypal.com/ca/home", safe="")
    assert scan_sms("PayPal: your receipt is ready " + real, offline=True).score < 20


def test_the_ai_is_told_which_link_was_opened():
    link = "https://www.google.com/url?q=" + quote("https://account-review.example/x", safe="")
    [line, *_] = ai._sandbox_lines([{"url": link, "landed_on": "google.com"}])
    assert model_text(line).startswith("- www.google[.]com landed on google.com")

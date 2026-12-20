"""Cloaking resistance: visit profiles, the residential proxy setting and its
redaction, the private-address guard with a proxy configured, and the
cloaking comparison.

Nothing here touches the internet. The browser is a small fake that behaves
like Chromium where it matters (every request goes through the context's
route handler before it is sent), and the proxy and target servers in the
redirect tests are real servers on localhost that must receive nothing.
"""

import re
import asyncio
import base64
import http.server
import logging
import threading

import pytest

import app as app_module
from threadline import ai, cloaking, profiles, proxy, redirects, sandbox
from threadline.models import BAD, WARN

SECRET_USER = "fake-user-aaaa"
SECRET_PASS = "fake-pass-bbbb!"
PROXY_ENV = {proxy.ENV_URL: "http://proxy.example.net:8080",
             proxy.ENV_USER: SECRET_USER, proxy.ENV_PASS: SECRET_PASS}


def set_proxy(monkeypatch, url="http://proxy.example.net:8080"):
    monkeypatch.setenv(proxy.ENV_URL, url)
    monkeypatch.setenv(proxy.ENV_USER, SECRET_USER)
    monkeypatch.setenv(proxy.ENV_PASS, SECRET_PASS)


def clear_proxy(monkeypatch):
    for name in (proxy.ENV_URL, proxy.ENV_USER, proxy.ENV_PASS):
        monkeypatch.delenv(name, raising=False)


# --------------------------------------------------------------- profiles

def test_no_profile_admits_to_being_headless():
    for profile in (profiles.DESKTOP, profiles.MOBILE):
        assert "headless" not in profile.user_agent.lower()
        assert "playwright" not in profile.user_agent.lower()


def test_mobile_profile_is_a_believable_iphone():
    options = profiles.context_options(profiles.MOBILE)
    assert "iPhone" in options["user_agent"]
    assert "Safari" in options["user_agent"]
    assert options["is_mobile"] is True
    assert options["has_touch"] is True
    assert options["device_scale_factor"] == 3.0
    assert options["viewport"]["width"] < 500


def test_desktop_profile_is_a_desktop():
    options = profiles.context_options(profiles.DESKTOP)
    assert "Windows" in options["user_agent"]
    assert options["is_mobile"] is False
    assert options["has_touch"] is False
    assert options["viewport"]["width"] >= 1280


def test_language_and_timezone_agree(monkeypatch):
    monkeypatch.delenv("REPORTIT_SANDBOX_LOCALE", raising=False)
    monkeypatch.delenv("REPORTIT_SANDBOX_TIMEZONE", raising=False)
    options = profiles.context_options(profiles.DESKTOP)
    assert options["locale"] == "en-US"
    assert profiles.request_headers(profiles.DESKTOP)["Accept-Language"] == "en-US,en;q=0.9"
    assert options["timezone_id"] == "America/New_York"

    # Matched to a UK proxy: the two settings move together.
    monkeypatch.setenv("REPORTIT_SANDBOX_LOCALE", "en-GB")
    monkeypatch.setenv("REPORTIT_SANDBOX_TIMEZONE", "Europe/London")
    options = profiles.context_options(profiles.MOBILE)
    assert options["locale"] == "en-GB"
    assert profiles.request_headers(profiles.MOBILE)["Accept-Language"] == "en-GB,en;q=0.9"
    assert options["timezone_id"] == "Europe/London"


def test_text_message_links_are_opened_as_a_phone_first():
    assert profiles.for_kind("sms") is profiles.MOBILE
    assert profiles.for_kind("email") is profiles.DESKTOP
    assert profiles.other(profiles.MOBILE) is profiles.DESKTOP
    assert profiles.other(profiles.DESKTOP) is profiles.MOBILE


def test_email_links_arrive_from_webmail_and_texts_send_no_referer():
    assert profiles.referer_for("email").startswith("https://mail.")
    assert profiles.referer_for("sms") == ""


def test_init_script_hides_webdriver_and_matches_the_user_agent():
    desktop = profiles.init_script(profiles.DESKTOP)
    mobile = profiles.init_script(profiles.MOBILE)
    assert "'webdriver', false" in desktop
    assert '"Win32"' in desktop
    assert '"iPhone"' in mobile
    assert '"Apple Computer, Inc."' in mobile
    # Safari has no navigator.userAgentData; Chrome does.
    assert "if (true) { fix('userAgentData', undefined); }" in mobile
    assert "if (false)" in desktop


def test_tracer_headers_match_the_browser_profile():
    headers = profiles.request_headers(profiles.MOBILE)
    assert headers["User-Agent"] == profiles.MOBILE.user_agent


def test_launch_args_turn_off_the_automation_flag():
    assert "--disable-blink-features=AutomationControlled" in sandbox._LAUNCH_ARGS


def test_profile_functions_reject_bad_input():
    with pytest.raises(ValueError):
        profiles.context_options("mobile")
    with pytest.raises(ValueError):
        profiles.init_script(None)
    with pytest.raises(ValueError):
        profiles.accept_language("")


# ---------------------------------------------------------- proxy config

def test_proxy_is_off_when_unset():
    assert proxy.load({}) is None
    assert proxy.load({proxy.ENV_URL: "   "}) is None


def test_proxy_from_separate_variables():
    config = proxy.load(PROXY_ENV)
    assert config.server == "http://proxy.example.net:8080"
    assert config.username == SECRET_USER
    assert config.password == SECRET_PASS
    assert config.for_playwright() == {"server": "http://proxy.example.net:8080",
                                       "username": SECRET_USER, "password": SECRET_PASS}


def test_proxy_credentials_in_the_url_are_moved_out_of_the_server():
    config = proxy.load({proxy.ENV_URL: "https://alice:p%40ss@gw.example.net:9000"})
    assert config.server == "https://gw.example.net:9000"
    assert config.username == "alice"
    assert config.password == "p@ss"


def test_separate_variables_win_over_the_url():
    config = proxy.load({proxy.ENV_URL: "http://old:creds@gw.example.net:9000",
                         proxy.ENV_USER: SECRET_USER, proxy.ENV_PASS: SECRET_PASS})
    assert config.username == SECRET_USER
    assert config.password == SECRET_PASS


def test_proxy_port_defaults_by_scheme():
    assert proxy.load({proxy.ENV_URL: "http://gw.example.net"}).server == \
        "http://gw.example.net:80"
    assert proxy.load({proxy.ENV_URL: "https://gw.example.net"}).server == \
        "https://gw.example.net:443"


def test_requests_proxy_url_escapes_the_credentials():
    config = proxy.ProxyConfig("http://gw.example.net:8080", "us er", "p@ss:word")
    url = config.for_requests()["https"]
    assert url == "http://us%20er:p%40ss%3Aword@gw.example.net:8080"


def test_invalid_proxy_settings_turn_it_off_without_echoing_them(caplog):
    caplog.set_level(logging.WARNING)
    for bad in ("socks5://" + SECRET_USER + ":" + SECRET_PASS + "@gw.example.net:1080",
                "ftp://gw.example.net", "http://:8080", "not a url",
                "http://gw.example.net:notaport"):
        assert proxy.load({proxy.ENV_URL: bad}) is None
    assert SECRET_PASS not in caplog.text
    assert SECRET_USER not in caplog.text


def test_proxy_repr_never_shows_the_credentials():
    config = proxy.load(PROXY_ENV)
    assert SECRET_PASS not in repr(config)
    assert SECRET_USER not in repr(config)
    assert SECRET_PASS not in str(config)


# -------------------------------------------------------------- redaction

def test_redact_removes_credentials_in_every_form():
    config = proxy.load(PROXY_ENV)
    text = ("connect failed for http://%s:%s@proxy.example.net:8080 (user %s, "
            "escaped %s)" % (SECRET_USER, SECRET_PASS, SECRET_USER,
                             "fake-pass-bbbb%21"))
    cleaned = proxy.redact(text, config)
    assert SECRET_USER not in cleaned
    assert SECRET_PASS not in cleaned
    assert "fake-pass-bbbb%21" not in cleaned
    assert "[redacted]" in cleaned
    assert re.search(r"\bproxy\.example\.net\b", cleaned)  # the useful part stays


def test_redact_strips_userinfo_from_any_url_even_without_config(monkeypatch):
    clear_proxy(monkeypatch)
    cleaned = proxy.redact("via https://someone:hunter22@other.example:3128/x")
    assert "hunter22" not in cleaned
    assert "someone" not in cleaned
    assert "other.example:3128" in cleaned


def test_redact_uses_the_environment_by_default(monkeypatch):
    set_proxy(monkeypatch)
    assert SECRET_PASS not in proxy.redact("oops " + SECRET_PASS)


def test_short_usernames_are_not_masked_everywhere():
    # Masking "bob" would mangle unrelated words; the password still goes.
    config = proxy.ProxyConfig("http://gw.example.net:8080", "bob", "longpassword")
    assert proxy.redact("bobcat longpassword", config) == "bobcat [redacted]"


# ------------------------------------------ the network guard with a proxy

def test_private_hosts_are_always_refused():
    assert sandbox.must_refuse(redirects.PRIVATE, via_proxy=False)
    assert sandbox.must_refuse(redirects.PRIVATE, via_proxy=True)
    assert not sandbox.must_refuse("", via_proxy=True)


def test_unresolvable_hosts_are_never_handed_to_the_proxy():
    # Without a proxy Chromium just fails to load it; with one the proxy
    # would resolve it on its side, so it is refused.
    assert not sandbox.must_refuse(redirects.NO_RESOLVE, via_proxy=False)
    assert sandbox.must_refuse(redirects.NO_RESOLVE, via_proxy=True)
    assert sandbox.must_refuse(redirects.MALFORMED, via_proxy=True)
    with pytest.raises(ValueError):
        sandbox.must_refuse(None, True)


class FakeRoute:
    def __init__(self, url):
        self.request = type("Request", (), {"url": url, "resource_type": "document"})()
        self.outcome = ""

    async def continue_(self):
        self.outcome = "continued"

    async def abort(self, reason=""):
        self.outcome = "aborted"


class FakeResponse:
    status = 200


class FakePage:
    """Chromium's order of events: the route handler sees each request
    BEFORE it is sent (directly or to the proxy)."""

    def __init__(self, context):
        self.context = context
        self.url = ""

    def on(self, event, handler):
        pass

    async def goto(self, url, **kwargs):
        self.context.goto_kwargs = kwargs
        if self.context.goto_error is not None:
            raise self.context.goto_error
        route = FakeRoute(url)
        await self.context.handler(route)
        self.context.routes.append((url, route.outcome))
        if route.outcome == "aborted":
            raise sandbox.PlaywrightError("net::ERR_BLOCKED_BY_CLIENT at " + url)
        self.context.sent.append(url)
        self.url = url
        return FakeResponse()

    frames = ()

    async def screenshot(self, **kwargs):
        return b"jpeg"


class FakeContext:
    def __init__(self, browser, options):
        self.browser = browser
        self.options = options
        self.handler = None
        self.init_scripts = []
        self.routes = []
        self.sent = []
        self.goto_kwargs = None
        self.goto_error = browser.goto_error

    async def add_init_script(self, script):
        self.init_scripts.append(script)

    async def route(self, pattern, handler):
        self.handler = handler

    async def new_page(self):
        return FakePage(self)

    async def close(self):
        pass


class FakeBrowser:
    def __init__(self, goto_error=None, context_error=None):
        self.contexts = []
        self.goto_error = goto_error
        self.context_error = context_error

    async def new_context(self, **options):
        if self.context_error is not None:
            raise self.context_error
        context = FakeContext(self, options)
        self.contexts.append(context)
        return context


@pytest.fixture(autouse=True)
def ask(monkeypatch):
    async def answer(page, note):
        if not isinstance(page, FakePage):
            await real(page, note)
            return
        words = "Welcome back, please sign in to continue"
        note({"title": "Sign in", "asks": [], "frames": 0, "urgent": "", "text": words, "html": f"<p>{words}</p>"})

    real = sandbox._ask
    monkeypatch.setattr(sandbox, "_ask", answer)


def needs_playwright():
    if not sandbox._PLAYWRIGHT_AVAILABLE:
        pytest.skip("playwright bindings are not installed here")


def test_guard_blocks_localhost_before_it_reaches_the_proxy(monkeypatch):
    needs_playwright()
    set_proxy(monkeypatch)
    browser = FakeBrowser()
    result = asyncio.run(sandbox.detonate(
        "http://127.0.0.1:8080/admin", timeout_ms=5000, browser=browser,
        profile=profiles.MOBILE, proxy=proxy.load()))
    context = browser.contexts[0]
    assert context.options["proxy"]["server"] == "http://proxy.example.net:8080"
    assert context.sent == []                      # nothing went to the proxy
    assert context.routes == [("http://127.0.0.1:8080/admin", "aborted")]
    assert result["error"] == "blocked: the link leads to a private network address"
    assert result["blocked_hosts"] == ["127.0.0.1"]
    assert result["via_proxy"] is True
    assert result["profile"] == "mobile"


def test_guard_blocks_the_cloud_metadata_address_through_the_proxy(monkeypatch):
    needs_playwright()
    set_proxy(monkeypatch)
    browser = FakeBrowser()
    result = asyncio.run(sandbox.detonate(
        "http://169.254.169.254/metadata/instance", timeout_ms=5000,
        browser=browser, proxy=proxy.load()))
    assert browser.contexts[0].sent == []
    assert result["blocked_hosts"] == ["169.254.169.254"]


def test_guard_refuses_a_host_it_cannot_resolve_when_proxied(monkeypatch):
    needs_playwright()
    set_proxy(monkeypatch)
    monkeypatch.setattr(sandbox, "host_problem", lambda host: redirects.NO_RESOLVE)
    browser = FakeBrowser()
    result = asyncio.run(sandbox.detonate(
        "https://rebind.example/", timeout_ms=5000, browser=browser,
        proxy=proxy.load()))
    assert browser.contexts[0].sent == []
    assert result["error"].startswith("blocked: the link's address could not be checked")


def test_guard_checks_every_hop_not_just_the_first(monkeypatch):
    # A redirect is a new request through the same handler: a public link
    # that forwards to a private address is stopped at the second hop.
    needs_playwright()
    set_proxy(monkeypatch)
    verdicts = {"public.example": "", "127.0.0.1": redirects.PRIVATE}
    monkeypatch.setattr(sandbox, "host_problem", lambda host: verdicts[host])
    seen = {}

    async def run():
        browser = FakeBrowser()
        original = FakePage.goto

        async def goto_with_redirect(page, url, **kwargs):
            response = await original(page, url, **kwargs)
            hop = FakeRoute("http://127.0.0.1/internal")
            await page.context.handler(hop)
            seen["hop"] = hop.outcome
            return response

        monkeypatch.setattr(FakePage, "goto", goto_with_redirect)
        monkeypatch.setattr(sandbox.asyncio, "sleep", _no_sleep)
        await sandbox.detonate("https://public.example/", timeout_ms=5000,
                               browser=browser, proxy=proxy.load())
        return browser

    browser = asyncio.run(run())
    assert browser.contexts[0].sent == ["https://public.example/"]
    assert seen["hop"] == "aborted"


_real_sleep = asyncio.sleep


async def _no_sleep(seconds, *args, **kwargs):
    await _real_sleep(0)


def test_public_page_goes_through_the_proxy_with_the_profile(monkeypatch):
    needs_playwright()
    set_proxy(monkeypatch)
    monkeypatch.setattr(sandbox, "host_problem", lambda host: "")
    monkeypatch.setattr(sandbox.asyncio, "sleep", _no_sleep)
    browser = FakeBrowser()
    result = asyncio.run(sandbox.detonate(
        "https://public.example/login", timeout_ms=5000, browser=browser,
        profile=profiles.MOBILE, proxy=proxy.load(),
        referer="https://mail.google.com/"))
    context = browser.contexts[0]
    assert context.sent == ["https://public.example/login"]
    assert context.options["proxy"] == {"server": "http://proxy.example.net:8080",
                                        "username": SECRET_USER, "password": SECRET_PASS}
    assert context.options["user_agent"] == profiles.MOBILE.user_agent
    assert context.options["is_mobile"] is True
    assert context.goto_kwargs["referer"] == "https://mail.google.com/"
    assert "'webdriver', false" in context.init_scripts[0]
    assert result["status"] == 200
    assert result["text_length"] > 0
    assert result["error"] == ""
    assert base64.b64decode(result["screenshot"]) == b"jpeg"


def test_direct_visit_has_no_proxy(monkeypatch):
    needs_playwright()
    browser = FakeBrowser()
    asyncio.run(sandbox.detonate("http://127.0.0.1/", timeout_ms=5000,
                                 browser=browser))
    assert "proxy" not in browser.contexts[0].options


def test_proxy_credentials_never_reach_the_result_or_the_log(monkeypatch, caplog):
    needs_playwright()
    set_proxy(monkeypatch)
    caplog.set_level(logging.DEBUG)
    leak = "net::ERR_PROXY_AUTH failed for http://%s:%s@proxy.example.net:8080" % (
        SECRET_USER, SECRET_PASS)
    page_fail = asyncio.run(sandbox.detonate(
        "https://public.example/", timeout_ms=5000,
        browser=FakeBrowser(goto_error=sandbox.PlaywrightError(leak)),
        proxy=proxy.load()))
    launch_fail = asyncio.run(sandbox.detonate(
        "https://public.example/", timeout_ms=5000,
        browser=FakeBrowser(context_error=RuntimeError(leak)), proxy=proxy.load()))
    everything = repr(page_fail) + repr(launch_fail) + caplog.text
    assert SECRET_PASS not in everything
    assert SECRET_USER not in everything
    assert "ERR_PROXY_AUTH" in page_fail["error"]


def test_detonate_rejects_a_bad_profile_or_proxy():
    with pytest.raises(ValueError):
        asyncio.run(sandbox.detonate("https://a.example/", profile="mobile"))
    with pytest.raises(ValueError):
        asyncio.run(sandbox.detonate("https://a.example/", proxy="http://p:1"))


# ------------------------------------- the redirect tracer with a proxy

class Recorder(http.server.BaseHTTPRequestHandler):
    hits = None

    def do_GET(self):
        self.hits.append((self.path, self.headers.get("Proxy-Authorization", "")))
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<html><body>landed</body></html>")

    def log_message(self, *args):
        pass


def start_server(hits):
    handler = type("Handler", (Recorder,), {"hits": hits})
    server = http.server.HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_tracer_never_sends_a_private_target_to_the_proxy(monkeypatch):
    proxy_hits, target_hits = [], []
    proxy_server = start_server(proxy_hits)
    target = start_server(target_hits)
    try:
        set_proxy(monkeypatch, "http://127.0.0.1:%d" % proxy_server.server_address[1])
        for url in ("http://127.0.0.1:%d/secret" % target.server_address[1],
                    "http://169.254.169.254/latest/meta-data/",
                    "http://no-such-host.invalid/"):
            trace = redirects.trace_redirects(url, budget_s=3.0)
            assert trace["stopped"] in ("blocked", "error")
    finally:
        proxy_server.shutdown()
        target.shutdown()
        proxy_server.server_close()
        target.server_close()
    assert proxy_hits == []
    assert target_hits == []


def test_tracer_uses_the_proxy_for_public_hosts(monkeypatch):
    # Positive control for the test above: a public host does go through
    # the proxy, authenticated, so "nothing reached the proxy" means the
    # guard stopped it rather than the proxy never being used.
    proxy_hits = []
    proxy_server = start_server(proxy_hits)
    try:
        set_proxy(monkeypatch, "http://127.0.0.1:%d" % proxy_server.server_address[1])
        monkeypatch.setattr(redirects, "host_problem", lambda host: "")
        trace = redirects.trace_redirects("http://public.example/start", budget_s=3.0,
                                          profile=profiles.MOBILE)
    finally:
        proxy_server.shutdown()
        proxy_server.server_close()
    assert trace["stopped"] == "landed"
    assert proxy_hits[0][0] == "http://public.example/start"
    expected = base64.b64encode((SECRET_USER + ":" + SECRET_PASS).encode()).decode()
    assert proxy_hits[0][1] == "Basic " + expected
    assert SECRET_PASS not in repr(trace)


def test_tracer_failure_through_the_proxy_does_not_leak_credentials(monkeypatch):
    # Nothing listens on port 9 of localhost: the proxy connection fails.
    set_proxy(monkeypatch, "http://127.0.0.1:9")
    monkeypatch.setattr(redirects, "host_problem", lambda host: "")
    trace = redirects.trace_redirects("http://public.example/", budget_s=3.0)
    assert trace["stopped"] == "error"
    assert SECRET_PASS not in repr(trace)
    assert SECRET_USER not in repr(trace)


def test_text_message_links_are_traced_as_a_phone(monkeypatch):
    seen = {}

    def fake_trace(url, profile=None, **kwargs):
        seen["profile"] = profile
        return {}

    monkeypatch.setattr(redirects, "trace_redirects", fake_trace)
    redirects.trace_url("https://a.example/", "sms")
    assert seen["profile"] is profiles.MOBILE
    redirects.trace_url("https://a.example/")
    assert seen["profile"] is profiles.DESKTOP


# ------------------------------------------------------- the visit plan

def test_visit_plan_without_a_proxy_compares_phone_and_desktop(monkeypatch):
    clear_proxy(monkeypatch)
    first, second = app_module._visit_plan("sms")
    assert first == (profiles.MOBILE, None)
    assert second == (profiles.DESKTOP, None)
    first, second = app_module._visit_plan("email")
    assert first == (profiles.DESKTOP, None)
    assert second == (profiles.MOBILE, None)


def test_visit_plan_with_a_proxy_compares_victim_and_scanner(monkeypatch):
    set_proxy(monkeypatch)
    first, second = app_module._visit_plan("sms")
    assert first[0] is profiles.MOBILE
    assert first[1] is not None and first[1].server == "http://proxy.example.net:8080"
    assert second == (profiles.DESKTOP, None)


# ------------------------------------------------- the cloaking comparison

def visit(landed_on="evil-login.example", title="Sign in to your account",
          credentials=False, text_length=900, status=200, error="",
          bot_blocked=False, profile="mobile", via_proxy=False, final_url=None):
    result = sandbox._blank_result()
    result.update({
        "landed_on": landed_on,
        "final_url": final_url or ("https://" + landed_on + "/"),
        "title": title,
        "has_password_field": credentials,
        "credential_fields": ["password"] if credentials else [],
        "text_length": text_length,
        "status": status,
        "error": error,
        "bot_blocked": bot_blocked,
        "profile": profile,
        "via_proxy": via_proxy,
    })
    return result


URL = "hxxps://evil-login[.]example/"


def test_login_for_phones_and_google_for_scanners_is_cloaking():
    victim = visit(credentials=True, profile="mobile", via_proxy=True)
    scanner = visit(landed_on="google.com", title="Google", profile="desktop")
    finding = cloaking.compare(victim, scanner, URL)
    assert finding.severity == BAD
    assert finding.title == cloaking.FINDING_TITLE
    assert finding.weight >= 25
    assert re.search(r"\bgoogle\.com\b", finding.detail)
    assert "a phone on a home internet connection" in finding.detail
    assert "a desktop browser from our server" in finding.detail


def test_order_of_the_two_visits_does_not_matter():
    victim = visit(credentials=True)
    scanner = visit(landed_on="google.com", title="Google", profile="desktop")
    assert cloaking.compare(scanner, victim, URL).severity == BAD


def test_login_for_one_and_a_404_for_the_other_is_cloaking():
    victim = visit(credentials=True)
    scanner = visit(title="404 Not Found", status=404, text_length=20, profile="desktop")
    finding = cloaking.compare(victim, scanner, URL)
    assert finding.severity == BAD
    assert "404" in finding.detail


def test_login_for_one_and_an_error_title_for_the_other_is_cloaking():
    victim = visit(credentials=True)
    scanner = visit(title="Page Not Found", profile="desktop")
    assert cloaking.compare(victim, scanner, URL).severity == BAD


def test_login_for_one_and_a_different_real_site_for_the_other_is_a_warning():
    victim = visit(credentials=True)
    scanner = visit(landed_on="some-blog.example", title="My recipes", profile="desktop")
    finding = cloaking.compare(victim, scanner, URL)
    assert finding.severity == WARN
    assert "some-blog.example" in finding.detail


def test_blank_page_on_the_same_site_is_only_a_warning():
    # Could be a slow render on that one visit, so it counts for less.
    victim = visit(credentials=True)
    scanner = visit(title="", text_length=0, profile="desktop")
    finding = cloaking.compare(victim, scanner, URL)
    assert finding.severity == WARN


def test_same_page_for_everyone_is_not_cloaking():
    assert cloaking.compare(visit(credentials=True), visit(credentials=True,
                            profile="desktop"), URL) is None
    assert cloaking.compare(visit(), visit(profile="desktop"), URL) is None


def test_a_banks_layout_difference_is_not_cloaking():
    # Desktop homepage has a login box, the phone layout a "Log in" button:
    # same site, both real pages. Flagging this would cry wolf on real banks.
    desktop = visit(landed_on="bank.example", title="Bank", credentials=True,
                    profile="desktop")
    phone = visit(landed_on="bank.example", title="Bank", credentials=False)
    assert cloaking.compare(desktop, phone, URL) is None


def test_phones_sent_to_the_app_store_is_not_cloaking():
    desktop = visit(landed_on="bank.example", credentials=True, profile="desktop")
    phone = visit(landed_on="google.com", title="Bank app - Apps on Google Play",
                  final_url="https://play.google.com/store/apps/details?id=x")
    assert cloaking.compare(desktop, phone, URL) is None
    iphone = visit(landed_on="apple.com", title="Bank on the App Store",
                   final_url="https://apps.apple.com/app/id1")
    assert cloaking.compare(desktop, iphone, URL) is None


def test_failed_or_blocked_visits_are_not_compared():
    victim = visit(credentials=True)
    for broken in (visit(error="timeout", profile="desktop"),
                   visit(error="skipped", landed_on="", profile="desktop"),
                   visit(bot_blocked=True, profile="desktop"),
                   visit(landed_on="", profile="desktop")):
        assert cloaking.compare(victim, broken, URL) is None
        assert cloaking.compare(broken, victim, URL) is None


def test_unread_page_is_not_mistaken_for_a_blank_one():
    victim = visit(credentials=True)
    unread = visit(title="", text_length=None, profile="desktop")
    assert cloaking.compare(victim, unread, URL) is None


def test_no_form_but_one_visitor_sent_to_a_decoy_is_a_warning():
    real = visit(landed_on="prize-claim.example", title="Claim your parcel")
    decoy = visit(landed_on="google.com", title="Google", profile="desktop")
    finding = cloaking.compare(real, decoy, URL)
    assert finding.severity == WARN
    assert finding.weight == 10


def test_no_form_and_two_ordinary_sites_is_silent():
    a = visit(landed_on="news.example", title="News")
    b = visit(landed_on="news-mobile.example", title="News", profile="desktop")
    assert cloaking.compare(a, b, URL) is None


def test_compare_rejects_a_non_text_url():
    with pytest.raises(ValueError):
        cloaking.compare(visit(), visit(), None)
    with pytest.raises(ValueError):
        cloaking.summarize("not a result")


def test_second_look_reaches_the_ai_brief_without_proxy_details(monkeypatch):
    set_proxy(monkeypatch)
    first = visit(credentials=True, via_proxy=True)
    first["url"] = "https://evil-login.example/"
    first["second_look"] = cloaking.second_look_summary(
        visit(landed_on="google.com", title="Google", profile="desktop"))
    text = "\n".join(ai._sandbox_lines([first]))
    assert "second visit as a desktop browser from our server" in text
    assert "landed on google.com" in text
    assert "no credential form" in text
    assert SECRET_PASS not in text and SECRET_USER not in text
    assert "proxy.example.net" not in text


def test_real_browser_through_a_proxy_never_reaches_a_private_address(monkeypatch):
    # End to end in real Chromium: a page fetched through a (local, fake)
    # proxy tries to open a WebSocket and load an image on localhost. The
    # page itself arrives through the proxy, proving the proxy is in use;
    # the private requests must never arrive at all.
    if not sandbox.is_available():
        pytest.skip("Chromium is not installed here")
    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            port = self.server.server_address[1]
            page = ("<html><body>a page with enough text to read<img src="
                    "'http://127.0.0.1:%d/img-private'><script>new WebSocket("
                    "'ws://127.0.0.1:%d/ws-private');</script></body></html>"
                    % (port, port)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(page)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    real_check = sandbox.host_problem

    def host_problem(host):
        if host == "public.example":
            return ""
        return real_check(host)

    monkeypatch.setattr(sandbox, "host_problem", host_problem)
    config = proxy.ProxyConfig("http://127.0.0.1:%d" % server.server_address[1],
                               SECRET_USER, SECRET_PASS)
    try:
        result = asyncio.run(sandbox.detonate(
            "http://public.example/", timeout_ms=10000, profile=profiles.MOBILE,
            proxy=config))
    finally:
        server.shutdown()
        server.server_close()
    assert hits == ["http://public.example/"]
    assert result["blocked_hosts"] == ["127.0.0.1"]
    assert result["via_proxy"] is True


# ------------------------------------------- the second look in a real scan

class _Case:
    def __init__(self, kind="sms"):
        self.kind = kind
        self.findings = []


def _target(name):
    from threadline.models import UrlInfo
    return UrlInfo(url="https://" + name + "/", domain=name,
                   defanged="hxxps://" + name + "/", flags=[])


def _install_fake_visits(monkeypatch, second_result):
    calls = []

    async def fake(url, timeout_ms=0, browser=None, profile=None, proxy=None,
                   referer=""):
        calls.append({"url": url, "profile": profile, "proxy": proxy,
                      "timeout_ms": timeout_ms})
        return second_result
    monkeypatch.setattr(app_module.sandbox, "detonate_bounded", fake)
    return calls


def test_second_look_is_skipped_when_the_budget_is_spent(monkeypatch):
    calls = _install_fake_visits(monkeypatch, visit(landed_on="google.com"))
    case = _Case()
    first = {0: visit(credentials=True)}
    asyncio.run(app_module._second_look(case, [_target("evil-login.example")], first,
                                        None, (profiles.DESKTOP, None), 1.0))
    assert calls == []
    assert case.findings == []
    assert first[0]["second_look"] is None


def test_second_look_adds_a_cloaking_finding(monkeypatch):
    scanner_view = visit(landed_on="google.com", title="Google", profile="desktop")
    calls = _install_fake_visits(monkeypatch, scanner_view)
    case = _Case()
    first = {0: visit(credentials=True)}
    asyncio.run(app_module._second_look(case, [_target("evil-login.example")], first,
                                        None, (profiles.DESKTOP, None), 15.0))
    assert len(calls) == 1
    assert calls[0]["profile"] is profiles.DESKTOP
    assert calls[0]["proxy"] is None
    assert calls[0]["timeout_ms"] <= 15000
    assert [f.title for f in case.findings] == [cloaking.FINDING_TITLE]
    assert first[0]["second_look"]["landed_on"] == "google.com"


def test_second_look_only_revisits_pages_that_loaded(monkeypatch):
    calls = _install_fake_visits(monkeypatch, visit())
    monkeypatch.setattr(app_module, "_CLOAKING_MAX_URLS", 2)
    targets = [_target("a.example"), _target("b.example"), _target("c.example"),
               _target("d.example")]
    first = {0: visit(error="timeout"), 1: visit(bot_blocked=True),
             2: visit(), 3: visit()}
    asyncio.run(app_module._second_look(_Case(), targets, first, None,
                                        (profiles.DESKTOP, None), 15.0))
    assert [c["url"] for c in calls] == ["https://c.example/", "https://d.example/"]


def test_second_look_can_be_turned_off(monkeypatch):
    calls = _install_fake_visits(monkeypatch, visit())
    monkeypatch.setattr(app_module, "_CLOAKING_ON", False)
    asyncio.run(app_module._second_look(_Case(), [_target("a.example")], {0: visit()},
                                        None, (profiles.DESKTOP, None), 15.0))
    monkeypatch.setattr(app_module, "_CLOAKING_ON", True)
    monkeypatch.setattr(app_module, "_CLOAKING_MAX_URLS", 0)
    asyncio.run(app_module._second_look(_Case(), [_target("a.example")], {0: visit()},
                                        None, (profiles.DESKTOP, None), 15.0))
    assert calls == []

"""Tests for threadline/redirects.py.

No mocking: the pure parts (page parsing, turning a trace into findings)
get hand-built input, and the safety checks run for real against
addresses that need no internet (localhost, the cloud metadata IP, and
the reserved .invalid domain, which never resolves anywhere).
"""

import contextlib
import gzip
import http.client
import http.server
import os
import socket
import threading
import time
import zlib

import pytest
from urllib3.response import HTTPResponse

from threadline import redirects, reputation
from threadline.models import INFO, WARN


def make_trace(start, final, hops, stopped="landed", cross_domain=True):
    # Builds the same dict shape trace_redirects returns, so the findings
    # logic can be tested without any network.
    count = 0
    for hop in hops:
        if hop["next"] != "":
            count = count + 1
    return {"start_url": start, "final_url": final, "hops": hops,
            "redirects": count, "stopped": stopped, "error": "",
            "cross_domain": cross_domain}


def hop(url, kind, next_url, status=302):
    return {"url": url, "status": status, "kind": kind, "next": next_url}


def raises_value_error(func, *args, **kwargs):
    # Same check as the try/except blocks in test_sandbox.py, written once:
    # True only if calling func with these arguments raises ValueError.
    try:
        func(*args, **kwargs)
    except ValueError:
        return True
    return False


def titles(findings):
    names = []
    for f in findings:
        names.append(f.title)
    return names


# ----------------------------------------------------------- page_redirect

def test_meta_refresh_is_found():
    # Phishing kits use a meta refresh precisely because some scanners only
    # follow 3xx headers; missing it would let the real destination hide.
    html = '<html><head><meta http-equiv="refresh" content="0; url=https://evil.example/login"></head></html>'
    assert redirects.page_redirect(html, "https://start.example/") == ("meta", "https://evil.example/login")


def test_meta_refresh_with_attributes_in_either_order():
    # Attribute order is the author's choice; a parser that only accepts
    # http-equiv first is trivially dodged by swapping them.
    html = "<meta content='3;URL=/next' http-equiv='Refresh'>"
    assert redirects.page_redirect(html, "https://start.example/a/b") == ("meta", "https://start.example/next")


def test_script_location_redirect_is_found():
    # window.location is the other common hidden redirect, and relative
    # targets must resolve against the page they came from.
    html = "<script>window.location.href = '/pay';</script>"
    assert redirects.page_redirect(html, "https://start.example/x") == ("script", "https://start.example/pay")


def test_location_replace_is_found():
    # location.replace() also erases the hop from the back button, which is
    # exactly why scam pages favour it.
    html = '<script>location.replace("https://other.example/")</script>'
    assert redirects.page_redirect(html, "https://start.example/") == ("script", "https://other.example/")


def test_meta_refresh_wins_over_script():
    # A meta refresh fires even with JavaScript off, so it is what every
    # visitor actually gets; reporting the script target instead would
    # name the wrong landing page.
    html = ('<meta http-equiv="refresh" content="0;url=https://meta.example/">'
            '<script>location.href="https://script.example/"</script>')
    assert redirects.page_redirect(html, "https://start.example/")[0] == "meta"


def test_ordinary_page_has_no_redirect():
    # Most pages don't redirect; a false positive here would invent hops.
    html = "<html><body><a href='https://elsewhere.example'>link</a></body></html>"
    assert redirects.page_redirect(html, "https://start.example/") == ("", "")


def test_spaces_and_order_in_a_meta_refresh_do_not_hide_it():
    for content in ("0;url=/next", " 5 ; url = '/next'", "'0; url=/next'", "url=/next",
                    '" 0 url=/next"', ";url=/next"):
        for equiv in ("refresh", '"refresh"', "' refresh'", " refresh"):
            html = "<meta http-equiv=%s content=%s>" % (equiv, content)
            assert redirects.page_redirect(html, "https://a.example/x") == (
                "meta", "https://a.example/next"), html


@pytest.mark.parametrize("html", [
    "<meta http-equiv=refresh content=" + " " * 60_000 + ">",
    "<meta http-equiv=refresh content=0" + " " * 60_000 + ">",
    "<meta http-equiv=" + " " * 60_000 + ">",
    "<meta " * 10_000,
])
def test_a_page_built_to_be_slow_to_read_is_not(html):
    start = time.perf_counter()
    assert redirects.page_redirect(html, "https://a.example/") == ("", "")
    assert time.perf_counter() - start < 1


def test_an_address_nothing_can_open_is_skipped():
    broken = "<script>location='http://[x'</script>"
    good = "<script>location='https://b.example/'</script>"
    assert redirects.page_redirect(broken + good, "https://a.example/") == (
        "script", "https://b.example/")
    # With nothing usable, or too many to try, the trace must not call it clean.
    assert raises_value_error(redirects.page_redirect, broken, "https://a.example/")
    assert raises_value_error(redirects.page_redirect, broken * 5000 + good, "https://a.example/")


def test_page_redirect_rejects_bad_input():
    # Passing bytes or a non-web base URL is a programming mistake, and
    # urljoin would quietly produce nonsense from it rather than failing.
    assert raises_value_error(redirects.page_redirect, b"<html>", "https://start.example/")
    assert raises_value_error(redirects.page_redirect, "<html>", "ftp://start.example/")


# ------------------------------------------------------------ host safety

def test_localhost_is_refused():
    # The server fetching http://localhost on an attacker's behalf would
    # expose internal services; this is the core safety rule.
    assert redirects.host_problem("localhost") == redirects.PRIVATE


def test_cloud_metadata_address_is_refused():
    # 169.254.169.254 is where Azure (and other clouds) hand out machine
    # credentials. A link pointing there must never be fetched.
    assert redirects.host_problem("169.254.169.254") == redirects.PRIVATE


def test_private_lan_address_is_refused():
    # 10.x, 172.16-31.x and 192.168.x are other machines on the private
    # network the server sits on.
    assert redirects.host_problem("10.0.0.5") == redirects.PRIVATE
    assert redirects.host_problem("192.168.1.1") == redirects.PRIVATE


def test_unresolvable_domain_is_reported_as_such():
    # A dead link is an ordinary outcome, not a safety stop, so it gets its
    # own reason and must not be confused with PRIVATE.
    assert redirects.host_problem("no-such-host.invalid") == redirects.NO_RESOLVE


def test_host_problem_rejects_empty_and_wrong_type():
    # An empty or non-string host can only come from a bug upstream, and
    # getaddrinfo("") would resolve to the local machine.
    assert raises_value_error(redirects.host_problem, "")
    assert raises_value_error(redirects.host_problem, None)


def test_private_server_is_never_contacted():
    # The strongest form of the safety rule: a real server listening on
    # localhost must receive zero requests, proving the check happens
    # BEFORE any connection rather than after.
    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = "http://127.0.0.1:%d/secret" % server.server_address[1]
        trace = redirects.trace_redirects(url)
    finally:
        server.shutdown()
        server.server_close()
    assert hits == []
    assert trace["stopped"] == "blocked"


# ---------------------------------------------------------- trace_redirects

@pytest.fixture
def slow_server(monkeypatch):
    """Sends `first` at once, then one byte every 0.1 s for as long as anyone
    listens, with `later` in place of the 18th byte. Silent if `later` is None."""
    listener = socket.create_server(("127.0.0.1", 0))
    stop = threading.Event()
    port = listener.getsockname()[1]

    def serve(first, later=b"a"):
        def run():
            try:
                client, _ = listener.accept()
                with client:
                    client.recv(4096)
                    client.sendall(first)
                    sent = 0
                    while not stop.wait(0.1):
                        sent = sent + 1
                        if later is not None:
                            client.sendall(later if sent == 18 else b"a")
            except OSError:
                pass
        threading.Thread(target=run, daemon=True).start()
        return port

    # The local server stands in for a public one.
    monkeypatch.setattr(redirects, "host_problem", lambda host: "")
    monkeypatch.setattr(redirects, "public_ip", lambda host, port: "127.0.0.1")
    monkeypatch.setattr(redirects, "_usual_port", lambda url: True)
    yield serve
    stop.set()
    listener.close()


SLOW = {
    "status": (b"HTTP/1.1 2", "timeout", None),
    "headers": (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Slow: ", "timeout", None),
    # The page was reached; only its text never finished.
    "body": (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>", "unfinished", 200),
}


@pytest.mark.parametrize("through_proxy", [False, True])
@pytest.mark.parametrize("stage", SLOW)
def test_a_slow_server_cannot_outlast_the_budget(slow_server, monkeypatch, stage, through_proxy):
    # Each byte arrives well inside the per-read timeout, so only the limit on
    # the whole trace can end this.
    first, stopped, status = SLOW[stage]
    port = slow_server(first)
    url = "http://slow.example:%d/" % port
    if through_proxy:
        monkeypatch.setenv("REPORTIT_SANDBOX_PROXY_URL", "http://127.0.0.1:%d" % port)
        url = "http://slow.example/"
    threads = threading.active_count()
    start = time.perf_counter()
    trace = redirects.trace_redirects(url, budget_s=1.0)
    assert time.perf_counter() - start < 3
    assert (trace["stopped"], trace["hops"][0]["status"]) == (stopped, status)
    assert threading.active_count() <= threads


META = b"<meta http-equiv=refresh content='0; url=https://hidden.example/reset?token=1'>"


@pytest.mark.parametrize("head", [
    b"Content-Type: text/html\r\n\r\n" + META,
    b"Content-Type: text/html\r\nContent-Length: 9000\r\n\r\n" + META,
    b"Content-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n"
    + b"%x\r\n" % len(META) + META + b"\r\n",
    b"Content-Type: text/html\r\n\r\n<script>location='https://hidden.example/reset?token=1'</script>"])
def test_a_redirect_counts_even_if_the_page_never_finishes(slow_server, head):
    port = slow_server(b"HTTP/1.1 200 OK\r\n" + head)
    trace = redirects.trace_redirects("http://slow.example:%d/" % port, budget_s=1.0)
    assert trace["hops"][0]["next"] == "https://hidden.example/reset?token=1"
    assert trace["redirects"] == 1 and trace["stopped"] != "landed"


@pytest.mark.parametrize("head, later", [
    ("\r\n%s", "a"),
    ("Content-Length: 9000\r\n\r\n%s", "a"),
    # The bytes after the redirect read as a chunk size that never ends, so no
    # text arrives and only closing the connection stops the wait.
    ("Transfer-Encoding: chunked\r\n\r\n50\r\n%-80s\r\n", "a"),
    # Held back until most of the time has gone.
    ("\r\n", "%s"),
    # The same, after a script whose address nothing can open.
    ("\r\n<script>try{location='http://[x'}catch(e){}</script>", "%s")])
def test_a_page_that_never_ends_cannot_hide_where_it_leads(slow_server, head, later):
    # The slow page has to leave time to open the next one, or the site it
    # leads to is never checked.
    class Landing(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    landing = http.server.HTTPServer(("127.0.0.1", 0), Landing)
    threading.Thread(target=landing.serve_forever, daemon=True).start()
    target = "http://hidden.example:%d/pay" % landing.server_port
    meta = "<meta http-equiv=refresh content='0; url=%s'>" % target
    page = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n" + head
    port = slow_server(page.replace("%s", meta).replace("%-80s", meta.ljust(80)).encode(),
                       later.replace("%s", meta).encode())
    threads = threading.active_count()
    try:
        trace = redirects.trace_redirects("http://slow.example:%d/" % port, budget_s=3.0)
    finally:
        landing.shutdown()
        landing.server_close()
    # Browsers follow the tag only once the page ends, so it isn't certain.
    assert (trace["stopped"], trace["final_url"]) == ("unfinished", target)
    assert trace["hops"][-1]["status"] == 200
    assert threading.active_count() <= threads


def test_an_unusable_charset_does_not_stop_the_trace(slow_server):
    port = slow_server(b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=idna\r\n\r\n" + META)
    trace = redirects.trace_redirects("http://slow.example:%d/" % port, budget_s=1.0)
    assert trace["hops"][0]["next"] == "https://hidden.example/reset?token=1"


def test_the_page_behind_a_redirect_is_not_read(slow_server):
    # Only where it sends us matters. Reading the page would let it be any size,
    # and this one never ends.
    port = slow_server(b"HTTP/1.1 302 Found\r\nLocation: mailto:a@b.example\r\n\r\n<p>")
    start = time.perf_counter()
    trace = redirects.trace_redirects("http://slow.example:%d/" % port, budget_s=4.0)
    assert (trace["stopped"], trace["hops"][0]["next"]) == ("not_web", "mailto:a@b.example")
    assert time.perf_counter() - start < 2


@pytest.mark.parametrize("status, headers, body", [
    (302, {"Location": "/end"}, b""), (302, {"Location": "/end"}, b"moved"),
    (200, {"Content-Type": "text/html"}, b"<meta http-equiv=refresh content='0; url=/end'>")])
def test_a_server_that_takes_one_connection_at_a_time_can_answer_every_step(
        monkeypatch, status, headers, body):
    """It waits for us to hang up before it answers anyone else."""
    class Page(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"    # keeps connections open

        def do_GET(self):
            first = self.path == "/"
            self.send_response(status if first else 200)
            for name, value in (headers if first else {}).items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body) if first else 0))
            self.end_headers()
            self.wfile.write(body if first else b"")

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(redirects, "host_problem", lambda host: "")
    monkeypatch.setattr(redirects, "public_ip", lambda host, port: "127.0.0.1")
    monkeypatch.setattr(redirects, "_usual_port", lambda url: True)
    try:
        trace = redirects.trace_redirects("http://slow.example:%d/" % server.server_port, budget_s=3.0)
    finally:
        server.shutdown()
        server.server_close()
    assert trace["stopped"] == "landed" and trace["final_url"].endswith("/end")


def test_a_redirect_with_a_huge_packed_page_is_never_unpacked(slow_server, monkeypatch):
    packed = gzip.compress(b"a" * 1_000_000)
    port = slow_server(b"HTTP/1.1 302 Found\r\nLocation: mailto:a@b.example\r\n"
                       b"Content-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(packed) + packed)
    unpacked = []
    read = HTTPResponse.read
    stream = HTTPResponse.stream
    monkeypatch.setattr(HTTPResponse, "read", lambda *a, **k: unpacked.append(1) or read(*a, **k))
    monkeypatch.setattr(HTTPResponse, "stream", lambda *a, **k: unpacked.append(1) or stream(*a, **k))
    trace = redirects.trace_redirects("http://slow.example:%d/" % port)
    assert (trace["stopped"], unpacked) == ("not_web", [])


@pytest.fixture
def follow(monkeypatch):
    """Trace a page given as raw bytes. Every other address has an ordinary one."""
    listener = socket.create_server(("127.0.0.1", 0))
    pages = []

    def run():
        while True:
            try:
                client, _ = listener.accept()
            except OSError:
                return
            # We may stop reading before the whole page is sent.
            with client, contextlib.suppress(OSError):
                ok = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>Pay here"
                first = b"GET / " in client.recv(4096)
                client.sendall(pages[0] if first else ok)
                if first and pages[1]:
                    client.recv(1)    # go quiet until we hang up

    def trace(head, body=b"", quiet=False, version=b"1.1"):
        pages[:] = [b"HTTP/" + version + b" " + head + b"\r\nConnection: close\r\n\r\n" + body, quiet]
        return redirects.trace_redirects("http://page.example:%d/" % listener.getsockname()[1])

    threading.Thread(target=run, daemon=True).start()
    monkeypatch.setattr(redirects, "host_problem", lambda host: (
        redirects.PRIVATE if host == "169.254.169.254" else ""))
    monkeypatch.setattr(redirects, "public_ip", lambda host, port: "127.0.0.1")
    monkeypatch.setattr(redirects, "_usual_port", lambda url: True)
    yield trace
    listener.close()


HTML = b"\r\nContent-Type: text/html"
TO_PAY = b"<meta http-equiv=refresh content='0; url=/pay'>"
# Larger than the part of a page we read.
PADDING = b"<!--" + b" " * redirects._PAGE_BYTES + b"-->"


@pytest.mark.parametrize("head, body, kind", [
    (b"404 Not Found" + HTML, TO_PAY, "meta"),
    (b"403 Forbidden" + HTML, b"<script>location='/pay'</script>", "script"),
    (b"503 Busy" + HTML, TO_PAY, "meta"),
    (b"302 Found" + HTML, TO_PAY, "meta"),    # with no Location, browsers show the page
    (b"200 OK" + HTML, TO_PAY + PADDING, "meta"),
    (b"200 OK" + HTML + b"; charset=windows-1252", b"caf\xe9" + TO_PAY, "meta"),
    (b"200 OK" + HTML + b"; charset=UTF-8", b"<script charset=gbk></script>" + TO_PAY, "meta"),
    (b"200 OK" + HTML + b"; charset=utf-8", "caf\u00e9".encode() + TO_PAY, "meta"),
    (b"200 OK" + HTML + b"\r\nContent-Encoding: gzip", gzip.compress(TO_PAY, mtime=0), "meta"),
    (b"200 OK" + HTML + b"\r\nRefresh: 0; url=/pay", b"<p>", "header"),
    (b"404 Not Found" + HTML + b"\r\nRefresh: 0;/pay", b"", "header")])
def test_a_redirect_in_any_page_is_followed(follow, head, body, kind):
    trace = follow(head, body)
    assert trace["hops"][0]["kind"] == kind
    assert trace["stopped"] == "landed" and trace["final_url"].endswith("/pay")
    assert "Redirect hidden in page code" in titles(redirects.redirect_findings(trace))


@pytest.mark.parametrize("head, body, reason", [
    (b"200 OK" + HTML, PADDING + TO_PAY, redirects.TOO_LONG),
    (b"404 Not Found" + HTML, PADDING + TO_PAY, redirects.TOO_LONG),
    (b"200 OK" + HTML + b"\r\nContent-Encoding: br", b"\x0b\x02\x80<p>\x03", redirects.UNREADABLE),
    (b"200 OK" + HTML + b"\r\nContent-Encoding: gzip, br", b"\x0b\x02\x80<p>\x03", redirects.UNREADABLE),
    (b"200 OK" + HTML + b"\r\nContent-Encoding: gzip", b"not gzip", redirects.UNREADABLE),
    (b"200 OK" + HTML + b"\r\nTransfer-Encoding: chunked ",
     b"3\r\n<me\r\n%x\r\n%s\r\n0\r\n\r\n" % (len(TO_PAY) - 3, TO_PAY[3:]), redirects.UNREADABLE),
    (b"302 Found\r\nLocation: http://[x", b"", redirects.UNREADABLE),
    (b"200 OK" + HTML + b"\r\nRefresh: 0; url=http://[x", b"<p>", redirects.UNCLEAR),
    (b"404 Not Found" + HTML, b"<meta http-equiv=refresh content='0; url=http://[x'>", redirects.UNREADABLE),
    # Browsers wait for the real reply after one of these.
    (b"103 Early Hints", b"HTTP/1.1 302 Found\r\nLocation: /pay\r\n\r\n", redirects.UNCLEAR),
    # A chunk that ends in a bare line feed. Browsers read on past it.
    (b"200 OK" + HTML + b"\r\nTransfer-Encoding: chunked",
     b"5\r\n<p>hi\n2f\r\n" + TO_PAY + b"\r\n0\r\n\r\n", redirects.UNREADABLE),
    # Taking two characters off there would leave a size of 0, which ends the page.
    (b"200 OK" + HTML + b"\r\nTransfer-Encoding: chunked",
     b"5\r\n<p>hi\n30\r\n" + TO_PAY.ljust(48) + b"\r\n0\r\n\r\n", redirects.UNREADABLE),
    (b"200 OK" + HTML + b"\r\nTransfer-Encoding: chunked",
     b"0x0\r\n\r\n" + TO_PAY, redirects.UNREADABLE),
    # It stops before the empty line that ends the page.
    (b"200 OK" + HTML + b"\r\nTransfer-Encoding: chunked", b"5\r\n<p>hi\r\n0\r\n", redirects.UNREADABLE),
    (b"200 OK" + HTML + b"\r\nTransfer-Encoding: chunked", b"0\r\nX: y\r\n", redirects.UNREADABLE),
    # Our libraries disagree about these lengths, and browsers ignore them.
    (b"200 OK" + HTML + b"\r\nContent-Length: +0", TO_PAY, redirects.UNREADABLE),
    (b"404 Not Found" + HTML + b"\r\nContent-Length: 0_0", TO_PAY, redirects.UNREADABLE)])
def test_a_page_we_cannot_read_in_full_is_never_called_the_end(follow, head, body, reason):
    # It may lead somewhere else, so the check didn't finish.
    trace = follow(head, body)
    assert (trace["stopped"], trace["error"], trace["redirects"]) == ("unfinished", reason, 0)


@pytest.mark.parametrize("body, stopped", [
    (TO_PAY, "unfinished"), (TO_PAY + b"<script>location='/other'</script>", "unfinished"),
    (b"<script>location='/pay'</script>", "landed")])
@pytest.mark.parametrize("head", [b"", b"\r\nContent-Length: 900", b"\r\nTransfer-Encoding: chunked"])
def test_a_refresh_tag_in_a_page_still_loading_is_not_the_whole_story(follow, head, body, stopped):
    # Browsers run scripts at once, but wait for the whole page before they act
    # on the tag. If the page breaks off, they never do.
    if b"chunked" in head:
        body = b"%x\r\n%s\r\n" % (len(body), body)
    trace = follow(b"200 OK" + HTML + head, body, quiet=True)
    assert trace["final_url"].endswith("/pay") and trace["stopped"] == stopped


def test_chunks_in_an_old_reply_are_not_undone(follow):
    # Browsers show the sizes as part of the page, so the page goes on after the 0.
    trace = follow(b"200 OK" + HTML + b"\r\nTransfer-Encoding: chunked",
                   b"0\r\n\r\n" + TO_PAY, version=b"1.0")
    assert (trace["stopped"], trace["error"]) == ("unfinished", redirects.UNREADABLE)


def test_a_long_page_that_unpacks_to_nothing_is_given_up_on(follow, monkeypatch):
    got = []
    read1 = http.client.HTTPResponse.read1
    monkeypatch.setattr(http.client.HTTPResponse, "read1", lambda *args: (
        got.append(read1(*args)) or got[-1]))
    empty = b"\x78\x01" + b"\x00\x00\x00\xff\xff" * 400_000
    trace = follow(b"200 OK" + HTML + b"\r\nContent-Encoding: deflate", empty)
    assert trace["stopped"] == "unfinished"
    assert len(b"".join(got)) < 3 * redirects._PAGE_BYTES


@pytest.mark.parametrize("head, body", [
    (b"\r\nContent-Encoding: made-up", TO_PAY),
    (b"\r\nTransfer-Encoding: chunked", b"%x\r\n%s\r\n" % (len(TO_PAY), TO_PAY)),
    (b"\r\nTransfer-Encoding: chunked", b"%x\r\n%s\r\n0\r\n" % (len(TO_PAY), TO_PAY)),
    (b"\r\nContent-Length: 5, 5", b"<p>hi<script>location='/pay'</script>"),
    (b"\r\nContent-Length: 900", b"<script>location='/pay'</script>"),
    (b"\r\nContent-Length: 900", TO_PAY)])
def test_a_redirect_in_a_broken_page_leaves_the_check_unfinished(follow, head, body):
    # A browser may show an error instead, or the page without going there.
    trace = follow(b"200 OK" + HTML + head, body)
    assert trace["final_url"].endswith("/pay")
    assert (trace["stopped"], trace["error"]) == ("unfinished", redirects.UNCLEAR)


def test_a_stray_space_after_an_encoding_hides_no_redirect(follow):
    # Whether we can unpack it depends on the version of urllib3.
    trace = follow(b"200 OK" + HTML + b"\r\nContent-Encoding: gzip ", gzip.compress(TO_PAY))
    assert trace["stopped"] == "unfinished" or trace["final_url"].endswith("/pay")


def test_only_one_plain_content_encoding_is_taken_at_its_word(follow):
    # Our library would unpack this one, and a browser would not.
    body = zlib.compress(gzip.compress(TO_PAY))
    trace = follow(b"200 OK" + HTML + b"\r\nContent-Encoding: gzip, identity", body)
    assert trace["stopped"] == "unfinished"


@pytest.mark.parametrize("head, body", [
    (b"200 OK" + HTML, b"<p>Hello"),
    (b"200 OK" + HTML, b"a" * redirects._PAGE_BYTES),
    (b"200 OK" + HTML + b"\r\nContent-Length: 900", b"<p>closed early"),
    (b"200 OK" + HTML + b"\r\nContent-Encoding: gzip", gzip.compress(b"<p>Hello", mtime=0)),
    (b"200 OK" + HTML + b"\r\nContent-Encoding: identity", b"<p>Hello"),
    (b"200 OK" + HTML + b"\r\nTransfer-Encoding: chunked", b"3\r\n<p>\r\n0\r\n\r\n"),
    (b"200 OK" + HTML + b"\r\nTransfer-Encoding: chunked", b"0003  ;a=b\r\n<p>\r\n0\r\nX: y\r\n\r\n"),
    (b"200 OK" + HTML + b"\r\nTransfer-Encoding: chunked", b"0" * 40 + b"3\r\n<p>\r\n" + b"0" * 40 + b"\r\n\r\n"),
    (b"200 OK" + HTML + b"\r\nContent-Length: 3\r\nContent-Length: 3", b"<p>"),
    (b"200 OK" + HTML + b"\r\nContent-Length:  0 ", b""),
    (b"200 OK" + HTML + b"\r\nContent-Length: 3\r\nTransfer-Encoding: chunked", b"3\r\n<p>\r\n0\r\n\r\n"),
    (b"200 OK\r\nContent-Type: application/pdf\r\nContent-Encoding: br", PADDING),
    (b"200 OK\r\nContent-Type: application/pdf; name=\"Invoice, March.pdf\"", PADDING),
    (b"404 Not Found" + HTML, b"<p>Nothing here"),
    (b"200 OK" + HTML + b"\r\nRefresh: 30", b"<p>a page that reloads itself"),
    (b"200 OK", b"<p>no type"),
    (b"200 OK" + HTML + b';charset="UTF-8"', "<p>\u00a9 Our location".encode()),
    (b"200 OK" + HTML + b" ; charset=latin1;", b"<p>\xa9 Our location"),
    (b"200 OK" + HTML, "<meta charset=utf-8><p>\u00a9 Our location<script>const encoding = 'base64'"
     "</script><img src='data:image/svg+xml;charset=utf-8,%3Csvg'>".encode()),
    (b"200 OK" + HTML, "<!DOCTYPE html>\n<html lang='en'>\n<head>\n<title>\u00a9</title>\n"
     "<meta http-equiv='Content-Type' content='text/html; charset=utf-8'/><p>Location".encode()),
    (b"200 OK" + HTML, "<p>caf\u00e9".encode()),
    (b"200 OK" + HTML + b"; charset=shift_jis", "<p>\u3053\u3093".encode("shift_jis")),
    (b"200 OK" + HTML, "<meta charset=gbk><p>\u4f60\u597d".encode("gbk")),
    (b"204 No Content", b""),
    # These have no page, so there is nothing to read whatever they say.
    (b"204 No Content" + HTML + b"\r\nContent-Encoding: br", b""),
    (b"205 Reset Content" + HTML, TO_PAY),
    (b"304 Not Modified" + HTML + b"\r\nContent-Encoding: br", b"")])
def test_an_ordinary_page_is_where_the_link_ends(follow, head, body):
    trace = follow(head, body)
    assert (trace["stopped"], trace["error"], trace["redirects"]) == ("landed", "", 0)


@pytest.mark.parametrize("head, body", [
    (b"200 OK\r\nRefresh: 0; url=http://169.254.169.254/", b""),
    (b"404 Not Found" + HTML, b"<meta http-equiv=refresh content='0; url=http://169.254.169.254/'>")])
def test_these_redirects_still_cannot_reach_a_private_address(follow, head, body):
    trace = follow(head, body)
    assert trace["stopped"] == "blocked" and trace["hops"][-1]["status"] is None


NOT_PLAIN = [
    b"200 OK", b"200 OK\r\nContent-Type: nonsense",
    b"200 OK\r\nContent-Type: text/plain\r\nContent-Type: unknown/unknown",
    b"200 OK\r\nContent-Type: unknown/unknown\r\nContent-Type: text/plain",
    b"200 OK\r\nContent-Type: unknown/unknown", b"200 OK\r\nContent-Type: application/unknown",
    b"200 OK\r\nContent-Type: text/plain; a=b\r\nContent-Type: unknown/unknown",
    b"200 OK\r\nX-Content-Type-Options: nosniff", b"204 No Content" + HTML,
    *(b"200 OK" + HTML + more for more in (
        b"\r\nContent-Type: text/plain", b"\r\nContent-Disposition: attachment",
        b"\r\nContent-Security-Policy: sandbox", b"\r\nContent-Encoding: made-up",
        b"\r\nTransfer-Encoding: chunked\t",
        b"; charset=unicode", b"; charset=utf-16le", b"; charset=replacement", b"; charset=iso-2022-kr",
        b"; charset=iso-2022-jp; charset=utf-8", b"; charset=utf-16; x=\"; charset=utf-8\"",
        b"; xcharset=utf-8", b"; x=\"charset=utf-8\"", b"; charset='utf-8'", b"; charset = utf-8",
        b"; charset=utf-8 x=y", b"; charset=\"utf-8;x\"", b"; charset=utf-8\x0b", b"\x0c", b"\xa0")),
    b"200 OK\r\nContent-Type: \x0btext/html"]


# A browser may not act on these, or may read something else there.
@pytest.mark.parametrize("head", NOT_PLAIN)
@pytest.mark.parametrize("padding", [b"", PADDING])
def test_a_redirect_a_browser_may_not_follow_leaves_the_check_unfinished(follow, head, padding):
    trace = follow(head, TO_PAY + padding)
    if b" 204 " not in b" " + head:    # that one has no body to read
        assert trace["final_url"].endswith("/pay")
        assert trace["stopped"] == "unfinished" and trace["error"] != ""
    if b"charset" not in head:
        trace = follow(head + b"\r\nRefresh: 0; url=/pay")
        assert trace["final_url"].endswith("/pay") and trace["stopped"] == "unfinished"


# Half of this tag's name belongs to another letter in some charsets.
SPLIT = TO_PAY.replace(b"http-", b"\x81http-")


@pytest.mark.parametrize("body", [
    SPLIT, b"<meta charset=shift_jis>" + SPLIT, b"<!-- <meta charset=utf-8> -->" + SPLIT,
    b"<meta name='charset=utf-8'>" + SPLIT, b"<html x='><meta charset=utf-8>'>" + SPLIT,
    b"<title>charset=utf-8</title>\x1b$B" + TO_PAY, b"\x1b$B" + TO_PAY,
    b"<meta charset=iso-2022-cn>" + TO_PAY, b"<?xml encoding='iso-2022-kr'?>" + TO_PAY,
    b"<meta charset='iso-2022-k&#114;'>" + TO_PAY, TO_PAY.decode().encode("utf-16-le"),
    b"<meta charset=iso-2022-jp><meta http-equiv=ref\x1b(Bresh content='0; url=/pay'>"])
def test_a_redirect_in_text_we_may_misread_leaves_the_check_unfinished(follow, body):
    for extra in (b"", b"; x=\"charset=utf-8\""):
        assert follow(b"200 OK" + HTML + extra, body)["stopped"] == "unfinished"


@pytest.mark.parametrize("charset", [b"utf-8", b"us-ascii", b"iso-8859-1", b"windows-1252"])
@pytest.mark.parametrize("start", [b"", b"\xef\xbb\xbf"])
def test_an_address_that_depends_on_the_charset_leaves_the_check_unfinished(follow, charset, start):
    trace = follow(b"200 OK" + HTML + b"; charset=" + charset,
                   start + b"<meta http-equiv=refresh content='0; url=/p\xc3\xa9'>")
    assert (trace["redirects"], trace["stopped"]) == (1, "unfinished")


# How browsers read text that is damaged, or meant to look it.
@pytest.mark.parametrize("charset, body, followed", [
    (b"iso-2022-jp", b"\x1b(<" + TO_PAY.replace(b"ref", b"ref\x1b(B"), True),
    (b"iso-2022-jp", b"\x1b$B!\x1b(B" + TO_PAY.replace(b"ref", b"ref\x1b(B"), True),
    (b"iso-2022-jp", b"\x1b$B" + TO_PAY, False),
    (b"iso-2022-jp", TO_PAY.replace(b"ref", b"ref\x1b(B\x1b(B"), False),
    (b"shift_jis", b"\xec\xe2" + TO_PAY, True), (b"shift_jis", b"\x81" + TO_PAY, True),
    (b"shift_jis", TO_PAY.replace(b"http-", b"\x81http-"), False),
    (b"big5", b"\x81" + TO_PAY, True),
    (b"euc-kr", b"<p \x87\x7c>" + TO_PAY, True), (b"big5", b"<p>\x87\x7c" + TO_PAY, True),
    (b"euc-kr", b"\xc8\x95\xc2" + TO_PAY, True), (b"euc-jp", b"\x8f\xa1" + TO_PAY, True),
    (b"gbk", b"\xfe0\xf00" + TO_PAY, True), (b"gbk", b"\xfe0\xf0" + TO_PAY, True)])
def test_damaged_text_is_read_as_a_browser_would(follow, charset, body, followed):
    trace = follow(b"200 OK" + HTML + b"; charset=" + charset, body)
    assert (trace["stopped"], trace["redirects"]) == ("landed", int(followed))


# Names browsers know, and two they don't and so ignore.
@pytest.mark.parametrize("charset", [
    "tis-620", "windows-874", "iso-8859-6", "iso-8859-8-i", "cp1251", "ibm866", "macintosh", "sjis",
    "windows-31j", "x-euc-jp", "ks_c_5601-1987", "windows-949", "x-gbk", "big5-hkscs", "cp037", "utf-7"])
def test_an_ordinary_redirect_page_in_any_charset_is_followed(follow, charset):
    trace = follow(b"200 OK" + HTML + b"; charset=" + charset.encode(), b"<p>Moved" + TO_PAY)
    assert (trace["stopped"], trace["redirects"]) == ("landed", 1)


def test_a_redirect_header_with_other_letters_leaves_the_check_unfinished(follow):
    trace = follow(b"302 Found\r\nLocation: /p\xc3\xa9")
    assert (trace["stopped"], trace["redirects"]) == ("unfinished", 1)


# A mark at the start of a page outranks every charset named for it.
@pytest.mark.parametrize("charset", [
    b"", b"; charset=utf-8", b"; charset=iso-8859-1", b"; charset=windows-1252", b"; charset=shift_jis",
    b"; charset=utf-16", b"; charset=nonsense"])
@pytest.mark.parametrize("wide", ["utf-16-le", "utf-16-be"])
def test_a_page_that_starts_with_a_utf16_mark_is_read_as_utf16(follow, charset, wide):
    def page(html):
        return follow(b"200 OK" + HTML + charset, ("\ufeff" + html).encode(wide))

    trace = page(TO_PAY.decode())
    assert (trace["stopped"], trace["redirects"]) == ("landed", 1)
    assert trace["final_url"].endswith("/pay")
    trace = page("<p>Our location")
    assert (trace["stopped"], trace["redirects"]) == ("landed", 0)


@pytest.mark.parametrize("charset", [
    "utf-8", "windows-1252", "windows-1251", "koi8-r", "shift_jis", "euc-jp", "iso-2022-jp",
    "gbk", "big5", "euc-kr"])
@pytest.mark.parametrize("start", [
    "<meta charset=%s>", "<!-- a tool --><html><head><meta data-x='1' charset='%s'/>",
    "<script>var charset = document.characterSet</script><meta charset=\"%s\">",
    "<meta content='text/html; charset=%s' http-equiv=Content-Type>", "<title>%s</title>"])
def test_a_page_in_a_common_charset_is_read_like_any_other(follow, charset, start):
    """Wherever it names the charset, or if it never does."""
    words = {"utf-8": "caf\u00e9", "windows-1252": "caf\u00e9", "big5": "\u6211\u5011", "gbk": "\u6211\u4eec",
             "euc-kr": "\uc6b0\ub9ac", "windows-1251": "\u041d\u0430\u0448", "koi8-r": "\u041d\u0430\u0448"}
    page = (start % charset + words.get(charset, "\u3053\u3093") + " Our location").encode(charset)
    for head in (HTML, HTML + b"; charset=" + charset.encode()):
        trace = follow(b"200 OK" + head, page)
        assert (trace["stopped"], trace["redirects"]) == ("landed", 0)
        trace = follow(b"200 OK" + head, page + TO_PAY)
        assert trace["stopped"] == "landed" and trace["final_url"].endswith("/pay")


@pytest.mark.parametrize("value, address", [
    ("0; url=/pay", "/pay"), ("0;URL='/pay'", "/pay"), (" 0.5 , url = \"/pay\" ", "/pay"),
    ("0;/pay", "/pay"), ("0 /pay", "/pay"), ("3; url=/a?b=c&d", "/a?b=c&d"),
    ("0; url=https://a.example/b%2Fc?d=e%20f", "https://a.example/b%2Fc?d=e%20f"),
    ("", ""), ("5", ""), ("0.5 ", "")])
def test_a_plain_refresh_header_is_read(value, address):
    assert redirects._refresh_address(value) == address


# Browsers ignore some of these and follow others, to places that are easy to
# misjudge. Each would hide the redirect in the page if we took it at its word.
@pytest.mark.parametrize("value", [
    "0; url=''", "0; url=''/x", "0; url='/a'/b'", "0; url='http://a.example'@b.example/'",
    "0; url='/a", "0; url=", "0;", ".;/a", "0.0.0;/a", "99999999999;/a", "0\x0c; url=/a",
    "0\t;/a", "-1;/a", "x;/a", "url=/a", "0;;/a", "0; url\t=/a", "0; url=/a\x0b",
    "0; url=\\\\a.example/", "0; url=/a;", "0; url=/a?", "0; url=/\u00e9",
    "0; url=///a.example/", "0; url=http:///a.example/", "0; url=/a//b", "0; url=HTTP:/a", "0; url=http:a",
    "0; url='/a '", "0; url=\" /a\"", "0; url=http://?x", "0; url=//?x", "0; url=//",
    # Our library rewrites these before it asks for them, and browsers don't.
    "0; url=/%70ay", "0; url=%2E%2E/a", "0; url=/a%2fb", "0; url=/a%ZZ", "0; url=/a%", "0; url=/[a]", "0; url=/a|b"])
def test_an_odd_refresh_header_is_never_guessed_at(follow, value):
    head = b"200 OK" + HTML + b"\r\nRefresh: " + value.encode("latin-1")
    for body in (TO_PAY, b"<p>"):
        trace = follow(head, body)
        assert trace["stopped"] == "unfinished"
        assert trace["final_url"].endswith("/pay") is (body == TO_PAY)


@pytest.mark.parametrize("body, kind, stopped", [
    (b"<p>", "header", "landed"), (TO_PAY, "meta", "landed"),
    (TO_PAY.replace(b"/pay", b"/other"), "meta", "unfinished"),
    (PADDING, "header", "unfinished")])
def test_a_header_and_a_page_that_disagree_leave_the_check_unfinished(follow, body, kind, stopped):
    trace = follow(b"200 OK" + HTML + b"\r\nRefresh: 0; url=/pay", body)
    assert trace["hops"][0]["kind"] == kind
    assert (trace["stopped"], trace["error"] == "") == (stopped, stopped == "landed")


def test_a_refresh_header_is_followed_even_if_its_page_never_ends(slow_server):
    port = slow_server(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                       b"Refresh: 0; url=mailto:a@b.example\r\n\r\n<p>")
    trace = redirects.trace_redirects("http://slow.example:%d/" % port, budget_s=3.0)
    assert (trace["hops"][0]["kind"], trace["stopped"]) == ("header", "not_web")


@pytest.mark.parametrize("length, quiet", [
    (b"", True), (b"\r\nContent-Length: 900", True), (b"\r\nContent-Length: 900", False)])
def test_a_header_whose_page_was_cut_short_leaves_the_check_unfinished(follow, length, quiet):
    """A later part of the page could have sent us somewhere else, and browsers
    ignore the header if the server hung up early."""
    trace = follow(b"200 OK" + HTML + length + b"\r\nRefresh: 5; url=/pay", b"<p>", quiet=quiet)
    assert (trace["redirects"], trace["stopped"]) == (1, "unfinished")


@pytest.mark.parametrize("piece", ["0", " ", ";", "url", "url=", "'", "0; url="])
def test_a_refresh_header_built_to_be_slow_to_read_is_not(piece):
    start = time.perf_counter()
    for before in ("0;", "0 ", ""):
        with contextlib.suppress(ValueError):
            redirects._refresh_address(before + piece * 200_000)
    assert time.perf_counter() - start < 1


@pytest.mark.parametrize("ending, later, complete", [
    (b"Content-Length: 4\r\n\r\n<p>a", b"a", True),
    (b"\r\n<p>", b"a", False),
    (b"\r\n<p>", None, False)])
def test_a_page_that_never_finished_is_not_a_complete_check(slow_server, ending, later, complete):
    # It may still be holding a redirect back, so the result can't say the
    # link was followed to the end.
    port = slow_server(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n" + ending, later)
    followed = []
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(redirects.trace_redirects, "__defaults__",
                      # The silent page has to run out of patience, not time.
                      (redirects.DEFAULT_MAX_HOPS, 0.5 if later is None else 4.0, 1.5, None))
        reputation._redirect_job("http://slow.example:%d/" % port, [], "email", followed)
    assert (len(followed) == 1) is complete


def test_a_page_check_never_outlives_its_page():
    # One that did could end the connection of the page after it.
    cutoff = redirects._Cutoff(30)
    started = threading.Event()
    finished = []

    def slow_check():
        started.set()
        time.sleep(0.3)
        finished.append(1)
        return True

    try:
        with cutoff.end_page_when(slow_check):
            assert started.wait(20)
        assert finished == [1]
    finally:
        cutoff.stop()


def test_dead_link_stops_with_error_not_crash():
    # A link that no longer resolves is common in old scams; the trace must
    # end cleanly so the rest of the scan still runs.
    trace = redirects.trace_redirects("https://no-such-host.invalid/path")
    assert trace["stopped"] == "error"
    assert trace["redirects"] == 0
    assert trace["final_url"] == "https://no-such-host.invalid/path"


def test_trace_rejects_non_web_urls():
    # mailto:, file: and javascript: links have nothing to follow, and
    # file: in particular must never be handed to an HTTP client.
    for bad in ["mailto:a@b.com", "file:///etc/passwd", "javascript:alert(1)", "", None]:
        assert raises_value_error(redirects.trace_redirects, bad), "accepted " + repr(bad)


def test_trace_rejects_bad_limits():
    # Zero or negative limits would make the loop never run (silently
    # reporting "too many hops") or the budget already expired.
    url = "https://example.com"
    assert raises_value_error(redirects.trace_redirects, url, max_hops=0)
    assert raises_value_error(redirects.trace_redirects, url, max_hops=2.5)
    assert raises_value_error(redirects.trace_redirects, url, timeout_s=0)
    assert raises_value_error(redirects.trace_redirects, url, budget_s=-1)
    assert raises_value_error(redirects.trace_redirects, url, budget_s="8")


# --------------------------------------------------------- redirect_findings

def test_no_redirect_means_no_findings():
    # One "no redirects" line per link would bury the findings that matter.
    trace = make_trace("https://shop.example/", "https://shop.example/",
                       [hop("https://shop.example/", "", "", status=200)], cross_domain=False)
    assert redirects.redirect_findings(trace) == []


def test_cross_domain_redirect_is_flagged():
    # The headline signal: the message names one site and the link lands on
    # another. That is exactly what a parcel-fee scam does.
    trace = make_trace("https://parcelpost-redeliver.top/p/1", "https://pay-parcelpost.top/checkout", [
        hop("https://parcelpost-redeliver.top/p/1", "http", "https://pay-parcelpost.top/checkout"),
        hop("https://pay-parcelpost.top/checkout", "", "", status=200),
    ])
    found = redirects.redirect_findings(trace)
    assert "Link redirects to a different site" in titles(found)
    # .top on the landing page is flagged too, so a bad TLD can't hide
    # behind a redirect.
    assert "Redirect lands on a suspicious site" in titles(found)


def test_same_site_redirect_is_not_flagged():
    # http -> https on the same site is what nearly every real link does;
    # flagging it would make every scan look suspicious.
    trace = make_trace("http://example.com/", "https://www.example.com/", [
        hop("http://example.com/", "http", "https://www.example.com/"),
        hop("https://www.example.com/", "", "", status=200),
    ], cross_domain=False)
    assert redirects.redirect_findings(trace) == []


def test_shortener_is_revealed_not_double_scored():
    # bit.ly is already scored by the URL heuristics; the redirect stage
    # should say where it goes (INFO) rather than score it a second time.
    trace = make_trace("https://bit.ly/abc", "https://example.org/page", [
        hop("https://bit.ly/abc", "http", "https://example.org/page"),
        hop("https://example.org/page", "", "", status=200),
    ])
    found = redirects.redirect_findings(trace)
    assert titles(found) == ["Shortened link revealed"]
    assert found[0].severity == INFO
    assert found[0].weight == 0


def test_plain_http_landing_is_not_called_suspicious():
    # Plenty of harmless old sites are still http-only; on its own that
    # must not produce "lands on a suspicious site".
    trace = make_trace("https://bit.ly/abc", "http://old-blog.example.org/post", [
        hop("https://bit.ly/abc", "http", "http://old-blog.example.org/post"),
        hop("http://old-blog.example.org/post", "", "", status=200),
    ])
    assert "Redirect lands on a suspicious site" not in titles(redirects.redirect_findings(trace))


def test_hidden_redirect_is_flagged():
    # A meta refresh in the chain is deliberate evasion, worth its own
    # finding even when the domain doesn't change.
    trace = make_trace("https://a.example/", "https://a.example/next", [
        hop("https://a.example/", "meta", "https://a.example/next", status=200),
        hop("https://a.example/next", "", "", status=200),
    ], cross_domain=False)
    found = redirects.redirect_findings(trace)
    assert titles(found) == ["Redirect hidden in page code"]
    assert "meta refresh" in found[0].detail


def test_long_chain_is_flagged():
    # Four or more bounces is obfuscation; real links need one or two.
    hops = []
    for n in range(4):
        hops.append(hop("https://a.example/%d" % n, "http", "https://a.example/%d" % (n + 1)))
    hops.append(hop("https://a.example/4", "", "", status=200))
    trace = make_trace("https://a.example/0", "https://a.example/4", hops, cross_domain=False)
    assert "Long redirect chain" in titles(redirects.redirect_findings(trace))


def test_redirect_into_private_network_is_flagged():
    # A public link forwarding to an internal address is an attack on
    # whoever follows it; the tracer refused it, and the case should say so.
    trace = make_trace("https://evil.example/", "http://169.254.169.254/", [
        hop("https://evil.example/", "http", "http://169.254.169.254/"),
        hop("http://169.254.169.254/", "", "", status=None),
    ], stopped="blocked")
    found = redirects.redirect_findings(trace)
    assert "Redirect into a private network" in titles(found)
    assert found[0].severity == WARN


def test_findings_reject_malformed_trace():
    # A dict missing keys means a caller built it by hand wrongly; failing
    # loudly beats reporting "no redirects" for a link never traced.
    assert raises_value_error(redirects.redirect_findings, {"start_url": "https://a.example/"})
    assert raises_value_error(redirects.redirect_findings, "not a trace")


def test_findings_for_url_skips_non_web_links():
    # Links come from untrusted message text; a mailto: link in a message
    # is normal and must not fail the scan.
    assert redirects.findings_for_url("mailto:help@example.com") == []


def test_switch_turns_tracing_off():
    # REPORTIT_REDIRECTS=off is the escape hatch if tracing ever misbehaves
    # in production; it must actually switch the stage off.
    old = os.environ.get("REPORTIT_REDIRECTS")
    try:
        os.environ["REPORTIT_REDIRECTS"] = "off"
        assert redirects.is_enabled() is False
        os.environ["REPORTIT_REDIRECTS"] = "on"
        assert redirects.is_enabled() is True
    finally:
        if old is None:
            del os.environ["REPORTIT_REDIRECTS"]
        else:
            os.environ["REPORTIT_REDIRECTS"] = old


def test_click_tracker_redirect_adds_no_risk():
    # A clean Uber Eats promo scored SUSPICIOUS because its links went
    # through a click tracker on another domain. Every newsletter does that,
    # so the hop is shown as context but must add nothing to the score.
    trace = make_trace("https://click.mailer.example/ls/abc", "https://www.ubereats.com/deals", [
        hop("https://click.mailer.example/ls/abc", "http", "https://www.ubereats.com/deals"),
        hop("https://www.ubereats.com/deals", "", "", status=200),
    ])
    found = redirects.redirect_findings(trace)
    assert titles(found) == [redirects.CROSS_DOMAIN_TITLE]
    assert found[0].severity == INFO
    assert found[0].weight == 0


def test_suspicious_landing_still_scores():
    # With the hop itself free, the landing site carries the risk: a .top
    # domain hidden behind a redirect must still count.
    trace = make_trace("https://click.mailer.example/ls/abc", "https://pay-parcelpost.top/checkout", [
        hop("https://click.mailer.example/ls/abc", "http", "https://pay-parcelpost.top/checkout"),
        hop("https://pay-parcelpost.top/checkout", "", "", status=200),
    ])
    total = 0
    for f in redirects.redirect_findings(trace):
        total = total + f.weight
    assert total == 20


def test_long_chain_alone_adds_no_risk():
    # Ad trackers chain four or more hops; length on its own can't tell a
    # promo from a scam, so it's context with no weight.
    hops = []
    for n in range(4):
        hops.append(hop("https://a.example/%d" % n, "http", "https://a.example/%d" % (n + 1)))
    hops.append(hop("https://a.example/4", "", "", status=200))
    trace = make_trace("https://a.example/0", "https://a.example/4", hops, cross_domain=False)
    found = redirects.redirect_findings(trace)
    assert found[0].weight == 0


def test_landing_domain_for_cross_domain_trace():
    # The reputation stage ages this domain, which is what separates a
    # promo landing on a 15-year-old site from a scam on a 3-day-old one.
    trace = make_trace("https://click.mailer.example/x", "https://shop.brand.co.uk/sale", [
        hop("https://click.mailer.example/x", "http", "https://shop.brand.co.uk/sale"),
        hop("https://shop.brand.co.uk/sale", "", "", status=200),
    ])
    assert redirects.landing_domain(trace) == "brand.co.uk"


def test_landing_domain_empty_when_nothing_to_age():
    # Same-site redirects were already aged as the original link, and a
    # chain that never reached a page has no landing site to look up.
    same = make_trace("http://a.example/", "https://a.example/", [
        hop("http://a.example/", "http", "https://a.example/"),
        hop("https://a.example/", "", "", status=200),
    ], cross_domain=False)
    assert redirects.landing_domain(same) == ""
    stuck = make_trace("https://a.example/", "https://b.example/", [
        hop("https://a.example/", "http", "https://b.example/"),
    ], stopped="timeout")
    assert redirects.landing_domain(stuck) == ""
    assert raises_value_error(redirects.landing_domain, "not a trace")
    assert raises_value_error(redirects.landing_domain, {"final_url": "https://a.example/"})


def test_trace_url_skips_non_web_links():
    # mailto: and tel: links are normal in messages; they have nothing to
    # follow and must not fail the scan. A non-string is a caller bug.
    assert redirects.trace_url("mailto:help@example.com") is None
    assert redirects.trace_url("tel:+441234567890") is None
    assert raises_value_error(redirects.trace_url, None)


def test_cross_domain_finding_is_recognised_for_dedupe():
    # When the sandbox also sees a link land on another domain, app.py
    # zeroes this finding's weight so one fact isn't scored twice. That
    # only works if it is recognised for the right link and no other.
    trace = make_trace("https://parcelpost-redeliver.top/p/1", "https://pay-parcelpost.top/x", [
        hop("https://parcelpost-redeliver.top/p/1", "http", "https://pay-parcelpost.top/x"),
        hop("https://pay-parcelpost.top/x", "", "", status=200),
    ])
    cross = None
    for f in redirects.redirect_findings(trace):
        if f.title == redirects.CROSS_DOMAIN_TITLE:
            cross = f
    assert cross is not None
    assert redirects.same_evidence_as_sandbox(cross, "parcelpost-redeliver.top") is True
    assert redirects.same_evidence_as_sandbox(cross, "other.example") is False
    assert raises_value_error(redirects.same_evidence_as_sandbox, "not a finding", "a.example")
    assert raises_value_error(redirects.same_evidence_as_sandbox, cross, "")

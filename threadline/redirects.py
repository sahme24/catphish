"""Follow a link's redirects one hop at a time, without a browser.

A phishing link almost never points straight at the phishing page. It goes
through a shortener, a "tracking" hop or a compromised site first, so the
domain in the message is not the domain that asks for your password. The
sandbox (sandbox.py) also follows redirects, but it needs Chromium, which
the production VM can barely hold. This module does the same job with
plain HTTP requests: a few kilobytes of memory per link instead of
hundreds of megabytes, and it records every hop, which the browser hides.

It also catches the two redirects that are not HTTP redirects at all: a
<meta http-equiv="refresh"> tag and a script that sets window.location.
Phishing kits use both because some link scanners only follow 3xx codes.

SAFETY: this fetches URLs chosen by whoever wrote the message. Before
every hop the hostname is resolved and refused if ANY address it resolves
to is not a public internet address. Without that, a link to
http://169.254.169.254/ (the Azure metadata service) or http://localhost
would make the server request its own internals on the attacker's behalf.
The direct transport connects to a vetted numeric IP while preserving the
original TLS hostname. Production disables third-party proxies.

With the optional residential proxy (proxy.py) configured, every hop still
gets the same local check BEFORE it is handed to the proxy, and a host that
doesn't resolve locally is not handed over either: the proxy would resolve
it on its own side, where it could be anything.
"""

from __future__ import annotations

import codecs
import contextlib
import http.client
import ipaddress
import itertools
import os
import re
import socket
import threading
import time
from collections.abc import Callable, Iterator
from urllib.parse import urlparse

import requests
from urllib3 import connection, connectionpool
from urllib3.exceptions import DecodeError, HTTPError, NewConnectionError, ProtocolError
from urllib3.response import HTTPResponse

from . import profiles
from . import proxy as proxy_settings
from .models import INFO, WARN, Finding, tidy
from .privacy import is_sensitive_link
from .public_net import public_address, public_ip
from .urlscan import SHORTENERS, _registered_domain, analyze_url, as_opened, ascii_name, follow, leads_to

# How many links per message get traced. Matches the sandbox's default
# link count, so the two stages look at the same links.
MAX_URLS = 5

# Defaults for one trace. Eight redirects is far more than any legitimate
# link uses (one or two is normal); anything past that is either a loop or
# deliberate obfuscation, and either way the answer is already "suspicious".
DEFAULT_MAX_HOPS = 8
# Per request, and for the whole chain. The budget is what bounds a scan:
# eight slow hops at four seconds each would otherwise be half a minute.
DEFAULT_TIMEOUT_S = 4.0
DEFAULT_BUDGET_S = 8.0

# Only this much of an HTML page is read when looking for a meta refresh
# or a script redirect. Both sit near the top of a redirect page; reading
# a whole page would let a hostile server stream megabytes at us.
_PAGE_BYTES = 65536
# How much may arrive for that much. Packed pages are smaller than what they
# unpack to, unless they were built to waste our time.
_SENT_BYTES = 2 * _PAGE_BYTES
# How often a page that is still arriving is checked for a redirect, so one that
# never ends can't use up the time needed to open the page it leads to.
_CHECK_PAGE_S = 0.5
# The line before each chunk of a page: its size in hex, and maybe a note.
_CHUNK_SIZE = re.compile(rb"0*([0-9a-f]{1,16}) *(?:;[^\r\n]*)?\r\n", re.IGNORECASE)
_MAX_SIZE_LINE = 1024
# The lines that may follow the last chunk, with the limits of http.client.
_MAX_TRAILER = 65536
_MAX_TRAILERS = 100
# How many unreadable addresses in one page are skipped to find one that works.
_MAX_BROKEN = 20

# These never come with a page.
_NO_PAGE_CODES = (204, 205, 304)
_REDIRECT_CODES = (301, 302, 303, 307, 308)

# Requests carry the same browser identity as the sandbox's visit profile
# (profiles.request_headers): phishing kits commonly serve a harmless page to
# anything that looks like a bot, or like a desktop when they target phones,
# which would hide the very redirect we are trying to see.

_META_TAG = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
# The page is hostile input. Each run of spaces below can be matched by only one
# part of the pattern; with two or more, a short page takes minutes to check.
_META_REFRESH = re.compile(r"http-equiv\s*=\s*(?:[\"']\s*)?refresh", re.IGNORECASE)
_META_URL = re.compile(r"content\s*=\s*(?:[\"']\s*)?(?:\d+\s*)?(?:;\s*)?"
                       r"url\s*=\s*[\"']?([^\"'>\s]+)", re.IGNORECASE)
_SCRIPT_ASSIGN = re.compile(
    r"(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=\s*[\"']([^\"']+)[\"']")
_REFRESH_RELOADS = re.compile(r"(?:[0-9]+(?:\.[0-9]+)?)?")
_REFRESH_HEADER = re.compile(r"[0-9]{1,6}(?:\.[0-9]+)?(?: *[;,] *| +)(?:url *= *)?(.+)",
                             re.IGNORECASE | re.DOTALL)
# Our library asks for exactly these. It rewrites others, such as %61 to "a".
_PLAIN_ADDRESS = re.compile(r"(?:[\w.~!$&()*+,/:=?@#-]"
                            r"|%(?!2[DE]|3[0-9]|[46][1-9A-F]|[57][0-9A]|5F|7E)[0-9A-F]{2})+", re.ASCII)
# Browsers and urljoin disagree about what these mean.
_ODD_ADDRESS = re.compile(r"\?(?:#|$)|^(?:[,=]|url *=|(?:https?:)?//(?:[/?#]|$))"
                          r"|^https?:(?!//)|^(?!https?:|//)[^?#]*//", re.IGNORECASE)
# Two of these headers arrive as one, with a comma in between.
_SECOND_TYPE = re.compile(r",[^;,]*/")
_PLAIN_TYPE = re.compile(r"[a-z0-9.+_-]+/[a-z0-9.+_-]+")
# The only way of writing a page's type that all readers surely agree on.
_PLAIN_HTML = re.compile(r"text/html[ \t]*(?:;[ \t]*charset=(\"?)([a-z0-9_-]+)\1[ \t]*;?)?",
                         re.IGNORECASE)
_PAGE_CHARSET = re.compile(rb"(?:charset|\A<\?xml[^>]*encoding)\s*=\s*[\"']?\s*([^\s\"'/>;,]*)",
                           re.IGNORECASE)
# Every charset browsers know is in one of these groups, by the names they know
# it under. They ignore other names. In the first group, plain English text and
# tags are always the same bytes.
_PLAIN_CHARSETS = {"utf-8", "utf8", "us-ascii", "ascii", "latin1", "koi8-r", "koi8-u", "tis-620",
                   "ibm866", "cp866", "macintosh", "windows-874", "iso-8859-8-i",
                   *("iso-8859-%d" % number for number in range(1, 17) if number != 12),
                   *("windows-%d" % number for number in range(1250, 1259)),
                   *("cp%d" % number for number in range(1250, 1259))}
# In these, an English letter can be half of another one. By their names in HTML
# and in Python, which reads the wider version that browsers use.
_WIDE_CHARSETS = {name: codec for codec, names in {
    "cp932": "shift_jis shift-jis x-sjis sjis windows-31j ms_kanji ms932",
    "euc_jp": "euc-jp x-euc-jp", "iso2022_jp": "iso-2022-jp",
    "gb18030": "gbk x-gbk gb2312 gb_2312 gb_2312-80 gb18030 chinese",
    "big5hkscs": "big5 big5-hkscs cn-big5 x-x-big5",
    "cp949": "euc-kr korean ksc5601 ksc_5601 ks_c_5601-1987 ks_c_5601-1989 windows-949",
}.items() for name in names.split()}
_UTF16_NAME = re.compile(r"utf-16|unicode|ucs-2")
# Letters of Big5 that browsers know and Python doesn't.
_BIG5_LETTERS = bytes.fromhex(
    "877a877b877c877d877e8e698e6f8e7e8f578f698f6e906d907a9244944796449b769b789b7b9c429c539c62"
    "9c689c6b9c779d579d5a9f609f66a063a077fa5ffa66fb48fc4ffc6cfe52fe6f")
_BIG5_LETTERS = {_BIG5_LETTERS[at:at + 2] for at in range(0, len(_BIG5_LETTERS), 2)}
_GB18030_FOUR = re.compile(rb"[\x81-\xfe][0-9][\x81-\xfe][0-9]")
_SWITCH_LETTERS = re.compile(r"\x1b(\([BJI]|\$[@B])")
# Browsers show nothing at all for a page in one of these.
_BLANK_CHARSETS = {"replacement", "iso-2022-cn", "iso-2022-cn-ext", "iso-2022-kr", "csiso2022kr",
                   "hz-gb-2312"}
# No redirect we or a browser follow can do without one of the words. The last
# code switches to another alphabet, which could hide them.
_MAY_REDIRECT = re.compile(rb"refresh|location|\x1b", re.IGNORECASE)
_SCRIPT_CALL = re.compile(r"location\.(?:replace|assign)\(\s*[\"']([^\"']+)[\"']")


# The reasons host_problem() can give. Named so the tracer can tell "this
# host is off limits" (a safety stop) apart from "this host doesn't exist"
# (an ordinary dead link) without comparing free text.
NO_RESOLVE = "the domain does not resolve"
MALFORMED = "the domain name is malformed"
PRIVATE = "it points to a private or internal network address"
OTHER_PORT = "it uses a port that ordinary websites don't"

# Why a trace that reached a page still can't say the chain ends there.
STALLED = "the last page didn't finish loading"
CUT_SHORT = "the last page broke off"
TOO_LONG = "the last page is too long to check in full"
UNREADABLE = "part of the last page was in a form we can't read"
UNCLEAR = "a page on the way wasn't clear about where it leads"


# Title of the cross-domain finding. Named because app.py looks for it:
# when the sandbox also saw the same link land somewhere else, the sandbox
# score already counts that, and this finding's weight is dropped to zero
# so one piece of evidence isn't scored twice.
CROSS_DOMAIN_TITLE = "Link redirects to a different site"


class _Cutoff:
    """Ends a trace's connections once its time is up.

    A socket timeout restarts with every byte, so a server that sends one byte
    every few seconds can hold a request open for as long as it likes. This
    shuts the connection itself, which ends any read that is waiting on it.
    """

    def __init__(self, seconds: float) -> None:
        self._lock = threading.Lock()
        self._sockets: list[socket.socket] = []
        self._expired = False
        self._timer = threading.Timer(seconds, self._expire)
        self._timer.daemon = True
        self._timer.start()

    def watch(self, sock: socket.socket) -> socket.socket:
        # A duplicate, because TLS takes the original socket over. Shutting
        # either one down ends the connection for both.
        twin = sock.dup()
        with self._lock:
            self._sockets.append(twin)
            if self._expired:
                self._shut(twin)
        return sock

    def hang_up(self) -> None:
        """End every connection so far. Closing a response isn't enough: the
        server sees us hang up only once our duplicate is gone too, and some
        serve nobody else until then."""
        with self._lock:
            for twin in self._sockets:
                self._shut(twin)
                twin.close()
            self._sockets.clear()

    def stop(self) -> None:
        self._timer.cancel()
        self._timer.join()
        self.hang_up()

    @contextlib.contextmanager
    def end_page_when(self, seen_enough: Callable[[], bool]):
        """Ask `seen_enough` every _CHECK_PAGE_S while a page is being read, and
        close the connection once it says yes. The trace itself goes on."""
        done = threading.Event()

        def check() -> None:
            while not done.wait(_CHECK_PAGE_S):
                if seen_enough():
                    self._shut_open()
                    return

        checker = threading.Thread(target=check, daemon=True)
        checker.start()
        try:
            yield
        finally:
            done.set()
            checker.join()    # so it can't act late and end the next page

    def _shut_open(self) -> None:
        with self._lock:
            for twin in self._sockets:
                self._shut(twin)

    def _expire(self) -> None:
        with self._lock:
            self._expired = True
        self._shut_open()

    @staticmethod
    def _shut(twin: socket.socket) -> None:
        try:
            twin.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass    # the server had already hung up


class _Reply(http.client.HTTPResponse):
    """Stops at chunks that aren't written by the book, where a browser may read
    on, and at a page that sends far more than we need. http.client takes any
    two characters for the end of a chunk, and sizes like "0x0" or "1_0"."""
    _sent = 0

    def read1(self, n=-1):
        data = super().read1(n)
        self._sent += len(data)
        if self._sent > _SENT_BYTES:
            raise http.client.HTTPException("page too long")
        return data

    def _safe_read(self, amt):
        data = super()._safe_read(amt)
        if self.chunk_left == 0 and data != b"\r\n":
            raise http.client.HTTPException("odd end of chunk")
        return data

    def _read_next_chunk_size(self):
        line = self.fp.readline(_MAX_SIZE_LINE)
        found = _CHUNK_SIZE.fullmatch(line)
        if found is None:
            raise ValueError("odd chunk size")
        return int(found.group(1), 16)

    def _read_and_discard_trailer(self):
        # An empty line ends the page. http.client also accepts a hang up.
        for _ in range(_MAX_TRAILERS):
            line = self.fp.readline(_MAX_TRAILER)
            if line in (b"\r\n", b"\n"):
                return
            if not line.endswith(b"\n"):
                break
        raise http.client.HTTPException("odd end of page")


class _WatchedConnection:
    """Hand every new connection to the trace's cutoff."""
    cutoff: _Cutoff | None = None
    response_class = _Reply

    def _new_conn(self):
        sock = super()._new_conn()
        return sock if self.cutoff is None else self.cutoff.watch(sock)


class _PinnedConnection:
    """Keep TLS hostname verification, but never reconnect to an unchecked IP."""

    def _new_conn(self):
        try:
            ip = public_ip(self.host, self.port)
            return socket.create_connection((ip, self.port), self.timeout)
        except (OSError, ValueError) as e:
            raise NewConnectionError(self, "public connection unavailable") from e


class _HTTPPool(connectionpool.HTTPConnectionPool):
    class ConnectionCls(_WatchedConnection, _PinnedConnection, connection.HTTPConnection):
        pass


class _HTTPSPool(connectionpool.HTTPSConnectionPool):
    class ConnectionCls(_WatchedConnection, _PinnedConnection, connection.HTTPSConnection):
        pass


# Through a proxy the connection goes to the proxy's own address, which may be
# private, so it is watched but not pinned.
class _ProxyHTTPPool(connectionpool.HTTPConnectionPool):
    class ConnectionCls(_WatchedConnection, connection.HTTPConnection):
        pass


class _ProxyHTTPSPool(connectionpool.HTTPSConnectionPool):
    class ConnectionCls(_WatchedConnection, connection.HTTPSConnection):
        pass


def _watched(pool: type, cutoff: _Cutoff) -> type:
    """`pool`, with its connections tied to one trace's cutoff."""
    connection_cls = type("ConnectionCls", (pool.ConnectionCls,), {"cutoff": cutoff})
    return type(pool.__name__, (pool,), {"ConnectionCls": connection_cls})


class _TraceAdapter(requests.adapters.HTTPAdapter):
    """Connects only to checked public addresses, or to the configured proxy,
    and never past the trace's cutoff."""

    def __init__(self, cutoff: _Cutoff) -> None:
        self._cutoff = cutoff
        super().__init__()

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        # Local to this session. Leave other requests clients untouched.
        self.poolmanager.pool_classes_by_scheme = {
            "http": _watched(_HTTPPool, self._cutoff),
            "https": _watched(_HTTPSPool, self._cutoff)}

    def proxy_manager_for(self, proxy, **kwargs):
        manager = super().proxy_manager_for(proxy, **kwargs)
        manager.pool_classes_by_scheme = {
            "http": _watched(_ProxyHTTPPool, self._cutoff),
            "https": _watched(_ProxyHTTPSPool, self._cutoff)}
        return manager


class _TraceSession(requests.Session):
    """Leaves every redirect to trace_redirects. Even when told not to follow
    one, requests prepares the next request, and for that it reads the whole
    page first, whatever its size."""

    def get_redirect_target(self, resp):
        return None


def same_evidence_as_sandbox(finding: Finding, domain: str) -> bool:
    """True if `finding` is this module's cross-domain finding for a link
    on `domain`. Used to stop it double-counting with the sandbox."""
    if type(finding) is not Finding:
        raise ValueError("finding must be a Finding")
    if type(domain) is not str or domain == "":
        raise ValueError("domain must be a non-empty string")
    if finding.title != CROSS_DOMAIN_TITLE:
        return False
    return finding.detail.startswith("The link says %s " % domain)


def is_enabled() -> bool:
    """REPORTIT_REDIRECTS=off turns tracing off without a code change, the
    same switch style as REPORTIT_SANDBOX."""
    value = os.environ.get("REPORTIT_REDIRECTS", "on").strip().lower()
    return value != "off"


def host_problem(host: str) -> str:
    """Why this host must not be fetched, or "" if it is safe to fetch.

    Returns a reason rather than True/False because the reason ends up in
    the trace, and "points to a private address" is worth showing the user:
    a public link that resolves to a private address is itself odd.
    """
    if type(host) is not str or host == "":
        raise ValueError("host must be a non-empty string")
    name = ascii_name(host)
    if name == "":
        return MALFORMED
    try:
        infos = socket.getaddrinfo(name, None)
    except socket.gaierror:
        return NO_RESOLVE
    except UnicodeError:
        return MALFORMED
    if len(infos) == 0:
        return NO_RESOLVE
    for info in infos:
        address = info[4][0]
        if not public_address(address):
            return PRIVATE
    return ""


def _usual_port(url: str) -> bool:
    """Websites that people are sent to are on one of these two."""
    try:
        return urlparse(url).port in (None, 80, 443)
    except ValueError:
        return False


def _is_web_url(url: str) -> bool:
    scheme = urlparse(url).scheme.lower()
    return scheme == "http" or scheme == "https"


def _written_redirects(html: str) -> Iterator[tuple[str, str]]:
    """Every (kind, address) redirect written into a page, meta refreshes first."""
    # Nothing after the last ">" can be a finished tag, and looking for one there
    # again from every "<meta" is slow on a page built for it.
    for tag in _META_TAG.findall(html[:html.rfind(">") + 1]):
        if _META_REFRESH.search(tag):
            found = _META_URL.search(tag)
            if found:
                yield "meta", found.group(1)
    for pattern in (_SCRIPT_ASSIGN, _SCRIPT_CALL):
        for found in pattern.finditer(html):
            yield "script", found.group(1)


def page_redirect(html: str, base_url: str) -> tuple[str, str]:
    """Find a redirect written into a page rather than sent as a header.

    Returns (kind, absolute_url) where kind is "meta" or "script", or
    ("", "") when the page doesn't redirect. A meta refresh wins over a
    script because it fires without JavaScript, so it is what every
    visitor gets. An address nothing can open is skipped, as a browser would;
    ValueError if there are only such addresses.
    """
    if type(html) is not str:
        raise ValueError("html must be a string")
    if type(base_url) is not str or not _is_web_url(base_url):
        raise ValueError("base_url must be an http(s) URL")

    broken = None
    for kind, address in itertools.islice(_written_redirects(html), _MAX_BROKEN):
        try:
            return kind, leads_to(base_url, address)
        except ValueError as exc:
            broken = exc
    if broken is not None:
        raise broken
    return "", ""


def _refresh_address(value: str) -> str:
    """The address in a Refresh header ("0; url=/next"), or "" when it only
    reloads the page. ValueError if it isn't written plainly: browsers read odd
    ones in their own ways, so a guess could follow one they ignore."""
    value = value.strip(" ")
    if _REFRESH_RELOADS.fullmatch(value):
        return ""
    found = _REFRESH_HEADER.fullmatch(value)
    address = found.group(1) if found else ""
    if len(address) > 2 and address[0] in "'\"" and address[-1] == address[0]:
        address = address[1:-1]
    if _PLAIN_ADDRESS.fullmatch(address) is None or _ODD_ADDRESS.search(address):
        raise ValueError("unclear Refresh header")
    return address


def _shown_as_html(content_type: str) -> bool:
    """True unless the type plainly says the page is something else. Without a
    usable type a browser guesses from the content, so those pages are read."""
    name = content_type.partition(";")[0].strip().lower()
    return ("html" in content_type.lower() or _SECOND_TYPE.search(content_type) is not None
            or _PLAIN_TYPE.fullmatch(name) is None
            or name in ("unknown/unknown", "application/unknown"))


def _plain_page(status: int, headers) -> bool:
    """Whether a browser would surely show this reply as a web page, and so act
    on a redirect in it. It may download others, or show them as text."""
    return (200 <= status and status not in (*_NO_PAGE_CODES, 407)
            and _PLAIN_HTML.fullmatch(headers.get("Content-Type", "")) is not None
            and headers.get("Content-Disposition", "inline").lower() == "inline"
            and "sandbox" not in headers.get("Content-Security-Policy", "").lower())


def _can_decode(response) -> bool:
    """False unless the encoding is one our libraries and a browser are sure to
    undo the same way. A stray space is enough to make them differ: urllib3 and
    http.client can even disagree on whether the page comes in chunks, or how
    long it is. Browsers undo no chunks before HTTP/1.1."""
    original = response.raw._original_response
    return (response.headers.get("Transfer-Encoding", "chunked").lower() == "chunked"
            and original is not None and response.raw.chunked == original.chunked
            and response.raw.length_remaining == original.length
            and (original.version >= 11 or "Transfer-Encoding" not in response.headers)
            and response.headers.get("Content-Encoding", "").lower()
            in ("", "identity", *HTTPResponse.CONTENT_DECODERS))


def _skip_damage(error: UnicodeDecodeError) -> tuple[str, int]:
    """Go on where browsers do after a letter nobody knows. They skip its second
    half too, unless that is plain English. Python stops elsewhere, which could
    hide a tag or make one up."""
    code = error.object[error.start:error.start + 4]
    size = 1
    if 0x81 <= code[0] <= 0xfe and len(code) > 1:
        if code[1] >= 0x80 or (error.encoding == "big5hkscs" and code[:2] in _BIG5_LETTERS):
            size = 2
        elif error.encoding == "gb18030" and _GB18030_FOUR.fullmatch(code):
            size = 4
    return "\ufffd", min(error.start + size, len(error.object))


codecs.register_error("catphish-browser", _skip_damage)


def _decode(raw: bytes, codec: str) -> str:
    """The text a browser would see, damaged or not, with no half characters
    left in it (see models.tidy)."""
    if codec == "iso2022_jp":
        return tidy(_decode_iso2022_jp(raw))
    wide = codec in ("cp932", "cp949", "big5hkscs", "gb18030")
    return tidy(raw.decode(codec, errors="catphish-browser" if wide else "replace"))


def _decode_iso2022_jp(raw: bytes) -> str:
    """Here codes in the text switch between English and Japanese. No address
    we could follow has Japanese letters, so those are only marked."""
    pieces = _SWITCH_LETTERS.split(raw.decode("latin-1"))
    text = pieces[0]
    for code, piece in zip(pieces[1::2], pieces[2::2], strict=True):
        # Browsers mark two switches in a row too.
        text += piece if code in ("(B", "(J") and piece != "" else "\ufffd"
    return text.replace("\x1b", "\ufffd")


def _charsets(raw: bytes, content_type: str) -> tuple[list[str], bool]:
    """Every charset a browser might read a page in, and whether it may show
    nothing at all."""
    if raw.startswith(b"\xef\xbb\xbf"):
        return ["utf-8"], False
    if raw.startswith(b"\xff\xfe"):
        return ["utf-16-le"], False
    if raw.startswith(b"\xfe\xff"):
        return ["utf-16-be"], False
    header = _PLAIN_HTML.fullmatch(content_type)
    name = (header.group(2) or "").lower() if header else ""
    if name in _PLAIN_CHARSETS:
        return ["utf-8" if name.startswith("utf") else "latin-1"], False
    if name in _WIDE_CHARSETS:
        return [_WIDE_CHARSETS[name]], False
    # It may name one in the page, or leave the browser to guess. UTF-16 takes
    # the header or zero bytes.
    readings = ["utf-8", *dict.fromkeys(_WIDE_CHARSETS.values())]
    if b"\0" in raw or _UTF16_NAME.search(name):
        readings += ["utf-16-le", "utf-16-be"]
    named = {name, *(found.decode("latin-1").lower() for found in _PAGE_CHARSET.findall(raw))}
    return readings, (not named.isdisjoint(_BLANK_CHARSETS)
                      or any("&#" in found for found in named))    # letters written as numbers


def _read_page(raw: bytes, content_type: str, base_url: str) -> tuple[str, bool]:
    """The text of a page, and whether it leads to the same place in every
    charset a browser might read it in."""
    charsets, maybe_none = _charsets(raw, content_type)
    if _MAY_REDIRECT.search(raw.replace(b"\0", b"")) is None:
        charsets = charsets[:1]    # nothing to follow in any of them
    leads = {}
    for text in dict.fromkeys(_decode(raw, name) for name in charsets):
        try:
            leads.setdefault(page_redirect(text, base_url)[1], text)
        except ValueError:
            leads.setdefault(None, text)    # an address nothing can open
    found = [text for address, text in leads.items() if address != ""]
    sure = len(leads) == 1 and not (found and maybe_none)
    return (found or list(leads.values()))[0], sure


def _read_start_of_page(response, base_url: str, cutoff: _Cutoff,
                        hurry: bool = False) -> tuple[str, str]:
    """Up to _PAGE_BYTES of the body, decoded leniently, and why that isn't the
    whole page ("" when it is). A page that sends a whole redirect and then goes
    quiet, or never ends, still counts for what it sent: read1 hands over bytes
    as they arrive instead of waiting for a full block, and reading stops soon
    after a redirect has arrived. With `hurry` it stops at the first check,
    and what hadn't arrived by then counts as missing."""
    chunks = []

    content_type = response.headers.get("Content-Type", "")

    def raw() -> bytes:
        return b"".join(chunks)[:_PAGE_BYTES]

    def redirects_away() -> bool:
        nonlocal missing, seen_enough
        if hurry:
            missing = missing or STALLED
            seen_enough = True
            return True
        try:
            page = raw()
            text = _decode(page, _charsets(page, content_type)[0][0])
            seen_enough = page_redirect(text, base_url)[1] != ""
        except ValueError:
            pass    # only broken addresses so far; a good one may follow
        return seen_enough

    total = 0
    seen_enough = False
    missing = "" if _can_decode(response) else UNREADABLE
    with cutoff.end_page_when(redirects_away):
        while True:
            if total > _PAGE_BYTES:
                missing = missing or TOO_LONG
                break
            try:
                # One byte past the limit is enough to know there is more.
                chunk = response.raw.read1(min(8192, _PAGE_BYTES + 1 - total),
                                           decode_content=True)
            except (HTTPError, OSError, ValueError) as exc:
                # Browsers show what there is of a page whose server hung up
                # early, but for a broken chunked page they show an error.
                broken = isinstance(exc, ProtocolError) and not seen_enough
                if isinstance(exc, DecodeError) or (broken and response.raw.chunked):
                    missing = UNREADABLE
                elif broken and isinstance(exc.args[-1], http.client.IncompleteRead):
                    missing = missing or CUT_SHORT
                else:
                    missing = missing or STALLED
                break
            if not chunk:
                break
            chunks.append(chunk)
            total = total + len(chunk)
    if seen_enough:
        missing = missing or STALLED    # we hung up, which can look like its end
    html, sure = _read_page(raw(), content_type, base_url)
    return html, missing if sure else UNREADABLE


def trace_redirects(url: str, max_hops: int = DEFAULT_MAX_HOPS,
                    timeout_s: float = DEFAULT_TIMEOUT_S,
                    budget_s: float = DEFAULT_BUDGET_S,
                    profile: profiles.VisitProfile | None = None) -> dict:
    """Follow `url` hop by hop and return the whole chain.

    `profile` sets the browser identity the requests claim (desktop when not
    given). The residential proxy is used when one is configured.

    The returned dict:
      start_url     the URL given
      final_url     the last URL actually reached (the landing page)
      hops          one entry per URL visited, in order:
                    {"url", "status", "kind", "next"}
                    status is the HTTP code (None if the request failed);
                    kind says how this hop sent us on: "http" (3xx),
                    "header" (Refresh), "meta", "script", or "" for the
                    landing page
      redirects     how many times we were sent somewhere else
      stopped       why it ended: "landed", "too_many_hops", "loop",
                    "blocked", "sensitive", "timeout", "error", "not_web",
                    or "unfinished" when it reached a page but may have
                    missed a redirect, because a page was too long, odd or
                    in a form we can't read
      error         a human-readable reason when stopped isn't "landed"
      cross_domain  True if the landing page is on a different registered
                    domain from the one in the message
    """
    if type(url) is not str or not _is_web_url(url):
        raise ValueError("url must be an http:// or https:// URL")
    if type(max_hops) is not int or max_hops < 1:
        raise ValueError("max_hops must be a positive integer")
    for name, value in (("timeout_s", timeout_s), ("budget_s", budget_s)):
        if type(value) is not int and type(value) is not float:
            raise ValueError(name + " must be a number")
        if value <= 0:
            raise ValueError(name + " must be greater than zero")
    if profile is None:
        profile = profiles.DESKTOP
    if type(profile) is not profiles.VisitProfile:
        raise ValueError("profile must be a VisitProfile")
    private = is_sensitive_link(url)
    url = as_opened(url)
    headers = profiles.request_headers(profile)
    proxy = proxy_settings.load()
    proxies = None
    if proxy is not None:
        proxies = proxy.for_requests()

    hops = []
    unclear = False
    seen = set()
    current = url
    stopped = "too_many_hops"
    error = "gave up after %d redirects" % max_hops
    deadline = time.monotonic() + budget_s
    session = _TraceSession()
    session.trust_env = False  # No implicit proxies or .netrc credentials.
    cutoff = _Cutoff(budget_s)
    session.mount("http://", _TraceAdapter(cutoff))
    session.mount("https://", _TraceAdapter(cutoff))

    try:
        # max_hops redirects means max_hops + 1 pages: the start plus one
        # per redirect followed.
        for _step in range(max_hops + 1):
            if current in seen:
                stopped = "loop"
                error = "the chain loops back to a page it already visited"
                break
            seen.add(current)

            if private or is_sensitive_link(current):
                stopped = "sensitive"
                error = "not followed: potentially private or single-use link"
                # Preserve a private-literal warning without resolving a
                # sensitive hostname or passing its URL to a transport.
                try:
                    address = ipaddress.ip_address(urlparse(current).hostname or "")
                except ValueError:
                    pass
                else:
                    if not public_address(str(address)):
                        stopped, error = "blocked", "not followed: " + PRIVATE
                        hops.append({"url": current, "status": None, "kind": "", "next": ""})
                break
            host = urlparse(current).hostname or ""
            if host == "":
                stopped = "error"
                error = "a hop has no hostname"
                break
            # Checked here, locally, before anything is sent: through a proxy
            # this is the only place a private target can still be caught.
            # Any problem stops the trace, so an unresolvable host is never
            # handed to the proxy to resolve on its side.
            problem = host_problem(host)
            if problem != "":
                hops.append({"url": current, "status": None, "kind": "", "next": ""})
                if problem == PRIVATE:
                    stopped = "blocked"
                else:
                    stopped = "error"
                error = "not followed: " + problem
                break
            if not _usual_port(current):
                hops.append({"url": current, "status": None, "kind": "", "next": ""})
                stopped, error = "error", "not followed: " + OTHER_PORT
                break

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                stopped = "timeout"
                error = "ran out of time after %d redirects" % len(hops)
                break

            try:
                response = session.get(current, headers=headers, allow_redirects=False,
                                       timeout=min(timeout_s, remaining), stream=True,
                                       proxies=proxies)
            except requests.RequestException as exc:
                # Only the exception's class name is kept: its message can
                # echo the proxy URL, credentials included.
                hops.append({"url": current, "status": None, "kind": "", "next": ""})
                stopped = "error"
                error = "request failed: " + type(exc).__name__
                if time.monotonic() >= deadline:
                    stopped = "timeout"
                    error = "ran out of time waiting for a page"
                break
            if time.monotonic() >= deadline:
                # Cut off partway through the headers, so a redirect in them may
                # be missing. This isn't a page the chain landed on.
                response.close()
                hops.append({"url": current, "status": None, "kind": "", "next": ""})
                stopped = "timeout"
                error = "ran out of time waiting for a page"
                break

            status = response.status_code
            kind = ""
            next_url = ""
            missing = ""
            try:
                location = response.headers.get("Location", "")
                if status in _REDIRECT_CODES and location != "":
                    kind, next_url = "http", leads_to(current, location)
                else:
                    # Browsers act on these whatever the status, error pages
                    # included. A status under 200 announces another reply,
                    # which we never see.
                    unclear = unclear or status < 200
                    by_header = ""
                    try:
                        address = _refresh_address(response.headers.get("Refresh", ""))
                        if address != "":
                            by_header = leads_to(current, address)
                    except ValueError:
                        unclear = True
                    if (status not in _NO_PAGE_CODES
                            and _shown_as_html(response.headers.get("Content-Type", ""))):
                        html, missing = _read_start_of_page(
                            response, current, cutoff, hurry=by_header != "")
                        if time.monotonic() >= deadline:
                            missing = missing or STALLED
                        # A redirect we found in garbled text may be a decoy.
                        unclear = unclear or missing == UNREADABLE
                        kind, next_url = page_redirect(html, current)
                        # Browsers act on a refresh tag only when the whole page has
                        # arrived. Scripts run at once, unless the server hangs up.
                        if missing == CUT_SHORT or (missing == STALLED and kind == "meta"):
                            unclear = unclear or kind != ""
                    if by_header != "":
                        # Which of the two wins depends on the browser and on
                        # timing. The one in the page usually does.
                        unclear = unclear or missing != "" or next_url not in ("", by_header)
                        if next_url == "":
                            kind, next_url = "header", by_header
                    if missing == CUT_SHORT:
                        missing = ""    # nothing more is coming
                    if next_url != "" and not _plain_page(status, response.headers):
                        unclear = True
                # What other letters mean in an address depends on the charset.
                unclear = unclear or not next_url.isascii()
            except (requests.RequestException, ValueError):
                # The page broke off, or sends us to an address nothing can open.
                missing = UNREADABLE
            finally:
                response.close()
                cutoff.hang_up()

            next_url = as_opened(next_url)
            hops.append({"url": current, "status": status, "kind": kind, "next": next_url})

            if next_url == "":
                error = missing or (UNCLEAR if unclear else "")
                stopped = "landed" if error == "" else "unfinished"
                break
            if not _is_web_url(next_url):
                # mailto:, tel:, intent:, javascript: ... nothing to fetch.
                stopped = "not_web"
                error = "the last hop points to a non-web address"
                break
            current = next_url
    finally:
        cutoff.stop()
        session.close()

    final_url = url
    if len(hops) > 0:
        final_url = hops[-1]["url"]

    redirects = 0
    for hop in hops:
        if hop["next"] != "":
            redirects = redirects + 1

    start_domain = _registered_domain((urlparse(url).hostname or "").lower())
    final_domain = _registered_domain((urlparse(final_url).hostname or "").lower())

    return {
        "start_url": url,
        "final_url": final_url,
        "hops": hops,
        "redirects": redirects,
        "stopped": stopped,
        "error": error,
        "cross_domain": start_domain != final_domain,
    }


def redirect_findings(trace: dict) -> list[Finding]:
    """Turn a trace into findings for the case.

    Silent when nothing redirected: one finding per link saying "no
    redirects" would bury the findings that matter. Weights are modest
    because a redirect on its own is normal (newsletters track clicks);
    what scores is where the chain ends up and how it got there.
    """
    if type(trace) is not dict:
        raise ValueError("trace must be the dict returned by trace_redirects")
    for key in ("start_url", "final_url", "hops", "redirects", "stopped", "cross_domain"):
        if key not in trace:
            raise ValueError("trace is missing '" + key + "'")

    findings = []
    start_host = (urlparse(trace["start_url"]).hostname or "").lower()
    # A chain can stop on Google's "you are leaving" page. The site named there counts.
    final_url = follow(trace["final_url"]).end
    final_host = (urlparse(final_url).hostname or "").lower()
    start_domain = _registered_domain(start_host)
    final_domain = _registered_domain(final_host)

    if trace["stopped"] == "blocked" and trace["redirects"] > 0:
        # A public link that forwards into a private address is an attack
        # on whoever follows it (or on us), not a normal redirect.
        findings.append(Finding(
            WARN, "Redirect into a private network",
            "%s forwards to %s, an address on a private or internal "
            "network. It was not opened." % (start_domain, final_host),
            weight=15, category="url"))

    if trace["redirects"] == 0:
        return findings

    hop_word = "redirect"
    if trace["redirects"] != 1:
        hop_word = "redirects"

    if trace["cross_domain"] or final_url != trace["final_url"] and final_domain != start_domain:
        if start_domain in SHORTENERS:
            # The shortener is already flagged by the URL heuristics. Here
            # the useful thing is simply revealing where it goes.
            findings.append(Finding(
                INFO, "Shortened link revealed",
                "%s leads to %s after %d %s." % (start_domain, final_domain,
                                                 trace["redirects"], hop_word),
                category="url"))
        else:
            # Context, not risk. Almost every marketing email wraps its links
            # in a click tracker on another domain (a clean Uber Eats promo
            # was scored SUSPICIOUS for exactly this), so the hop itself adds
            # nothing. Risk comes from WHERE it lands: a suspicious landing
            # site is scored just below, and a newly registered landing
            # domain is scored by the reputation stage.
            findings.append(Finding(
                INFO, CROSS_DOMAIN_TITLE,
                "The link says %s but sends you through %d %s to %s. That "
                "alone is normal for newsletters that track clicks; what "
                "matters is the site it lands on." % (
                    start_domain, trace["redirects"], hop_word, final_domain),
                weight=0, category="url"))

        # The landing page gets the same offline heuristics as a link in
        # the message would: a lookalike or a .top domain is just as bad
        # when it's hidden behind a redirect. Only when the domain changed,
        # since an unchanged domain was already checked as the original link,
        # and so was the one a forwarding page names.
        landed = analyze_url(trace["final_url"])
        # Plain http on its own is left out: plenty of old, harmless sites
        # still serve it, and calling them "suspicious" for that alone
        # would teach people to ignore this finding.
        serious = []
        for flag in landed.flags:
            if flag != "unencrypted http link":
                serious.append(flag)
        if len(serious) > 0 and analyze_url(trace["start_url"]).domain != final_domain:
            # 20, up from 15, because this finding now carries the risk the
            # cross-domain hop used to share: a hidden lookalike is as bad as
            # a visible one (scanner gives a flagged link 10-20).
            findings.append(Finding(
                WARN, "Redirect lands on a suspicious site",
                "%s: %s." % (final_domain, "; ".join(serious)),
                weight=20, category="url"))

    hidden_kinds = []
    for hop in trace["hops"]:
        if hop["kind"] == "header" and "a Refresh header" not in hidden_kinds:
            hidden_kinds.append("a Refresh header")
        if hop["kind"] == "meta" and "a meta refresh tag" not in hidden_kinds:
            hidden_kinds.append("a meta refresh tag")
        if hop["kind"] == "script" and "a script" not in hidden_kinds:
            hidden_kinds.append("a script")
    if len(hidden_kinds) > 0:
        findings.append(Finding(
            WARN, "Redirect hidden in page code",
            "A page in the chain forwards you with %s instead of a normal "
            "redirect, a common way to get past link scanners." % " and ".join(hidden_kinds),
            weight=10, category="url"))

    if trace["redirects"] >= 4:
        # Context only. Ad and email trackers chain three or four hops
        # (tracker, then campaign link, then http -> https, then www), so
        # length alone can't separate a promo from a scam. The landing site
        # decides that.
        findings.append(Finding(
            INFO, "Long redirect chain",
            "The link bounces through %d redirects before landing. Common "
            "with ad and email click trackers; judge it by where it lands."
            % trace["redirects"],
            weight=0, category="url"))

    return findings


def landing_domain(trace: dict) -> str:
    """The registered domain a trace landed on, when it differs from the
    domain the link started on. Empty string otherwise (no redirect off the
    site, or the chain never reached a page).

    The reputation stage looks up this domain's age: a promo that lands on
    a 15-year-old site and a parcel scam that lands on a 3-day-old one look
    identical hop by hop, and age is what tells them apart.
    """
    if type(trace) is not dict:
        raise ValueError("trace must be the dict returned by trace_redirects")
    for key in ("final_url", "stopped", "cross_domain"):
        if key not in trace:
            raise ValueError("trace is missing '" + key + "'")
    final_url = follow(trace["final_url"]).end
    if trace["cross_domain"] is not True and final_url == trace["final_url"]:
        return ""
    if trace["stopped"] not in ("landed", "unfinished"):
        return ""
    host = (urlparse(final_url).hostname or "").lower()
    return _registered_domain(host)


def trace_url(url: str, kind: str = "email") -> dict | None:
    """Trace one link taken from a message, or None if it isn't a web link.

    `kind` is the message type ("email" or "sms"): a link from a text is
    traced as a phone would open it, since that is who the kit expects.

    Like findings_for_url, a mailto: or tel: link is skipped rather than
    raised, because one odd link in untrusted message text must not fail
    the whole scan.
    """
    if type(url) is not str:
        raise ValueError("url must be a string")
    if not _is_web_url(url):
        return None
    return trace_redirects(url, profile=profiles.for_kind(kind))


def findings_for_url(url: str) -> list[Finding]:
    """Trace one link from a message and return its findings.

    Links come out of untrusted message text, so one that isn't a plain
    http(s) URL is skipped here (it has nothing to follow) rather than
    raised: a single odd link must not fail the whole scan. Bad *arguments*
    from code still raise in trace_redirects itself.
    """
    if type(url) is not str:
        raise ValueError("url must be a string")
    if not _is_web_url(url):
        return []
    return redirect_findings(trace_redirects(url))

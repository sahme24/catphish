"""Exercise worker boundaries without real browser visits or public DNS."""

import asyncio
import json
import socket

import pytest

from threadline import browser_rpc, egress, public_net, redirects, sandbox


@pytest.mark.parametrize("address", [
    "0.0.0.0", "127.0.0.1", "10.0.0.1", "192.168.1.1", "100.64.0.1",
    "169.254.169.254", "168.63.129.16", "224.0.0.1", "::1", "fd00::1",
    "fe80::1%eth0", "::ffff:169.254.169.254", "64:ff9b::a00:1", "ff02::1",
    "fec0::1", "feff::1", "::", "::10.0.0.1", "::8.8.8.8",
    # Every other way to put an IPv4 address inside an IPv6 one, whatever the address.
    "::ffff:0:127.0.0.1", "::ffff:0:169.254.169.254", "::ffff:0:8.8.8.8", "64:ff9b::7f00:1", "64:ff9b::808:808",
    "64:ff9b:1::7f00:1", "64:ff9b:1::808:808", "2002:7f00:1::1", "2002:808:808::1", "2001:0:7f00:1::1",
    "2001::808:808", "100::1", "4000::1", "::ffff:168.63.129.16",
])
def test_private_or_special_destination_rejected(address):
    assert not public_net.public_address(address)


@pytest.mark.parametrize("address", ["8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8", "2a00:1450::1",
                                     "2001:4860:4860::8888", "2600:1f18::1", "2400:cb00::1", "2c0f:fb50::1"])
def test_ordinary_addresses_are_public(address):
    assert public_net.public_address(address)


def _answer(ip):
    return socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)


def test_gateway_rejects_mixed_answers_and_non_web_ports(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda *a, **kw: [_answer("1.1.1.1"), _answer("127.0.0.1")])
    with pytest.raises(PermissionError):
        public_net.public_ip("mixed.example", 443)
    with pytest.raises(PermissionError):
        public_net.public_ip("any.example", 22)


def test_tracer_connects_to_checked_ip_preserving_hostname(monkeypatch):
    calls = []
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [_answer("1.1.1.1")])
    monkeypatch.setattr(socket, "create_connection", lambda addr, timeout: calls.append(addr))
    connection = redirects._HTTPSPool.ConnectionCls("public.example", 443)
    connection._new_conn()
    assert calls == [("1.1.1.1", 443)]
    assert connection.host == "public.example"


def test_tracer_rechecks_on_actual_connection(monkeypatch):
    answers = iter([[_answer("1.1.1.1")], [_answer("169.254.169.254")]])
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: next(answers))
    monkeypatch.setattr(socket, "create_connection", lambda *a, **kw: pytest.fail("unexpected dial"))
    monkeypatch.setattr(redirects.proxy_settings, "load", lambda: None)
    assert redirects.trace_redirects("https://public.example/")["stopped"] == "error"


def test_redirect_to_sensitive_target_stops_before_dns(monkeypatch):
    checked = []
    monkeypatch.setattr(redirects, "host_problem", lambda host: checked.append(host) or "")

    class Response:
        headers = {"Location": "https://private.example/reset-password?token=12345"}
        status_code = 301

        def close(self):
            pass

    monkeypatch.setattr(redirects.requests.Session, "get", lambda *a, **kw: Response())
    trace = redirects.trace_redirects("https://public.example/")
    assert trace["stopped"] == "sensitive"
    assert checked == ["public.example"]


def test_gateway_only_dials_pinned_public_ip(monkeypatch):
    calls = []

    async def run():
        async def dial(host, port):
            calls.append((host, port))
            raise ConnectionRefusedError

        monkeypatch.setattr(asyncio, "open_connection", dial)
        monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [_answer("1.1.1.1")])
        reader = asyncio.StreamReader()
        reader.feed_data(b"\x05\x01\x00\x05\x01\x00\x03\x04test\x01\xbb")

        class Writer:
            def write(self, data):
                pass

        await egress._connect(reader, Writer())

    asyncio.run(run())
    assert calls == [("1.1.1.1", 443)]


def test_worker_sends_only_a_visit_and_checks_reply(monkeypatch, tmp_path):
    socket_path = str(tmp_path / "browser.sock")
    monkeypatch.setattr(sandbox, "_WORKER_SOCKET", socket_path)
    monkeypatch.setattr(sandbox, "_ENABLED", True)
    received = []

    async def serve(reader, writer):
        writer.write(b"ready\n")
        request = json.loads(await reader.readline())
        received.append(request)
        result = sandbox._blank_result()
        result.update(url=request["url"], status=200)
        writer.write(json.dumps(result).encode() + b"\n")
        await writer.drain()
        writer.close()

    async def run():
        async with await asyncio.start_unix_server(serve, socket_path):
            result = await sandbox.detonate("https://example.org/", referer="private")
            assert result["status"] == 200
            sensitive = await sandbox.detonate("https://example.org/reset")
            assert sensitive["error"] == "skipped"

    asyncio.run(run())
    assert received == [{"url": "https://example.org/", "timeout_ms": 30000,
                         "profile": "desktop", "email": False, "consented": False, "until": None, "boxes": False}]


def test_missing_worker_cannot_launch_local_browser(monkeypatch, tmp_path):
    monkeypatch.setattr(sandbox, "_WORKER_SOCKET", str(tmp_path / "missing"))
    monkeypatch.setattr(sandbox, "_ENABLED", True)
    monkeypatch.setattr(sandbox, "async_playwright", lambda: pytest.fail("local launch"), raising=False)
    result = asyncio.run(sandbox.detonate("https://example.org/"))
    assert result["error"] == "unavailable"


@pytest.mark.parametrize("field, value", [
    ("screenshot", '"><script>'), ("screenshot", "bm90LWpwZWc="), ("url", "different"),
    ("redirects", [{"status": "bad"}]), ("third_party_hosts", [{}]), ("status", []),
])
def test_untrusted_worker_replies_rejected(field, value):
    template = sandbox._blank_result()
    with pytest.raises(ValueError):
        browser_rpc._check_result({**template, field: value}, "", template)


@pytest.mark.parametrize("value", [None, 0, 3])
def test_a_worker_reply_with_the_frame_count_is_accepted(value):
    template = sandbox._blank_result()
    reply = {**template, "search_field_count": 2, "sized_iframe_count": value}
    assert browser_rpc._check_result(reply, "", template) is reply


@pytest.mark.parametrize("field, value", [("sized_iframe_count", True), ("sized_iframe_count", "1"),
                                          ("search_field_count", None), ("search_field_count", "2")])
def test_a_worker_reply_with_a_wrong_count_is_refused(field, value):
    template = sandbox._blank_result()
    with pytest.raises(ValueError):
        browser_rpc._check_result({**template, field: value}, "", template)

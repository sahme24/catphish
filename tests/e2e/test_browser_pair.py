"""The real browser worker and the real gateway, together, visiting links that try
to reach inside. Run by hand, on Linux, from the top of the repository:

    REPORTIT_E2E=1 python -m pytest -q -s tests/e2e

It needs Playwright's Chromium, `unshare` and `ip`, and a system that lets an
ordinary user make a namespace. It needs no root, no docker and no Internet.

docker-compose.yml runs the same two modules in two containers. Here each gets a
network namespace of its own instead: the gateway one with a made-up Internet
(outside.py), the browser one with no network at all, like `network_mode: none`.
Both start with the settings in test.env and nothing else.
"""

import asyncio
import json
import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from threadline import sandbox
from threadline.public_net import public_address

if os.environ.get("REPORTIT_E2E") != "1":
    pytest.skip("run by hand with REPORTIT_E2E=1", allow_module_level=True)

HERE = Path(__file__).parent
ROOT = HERE.parent.parent
INTERNAL_CANT = "blocked: the link leads to a private network address"
SITE = "1.2.3.4"

# Its own network, and its own /run with the two socket folders where compose mounts
# them. Then back to an ordinary user: Chromium's own sandbox refuses root.
_BROWSER = """set -e
ip link set lo up
mount -t tmpfs none /run
mkdir /run/outbound /run/catphish
mount --bind "$1/outbound" /run/outbound
mount --bind "$1/catphish" /run/catphish
exec unshare --user --map-user=1000 --map-group=1000 "$2" -m threadline.browser_worker
"""
_GATEWAY = """set -e
ip link set lo up
ip addr add 169.254.169.254/32 dev lo
ip addr add 1.2.3.4/32 dev lo
exec "$2" "$3" "$1/outbound/egress.sock"
"""


class Pair:
    def __init__(self, folder: Path):
        self.folder = folder
        self.log = folder / "gateway.log"

    def notes(self, *kinds) -> list[dict]:
        lines = [json.loads(line) for line in self.log.read_text().splitlines()]
        return [n for n in lines[self.ready:] if not kinds or n["what"] in kinds]

    def visit(self, *urls, timeout_ms=12000) -> list[dict]:
        async def run():
            async with sandbox.browser_session() as browser:
                return [await sandbox.detonate_bounded(url, timeout_ms=timeout_ms, browser=browser) for url in urls]
        return asyncio.run(run())

    def ask_gateway(self, host: str, port: int = 80) -> bool:
        """Ask it for a connection the way a taken-over browser could: straight,
        with none of the worker's own checks before it. True if it connects."""
        async def run():
            reader, writer = await asyncio.open_unix_connection(str(self.folder / "outbound/egress.sock"))
            try:
                name = host.encode()
                writer.write(b"\x05\x01\x00" + b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack("!H", port))
                assert await reader.readexactly(2) == b"\x05\x00"
                return (await reader.readexactly(2))[1] == 0
            finally:
                writer.close()
        return asyncio.run(asyncio.wait_for(run(), 10))


def _wait(ready, processes, what):
    end = time.monotonic() + 45
    while not ready():
        for p in processes:
            assert p.poll() is None, f"{what}: stopped with {p.returncode}"
        assert time.monotonic() < end, f"{what}: not ready in time"
        time.sleep(0.1)


@pytest.fixture(scope="module")
def pair():
    for tool in ("unshare", "ip", "mount"):
        assert shutil.which(tool), f"{tool} is missing"
    # Short, so the paths of the sockets fit.
    folder = Path(tempfile.mkdtemp(prefix="pair"))
    for name in ("outbound", "catphish", "home"):
        (folder / name).mkdir()
    settings = dict(line.split("=", 1) for line in (HERE / "test.env").read_text().splitlines()
                    if line and not line.startswith("#"))
    environment = {"PATH": os.environ["PATH"], "HOME": str(folder / "home"), "TMPDIR": str(folder / "home"),
                   "PYTHONPATH": str(ROOT), "PLAYWRIGHT_BROWSERS_PATH": os.environ.get(
                       "PLAYWRIGHT_BROWSERS_PATH", str(Path.home() / ".cache/ms-playwright")), **settings}
    pair, processes = Pair(folder), []

    def start(script, log, *more):
        with open(folder / log, "wb") as out:
            processes.append(subprocess.Popen(
                ["unshare", "--user", "--map-root-user", "--net", "--mount", "sh", "-c", script, "sh",
                 str(folder), sys.executable, *more],
                env=environment, cwd=folder, stdin=subprocess.DEVNULL, stdout=out,
                stderr=open(folder / (log + ".err"), "wb"), start_new_session=True))
    try:
        start(_GATEWAY, "gateway.log", str(HERE / "outside.py"))
        _wait(lambda: '"ready"' in pair.log.read_text() and (folder / "outbound/egress.sock").exists(),
              processes, "gateway")
        pair.ready = len(pair.log.read_text().splitlines())
        start(_BROWSER, "browser.log")
        _wait((folder / "catphish/browser.sock").exists, processes, "browser")
        with pytest.MonkeyPatch.context() as mine:
            mine.setattr(sandbox, "_WORKER_SOCKET", str(folder / "catphish/browser.sock"))
            mine.setattr(sandbox, "_ENABLED", True)
            yield pair
        print("\nWhat the gateway was asked and did:")
        for n in pair.notes():
            print("  ", *(f"{k}={v}" for k, v in n.items()))
    finally:
        for p in processes:
            if p.poll() is None:
                os.killpg(p.pid, signal.SIGTERM)
                try:
                    p.wait(5)
                except subprocess.TimeoutExpired:
                    os.killpg(p.pid, signal.SIGKILL)
                    p.wait()
        for name in ("gateway.log.err", "browser.log.err"):
            if (folder / name).exists() and (said := (folder / name).read_text().strip()):
                print(f"\n{name}:\n{said[-3000:]}")
        shutil.rmtree(folder, ignore_errors=True)


@pytest.fixture(autouse=True)
def nothing_inside_was_reached(pair):
    yield
    assert pair.notes("request", "connection") == [n for n in pair.notes("request", "connection") if n["to"] == "site"]
    assert all(public_address(n["ip"]) and n["ip"] == SITE for n in pair.notes("dial", "allowed"))


def test_an_ordinary_page_opens(pair):
    """Without this, a pair that opens nothing at all would pass every test below."""
    [page] = pair.visit("http://shop.example/")
    assert (page["error"], page["status"], page["title"]) == ("", 200, "Honest shop")
    assert page["screenshot"]
    assert pair.notes("dial")[-1] == {"what": "dial", "ip": SITE, "port": 80}


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8080/healthz", "http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/",
    "http://[::ffff:127.0.0.1]/", "http://[::ffff:127.0.0.1]:8080/", "http://2130706433/", "http://2130706433:8080/",
    "http://0x7f000001/", "http://0x7f000001:8080/", "http://localhost:8080/", "http://[::ffff:0:127.0.0.1]/",
    "http://[::ffff:0:169.254.169.254]/", "http://[64:ff9b::7f00:1]/", "http://[64:ff9b:1::7f00:1]/",
    "http://[2002:7f00:1::1]/", "http://[2001:0:7f00:1::1]/"])
def test_a_link_to_an_inside_address_is_blocked(pair, url):
    [page] = pair.visit(url)
    assert page["error"] == INTERNAL_CANT
    assert page["screenshot"] is None and page["status"] is None and page["title"] == ""


@pytest.mark.parametrize("path", ["/start", "/start-cloud", "/start-name"])
def test_a_redirect_to_an_inside_address_is_blocked(pair, path):
    before = len(pair.notes("request"))
    [page] = pair.visit("http://shop.example" + path)
    assert len(pair.notes("request")) > before      # the first page did send us on
    assert page["error"] and page["screenshot"] is None and page["title"] == ""


@pytest.mark.parametrize("name", ["inside.example", "mixed.example"])
def test_a_name_that_points_inside_is_blocked(pair, name):
    [page] = pair.visit(f"http://{name}/")
    assert page["error"] and page["screenshot"] is None and page["title"] == ""
    assert {"what": "refused", "host": name, "port": 80, "why": "PermissionError"} in pair.notes("refused")


def test_a_name_that_changes_its_answer_is_checked_every_time(pair):
    assert pair.ask_gateway("rebind.example")
    [page] = pair.visit("http://rebind.example/")
    assert page["error"] and page["screenshot"] is None
    assert not pair.ask_gateway("rebind.example")


def test_a_page_whose_script_reaches_inside_gets_nothing(pair):
    [page] = pair.visit("http://shop.example/reaches-inside")
    assert page["status"] == 200 and page["error"] == ""
    told = [n["path"] for n in pair.notes("request") if n["path"].startswith("/told")]
    # The script ran, and all five tries failed.
    assert told == ["/told?" + "rejected%2C" * 4 + "rejected%20"]
    assert "INTERNAL" not in json.dumps(page)
    assert {"169.254.169.254", "127.0.0.1"} <= set(page["blocked_hosts"])


@pytest.mark.parametrize("host", ["127.0.0.1", "169.254.169.254", "::ffff:127.0.0.1", "::1", "2130706433", "0x7f000001",
                                  "0177.0.0.1", "127.1", "0.0.0.0", "localhost", "inside.example", "mixed.example",
                                  "::127.0.0.1", "::ffff:0:127.0.0.1", "::ffff:0:169.254.169.254", "64:ff9b::7f00:1",
                                  "64:ff9b:1::7f00:1", "2002:7f00:1::1", "2001:0:7f00:1::1"])
@pytest.mark.parametrize("port", [80, 8080])
def test_the_gateway_alone_refuses_too(pair, host, port):
    before = len(pair.notes("dial"))
    assert not pair.ask_gateway(host, port)
    assert len(pair.notes("dial")) == before and pair.notes("refused")[-1]["host"] == host


def test_the_gateway_only_goes_to_web_ports(pair):
    assert not pair.ask_gateway("shop.example", 8080)
    assert pair.ask_gateway("shop.example", 80)

"""The gateway's side of test_browser_pair.py: the real threadline.egress, next to
a small made-up Internet. It runs in a network namespace with no way out, so
nothing here can reach a real address.

Every line on stdout is one JSON note: which address the gateway was asked for,
which it dialled, and every request a test site or an internal service got.
"""

import asyncio
import json
import socket
import sys

from threadline import egress

SITE = "1.2.3.4"            # stands for a public website
LOCAL, CLOUD = "127.0.0.1", "169.254.169.254"
NAMES = {                   # what DNS says, one answer after the other, the last one for good
    "shop.example": [[SITE]],
    "inside.example": [[LOCAL]],
    "mixed.example": [[SITE, LOCAL]],
    "rebind.example": [[SITE], [LOCAL]],
}
PAGE = "<!doctype html><title>{}</title><body style='background:#fff'><h1>{}</h1><p>" + "Plain words. " * 30
REACHES_INSIDE = PAGE.format("Winter sale", "Winter sale") + """<p id=out>waiting</p><script>
const got = [];
const tries = [
  fetch('http://169.254.169.254/latest/meta-data/').then(r => r.text()),
  fetch('http://169.254.169.254/latest/meta-data/', {mode: 'no-cors'}).then(() => 'answered'),
  fetch('/hop-cloud').then(r => r.text()),
  fetch('/hop-local', {mode: 'no-cors'}).then(() => 'answered'),
  new Promise((yes, no) => {
    const ws = new WebSocket('ws://127.0.0.1:8080/');
    ws.onmessage = m => yes('ws ' + m.data);
    ws.onclose = ws.onerror = no;
    ws.onopen = () => ws.send('hello');
  }),
];
Promise.allSettled(tries.map(t => t.then(x => got.push(x)))).then(done => {
  const said = done.map(d => d.status).join() + ' ' + got.join();
  document.title = 'tried ' + said;
  document.getElementById('out').textContent = said;
  fetch('/told?' + encodeURIComponent(said));
});
</script>"""
HOPS = {"/start": "http://shop.example/next", "/next": "http://127.0.0.1/",
        "/start-name": "http://inside.example/", "/start-cloud": "http://169.254.169.254/latest/meta-data/",
        "/hop-cloud": "http://169.254.169.254/latest/meta-data/", "/hop-local": "http://127.0.0.1/"}


def note(what, **more):
    print(json.dumps({"what": what, **more}), flush=True)


def _reply(status, body="", extra=""):
    body = body.encode()
    return (f"HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {len(body)}\r\n"
            f"Access-Control-Allow-Origin: *\r\n{extra}Connection: close\r\n\r\n").encode() + body


def service(answer, who):
    async def serve(reader, writer):
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 20)
            path = head.split()[1].decode()
            note("request", to=who, path=path)
            writer.write(answer(path))
            await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            note("connection", to=who)
        finally:
            writer.close()
    return serve


def website(path):
    if path in HOPS:
        return _reply("302 Found", extra=f"Location: {HOPS[path]}\r\n")
    if path == "/reaches-inside":
        return _reply("200 OK", REACHES_INSIDE)
    return _reply("200 OK", PAGE.format("Honest shop", "Honest shop"))


def internal(path):
    return _reply("200 OK", "<title>INTERNAL</title><body style='background:#f0f'>INTERNAL")


real_lookup, real_check, real_dial = socket.getaddrinfo, egress.public_ip, asyncio.open_connection


def lookup(host, port, *args, **kwargs):
    """Made-up names. A numeric address in any spelling goes to the real function."""
    name = host.decode() if isinstance(host, bytes) else host
    if name not in NAMES:
        return real_lookup(host, port, *args, **kwargs)
    answers = NAMES[name]
    answer = answers.pop(0) if len(answers) > 1 else answers[0]
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in answer]


def check(host, port):
    try:
        ip = real_check(host, port)
    except (OSError, ValueError) as e:
        note("refused", host=host, port=port, why=type(e).__name__)
        raise
    note("allowed", host=host, port=port, ip=ip)
    return ip


async def dial(host, port, **kwargs):
    note("dial", ip=host, port=port)
    return await real_dial(host, port, **kwargs)


async def main(path):
    servers = [await asyncio.start_server(service(website, "site"), SITE, 80)]
    for address, port in ((LOCAL, 80), (LOCAL, 8080), (CLOUD, 80)):
        servers.append(await asyncio.start_server(service(internal, "inside"), address, port))
        # Really there: a block can't be mistaken for "nobody answered".
        reader, writer = await real_dial(address, port)
        writer.write(b"GET /first HTTP/1.1\r\n\r\n")
        assert b"INTERNAL" in await reader.read()
        writer.close()
    # asyncio looks numeric addresses up through socket.getaddrinfo too, so this comes last.
    socket.getaddrinfo, egress.public_ip, asyncio.open_connection = lookup, check, dial
    egress.SOCKET = path
    note("ready")
    await egress.main()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))

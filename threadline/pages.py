"""Gets the site's own pages ready to send.

Every file a page loads gets an address that names what is in it. A browser can
keep such a file for good, and a release still shows at once: the page is asked
for every time, and a changed file has a new address. A page that is still the
same is answered with a short "not changed".
"""

from __future__ import annotations

import base64
import functools
import hashlib
import re
from pathlib import Path

from starlette.datastructures import Headers
from starlette.responses import Response

# A file of ours in a page, with the number people gave it. The letters
# (/static/fonts) keep their plain address, which the style sheet uses too.
_FILE = re.compile(r"""(?<=["'(])/static/([\w./-]+\.(?:css|js|svg|png|jpg|ico))(\?[\w=&;.-]*)?(?=["')])""")
_STYLE_FILE = re.compile(r'<link rel="stylesheet" href="/static/([\w./-]+\.css)[^"]*">')
_STYLE = re.compile(r"(<style>)(.*?)(</style>)", re.S)
_CSS_NOTE = re.compile(r"""("[^"\n]*"|'[^'\n]*')|/\*.*?\*/""", re.S)

# The bar at the top and the script under it, as the front page has them. Every
# other page that leaves room for the bar gets a copy, so nothing moves down when
# shared.js is here, and the colours somebody picked are there from the start.
_BAR = re.compile(r'<header id="topbar">.+?</header>\n<script>.*?</script>\n', re.S)
_NO_BAR = '<header id="topbar"></header>\n'
_COLOURS = """<script>
try { document.documentElement.dataset.theme = localStorage.getItem("catphish-theme") || "dark"; } catch (e) { /* it keeps nothing */ }
</script>
"""

FOREVER = "public, max-age=31536000, immutable"


def _scripts(text: str) -> list[str]:
    """The scripts written in a page. Our pages open every one with a plain <script>."""
    return [part.partition("</script>")[0] for part in text.split("<script>")[1:]]


@functools.lru_cache(maxsize=256)
def _name(file: Path, changed: tuple) -> str:
    return hashlib.sha256(file.read_bytes()).hexdigest()[:12]


def _stamp(file: Path) -> tuple[int, int, int, int]:
    """When the file last changed, how big it is and which file it is. A file
    written again in place gets a new change time, even when its old
    modification time was put back."""
    seen = file.stat()
    return seen.st_mtime_ns, seen.st_ctime_ns, seen.st_size, seen.st_ino


def name_of(file: Path) -> str:
    """A short name for what is in the file now, or nothing when there is no such file."""
    try:
        return _name(file, _stamp(file))
    except OSError:
        return ""


@functools.lru_cache(maxsize=64)
def _read(page: Path, changed: tuple) -> tuple[str, tuple[str, ...]]:
    text = page.read_text(encoding="utf-8")
    return text, tuple(sorted({m[1] for m in _FILE.finditer(text)}))


def _bar(root: Path) -> str:
    """The front page's bar for any other page. Its links wait until shared.js knows who it is."""
    front = root / "index.html"
    try:
        found = _BAR.search(_read(front, _stamp(front))[0])
    except OSError:
        return ""
    return _COLOURS + found[0].replace('class="navbar overlay"', 'class="navbar asking"', 1) if found else ""


@functools.lru_cache(maxsize=128)
def _build(page: Path, changed: tuple, root: Path, names: tuple, marks: str, whole: bool, bar: str) -> tuple[bytes, str, str]:
    text, _ = _read(page, changed)
    if bar:
        text = text.replace(_NO_BAR, bar, 1)
    if marks:
        text = text.replace("<html ", f"<html {marks} ", 1)
    if whole:
        text = _STYLE_FILE.sub(lambda m: f"<style>\n{(root / m[1]).read_text(encoding='utf-8')}</style>", text)
        text = _STYLE.sub(lambda m: m[1] + re.sub(r"\n\s*\n+", "\n", _CSS_NOTE.sub(lambda n: n[1] or "", m[2])) + m[3], text)
    known = dict(names)
    text = _FILE.sub(lambda m: f"/static/{m[1]}?v={known[m[1]]}" if known.get(m[1]) else m[0], text)
    body = text.encode()
    return body, f'"{hashlib.sha256(body).hexdigest()[:32]}"', script_rule(text)


def script_rule(text: str) -> str:
    """Our own files and the scripts written in the page, each named by its fingerprint."""
    scripts = " ".join("'sha256-" + base64.b64encode(hashlib.sha256(code.encode()).digest()).decode() + "'"
                       for code in _scripts(text))
    return f"script-src 'self' {scripts}".rstrip()


def rules_for(text: str, rules: str) -> str:
    """The rules for a page put together as it is asked for: it runs only the scripts written in `text`."""
    return re.sub(r"script-src [^;]*", lambda _: script_rule(text), rules)


class Page(Response):
    """One of our pages. It runs only our own files and the scripts written in it,
    each named by its fingerprint. `whole` puts the style sheet into the page, so
    the first visit doesn't wait for a second file. `marks` go on the <html> tag."""

    media_type = "text/html"

    def __init__(self, page: Path, root: Path, rules: str, marks: str = "", whole: bool = False) -> None:
        changed = _stamp(page)
        text, files = _read(page, changed)
        bar = _bar(root) if _NO_BAR in text else ""
        files = sorted({*files, *(m[1] for m in _FILE.finditer(bar))})
        body, self.tag, scripts = _build(page, changed, root, tuple((f, name_of(root / f)) for f in files), marks, whole, bar)
        super().__init__(body, headers={
            "ETag": self.tag, "Content-Security-Policy": re.sub(r"script-src [^;]*", lambda _: scripts, rules)})

    async def __call__(self, scope, receive, send) -> None:
        asked = ",".join(Headers(scope=scope).getlist("if-none-match")) if scope["type"] == "http" else ""
        tags = {tag.strip().removeprefix("W/") for tag in asked.split(",")}
        if "*" in tags or self.tag in tags:
            same = {k: v for k, v in self.headers.items() if k not in ("content-length", "content-type")}
            await Response(status_code=304, headers=same)(scope, receive, send)
            return
        await super().__call__(scope, receive, send)

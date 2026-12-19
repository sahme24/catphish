"""Scan pages say "our AI" and "our AI provider", never Claude or Anthropic.

Kept on purpose: the bring-your-own-key parts, because a person has to know
which key to paste, and the privacy and terms pages, which must name the
company that processes the text. The owner-only stats page is not shown to
the public.
"""

import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parent.parent / "static"
PAGES = ["index.html", "scan.html", "history.html", "dashboard.html", "architecture.html",
         "iphone.html", *sorted(p.relative_to(STATIC).as_posix() for p in (STATIC / "guides").glob("*.html"))]
NAMES = re.compile(r"claude|anthropic", re.IGNORECASE)

# Bring-your-own-key parts that must name the key they take.
KEEP_BLOCKS = {
    "scan.html": [r'<details id="ownKeyCard".*?</details>'],
    "index.html": [
        r'<tr><th scope="row">Sign in</th>.*?</tr>',
        r'<details class="acc"><summary>Can I use my own Claude or OpenRouter key\?</summary>.*?</details>',
        r'<details class="acc"><summary>Where do I get an AI key\?</summary>.*?</details>',
    ],
}
# Script strings of the bring-your-own-key settings on the scanner.
KEEP_STRINGS = {
    "scan.html": {
        "catphish-anthropic-key:${currentUser.id}",
        "X-Anthropic-Key",
        "Claude",
        'AI checks are billed to your ${which === "Claude" ? "Anthropic" : "OpenRouter"} account',
        "That doesn't look like a Claude (sk-ant-) or OpenRouter (sk-or-) key.",
    },
}
STRING = re.compile(r"""(["'`])((?:\\.|(?!\1)[^\\])*)\1""", re.S)


class _Page(HTMLParser):
    """Splits a page into what it shows (text and attribute values) and its scripts."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.shown, self.scripts, self._inside = [], [], None

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._inside = tag
        self.shown.extend(value for _, value in attrs if value)

    def handle_startendtag(self, tag, attrs):
        self.shown.extend(value for _, value in attrs if value)

    def handle_endtag(self, tag):
        if tag == self._inside:
            self._inside = None

    def handle_data(self, data):
        if self._inside == "script":
            self.scripts.append(data)
        elif self._inside is None:
            self.shown.append(data)


def _without_comments(script: str) -> str:
    script = re.sub(r"/\*.*?\*/", "", script, flags=re.S)
    return re.sub(r"(?m)^\s*//.*$|\s//\s.*$", "", script)


@pytest.mark.parametrize("name", PAGES)
def test_scan_pages_never_name_the_ai_vendor(name):
    html = (STATIC / name).read_text(encoding="utf-8")
    for block in KEEP_BLOCKS.get(name, []):
        html, count = re.subn(block, "", html, flags=re.S)
        assert count == 1, f"keep-spot moved in {name}: {block}"
    page = _Page()
    page.feed(html)
    page.close()

    assert NAMES.findall(" ".join(page.shown)) == [], f"{name} names the AI vendor in its page text"
    named = [m.group(2) for script in page.scripts for m in STRING.finditer(_without_comments(script))
             if NAMES.search(m.group(2))]
    left = [text for text in named if text not in KEEP_STRINGS.get(name, set())]
    assert left == [], f"{name} names the AI vendor in text it shows: {left}"


def test_the_privacy_page_still_names_the_processor():
    assert "Anthropic" in (STATIC / "privacy.html").read_text(encoding="utf-8")

"""The words a person sees in an HTML email.

Most email today is HTML, and much of it has no plain-text copy. Reading the
markup itself would fill the AI's short excerpt with style rules, and reading
only the plain-text copy would leave the wording checks with nothing.

`read` splits the text in two. `visible` is what shows on screen, with words
kept whole when tags or invisible letters are placed inside them. `hidden` is
text the markup hides. It stays out of the excerpt, where padding could push
the real message out, but the wording checks still read it, so odd markup can't
talk them out of seeing a line that does show.
"""

from __future__ import annotations

import re
from collections import Counter
from html.parser import HTMLParser

# Content that is never shown. Mail apps don't run scripts, so <noscript> is.
_SKIP = {"script", "style", "title", "template"}
# Elements with no closing tag.
_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
         "source", "track", "wbr"}
# Elements that start a new line. Anything else, such as <b>, can sit inside a word.
_BLOCK = {"address", "article", "aside", "blockquote", "body", "br", "center", "dd", "div",
          "dl", "dt", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr",
          "li", "main", "nav", "ol", "option", "p", "pre", "section", "table", "tbody",
          "td", "tfoot", "th", "thead", "tr", "ul"}
# A second one of these closes the first, even without a closing tag.
_SELF_CLOSING = {"dd", "dt", "li", "option", "p", "td", "th", "tr"}

_ZERO = r"\s*:\s*(?:0+(?:\.0+)?|\.0+)(?![.\d])"     # each zero can match in one way only
_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|mso-hide\s*:\s*all"
    r"|(?:max-height|opacity)" + _ZERO, re.I)
_FONT_SIZE = re.compile(r"font-size\s*:", re.I)
_FONT_ZERO = re.compile(r"font-size" + _ZERO, re.I)
# Characters with no width, used to pad previews and to split words.
_INVISIBLE = re.compile("[­͏؜᠎​-‏‪-‮⁠-⁤﻿]")
_SPACES = re.compile(r"[^\S\n]+")
_LINES = re.compile(r"\s*\n\s*")

# "&#0065;" shows "A", with as many zeros as you like. Python gives up at 4,300.
_LONG_CODE = re.compile(r"&#([0-9]{9,})")

SHOWN, TINY, HIDDEN = "shown", "tiny", "hidden"


def short_codes(markup: str) -> str:
    """The same markup, with no character code too long for Python to read."""
    return _LONG_CODE.sub(lambda code: "&#" + (code[1].lstrip("0")[:8] or "0"), markup)


def _state(parent: str, attrs: dict) -> str:
    style = attrs.get("style") or ""
    if parent == HIDDEN or "hidden" in attrs or _HIDDEN_STYLE.search(style):
        return HIDDEN
    # Layouts often set zero-size text on a wrapper and a real size inside it.
    if _FONT_SIZE.search(style):
        return TINY if _FONT_ZERO.search(style) else SHOWN
    return parent


class _Reader(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.visible: list[str] = []
        self.hidden: list[str] = []
        # Open elements and their state, from the first one that hides text.
        self._open: list[tuple[str, str]] = []
        self._count: Counter = Counter()   # how many of each tag are in _open
        self._skip = ""

    def handle_starttag(self, tag, attrs):
        if self._skip:
            return
        if tag in _SKIP:
            self._skip = tag
            return
        if tag in _SELF_CLOSING and self._open and self._open[-1][0] == tag:
            self._close(tag)
        if tag in _BLOCK:
            self._out().append("\n")
        if tag in _VOID:
            return
        state = _state(self._open[-1][1] if self._open else SHOWN, dict(attrs))
        if self._open or state != SHOWN:
            self._open.append((tag, state))
            self._count[tag] += 1

    def handle_endtag(self, tag):
        if self._skip:
            if tag == self._skip:
                self._skip = ""
            return
        self._close(tag)
        if tag in _BLOCK:
            self._out().append("\n")

    def handle_data(self, data):
        if not self._skip:
            # A line break in the markup is only a space on screen.
            self._out().append(data.replace("\n", " ").replace("\r", " "))

    def _close(self, tag):
        # The count keeps stray closing tags cheap, however many there are.
        while self._count[tag]:
            closed = self._open.pop()[0]
            self._count[closed] -= 1
            if closed == tag:
                break

    def _out(self) -> list[str]:
        return self.visible if not self._open or self._open[-1][1] == SHOWN else self.hidden


def _tidy(parts: list[str]) -> str:
    text = _INVISIBLE.sub("", "".join(parts))
    return _LINES.sub("\n", _SPACES.sub(" ", text)).strip()


def read(markup: str) -> tuple[str, str]:
    """(visible, hidden) text of an HTML body. Never raises on bad markup."""
    reader = _Reader()
    try:
        reader.feed(short_codes(markup))
        reader.close()
    except Exception:  # what was read before the parser gave up still counts
        pass
    return _tidy(reader.visible), _tidy(reader.hidden)

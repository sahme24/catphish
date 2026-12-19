"""Bounded derived views for local detection. Never modify the original evidence.

From the lab (feat/shadow-detection), unchanged in what it returns: the Bayes
model (bayes.py) was trained on exactly these words, so they must not drift."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from html import unescape
from html.parser import HTMLParser

_LIMIT = 64_000
_INVISIBLE = "[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]"
# Fold a small set of visual substitutions only inside mixed Latin words.
_LOOKALIKES = str.maketrans("аеорсхуіΑΒΕΙΚΜΝΟΡΤΧ", "aeopcxyiABEIKMNOPTX")
_WORD = r"\w+"
_LATIN = "[a-zA-Z]"
_VARIABLE = r"https?://\S+|[\w.+-]{1,128}@[\w.-]+|\d+(?:[.,]\d+)*"


@dataclass(frozen=True)
class MessageView:
    text: str
    flags: tuple[str, ...]


class _Markup(HTMLParser):
    """Collect text and structural evidence only, never field values or URLs."""

    def __init__(self):
        super().__init__()
        self.parts = []
        self.flags = set()
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("style", "script"):
            self.skip += 1
        if tag in ("p", "div", "br", "td", "li", "tr"):
            self.parts.append(" ")
        style = "".join((a.get("style") or "").lower().split())
        if "hidden" in a or "display:none" in style or "visibility:hidden" in style:
            self.flags.add("hidden_markup")
        if tag == "form":
            self.flags.add("form")
            if (a.get("action") or "").strip().lower().startswith("http://"):
                self.flags.add("http_form")
        if tag == "input":
            kind = (a.get("type") or "").lower()
            if kind == "password":
                self.flags.add("password_field")
            if kind == "hidden":
                self.flags.add("hidden_field")
                if (a.get("name") or "").upper().startswith("__VIEWSTATE"):
                    self.flags.add("viewstate")

    def handle_endtag(self, tag):
        if tag in ("style", "script"):
            self.skip = max(0, self.skip - 1)
        if tag in ("p", "div", "td", "li", "tr"):
            self.parts.append(" ")

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)


def normalize(text: str, markup: str = "", subject: str = "") -> MessageView:
    parser = _Markup()
    parser.feed(markup[:_LIMIT])
    parser.close()
    flags = parser.flags
    if len(text) > _LIMIT or len(markup) > _LIMIT:
        flags.add("truncated")

    def clean(value):
        s = unicodedata.normalize("NFKC", value)
        if re.search(_INVISIBLE, s):
            flags.add("invisible")
            s = re.sub(_INVISIBLE, "", s)

        def fold(match):
            word = match[0]
            folded = word.translate(_LOOKALIKES) if re.search(_LATIN, word) else word
            if folded != word:
                flags.add("mixed_script")
            return folded

        return " ".join(re.sub(_WORD, fold, s).casefold().split())

    plain = clean(unescape(text[:_LIMIT]))
    html = clean("".join(parser.parts))
    parts = [clean(subject[:1024]), plain]
    if html and html != plain:
        parts.append(html)
        if plain:
            flags.add("different_alternatives")
    return MessageView(" ".join(filter(None, parts)), tuple(sorted(flags)))


def tokens(text: str) -> list[str]:
    """Collapse variable fields for matching only. Preserve URLs for the real scanner."""
    def mask(match):
        s = match[0]
        return " url " if "://" in s else " email " if "@" in s else " number "

    return [w[:64] for w in re.findall(_WORD, re.sub(_VARIABLE, mask, text))][:2048]

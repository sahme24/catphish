"""Where a sign-in may send someone afterwards ("next").

One check for every sign-in route, so they all agree on what is allowed.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

# Pages a sign-in may end on. Nothing else, so a link someone else asked for
# can only ever drop the person on an ordinary page.
NEXT_PAGES = frozenset({"/", "/scan", "/history", "/dashboard", "/privacy", "/terms",
                        "/iphone", "/guides", "/architecture", "/stats"})
GUIDE = re.compile(r"/guides/[a-z0-9]+(-[a-z0-9]+)*")
# What Starlette's RedirectResponse leaves unescaped in a Location header.
SAFE_URL_CHARS = ":/%#?=@[]!$&'()*+,;"


def safe_next(value) -> str:
    """A path on this site to go to after signing in, or "" for the default.

    Only "/something": never another site ("//host", "https://..."), never a
    backslash (some browsers read "/\\host" as "//host"), never control
    characters, and never back into a sign-in route."""
    if not isinstance(value, str) or not value or len(value) > 512 or not value.isascii():
        return ""
    if not value.startswith("/") or value.startswith("//") or "\\" in value:
        return ""
    if any(ord(ch) < 0x21 or ord(ch) == 0x7f for ch in value):
        return ""
    parsed = urlparse(value)
    if parsed.scheme or parsed.netloc:
        return ""
    if parsed.path not in NEXT_PAGES and not GUIDE.fullmatch(parsed.path):
        return ""
    return value

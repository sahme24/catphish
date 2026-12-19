"""Where a sign-in sends someone afterwards ("next"). Shared by every
sign-in route."""

from __future__ import annotations

import re
from urllib.parse import urlparse

# Pages a sign-in may end on.
NEXT_PAGES = frozenset({"/", "/scan", "/history", "/dashboard", "/privacy", "/terms",
                        "/iphone", "/guides", "/architecture", "/stats"})
GUIDE = re.compile(r"/guides/[a-z0-9]+(-[a-z0-9]+)*")
# What Starlette's RedirectResponse leaves unescaped in a Location header.
SAFE_URL_CHARS = ":/%#?=@[]!$&'()*+,;"


def safe_next(value) -> str:
    """A page on this site to go to after signing in, or "" for the default."""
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

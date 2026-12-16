"""Data minimization for outbound lookups, browser visits and AI evidence."""

from __future__ import annotations

import re
from contextlib import contextmanager
from contextvars import ContextVar
from urllib.parse import unquote, urlsplit

from .urlscan import BARE_LINK_RE

_guest = ContextVar("guest_scan", default=False)


@contextmanager
def guest_scan(enabled: bool = True):
    """Set before dispatching to asyncio.to_thread. Never share between requests."""
    token = _guest.set(enabled)
    try:
        yield
    finally:
        _guest.reset(token)


def is_guest_scan() -> bool:
    return _guest.get()


# Best-effort protection against consuming one-use links, changing account
# settings, or sharing secrets in URLs. Apply again after every redirect.
_ACTION = re.compile(
    r"(?i)(?:^|[^a-z0-9])(?:unsub(?:scribe)?|opt[-_]?out|magic[-_]?link|"
    r"reset(?:[-_]?password)?|password[-_]?reset|confirm(?:ation)?|activate|"
    r"verify(?:[-_]?email)?|accept[-_]?invite|sign[-_]?in[-_]?link|"
    r"logout|signout|oobcode|auth[-_]?key|(?:access|id|refresh)?[-_]?token|"
    r"passcode|otp|password|secret|signature|signed|session(?:id)?|code|"
    r"api[-_]?key|x-amz-signature|sig)(?:$|[^a-z0-9])"
)
_EMAIL = re.compile(r"(?i)(?<![\w.+%-])[\w.+%-]{1,128}@([\w.-]{1,255})")
_OPAQUE = re.compile(r"[a-zA-Z0-9_-]{32,}")
_URL = re.compile(r"""(?i)(?:https?|hxxps?)(?::|\[:\])//[^\s<>"']+""")
_NUMBER = re.compile(r"(?<!\w)\+?\d(?:[ ().-]?\d){3,18}(?!\w)")
_CREDENTIAL = re.compile(
    r"(?i)\b(password|passwd|pin|passcode|otp|secret|token|api[-_ ]?key|"
    r"verification code|security code|one[- ]time code)\b"
    r"[ \t]*(?:is\b|[:=])[ \t]*[^\s,;]{1,256}"
)


def is_sensitive_link(url: str) -> bool:
    """A conservative skip rule, not a guarantee that other links are safe."""
    if not isinstance(url, str) or not url or len(url) > 4096:
        return True
    try:
        parts = urlsplit(url)
        if parts.username is not None or not parts.hostname:
            return True
    except ValueError:
        return True
    value = unquote(unquote(url))
    return bool(_ACTION.search(value) or _EMAIL.search(value) or _OPAQUE.search(value))


def _domain_only(match: re.Match) -> str:
    raw = match.group().replace("[.]", ".").replace("[:]", ":")
    try:
        host = urlsplit(raw).hostname
    except ValueError:
        host = None
    if not host:
        return "[link]"
    return "hxxps://" + host.replace(".", "[.]")


def model_text(value: str) -> str:
    """Reduce exposure even when findings/agent observations repeat user text."""
    text = _URL.sub(_domain_only, value)
    # The same for links written without http: keep the site, drop the rest.
    text = BARE_LINK_RE.sub(lambda m: m.group(1) if m.group(2) else m.group(), text)
    text = _EMAIL.sub(r"[address]@\1", text)
    text = _CREDENTIAL.sub(r"\1 [hidden]", text)
    text = _NUMBER.sub("[number]", text)
    return _OPAQUE.sub("[identifier]", text)

"""A person's own Anthropic API key ("bring your own key").

The key is kept only in the person's browser and arrives with each scan:
in the X-Anthropic-Key header on HTTP requests, or as the "anthropic_key"
field of the first WebSocket message (browsers can't set headers on a
WebSocket). The server uses it for that one request's AI calls and then
forgets it. It is never stored, logged, echoed in an error, or written into
a case, report or export.

Everything here exists so that a slip elsewhere can't leak it:
- UserKey hides the value from repr/str, so an f-string, a log call or an
  error tracker that captures local variables shows "<redacted>".
- redact() masks anything shaped like an Anthropic key in text bound for a
  log line or an error message.
- RedactingFilter applies redact() to every record on the logger it's
  attached to, tracebacks included.
"""

from __future__ import annotations

import logging
import re

import anthropic

HEADER = "X-Anthropic-Key"
WS_FIELD = "anthropic_key"

# Real keys look like sk-ant-api03-<~95 url-safe characters>. The bounds are
# loose on purpose, so a new key format still fits, but anything that isn't
# plainly a key (a pasted sentence, a different provider's key, a header
# injection attempt) is turned away before it goes anywhere.
_KEY_RE = re.compile(r"sk-ant-[A-Za-z0-9_-]{20,200}")
# For redaction: anything that starts like a key, however long or short.
_ANY_KEY_RE = re.compile(r"sk-ant-(?!\[redacted\])[A-Za-z0-9_-]*")

INVALID_MESSAGE = ("That doesn't look like an Anthropic API key. Keys start "
                   "with sk-ant- and you can copy one from the Anthropic console.")
REJECTED_MESSAGE = "Your key was rejected - check it in the Anthropic console."
FAILED_MESSAGE = ("The AI check with your key didn't finish, so this result "
                  "uses the built-in checks only. Try again in a minute.")
GUEST_MESSAGE = "Sign in to use your own Anthropic API key."


class InvalidKey(ValueError):
    """The supplied key isn't shaped like an Anthropic key. Its message is
    always INVALID_MESSAGE and never contains what was sent."""

    def __init__(self) -> None:
        super().__init__(INVALID_MESSAGE)


class UserKey:
    """An Anthropic API key that won't print itself.

    reveal() is the only way to get the value, and it's called in exactly
    one place per AI module: where the Anthropic client is built.
    """

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "UserKey(<redacted>)"

    __str__ = __repr__

    def __reduce__(self):
        # Pickling would write the raw value out; nothing should need to.
        raise TypeError("a UserKey can't be pickled")


def parse(raw) -> UserKey | None:
    """Check a key as it arrived from the browser.

    Returns None when no key was sent (missing or blank), a UserKey when it
    looks right, and raises InvalidKey for anything else.
    """
    if raw is None:
        return None
    if type(raw) is not str:
        raise InvalidKey()
    value = raw.strip()
    if value == "":
        return None
    if _KEY_RE.fullmatch(value) is None:
        raise InvalidKey()
    return UserKey(value)


def redact(text) -> str:
    """`text` as a string, with anything shaped like an Anthropic key masked."""
    return _ANY_KEY_RE.sub("sk-ant-[redacted]", str(text))


def is_rejection(exc: BaseException) -> bool:
    """True when Anthropic refused the key itself (HTTP 401 or 403)."""
    return isinstance(exc, (anthropic.AuthenticationError,
                            anthropic.PermissionDeniedError))


class RedactingFilter(logging.Filter):
    """Masks Anthropic keys in a log record's message and traceback.

    A logger-level filter only sees records logged on that exact logger, so
    attach it to each logger whose messages could carry an exception from an
    AI call.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            return True
        if "sk-ant-" in message:
            record.msg = redact(message)
            record.args = None
        if record.exc_info and record.exc_info[0] is not None:
            # Formatters reuse exc_text when it's already set, so the masked
            # traceback is the one that gets written.
            text = logging.Formatter().formatException(record.exc_info)
            record.exc_text = redact(text)
        return True

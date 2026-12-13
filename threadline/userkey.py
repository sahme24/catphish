"""A person's own AI key ("bring your own key"): Claude or OpenRouter.

The key is kept only in the person's browser and arrives with each scan:
in the X-Anthropic-Key header on HTTP requests, or as the "anthropic_key"
field of the first WebSocket message (browsers can't set headers on a
WebSocket). The names are historical: the same header and field carry an
OpenRouter key too, so older clients keep working. The provider is read
from the key's prefix (sk-ant- is Anthropic, sk-or- is OpenRouter), so the
person never has to pick one.

An OpenRouter key may come with a model choice, in the X-AI-Model header
or the "ai_model" field. It holds no secret, and only the short list in
MODELS is accepted.

The server uses the key for that one request's AI calls and then forgets
it. It is never stored, logged, echoed in an error, or written into a
case, report or export.

Everything here exists so that a slip elsewhere can't leak it:
- UserKey hides the value from repr/str, so an f-string, a log call or an
  error tracker that captures local variables shows "<redacted>".
- redact() masks anything shaped like a Claude or OpenRouter key in text
  bound for a log line or an error message.
- RedactingFilter applies redact() to every record on the logger it's
  attached to, tracebacks included.
"""

from __future__ import annotations

import logging
import re

import anthropic

HEADER = "X-Anthropic-Key"
WS_FIELD = "anthropic_key"
# The OpenRouter model choice. Not a secret, but Caddy drops it from the
# access log anyway, next to the key header.
MODEL_HEADER = "X-AI-Model"
MODEL_WS_FIELD = "ai_model"

ANTHROPIC = "anthropic"
OPENROUTER = "openrouter"

# The models an OpenRouter key may run, checked against OpenRouter's public
# model list (all support structured outputs). Kept short on purpose: each
# one has to follow the same prompt and JSON schema well, and a person
# picking a model shouldn't need to know what a model is. The first is the
# default; it matches the server's own model, so results look the same.
MODELS = {
    "anthropic/claude-sonnet-5.5": "Claude Sonnet 5.5 (Anthropic)",
    "openai/gpt-6.2-sol": "GPT-6.2 Sol (OpenAI)",
    "google/gemini-4-neon": "Gemini 4 Neon (Google)",
}
DEFAULT_MODEL = "anthropic/claude-sonnet-5.5"

# Anthropic keys look like sk-ant-api03-<~95 url-safe characters>, and
# OpenRouter keys like sk-or-v1-<64 hex characters>. The bounds are loose on
# purpose, so a new key format still fits, but anything that isn't plainly
# a key (a pasted sentence, a different provider's key, a header injection
# attempt) is turned away before it goes anywhere.
_KEY_RES = {
    ANTHROPIC: re.compile(r"sk-ant-[A-Za-z0-9_-]{20,200}"),
    OPENROUTER: re.compile(r"sk-or-[A-Za-z0-9_-]{20,200}"),
}
# For redaction: anything that starts like a key, however long or short.
_ANY_KEY_RE = re.compile(r"(sk-(?:ant|or)-)(?!\[redacted\])[A-Za-z0-9_-]*")
_KEY_MARKERS = ("sk-ant-", "sk-or-")

INVALID_MESSAGE = ("That doesn't look like a Claude (sk-ant-) or OpenRouter "
                   "(sk-or-) key. Copy it again from the Anthropic console "
                   "or openrouter.ai/keys.")
INVALID_MODEL_MESSAGE = ("CatPhish can't use that model. Pick one from the "
                         "list next to your key.")
REJECTED_MESSAGE = "Your key was rejected - check it in the Anthropic console."
OPENROUTER_REJECTED_MESSAGE = ("Your OpenRouter key was rejected - check it "
                               "at openrouter.ai/keys.")
NO_CREDITS_MESSAGE = ("Your OpenRouter account is out of credits, so this "
                      "result uses the built-in checks only. Add credits at "
                      "openrouter.ai and try again.")
FAILED_MESSAGE = ("The AI check with your key didn't finish, so this result "
                  "uses the built-in checks only. Try again in a minute.")
GUEST_MESSAGE = "Sign in to use your own Claude or OpenRouter key."


class InvalidKey(ValueError):
    """The supplied key isn't shaped like a Claude or OpenRouter key. Its
    message is always INVALID_MESSAGE and never contains what was sent."""

    def __init__(self) -> None:
        super().__init__(INVALID_MESSAGE)


class InvalidModel(ValueError):
    """An OpenRouter model outside MODELS. The message never repeats it."""

    def __init__(self) -> None:
        super().__init__(INVALID_MODEL_MESSAGE)


class UserKey:
    """A person's AI key that won't print itself.

    reveal() is the only way to get the value, and it's called in exactly
    one place per AI module: where the API client or request is built.
    `provider` (ANTHROPIC or OPENROUTER) and `model` (an OpenRouter model
    from MODELS, None for Anthropic) are not secret.
    """

    __slots__ = ("_value", "provider", "model")

    def __init__(self, value: str, provider: str = ANTHROPIC,
                 model: str | None = None) -> None:
        self._value = value
        self.provider = provider
        self.model = model

    @property
    def is_openrouter(self) -> bool:
        return self.provider == OPENROUTER

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "UserKey(<redacted>)"

    __str__ = __repr__

    def __reduce__(self):
        # Pickling would write the raw value out; nothing should need to.
        raise TypeError("a UserKey can't be pickled")


def _provider_of(value: str) -> str | None:
    for provider, pattern in _KEY_RES.items():
        if pattern.fullmatch(value) is not None:
            return provider
    return None


def parse_model(raw) -> str:
    """The OpenRouter model to use: DEFAULT_MODEL when none was sent, the
    model when it's in MODELS, and InvalidModel for anything else."""
    if raw is None:
        return DEFAULT_MODEL
    if type(raw) is not str:
        raise InvalidModel()
    value = raw.strip()
    if value == "":
        return DEFAULT_MODEL
    if value not in MODELS:
        raise InvalidModel()
    return value


def parse(raw, model=None) -> UserKey | None:
    """Check a key (and, for OpenRouter, a model) as they arrived from the
    browser.

    Returns None when no key was sent (missing or blank), a UserKey when it
    looks right, and raises InvalidKey for anything else. With an OpenRouter
    key, `model` must be blank or in MODELS (InvalidModel otherwise). With a
    Claude key it's ignored: that path always runs the server's model.
    """
    if raw is None:
        return None
    if type(raw) is not str:
        raise InvalidKey()
    value = raw.strip()
    if value == "":
        return None
    provider = _provider_of(value)
    if provider is None:
        raise InvalidKey()
    if provider == OPENROUTER:
        return UserKey(value, OPENROUTER, parse_model(model))
    return UserKey(value, ANTHROPIC)


def redact(text) -> str:
    """`text` as a string, with anything shaped like a Claude or OpenRouter
    key masked."""
    return _ANY_KEY_RE.sub(r"\1[redacted]", str(text))


def is_rejection(exc: BaseException) -> bool:
    """True when the provider refused the key itself (HTTP 401 or 403)."""
    from . import openrouter
    return isinstance(exc, (anthropic.AuthenticationError,
                            anthropic.PermissionDeniedError,
                            openrouter.KeyRejected))


def rejected_message(key: UserKey | None) -> str:
    """What to tell the person when their key was refused."""
    if key is not None and key.is_openrouter:
        return OPENROUTER_REJECTED_MESSAGE
    return REJECTED_MESSAGE


def problem_message(exc: BaseException, key: UserKey) -> str:
    """Plain-English reason an AI call on the person's own key failed. Never
    includes the exception's own text, which could carry the key."""
    from . import openrouter
    if is_rejection(exc):
        return rejected_message(key)
    if isinstance(exc, openrouter.NoCredits):
        return NO_CREDITS_MESSAGE
    return FAILED_MESSAGE


class RedactingFilter(logging.Filter):
    """Masks Claude and OpenRouter keys in a log record's message and
    traceback.

    A logger-level filter only sees records logged on that exact logger, so
    attach it to each logger whose messages could carry an exception from an
    AI call.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            return True
        if any(marker in message for marker in _KEY_MARKERS):
            record.msg = redact(message)
            record.args = None
        if record.exc_info and record.exc_info[0] is not None:
            # Formatters reuse exc_text when it's already set, so the masked
            # traceback is the one that gets written.
            text = logging.Formatter().formatException(record.exc_info)
            record.exc_text = redact(text)
        return True

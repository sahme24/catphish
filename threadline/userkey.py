"""A person's own AI key ("bring your own key"): Claude, OpenAI or Google.

The key is kept only in the person's browser and arrives with each scan:
in the X-Anthropic-Key header on HTTP requests, or as the "anthropic_key"
field of the first WebSocket message (browsers can't set headers on a
WebSocket). The names are historical: the same header and field carry every
kind of key, so older clients keep working. The provider is read from the
key's prefix (sk-ant- is Anthropic, AIza or AQ. is Google, sk-proj- and the
like are OpenAI), so the person never has to pick one. OpenRouter keys (sk-or-) still
work for people who saved one, but the site no longer advertises them.

An OpenRouter key may come with a model choice, in the X-AI-Model header
or the "ai_model" field. It holds no secret, and only the short list in
MODELS is accepted.

The server uses the key for that one request's AI calls and then forgets
it. It is never stored, logged, echoed in an error, or written into a
case, report or export.

Everything here exists so that a slip elsewhere can't leak it:
- UserKey hides the value from repr/str, so an f-string, a log call or an
  error tracker that captures local variables shows "<redacted>".
- redact() masks anything shaped like one of these keys in text bound for a log line or an error message.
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
OPENAI = "openai"
GOOGLE = "google"
OPENROUTER = "openrouter"

# The model a direct OpenAI or Google key runs: the same ones the OpenRouter
# list below already offers from each company.
DIRECT_MODELS = {OPENAI: "gpt-6.2-sol", GOOGLE: "gemini-4-neon"}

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

# Anthropic keys look like sk-ant-api03-<~95 url-safe characters>, OpenAI
# keys like sk-proj-<~160> (older ones: sk-<48>, with OpenAI's fixed
# T3BlbkFJ in the middle; other companies use a bare sk- too, and their keys
# must never be sent to OpenAI), Google keys like
# AIza<35> or, since May 2026, AQ.<~50>, and OpenRouter keys like
# sk-or-v1-<64 hex characters>. The bounds are loose on
# purpose, so a new key format still fits, but anything that isn't plainly
# a key (a pasted sentence, a header injection attempt) is turned away before it goes anywhere.
_KEY_RES = {
    ANTHROPIC: re.compile(r"sk-ant-[A-Za-z0-9_-]{20,200}"),
    OPENROUTER: re.compile(r"sk-or-[A-Za-z0-9_-]{20,200}"),
    OPENAI: re.compile(r"sk-(?:(?:proj|svcacct)-[A-Za-z0-9_-]{20,220}"
                       r"|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})"),
    GOOGLE: re.compile(r"AIza[A-Za-z0-9_-]{20,200}|AQ\.[A-Za-z0-9_.-]{20,300}"),
}
# For redaction: anything that starts like a key, however long or short.
# The last three need a boundary and a few characters, so ordinary words
# ("risk-based") are left alone.
_ANY_KEY_RE = re.compile(
    r"(sk-(?:ant|or)-)(?!\[redacted\])[A-Za-z0-9_-]*"
    r"|(?<![A-Za-z0-9])(?:(sk-)(?!ant-|or-)[A-Za-z0-9_-]{8,}"
    r"|(AIza)[A-Za-z0-9_-]{8,}|(AQ\.)[A-Za-z0-9_.-]{8,})")
_KEY_MARKERS = ("sk-", "AIza", "AQ.")

INVALID_MESSAGE = ("That doesn't look like a Claude, OpenAI or Google key. "
                   "Copy the whole key again from the site you got it on.")
INVALID_MODEL_MESSAGE = ("CatPhish can't use that model. Pick one from the "
                         "list next to your key.")
REJECTED_MESSAGE = "Your key was rejected - check it in the Anthropic console."
OPENROUTER_REJECTED_MESSAGE = ("Your OpenRouter key was rejected - check it "
                               "at openrouter.ai/keys.")
NO_CREDITS_MESSAGE = ("Your OpenRouter account is out of credits, so this "
                      "result uses the built-in checks only. Add credits at "
                      "openrouter.ai and try again.")
OPENAI_REJECTED_MESSAGE = ("Your OpenAI key was rejected - check it at "
                           "platform.openai.com/api-keys.")
GOOGLE_REJECTED_MESSAGE = ("Your Google key was rejected - check it at "
                           "aistudio.google.com/api-keys.")
OPENAI_NO_CREDITS_MESSAGE = ("Your OpenAI account is out of credits or over "
                             "its spending limit, so this result uses the "
                             "built-in checks only. Check your billing at "
                             "platform.openai.com and try again.")
GOOGLE_NO_CREDITS_MESSAGE = ("Your Google AI account is out of credits, so "
                             "this result uses the built-in checks only. "
                             "Check your billing at aistudio.google.com and "
                             "try again.")
# Google answers "too many requests" to a key without billing as well.
GOOGLE_LIMIT_MESSAGE = ("Google turned the AI check down, so this result uses "
                        "the built-in checks only. Make sure billing is on "
                        "for your key at aistudio.google.com, or try again "
                        "in a minute.")
FAILED_MESSAGE = ("The AI check with your key didn't finish, so this result "
                  "uses the built-in checks only. Try again in a minute.")
_REJECTED = {OPENAI: OPENAI_REJECTED_MESSAGE, GOOGLE: GOOGLE_REJECTED_MESSAGE,
             OPENROUTER: OPENROUTER_REJECTED_MESSAGE}
_NO_CREDITS = {OPENAI: OPENAI_NO_CREDITS_MESSAGE,
               GOOGLE: GOOGLE_NO_CREDITS_MESSAGE}
GUEST_MESSAGE = "Sign in to use your own Claude, OpenAI or Google key."


class InvalidKey(ValueError):
    """The supplied key isn't shaped like a key we take. Its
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
    `provider` and `model` (None for Anthropic, which runs the server's
    model) are not secret.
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

    @property
    def is_claude(self) -> bool:
        return self.provider == ANTHROPIC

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
    key, `model` must be blank or in MODELS (InvalidModel otherwise). With
    any other key it's ignored: the server picks the model.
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
    return UserKey(value, provider, DIRECT_MODELS.get(provider))


def redact(text) -> str:
    """`text` as a string, with anything shaped like an AI key masked."""
    return _ANY_KEY_RE.sub(
        lambda m: next(g for g in m.groups() if g) + "[redacted]", str(text))


def is_rejection(exc: BaseException) -> bool:
    """True when the provider refused the key itself."""
    from . import openrouter
    return isinstance(exc, (anthropic.AuthenticationError,
                            anthropic.PermissionDeniedError,
                            openrouter.KeyRejected))


def rejected_message(key: UserKey | None) -> str:
    """What to tell the person when their key was refused."""
    return _REJECTED.get(key.provider if key is not None else ANTHROPIC,
                         REJECTED_MESSAGE)


def no_credits_message(key: UserKey) -> str:
    """What to tell the person when their account ran out of money."""
    return _NO_CREDITS.get(key.provider, NO_CREDITS_MESSAGE)


def problem_message(exc: BaseException, key: UserKey) -> str:
    """Plain-English reason an AI call on the person's own key failed. Never
    includes the exception's own text, which could carry the key."""
    from . import openrouter
    if is_rejection(exc):
        return rejected_message(key)
    if isinstance(exc, openrouter.NoCredits):
        return no_credits_message(key)
    if key.provider == GOOGLE and isinstance(exc, openrouter.RateLimited):
        return GOOGLE_LIMIT_MESSAGE
    return FAILED_MESSAGE


class RedactingFilter(logging.Filter):
    """Masks people's AI keys in a log record's message and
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

"""The AI analyst's call on a person's own OpenRouter key.

OpenRouter speaks the OpenAI chat completions API and forwards the request
to the chosen model's provider. Only the models in userkey.MODELS are ever
requested, and only with the person's key: the server has no OpenRouter
account of its own.

This module only makes the call and returns the model's text. Everything
that decides what the person sees (ai.parse_opinion's checks, the score
floor, the hard-evidence lock, the scam_type hint) happens in ai.py and
app.py exactly as it does for a Claude answer, so no model can get a
different set of rules.
"""

from __future__ import annotations

import requests

from .userkey import UserKey

URL = "https://openrouter.ai/api/v1/chat/completions"

# OpenRouter's recommended app attribution headers.
_REFERER = "https://catphishai.com"
_TITLE = "CatPhish AI"

# (connect, read) seconds. One extra hop over a direct Anthropic call, so a
# little more read time than ai.API_TIMEOUT_S. Giving up costs little: the
# heuristic score stands and the person can retry.
TIMEOUT_S = (10.0, 50.0)

# Enough for the JSON answer plus a reasoning model's hidden thinking.
_MAX_TOKENS = 12000


class OpenRouterError(Exception):
    """A failed OpenRouter call. The message is fixed text that never holds
    the key or the provider's response body."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class KeyRejected(OpenRouterError):
    """401 or 403: OpenRouter refused the key."""


class NoCredits(OpenRouterError):
    """402: the person's OpenRouter account has no credits left."""


class RateLimited(OpenRouterError):
    """429: too many requests on the key, or the model is busy upstream."""


def _error_for(status: int) -> OpenRouterError:
    if status in (401, 403):
        return KeyRejected("OpenRouter rejected the key", status)
    if status == 402:
        return NoCredits("OpenRouter account has no credits", status)
    if status == 429:
        return RateLimited("OpenRouter rate limit", status)
    return OpenRouterError("OpenRouter error", status)


def strict_schema(schema: dict) -> dict:
    """`schema` in the form OpenAI-style strict structured outputs accept:
    every property listed as required. Optional fields keep a way to say
    "nothing" through their own values (scam_type has "other"), and
    ai.parse_opinion treats them exactly as before."""
    out = dict(schema)
    out["required"] = list(schema["properties"])
    return out


def complete(key: UserKey, system: str, user_text: str, schema: dict) -> str:
    """One chat completion on the person's key and chosen model. Returns
    the model's text, which the caller must still check (ai.parse_opinion).

    Raises KeyRejected, NoCredits, RateLimited or OpenRouterError on API
    failures, requests.RequestException on network trouble or a timeout,
    and ValueError when the model declined or ran out of room.
    """
    body = {
        "model": key.model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user_text},
        ],
        "response_format": {
            "type": "json_schema",
            "json_schema": {"name": "catphish_opinion", "strict": True,
                            "schema": strict_schema(schema)},
        },
        "max_tokens": _MAX_TOKENS,
        # Weigh conflicting evidence before answering (the reason the Claude
        # path runs at high effort), without sending the thinking back.
        "reasoning": {"effort": "medium", "exclude": True},
        # Only route to upstream providers that honour every parameter
        # above, so the JSON schema is never silently dropped. No fallback
        # to other models: the person picked this one.
        "provider": {"require_parameters": True},
    }
    headers = {
        "Authorization": "Bearer " + key.reveal(),
        "Content-Type": "application/json",
        "HTTP-Referer": _REFERER,
        "X-Title": _TITLE,
    }
    response = requests.post(URL, json=body, headers=headers,
                             timeout=TIMEOUT_S, allow_redirects=False)
    if response.status_code != 200:
        raise _error_for(response.status_code)
    try:
        data = response.json()
    except ValueError:
        raise ValueError("OpenRouter sent a response that isn't JSON")
    if type(data) is not dict:
        raise ValueError("OpenRouter sent an unexpected response")
    # A request that failed upstream can still come back as HTTP 200 with
    # an error object in place of choices.
    error = data.get("error")
    if type(error) is dict:
        code = error.get("code")
        raise _error_for(code if type(code) is int else 502)
    choices = data.get("choices")
    if type(choices) is not list or len(choices) == 0 or type(choices[0]) is not dict:
        raise ValueError("OpenRouter sent no answer")
    choice = choices[0]
    message = choice.get("message")
    if type(message) is not dict:
        raise ValueError("OpenRouter sent no answer")
    if message.get("refusal"):
        raise ValueError("AI review declined by the model")
    finish = choice.get("finish_reason")
    if finish == "length":
        raise ValueError("AI analysis was cut off before it finished")
    if finish == "content_filter":
        raise ValueError("AI review declined by the model")
    content = message.get("content")
    if type(content) is not str:
        raise ValueError("model output must be a string")
    return content

"""The AI analyst's call on a person's own OpenAI or Google key.

Both companies answer the same chat completions request (Google through its
OpenAI-compatible address), so one function serves both. The key goes
straight to the company that issued it and nowhere else: the addresses are
fixed here, and redirects are never followed. The server has no OpenAI or
Google account of its own.

As with openrouter.py, this only makes the call and returns the model's
text. ai.py and app.py apply the same checks and score floor to every
answer, whoever gave it.
"""

from __future__ import annotations

import requests

from .openrouter import (KeyRejected, NoCredits, OpenRouterError, error_for,
                         read_answer, strict_schema)
from .userkey import GOOGLE, OPENAI, UserKey

URLS = {
    OPENAI: "https://api.openai.com/v1/chat/completions",
    GOOGLE: "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
}

# (connect, read) seconds, the same as openrouter.py.
TIMEOUT_S = (10.0, 50.0)

# Enough for the JSON answer plus the model's hidden thinking.
_MAX_TOKENS = 12000

# OpenAI answers 429 both for "slow down" and for "no money left". These
# codes are the second kind.
_OUT_OF_CREDIT = {"insufficient_quota", "credit_balance_exhausted",
                  "organization_spend_limit_exceeded",
                  "project_spend_limit_exceeded",
                  "api_key_spend_limit_exceeded",
                  "organization_usage_limit_exceeded"}


def _error_details(response) -> dict:
    """The error object in a failed answer, or {}. Google wraps it in a
    list. Only used to pick an exception, never shown or logged: it can
    repeat part of the key."""
    try:
        data = response.json()
    except ValueError:
        return {}
    if type(data) is list and data:
        data = data[0]
    error = data.get("error") if type(data) is dict else None
    return error if type(error) is dict else {}


def _error(provider: str, response) -> OpenRouterError:
    status = response.status_code
    details = _error_details(response)
    if provider == OPENAI and status == 429:
        if details.get("code") in _OUT_OF_CREDIT or details.get("type") in _OUT_OF_CREDIT:
            return NoCredits("The AI account has no credits", status)
    if provider == GOOGLE and status == 400:
        # Google answers 400, not 401, for a key it doesn't know: "Please
        # pass a valid API key" or "Invalid Auth key".
        message = str(details.get("message")).lower()
        if "api key" in message or "auth key" in message:
            return KeyRejected("The AI provider rejected the key", status)
    return error_for(status, "The AI provider")


def complete(key: UserKey, system: str, user_text: str, schema: dict) -> str:
    """One chat completion on the person's own OpenAI or Google key.
    Returns and raises the same things as openrouter.complete."""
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
        "reasoning_effort": "medium",
    }
    if key.provider == OPENAI:
        body["max_completion_tokens"] = _MAX_TOKENS
        # Don't keep the exchange in the person's OpenAI dashboard.
        body["store"] = False
    else:
        body["max_tokens"] = _MAX_TOKENS
    headers = {"Authorization": "Bearer " + key.reveal(),
               "Content-Type": "application/json"}
    response = requests.post(URLS[key.provider], json=body, headers=headers,
                             timeout=TIMEOUT_S, allow_redirects=False)
    if response.status_code != 200:
        raise _error(key.provider, response)
    return read_answer(response, "The AI provider")

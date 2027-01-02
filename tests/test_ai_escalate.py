"""The opt-in second opinion on borderline cases (REPORTIT_AI_ESCALATE_MODEL).

Every call here goes to a fake client: no network, no API key, no cost.
"""
import hashlib
import json
from types import SimpleNamespace

import pytest

from threadline import ai

# ai._SYSTEM as it was when escalation was added. The second opinion reuses it
# word for word, so the practice test result in tests/gate still holds.
SYSTEM_SHA256 = "549bdb8182d44c2fa701ea2b153d1fb8c93e7ea85064fdb1831f5ec8a86f5a09"


def answer(score, confidence="HIGH", summary="First look."):
    return json.dumps({"risk_score": score, "confidence": confidence,
                       "summary": summary, "actions": ["Open the app directly."]})


def response(text, stop="end_turn", model="claude-haiku-5-5"):
    return SimpleNamespace(
        stop_reason=stop, model=model,
        content=[SimpleNamespace(type="text", text=text)],
        usage=SimpleNamespace(input_tokens=3000, output_tokens=500,
                              cache_read_input_tokens=0, cache_creation_input_tokens=0,
                              iterations=None))


def case(score=40):
    return {
        "kind": "email", "score": score, "verdict": "SUSPICIOUS", "confidence": "MEDIUM",
        "headers": {"from": "Shop <news@shop.example>", "subject": "Your order"},
        "auth": {"spf": "pass", "dkim": "pass", "dmarc": "none"},
        "body_preview": "Your order is ready. Track it at https://shop.example/track",
        "findings": [{"severity": "WARN", "weight": 10, "title": "New sender",
                      "detail": "First message from this address."}],
        "urls": [{"defanged": "hxxps://shop[.]example/track"}],
    }


@pytest.fixture
def fake(monkeypatch):
    """A fake Claude client. Set `replies` to what each call returns (or
    raises); `requests` collects what each call was sent."""
    state = SimpleNamespace(requests=[], replies=[])

    def create(**kwargs):
        state.requests.append(kwargs)
        reply = state.replies[len(state.requests) - 1]
        if isinstance(reply, BaseException):
            raise reply
        return reply

    monkeypatch.setattr(ai, "_client", lambda key: SimpleNamespace(
        beta=SimpleNamespace(messages=SimpleNamespace(create=create))))
    monkeypatch.setattr(ai, "_MODEL", "claude-haiku-5-5")
    monkeypatch.setattr(ai, "_FAST_MODEL", "")
    for name in ("REPORTIT_AI_ESCALATE_MODEL", "REPORTIT_AI_ESCALATE_MIN",
                 "REPORTIT_AI_ESCALATE_MAX", "REPORTIT_AI_ESCALATE_TIMEOUT",
                 "REPORTIT_AI_ESCALATE_EFFORT"):
        monkeypatch.delenv(name, raising=False)
    return state


def on(monkeypatch, model="anthropic/claude-sonnet-5.6"):
    monkeypatch.setenv("REPORTIT_AI_ESCALATE_MODEL", model)


def test_the_instructions_are_unchanged():
    assert hashlib.sha256(ai._SYSTEM.encode()).hexdigest() == SYSTEM_SHA256


@pytest.mark.parametrize("score", [5, 42, 90])
def test_off_by_default_one_call_and_the_same_answer(fake, score):
    fake.replies = [response(answer(score))]
    opinion = ai.analyze_case(case())
    assert len(fake.requests) == 1
    assert opinion == ai.parse_opinion(answer(score))
    assert ai.ESCALATION not in opinion
    assert "timeout" not in fake.requests[0]


def test_off_by_default_the_request_is_the_same(fake, monkeypatch):
    fake.replies = [response(answer(42))]
    ai.analyze_case(case())
    before = json.dumps(fake.requests[0])
    on(monkeypatch)
    fake.requests.clear()
    fake.replies = [response(answer(42)), response(answer(55), model="claude-sonnet-5-6")]
    ai.analyze_case(case())
    assert json.dumps(fake.requests[0]) == before


@pytest.mark.parametrize("score", [5, 90])
def test_a_clear_answer_is_not_escalated(fake, monkeypatch, score):
    on(monkeypatch)
    fake.replies = [response(answer(score))]
    opinion = ai.analyze_case(case(score=40))
    assert len(fake.requests) == 1
    assert opinion[ai.ESCALATION] == {"ran": False}
    assert opinion["risk_score"] == score


def test_a_borderline_answer_is_escalated_once_and_adopted(fake, monkeypatch):
    on(monkeypatch)
    fake.replies = [response(answer(42, "MEDIUM")),
                    response(answer(78, summary="Second look."), model="claude-sonnet-5-6")]
    opinion = ai.analyze_case(case())
    assert len(fake.requests) == 2
    first, second = fake.requests
    assert first["model"] == "claude-haiku-5-5"
    assert second["model"] == "claude-sonnet-5-6"
    # The same instructions and the same words of the message, nothing more.
    assert second["system"] == first["system"] == ai._SYSTEM
    assert second["messages"] == first["messages"]
    assert second["output_config"]["format"] == first["output_config"]["format"]
    assert "fallbacks" not in second and "betas" not in second
    assert second["timeout"] == 20.0
    assert opinion["risk_score"] == 78
    assert opinion["summary"] == "Second look."
    assert opinion[ai.ESCALATION] == {"ran": True, "model": "claude-sonnet-5-6",
                                      "first_score": 42, "outcome": "adopted"}


def test_the_metadata_holds_no_message_text(fake, monkeypatch):
    on(monkeypatch)
    fake.replies = [response(answer(42)), response(answer(50), model="claude-sonnet-5-6")]
    meta = json.dumps(ai.analyze_case(case())[ai.ESCALATION])
    for word in ("shop", "order", "track", "example", "Second", "First"):
        assert word not in meta


@pytest.mark.parametrize("failure", [
    TimeoutError("timed out"),
    ConnectionError("reset"),
    RuntimeError("HTTP 529 overloaded"),
])
def test_a_failed_second_opinion_keeps_the_first(fake, monkeypatch, failure):
    on(monkeypatch)
    fake.replies = [response(answer(42, summary="First look.")), failure]
    opinion = ai.analyze_case(case())
    assert len(fake.requests) == 2
    assert opinion["risk_score"] == 42
    assert opinion["summary"] == "First look."
    assert opinion[ai.ESCALATION]["ran"] is True
    assert opinion[ai.ESCALATION]["outcome"] == type(failure).__name__
    assert ai.failed_in_a_row() == 0


def test_a_real_sdk_timeout_and_5xx_keep_the_first(fake, monkeypatch):
    import anthropic
    import httpx
    request = httpx.Request("POST", "https://api.anthropic.com/v1/messages")
    errors = [anthropic.APITimeoutError(request=request),
              anthropic.InternalServerError("server error", response=httpx.Response(
                  500, request=request), body=None)]
    on(monkeypatch)
    for error in errors:
        fake.requests.clear()
        fake.replies = [response(answer(42)), error]
        opinion = ai.analyze_case(case())
        assert opinion["risk_score"] == 42
        assert opinion[ai.ESCALATION]["outcome"] == type(error).__name__


@pytest.mark.parametrize("bad", [
    response(answer(60), stop="refusal"),
    response(answer(60), stop="max_tokens"),
    response("not json"),
    response(answer(140)),
])
def test_an_unusable_second_answer_keeps_the_first(fake, monkeypatch, bad):
    on(monkeypatch)
    fake.replies = [response(answer(42)), bad]
    opinion = ai.analyze_case(case())
    assert opinion["risk_score"] == 42
    assert opinion[ai.ESCALATION]["outcome"] == "ValueError"


def test_low_confidence_and_a_clash_with_the_rules_escalate(fake, monkeypatch):
    on(monkeypatch)
    fake.replies = [response(answer(8, "LOW")), response(answer(30))]
    assert ai.analyze_case(case(score=20))[ai.ESCALATION]["ran"] is True
    # The rules call it malicious, the first look calls it clean.
    fake.requests.clear()
    fake.replies = [response(answer(8)), response(answer(72))]
    assert ai.analyze_case(case(score=ai.MALICIOUS_AT))["risk_score"] == 72


def test_the_band_can_be_set(fake, monkeypatch):
    on(monkeypatch)
    monkeypatch.setenv("REPORTIT_AI_ESCALATE_MIN", "40")
    monkeypatch.setenv("REPORTIT_AI_ESCALATE_MAX", "50")
    fake.replies = [response(answer(30))]
    assert ai.analyze_case(case())[ai.ESCALATION] == {"ran": False}
    fake.requests.clear()
    fake.replies = [response(answer(45)), response(answer(60))]
    assert ai.analyze_case(case())[ai.ESCALATION]["ran"] is True


@pytest.mark.parametrize("low, high, expected", [
    ("", "", (25, 65)), ("nonsense", "nan", (25, 65)), ("-5", "500", (0, 100)),
    ("70", "30", (25, 65)),
])
def test_odd_band_settings_fall_back(monkeypatch, low, high, expected):
    monkeypatch.setenv("REPORTIT_AI_ESCALATE_MIN", low)
    monkeypatch.setenv("REPORTIT_AI_ESCALATE_MAX", high)
    assert ai.escalate_band() == expected


def test_the_wait_is_capped(fake, monkeypatch):
    on(monkeypatch)
    monkeypatch.setenv("REPORTIT_AI_ESCALATE_TIMEOUT", "600")
    fake.replies = [response(answer(42)), response(answer(50))]
    ai.analyze_case(case())
    assert fake.requests[1]["timeout"] == ai.API_TIMEOUT_S


def test_model_names(monkeypatch):
    for given, expected in [("anthropic/claude-sonnet-5.6", "claude-sonnet-5-6"),
                            ("claude-sonnet-5-6", "claude-sonnet-5-6"), ("  ", "")]:
        monkeypatch.setenv("REPORTIT_AI_ESCALATE_MODEL", given)
        assert ai.escalate_model() == expected


def test_never_on_a_persons_own_claude_key(fake, monkeypatch):
    from threadline.userkey import UserKey
    on(monkeypatch)
    fake.replies = [response(answer(42))]
    key = UserKey("sk-ant-api03-" + "a" * 40)
    assert key.is_claude
    opinion = ai.analyze_case(case(), api_key=key)
    assert len(fake.requests) == 1
    assert ai.ESCALATION not in opinion


def test_not_when_the_second_model_is_the_first(fake, monkeypatch):
    on(monkeypatch, "claude-haiku-5-5")
    fake.replies = [response(answer(42))]
    opinion = ai.analyze_case(case())
    assert len(fake.requests) == 1
    assert ai.ESCALATION not in opinion


def test_an_ai_cannot_set_the_field_itself():
    text = json.dumps({"risk_score": 42, "confidence": "HIGH", "summary": "x",
                       "actions": [], ai.ESCALATION: {"ran": True, "outcome": "adopted"}})
    assert ai.ESCALATION not in ai.parse_opinion(text)


def test_usage_is_logged_for_both_calls(fake, monkeypatch):
    on(monkeypatch)
    fake.replies = [response(answer(42)), response(answer(50), model="claude-sonnet-5-6")]
    with ai.collect_usage() as calls:
        ai.analyze_case(case())
    assert [c["use"] for c in calls] == ["review", "escalate"]
    assert calls[1]["model"] == "claude-sonnet-5-6"
    assert calls[1]["outcome"] == "end_turn"

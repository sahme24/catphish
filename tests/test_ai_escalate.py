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


def test_a_slow_second_opinion_stops_at_the_total_deadline(fake, monkeypatch):
    """The SDK timeout caps each network phase, not the whole call. A second
    opinion that never finishes still ends on time, the client is closed and
    the first answer stands."""
    import threading
    import time
    release = threading.Event()
    closed = []

    def slow(**kwargs):
        fake.requests.append(kwargs)
        if len(fake.requests) == 1:
            return response(answer(42, summary="First look."))
        release.wait(30)    # stalls far past the deadline
        return response(answer(90))

    monkeypatch.setattr(ai, "_client", lambda key: SimpleNamespace(
        close=lambda: closed.append(True),
        beta=SimpleNamespace(messages=SimpleNamespace(create=slow))))
    on(monkeypatch)
    monkeypatch.setenv("REPORTIT_AI_ESCALATE_TIMEOUT", "1")
    started = time.monotonic()
    try:
        opinion = ai.analyze_case(case())
    finally:
        release.set()
    took = time.monotonic() - started
    assert took < 2.0
    assert len(fake.requests) == 2
    assert fake.requests[1]["timeout"] == 1.0
    assert closed == [True]
    assert opinion["risk_score"] == 42
    assert opinion["summary"] == "First look."
    assert opinion[ai.ESCALATION]["outcome"] == "TimeoutError"


def test_the_deadline_never_passes_the_cap(fake, monkeypatch):
    seen = []
    def within(seconds, client, call, slot_held=False):
        seen.append(seconds)
        if slot_held:
            ai._free_slot()
        return call()

    monkeypatch.setattr(ai, "_within", within)
    on(monkeypatch)
    for given, expected in [("600", ai.API_TIMEOUT_S), ("0", 1.0), ("nan", 20.0), ("", 20.0)]:
        monkeypatch.setenv("REPORTIT_AI_ESCALATE_TIMEOUT", given)
        fake.requests.clear()
        fake.replies = [response(answer(42)), response(answer(50))]
        ai.analyze_case(case())
        assert seen[-1] == expected == fake.requests[1]["timeout"]
    assert max(seen) <= min(40.0, ai.API_TIMEOUT_S)


@pytest.mark.parametrize("bad", [
    "claude-sonnet-5-6\n", "claude sonnet", "claude-sonnet-5-6\nINFO fake line",
    "claude\x07x", "claude\tx", "claude\x1b[31m", "claude?x=1", "claude&x", "claude#x",
    "https://evil.example/v1", "http://x", "//evil", "anthropic/../x",
    "anthropic/a/b", "-leading-dash", " claude-sonnet-5-6", "a" * 129, "clau\u0434e",
    # URL schemes without "//"
    "https:example.invalid", "http:example.com", "mailto:example", "file:etc",
    "data:text", "javascript:x", "ftp:host", "ws:x", "wss:x", "file:/etc/passwd",
    "data:text/html", "javascript:alert(1)", "view-source:x", "https:evil.example",
])
def test_an_unsafe_model_name_turns_it_off_and_is_never_logged(
        fake, monkeypatch, caplog, bad):
    monkeypatch.setattr(ai, "_warned_model", None)
    on(monkeypatch, bad)
    fake.replies = [response(answer(42))]
    with caplog.at_level("WARNING", logger="threadline.ai"):
        opinion = ai.analyze_case(case())
        assert ai.escalate_model() == ""
    assert len(fake.requests) == 1
    assert ai.ESCALATION not in opinion
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert "not a valid model name" in logged
    assert bad not in logged and bad.strip() not in logged
    assert "evil" not in logged and "\n" not in logged
    # Warned once, not on every review.
    caplog.clear()
    with caplog.at_level("WARNING", logger="threadline.ai"):
        ai.escalate_model()
    assert not caplog.records


def test_plain_model_names_still_work(monkeypatch):
    for given, expected in [("claude-sonnet-5-6", "claude-sonnet-5-6"),
                            ("anthropic/claude-sonnet-5.6", "claude-sonnet-5-6"),
                            ("claude-sonnet-5-6@2027", ""),
                            ("us.anthropic.claude-sonnet-5-6-v1:0",
                             "us.anthropic.claude-sonnet-5-6-v1:0")]:
        monkeypatch.setenv("REPORTIT_AI_ESCALATE_MODEL", given)
        assert ai.escalate_model() == expected


@pytest.mark.parametrize("actions", [[None], [123], [""], ["  "], ["Ok", None],
                                     [["nested"]], [{"a": 1}], [True]])
def test_malformed_second_actions_keep_the_first(fake, monkeypatch, actions):
    on(monkeypatch)
    bad = json.dumps({"risk_score": 80, "confidence": "HIGH",
                      "summary": "Second look.", "actions": actions})
    fake.replies = [response(answer(42, summary="First look.")), response(bad)]
    opinion = ai.analyze_case(case())
    assert len(fake.requests) == 2
    assert opinion["risk_score"] == 42
    assert opinion["summary"] == "First look."
    assert opinion["actions"] == ["Open the app directly."]
    assert opinion[ai.ESCALATION]["outcome"] == "ValueError"


def test_no_budget_means_no_second_call(fake, monkeypatch):
    on(monkeypatch)
    asked = []
    fake.replies = [response(answer(42))]
    opinion = ai.analyze_case(case(), may_escalate=lambda: asked.append(1) or False)
    assert asked == [1]
    assert len(fake.requests) == 1
    assert opinion["risk_score"] == 42
    assert opinion[ai.ESCALATION] == {"ran": False, "outcome": "no_budget"}


def test_a_clear_answer_never_asks_for_budget(fake, monkeypatch):
    on(monkeypatch)
    asked = []
    fake.replies = [response(answer(90))]
    ai.analyze_case(case(), may_escalate=lambda: asked.append(1) or True)
    assert asked == []


@pytest.mark.parametrize("name", [
    "claude-sonnet-5-6", "claude-sonnet-5.6", "anthropic/claude-sonnet-5.6",
    "anthropic/claude-sonnet-5.6:beta", "anthropic/claude-sonnet-5.6:free",
    "openai/gpt-5.4:extended", "us.anthropic.claude-sonnet-4-20250514-v1:0",
])
def test_real_model_ids_pass_the_check(name):
    assert ai._valid_model_name(name)


@pytest.mark.parametrize("name", [
    "https:example.invalid", "http:example.com", "mailto:example", "file:etc",
    "data:text", "javascript:x", "claude-5-6:a:b", "anthropic/x:a.b", "anthropic/x:",
    "claude-sonnet-5-6:" + "a" * 33,
])
def test_a_colon_is_only_a_short_tag_at_the_end(name):
    assert not ai._valid_model_name(name)


def test_tagged_model_ids_are_used(monkeypatch):
    for given, expected in [
            ("anthropic/claude-sonnet-5.6:beta", "claude-sonnet-5-6:beta"),
            ("us.anthropic.claude-sonnet-4-20250514-v1:0",
             "us.anthropic.claude-sonnet-4-20250514-v1:0")]:
        monkeypatch.setenv("REPORTIT_AI_ESCALATE_MODEL", given)
        assert ai.escalate_model() == expected


def _second_opinion_threads():
    import threading
    return [t for t in threading.enumerate() if t.name == "ai-second-opinion"]


def _wait_for_free_slots(seconds=5.0):
    import time
    end = time.monotonic() + seconds
    while ai._escalate_workers and time.monotonic() < end:
        time.sleep(0.01)
    assert ai._escalate_workers == 0


def _fill_every_slot(release):
    """Leaves _ESCALATE_MAX_WORKERS calls stalled past their deadline, like
    a DNS lookup the system has not given up on yet."""
    closed = []
    client = SimpleNamespace(close=lambda: closed.append(True))
    for _ in range(ai._ESCALATE_MAX_WORKERS):
        with pytest.raises(TimeoutError):
            ai._within(0.01, client, lambda: release.wait(30))
    assert len(closed) == ai._ESCALATE_MAX_WORKERS
    return _second_opinion_threads()


def test_when_every_slot_is_stuck_no_new_thread_starts(fake, monkeypatch):
    """With _ESCALATE_MAX_WORKERS stalled calls in flight, a new borderline
    review skips the second opinion at once, starts no thread, spends no
    guest budget and keeps the first answer. Once the stalled calls end,
    their slots are free again and second opinions run as before."""
    import threading
    import time
    _wait_for_free_slots()
    release = threading.Event()
    try:
        stuck = _fill_every_slot(release)
        assert len(stuck) == ai._ESCALATE_MAX_WORKERS
        assert ai._escalate_workers == ai._ESCALATE_MAX_WORKERS
        on(monkeypatch)
        charged = []
        fake.replies = [response(answer(42, summary="First look."))]
        threads_before = threading.active_count()
        started = time.monotonic()
        opinion = ai.analyze_case(case(), may_escalate=lambda: charged.append(1) or True)
        assert time.monotonic() - started < 0.5
        assert threading.active_count() == threads_before
        assert len(_second_opinion_threads()) == ai._ESCALATE_MAX_WORKERS
        assert len(fake.requests) == 1
        assert charged == []
        assert opinion["risk_score"] == 42
        assert opinion["summary"] == "First look."
        assert opinion[ai.ESCALATION] == {"ran": False, "outcome": "saturated"}
    finally:
        release.set()
    for t in stuck:
        t.join(5)
    _wait_for_free_slots()
    fake.requests.clear()
    fake.replies = [response(answer(42)), response(answer(55, summary="Second look."))]
    opinion = ai.analyze_case(case())
    assert len(fake.requests) == 2
    assert opinion["risk_score"] == 55
    assert opinion[ai.ESCALATION]["outcome"] == "adopted"
    _wait_for_free_slots()


def test_a_full_pool_still_starts_no_thread_without_a_held_slot():
    """Called without a slot in hand, _within takes one itself, and with
    none free it raises _Saturated and starts no thread."""
    import threading
    _wait_for_free_slots()
    release = threading.Event()
    try:
        _fill_every_slot(release)
        threads_before = threading.active_count()
        with pytest.raises(ai._Saturated):
            ai._within(1, SimpleNamespace(), lambda: "never")
        assert threading.active_count() == threads_before
        assert ai._escalate_workers == ai._ESCALATE_MAX_WORKERS
    finally:
        release.set()
    _wait_for_free_slots()


def test_two_guests_racing_for_the_last_slot_are_charged_once(monkeypatch):
    """Seven slots stalled, two guests reach the second opinion together.
    The slot is reserved before the budget is asked, so exactly one guest
    is charged and gets the second call; the other is told "saturated"
    without losing budget, and no slot is left taken afterwards."""
    import threading
    import time
    _wait_for_free_slots()
    on(monkeypatch)
    for name in ("REPORTIT_AI_ESCALATE_MIN", "REPORTIT_AI_ESCALATE_MAX",
                 "REPORTIT_AI_ESCALATE_TIMEOUT", "REPORTIT_AI_ESCALATE_EFFORT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(ai, "_MODEL", "claude-haiku-5-5")
    monkeypatch.setattr(ai, "_FAST_MODEL", "")
    lock = threading.Lock()
    together = threading.Barrier(2, timeout=5)
    second_calls, charges = [], []

    def create(**kwargs):
        if kwargs["model"] == "claude-sonnet-5-6":
            with lock:
                second_calls.append(1)
            return response(answer(55, summary="Second look."), model="claude-sonnet-5-6")
        together.wait()    # both first looks end at the same moment
        return response(answer(42, summary="First look."))

    def charge():
        with lock:
            charges.append(1)
        time.sleep(0.2)    # a slow budget write keeps the window open
        return True

    monkeypatch.setattr(ai, "_client", lambda key: SimpleNamespace(
        beta=SimpleNamespace(messages=SimpleNamespace(create=create))))
    release = threading.Event()
    stalled = []
    results, errors = [], []

    def guest():
        try:
            opinion = ai.analyze_case(case(), may_escalate=charge)
            with lock:
                results.append(opinion)
        except BaseException as e:
            errors.append(e)

    try:
        client = SimpleNamespace(close=lambda: None)
        for _ in range(ai._ESCALATE_MAX_WORKERS - 1):
            with pytest.raises(TimeoutError):
                ai._within(0.01, client, lambda: release.wait(30))
        stalled = _second_opinion_threads()
        assert ai._escalate_workers == ai._ESCALATE_MAX_WORKERS - 1
        guests = [threading.Thread(target=guest) for _ in range(2)]
        for t in guests:
            t.start()
        for t in guests:
            t.join(10)
    finally:
        release.set()
    for t in stalled:
        t.join(5)
    assert errors == []
    assert len(results) == 2
    assert len(charges) == 1
    assert len(second_calls) == 1
    outcomes = sorted(r[ai.ESCALATION]["outcome"] for r in results)
    assert outcomes == ["adopted", "saturated"]
    busy = next(r for r in results if r[ai.ESCALATION]["outcome"] == "saturated")
    assert busy[ai.ESCALATION]["ran"] is False
    assert busy["risk_score"] == 42
    _wait_for_free_slots()


def test_a_budget_that_says_no_frees_the_slot(fake, monkeypatch):
    _wait_for_free_slots()
    on(monkeypatch)
    fake.replies = [response(answer(42))]
    opinion = ai.analyze_case(case(), may_escalate=lambda: False)
    assert opinion[ai.ESCALATION] == {"ran": False, "outcome": "no_budget"}
    assert len(fake.requests) == 1
    assert ai._escalate_workers == 0


def test_a_budget_check_that_raises_frees_the_slot(fake, monkeypatch):
    _wait_for_free_slots()
    on(monkeypatch)
    fake.replies = [response(answer(42))]

    def broken():
        raise RuntimeError("budget store down")

    with pytest.raises(RuntimeError):
        ai.analyze_case(case(), may_escalate=broken)
    assert len(fake.requests) == 1
    assert ai._escalate_workers == 0


def test_a_thread_that_cannot_start_frees_the_held_slot(monkeypatch):
    _wait_for_free_slots()
    assert ai._take_slot()

    class NoThread:
        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            raise RuntimeError("can't start new thread")

    monkeypatch.setattr(ai.threading, "Thread", NoThread)
    with pytest.raises(RuntimeError):
        ai._within(1, SimpleNamespace(), lambda: "never", slot_held=True)
    assert ai._escalate_workers == 0


def test_a_held_slot_is_not_taken_twice_or_freed_twice():
    import time
    _wait_for_free_slots()
    assert ai._take_slot()
    assert ai._escalate_workers == 1
    seen = []
    assert ai._within(1, SimpleNamespace(), lambda: seen.append(ai._escalate_workers) or "ok",
                      slot_held=True) == "ok"
    assert seen == [1]
    _wait_for_free_slots()
    assert ai._take_slot() and ai._take_slot()
    ai._within(1, SimpleNamespace(), lambda: "ok", slot_held=True)
    end = time.monotonic() + 5
    while ai._escalate_workers != 1 and time.monotonic() < end:
        time.sleep(0.01)
    assert ai._escalate_workers == 1
    ai._free_slot()
    _wait_for_free_slots()


def test_a_slot_is_freed_when_the_call_fails_or_finishes():
    _wait_for_free_slots()
    client = SimpleNamespace()
    assert ai._within(1, client, lambda: "ok") == "ok"
    with pytest.raises(ValueError):
        ai._within(1, client, lambda: (_ for _ in ()).throw(ValueError("x")))
    _wait_for_free_slots()

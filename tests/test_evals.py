"""tools/evals: the limits that make a paid test safe to run.

Every message here is invented and every AI reply is fake. Nothing in this
file calls an AI provider.
"""

import hashlib
import json
import socket
from types import SimpleNamespace

import anthropic
import httpx2
import pytest

from threadline import ai, openrouter
from tools.evals import dataset, guard, report, runner, stats
from tools.evals.__main__ import main

SONNET, HAIKU, GLM = "claude-sonnet-5-5", "claude-haiku-5-5", "z-ai/glm-5.3-flash"
SECRET = "walrus-umbrella"  # appears in every fixture message, and nowhere else


def message(number, label, channel):
    if channel == "sms":
        text = (f"Parcel {number} is held. Pay the fee at http://parcel-fee{number}.example/pay"
                if label == "phish" else f"Dentist visit {number} is on Friday at noon.")
        return f"{text} {SECRET}"
    link = f"http://login-check{number}.example/a" if label == "phish" else "our website"
    return (f"From: Desk {number} <desk@shop{number}.example>\nTo: me@example.com\n"
            f"Subject: Note {number}\nContent-Type: text/plain\n\n"
            f"Hello, about order {number}: see {link}. {SECRET}\n")


def make_set(root, count=12, **changes):
    folder = root / "set"
    folder.mkdir(parents=True)
    rows = []
    for n in range(count):
        label = "phish" if n % 2 == 0 else "legit"
        channel = "sms" if n % 4 < 2 else "email"
        for split in ("dev", "hidden"):
            name = f"{split}-{n}" + (".txt" if channel == "sms" else ".eml")
            data = message(f"{n}{split[0]}", label, channel).encode()
            (folder / name).write_bytes(data)
            rows.append({"id": f"{split}-sample-{n}", "path": name, "channel": channel,
                         "label": label, "label_source": "invented", "source": f"src{n % 3}",
                         "licence": "none", "year": 2026, "language": "en",
                         "difficulty": ("easy", "medium", "hard")[n % 3],
                         "synthetic": n >= 8, "dupe_group": f"{split}-g{n}", "split": split,
                         "sha256": hashlib.sha256(data).hexdigest(), **changes})
    (folder / "manifest.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    return folder


def answer(score=5, tokens=(3000, 1000), stop="end_turn", model=SONNET):
    text = json.dumps({"risk_score": score, "confidence": "HIGH",
                       "summary": "Made-up summary.", "actions": ["Do nothing."]})
    return SimpleNamespace(
        stop_reason=stop, model=model, content=[SimpleNamespace(type="text", text=text)],
        usage=SimpleNamespace(input_tokens=tokens[0], output_tokens=tokens[1],
                              cache_read_input_tokens=0, cache_creation_input_tokens=0,
                              iterations=None))


@pytest.fixture
def fake_ai(monkeypatch):
    """Replaces the Claude client. `reply` can return or raise anything."""
    state = SimpleNamespace(requests=[], reply=lambda request: answer())

    def create(**request):
        state.requests.append(request)
        return state.reply(request)

    monkeypatch.setenv("ANTHROPIC_API_KEY", "not-a-real-key")
    monkeypatch.setenv("REPORTIT_SANDBOX", "off")
    monkeypatch.setattr(runner.time, "sleep", lambda s: None)
    monkeypatch.setattr(ai, "_client", lambda key: SimpleNamespace(
        beta=SimpleNamespace(messages=SimpleNamespace(create=create))))
    return state


def go(folder, *extra, split="dev", model=SONNET, effort="high", usd="50"):
    """Run the command line. Returns (exit code, everything it printed)."""
    said = []
    code = main(["run", "--set", str(folder), "--split", split, "--model", model,
                 "--effort", effort, *(["--max-usd", usd] if usd else []), *extra], say=said.append)
    return code, "\n".join(said)


def saved(folder):
    files = list((folder.parent / "eval-results").glob("*.json"))
    assert len(files) == 1
    return json.loads(files[0].read_text())


def api_error(status):
    request = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")
    return anthropic.APIStatusError("quoted " + SECRET, body=None,
                                    response=httpx2.Response(status, request=request))


# ------------------------------------------------------------------ budget

def test_a_paid_run_needs_a_budget(tmp_path, fake_ai, capsys):
    assert go(make_set(tmp_path), usd=None)[0] == 4
    assert "--max-usd is required" in capsys.readouterr().err
    for bad in ("0", "-1", "nan", "inf"):
        assert go(tmp_path / "set", usd=bad)[0] == 4
    assert fake_ai.requests == []


def test_a_budget_below_one_worst_case_call_makes_no_calls(tmp_path, fake_ai):
    # One Sonnet call can bill 16,000 output tokens on it and again on its
    # backup: over $0.32. $0.30 can't cover that, so nothing may be sent.
    code, text = go(make_set(tmp_path), usd="0.30")
    assert code == 3 and fake_ai.requests == []
    assert "STOPPED EARLY: budget" in text


def test_the_budget_holds_when_every_call_costs_its_maximum(tmp_path, fake_ai):
    folder = make_set(tmp_path)
    bill = []

    def dearest(request):
        size = len((request["system"] + request["messages"][0]["content"][0]["text"]).encode())
        attempt = SimpleNamespace(input_tokens=size, output_tokens=request["max_tokens"],
                                  model=SONNET)
        backup = SimpleNamespace(input_tokens=size, output_tokens=request["max_tokens"],
                                 model="claude-sonnet-5")
        reply = answer()
        reply.usage.iterations = [attempt, backup]
        bill.append(2 * (size * 2 + 16000 * 10) / 1e6)
        return reply

    fake_ai.reply = dearest
    for _ in range(3):  # starting again must not start the budget again
        assert go(folder, usd="1.50")[0] == 3
    assert 0 < sum(bill) <= 1.50
    assert len(bill) == 4


def test_a_call_that_vanishes_counts_at_its_worst_case(tmp_path, fake_ai):
    def slow(request):
        raise anthropic.APITimeoutError(httpx2.Request("POST", "https://api.anthropic.com"))

    fake_ai.reply = slow
    folder = make_set(tmp_path)
    go(folder, usd="1.00")
    data = saved(folder)
    assert len(fake_ai.requests) == 2
    assert all(r["outcome"] == "timeout" and r["usd"] is None and r["budget_usd"] > 0.32
               and r["verdict"] == r["rules_verdict"] for r in data["rows"])


def test_a_call_dearer_than_its_worst_case_stops_the_run(tmp_path, fake_ai, capsys):
    # Means a price in ai.PRICES is wrong, so no limit based on it can hold.
    fake_ai.reply = lambda request: answer(tokens=(1_000_000, 1000))
    assert go(make_set(tmp_path))[0] == 4
    assert len(fake_ai.requests) == 1 and "more than its worst case" in capsys.readouterr().err


def test_worst_case_names_every_model_one_call_can_bill():
    assert runner.Target(SONNET, "high").attempts() == [SONNET, "claude-sonnet-5"]
    assert runner.Target(HAIKU, "high").attempts() == [HAIKU]
    with pytest.raises(runner.RunError, match="no price"):
        runner.Target("claude-unheard-of", "high")


def test_dry_run_needs_no_key_or_budget_and_makes_no_calls(tmp_path, fake_ai, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    folder = make_set(tmp_path)
    code, text = go(folder, "--dry-run", "--runs", "2", usd=None)
    assert code == 0 and "Calls in a fresh run: 24" in text and "Worst case" in text
    assert fake_ai.requests == [] and not (tmp_path / "eval-results").exists()


# ------------------------------------------------------------------ resume

def test_a_rerun_pays_for_nothing_twice(tmp_path, fake_ai):
    folder = make_set(tmp_path)
    go(folder, "--limit", "5")
    assert len(fake_ai.requests) == 5
    assert go(folder)[0] == 0
    assert len(fake_ai.requests) == 12
    go(folder)
    assert len(fake_ai.requests) == 12
    go(folder, "--runs", "2")
    assert len(fake_ai.requests) == 24
    assert len({(r["key"], r["run"]) for r in saved(folder)["rows"]}) == 24


def test_a_crash_keeps_earlier_answers_and_counts_the_lost_call(tmp_path, fake_ai):
    folder = make_set(tmp_path)

    def crash(request):
        if len(fake_ai.requests) == 4:
            raise KeyboardInterrupt
        return answer()

    fake_ai.reply = crash
    with pytest.raises(KeyboardInterrupt):
        go(folder)
    assert len(saved(folder)["rows"]) == 3
    go(folder)
    data = saved(folder)
    assert len(fake_ai.requests) == 13 and len(data["rows"]) == 12
    assert data["unexplained_usd"] > 0.32 and data["pending_usd"] == 0


def test_failed_calls_are_retried_next_time_not_scored(tmp_path, fake_ai):
    folder = make_set(tmp_path)

    def overloaded(request):
        raise api_error(529)

    fake_ai.reply = overloaded
    code, text = go(folder)
    assert code == 3 and len(fake_ai.requests) == 3  # gives up after 3 in a row
    assert saved(folder)["rows"] == [] and SECRET not in text
    fake_ai.reply = lambda request: answer()
    assert go(folder)[0] == 0
    assert len(saved(folder)["rows"]) == 12


def test_a_rejected_request_stops_at_once(tmp_path, fake_ai):
    def rejected(request):
        raise api_error(400)

    fake_ai.reply = rejected
    code, text = go(make_set(tmp_path))
    assert code == 3 and len(fake_ai.requests) == 1 and "HTTP 400" in text


def test_old_answers_are_not_mixed_with_changed_rules(tmp_path, fake_ai, monkeypatch, capsys):
    folder = make_set(tmp_path)
    go(folder, "--limit", "2")
    monkeypatch.setattr(ai, "case_brief", lambda case: "a different brief")
    assert go(folder)[0] == 4
    assert "can't be mixed" in capsys.readouterr().err
    assert len(fake_ai.requests) == 2


def test_a_new_prompt_starts_a_new_file(monkeypatch):
    target = runner.Target(SONNET, "high")
    before = runner.config_for(target, "dev")["fingerprint"]
    monkeypatch.setattr(ai, "_SYSTEM", ai._SYSTEM + " Extra rule.")
    assert runner.config_for(target, "dev")["fingerprint"] != before


def test_settings_are_put_back_after_a_run(tmp_path, fake_ai):
    before = ai._MODEL, ai._FAST_MODEL, ai._EFFORT, ai.usage_logger.level
    go(make_set(tmp_path), model=HAIKU, effort="medium")
    assert (ai._MODEL, ai._FAST_MODEL, ai._EFFORT, ai.usage_logger.level) == before
    assert {r["model"] for r in fake_ai.requests} == {HAIKU}
    assert all("fallbacks" not in r for r in fake_ai.requests)


# ----------------------------------------------------------------- privacy

def test_hidden_split_shows_totals_only(tmp_path, fake_ai, capsys):
    folder = make_set(tmp_path)
    fake_ai.reply = lambda request: answer(0)
    _code, text = go(folder, split="hidden")
    files = [p for p in (tmp_path / "eval-results").iterdir() if p.suffix == ".json"]
    everything = text + capsys.readouterr().out + "".join(
        p.name + p.read_text() for p in files) + (tmp_path / "hidden-uses.jsonl").read_text()
    for private in ("hidden-sample", "hidden-0", SECRET, "parcel-fee", "shop", "src0",
                    "Made-up summary", "By channel", "by id"):
        assert private not in everything
    assert "Missed scams" in text


def test_hidden_errors_do_not_name_the_sample(tmp_path, fake_ai, capsys):
    folder = make_set(tmp_path)
    (folder / "hidden-0.txt").write_text("changed")
    assert go(folder, split="hidden")[0] == 4
    assert "hidden-0" not in (err := capsys.readouterr().err) and "a hidden sample" in err


def test_every_hidden_use_is_counted(tmp_path, fake_ai):
    folder = make_set(tmp_path)
    assert "used 1 time(s)" in go(folder, split="hidden")[1]
    # A different results folder doesn't reset the count.
    assert "used 2 time(s)" in go(folder, "--out", str(tmp_path / "other"), split="hidden")[1]
    path = str(next((tmp_path / "eval-results").glob("*.json")))
    said = []
    main(["compare", path, path], say=said.append)
    assert "used 3 time(s)" in said[0] and "sms" not in said[0]
    go(folder, split="dev")
    go(folder, "--dry-run", split="hidden")
    assert len((tmp_path / "hidden-uses.jsonl").read_text().splitlines()) == 3


def test_results_hold_no_message_text(tmp_path, fake_ai):
    folder = make_set(tmp_path)
    _code, text = go(folder)
    stored = json.dumps(saved(folder))
    for private in (SECRET, "parcel-fee", "shop1", "Made-up summary"):
        assert private not in stored + text


def test_results_are_refused_inside_the_public_repository(tmp_path, fake_ai, capsys):
    assert go(make_set(tmp_path), "--out", str(runner.REPO / "results"))[0] == 4
    assert "outside the repository" in capsys.readouterr().err
    assert fake_ai.requests == [] and not (runner.REPO / "results").exists()


# ----------------------------------------------------------------- network

def test_guard_blocks_lookups_and_connections():
    before = guard.blocked_count()
    with guard.no_network():
        with pytest.raises(guard.NetworkBlocked):
            socket.getaddrinfo("phish.example", 443)
        with pytest.raises(guard.NetworkBlocked):
            socket.gethostbyname("phish.example")
        with socket.socket() as s, pytest.raises(guard.NetworkBlocked):
            s.connect(("192.0.2.1", 443))
        with guard.only("api.anthropic.com"):
            with pytest.raises(guard.NetworkBlocked):
                socket.getaddrinfo("phish.example", 443)
            with socket.socket() as s, pytest.raises(guard.NetworkBlocked):
                s.connect(("127.0.0.1", 80))
    assert guard.blocked_count() == before + 5
    with socket.socket() as server, socket.socket() as client:  # normal again outside
        server.bind(("127.0.0.1", 0))
        server.listen()
        client.connect(server.getsockname())


def test_a_whole_run_attempts_no_connection(tmp_path, fake_ai):
    before = guard.blocked_count()
    assert go(make_set(tmp_path))[0] == 0
    assert guard.blocked_count() == before


def test_a_scan_that_reaches_for_the_network_stops_the_run(tmp_path, fake_ai, monkeypatch,
                                                           capsys):
    real = runner.scan_sms

    def leaky(text, **options):
        try:
            socket.getaddrinfo("parcel-fee.example", 80)
        except Exception:
            pass  # the scanner's lookups fail soft, so the count has to notice
        return real(text, **options)

    monkeypatch.setattr(runner, "scan_sms", leaky)
    assert go(make_set(tmp_path))[0] == 4
    assert "tried to use the network" in capsys.readouterr().err
    assert fake_ai.requests == []


def test_an_ai_call_that_reaches_elsewhere_stops_the_run(tmp_path, fake_ai, capsys):
    def leaky(request):
        socket.getaddrinfo("parcel-fee.example", 80)

    fake_ai.reply = leaky
    assert go(make_set(tmp_path))[0] == 4
    assert len(fake_ai.requests) == 1


# ------------------------------------------------------------- the set

def test_near_identical_messages_count_once(tmp_path):
    folder = make_set(tmp_path, dupe_group="same")
    loaded = dataset.load(folder, "dev")
    assert len(loaded.samples) == 1 and loaded.duplicates_left_out == 11
    assert "both the dev and hidden" in loaded.notes[0]


def test_set_is_checked_before_use(tmp_path):
    folder = make_set(tmp_path)
    manifest = folder / "manifest.jsonl"
    first = json.loads(manifest.read_text().splitlines()[0])
    for change in ({"path": "../outside.txt"}, {"label": "spam"}, {"synthetic": "no"}):
        manifest.write_text(json.dumps({**first, **change}))
        with pytest.raises(dataset.SetError, match="manifest line 1"):
            dataset.load(folder, "dev")


def test_limit_keeps_a_mix_of_messages(tmp_path):
    first = dataset.load(make_set(tmp_path), "dev").samples[:8]
    assert len({(s.synthetic, s.channel, s.label) for s in first}) == 8


# -------------------------------------------------------------- OpenRouter

def test_openrouter_sees_only_named_public_sources(tmp_path, monkeypatch, capsys):
    folder = make_set(tmp_path)
    sent = []

    def post(url, json=None, **options):
        sent.append(json)
        text = answer().content[0].text
        return SimpleNamespace(status_code=200, json=lambda: {
            "choices": [{"message": {"content": text}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 2000, "completion_tokens": 500, "cost": 0.0003}})

    monkeypatch.setattr(runner.requests, "post", post)
    monkeypatch.setenv("OPENROUTER_API_KEY", "not-a-real-key")
    assert go(folder, model=GLM, effort="medium")[0] == 4
    assert go(folder, "--public-sources", "src1", model=GLM, effort="high")[0] == 4
    assert go(folder, "--public-sources", "typo", model=GLM, effort="medium")[0] == 4
    assert sent == []
    assert go(folder, "--public-sources", "src1", model=GLM, effort="medium")[0] == 0
    rows = saved(folder)["rows"]
    assert len(sent) == 4 and {r["source"] for r in rows} == {"src1"}
    assert rows[0]["usd"] == 0.0003 and rows[0]["output"] == 500
    assert sent[0]["provider"]["max_price"] == {"prompt": 0.074, "completion": 0.24}
    assert sent[0]["provider"]["require_parameters"] is True
    import requests
    assert openrouter.requests is requests


# ----------------------------------------------------------------- reports

def row(key, label, verdict, run=1, rules=None, synthetic=False, **more):
    return {"key": key, "run": run, "case_sha": "x", "label": label, "synthetic": synthetic,
            "rules_verdict": rules or verdict, "verdict": verdict, "outcome": "ok",
            "usd": 0.01, "seconds": 2.0, "channel": "sms", "difficulty": "easy",
            "source": "s", **more}


def results(model, rows):
    return {"version": 1, "failed_calls": 0, "rows": rows,
            "config": {"model": model, "effort": "high", "split": "dev", "prompt_sha": "p"}}


def many(count, missed=0, alarms=0, **more):
    return ([row(f"p{n}", "phish", report.CLEAN if n < missed else report.MALICIOUS, **more)
             for n in range(count)] +
            [row(f"l{n}", "legit", report.SUSPICIOUS if n < alarms else report.CLEAN, **more)
             for n in range(count)])


def decide(old, new):
    return report.compare_report(results(SONNET, old), results(HAIKU, new), [])


def test_wilson_matches_published_values():
    low, high = stats.wilson(8, 10)
    assert (round(low, 3), round(high, 3)) == (0.490, 0.943)
    assert stats.wilson(0, 10)[0] == 0.0 and stats.wilson(0, 0) is None


def test_repeated_runs_do_not_count_as_more_messages():
    rows = [row("p", "phish", report.CLEAN, run=1), row("p", "phish", report.MALICIOUS, run=2)]
    assert report.rate(rows, "phish") == (0.5, 1)
    assert report.disagreement(rows) == (1, 1)


def test_compare_says_when_the_sample_is_too_small():
    text, decision = decide(many(10), many(10))
    assert decision == "can't tell" and "sample is too small" in text


def test_compare_allows_an_equal_model_on_a_large_sample():
    assert decide(many(100, 5, 5), many(100, 5, 5))[1] == "ship"


def test_compare_stops_a_model_that_misses_more_scams():
    text, decision = decide(many(100), many(100, missed=12))
    assert decision == "don't ship" and "0 -> 12 of 100" in text


def test_compare_does_not_pass_a_rise_in_false_alarms():
    # Two more false alarms in 400 is inside the noise, but the rule says
    # they must not rise, so it isn't a pass.
    assert decide(many(400), many(400, alarms=2))[1] == "can't tell"
    assert decide(many(100), many(100, alarms=15))[1] == "don't ship"


def test_synthetic_messages_never_decide():
    real = many(100)
    bad = [row(f"s{n}", "phish", report.CLEAN, synthetic=True) for n in range(50)]
    good = [row(f"s{n}", "phish", report.MALICIOUS, synthetic=True) for n in range(50)]
    assert decide(real + good, real + bad)[1] == "ship"


def test_compare_uses_only_messages_both_models_ran():
    text, _decision = decide(many(100), many(80))
    assert "160 shared messages, 40 left out" in text


def test_report_keeps_the_two_kinds_of_mistake_apart(tmp_path, fake_ai):
    fake_ai.reply = lambda request: answer(0)
    _code, text = go(make_set(tmp_path), "--runs", "2")
    for part in ("Missed scams", "False alarms", "rules only", "Recall", "Precision",
                 "By channel", "By difficulty", "By source", "SYNTHETIC", "REAL MESSAGES",
                 "for the better", "0/12 messages got a different verdict", "Cost per message",
                 "95th percentile", "no link was opened"):
        assert part in text, part


def test_a_refusal_shows_the_rules_verdict(tmp_path, fake_ai):
    fake_ai.reply = lambda request: answer(stop="refusal", model=HAIKU)
    folder = make_set(tmp_path)
    _code, text = go(folder, model=HAIKU)
    assert all(r["verdict"] == r["rules_verdict"] and r["outcome"] == "refusal"
               for r in saved(folder)["rows"])
    assert "12 refused" in text

"""The weekly learning loop: intake, training, judging, promotion, rollback."""

import json
import subprocess

import pytest

from learning import bayes, evaluate, registry, weekly
from learning.data import Example, fingerprint, load_pool, merge, read_inbox

SCAMS = ["Your account is suspended, verify your password now at the secure link",
         "Final notice: pay the unpaid toll today or face a fine, click here",
         "Your parcel is held, pay the customs fee now to release it",
         "Urgent: confirm your bank details or your card will be locked",
         "You won a prize, send your card number to claim the reward today",
         "Security alert: unusual sign in, verify your account password immediately"]
ORDINARY = ["Are we still on for lunch tomorrow at noon with the team",
            "Here are the notes from the meeting, see you next week",
            "Your library book is due back on Friday, thanks for reading",
            "The kids had fun at the park, photos are in the shared album",
            "Reminder: the dentist appointment is on Tuesday afternoon",
            "Thanks for the birthday card, it made my day, talk soon"]


def _examples(n=4):
    out = []
    for i in range(n):
        out += [Example(f"{t} {i}", "scam", "sms", "test", private=False) for t in SCAMS]
        out += [Example(f"{t} {i}", "legit", "sms", "test", private=False) for t in ORDINARY]
    return out


def test_inbox_reads_files_and_jsonl(tmp_path):
    (tmp_path / "scam").mkdir()
    (tmp_path / "legit").mkdir()
    (tmp_path / "scam" / "a.eml").write_text(
        "From: Bank <alerts@bank-secure.example>\nSubject: Account locked\n\n"
        "Verify your password now or lose access today.\n")
    (tmp_path / "legit" / "b.txt").write_text("See you at the game on Saturday, bring snacks")
    (tmp_path / "legit" / "c.txt").write_text("ok")
    (tmp_path / "more.jsonl").write_text(
        json.dumps({"text": "Pay the toll now or get a fine today", "label": "phish"}) + "\n"
        + json.dumps({"text": "no label here at all"}) + "\n")
    examples, used, problems = read_inbox(tmp_path, "2026-12-19")
    got = {(e.label, e.channel, e.text.split("\n")[0]) for e in examples}
    assert ("scam", "email", "Account locked") in got
    assert ("legit", "sms", "See you at the game on Saturday, bring snacks") in got
    assert ("scam", "sms", "Pay the toll now or get a fine today") in got
    assert len(examples) == 3 and len(used) == 3
    assert any("c.txt" in p for p in problems) and any("more.jsonl" in p for p in problems)


def test_merge_drops_copies_and_the_held_out_set_and_relabels():
    pool = [Example("Lunch at noon tomorrow?", "legit", "sms", "a")]
    new = [Example("lunch at  NOON tomorrow?", "legit", "sms", "b"),          # a copy
           Example("Pay now or lose your account", "scam", "sms", "b"),       # in the held-out set
           Example("Lunch at noon tomorrow?", "scam", "sms", "b"),            # relabelled
           Example("Your parcel fee is due", "scam", "sms", "b")]
    banned = {fingerprint("Pay now or lose your account")}
    merged, counts = merge(pool, new, banned)
    assert counts == {"added": 1, "copies": 1, "held_out_set": 1, "relabelled": 1}
    assert {e.text: e.label for e in merged}["Lunch at noon tomorrow?"] == "scam"


def test_bayes_learns_and_keeps_no_plain_words():
    model = bayes.train(_examples(), seed_key=b"k" * 16)
    assert model["version"] == 1 and model["tokenizer"] == bayes.TOKENIZER
    assert bayes.score(model, "Urgent: verify your password now or your account is locked") > 0.5
    assert bayes.score(model, "See you at lunch tomorrow, notes from the meeting") < 0.5
    assert bayes.score(model, "hi") is None
    blob = json.dumps(model)
    for word in ("password", "lunch", "parcel", "dentist"):
        assert word not in blob


def test_rare_private_words_never_become_weights():
    secret = "zorblaxquint"
    examples = _examples()
    examples += [Example(f"{secret} {t}", "legit", "sms", "owner", private=True) for t in ORDINARY[:3]]
    model = bayes.train(examples, seed_key=b"k" * 16)
    assert bayes._hash(secret, b"k" * 16) not in model["weights"]["bayes"][1]
    examples += [Example(f"{secret} {t} again", "legit", "sms", "owner", private=True) for t in ORDINARY[:3]]
    model = bayes.train(examples, seed_key=b"k" * 16)
    assert bayes._hash(secret, b"k" * 16) in model["weights"]["bayes"][1]


def test_bayes_needs_both_labels():
    with pytest.raises(ValueError):
        bayes.train([e for e in _examples() if e.label == "scam"])


def _m(caught, flagged, brier=0.1):
    return evaluate.Metrics(scams=10, legit=10, caught=[f"s{i}" for i in caught],
                            flagged=[f"l{i}" for i in flagged], brier=brier)


@pytest.mark.parametrize("new,old,ok,why", [
    (_m(range(6), []), _m(range(5), []), True, "catches more"),
    (_m(range(5), [1]), _m(range(5), [1, 2]), True, "fewer false alarms"),
    (_m(range(5), [], 0.05), _m(range(5), [], 0.1), True, "surer"),
    (_m(range(5), [], 0.098), _m(range(5), [], 0.1), False, "no better"),
    (_m(range(9), [1]), _m(range(5), []), False, "more false alarms"),
    (_m([1, 2, 3, 4, 5, 6, 7], []), _m([0, 1, 2], []), False, "misses 1 scams"),
])
def test_beats(new, old, ok, why):
    verdict, reason = evaluate.beats(new, old)
    assert verdict is ok and why in reason


def test_decide_needs_every_set_no_worse():
    better, worse = _m(range(6), []), _m(range(5), [1])
    same = _m(range(5), [])
    assert evaluate.decide({"a": better, "b": same}, {"a": same, "b": same})[0] is True
    assert evaluate.decide({"a": better, "b": worse}, {"a": same, "b": same})[0] is False
    assert evaluate.decide({"a": same}, {"a": same})[0] is False
    assert evaluate.decide({"a": better}, None)[0] is False


def _holdout():
    rows = [{"id": "s1", "label": "scam", "channel": "sms", "text": "x"},
            {"id": "s2", "label": "scam", "channel": "sms", "text": "y"},
            {"id": "l1", "label": "legit", "channel": "sms", "text": "z"},
            {"id": "l2", "label": "legit", "channel": "sms", "text": "w"}]
    thresholds = {"suspicious_at": 20, "malicious_at": 45}
    rules = {"scores": {"s1": 30, "s2": 50, "l1": 0, "l2": 10}, "thresholds": thresholds,
             "scams": 2, "legit": 2, "scams_caught": ["s1", "s2"], "legit_flagged": []}
    baseline = {"manifest_sha256": "sha", "thresholds": thresholds, "scams": 2, "legit": 2,
                "scams_caught": ["s1", "s2"], "legit_flagged": [], "recall": 1.0,
                "scores": rules["scores"]}
    return evaluate.Holdout(rows, {r["id"]: r["text"] for r in rows}, "sha", baseline, rules)


def test_gate_with_model_capped_cannot_add_false_alarms():
    probs = {"s1": 0.9, "s2": 0.9, "l1": 0.99, "l2": 0.99}
    assert evaluate.gate_with_model(_holdout(), probs, "capped") == []
    problems = evaluate.gate_with_model(_holdout(), probs, "full")
    assert problems and "ordinary messages flagged" in problems[0]


def test_full_weight_needs_the_gate_and_few_private_false_alarms():
    quiet = {"s1": 0.9, "s2": 0.9, "l1": 0.1, "l2": 0.1}
    ok, why = evaluate.earns_full_weight(_holdout(), quiet, _m(range(5), []))
    assert ok, why
    ok, why = evaluate.earns_full_weight(_holdout(), quiet, _m(range(5), [1]))
    assert not ok and "private ordinary" in why[0]


@pytest.fixture
def reg(tmp_path):
    return registry.Registry(tmp_path / "learn")


def test_registry_refuses_a_folder_inside_a_git_checkout(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path / "repo")], check=True)
    with pytest.raises(registry.RegistryError):
        registry.Registry(tmp_path / "repo" / "models")


def test_registry_files_are_private(reg):
    name = reg.save("llm", {"examples": []}, {})
    assert oct((reg.root / "versions" / name).stat().st_mode)[-3:] == "700"
    assert oct((reg.root / "versions" / name / "state.json").stat().st_mode)[-3:] == "600"


def test_promote_and_roll_back_keep_every_version(reg):
    one = reg.save("llm", {"examples": [], "model": "m1"}, {})
    two = reg.save("llm", {"examples": [], "model": "m2"}, {})
    three = reg.save("llm", {"examples": [], "model": "m3"}, {})
    reg.promote(one, "first")
    reg.promote(two, "better")
    reg.promote(three, "better again", mode="full")
    assert json.loads(reg.live_path("llm").read_text())["mode"] == "full"
    assert reg.rollback("llm") == two
    assert json.loads(reg.live_path("llm").read_text())["model"] == "m2"
    assert reg.rollback("llm") == one
    with pytest.raises(registry.RegistryError):
        reg.rollback("llm")
    assert reg.versions("llm") == [one, two, three]


def test_a_model_on_the_wrong_words_is_never_served(reg):
    name = reg.save("bayes", {"tokenizer": "stand-in-1", "weights": {}}, {})
    with pytest.raises(registry.RegistryError):
        reg.promote(name, "try")
    assert reg.current("bayes") is None


def test_weekly_run_learns_from_the_inbox_and_keeps_the_old_version(reg, monkeypatch):
    monkeypatch.setattr(evaluate, "load_holdout", lambda run_rules=True: _holdout())
    monkeypatch.setattr(weekly.local_llm, "available", lambda url: [])
    monkeypatch.setattr(bayes, "TOKENIZER", bayes.LIVE_TOKENIZER)
    for i, e in enumerate(_examples(6)):
        (reg.inbox / e.label / f"{i}.txt").write_text(e.text)
    first = bayes.train(_examples(2), seed_key=b"a" * 16) | {"tokenizer": bayes.LIVE_TOKENIZER}
    path = reg.root / "first.json"
    path.write_text(json.dumps(first))
    live = reg.adopt("bayes", path, "test")

    report = weekly.run(reg)
    assert report["inbox"]["added"] == 72 and report["pool"]["total"] == 72
    assert list((reg.inbox / "scam").iterdir()) == []                # archived
    assert len(load_pool(reg.pool)) == 72
    section = report["bayes"]
    assert section["saved_as"] == "bayes-0002" and "gate_capped" in section
    assert reg.current("bayes") in (live, "bayes-0002")
    assert reg.versions("bayes") == ["bayes-0001", "bayes-0002"]      # the old one stays
    assert report["llm"]["not_run"].startswith("no local model server")
    assert (reg.root / "runs" / (report["run"] + ".md")).exists()

    again = weekly.run(reg)
    assert again["result"] == "nothing new to learn from"
    assert reg.versions("bayes") == ["bayes-0001", "bayes-0002"]


def test_weekly_run_never_promotes_a_worse_model(reg, monkeypatch):
    monkeypatch.setattr(evaluate, "load_holdout", lambda run_rules=True: _holdout())
    monkeypatch.setattr(weekly.local_llm, "available", lambda url: [])
    monkeypatch.setattr(bayes, "TOKENIZER", bayes.LIVE_TOKENIZER)
    good = bayes.train(_examples(), seed_key=b"a" * 16) | {"tokenizer": bayes.LIVE_TOKENIZER}
    path = reg.root / "good.json"
    path.write_text(json.dumps(good))
    reg.adopt("bayes", path, "good")
    # A week of wrong confirmations: every scam labelled ordinary and back.
    for i, e in enumerate(_examples(3)):
        (reg.inbox / ("legit" if e.label == "scam" else "scam") / f"{i}.txt").write_text(e.text)
    monkeypatch.setattr(evaluate, "decide", lambda new, old: (False, ["worse"]))
    report = weekly.run(reg)
    assert report["bayes"]["promote"] is False
    assert reg.current("bayes") == "bayes-0001"


def test_few_shot_examples_prefer_the_newest_and_are_balanced():
    pool = _examples(3)
    for e in pool[:2]:
        e.added = "2026-12-19"
    chosen = weekly.pick_examples(pool, "2026-12-19")
    assert [c["label"] for c in chosen].count("scam") == weekly.FEW_SHOT_PER_LABEL
    assert [c["label"] for c in chosen].count("legit") == weekly.FEW_SHOT_PER_LABEL
    assert pool[0].text in [c["text"] for c in chosen]


def test_the_learning_folder_is_not_in_the_repository():
    tracked = subprocess.run(["git", "ls-files"], capture_output=True, text=True,
                             cwd=registry.Path(__file__).resolve().parent.parent).stdout.split()
    assert not [p for p in tracked if p.startswith("catphish-data")
                or (p.startswith("learning/") and not p.endswith(".py"))
                or p.rsplit("/", 1)[-1] in ("pool.jsonl", "bayes-logistic.json", "card.json")]


def test_summary_reads_every_kind_of_section():
    text = weekly.summary({"run": "r", "result": "trained and judged", "inbox": {},
                           "llm": {"not_run": "no local model server answered"},
                           "bayes": {"candidate": {"held-out set": evaluate.Metrics(1, 1).as_dict()},
                                     "live": None, "reasons": ["x"], "promote": False,
                                     "full_weight": {"earned": False, "why_not": ["y" * 500]}}})
    assert "Not run: no local model server answered" in text
    assert "promoted: False" in text and "y" * 201 not in text


def _live_mode(reg):
    return json.loads(reg.live_path("llm").read_text())["mode"]


def test_rollback_undoes_an_upgrade_to_full_weight(reg):
    one = reg.save("llm", {"examples": [], "model": "m1"}, {})
    reg.promote(one, "first")
    reg.set_mode("llm", "full", "earned")
    assert _live_mode(reg) == "full" and reg.current_mode("llm") == "full"
    assert reg.rollback("llm") == one
    assert _live_mode(reg) == "capped" and reg.current_mode("llm") == "capped"
    # the version file itself never changed
    assert reg.load(one)[0].get("mode", "capped") == "capped"


def test_rollback_to_a_version_keeps_its_lower_mode(reg):
    one = reg.save("llm", {"examples": [], "model": "m1"}, {})
    two = reg.save("llm", {"examples": [], "model": "m2"}, {})
    three = reg.save("llm", {"examples": [], "model": "m3"}, {})
    reg.promote(one, "first")
    reg.promote(two, "better", mode="full")
    reg.promote(three, "better again", mode="full")
    assert reg.rollback("llm") == two and _live_mode(reg) == "full"
    assert reg.rollback("llm") == one and _live_mode(reg) == "capped"
    reg.promote(two, "again", mode="capped")
    assert reg.rollback("llm") == one and _live_mode(reg) == "capped"


def test_set_mode_is_llm_only_and_idempotent(reg):
    one = reg.save("llm", {"examples": []}, {})
    with pytest.raises(registry.RegistryError):
        reg.set_mode("llm", "full", "nothing live")
    reg.promote(one, "first")
    reg.set_mode("llm", "capped", "same")
    assert len(reg.history()) == 1
    with pytest.raises(registry.RegistryError):
        reg.set_mode("bayes", "full", "never")


def _llm_week(reg, monkeypatch, earned):
    monkeypatch.setattr(evaluate, "load_holdout", lambda run_rules=True: _holdout())
    monkeypatch.setattr(weekly.local_llm, "available", lambda url: ["tiny"])
    monkeypatch.setattr(weekly, "_llm_probs", lambda conf, texts: {k: 0.2 for k in texts})
    monkeypatch.setattr(evaluate, "decide", lambda new, old: (False, ["no better"]))
    monkeypatch.setattr(evaluate, "earns_full_weight",
                        lambda h, p, c: (earned, [] if earned else ["flags too much"]))
    return weekly.run(reg, force=True)


def test_full_weight_is_earned_and_taken_back(reg, monkeypatch):
    for i, e in enumerate(_examples(2)):
        (reg.inbox / e.label / f"{i}.txt").write_text(e.text)
    live = reg.save("llm", {"examples": [], "model": "tiny"}, {})
    reg.promote(live, "first")
    report = _llm_week(reg, monkeypatch, earned=True)
    assert report["llm"]["mode"] == "full" and _live_mode(reg) == "full"
    assert reg.current("llm") == live
    report = _llm_week(reg, monkeypatch, earned=False)
    assert report["llm"]["mode"] == "capped" and _live_mode(reg) == "capped"
    assert reg.history()[-1]["action"] == "mode"
    assert "no longer earns" in reg.history()[-1]["reason"]


def test_rollback_never_raises_the_mode(reg):
    one = reg.save("llm", {"examples": []}, {})
    two = reg.save("llm", {"examples": []}, {})
    reg.promote(one, "first", mode="full")
    reg.promote(two, "better", mode="full")
    reg.set_mode("llm", "capped", "no longer earns full weight")
    assert reg.rollback("llm") == two and _live_mode(reg) == "capped"
    assert reg.rollback("llm") == one and _live_mode(reg) == "capped"


def test_rollback_prints_the_mode(reg, capsys):
    one = reg.save("llm", {"examples": []}, {})
    two = reg.save("llm", {"examples": []}, {})
    reg.promote(one, "first")
    reg.promote(two, "better")
    assert weekly.main(["--root", str(reg.root), "rollback", "llm"]) == 0
    assert capsys.readouterr().out == f"live llm: {one}, mode capped\n"


def test_full_weight_is_rechecked_with_no_new_reports(reg, monkeypatch):
    live = reg.save("llm", {"examples": [], "model": "tiny"}, {})
    reg.promote(live, "first", mode="full")
    monkeypatch.setattr(evaluate, "load_holdout", lambda run_rules=True: _holdout())
    monkeypatch.setattr(weekly.local_llm, "available", lambda url: ["tiny"])
    monkeypatch.setattr(weekly, "_llm_probs", lambda conf, texts: {k: 0.9 for k in texts})
    report = weekly.run(reg)
    assert report["result"] == "nothing new to learn from"
    assert report["llm"]["mode"] == "capped" and _live_mode(reg) == "capped"
    assert "Live now" in weekly.summary(report) and "live mode: capped" in weekly.summary(report)


def test_full_weight_goes_when_it_cannot_be_rechecked(reg, monkeypatch):
    live = reg.save("llm", {"examples": []}, {})
    reg.promote(live, "first", mode="full")
    monkeypatch.setattr(evaluate, "load_holdout", lambda run_rules=True: _holdout())
    monkeypatch.setattr(weekly.local_llm, "available", lambda url: [])
    report = weekly.run(reg)
    assert report["llm"]["not_run"].startswith("no local model server")
    assert _live_mode(reg) == "capped" and "could not re-check" in reg.history()[-1]["reason"]

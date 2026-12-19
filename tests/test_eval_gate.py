"""tools/eval_gate.py: the held-out floor every change must clear.

The first test runs the real gate. The rest check that the gate can't be talked
round: a weaker result, a changed set, a moved threshold, a network call or a
branch that copies held-out samples all fail it.
"""
import copy
import json
import socket
import subprocess
from pathlib import Path

import pytest

from tools import eval_gate as gate


@pytest.fixture(scope="module")
def baseline():
    return json.loads(gate.BASELINE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def manifest():
    return gate.load_manifest()


def test_the_rules_clear_the_held_out_floor(capsys):
    assert gate.main([]) == 0, capsys.readouterr().out


def test_the_set_is_frozen_and_split_as_documented(manifest, baseline):
    rows, sha = manifest
    assert sha == baseline["manifest_sha256"]
    assert all(row["sha256"][0] in "01234" for row in rows)
    assert len({row["id"] for row in rows}) == len(rows)
    assert {row["label"] for row in rows} == {"scam", "legit"}


def test_no_held_out_sample_is_still_in_the_tuning_tests(manifest):
    from test_email_stories import ORDINARY, SCAMS
    emails = set(ORDINARY.values()) | {raw for _, raw in SCAMS.values()}
    tuning = "".join(p.read_text(encoding="utf-8") for p in Path(gate.ROOT, "tests").rglob("*")
                     if p.is_file() and p.suffix in (".py", ".txt") and "holdout" not in p.parts)
    for row in manifest[0]:
        assert row["text"] not in (emails if row["channel"] == "email" else tuning), row["id"]


def _now(baseline, **changes):
    now = copy.deepcopy(baseline)
    now.pop("manifest_sha256")
    now.update(changes)
    return now


def test_the_baseline_passes_itself(baseline):
    assert gate.judge(_now(baseline), baseline, baseline["manifest_sha256"]) == []


def test_one_missed_scam_fails(baseline):
    caught = baseline["scams_caught"][1:]
    now = _now(baseline, scams_caught=caught, scams_missed=baseline["scams_caught"][:1],
               recall=round(len(caught) / baseline["scams"], 4))
    problems = gate.judge(now, baseline, baseline["manifest_sha256"])
    assert any("recall dropped" in p for p in problems)
    assert any("now missed" in p for p in problems)


def test_swapping_which_scam_is_missed_still_fails():
    base = {"scams": 2, "legit": 1, "scams_caught": ["a"], "scams_missed": ["b"], "legit_flagged": [],
            "recall": 0.5, "thresholds": {}, "manifest_sha256": "x"}
    now = dict(base, scams_caught=["b"], scams_missed=["a"])
    assert any("now missed" in p for p in gate.judge(now, base, "x"))


def test_false_alarms_may_rise_by_the_tolerance_and_no_more(baseline):
    legit = [f"legit-{n}" for n in range(gate.FLAGGED_TOLERANCE + 1)]
    within = _now(baseline, legit_flagged=baseline["legit_flagged"] + legit[:-1])
    beyond = _now(baseline, legit_flagged=baseline["legit_flagged"] + legit)
    assert gate.judge(within, baseline, baseline["manifest_sha256"]) == []
    assert any("ordinary messages flagged" in p
               for p in gate.judge(beyond, baseline, baseline["manifest_sha256"]))


def test_a_changed_set_or_threshold_fails(baseline):
    assert gate.judge(_now(baseline), baseline, "another-set")
    moved = _now(baseline, thresholds={**baseline["thresholds"], "suspicious_at": 10})
    assert gate.judge(moved, baseline, baseline["manifest_sha256"])


def test_an_edited_sample_is_refused(tmp_path):
    rows = gate.MANIFEST.read_text(encoding="utf-8").splitlines()
    row = json.loads(rows[0])
    row["text"] += " edited"
    (tmp_path / "m.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="sha256"):
        gate.load_manifest(tmp_path / "m.jsonl")


def test_a_network_call_fails_the_gate_even_if_caught(monkeypatch, manifest, baseline):
    def sneaky(rows, repeat):
        try:
            socket.create_connection(("catphishai.com", 443))
        except gate.NetworkUsed:
            pass
        return {}
    monkeypatch.setattr(gate, "_measure", sneaky)
    monkeypatch.setattr(gate, "summarise", lambda results, thresholds: _now(baseline))
    now = gate.run(manifest[0])
    assert now["network_attempts"]
    assert any("network" in p for p in gate.judge(now, baseline, baseline["manifest_sha256"]))
    assert socket.create_connection is not None and "refuse" not in repr(socket.create_connection)


def _repo(tmp_path, monkeypatch):
    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q", "-b", "main")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    (tmp_path / "threadline").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "threadline" / "rules.py").write_text("RULES = []\n")
    (tmp_path / "tests" / "test_rules.py").write_text("def test_a():\n    assert True\n")
    git("add", ".")
    git("commit", "-qm", "base")
    git("checkout", "-qb", "change")
    monkeypatch.setattr(gate, "ROOT", tmp_path)
    return git


ROWS = [{"id": "sms-scam-1", "text": "Your locker 7731 is frozen, unlock it at walrus-locker.example/u today"}]


def test_a_plain_branch_passes_the_diff_check(tmp_path, monkeypatch):
    git = _repo(tmp_path, monkeypatch)
    (tmp_path / "threadline" / "rules.py").write_text("RULES = ['parcel fee']\n")
    git("commit", "-qam", "rule")
    assert gate.check_diff("main", ROWS) == []


@pytest.mark.parametrize("added", [
    "RULES = ['walrus-locker.example']\n",
    "RULES = ['is frozen, unlock it at', 'walrus-locker.example/u today']\n",
    "RULES = ['your locker 7731 is frozen unlock it']\n",
])
def test_copying_a_held_out_sample_into_the_code_fails(tmp_path, monkeypatch, added):
    git = _repo(tmp_path, monkeypatch)
    (tmp_path / "threadline" / "rules.py").write_text(added)
    git("commit", "-qam", "rule")
    assert any("copies held-out" in p for p in gate.check_diff("main", ROWS))


def test_touching_the_gate_or_dropping_tests_fails(tmp_path, monkeypatch):
    git = _repo(tmp_path, monkeypatch)
    (tmp_path / "tests" / "holdout").mkdir()
    (tmp_path / "tests" / "holdout" / "baseline.json").write_text("{}")
    (tmp_path / "tests" / "test_rules.py").write_text("")
    (tmp_path / "threadline" / "rules.py").write_text("import os\nHOLDOUT = os.environ.get('X')\n")
    git("add", ".")
    git("commit", "-qm", "sneaky")
    problems = gate.check_diff("main", ROWS)
    assert any("touches the gate" in p for p in problems)
    assert any("removes tests" in p for p in problems)
    assert any("mentions the gate" in p for p in problems)


def test_json_output_has_the_fields_the_skills_read(capsys):
    assert gate.main(["--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    for key in ("scam_recall", "legit_fpr", "p50_ms", "p95_ms", "baseline", "pass", "reasons"):
        assert key in out
    assert out["pass"] is True and out["reasons"] == []
    assert out["baseline"]["scam_recall"] == out["scam_recall"]

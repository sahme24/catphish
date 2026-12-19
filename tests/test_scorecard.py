"""tools/scorecard.py: per-channel precision, recall, F1 and false alarms.

The maths is checked on invented rows, so these tests never read the held-out
set. One test runs the real scorecard end to end and checks its shape only.
"""
import json

from tools import scorecard

MARKS = {"suspicious_at": 20, "malicious_at": 45}


def _rows():
    return [
        {"id": "a", "channel": "email", "label": "scam"},
        {"id": "b", "channel": "email", "label": "scam"},
        {"id": "c", "channel": "email", "label": "legit"},
        {"id": "d", "channel": "sms", "label": "scam"},
        {"id": "e", "channel": "sms", "label": "legit"},
        {"id": "f", "channel": "sms", "label": "legit"},
    ]


SCORES = {"a": 50, "b": 10, "c": 25, "d": 30, "e": 0, "f": 19}


def test_confusion_matrix_and_rates():
    block = scorecard.score_block(_rows(), SCORES, MARKS)
    assert block["confusion"] == {"tp": 2, "fn": 1, "fp": 1, "tn": 2}
    assert block["precision"] == round(2 / 3, 4)
    assert block["recall"] == round(2 / 3, 4)
    assert block["f1"] == round(2 / 3, 4)
    assert block["false_positive_rate"] == round(1 / 3, 4)
    assert block["scams_missed"] == ["b"] and block["legit_flagged"] == ["c"]
    assert block["verdicts"]["scam"] == {"clean": 1, "suspicious": 1, "malicious": 1}


def test_per_channel_split():
    numbers = {"scores": SCORES, "thresholds": MARKS, "ms_median": 1.0, "ms_p95": 2.0}
    card = scorecard.build(numbers, _rows(), "sha", "abc")
    assert card["channels"]["email"]["confusion"] == {"tp": 1, "fn": 1, "fp": 1, "tn": 0}
    assert card["channels"]["sms"]["confusion"] == {"tp": 1, "fn": 0, "fp": 0, "tn": 2}
    text = scorecard.markdown(card)
    assert "| Email |" in text and "| SMS |" in text and "Confusion matrix" in text


def test_empty_groups_report_none_not_a_crash():
    block = scorecard.score_block([{"id": "e", "channel": "sms", "label": "legit"}], {"e": 0}, MARKS)
    assert block["precision"] is None and block["recall"] is None and block["f1"] is None
    assert scorecard.wilson(0, 0) is None
    assert "n/a" in scorecard.markdown({"commit": None, "flagged_means": "x", "timing_ms": {},
                                        "overall": block, "channels": {}}, timing=False)


def test_wilson_interval_is_honest_about_small_sets():
    low, high = scorecard.wilson(17, 17)
    assert high == 1.0 and 0.8 < low < 0.83
    low, high = scorecard.wilson(0, 34)
    assert low == 0.0 and 0.09 < high < 0.11


def test_compare_shows_what_moved():
    numbers = {"scores": SCORES, "thresholds": MARKS, "ms_median": 1.0, "ms_p95": 2.0}
    now = scorecard.build(numbers, _rows(), "sha", "new")
    before = json.loads(json.dumps(now))
    before["commit"] = "old"
    before["overall"]["recall"] = 1.0
    text = scorecard.compare(now, before)
    assert "100.0% to 66.7%" in text and "same" in text
    before["manifest_sha256"] = "other"
    assert "not comparable" in scorecard.compare(now, before)


def test_real_scorecard_runs(capsys):
    assert scorecard.main(["--json"]) == 0
    card = json.loads(capsys.readouterr().out)
    assert set(card["channels"]) <= {"email", "sms"}
    for key in ("precision", "recall", "f1", "false_positive_rate", "confusion"):
        assert key in card["overall"]

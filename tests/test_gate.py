"""The release gate. It stops a change that makes results worse.

Every message here is invented, so the gate can live in a public repository.
It runs the rules only: no AI, no network. `results.json` holds each message's
last accepted score. After a change that is meant to move scores, run

    UPDATE_GATE=1 python -m pytest tests/test_gate.py

and read the difference before committing it. A scam that drops to "Nothing
found", or ordinary mail that gets flagged, can't be accepted that way: the
limits below have to be changed by hand, where a reviewer sees it.

The AI needs a paid practice test instead (tools/evals). `ai_review.json`
holds the fingerprint of the AI's instructions and the result of their last
practice test, so nobody can change the instructions and forget to test them.
"""
import hashlib
import json
import os
from pathlib import Path

from test_email_stories import ORDINARY, SCAMS

from threadline import ai, excerpt
from threadline.scanner import MALICIOUS_AT, SUSPICIOUS_AT, scan
from threadline.sms import scan_sms

GATE = Path(__file__).parent / "gate"
RESULTS = GATE / "results.json"
AI_REVIEW = GATE / "ai_review.json"

# How many may be wrong. Lower these when the rules get better, never raise
# them to make a change pass.
MOST_MISSED_SCAMS = 0
MOST_FLAGGED_ORDINARY = 0


def _texts(name):
    lines = (GATE / name).read_text(encoding="utf-8").splitlines()
    return [line for line in lines if line and not line.startswith("#")]


def _scores():
    scores = {"scam": {}, "ordinary": {}}
    for name, (_, raw) in SCAMS.items():
        scores["scam"]["email: " + name] = scan(raw, offline=True).score
    for name, raw in ORDINARY.items():
        scores["ordinary"]["email: " + name] = scan(raw, offline=True).score
    for kind in scores:
        for text in _texts(f"{kind}_texts.txt"):
            scores[kind]["text: " + text] = scan_sms(text, "", offline=True).score
    return scores


def _band(score):
    return (score >= SUSPICIOUS_AT) + (score >= MALICIOUS_AT)


def test_the_rules_got_no_worse():
    now = _scores()
    missed = [name for name, score in now["scam"].items() if score < SUSPICIOUS_AT]
    flagged = [name for name, score in now["ordinary"].items() if score >= SUSPICIOUS_AT]
    assert len(missed) <= MOST_MISSED_SCAMS, missed
    assert len(flagged) <= MOST_FLAGGED_ORDINARY, flagged

    if os.environ.get("UPDATE_GATE"):
        RESULTS.write_text(json.dumps(now, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    before = json.loads(RESULTS.read_text(encoding="utf-8"))
    weaker = {name: (before["scam"].get(name), score) for name, score in now["scam"].items()
              if _band(score) < _band(before["scam"].get(name, 0))}
    assert not weaker, f"these scams now get a weaker result (before, now): {weaker}"
    assert now == before, "scores moved: see the top of this file"


def _instructions():
    rules = [ai._SYSTEM, ai._SCHEMA, ai.MAX_REDUCTION, excerpt.OPENING, excerpt.PASSAGE,
             MALICIOUS_AT, SUSPICIOUS_AT]
    return hashlib.sha256(json.dumps(rules).encode()).hexdigest()[:16]


def _sms_instructions():
    """The same for texts, which get extra rules (ai._SMS_RULES)."""
    rules = [ai.system_prompt({"kind": "sms"}), ai._SCHEMA, ai.MAX_REDUCTION, excerpt.OPENING,
             excerpt.PASSAGE, MALICIOUS_AT, SUSPICIOUS_AT]
    return hashlib.sha256(json.dumps(rules).encode()).hexdigest()[:16]


def test_the_text_message_instructions_were_practice_tested():
    tested = json.loads(AI_REVIEW.read_text(encoding="utf-8"))
    assert tested.get("sms_instructions") == _sms_instructions(), (
        "The AI's instructions for texts changed. Run the practice test in tools/evals on the "
        f"texts, then put the new fingerprint ({_sms_instructions()}) and its result in "
        "tests/gate/ai_review.json as sms_instructions.")


def test_the_ai_instructions_were_practice_tested():
    tested = json.loads(AI_REVIEW.read_text(encoding="utf-8"))
    assert tested["instructions"] == _instructions(), (
        "The AI's instructions changed. Run the practice test in tools/evals, then put the new "
        f"fingerprint ({_instructions()}) and its result in tests/gate/ai_review.json.")


def test_nothing_that_counts_as_proof_was_renamed():
    """ai.HARD_EVIDENCE finds its checks by their titles. A reworded title
    would quietly let the AI talk a proven threat down."""
    source = "".join(path.read_text(encoding="utf-8")
                     for path in Path(ai.__file__).parent.glob("*.py") if path.name != "ai.py")
    for title in ai.HARD_EVIDENCE:
        assert f'"{title}"' in source, title

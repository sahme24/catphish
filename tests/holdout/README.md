# Held-out eval set

`manifest.jsonl` holds 51 invented messages (17 scams, 34 ordinary) that no tuning test sees. `tools/eval_gate.py` runs the built-in rules on them, offline, and fails a change that does worse than `baseline.json`.

## How it was split (2026-12-19)

Every labelled sample from these tuning sources was hashed with SHA-256 over its exact text:

- `tests/gate/scam_texts.txt` and `tests/gate/ordinary_texts.txt`
- the two text lists in `tests/test_stories.py`
- `SCAMS` and `ORDINARY` in `tests/test_email_stories.py` (the full email the test builds)

A sample whose hash starts with `0` to `4` (5 of 16, about 31%) was moved here and deleted from its source. One email stayed behind because another test names it (`"new bank, no pressure, known domain"`). Nothing new was written for this set, and no real mail is in it.

Left out on purpose: `samples/` (demo files the README and `test_engine.py` lean on), the ClickFix samples (they already have their own unseen half), and `tools/evals` (a paid AI test on a private set outside this repo; its tests use made-up fixtures).

Each row: `id`, `channel` (email or sms), `label` (scam or legit), `origin` (where it came from), `sha256` and `text`.

## Baseline and floor

Recorded on 2026-12-19 from main at 61a5db3: 17 of 17 scams caught (recall 100%), 0 of 34 ordinary messages flagged (false positive rate 0%), about 1 ms per message.

A message counts as flagged at a score of 20 or more (SUSPICIOUS or worse). The gate fails when:

- recall drops, or any scam caught at the baseline is missed;
- more than 1 extra ordinary message is flagged (`FLAGGED_TOLERANCE`);
- the set, the verdict thresholds or the sample counts change;
- the code tries to use the network while scanning.

Time is reported, never judged, because machines differ. Compare speed on one machine: run `python tools/eval_gate.py --repeat 5` on main and on the branch.

The baseline is 100% because these samples passed the tuning tests until today. The set measures whether later tuning keeps working on messages it never saw, not how good the rules were before.

## Rules

- **Frozen.** Changing a sample, adding one or writing a new baseline is the owner's call. `python tools/eval_gate.py --check-diff origin/main` fails any branch that touches this folder, the gate, `tests/test_gate.py`, its text lists, `tests/conftest.py` or `.github/`.
- **Don't tune on it.** Agents improving the rules must not read this folder. The diff check also fails a branch that copies a held-out link, phone number or 6-word run into code or tests, that drops tests or asserts, or whose product code mentions the gate.
- **Replacing it.** When the set has been looked at too often to be a surprise, split new samples the same way and record a new baseline in one owner-reviewed pull request.

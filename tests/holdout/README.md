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

Recorded on 2026-12-19 from main at 17fedf7: 17 of 17 scams caught (recall 100%), 0 of 34 ordinary messages flagged (false positive rate 0%), about 0.7 ms median and 1.7 ms p95 per message on the dev machine, about 200 ms to load the rules.

A message counts as flagged at a score of 20 or more (SUSPICIOUS or worse). The gate fails when:

- recall drops, any scam caught at the baseline is missed, or any scam gets a weaker verdict (MALICIOUS to SUSPICIOUS);
- more than 1 extra ordinary message is flagged (`FLAGGED_TOLERANCE`);
- the set, the verdict thresholds or the sample counts change;
- the code tries to use the network while scanning, or the scan process exits early or reports oddly.

Time is reported, never judged, because machines differ. Each message is scanned once per fresh process, so a cache can't fake a speed win. Compare speed on one machine: `--repeat 5` on main and on the branch.

The baseline is 100% because these samples passed the tuning tests until today. The set measures whether later tuning keeps working on messages it never saw, not how good the rules were before.

## Commands

```bash
python3 tools/eval_gate.py                 # exit 0 pass, 1 fail
python3 tools/eval_gate.py --json          # scam_recall, legit_fpr, p50_ms, p95_ms, baseline, pass, reasons
python3 tools/eval_gate.py --repeat 5      # steadier timing

# Judging another branch: run main's copy of the gate on the branch's code. The diff
# check needs a Python with just the packages the tests run with, so it sees what they load.
python3.12 -m venv GATE && GATE/bin/pip install -r requirements.txt -r requirements-dev.txt
python -I MAIN/tools/eval_gate.py --code BRANCH
GATE/bin/python -I MAIN/tools/eval_gate.py --code BRANCH --check-diff origin/main
```

The rules run in a separate `python -I` process and only their scores come back, so the branch can't patch the code that judges it. Run from a trusted checkout of main so the branch can't swap the gate either. Rules written to lie about their own scores can't be stopped by any script: the diff check makes that costly, and a reviewer reads every diff. In CI the gate runs before the tests, so nothing a test writes can change it.

## Rules

- **Frozen.** Changing a sample, adding one or writing a new baseline is the owner's call.
- **`--check-diff` needs the owner for** a branch that touches this folder, `tools/`, `.github/`, `tests/test_gate.py`, the gate text lists, any `conftest.py`, the repo's or `tests/`'s own `__init__.py`, pytest or packaging config, or `.pth`, `sitecustomize` and package info files (renames count by their old name too); changes what the tests install or what the server runs (`requirements*`, `deploy/`, a `Dockerfile`, `.dockerignore`); adds a file that could load in place of a library or of one of our own files, that a library tries to import, or that our own code imports but only `tests/` has (`tests/` never reaches the server); adds a new module or package at the top of the repo, where it could take the name of one of Python's own (those differ from one Python version to the next); adds a symlink or binary file; edits or removes an existing test line, or adds a skip; rewrites `tests/gate/results.json` to accept a weaker result; adds product code that looks at how it is run or reaches into the process (`sys.argv`, `__main__`, `sys.modules`, `gc`, stack frames, sockets, `os.environ`, `print`, `hashlib`, `exec`, the gate's names, hex strings of 12 or more); or copies a held-out link, number or 6-word run anywhere. Some honest changes trip these too. They then wait for the owner, which is the point.
- **Don't tune on it.** Agents improving the rules must not read this folder. The checks above make copying it costly, not impossible. A determined cheat can still special-case the set in ways no script spots, so a reviewer reads every diff too.
- **Replacing it.** When the set has been looked at too often to be a surprise, split new samples the same way and record a new baseline in one owner-reviewed pull request.

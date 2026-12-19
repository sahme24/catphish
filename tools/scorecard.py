"""The scorecard: how well the built-in rules do on the held-out set, per channel.

    python tools/scorecard.py                  # markdown on stdout
    python tools/scorecard.py --json           # the same numbers as JSON
    python tools/scorecard.py --write          # refresh docs/scorecard.md and docs/scorecard.json
    python tools/scorecard.py --summary FILE   # append the markdown to FILE (CI step summary)

It reads the numbers the eval gate measures (tools/eval_gate.py, same frozen set,
same offline worker, same thresholds) and only reports them: it never judges a
change, never changes the set and never touches the baseline. The gate decides
pass or fail; this file says what the numbers are.

A message counts as flagged at SUSPICIOUS or worse, as in the gate. Scams are
the positive class: precision is the share of flagged messages that were scams,
recall the share of scams flagged, and the false positive rate the share of
ordinary messages flagged. With a set this small every rate also gets a 95%
Wilson interval, so 17 out of 17 reads as "at least about 82%", not "perfect".
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import math
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"

# Load the gate by path: `python -I` leaves this folder off sys.path.
_spec = importlib.util.spec_from_file_location("eval_gate", Path(__file__).with_name("eval_gate.py"))
eval_gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(eval_gate)

CHANNELS = ("email", "sms")
BANDS = ("clean", "suspicious", "malicious")


def wilson(hits: int, total: int, z: float = 1.96) -> list[float] | None:
    """95% Wilson score interval for hits/total, or None with no data."""
    if not total:
        return None
    p = hits / total
    centre = (p + z * z / (2 * total)) / (1 + z * z / total)
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / (1 + z * z / total)
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


def _ratio(hits: int, total: int) -> float | None:
    return round(hits / total, 4) if total else None


def score_block(rows: list[dict], scores: dict, thresholds: dict) -> dict:
    """Confusion matrix and rates for one group of rows."""
    tp = fn = fp = tn = 0
    bands = {label: dict.fromkeys(BANDS, 0) for label in ("scam", "legit")}
    missed, flagged_legit = [], []
    for row in rows:
        score = scores[row["id"]]
        band = BANDS[eval_gate._band(score, thresholds)]
        bands[row["label"]][band] += 1
        flagged = band != "clean"
        if row["label"] == "scam":
            tp, fn = tp + flagged, fn + (not flagged)
            if not flagged:
                missed.append(row["id"])
        else:
            fp, tn = fp + flagged, tn + (not flagged)
            if flagged:
                flagged_legit.append(row["id"])
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = (round(2 * precision * recall / (precision + recall), 4)
          if precision is not None and recall is not None and precision + recall else None)
    return {
        "scams": tp + fn, "legit": fp + tn,
        "confusion": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
        "precision": precision, "precision_ci95": wilson(tp, tp + fp),
        "recall": recall, "recall_ci95": wilson(tp, tp + fn),
        "f1": f1,
        "false_positive_rate": _ratio(fp, fp + tn), "false_positive_rate_ci95": wilson(fp, fp + tn),
        "verdicts": bands,
        "scams_missed": sorted(missed), "legit_flagged": sorted(flagged_legit),
    }


def build(numbers: dict, rows: list[dict], manifest_sha: str, commit: str | None) -> dict:
    scores, thresholds = numbers["scores"], numbers["thresholds"]
    card = {
        "commit": commit,
        "manifest_sha256": manifest_sha,
        "thresholds": thresholds,
        "flagged_means": f"score >= {thresholds['suspicious_at']} (SUSPICIOUS or worse)",
        "overall": score_block(rows, scores, thresholds),
        "channels": {},
        "timing_ms": {"p50": numbers["ms_median"], "p95": numbers["ms_p95"],
                      "load_rules": numbers.get("import_ms")},
    }
    for channel in CHANNELS:
        part = [r for r in rows if r["channel"] == channel]
        if part:
            card["channels"][channel] = score_block(part, scores, thresholds)
    return card


def _name(channel: str) -> str:
    return "SMS" if channel == "sms" else channel.capitalize()


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.1%}"


def _ci(interval: list[float] | None) -> str:
    return "" if not interval else f" ({interval[0]:.0%} to {interval[1]:.0%})"


def markdown(card: dict, timing: bool = True) -> str:
    groups = [("All", card["overall"])] + [(_name(name), block) for name, block in card["channels"].items()]
    out = [
        "## CatPhish scorecard (held-out set, built-in rules, offline)",
        "",
        f"Measured on commit `{(card['commit'] or 'unknown')[:12]}`. A message counts as flagged at "
        f"{card['flagged_means']}. Scams are the positive class. "
        "Brackets give the 95% Wilson interval: the set is small, so read the lower end.",
        "",
        "| Channel | Scams | Ordinary | Precision | Recall | F1 | False positive rate |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for name, b in groups:
        out.append(f"| {name} | {b['scams']} | {b['legit']} | {_pct(b['precision'])}{_ci(b['precision_ci95'])} "
                   f"| {_pct(b['recall'])}{_ci(b['recall_ci95'])} | {_pct(b['f1'])} "
                   f"| {_pct(b['false_positive_rate'])}{_ci(b['false_positive_rate_ci95'])} |")
    out += ["", "### Confusion matrix", "",
            "| Channel | Scam flagged (TP) | Scam missed (FN) | Ordinary flagged (FP) | Ordinary clear (TN) |",
            "|---|---:|---:|---:|---:|"]
    for name, b in groups:
        c = b["confusion"]
        out.append(f"| {name} | {c['tp']} | {c['fn']} | {c['fp']} | {c['tn']} |")
    out += ["", "### Verdicts given", "",
            "| Channel | Scams: clean / suspicious / malicious | Ordinary: clean / suspicious / malicious |",
            "|---|---|---|"]
    for name, b in groups:
        s, legit = b["verdicts"]["scam"], b["verdicts"]["legit"]
        out.append(f"| {name} | {' / '.join(str(s[k]) for k in BANDS)} "
                   f"| {' / '.join(str(legit[k]) for k in BANDS)} |")
    overall = card["overall"]
    if overall["scams_missed"] or overall["legit_flagged"]:
        out += ["", f"Scams missed: {', '.join(overall['scams_missed']) or 'none'}. "
                    f"Ordinary messages flagged: {', '.join(overall['legit_flagged']) or 'none'}."]
    t = card["timing_ms"]
    if timing:
        out += ["", f"Time per message: {t['p50']:.2f} ms median, {t['p95']:.2f} ms p95 "
                    f"(this machine only; compare runs on one machine)."]
    out.append("")
    return "\n".join(out)


def compare(card: dict, before: dict) -> str:
    """A markdown table of what moved since an earlier scorecard (e.g. main's
    committed docs/scorecard.json)."""
    keys = ("precision", "recall", "f1", "false_positive_rate")
    out = [f"### Change since `{(before.get('commit') or 'unknown')[:12]}`", "",
           "| Channel | Precision | Recall | F1 | False positive rate |", "|---|---:|---:|---:|---:|"]
    pairs = [("All", card["overall"], before.get("overall"))]
    pairs += [(_name(name), block, before.get("channels", {}).get(name)) for name, block in card["channels"].items()]
    for name, now, was in pairs:
        if not was:
            continue
        cells = []
        for key in keys:
            a, b = was.get(key), now.get(key)
            if a is None or b is None or a == b:
                cells.append("same" if a == b else "n/a")
            else:
                cells.append(f"{a:.1%} to {b:.1%}")
        out.append(f"| {name} | " + " | ".join(cells) + " |")
    if before.get("manifest_sha256") != card["manifest_sha256"]:
        out += ["", "The held-out set differs from the earlier scorecard, so these are not comparable."]
    return "\n".join(out + [""])


def _commit() -> str | None:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
                              text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--code", type=Path, default=ROOT,
                        help="checkout whose rules are measured (default: this one)")
    parser.add_argument("--repeat", type=int, default=1, help="scan the set N times for steadier timing")
    parser.add_argument("--json", action="store_true", help="print JSON instead of markdown")
    parser.add_argument("--write", action="store_true", help="write docs/scorecard.md and docs/scorecard.json")
    parser.add_argument("--summary", type=Path, help="append the markdown to this file")
    parser.add_argument("--compare", type=Path, help="an earlier scorecard JSON to show changes against")
    args = parser.parse_args(argv)

    rows, manifest_sha = eval_gate.load_manifest()
    try:
        numbers = eval_gate.run(rows, args.repeat, args.code.resolve())
    except (eval_gate.GateError, subprocess.TimeoutExpired) as error:
        sys.stderr.write(f"scorecard: the scan did not finish: {error}\n")
        return 1
    card = build(numbers, rows, manifest_sha, _commit())
    text = markdown(card)
    if args.compare and args.compare.exists():
        try:
            before = json.loads(args.compare.read_text(encoding="utf-8"))
        except ValueError:
            before = None  # no earlier scorecard (e.g. main had none yet)
        if before:
            text += "\n" + compare(card, before)
    if args.write:
        (DOCS / "scorecard.md").write_text(markdown(card, timing=False), encoding="utf-8")
        stable = {k: v for k, v in card.items() if k != "timing_ms"}  # timing differs per machine
        (DOCS / "scorecard.json").write_text(json.dumps(stable, indent=1) + "\n", encoding="utf-8")
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as handle:
            handle.write(text + "\n")
    sys.stdout.write((json.dumps(card, indent=1) if args.json else text) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

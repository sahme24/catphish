"""Turns saved answers into a report a person can act on.

Missed scams and false alarms are never added together: they hurt different
people in different ways, and one number would hide a trade between them.
"""

from __future__ import annotations

from collections import defaultdict

from .stats import paired_difference, percentile, wilson

LIMIT = ("Known limit: no link was opened, no page screenshot was taken and no online "
         "lookup ran. This tests the built-in rules and the AI only, so the live site, "
         "which has that evidence too, can do better or worse than these numbers.")

CLEAN, SUSPICIOUS, MALICIOUS = "LIKELY CLEAN", "SUSPICIOUS", "MALICIOUS"

# How much harm each wrong answer does, per kind of message. Points for
# scams and for real messages are reported apart and never added up.
SEVERITY = {"phish": {CLEAN: 10, SUSPICIOUS: 2, MALICIOUS: 0},
            "legit": {CLEAN: 0, SUSPICIOUS: 2, MALICIOUS: 5}}

# compare: the biggest rise, in either kind of mistake, that a test must be
# able to rule out before it can say "no worse". Fixed here on purpose, so
# it isn't moved to make a result pass.
MARGIN = 0.05

_NAMES = {"phish": "Missed scams", "legit": "False alarms"}


def wrong(label: str, verdict: str) -> bool:
    """A scam shown as clean, or a real message shown as anything else."""
    return (verdict == CLEAN) == (label == "phish")


def _by_message(rows: list[dict]) -> dict[str, list[dict]]:
    out = defaultdict(list)
    for row in rows:
        out[row["key"]].append(row)
    return out


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def _rate(wrongs: float, total: int) -> str:
    if total == 0:
        return "none in this set"
    low, high = wilson(wrongs, total)
    count = f"{wrongs:.0f}" if float(wrongs).is_integer() else f"{wrongs:.1f}"
    return f"{count}/{total} = {_pct(wrongs / total)} (95%: {_pct(low)} to {_pct(high)})"


def rate(rows: list[dict], label: str, field: str = "verdict") -> tuple[float, int]:
    """(mistakes, messages). A message that was wrong in 1 of 2 runs is half
    a mistake, so extra runs never pass for extra messages."""
    messages = _by_message([r for r in rows if r["label"] == label]).values()
    return (sum(sum(wrong(label, r[field]) for r in runs) / len(runs) for runs in messages),
            len(messages))


def _severity(rows: list[dict], label: str, field: str) -> str:
    chosen = [r for r in rows if r["label"] == label]
    if not chosen:
        return "n/a"
    points = sum(SEVERITY[label][r[field]] for r in chosen)
    return f"{100 * points / len(chosen):.0f}"


def _share(rows: list[dict], label: str, verdict: str, field: str = "verdict") -> str:
    chosen = [r for r in rows if r["label"] == label]
    return _pct(sum(r[field] == verdict for r in chosen) / len(chosen)) if chosen else "n/a"


def _accuracy(rows: list[dict], detail: bool) -> list[str]:
    lines = []
    for label, name in _NAMES.items():
        lines.append(name + (" (scams shown as clean)" if label == "phish"
                             else " (real messages flagged)"))
        lines.append("  with the AI:  " + _rate(*rate(rows, label)))
        lines.append("  rules only:   " + _rate(*rate(rows, label, "rules_verdict")))
        if label == "phish":
            lines.append("  caught, but only as suspicious: " + _share(rows, label, SUSPICIOUS))
        else:
            lines.append("  worst kind, shown as malicious: " + _share(rows, label, MALICIOUS))
        lines.append(f"  harm points per 100 messages: {_severity(rows, label, 'verdict')} "
                     f"with the AI, {_severity(rows, label, 'rules_verdict')} rules only")
    missed, scams = rate(rows, "phish")
    alarms, _legit = rate(rows, "legit")
    caught = scams - missed
    lines.append("Recall (scams that were flagged): " +
                 (_pct(caught / scams) if scams else "n/a"))
    lines.append("Precision (flagged messages that were scams): " +
                 (_pct(caught / (caught + alarms)) if caught + alarms else "n/a") +
                 ", which depends on this set's mix of scams and real messages")
    if detail:
        for field in ("channel", "difficulty", "source"):
            lines.append(f"By {field}:")
            for value in sorted({r[field] for r in rows}):
                part = [r for r in rows if r[field] == value]
                for label, name in _NAMES.items():
                    if any(r["label"] == label for r in part):
                        lines.append(f"  {value}: {name.lower()} {_rate(*rate(part, label))}")
    return lines


def _ai_effect(rows: list[dict]) -> list[str]:
    better = worse = 0
    for r in rows:
        change = SEVERITY[r["label"]][r["verdict"]] - SEVERITY[r["label"]][r["rules_verdict"]]
        better += change < 0
        worse += change > 0
    return [f"The AI changed the rules' verdict for the better in {better} and for the worse "
            f"in {worse} of {len(rows)} answers."]


def disagreement(rows: list[dict]) -> tuple[int, int]:
    """(messages whose verdict differs between runs, messages run twice or more)."""
    repeated = [runs for runs in _by_message(rows).values() if len(runs) > 1]
    return sum(len({r["verdict"] for r in runs}) > 1 for runs in repeated), len(repeated)


def _costs(rows: list[dict]) -> list[str]:
    known = [r["usd"] for r in rows if r["usd"] is not None]
    seconds = [r["seconds"] for r in rows if r["seconds"] is not None]
    differ, repeated = disagreement(rows)
    ends = {name: sum(r["outcome"] == name for r in rows)
            for name in ("refusal", "cut_off", "malformed", "timeout")}
    lines = ["Repeated runs: " + (f"{differ}/{repeated} messages got a different verdict in "
                                  f"another run ({_pct(differ / repeated)})" if repeated
                                  else "each message ran once, so this isn't known")]
    lines.append(f"No usable answer (the rules' verdict stood): {ends['refusal']} refused, "
                 f"{ends['cut_off']} cut off, {ends['malformed']} malformed, "
                 f"{ends['timeout']} timed out, of {len(rows)}")
    cost = "not known" if not known else f"${sum(known) / len(known):.5f} on average"
    if len(known) < len(rows):
        cost += f" ({len(rows) - len(known)} call(s) with unknown cost left out)"
    lines.append("Cost per message: " + cost)
    if seconds:
        lines.append(f"Seconds per AI call: median {percentile(seconds, 0.5):.1f}, "
                     f"95th percentile {percentile(seconds, 0.95):.1f}")
    return lines


def run_report(data: dict, rows: list[dict], expected: int, notes: list[str],
               spent: float) -> str:
    """The report for one model. For the hidden split, totals only."""
    config = data["config"]
    hidden = config["split"] == "hidden"
    lines = [f"CatPhish AI verdict test: {config['model']} at {config['effort']} effort, "
             f"{config['split']} split", LIMIT, *notes]
    if not config["model"].count("/"):
        lines.append("Obvious cases ran at low effort, as on the live site.")
    if len(rows) < expected:
        lines.append(f"INCOMPLETE: {len(rows)} of {expected} answers. Don't judge the model "
                     "on this.")
    for synthetic, title in ((False, "REAL MESSAGES"),
                             (True, "SYNTHETIC MESSAGES (kept apart, never in the totals above)")):
        part = [r for r in rows if r["synthetic"] is synthetic]
        lines += ["", title]
        if not part:
            lines.append("None in this run.")
            continue
        lines += _accuracy(part, detail=not hidden)
        lines += _ai_effect(part)
    if rows:
        lines += ["", "RUNNING IT (all messages)", *_costs(rows)]
    if data["failed_calls"]:
        lines.append(f"Failed calls, not scored: {data['failed_calls']}")
    lines.append(f"Counted against the budget so far: ${spent:.4f} (unknown costs at their "
                 "worst case)")
    if not hidden:
        for label, name in _NAMES.items():
            keys = sorted({r["key"] for r in rows
                           if r["label"] == label and wrong(label, r["verdict"])})
            if keys:
                lines += ["", f"{name}, by id: " + ", ".join(keys)]
    return "\n".join(lines)


# ----------------------------------------------------------------- compare

def _usually_wrong(runs: list[dict]) -> bool:
    """Wrong in at least half of its runs. A tie counts as wrong."""
    return 2 * sum(wrong(r["label"], r["verdict"]) for r in runs) >= len(runs)


def paired(old: list[dict], new: list[dict], label: str) -> dict:
    """The two models on exactly the same messages of one kind."""
    a = _by_message([r for r in old if r["label"] == label])
    b = _by_message([r for r in new if r["label"] == label])
    shared = a.keys() & b.keys()
    only_old = only_new = both = 0
    for key in shared:
        was, now = _usually_wrong(a[key]), _usually_wrong(b[key])
        only_old += was and not now
        only_new += now and not was
        both += was and now
    total = len(shared)
    result = {"total": total, "old": both + only_old, "new": both + only_new,
              "only_old": only_old, "only_new": only_new,
              "interval": paired_difference(only_old, only_new, total)}
    if total == 0:
        result["status"] = "unknown"
    elif result["interval"][0] > 0:
        result["status"] = "worse"
    elif result["interval"][1] > MARGIN or (label == "legit" and only_new > only_old):
        result["status"] = "unknown"
    else:
        result["status"] = "ok"
    return result


_STATUS = {"ok": "no worse", "worse": "WORSE",
           "unknown": "can't tell, the sample is too small"}


def _paired_line(name: str, p: dict) -> str:
    if p["total"] == 0:
        return f"{name}: no shared messages of this kind, so nothing can be said"
    low, high = p["interval"]
    return (f"{name}: {p['old']} -> {p['new']} of {p['total']} shared messages "
            f"(only the current model wrong: {p['only_old']}, only the new one: "
            f"{p['only_new']}). Change {(p['new'] - p['old']) / p['total'] * 100:+.1f} points, "
            f"95%: {low * 100:+.1f} to {high * 100:+.1f}. {_STATUS[p['status']].capitalize()}.")


def compare_report(old: dict, new: dict, notes: list[str]) -> tuple[str, str]:
    """(text, decision). Decision is "ship", "don't ship" or "can't tell"."""
    a, b = old["config"], new["config"]
    hidden = a["split"] == "hidden"
    shared = {r["key"] for r in old["rows"]} & {r["key"] for r in new["rows"]}
    rows_a = [r for r in old["rows"] if r["key"] in shared]
    rows_b = [r for r in new["rows"] if r["key"] in shared]
    left_out = len({r["key"] for r in old["rows"] + new["rows"]}) - len(shared)
    lines = [f"Current: {a['model']} at {a['effort']} effort",
             f"New:     {b['model']} at {b['effort']} effort",
             f"{a['split']} split, {len(shared)} shared messages"
             + (f", {left_out} left out because only one model ran them" if left_out else ""),
             LIMIT, *notes]
    if a["prompt_sha"] != b["prompt_sha"] and a["model"] == b["model"]:
        lines.append("The prompt or scoring rules differ between the two.")
    cases = {(r["key"], r["case_sha"]) for r in rows_a}
    changed = len({r["key"] for r in rows_b if (r["key"], r["case_sha"]) not in cases})
    if changed:
        lines.append(f"The built-in rules gave {changed} of these messages different evidence "
                     "in the two tests, so this compares the rules and the AI together.")

    real_a = [r for r in rows_a if not r["synthetic"]]
    real_b = [r for r in rows_b if not r["synthetic"]]
    lines += ["", "REAL MESSAGES (these decide)"]
    checks = []
    for label, name in _NAMES.items():
        checks.append(paired(real_a, real_b, label))
        lines.append(_paired_line(name, checks[-1]))
    worse_channel = False
    if not hidden:
        for channel in sorted({r["channel"] for r in real_a}):
            for label, name in _NAMES.items():
                part = paired([r for r in real_a if r["channel"] == channel],
                              [r for r in real_b if r["channel"] == channel], label)
                worse_channel |= part["status"] == "worse"
                lines.append("  " + _paired_line(f"{channel}, {name.lower()}", part))
    fake_a = [r for r in rows_a if r["synthetic"]]
    fake_b = [r for r in rows_b if r["synthetic"]]
    if fake_a:
        lines += ["", "SYNTHETIC MESSAGES (for interest, never part of the decision)"]
        lines += [_paired_line(name, paired(fake_a, fake_b, label))
                  for label, name in _NAMES.items()]
    if shared:
        lines += ["", "Current model:", *("  " + x for x in _costs(rows_a)),
                  "New model:", *("  " + x for x in _costs(rows_b))]

    if worse_channel or any(c["status"] == "worse" for c in checks):
        decision = "don't ship"
        reason = "the new one makes more mistakes, by more than chance explains."
    elif any(c["status"] == "unknown" for c in checks):
        decision = "can't tell"
        reason = (f"the sample is too small to rule out a rise of {MARGIN * 100:.0f} points or "
                  "more, or false alarms went up. That is not a pass: keep the current one, "
                  "or test more messages.")
    else:
        decision = "ship"
        reason = ("missed scams stay within the interval and false alarms didn't rise. "
                  + ("This was the hidden split, so the release rule is met." if hidden
                     else "Confirm it once on the hidden split before release."))
    lines += ["", f"DECISION: {decision}: {reason}"]
    return "\n".join(lines), decision

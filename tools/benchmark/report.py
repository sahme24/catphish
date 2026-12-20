"""Turn benchmark results into the numbers in docs/benchmark.md.

    python -m tools.benchmark report [--data .benchmark-data] [--json report.json]

Reads DATA/results/offline.jsonl (and online.jsonl if there is one) and prints
Markdown tables. Every rate comes with its count and a 95% Wilson interval.

"Flagged" means a result of "Be careful" or "Likely scam" (score at or above
the warning line). A scam that is flagged is caught; an ordinary message that
is flagged is a false alarm.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tools.evals.stats import wilson  # noqa: E402


def load(path: Path) -> tuple[dict, list[dict]]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return json.loads(lines[0]), [json.loads(line) for line in lines[1:] if line.strip()]


def rate(hits: int, total: int) -> dict:
    low, high = wilson(hits, total) or (0.0, 0.0)
    return {"hits": hits, "total": total, "rate": hits / total if total else 0.0, "low": low, "high": high}


def fmt(r: dict) -> str:
    if not r["total"]:
        return "n/a"
    return f"{r['rate']:.1%} ({r['hits']:,} of {r['total']:,}; 95%: {r['low']:.1%} to {r['high']:.1%})"


def headline(rows: list[dict], config: str, warn: int, likely: int) -> dict:
    bad = [r for r in rows if r["label"] in ("scam", "spam")]
    good = [r for r in rows if r["label"] == "ordinary"]
    return {
        "caught": rate(sum(r["scores"][config] >= warn for r in bad), len(bad)),
        "likely_scam": rate(sum(r["scores"][config] >= likely for r in bad), len(bad)),
        "false_alarms": rate(sum(r["scores"][config] >= warn for r in good), len(good)),
        "false_likely_scam": rate(sum(r["scores"][config] >= likely for r in good), len(good)),
    }


# Parts that only work when something is there: the check names the scan
# records for them. A part that ran on no message is "did not run", not 0.
RAN_AS = {"SpamAssassin": ("spamassassin",), "Bayes": ("bayes",), "fuzzy signatures": ("signatures",),
          "scam lists": ("cert_polska", "phishdestroy", "phishing_database"), "pictures (OCR)": ("images",)}


def ablation(rows: list[dict], warn: int, likely: int, base: str = "full") -> list[dict]:
    bad = [r for r in rows if r["label"] in ("scam", "spam")]
    good = [r for r in rows if r["label"] == "ordinary"]
    if not rows:
        return []
    parts = [k for k in rows[0]["scores"] if k != "full"]
    table = []
    for part in parts:
        if part == base:
            continue
        unique = sum(r["scores"][base] >= warn > r["scores"][part] for r in bad)
        lost_likely = sum(r["scores"][base] >= likely > r["scores"][part] for r in bad)
        gained = sum(r["scores"][part] >= warn > r["scores"][base] for r in bad)
        added = sum(r["scores"][base] >= warn > r["scores"][part] for r in good)
        needs = RAN_AS.get(part)
        ran_on = (sum(any(n in r.get("ran", ()) for n in needs) for r in rows) if needs else None)
        table.append({
            "part": part, "ran_on": ran_on, "did_not_run": ran_on == 0,
            "caught_without": rate(sum(r["scores"][part] >= warn for r in bad), len(bad)),
            "false_alarms_without": rate(sum(r["scores"][part] >= warn for r in good), len(good)),
            "unique_catches": unique, "lifts_to_likely_scam": lost_likely,
            "catches_only_when_off": gained, "false_alarms_added": added,
            "fires_on_bad": sum(r["scores"][base] != r["scores"][part] for r in bad),
            "fires_on_good": sum(r["scores"][base] != r["scores"][part] for r in good),
        })
    return table


def _marks(data: Path) -> dict:
    """Per prepared message id: (in a tuning pool, in a fingerprint source,
    the hash of its words), from prepare."""
    marks = {}
    prepared = data / "prepared" / "messages.jsonl"
    if prepared.exists():
        with prepared.open(encoding="utf-8") as fh:
            for line in fh:
                r = json.loads(line)
                marks[r["id"]] = (bool(r.get("tuned_on")), bool(r.get("built_from")), r.get("words_sha256", ""))
    return marks


def _mailbox(path: Path, scams: Path | None, warn: int, likely: int) -> dict:
    """The owner's inbox, assumed ordinary. Only totals: no message is named.

    `scams` lists, one number per line, the flagged messages that a hand check
    found to be real scams; they are taken out of the ordinary count."""
    meta, rows = load(path)
    # Parts were only switched off on flagged mail; elsewhere they can't change it.
    names = {k for r in rows for k in r["scores"]}
    for r in rows:
        for name in names:
            r["scores"].setdefault(name, r["scores"]["full"])
    real = set()
    if scams and scams.exists():
        real = {int(x) for x in scams.read_text().split() if x.strip().isdigit()}
    flagged = [r for r in rows if r["scores"]["full"] >= warn]
    ordinary = [r for r in rows if r["number"] not in real]
    checked = meta.get("checked", {})
    out = {"counts": meta.get("counts", {}), "years": meta.get("years"), "checked": checked,
           "as_labelled": headline(rows, "full", warn, likely),
           "hand_checked": bool(scams and scams.exists()),
           "flagged": len(flagged), "flagged_real_scams": sum(r["number"] in real for r in flagged),
           "corrected": headline(ordinary, "full", warn, likely),
           "not_trained_on": headline([r for r in ordinary if not r.get("trained_on")], "full", warn, likely)
           if checked.get("trained_on_lists") and checked.get("private_tuning_sets") else None,
           "by_year": {y: headline([r for r in ordinary if r["part"] == y], "full", warn, likely)
                       for y in sorted({r["part"] for r in rows})},
           "ablation": ablation(ordinary, warn, likely)}
    return out


def _checked(data: Path) -> dict:
    """Which leakage checks prepare was able to make. A subset can only be
    called "never used in tuning" when the tuning lists were given."""
    path = data / "prepared" / "summary.json"
    summary = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    return {"repository_tests": bool(summary),
            "private_tuning_sets": bool(summary.get("known_files")),
            "tuning_pools": bool(summary.get("tuned_on_files")),
            "fingerprint_sources": bool(summary.get("built_from_files"))}


def summarise(data: Path, mailbox_scams: Path | None = None) -> dict:
    meta, rows = load(data / "results" / "offline.jsonl")
    marks = _marks(data)
    checked = _checked(data)
    # Marks only apply when every result is the same message prepare marked:
    # same id and same words. Otherwise (prepare was rerun and renumbered, or
    # an older results file has no hashes) nothing can be called unseen.
    matched = bool(rows) and all(
        r.get("words_sha256") and marks.get(r["id"], (None, None, None))[2] == r["words_sha256"] for r in rows)
    if not matched:
        checked = {k: False for k in checked}
    checked["results_match_prepared"] = matched
    for r in rows:
        tuned, built, _ = marks.get(r["id"], (False, False, ""))
        r["tuned_on"], r["built_from"] = tuned, built
    warn, likely = meta["thresholds"]["suspicious_at"], meta["thresholds"]["malicious_at"]
    email = [r for r in rows if r["channel"] == "email"]
    sms = [r for r in rows if r["channel"] == "sms"]
    out = {"meta": meta, "messages": len(rows), "leakage_checked": checked,
           "network_blocked": sum(r.get("network_blocked", 0) for r in rows),
           "email": {"full": headline(email, "full", warn, likely),
                     "by_part": {}, "ablation": ablation(email, warn, likely),
                     # Ordinary mail that was never used while tuning the rules.
                     "never_tuned_on": headline([r for r in email if not r["tuned_on"]], "full", warn, likely)
                     if checked["tuning_pools"] and checked["private_tuning_sets"] else None},
           "sms": {"full": headline(sms, "full", warn, likely),
                   # The fingerprints were made from a collection that holds most of
                   # these texts, so this is the fair number for texts.
                   "without_signatures": headline(sms, "fuzzy signatures", warn, likely) if sms else None,
                   # Texts that were in neither a tuning pool nor a fingerprint source.
                   "clean": headline([r for r in sms if not r["built_from"] and not r["tuned_on"]],
                                     "full", warn, likely)
                   if all(checked.values()) else None,
                   "ablation": ablation(sms, warn, likely)}}
    for part in sorted({r["part"] for r in email}):
        out["email"]["by_part"][part] = headline([r for r in email if r["part"] == part], "full", warn, likely)
    seconds = sorted(r["seconds"] for r in rows)
    out["seconds_median"] = seconds[len(seconds) // 2] if seconds else None
    fired: dict = {}
    for r in email:
        for title in r["fired"]:
            key = (r["label"], title)
            fired[key] = fired.get(key, 0) + 1
    out["email"]["top_reasons_on_ordinary"] = sorted(
        ((t, n) for (label, t), n in fired.items() if label == "ordinary"), key=lambda x: -x[1])[:8]
    mailbox = data / "results" / "mailbox.jsonl"
    if mailbox.exists():
        out["mailbox"] = _mailbox(mailbox, mailbox_scams, warn, likely)
    online = data / "results" / "online.jsonl"
    if online.exists():
        lines = online.read_text(encoding="utf-8").splitlines()
        out["online"] = json.loads(lines[0])
        out["online"]["results"] = _online(
            [json.loads(line) for line in lines[1:] if line.strip()], warn, likely)
    return out


def _online(rows: list[dict], warn: int, likely: int) -> dict:
    """What the lookups (and the review, if it ran) changed over the offline scan."""
    out = {}
    for channel in ("email", "sms"):
        group = [r for r in rows if r["channel"] == channel]
        if not group:
            continue
        entry = {"messages": len(group),
                 "scores_changed": sum(r["offline"] != r["online"] for r in group)}
        for config in ("offline", "online", "with_ai"):
            have = [{**r, "scores": {config: r[config]}} for r in group if r.get(config) is not None]
            if have:
                entry[config] = headline(have, config, warn, likely)
        asked: dict = {}
        for r in group:
            # "tried" is how many items each check tried; older files had
            # [tried, answered] under "asked", and only the first is kept.
            for what, value in (r.get("tried") or r.get("asked") or {}).items():
                asked[what] = asked.get(what, 0) + (value[0] if isinstance(value, list) else value)
        entry["asked"] = asked
        out[channel] = entry
    return out


NOT_CHECKED = ("not checked: some of the tuning lists were not given, or the results "
               "don't match the prepared messages")


def _part_row(row: dict, cells: str) -> str:
    if row.get("did_not_run"):
        return f"| {row['part']} | did not run on any message, so it shows no effect here |"
    return f"| {row['part']} | {cells} |"


def _part_cells(row: dict) -> str:
    return (f"{row['caught_without']['rate']:.1%} | {row['false_alarms_without']['rate']:.1%} | "
            f"{row['unique_catches']} | {row['false_alarms_added']} | {row['lifts_to_likely_scam']}")


def markdown(s: dict) -> str:
    lines = []
    for channel, title in (("email", "Email"), ("sms", "Text messages")):
        c = s[channel]
        lines += [f"### {title}", "", "| | Result |", "|---|---|"]
        lines.append(f"| Caught (flagged) | {fmt(c['full']['caught'])} |")
        lines.append(f"| Shown as Likely scam | {fmt(c['full']['likely_scam'])} |")
        lines.append(f"| False alarms | {fmt(c['full']['false_alarms'])} |")
        lines.append(f"| Ordinary shown as Likely scam | {fmt(c['full']['false_likely_scam'])} |")
        if channel == "email":
            never = c["never_tuned_on"]
            lines.append("| False alarms, mail never used in tuning | "
                         f"{fmt(never['false_alarms']) if never else NOT_CHECKED} |")
        if channel == "sms" and c["without_signatures"]:
            w, clean = c["without_signatures"], c["clean"]
            lines.append(f"| Caught, fingerprints off | {fmt(w['caught'])} |")
            lines.append(f"| False alarms, fingerprints off | {fmt(w['false_alarms'])} |")
            lines.append(f"| Caught, texts never used in tuning | {fmt(clean['caught']) if clean else NOT_CHECKED} |")
            lines.append("| False alarms, texts never used in tuning | "
                         f"{fmt(clean['false_alarms']) if clean else NOT_CHECKED} |")
        lines.append("")
        lines += ["| Part switched off | Caught without it | False alarms without it | "
                  "Catches only it makes | False alarms it adds | Lifts to Likely scam |",
                  "|---|---|---|---|---|---|"]
        for row in c["ablation"]:
            lines.append(_part_row(row, _part_cells(row)))
        lines.append("")
    by = s["email"]["by_part"]
    lines += ["### Email by mailbox", "", "| Mailbox | Caught or false alarms |", "|---|---|"]
    for part, h in by.items():
        r = h["caught"] if h["caught"]["total"] else h["false_alarms"]
        lines.append(f"| {part} | {fmt(r)} |")
    box = s.get("mailbox")
    if box:
        c = box["corrected"]
        lines += ["", "### Owner's inbox, assumed normal (not shareable)", "",
                  "| | Result |", "|---|---|",
                  f"| Emails scanned | {box['counts'].get('kept', 0):,} |",
                  f"| Flagged | {box['flagged']:,}, of which {box['flagged_real_scams']} were real scams "
                  f"on a hand check |",
                  f"| False alarms, as labelled | {fmt(box['as_labelled']['false_alarms'])} |",
                  f"| False alarms, real scams taken out | {fmt(c['false_alarms'])} |",
                  f"| Ordinary shown as Likely scam | {fmt(c['false_likely_scam'])} |",
                  "| False alarms, mail no model learnt from | "
                  f"{fmt(box['not_trained_on']['false_alarms']) if box['not_trained_on'] else NOT_CHECKED} |",
                  f"| Matches with the private tuning sets | {box['counts'].get('in_tuning_sets', 0) if box['checked'].get('private_tuning_sets') else NOT_CHECKED} |"]
        if not box["hand_checked"]:
            lines.append("| Hand check | not done: every flagged email still counts as a false alarm |")
        for year, h in box["by_year"].items():
            lines.append(f"| False alarms, {year} | {fmt(h['false_alarms'])} |")
        lines += ["", "| Part switched off | False alarms without it | False alarms it adds |", "|---|---|---|"]
        for row in box["ablation"]:
            lines.append(_part_row(row, f"{row['false_alarms_without']['rate']:.1%} | {row['false_alarms_added']}"))
    online = s.get("online", {}).get("results")
    if online:
        lines += ["", "### Online sample", "", f"Plan: `{json.dumps(s['online']['plan'])}`", "",
                  "| Channel | Messages | Scores changed | Caught offline | Caught online | "
                  "False alarms offline | False alarms online | Items each check tried |",
                  "|---|---|---|---|---|---|---|---|"]
        for channel, e in online.items():
            asked = ", ".join(f"{k} {n}" for k, n in sorted(e["asked"].items())) or "none"
            lines.append(f"| {channel} | {e['messages']} | {e['scores_changed']} | "
                         f"{fmt(e['offline']['caught'])} | {fmt(e['online']['caught'])} | "
                         f"{fmt(e['offline']['false_alarms'])} | {fmt(e['online']['false_alarms'])} | {asked} |")
        outcomes = s["online"].get("lookups")
        if outcomes:
            lines += ["", "| Lookup | Answered | No record | Failed or no answer | Skipped by the cap |",
                      "|---|---|---|---|---|"]
            for service, o in outcomes.items():
                lines.append(f"| {service} | {o['answered']} | {o['nothing_known']} | {o['failed']} | {o['skipped']} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Summarise benchmark results.")
    parser.add_argument("--data", type=Path, default=ROOT / ".benchmark-data")
    parser.add_argument("--json", type=Path, default=None)
    parser.add_argument("--mailbox-scams", type=Path, default=None,
                        help="private file: numbers of inbox messages a hand check found to be scams")
    args = parser.parse_args(argv)
    summary = summarise(args.data, args.mailbox_scams)
    if args.json:
        args.json.write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")
    print(markdown(summary))


if __name__ == "__main__":
    main()

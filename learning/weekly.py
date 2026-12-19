"""The weekly learning loop. Run from the repository root:

    python -m learning.weekly run              # learn from the inbox, retrain, judge, maybe promote
    python -m learning.weekly run --force      # retrain even with nothing new
    python -m learning.weekly status           # what is live, what waits in the inbox
    python -m learning.weekly rollback bayes   # put the previous version back (or llm)
    python -m learning.weekly adopt bayes FILE # register an existing model as the live one
    python -m learning.weekly seed FILE.jsonl --source NAME [--public]

A run:
1. reads new confirmed reports from the inbox and adds them to the pool,
   dropping copies and anything in the repository's held-out set;
2. retrains the word model (Bayes) on the pool, minus the private check set;
3. if the local model server (llama-server, LM Studio, ...) answers, picks
   new few-shot examples from the
   newest confirmations and measures them with the loaded model;
4. measures each candidate against the live version on the held-out set and
   the private check set (evaluate.py), and promotes only a clear winner;
5. decides whether each live model has earned full weight (it starts capped);
6. archives the inbox files and writes runs/<run>.json and .md.

Nothing here talks to anything but this machine.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
from datetime import datetime, timezone
from pathlib import Path

from threadline import local_llm

from . import bayes, evaluate
from .data import Example, fingerprint, load_pool, merge, read_inbox, save_pool
from .registry import Registry, RegistryError

DEFAULT_LLM_URL = "http://127.0.0.1:1234/v1"
FEW_SHOT_PER_LABEL = 3
LLM_CHECK_LIMIT = 80


def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _bayes_probs(model: dict, texts: dict[str, str]) -> dict[str, float | None]:
    return {k: bayes.score(model, t) for k, t in texts.items()}


def _llm_probs(conf: local_llm.Settings, texts: dict[str, str]) -> dict[str, float | None]:
    return {k: local_llm.ask(t, conf) for k, t in texts.items()}


def _sets(holdout: evaluate.Holdout, check: list, probs_holdout: dict, probs_check: dict) -> dict:
    return {"held-out set": evaluate.metrics(holdout.examples, probs_holdout),
            "private check set": evaluate.metrics(check, probs_check)}


def _judge_kind(kind, reg, holdout, check, check_texts, candidate, current, score, report, promote_ok=True):
    """Measure candidate and live, decide promotion and weight, log it all."""
    cand_h, cand_c = score(candidate, holdout.texts), score(candidate, check_texts)
    new_sets = _sets(holdout, check, cand_h, cand_c)
    old_sets, live_h, live_c = None, None, None
    if current is not None:
        live_h, live_c = score(current, holdout.texts), score(current, check_texts)
        old_sets = _sets(holdout, check, live_h, live_c)
    promote, reasons = evaluate.decide(new_sets, old_sets)
    gate_problems = evaluate.gate_with_model(holdout, cand_h, "capped")
    if gate_problems:
        promote = False
        reasons.append("capped, the eval gate fails: " + "; ".join(gate_problems))
    if not promote_ok:
        promote = False
    section = {"candidate": {n: m.as_dict() for n, m in new_sets.items()},
               "live": {n: m.as_dict() for n, m in old_sets.items()} if old_sets else None,
               "reasons": reasons, "gate_capped": gate_problems or "pass", "promote": promote}
    # Full weight is judged for whatever will be live after this run.
    live_probs_h, live_check = (cand_h, new_sets["private check set"]) if promote else \
        (live_h, old_sets["private check set"] if old_sets else None)
    if live_probs_h is not None and live_check is not None:
        full, why = evaluate.earns_full_weight(holdout, live_probs_h, live_check)
        section["full_weight"] = {"earned": full, "why_not": why}
    report[kind] = section
    return promote, section


def run(reg: Registry, force: bool = False, llm_url: str | None = None, dry_run: bool = False) -> dict:
    today = _today()
    run_name = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")
    report: dict = {"run": run_name, "tokenizer": bayes.TOKENIZER}

    holdout = evaluate.load_holdout()
    banned = {fingerprint(t) for t in holdout.texts.values()} | \
             {fingerprint(r["text"]) for r in holdout.rows}
    pool = load_pool(reg.pool)
    new, files, problems = read_inbox(reg.inbox, today)
    pool, counts = merge(pool, new, banned)
    report["inbox"] = {"files": len(files), "examples": len(new), **counts, "problems": problems}
    report["rules_alone_on_held_out"] = {"caught": len(holdout.rules["scams_caught"]),
                                         "scams": holdout.rules["scams"],
                                         "false_alarms": len(holdout.rules["legit_flagged"]),
                                         "legit": holdout.rules["legit"]}
    url = (llm_url or os.environ.get(local_llm.URL_SETTING) or DEFAULT_LLM_URL).rstrip("/")
    if not counts["added"] and not counts["relabelled"] and not force:
        report["result"] = "nothing new to learn from"
        # Full weight is still judged every week, new reports or not.
        check, check_texts = evaluate.check_items(pool)
        report["llm"] = recheck_llm(reg, holdout, check, check_texts, url, dry_run)
        _finish(reg, run_name, report, dry_run, files, pool)
        return report

    train_set = [e for e in pool if not e.held_back]
    check, check_texts = evaluate.check_items(pool)
    report["pool"] = {"total": len(pool), "train": len(train_set), "check": len(check),
                      "train_scams": sum(e.label == "scam" for e in train_set),
                      "check_scams": sum(lbl == "scam" for _, lbl in check)}

    # --- the word model ---------------------------------------------------------
    try:
        candidate = bayes.train(train_set)
    except ValueError as e:
        report["bayes"] = {"not_run": str(e)}
    else:
        live_name = reg.current("bayes")
        live = reg.load(live_name)[0] if live_name else None
        servable = candidate["tokenizer"] == bayes.LIVE_TOKENIZER
        promote, section = _judge_kind("bayes", reg, holdout, check, check_texts, candidate, live,
                                       _bayes_probs, report, promote_ok=servable)
        if not servable:
            section["reasons"].append(f"trained with the {candidate['tokenizer']} words, not the live "
                                      "scan's: measured only, never served")
        if not dry_run:
            name = reg.save("bayes", candidate, {"run": run_name, **section})
            section["saved_as"] = name
            if promote:
                reg.promote(name, "; ".join(section["reasons"]))

    # --- the local language model ------------------------------------------------------
    loaded = local_llm.available(url)
    if not loaded:
        report["llm"] = recheck_llm(reg, holdout, check, check_texts, url, dry_run)
    else:
        model_id = os.environ.get(local_llm.MODEL_SETTING) or loaded[0]
        live_name = reg.current("llm")
        live_state = reg.load(live_name)[0] if live_name else {"mode": "capped", "examples": [],
                                                               "model": model_id}
        cand_state = {"mode": "capped", "model": model_id,
                      "examples": pick_examples(train_set, today)}
        small_check, sample = _llm_sample(check, check_texts)

        def score(state, texts):
            conf = local_llm.Settings(url=url, model=state.get("model") or model_id, timeout=60,
                                      state=local_llm.load_state(None) | state)
            return _llm_probs(conf, texts)

        promote, section = _judge_kind("llm", reg, holdout, small_check, sample, cand_state, live_state,
                                       score, report)
        section["model"] = model_id
        if not dry_run:
            name = reg.save("llm", cand_state, {"run": run_name, **section})
            section["saved_as"] = name
            # Full weight is judged afresh every run, for whatever is live
            # after it: earned this week or it goes back to capped.
            earned = bool(section.get("full_weight", {}).get("earned"))
            mode = "full" if earned else "capped"
            if promote:
                reg.promote(name, "; ".join(section["reasons"]), mode=mode)
            elif live_name:
                why = "earned full weight" if earned else \
                    "no longer earns full weight: " + "; ".join(section.get("full_weight", {}).get("why_not", []))[:300]
                reg.set_mode("llm", mode, why)
            section["mode"] = reg.current_mode("llm")

    report["result"] = "trained and judged"
    _finish(reg, run_name, report, dry_run, files, pool)
    return report


def _llm_sample(check, check_texts):
    sample = dict(sorted(check_texts.items())[:LLM_CHECK_LIMIT])
    return [c for c in check if c[0] in sample], sample


def recheck_llm(reg: Registry, holdout, check, check_texts, url: str, dry_run: bool) -> dict:
    """Judge full weight again for the live language model alone. When the
    server can't be asked, full weight can't be shown, so it goes back to
    capped: it is earned each week, never assumed."""
    live = reg.current("llm")
    loaded = local_llm.available(url)
    section: dict = {} if loaded else {"not_run": f"no local model server answered at {url}"}
    if live is None:
        return section or {"not_run": "no local model version is live"}
    if not loaded:
        earned, why = False, ["could not re-check: " + section["not_run"]]
    else:
        state = reg.load(live)[0]
        conf = local_llm.Settings(url=url, model=os.environ.get(local_llm.MODEL_SETTING)
                                  or state.get("model") or loaded[0], timeout=60,
                                  state=local_llm.load_state(None) | state)
        small_check, sample = _llm_sample(check, check_texts)
        probs = _llm_probs(conf, holdout.texts)
        live_check = evaluate.metrics(small_check, _llm_probs(conf, sample))
        earned, why = evaluate.earns_full_weight(holdout, probs, live_check)
        section["live"] = {"held-out set": evaluate.metrics(holdout.examples, probs).as_dict(),
                           "private check set": live_check.as_dict()}
    section["full_weight"] = {"earned": earned, "why_not": why}
    if not dry_run:
        reg.set_mode("llm", "full" if earned else "capped",
                     "earned full weight" if earned else
                     ("no longer earns full weight: " + "; ".join(why))[:300])
    section["mode"] = reg.current_mode("llm")
    return section


def pick_examples(train_set: list[Example], today: str) -> list[dict]:
    """Few-shot examples: the newest confirmations first, then a steady random
    pick, FEW_SHOT_PER_LABEL of each label, short ones preferred."""
    chosen = []
    rng = random.Random(today)
    for label in ("scam", "legit"):
        group = [e for e in train_set if e.label == label and 20 <= len(e.text) <= 1500]
        rng.shuffle(group)
        group.sort(key=lambda e: e.added, reverse=True)
        chosen += [{"text": e.text[:local_llm.EXAMPLE_CHARS], "label": label}
                   for e in group[:FEW_SHOT_PER_LABEL]]
    return chosen


def _finish(reg: Registry, run_name: str, report: dict, dry_run: bool, files: list[Path],
            pool: list[Example]) -> None:
    report["live"] = {k: reg.current(k) for k in ("bayes", "llm")}
    report["llm_mode"] = reg.current_mode("llm")
    if dry_run:
        return
    save_pool(reg.pool, pool)
    reg.archive(run_name, files)
    for suffix, text in ((".json", json.dumps(report, indent=1)), (".md", summary(report))):
        path = reg.root / "runs" / (run_name + suffix)
        path.write_text(text, encoding="utf-8")
        path.chmod(0o600)


def summary(report: dict) -> str:
    lines = [f"# Learning run {report['run']}", "", f"Result: {report.get('result')}", ""]
    inbox = report.get("inbox", {})
    lines.append(f"Inbox: {inbox.get('examples', 0)} examples from {inbox.get('files', 0)} files; "
                 f"{inbox.get('added', 0)} new, {inbox.get('copies', 0)} copies, "
                 f"{inbox.get('held_out_set', 0)} in the held-out set (dropped).")
    if "pool" in report:
        p = report["pool"]
        lines.append(f"Pool: {p['total']} ({p['train']} to train, {p['check']} kept back to check).")
    rules = report.get("rules_alone_on_held_out")
    if rules:
        lines.append(f"Rules alone on the held-out set: {rules['caught']}/{rules['scams']} scams, "
                     f"{rules['false_alarms']}/{rules['legit']} ordinary flagged.")
    for kind in ("bayes", "llm"):
        section = report.get(kind)
        if not section:
            continue
        lines += ["", f"## {kind}"]
        if "not_run" in section:
            lines.append(f"Not run: {section['not_run']}")
        for who in ("candidate", "live"):
            for name, m in (section.get(who) or {}).items():
                lines.append(f"- {who}, {name}: caught {m['caught']}/{m['scams']}, false alarms "
                             f"{m['false_alarms']}/{m['legit']}, Brier {m['brier']}, no opinion {m['no_opinion']}")
        if "promote" in section:
            lines.append(f"- promoted: {section['promote']} ({'; '.join(section['reasons'])})")
        full = section.get("full_weight")
        if full:
            lines.append(f"- full weight earned: {full['earned']}"
                         + ("" if full["earned"] else f" ({'; '.join(w[:200] for w in full['why_not'])})"))
        if section.get("mode"):
            lines.append(f"- live mode: {section['mode']}")
    lines += ["", f"Live now: {report.get('live')}, language model mode {report.get('llm_mode', 'capped')}"]
    return "\n".join(lines) + "\n"


def status(reg: Registry) -> dict:
    inbox = {"scam": len([p for p in (reg.inbox / "scam").iterdir() if p.is_file()]),
             "legit": len([p for p in (reg.inbox / "legit").iterdir() if p.is_file()]),
             "jsonl": len(list(reg.inbox.glob("*.jsonl")))}
    runs = sorted((reg.root / "runs").glob("*.json"))
    return {"root": str(reg.root), "live": {k: reg.current(k) for k in ("bayes", "llm")},
            "versions": {k: reg.versions(k) for k in ("bayes", "llm")}, "inbox": inbox,
            "pool": len(load_pool(reg.pool)), "last_run": runs[-1].stem if runs else None}


def seed(reg: Registry, path: Path, source: str, public: bool) -> dict:
    """Add an existing labelled JSONL file to the pool (text and label per
    line, optional subject and channel)."""
    from threadline.excerpt import excerpt

    from .data import _HEADER, LABELS, message_text
    holdout = evaluate.load_holdout(run_rules=False)
    banned = {fingerprint(t) for t in holdout.texts.values()}
    rows, bad = [], 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            label = LABELS[str(row["label"]).lower()]
            text = str(row["text"])
        except (ValueError, KeyError, TypeError):
            bad += 1
            continue
        channel = row.get("channel") if row.get("channel") in ("email", "sms") else \
            ("email" if "subject" in row else "sms")
        if "subject" in row:
            text = (str(row.get("subject") or "") + "\n" + excerpt(text)).strip()
        elif channel == "email" and _HEADER.search(text[:4000]):
            text = message_text(text, "email")
        rows.append(Example(text, label, channel, f"seed:{source}"[:40], _today(), not public))
    pool, counts = merge(load_pool(reg.pool), rows, banned)
    save_pool(reg.pool, pool)
    return {"read": len(rows), "bad_lines": bad, **counts, "pool": len(pool)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m learning.weekly", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, help="registry folder (default $CATPHISH_LEARNING_DIR "
                                                  "or ~/catphish-data/learning)")
    sub = parser.add_subparsers(dest="command", required=True)
    p_run = sub.add_parser("run")
    p_run.add_argument("--force", action="store_true")
    p_run.add_argument("--dry-run", action="store_true", help="measure, but save and promote nothing")
    p_run.add_argument("--llm-url")
    sub.add_parser("status")
    p_back = sub.add_parser("rollback")
    p_back.add_argument("kind", choices=("bayes", "llm"))
    p_adopt = sub.add_parser("adopt")
    p_adopt.add_argument("kind", choices=("bayes", "llm"))
    p_adopt.add_argument("file", type=Path)
    p_adopt.add_argument("--note", default="")
    p_seed = sub.add_parser("seed")
    p_seed.add_argument("file", type=Path)
    p_seed.add_argument("--source", required=True)
    p_seed.add_argument("--public", action="store_true", help="not private mail: normal word rules")
    args = parser.parse_args(argv)

    try:
        reg = Registry(args.root)
        if args.command == "run":
            report = run(reg, force=args.force, llm_url=args.llm_url, dry_run=args.dry_run)
            sys.stdout.write(summary(report))
        elif args.command == "status":
            sys.stdout.write(json.dumps(status(reg), indent=1) + "\n")
        elif args.command == "rollback":
            name = reg.rollback(args.kind)
            sys.stdout.write(f"live {args.kind}: {name}, mode {reg.current_mode(args.kind)}\n")
        elif args.command == "adopt":
            sys.stdout.write(f"live {args.kind}: {reg.adopt(args.kind, args.file, args.note)}\n")
        elif args.command == "seed":
            sys.stdout.write(json.dumps(seed(reg, args.file, args.source, args.public)) + "\n")
    except RegistryError as e:
        sys.stderr.write(f"learning: {e}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


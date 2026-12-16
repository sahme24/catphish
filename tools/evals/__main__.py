"""python -m tools.evals run | compare. See README.md in this folder."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import dataset, report, runner


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m tools.evals",
                                     description="Test CatPhish AI's verdicts on labelled messages.")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="test one model")
    run.add_argument("--set", type=Path, required=True, dest="folder",
                     help="folder holding manifest.jsonl")
    run.add_argument("--split", choices=dataset.SPLITS, required=True)
    run.add_argument("--model", required=True)
    run.add_argument("--effort", choices=runner.EFFORTS, required=True)
    run.add_argument("--runs", type=int, default=1, help="times to ask about each message")
    run.add_argument("--limit", type=int, help="only the first N messages, in a fixed mixed order")
    run.add_argument("--max-usd", type=float,
                     help="hard limit for this results file, earlier sessions included")
    run.add_argument("--dry-run", action="store_true", help="estimate the cost, make no calls")
    run.add_argument("--assume-output", type=int,
                     help="dry run: output tokens per answer, for example from a small first run")
    run.add_argument("--public-sources", type=lambda text: [s.strip() for s in text.split(",")],
                     help="the only sources an OpenRouter model may be sent, comma separated")
    run.add_argument("--out", type=Path, help="results folder (default: eval-results next to the set)")
    compare = commands.add_parser("compare", help="compare two results files")
    compare.add_argument("current", type=Path)
    compare.add_argument("new", type=Path)
    return parser


def _run(args, say) -> int:
    if args.runs < 1 or (args.limit is not None and args.limit < 1) or \
            (args.assume_output is not None and args.assume_output < 1):
        raise runner.RunError("--runs, --limit and --assume-output must be at least 1")
    if not args.dry_run and args.max_usd is None:
        raise runner.RunError("--max-usd is required for a paid run. Try --dry-run first.")
    target = runner.Target(args.model, args.effort)
    if target.openrouter and not args.public_sources:
        raise runner.RunError("an OpenRouter model may only see public samples. Name them with "
                              "--public-sources.")
    os.environ["REPORTIT_SANDBOX"] = "off"
    hidden = args.split == "hidden"
    loaded = dataset.load(args.folder, args.split, args.public_sources)
    samples = loaded.samples[:args.limit]
    notes = [f"{len(samples)} messages, {args.runs} run(s) each. Set {loaded.manifest_sha[:12]}.",
             *loaded.notes]
    if loaded.duplicates_left_out:
        notes.append(f"{loaded.duplicates_left_out} near-identical message(s) left out, one kept "
                     "per group.")
    items = runner.prepare(samples)
    folder = args.out or args.folder.resolve().parent / "eval-results"
    config = runner.config_for(target, args.split)

    if args.dry_run:
        guess = runner.estimate(items, target, args.runs, set(), args.assume_output)
        say("\n".join([
            f"DRY RUN, no calls made: {target.model} at {target.effort} effort, {args.split} split",
            *notes,
            f"Calls in a fresh run: {guess['calls']}"
            + ("" if target.openrouter
               else f", of which {guess['fast']} are obvious cases at low effort"),
            f"Likely cost: about ${guess['likely_usd']:.3f} "
            f"(a guess: {guess['guess']} output tokens per answer"
            + ("" if args.assume_output or target.openrouter
               else f", {runner._GUESSED_OUTPUT['low']} for obvious cases") + ")",
            f"Worst case, every answer at its length limit: ${guess['worst_usd']:.2f}",
            f"--max-usd must leave ${guess['worst_call_usd']:.4f} free for each next call"]))
        if args.max_usd:
            room, covered = args.max_usd - guess["worst_call_usd"], 0
            for cost in guess["per_call"]:
                if room < 0:
                    break
                room -= cost
                covered += 1
            say(f"With --max-usd {args.max_usd:g}, about {covered} of {guess['calls']} calls "
                "would be made")
        return 0

    results = runner.Results.open(folder, config)
    try:
        if hidden:
            log = args.folder.resolve().parent / "hidden-uses.jsonl"
            results.data["hidden_log"] = str(log)
            uses = runner.log_hidden_use(log, "run", model=target.model, effort=target.effort,
                                         runs=args.runs, messages=len(samples),
                                         set=loaded.manifest_sha[:12])
            notes.append(f"The hidden split has now been used {uses} time(s). Each use makes it "
                         "a weaker test.")
        results.save()
        stopped = runner.run(items, target, args.runs, args.max_usd, results, say)
        wanted = {(item.key, number) for item in items for number in range(1, args.runs + 1)}
        rows = [r for r in results.data["rows"] if (r["key"], r["run"]) in wanted]
        say(report.run_report(results.data, rows, len(wanted), notes, results.spent))
        say(f"\nSaved to {results.path}")
        if stopped:
            say("STOPPED EARLY: " + stopped)
        return 3 if stopped else 0
    finally:
        results.close()


def _compare(args, say) -> int:
    old, new = runner.load_results(args.current), runner.load_results(args.new)
    if old["config"]["split"] != new["config"]["split"]:
        raise runner.RunError("these results are from different splits")
    notes = []
    if old["config"]["split"] == "hidden":
        log = Path(old["hidden_log"])
        uses = runner.log_hidden_use(log, "compare", current=old["config"]["model"],
                                     new=new["config"]["model"])
        notes.append(f"The hidden split has now been used {uses} time(s).")
    text, decision = report.compare_report(old, new, notes)
    say(text)
    return {"ship": 0, "don't ship": 1, "can't tell": 2}[decision]


def main(argv: list[str] | None = None, say=print) -> int:
    args = _parser().parse_args(argv)
    try:
        return _run(args, say) if args.command == "run" else _compare(args, say)
    except (runner.RunError, dataset.SetError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 4


if __name__ == "__main__":
    sys.exit(main())

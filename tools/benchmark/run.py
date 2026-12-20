"""Score every prepared message, with all parts on and with each part off.

    python -m tools.benchmark run [--data .benchmark-data] [--workers 3] [--limit N]

This is the offline benchmark: no message, link or address is ever looked up
or opened. Every network connection from this process is refused (the same
guard as tools/evals), and the Docker run in docs/benchmark.md also starts the
container with no network at all. What runs is everything that works offline:
the built-in rules, the pictures' text (OCR), the saved copies of public scam
lists (if `fetch --lists` made them), the fuzzy signatures, SpamAssassin (when
spamd is running, as in the app image) and the Bayes word model (when
REPORTIT_BAYES_MODEL points at one).

For each message it records the score with everything on ("full") and with
each part switched off on its own. Results go to DATA/results/offline.jsonl,
with ids and scores only, never message text.

    python -m tools.benchmark run --mailbox DIR [--years 2022-2026] [--known FILE ...]

scores a private folder of .eml files (someone's own inbox, assumed ordinary)
the same way. The files are read in memory and never copied. What is written,
to DATA/results/mailbox.jsonl, is a number, the year and the scores: no file
name, address, subject, link or text, and the reasons are cut to their title.
Copies are counted once, and messages that match a --known tuning text are
counted and left out.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import time
from functools import lru_cache
from multiprocessing import get_context
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Part name -> the functions to replace while it is off. Each value is what the
# function returns when there is nothing to say.
EMAIL_PARTS = {
    "sign-in checks": [("threadline.scanner", "auth_findings", "list")],
    "email stories": [("threadline.scanner", "email_story_findings", "list")],
    "wording": [("threadline.scanner", "content_findings", "wording"),
                ("threadline.scanner", "_also_findings", "list")],
    "hidden or disguised text": [("threadline.scanner", "disguise_findings", "list"),
                                 ("threadline.scanner", "injection_findings", "list")],
    "paste-a-command": [("threadline.scanner", "message_finding", "none")],
    "pictures (OCR)": [("threadline.scanner", "_image_findings", "pair")],
    "links": [("threadline.scanner", "_url_findings", "list")],
    "Sublime rules": [("threadline.scanner", "sublime_findings", "list")],
    "attachments": [("threadline.scanner", "analyze_attachments", "list")],
    "scam lists": [("threadline.reputation", "_saved_list_findings", "list")],
    "fuzzy signatures": [("threadline.base_models", "_known_scam", "list")],
    "SpamAssassin": [("threadline.base_models", "_spam_filter", "list")],
    "Bayes": [("threadline.base_models", "_word_model", "none")],
}
SMS_PARTS = {
    "sender": [("threadline.sms", "_sender_findings", "list")],
    "lures": [("threadline.sms", "_lure_findings", "list")],
    "wording": [("threadline.sms", "content_findings", "wording")],
    "hidden or disguised text": [("threadline.sms", "disguise_findings", "list"),
                                 ("threadline.sms", "injection_findings", "list")],
    "paste-a-command": [("threadline.sms", "message_finding", "none")],
    "text stories": [("threadline.sms", "story_findings", "list")],
    "links": [("threadline.sms", "_url_findings", "list")],
    "scam lists": [("threadline.reputation", "_saved_list_findings", "list")],
    "fuzzy signatures": [("threadline.base_models", "_known_scam", "list")],
    "Bayes": [("threadline.base_models", "_word_model", "none")],
}


def _empty(kind: str):
    if kind == "list":
        return lambda *a, **k: []
    if kind == "none":
        return lambda *a, **k: None
    if kind == "pair":
        return lambda *a, **k: ([], [])
    return None     # "wording": built per call, see _off


class _Off:
    """Switch some parts off for the length of a `with` block."""

    def __init__(self, targets):
        self.targets = targets
        self.saved = []

    def __enter__(self):
        import importlib
        for module_name, name, kind in self.targets:
            module = importlib.import_module(module_name)
            original = getattr(module, name)
            self.saved.append((module, name, original))
            if kind == "wording":
                def quiet(*a, _original=original, **k):
                    language, _found, _matched = _original(*a, **k)
                    return language, [], []
                setattr(module, name, quiet)
            else:
                setattr(module, name, _empty(kind))
        return self

    def __exit__(self, *exc):
        for module, name, original in reversed(self.saved):
            setattr(module, name, original)
        self.saved.clear()


_NETWORK_OFF = None


def _setup() -> None:
    """Load the engine once per worker, with the slow parts remembered per
    message so a part switched off doesn't make the others run again."""
    sys.path.insert(0, str(ROOT))
    from tools.evals import guard
    # Kept in a global for the life of this worker: an unreferenced context
    # manager is closed when it is garbage collected, which would let the
    # network back in.
    global _NETWORK_OFF
    _NETWORK_OFF = guard.no_network()
    _NETWORK_OFF.__enter__()
    from threadline import ocr, spamassassin
    ocr.try_text = lru_cache(maxsize=64)(ocr.try_text)
    check = spamassassin.check
    remembered: dict = {}

    def check_once(raw: bytes):
        key = hashlib.sha256(raw).digest()
        if key not in remembered:
            remembered.clear()      # one message at a time
            remembered[key] = check(raw)
        return remembered[key]
    spamassassin.check = check_once


def _score(row: dict, parts_from: int | None = None) -> dict:
    """Scores with everything on and with each part off. With `parts_from`,
    the parts are only switched off when the full score reaches it."""
    from threadline.scanner import scan
    from threadline.sms import scan_sms
    parts = EMAIL_PARTS if row["channel"] == "email" else SMS_PARTS
    if row["channel"] == "email":
        raw = base64.b64decode(row["raw_b64"])
        run = lambda: scan(raw, offline=True)     # noqa: E731
    else:
        run = lambda: scan_sms(row["text"], "", offline=True)     # noqa: E731
    from tools.evals import guard
    blocked = guard.blocked_count()
    started = time.perf_counter()
    case = run()
    took = time.perf_counter() - started
    scores = {"full": case.score}
    for part, targets in (parts.items() if parts_from is None or case.score >= parts_from else ()):
        with _Off(targets):
            scores[part] = run().score
    fired = sorted({f.title for f in case.findings if f.weight > 0})
    # "ran" needs an answer, not just an attempt: OCR with no engine still
    # records the pictures it was given, but read none of them.
    checks = [a for a in case.activity if isinstance(a, dict)]
    ran = sorted({a.get("what", "") for a in checks if a.get("count") and a.get("answered")} - {""})
    tried = sorted({a.get("what", "") for a in checks if a.get("count")} - {""})
    return {"id": row["id"], "collection": row["collection"], "part": row["part"],
            "label": row["label"], "channel": row["channel"],
            "built_from": row.get("built_from", ""), "scores": scores,
            # Ties this result to the exact prepared message, so a later prepare
            # that renumbers messages can't be matched to the wrong one.
            "words_sha256": row.get("words_sha256", ""),
            "fired": fired, "ran": ran, "tried": tried, "seconds": round(took, 3),
            "network_blocked": guard.blocked_count() - blocked}


def _score_file(job: tuple[int, str, int, int]) -> dict:
    """Score one private .eml file, keeping nothing that could name it."""
    import email.utils
    import re
    number, path, first, last = job
    raw = Path(path).read_bytes()
    head = raw.split(b"\n\n", 1)[0].split(b"\r\n\r\n", 1)[0]
    found = re.search(rb"^Date:[ \t]*(.+)$", head, re.M | re.I)
    try:
        year = email.utils.parsedate_to_datetime(found.group(1).decode("ascii", "replace").strip()).year
    except Exception:
        year = None
    if year is None or not first <= year <= last:
        return {"number": number, "skipped": "no date" if year is None else "other year"}
    if len(raw) > 5_000_000:
        return {"number": number, "skipped": "too big"}
    from tools.benchmark.prepare import email_text, fingerprint, strip_filter_headers
    raw = strip_filter_headers(raw)
    row = {"id": f"mailbox-ordinary-{number:05d}", "collection": "owner_inbox", "part": str(year),
           "label": "ordinary", "channel": "email", "raw_b64": base64.b64encode(raw).decode()}
    # An ordinary inbox is mostly not flagged, and switching a part off can't
    # change "not flagged" for parts that only add points, so the slow
    # part-by-part rescans run on flagged mail only.
    from threadline.scanner import SUSPICIOUS_AT
    result = _score(row, parts_from=SUSPICIOUS_AT)
    result["fired"] = sorted({title.split(":", 1)[0] for title in result["fired"]})
    result["number"] = number
    # Kept in memory by the caller to drop copies and tuning texts, never written.
    result["_print"] = fingerprint(email_text(raw))
    return result


def _trained_names(paths: list[Path]) -> set[str]:
    """File names listed in JSON lines with a "file" field: mail a model learnt from."""
    names = set()
    for path in paths:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                names.add(Path(json.loads(line).get("file", "")).name)
    return names - {""}


def run_mailbox(data: Path, folder: Path, workers: int, years: tuple[int, int],
                known: list[Path], limit: int | None, trained_on: list[Path] | None = None) -> Path:
    sys.path.insert(0, str(ROOT))
    from tools.benchmark.prepare import _known_texts, fingerprint
    known_prints = {fingerprint(text) for _, text in _known_texts(known)}
    files = sorted(str(p) for p in folder.glob("*.eml"))
    if limit:
        files = files[:limit]
    jobs = [(n, path, years[0], years[1]) for n, path in enumerate(files)]
    trained = _trained_names(trained_on or [])
    was_trained = {n for n, path in enumerate(files) if Path(path).name in trained}
    out = data / "results"
    out.mkdir(parents=True, exist_ok=True)
    path = out / "mailbox.jsonl"
    sys.path.insert(0, str(ROOT))
    from threadline.scanner import MALICIOUS_AT, SUSPICIOUS_AT
    counts = {"files": len(files), "skipped": {}, "copies": 0, "in_tuning_sets": 0, "kept": 0}
    seen: set = set()
    kept = []
    started = time.time()
    with get_context("spawn").Pool(workers, initializer=_setup, maxtasksperchild=500) as pool:
        for done, result in enumerate(pool.imap(_score_file, jobs, chunksize=4), 1):
            if "skipped" in result:
                counts["skipped"][result["skipped"]] = counts["skipped"].get(result["skipped"], 0) + 1
            else:
                mark = result.pop("_print")
                if mark in known_prints:
                    counts["in_tuning_sets"] += 1
                elif mark in seen:
                    counts["copies"] += 1
                else:
                    seen.add(mark)
                    result["trained_on"] = result["number"] in was_trained
                    kept.append(result)
            if done % 500 == 0:
                print(f"{done}/{len(jobs)} in {time.time() - started:.0f}s", file=sys.stderr, flush=True)
    counts["kept"] = len(kept)
    counts["kept_and_trained_on"] = sum(r["trained_on"] for r in kept)
    with path.open("w", encoding="utf-8") as f:
        f.write(json.dumps({"thresholds": {"suspicious_at": SUSPICIOUS_AT, "malicious_at": MALICIOUS_AT},
                            "bayes_model": bool(os.environ.get("REPORTIT_BAYES_MODEL")),
                            "scam_lists": os.environ.get("REPORTIT_SCAM_LISTS", "on"),
                            "years": list(years), "counts": counts,
                            # Which overlap checks were possible: without the lists,
                            # the report says "not checked" rather than "clean".
                            "checked": {"private_tuning_sets": bool(known),
                                        "trained_on_lists": bool(trained_on)}}) + "\n")
        for result in sorted(kept, key=lambda r: r["number"]):
            f.write(json.dumps(result) + "\n")
    return path


def run(data: Path, workers: int, limit: int | None, channel: str | None) -> Path:
    rows = [json.loads(line) for line in (data / "prepared" / "messages.jsonl").open(encoding="utf-8")]
    if channel:
        rows = [r for r in rows if r["channel"] == channel]
    if limit:
        rows = rows[:limit]
    out = data / "results"
    out.mkdir(parents=True, exist_ok=True)
    path = out / ("offline.jsonl" if not (limit or channel) else f"offline-{channel or 'all'}-{limit or 'all'}.jsonl")
    sys.path.insert(0, str(ROOT))
    from threadline.scanner import MALICIOUS_AT, SUSPICIOUS_AT
    started = time.time()
    with path.open("w", encoding="utf-8") as f:
        f.write(json.dumps({"thresholds": {"suspicious_at": SUSPICIOUS_AT, "malicious_at": MALICIOUS_AT},
                            "bayes_model": bool(os.environ.get("REPORTIT_BAYES_MODEL")),
                            "scam_lists": os.environ.get("REPORTIT_SCAM_LISTS", "on")}) + "\n")
        with get_context("spawn").Pool(workers, initializer=_setup, maxtasksperchild=500) as pool:
            for done, result in enumerate(pool.imap(_score, rows, chunksize=4), 1):
                f.write(json.dumps(result) + "\n")
                if done % 250 == 0:
                    print(f"{done}/{len(rows)} in {time.time() - started:.0f}s", file=sys.stderr, flush=True)
    return path


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run the offline benchmark.")
    parser.add_argument("--data", type=Path, default=ROOT / ".benchmark-data")
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--limit", type=int, default=None, help="only the first N messages, for a try")
    parser.add_argument("--channel", choices=("email", "sms"), default=None)
    parser.add_argument("--mailbox", type=Path, default=None, help="a private folder of .eml files")
    parser.add_argument("--years", default="2022-2026", help="with --mailbox: first-last year to keep")
    parser.add_argument("--known", type=Path, action="append", default=[],
                        help="with --mailbox: tuning texts to leave out (as for prepare)")
    parser.add_argument("--trained-on", type=Path, action="append", default=[],
                        help="with --mailbox: JSON lines whose \"file\" names mail a model learnt from")
    args = parser.parse_args(argv)
    if args.mailbox:
        first, last = (int(y) for y in args.years.split("-"))
        print(run_mailbox(args.data, args.mailbox, args.workers, (first, last), args.known, args.limit,
                          args.trained_on))
        return
    print(run(args.data, args.workers, args.limit, args.channel))


if __name__ == "__main__":
    main()

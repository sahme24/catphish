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


def _setup() -> None:
    """Load the engine once per worker, with the slow parts remembered per
    message so a part switched off doesn't make the others run again."""
    sys.path.insert(0, str(ROOT))
    from tools.evals import guard
    guard.no_network().__enter__()      # stays on for the life of this worker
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


def _score(row: dict) -> dict:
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
    for part, targets in parts.items():
        with _Off(targets):
            scores[part] = run().score
    fired = sorted({f.title for f in case.findings if f.weight > 0})
    ran = sorted({a.get("what", "") for a in case.activity if isinstance(a, dict) and a.get("count")} - {""})
    return {"id": row["id"], "collection": row["collection"], "part": row["part"],
            "label": row["label"], "channel": row["channel"],
            "built_from": row.get("built_from", ""), "scores": scores,
            "fired": fired, "ran": ran, "seconds": round(took, 3),
            "network_blocked": guard.blocked_count() - blocked}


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
    args = parser.parse_args(argv)
    print(run(args.data, args.workers, args.limit, args.channel))


if __name__ == "__main__":
    main()

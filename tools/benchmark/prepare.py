"""Turn the downloaded collections into one labelled list of messages.

    python -m tools.benchmark prepare [--data .benchmark-data] [--known FILE ...]

Run by __main__.py as `python -I tools/benchmark/prepare.py`, so nothing in the
data folder or the current directory can be imported. Archives are read in
memory: no file is extracted to disk and nothing in them is run or opened.

Writes DATA/prepared/messages.jsonl (one message per line) and
DATA/prepared/summary.json (counts, duplicates and leakage, no text).

Two kinds of message are left out, and counted:

- duplicates: the same words as an earlier message of the same collection
  (letters and digits only, case ignored), so a campaign sent many times
  counts once;
- leaked: a message that is already in this repository's tests or samples
  (the same words, or a test text of 120+ characters found inside it), or has
  the same words as a text in a --known file: texts used to tune CatPhish that
  are not in the repository.

A message with the same words as a text in a --built-from file is kept but
marked `built_from`: the fuzzy signatures were made from those collections, so
results that include the signatures are not a fair test for it. One in a
--tuned-on file is kept but marked `tuned_on`: it was in a pool of ordinary
messages the rules were checked against while they were tuned, so its result
is not out of sample. A --tuned-on line may also be "name:" and an archive
member's name.

Both kinds of file hold one text per line, or JSON lines with "text".
"""

from __future__ import annotations

import argparse
import ast
import base64
import email
import email.policy
import hashlib
import html
import json
import mailbox
import re
import sys
import tarfile
import zipfile
from collections import Counter
from pathlib import Path

try:
    from .fetch import sha256_of
    from .sources import COLLECTIONS, DOWNLOADS
except ImportError:     # run as a plain script with -I, which is the normal way
    sys.path.insert(0, str(Path(__file__).resolve().parent))     # this folder only
    from fetch import sha256_of
    from sources import COLLECTIONS, DOWNLOADS

ROOT = Path(__file__).resolve().parents[2]
MAX_EMAIL_BYTES = 5_000_000
SUBSTRING_AT = 120      # a test text this long found inside a message counts as leaked
# Headers another mail filter added when the collection was made. They would
# tell any checker the answer, so they go before scanning.
_FILTER_HEADER = re.compile(rb"^(x-spam[\w-]*|x-razor[\w-]*|x-pyzor[\w-]*|x-habeas[\w-]*|"
                            rb"x-virus[\w-]*|x-dcc[\w-]*|x-bogosity|x-ham-report|x-mailscanner[\w-]*)\s*:",
                            re.I)


def words(text: str) -> str:
    """Letters and digits only, lower case, single spaces."""
    return " ".join(re.findall(r"[^\W_]+", text.lower()))


def fingerprint(text: str) -> str:
    return hashlib.sha256(words(text).encode()).hexdigest()


def strip_filter_headers(raw: bytes) -> bytes:
    head, sep, body = raw.partition(b"\n\n")
    if not sep:
        head, sep, body = raw.partition(b"\r\n\r\n")
    kept, dropping = [], False
    for line in head.splitlines(keepends=True):
        if line[:1] in (b" ", b"\t"):
            if not dropping:
                kept.append(line)
            continue
        dropping = bool(_FILTER_HEADER.match(line))
        if not dropping:
            kept.append(line)
    return b"".join(kept) + sep + body


def email_text(raw: bytes) -> str:
    """Subject and readable body, for duplicate and leak checks only."""
    try:
        msg = email.message_from_bytes(raw, policy=email.policy.default)
        parts = [str(msg.get("subject", ""))]
        for part in msg.walk():
            kind = part.get_content_type()
            if kind not in ("text/plain", "text/html") or part.is_attachment():
                continue
            try:
                text = part.get_content()
            except (LookupError, ValueError, AssertionError):
                text = part.get_payload(decode=True) or b""
                text = text.decode("utf-8", "replace") if isinstance(text, bytes) else str(text)
            if kind == "text/html":
                text = html.unescape(re.sub(r"(?s)<(script|style)\b.*?</\1>|<[^>]+>", " ", text))
            parts.append(text)
        return "\n".join(parts)
    except Exception:       # a broken message is still a message
        return raw.decode("utf-8", "replace")


def read_collections(downloads: Path):
    """(collection, part, label, channel, payload) for every message, in a fixed order."""
    for item in DOWNLOADS:
        path = downloads / item.name
        if item.name.endswith(".txt"):
            continue
        if item.collection == "nazario":
            box = mailbox.mbox(str(path), create=False)
            for key in box.iterkeys():
                yield "nazario", item.name.rsplit("-", 1)[-1], "scam", "email", box.get_bytes(key)
        elif item.collection == "spamassassin":
            part = item.name.removeprefix("20030228_").removesuffix(".tar.bz2")
            with tarfile.open(path, "r:bz2") as archive:
                for member in archive.getmembers():
                    if not member.isfile() or member.name.rsplit("/", 1)[-1] == "cmds":
                        continue
                    data = archive.extractfile(member).read()     # in memory only
                    yield "spamassassin", part, "ordinary", "email", (member.name, data)
        elif item.collection == "uci_sms":
            with zipfile.ZipFile(path) as archive:
                lines = archive.read("SMSSpamCollection").decode("utf-8", "replace").splitlines()
            for line in lines:
                label, _, text = line.partition("\t")
                if text.strip():
                    yield "uci_sms", "all", "spam" if label == "spam" else "ordinary", "sms", text


def _test_texts() -> list[tuple[str, str]]:
    """(where, text) for every message-like text in this repository's tests and samples."""
    found = []
    manifest = ROOT / "tests" / "holdout" / "manifest.jsonl"
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if line.strip():
            found.append(("tests/holdout", json.loads(line)["text"]))
    for path in sorted((ROOT / "tests" / "gate").glob("*.txt")):
        found += [("tests/gate", ln) for ln in path.read_text(encoding="utf-8").splitlines()
                  if ln.strip() and not ln.startswith("#")]
    for folder in (ROOT / "samples", ROOT / "tests"):
        for path in sorted(folder.rglob("*")):
            if path.suffix.lower() in (".eml", ".txt", ".mbox") and path.is_file():
                data = path.read_bytes()
                text = email_text(data) if path.suffix.lower() != ".txt" else data.decode("utf-8", "replace")
                found.append((str(path.relative_to(ROOT).parts[0]), text))
    # Long string literals in the test code: invented and copied messages live there too.
    for path in sorted((ROOT / "tests").rglob("*.py")):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) >= 40:
                found.append(("tests (code)", node.value))
    return found


def _known_texts(paths: list[Path]) -> list[tuple[str, str]]:
    found = []
    for path in paths:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            if line.startswith("{"):
                try:
                    line = json.loads(line).get("text", "")
                except json.JSONDecodeError:
                    pass
            found.append(("known: " + path.name, line))
    return found


def prepare(data: Path, known: list[Path], built_from: list[Path] | None = None,
            tuned_pools: list[Path] | None = None) -> dict:
    downloads = data / "downloads"
    for item in DOWNLOADS:
        path = downloads / item.name
        if not path.exists() or sha256_of(path) != item.sha256:
            raise SystemExit(f"{item.name} is missing or changed. Run: python -m tools.benchmark fetch")

    tests = _test_texts()
    references = tests + _known_texts(known)
    # Any exact match counts, however short: a short text seen in tuning is
    # still not unseen.
    exact = {}
    for where, text in references:
        w = words(text)
        if w:
            exact.setdefault(hashlib.sha256(w.encode()).hexdigest(), where)
    # Only the repository's own texts are looked for inside messages: the
    # --known lists are far longer, so they count when the words are the same.
    sources_of = {}
    for where, text in _known_texts(built_from or []):
        w = words(text)
        if w:
            sources_of.setdefault(hashlib.sha256(w.encode()).hexdigest(), where.removeprefix("known: "))
    tuned_on = {}
    for where, text in _known_texts(tuned_pools or []):
        where = where.removeprefix("known: ")
        if text.startswith("name:"):
            tuned_on.setdefault(text, where)
        elif words(text):
            tuned_on.setdefault(hashlib.sha256(words(text).encode()).hexdigest(), where)
    long_texts = [(where, w) for where, w in ((where, words(t)) for where, t in tests)
                  if len(w) >= SUBSTRING_AT]

    out = data / "prepared"
    out.mkdir(parents=True, exist_ok=True)
    seen: set = set()
    counts: Counter = Counter()
    dropped: Counter = Counter()
    leaked: Counter = Counter()
    rows = []
    kept: Counter = Counter()
    marked: Counter = Counter()
    for collection, part, label, channel, payload in read_collections(downloads):
        key = f"{collection}/{label}"
        counts["read " + key] += 1
        name = ""
        if isinstance(payload, tuple):
            name, payload = payload
        if channel == "email":
            if len(payload) > MAX_EMAIL_BYTES:
                dropped["over 5 MB " + key] += 1
                continue
            payload = strip_filter_headers(payload)
            text = email_text(payload)
        else:
            text = payload
        w = words(text)
        digest = hashlib.sha256(w.encode()).hexdigest()
        if (collection, label, digest) in seen:
            dropped["duplicate " + key] += 1
            continue
        seen.add((collection, label, digest))
        where = exact.get(digest) if w else None
        if where is None and len(w) >= SUBSTRING_AT:
            where = next((name for name, t in long_texts if t in w), None)
        if where is not None:
            leaked[f"{key} in {where}"] += 1
            continue
        number = kept[key]
        kept[key] += 1
        row = {"id": f"{collection}-{label}-{number:05d}", "collection": collection, "part": part,
               "label": label, "channel": channel, "words_sha256": digest}
        if digest in sources_of:
            row["built_from"] = sources_of[digest]
            marked[f"{key} in {sources_of[digest]}"] += 1
        pool = tuned_on.get(digest) or tuned_on.get("name:" + name if name else "")
        if pool:
            row["tuned_on"] = pool
            marked[f"{key} tuned on {pool}"] += 1
        if channel == "email":
            row["raw_b64"] = base64.b64encode(payload).decode()
        else:
            row["text"] = payload
        rows.append(row)

    with (out / "messages.jsonl").open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    summary = {"read": dict(counts), "left_out": dict(dropped), "leaked": dict(leaked),
               "marked": dict(marked), "kept": dict(kept), "reference_texts": len(references),
               "known_files": [p.name for p in known],
               "built_from_files": [p.name for p in built_from or []],
               "tuned_on_files": [p.name for p in tuned_pools or []],
               "collections": COLLECTIONS,
               "downloads": {d.name: d.sha256 for d in DOWNLOADS}}
    (out / "summary.json").write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Prepare the benchmark messages.")
    parser.add_argument("--data", type=Path, default=ROOT / ".benchmark-data")
    parser.add_argument("--known", type=Path, action="append", default=[],
                        help="texts used to tune CatPhish that are not in this repository")
    parser.add_argument("--built-from", type=Path, action="append", default=[],
                        help="texts the fuzzy signatures were made from")
    parser.add_argument("--tuned-on", type=Path, action="append", default=[],
                        help="texts (or name: lines) the rules were checked against while tuned")
    args = parser.parse_args(argv)
    summary = prepare(args.data, args.known, args.built_from, args.tuned_on)
    print(json.dumps({k: summary[k] for k in ("kept", "left_out", "leaked", "marked")}, indent=1))


if __name__ == "__main__":
    sys.exit(main())

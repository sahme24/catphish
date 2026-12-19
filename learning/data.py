"""Labelled examples: where new ones come from, and how they are kept apart
from the messages that judge the models.

New confirmed reports arrive in the registry's inbox folder:

    inbox/scam/<anything>.eml or .txt     one message per file, confirmed scam
    inbox/legit/<anything>.eml or .txt    one message per file, confirmed ordinary
    inbox/<anything>.jsonl                {"text", "label", "channel"?, "source"?} per line

"label" may be scam/phish or legit/ordinary. A file is a full email when it
looks like one (has a From: or Subject: header), otherwise a text message.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import asdict, dataclass
from pathlib import Path

LABELS = {"scam": "scam", "phish": "scam", "legit": "legit", "ordinary": "legit", "ham": "legit"}
MAX_FILE_BYTES = 2 * 1024 * 1024
CHECK_SHARE = 5          # 1 in CHECK_SHARE examples is kept back to check models, never trained on
_HEADER = re.compile(r"^(from|subject|to|date|received|return-path|message-id)\s*:", re.I | re.M)


@dataclass
class Example:
    text: str            # what the models read: subject and body for email, the text for sms
    label: str           # scam | legit
    channel: str         # email | sms
    source: str          # where it came from: inbox, seed:<file>, ...
    added: str = ""      # the run that added it (YYYY-MM-DD)
    private: bool = True # from someone's own mail or report: stricter word rules

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.text)

    @property
    def held_back(self) -> bool:
        """In the private check set: used to judge models, never to train them."""
        return int(self.fingerprint[:8], 16) % CHECK_SHARE == 0


def fingerprint(text: str) -> str:
    """The same for copies that differ only in case, spacing or invisible marks."""
    folded = unicodedata.normalize("NFKC", text).casefold()
    folded = re.sub(r"[\u00ad\u200b-\u200f\u2060\ufeff]", "", folded)
    return hashlib.sha256(" ".join(folded.split()).encode()).hexdigest()


def message_text(raw: str, channel: str) -> str:
    """What every model in the loop reads, built the same way the live scan
    does (local_llm.case_text): the subject, then the readable body."""
    if channel != "email":
        return raw.strip()
    from threadline.excerpt import excerpt
    from threadline.parser import parse_email
    email = parse_email(raw)
    return (email.subject + "\n" + excerpt(email.body_seen or email.body_text)).strip()


def _channel_of(raw: str) -> str:
    return "email" if _HEADER.search(raw[:4000]) else "sms"


def read_inbox(inbox: Path, today: str) -> tuple[list[Example], list[Path], list[str]]:
    """(examples, the files they came from, problems). Bad files are reported,
    not fatal: one odd file must not stop the week's learning."""
    examples, used, problems = [], [], []
    if not inbox.is_dir():
        return examples, used, problems
    for label_dir in ("scam", "legit"):
        folder = inbox / label_dir
        if not folder.is_dir():
            continue
        for path in sorted(folder.iterdir()):
            if not path.is_file() or path.name.startswith("."):
                continue
            if path.stat().st_size > MAX_FILE_BYTES:
                problems.append(f"{path.name}: too large, skipped")
                continue
            raw = path.read_text(encoding="utf-8", errors="replace")
            channel = _channel_of(raw)
            text = message_text(raw, channel)
            if len(text.split()) < 3:
                problems.append(f"{path.name}: almost no words, skipped")
                continue
            examples.append(Example(text, label_dir, channel, "inbox", today))
            used.append(path)
    for path in sorted(inbox.glob("*.jsonl")):
        bad = 0
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                label = LABELS[str(row["label"]).lower()]
                raw = str(row["text"])
            except (ValueError, KeyError, TypeError):
                bad += 1
                continue
            channel = row.get("channel") if row.get("channel") in ("email", "sms") else _channel_of(raw)
            text = message_text(raw, channel) if channel == "email" and _HEADER.search(raw[:4000]) else raw.strip()
            if len(text.split()) >= 3:
                examples.append(Example(text, label, channel, str(row.get("source") or "inbox")[:40], today,
                                        bool(row.get("private", True))))
        if bad:
            problems.append(f"{path.name}: {bad} lines without a text and a known label, skipped")
        used.append(path)
    return examples, used, problems


def load_pool(path: Path) -> list[Example]:
    if not path.exists():
        return []
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [Example(**row) for row in rows]


def save_pool(path: Path, pool: list[Example]) -> None:
    tmp = path.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        for example in pool:
            f.write(json.dumps(asdict(example), ensure_ascii=False) + "\n")
    tmp.chmod(0o600)
    tmp.replace(path)


def merge(pool: list[Example], new: list[Example], banned: set[str]) -> tuple[list[Example], dict]:
    """Add new examples to the pool. Drops copies, anything in the held-out
    set (`banned` fingerprints), and both sides of a conflict: when the same
    message arrives with the other label, the newer confirmation wins."""
    by_print = {e.fingerprint: e for e in pool}
    counts = {"added": 0, "copies": 0, "held_out_set": 0, "relabelled": 0}
    for example in new:
        key = example.fingerprint
        if key in banned:
            counts["held_out_set"] += 1
            continue
        old = by_print.get(key)
        if old is None:
            counts["added"] += 1
        elif old.label != example.label:
            counts["relabelled"] += 1
        else:
            counts["copies"] += 1
            continue
        by_print[key] = example
    return list(by_print.values()), counts

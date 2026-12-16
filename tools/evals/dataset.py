"""Reads the frozen, labelled set. Never writes to it."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

SPLITS = ("dev", "hidden")
_ALLOWED = {"channel": ("email", "sms"), "label": ("phish", "legit"),
            "difficulty": ("easy", "medium", "hard"), "split": SPLITS}


class SetError(Exception):
    """The set can't be used as it is. Never names a hidden sample."""


@dataclass
class Sample:
    id: str
    path: Path
    channel: str
    label: str
    source: str
    difficulty: str
    synthetic: bool
    group: str
    split: str
    sha256: str

    def read(self) -> bytes:
        name = "a hidden sample" if self.split == "hidden" else "sample " + self.id
        try:
            data = self.path.read_bytes()
        except OSError:
            raise SetError(name + " can't be read") from None
        if hashlib.sha256(data).hexdigest() != self.sha256:
            raise SetError(name + " changed since the set was frozen (wrong sha256)")
        return data


@dataclass
class Loaded:
    samples: list[Sample]
    manifest_sha: str
    duplicates_left_out: int = 0
    notes: list[str] = field(default_factory=list)


def _sample(row, number: int, root: Path) -> Sample:
    # A line number, not an id: the row may belong to the hidden split.
    where = f"manifest line {number}"
    if type(row) is not dict:
        raise SetError(where + " is not a JSON object")
    for name in ("id", "path", "source", "sha256"):
        if type(row.get(name)) is not str or row[name] == "":
            raise SetError(f"{where}: {name} must be text")
    for name, allowed in _ALLOWED.items():
        if row.get(name) not in allowed:
            raise SetError(f"{where}: {name} must be one of {', '.join(allowed)}")
    if type(row.get("synthetic")) is not bool:
        raise SetError(where + ": synthetic must be true or false")
    path = (root / row["path"]).resolve()
    if not path.is_relative_to(root):
        raise SetError(where + ": path leaves the set folder")
    return Sample(id=row["id"], path=path, channel=row["channel"], label=row["label"],
                  source=row["source"], difficulty=row["difficulty"],
                  synthetic=row["synthetic"], split=row["split"],
                  group=str(row.get("dupe_group") or "id:" + row["id"]),
                  sha256=row["sha256"].lower())


def _fair_order(samples: list[Sample]) -> list[Sample]:
    """A fixed order that takes turns between the kinds of message, so a
    --limit or an empty budget still leaves a mix, and every model meets the
    same messages first."""
    kinds: dict[tuple, list[Sample]] = {}
    for sample in sorted(samples, key=lambda s: hashlib.sha256(s.id.encode()).digest()):
        kinds.setdefault((sample.synthetic, sample.channel, sample.label), []).append(sample)
    ordered = []
    queues = [kinds[kind] for kind in sorted(kinds)]
    for turn in range(max((len(q) for q in queues), default=0)):
        ordered += [q[turn] for q in queues if turn < len(q)]
    return ordered


def load(folder: Path, split: str, public_sources: list[str] | None = None) -> Loaded:
    root = folder.resolve()
    try:
        raw = (root / "manifest.jsonl").read_bytes()
    except OSError:
        raise SetError(f"no readable manifest.jsonl in {root}") from None
    everything = []
    for number, line in enumerate(raw.decode("utf-8").splitlines(), 1):
        if line.strip() == "":
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            raise SetError(f"manifest line {number} is not JSON") from None
        everything.append(_sample(row, number, root))
    if len({s.id for s in everything}) != len(everything):
        raise SetError("the manifest uses the same id twice")

    notes = []
    groups = {name: {s.group for s in everything if s.split == name} for name in SPLITS}
    shared = len(groups["dev"] & groups["hidden"])
    if shared:
        notes.append(f"WARNING: {shared} group(s) of near-identical messages are in both "
                     "the dev and hidden splits, so the hidden split is not a clean test.")

    chosen = [s for s in everything if s.split == split]
    if public_sources is not None:
        known = {s.source for s in everything}
        unknown = [name for name in public_sources if name not in known]
        if unknown:
            raise SetError("no such source in the set: " + ", ".join(unknown))
        kept = [s for s in chosen if s.source in public_sources]
        notes.append(f"{len(chosen) - len(kept)} message(s) kept back: their source is not "
                     "in --public-sources.")
        chosen = kept

    # Near-identical messages would count the same evidence twice and make
    # the intervals look tighter than they are.
    ordered, seen = [], set()
    for sample in _fair_order(chosen):
        if sample.group not in seen:
            seen.add(sample.group)
            ordered.append(sample)
    if not ordered:
        raise SetError("no messages to test")
    return Loaded(ordered, hashlib.sha256(raw).hexdigest(), len(chosen) - len(ordered), notes)

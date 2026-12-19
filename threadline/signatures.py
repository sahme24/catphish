"""Fuzzy signatures: is this message a close copy of a scam we already know?

Scam campaigns send the same text to thousands of people, changing a name, a
link or a number each time. This check keeps a fingerprint of known scam
messages and asks whether a new message shares most of its three-word runs
with one of them. Links, numbers and addresses are left out, so a new link
doesn't hide an old campaign.

It is the safest of the extra signals, so it only fires on a close copy:

- the message must have at least MIN_RUNS distinct three-word runs, so short
  chat ("ok see you at noon") is never compared;
- it must share at least MATCH_AT of its runs with one known scam (Jaccard);
- and it must be closer to that scam than to any known ordinary message by
  more than MARGIN, so common phrasing ("your order has shipped") never counts.

The fingerprints are hashes of word runs, never the messages themselves. The
data comes from openly licensed scam collections listed in
docs/base-models.md, and nothing a person scans is ever added to it.
"""

from __future__ import annotations

import base64
import json
import re
import zlib
from array import array
from bisect import bisect_left
from collections import Counter
from functools import cache
from itertools import accumulate
from math import ceil
from pathlib import Path

from .models import WARN, Finding

DATA = Path(__file__).with_name("patterns") / "known_scams.json"

MIN_RUNS = 6
MATCH_AT = 0.75
MARGIN = 0.10
MAX_CHARS = 1000      # a copied campaign shows at the start; this also bounds the work
WEIGHT = 20           # a near copy of a known scam is worth a warning on its own

# Left out before comparing: links, addresses, anything with a digit, and the
# <URL> style placeholders some collections put in place of private details.
_LEAVE_OUT = (r"<[a-z_ ]{2,20}>|(?:https?://|www\.)\S+|\S+@\S+|"
              r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}(?:/\S*)?|\S*\d\S*")
_WORD = r"[^\W\d_]+"


def words(text: str) -> list[str]:
    cut = text[:MAX_CHARS].lower().replace("\u2019", "'").replace("'", "")
    return re.findall(_WORD, re.sub(_LEAVE_OUT, " ", cut))


def runs(text: str) -> frozenset[int]:
    """The message as a set of hashed three-word runs."""
    found = words(text)
    return frozenset(zlib.crc32(" ".join(found[i:i + 3]).encode("utf-8"))
                     for i in range(len(found) - 2))


def similarity(a: frozenset[int], b: frozenset[int]) -> float:
    common = len(a & b)
    return common / (len(a) + len(b) - common) if common else 0.0


# ------------------------------------------------------------------ the data

def _pack(groups: list[frozenset[int]]) -> dict:
    sizes = array("H", [len(g) for g in groups])
    flat = array("I", [h for g in groups for h in sorted(g)])
    return {"count": len(groups),
            "sizes": base64.b64encode(zlib.compress(sizes.tobytes(), 9)).decode("ascii"),
            "runs": base64.b64encode(zlib.compress(flat.tobytes(), 9)).decode("ascii")}


def _unpack(packed: dict) -> tuple[array, array]:
    sizes = array("H", zlib.decompress(base64.b64decode(packed["sizes"])))
    flat = array("I", zlib.decompress(base64.b64decode(packed["runs"])))
    if len(sizes) != packed["count"] or sum(sizes) != len(flat):
        raise ValueError("known scam data does not add up")
    return sizes, flat


def build(scams: list[str], ordinary: list[str], version: str) -> dict:
    """The data file from licensed message collections. Only fingerprints are
    kept, and near copies of a scam already in the file are skipped."""
    kept: list[frozenset[int]] = []
    index = _Index([])
    for text in scams:
        found = runs(text)
        if len(found) < MIN_RUNS or index.best(found) >= MATCH_AT:
            continue
        kept.append(found)
        index.add(found)
    plain = [found for found in map(runs, ordinary) if len(found) >= MIN_RUNS]
    return {"version": version, "scam": _pack(kept), "ordinary": _pack(plain)}


class _Index:
    """Finds the closest fingerprint by counting shared runs, so a message is
    compared only with the known messages that share at least one run."""

    def __init__(self, groups: list[frozenset[int]]):
        self.groups: list[frozenset[int]] = []
        self.where: dict[int, list[int]] = {}
        for group in groups:
            self.add(group)

    def add(self, group: frozenset[int]) -> None:
        number = len(self.groups)
        self.groups.append(group)
        for h in group:
            self.where.setdefault(h, []).append(number)

    def best(self, found: frozenset[int]) -> float:
        shared = Counter(n for h in found for n in self.where.get(h, ()))
        return max((common / (len(found) + len(self.groups[n]) - common)
                    for n, common in shared.items()), default=0.0)

    def __len__(self) -> int:
        return len(self.groups)


class _Packed:
    """The known messages in flat arrays (about 3 MB for the server to hold).

    Finding the closest one uses two standard shortcuts, so a scan compares
    the message with a handful of known messages rather than all of them:

    - size: a set can only reach similarity t with sets between t and 1/t
      times its size, so a long email is never compared with a short text;
    - rare runs first: two sets that reach t must share one of the message's
      len - ceil(t * len) + 1 rarest runs, so only those are looked up.
    """

    def __init__(self, sizes: array, flat: array):
        self.sizes = sizes
        self.starts = array("I", accumulate(sizes, initial=0))
        self.flat = flat
        self.largest = max(sizes, default=0)
        self.keys = array("Q", sorted(h << 32 | n for n in range(len(sizes))
                                      for h in flat[self.starts[n]:self.starts[n + 1]]))

    def _span(self, h: int) -> tuple[int, int]:
        return (bisect_left(self.keys, h << 32),
                bisect_left(self.keys, (h + 1) << 32))

    def best(self, found: frozenset[int], least: float) -> float:
        """The closest similarity at or above `least`, else 0."""
        size = len(found)
        if not size or size * least > self.largest:
            return 0.0
        spans = sorted((self._span(h) for h in found), key=lambda s: s[1] - s[0])
        low, high = least * size, size / least
        candidates = set()
        for start, end in spans[:size - ceil(least * size) + 1]:
            for at in range(start, end):
                n = self.keys[at] & 0xFFFFFFFF
                if low <= self.sizes[n] <= high:
                    candidates.add(n)
        best = 0.0
        for n in candidates:
            common = len(found.intersection(self.flat[self.starts[n]:self.starts[n + 1]]))
            best = max(best, common / (size + self.sizes[n] - common))
        return best if best >= least else 0.0

    def __len__(self) -> int:
        return len(self.sizes)


@cache
def _known() -> tuple[str, _Packed, _Packed]:
    data = json.loads(DATA.read_text(encoding="utf-8"))
    return (str(data["version"]), _Packed(*_unpack(data["scam"])),
            _Packed(*_unpack(data["ordinary"])))


def available() -> bool:
    try:
        _known()
    except (OSError, ValueError, KeyError, TypeError):
        return False
    return True


def match(text: str) -> dict | None:
    """{"scam", "ordinary", "copy"}: the closest known scam and ordinary
    message (0 when none comes near), and whether it counts as a copy. None
    when the message is too short to compare."""
    found = runs(text)
    if len(found) < MIN_RUNS:
        return None
    _, scams, plain = _known()
    scam = scams.best(found, MATCH_AT)
    # The ordinary side only matters when it could cancel a match.
    ordinary = plain.best(found, scam - MARGIN) if scam else 0.0
    return {"scam": round(scam, 4), "ordinary": round(ordinary, 4),
            "copy": scam >= MATCH_AT and scam > ordinary + MARGIN}


def known_count() -> int:
    return len(_known()[1])


def findings(text: str) -> tuple[list[Finding], bool]:
    """The finding for a close copy, and whether the message could be compared."""
    result = match(text)
    if result is None:
        return [], False
    if not result["copy"]:
        return [], True
    share = int(result["scam"] * 100)
    return [Finding(
        WARN, "Close copy of a known scam message",
        f"About {share}% of its wording matches a scam message already reported "
        "elsewhere, with only names, links or numbers changed. Scam campaigns "
        "send the same text to many people.", weight=WEIGHT, category="signature")], True

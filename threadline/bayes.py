"""Our own word model (the "Bayes" piece), loaded from outside the repository.

A naive Bayes model, trained on labelled scam and ordinary messages, gives a
score from 0 to 1 for how much a message's words look like a scam. The first
one is trained on the owner's own mail and public scam collections (see
docs/base-models.md). On ordinary mail from senders it never saw it flagged
1.7%, but it caught only about half of recent scam emails, so it is capped:

- it adds points only when the other checks on their own already reached
  the warning line, and never more than base_models.CAPPED_TOTAL;
- so it can't flag anything, however high it scores: it can only make a
  warning stronger (base_models.py has the measurements).

The model is never in this repository: it is derived from private mail. The
server reads it from the path in REPORTIT_BAYES_MODEL, put there by a private
deploy step, and works without it (the check is then listed as not set up).
The file is only read, never written, so nothing anyone scans is learned
from. To switch or roll back, replace the file; it is read again when it
changes.

The file is the lab's local_model format, version 1 (feat/shadow-detection):

    {"version": 1, "key": "<hex>", "weights": {"bayes": [bias, {"<hash>": weight}],
     "logistic": [...]}, "templates": [], "examples": []}

Only "bayes" is used. A message is normalized (normalize.py), cut into words
with links, addresses and numbers masked, and each word is hashed with
BLAKE2b keyed with "key" (12 bytes, hex). The score is
sigmoid(bias + sum of the weights of the words in the table).
"""

from __future__ import annotations

import hashlib
import json
import math
import os
from functools import lru_cache
from pathlib import Path

from .models import INFO, WARN, Finding
from .normalize import normalize, tokens

SETTING = "REPORTIT_BAYES_MODEL"
MAX_BYTES = 32 * 1024 * 1024
FLAG_AT = 0.5        # the cut-off the model was measured at
MIN_WORDS = 4        # "ok see you" is too little to judge
WEIGHT = 10


def model_path() -> Path | None:
    value = os.environ.get(SETTING, "").strip()
    return Path(value) if value else None


@lru_cache(maxsize=1)
def _load(path: str, stamp: tuple) -> dict:
    with open(path, "rb") as f:
        data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("model file too large")
    model = json.loads(data)
    if model.get("version") != 1:
        raise ValueError("unsupported model version")
    bias, weights = model["weights"]["bayes"]
    if not isinstance(weights, dict) or not weights:
        raise ValueError("model has no weights")
    return {"key": bytes.fromhex(model["key"]), "bias": float(bias), "weights": weights,
            "words": len(weights)}


def load() -> dict | None:
    """The model, or None when this server has none. A broken file raises."""
    path = model_path()
    if path is None:
        return None
    stat = path.stat()
    return _load(str(path), (stat.st_mtime_ns, stat.st_size, stat.st_ino))


def score(model: dict, subject: str, body: str) -> float | None:
    words = set(tokens(normalize(body, "", subject).text))
    if len(words) < MIN_WORDS:
        return None
    key, weights = model["key"], model["weights"]
    known = [weights[d] for d in (hashlib.blake2b(word.encode(), key=key, digest_size=12)
                                  .hexdigest() for word in words) if d in weights]
    if not known:
        return None     # none of its words were in training: no opinion
    total = model["bias"] + sum(known)
    return 1 / (1 + math.exp(-max(-50.0, min(50.0, total))))


def findings(value: float, flagged: bool) -> list[Finding]:
    """What the model's score adds. `flagged` says the other checks already
    reached the warning line, which is the only way the model adds points."""
    if value < FLAG_AT:
        return []
    if flagged:
        return [Finding(WARN, "Words look like known scams",
                        "Our word model, trained on labelled scam and ordinary mail, says "
                        "the words look like a scam. It only counts when our other checks "
                        "already found enough for a warning.", weight=WEIGHT, category="model")]
    return [Finding(INFO, "Words a little like known scams",
                    "Our word model leans towards scam, but our other checks didn't find "
                    "enough for a warning, and on its own it flags too many ordinary "
                    "messages, so it added nothing.", category="model")]

"""Train the word model (naive Bayes) in the file format the live scan reads.

The format is the lab's local_model version 1, the one threadline/bayes.py
(branch feat/live-detection) loads from REPORTIT_BAYES_MODEL:

    {"version": 1, "key": "<hex>", "weights": {"bayes": [bias, {"<hash>": weight}],
     "logistic": [0.0, {}]}, "templates": [], "examples": [], "tokenizer": "..."}

Words are hashed with BLAKE2b under a random key, so the file holds no plain
words. A score is sigmoid(bias + sum of the weights of the distinct words a
message has), over the words the live scan's tokenizer gives. That tokenizer
is threadline.normalize; until it is on this branch a close stand-in is used,
and a model made with the stand-in is marked so and never served live.

Privacy, as in the first owner-mail model: a word from private mail shapes a
weight only if it is in at least PRIVATE_MIN_DOCS private messages.
"""

from __future__ import annotations

import hashlib
import math
import re
import secrets
import unicodedata
from collections import Counter

from .data import Example

LIVE_TOKENIZER = "threadline.normalize"
MIN_WORDS = 4
PRIVATE_MIN_DOCS = 5
MIN_DOCS = 2
MAX_WORDS = 60_000
SMOOTHING = 1.0

try:  # the live scan's own words, when that branch is in
    from threadline.normalize import normalize as _normalize  # type: ignore
    from threadline.normalize import tokens as _tokens  # type: ignore
    TOKENIZER = LIVE_TOKENIZER
except ImportError:  # pragma: no cover - depends on what is merged
    _normalize = None
    TOKENIZER = "stand-in-1"
    _VARIABLE = re.compile(r"https?://\S+|[\w.+-]{1,128}@[\w.-]+|\d+(?:[.,]\d+)*")

    def _tokens(text: str) -> list[str]:
        def mask(match):
            s = match[0]
            return " url " if "://" in s else " email " if "@" in s else " number "
        return [w[:64] for w in re.findall(r"\w+", _VARIABLE.sub(mask, text))][:2048]


def words(text: str) -> set[str]:
    """The distinct words of a message, as the live scan sees them. `text` is
    data.message_text: the subject on the first line, then the body."""
    subject, _, body = text.partition("\n")
    if _normalize is not None:
        flat = _normalize(body, "", subject).text
    else:
        flat = " ".join(unicodedata.normalize("NFKC", subject + " " + body).casefold().split())
    return set(_tokens(flat))


def train(examples: list[Example], seed_key: bytes | None = None) -> dict:
    """A balanced naive Bayes over word presence. Balanced: the bias is 0, so
    having far more ordinary mail than scams doesn't drown the scams."""
    key = seed_key or secrets.token_bytes(16)
    docs = {"scam": 0, "legit": 0}
    seen = {"scam": Counter(), "legit": Counter()}
    private_docs = Counter()
    for example in examples:
        ws = words(example.text)
        if not ws:
            continue
        docs[example.label] += 1
        seen[example.label].update(ws)
        if example.private:
            private_docs.update(ws)
    if not docs["scam"] or not docs["legit"]:
        raise ValueError("training needs at least one scam and one ordinary message")

    weights = {}
    for word in set(seen["scam"]) | set(seen["legit"]):
        s, g = seen["scam"][word], seen["legit"][word]
        if s + g < MIN_DOCS:
            continue
        if private_docs[word] and private_docs[word] < PRIVATE_MIN_DOCS and s + g - private_docs[word] < MIN_DOCS:
            continue    # mostly from private mail, and too rare there to be safe
        p_s = (s + SMOOTHING) / (docs["scam"] + 2 * SMOOTHING)
        p_g = (g + SMOOTHING) / (docs["legit"] + 2 * SMOOTHING)
        weight = math.log(p_s / p_g)
        if abs(weight) > 0.05:
            weights[word] = (weight, s + g)
    keep = sorted(weights, key=lambda w: abs(weights[w][0]) * math.log1p(weights[w][1]), reverse=True)
    keep = keep[:MAX_WORDS]
    table = {_hash(word, key): round(weights[word][0], 4) for word in keep}
    # Many weak words add up. Spread the evidence so a typical message isn't
    # pushed to 0 or 1 by length alone.
    scale = 1.0 / math.sqrt(max(1.0, _median_known(examples, set(keep))))
    table = {h: round(w * scale * 4, 4) for h, w in table.items()}
    return {"version": 1, "key": key.hex(), "tokenizer": TOKENIZER,
            "weights": {"bayes": [0.0, table], "logistic": [0.0, {}]},
            "templates": [], "examples": [],
            "trained_on": dict(docs)}


def _median_known(examples: list[Example], vocab: set[str]) -> float:
    counts = sorted(len(words(e.text) & vocab) for e in examples[:2000])
    return float(counts[len(counts) // 2]) if counts else 1.0


def _hash(word: str, key: bytes) -> str:
    return hashlib.blake2b(word.encode(), key=key, digest_size=12).hexdigest()


def score(model: dict, text: str) -> float | None:
    """Same arithmetic as the live threadline/bayes.py score()."""
    ws = words(text)
    if len(ws) < MIN_WORDS:
        return None
    key = bytes.fromhex(model["key"])
    bias, table = model["weights"]["bayes"]
    known = [table[h] for h in (_hash(w, key) for w in ws) if h in table]
    if not known:
        return None
    total = float(bias) + sum(known)
    return 1 / (1 + math.exp(-max(-50.0, min(50.0, total))))

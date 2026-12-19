"""Judge a model version: on the repository's held-out set (through the eval
gate's own code) and on the private check set (held_back examples).

Two questions, both answered with the gate's thresholds and judge():

1. Promote? A candidate goes live only if, on BOTH sets, it flags no more
   ordinary messages than the live version, misses no scam the live version
   caught, and is better somewhere (catches more, flags fewer, or, on a tie,
   a lower Brier score by at least BRIER_MARGIN). And the live scan with the
   candidate added at capped weight must still pass the eval gate.
2. Full weight? Only if the scan with the model at full weight passes the
   eval gate and the model alone flags at most FULL_MAX_FALSE_ALARMS of the
   private ordinary check messages. Until then it stays capped.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path

from threadline.local_llm import added_points

from .data import Example, message_text

ROOT = Path(__file__).resolve().parent.parent
FLAG_AT = 0.5
BRIER_MARGIN = 0.005
FULL_MAX_FALSE_ALARMS = 0.02


def _gate():
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import eval_gate
    finally:
        sys.path.remove(str(ROOT / "tools"))
    return eval_gate


@dataclass
class Holdout:
    rows: list[dict]               # the gate's rows: id, label, channel, text
    texts: dict[str, str]          # id -> what the models read
    sha: str
    baseline: dict
    rules: dict | None = None      # the gate's summary for the rules alone, with scores

    @property
    def examples(self) -> list[tuple[str, str]]:
        return [(r["id"], r["label"]) for r in self.rows]


def load_holdout(run_rules: bool = True) -> Holdout:
    import json
    gate = _gate()
    rows, sha = gate.load_manifest()
    texts = {r["id"]: message_text(r["text"], r["channel"]) for r in rows}
    baseline = json.loads(gate.BASELINE.read_text(encoding="utf-8"))
    rules = gate.run(rows) if run_rules else None
    return Holdout(rows, texts, sha, baseline, rules)


@dataclass
class Metrics:
    scams: int = 0
    legit: int = 0
    caught: list[str] = field(default_factory=list)
    flagged: list[str] = field(default_factory=list)       # ordinary messages flagged
    brier: float = 0.0
    no_opinion: int = 0

    def as_dict(self) -> dict:
        return {"scams": self.scams, "legit": self.legit, "caught": len(self.caught),
                "false_alarms": len(self.flagged), "brier": round(self.brier, 4),
                "no_opinion": self.no_opinion}


def metrics(items: list[tuple[str, str]], probs: dict[str, float | None]) -> Metrics:
    m = Metrics()
    total = 0.0
    for key, label in items:
        p = probs.get(key)
        if p is None:
            m.no_opinion += 1
        truth = 1.0 if label == "scam" else 0.0
        total += ((0.5 if p is None else p) - truth) ** 2
        flagged = p is not None and p >= FLAG_AT
        if label == "scam":
            m.scams += 1
            if flagged:
                m.caught.append(key)
        else:
            m.legit += 1
            if flagged:
                m.flagged.append(key)
    m.brier = total / max(1, len(items))
    return m


def check_items(pool: list[Example]) -> tuple[list[tuple[str, str]], dict[str, str]]:
    """The private check set as (key, label) and key -> text."""
    held = [e for e in pool if e.held_back]
    return [(e.fingerprint, e.label) for e in held], {e.fingerprint: e.text for e in held}


def beats(new: Metrics, old: Metrics) -> tuple[bool, str]:
    """May `new` replace `old` on one set? (verdict, why)."""
    if len(new.flagged) > len(old.flagged):
        return False, f"more false alarms ({len(new.flagged)} vs {len(old.flagged)})"
    lost = sorted(set(old.caught) - set(new.caught))
    if lost:
        return False, f"misses {len(lost)} scams the live version caught"
    if len(new.caught) > len(old.caught):
        return True, f"catches more ({len(new.caught)} vs {len(old.caught)})"
    if len(new.flagged) < len(old.flagged):
        return True, f"fewer false alarms ({len(new.flagged)} vs {len(old.flagged)})"
    if new.brier < old.brier - BRIER_MARGIN:
        return True, f"same counts, surer (Brier {new.brier:.4f} vs {old.brier:.4f})"
    return False, "no better than the live version"


def decide(new_sets: dict[str, Metrics], old_sets: dict[str, Metrics] | None) -> tuple[bool, list[str]]:
    """Promote only when no set gets worse and at least one gets better."""
    if old_sets is None:
        return False, ["nothing live to compare with: adopt a first version by hand (weekly.py adopt)"]
    reasons, better = [], False
    for name, new in new_sets.items():
        old = old_sets.get(name)
        if old is None or (new.scams + new.legit) == 0:
            continue
        ok, why = beats(new, old)
        reasons.append(f"{name}: {why}")
        if not ok and not why.startswith(("no better", "same")):
            return False, reasons
        better = better or ok
    return better, reasons


def gate_with_model(holdout: Holdout, probs: dict[str, float | None], mode: str) -> list[str]:
    """The eval gate's verdict on the live scan with this model added in
    `mode`, using the same rule the live scan uses (local_llm.added_points).
    Empty means it passes."""
    gate = _gate()
    rules = holdout.rules
    if rules is None:
        raise ValueError("the held-out set was loaded without the rules' scores")
    results = {}
    for row in holdout.rows:
        base = rules["scores"][row["id"]]
        results[row["id"]] = {"label": row["label"], "ms": 0.0,
                              "score": min(100, base + added_points(base, probs.get(row["id"]), mode))}
    now = gate.summarise(results, rules["thresholds"])
    now["network_attempts"] = []
    return gate.judge(now, holdout.baseline, holdout.sha)


def earns_full_weight(holdout: Holdout, probs: dict, check: Metrics) -> tuple[bool, list[str]]:
    problems = gate_with_model(holdout, probs, "full")
    if check.legit and len(check.flagged) / check.legit > FULL_MAX_FALSE_ALARMS:
        problems.append(f"alone it flags {len(check.flagged)} of {check.legit} private ordinary "
                        f"check messages (limit {FULL_MAX_FALSE_ALARMS:.0%})")
    if not check.legit:
        problems.append("no private ordinary check messages yet")
    return not problems, problems

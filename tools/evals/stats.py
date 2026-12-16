"""The few statistics the reports need, without a new dependency."""

from __future__ import annotations

import math

Z95 = 1.959963984540054


def wilson(wrong: float, total: int) -> tuple[float, float] | None:
    """95% interval for a rate. `wrong` may be a fraction when a message was
    right in some runs and wrong in others: one message is still one piece of
    evidence, however many times it was run."""
    if total == 0:
        return None
    rate = wrong / total
    spread = Z95 * Z95 / total
    middle = (rate + spread / 2) / (1 + spread)
    half = Z95 * math.sqrt(rate * (1 - rate) / total + spread / (4 * total)) / (1 + spread)
    return max(0.0, middle - half), min(1.0, middle + half)


def paired_difference(only_old: int, only_new: int, total: int) -> tuple[float, float] | None:
    """95% interval for (new rate - old rate) on the same messages, by the
    Bonett-Price method, which holds up on small samples. `only_old` is how
    many messages only the old model got wrong, `only_new` the reverse."""
    if total == 0:
        return None
    old = (only_old + 1) / (total + 2)
    new = (only_new + 1) / (total + 2)
    gap = new - old
    half = Z95 * math.sqrt((old + new - gap * gap) / (total + 2))
    return max(-1.0, gap - half), min(1.0, gap + half)


def percentile(values: list[float], share: float) -> float | None:
    """Nearest-rank percentile: always a value that was really measured."""
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, math.ceil(share * len(ordered)) - 1)]

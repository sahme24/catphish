"""Which of many names stand somewhere in a text, found just as `in` finds them, without reading a
long text again for each name."""

from __future__ import annotations

import re
from array import array

# Up to this many names are each looked for on their own. More are found together in one reading.
_MOST_ALONE = 100
# How many letters of names at most are found together, the shortest names first. Far more than an
# email needs. The rest, longer than any real site's name, are each looked for on their own.
_MOST_TOGETHER = 600_000


def names_in(names: list[str], text: str) -> set[str]:
    """The names that stand somewhere in the text."""
    if len(names) <= _MOST_ALONE:
        return {name for name in names if name in text}
    letters = set().union(*names)
    if not letters:
        return set(names)       # an empty name stands in any text
    # A name can only stand inside a stretch of its own letters, so each different stretch is read once.
    # Letters past ASCII all count as a name's, so the pattern stays short whatever the names hold.
    plain = re.escape("".join(sorted(letter for letter in letters if letter < "\x80")))
    stretches = {m.group() for m in re.finditer(f"[{plain}\x80-\U0010ffff]+" if max(letters) >= "\x80"
                                                 else f"[{plain}]+", text)}
    by_length, size, together = sorted(names, key=len), 0, 0
    for name in by_length:
        size += len(name)
        if size > _MOST_TOGETHER:
            break
        together += 1
    return _found_together(by_length[:together], stretches) | {name for name in by_length[together:] if name in text}


def _found_together(names: list[str], stretches: set[str]) -> set[str]:
    """Which of the names stand in the stretches, found in one reading of each (Aho-Corasick).
    The names make a tree of places, one place for each start of a name. For every place, `kids`
    holds the letters that lead on from it, `first` the place the first of them leads to, and
    `back` the place of the longest end of it that is also the start of a name."""
    names = sorted(set(names))
    kids, first, back, ends = [""], array("i", [0]), array("i", [0]), {}
    at, live, depth = [0] * len(names), range(len(names)), 0
    # One letter of every name at a time, so a place's shorter ends already have their own places.
    while live:
        going, before, after = [], -1, ""
        for i in live:
            name = names[i]
            if len(name) == depth:
                ends[at[i]] = name
                continue
            place, letter = at[i], name[depth]
            if place != before or letter != after:
                # A new place. The names are in order, so all the letters after a place come together.
                if place != before:
                    first[place] = len(kids)
                kids[place] += letter
                end = 0
                if place:
                    end = back[place]
                    while end and letter not in kids[end]:
                        end = back[end]
                    end = first[end] + kids[end].index(letter) if letter in kids[end] else 0
                kids.append("")
                first.append(0)
                back.append(end)
                before, after = place, letter
            at[i] = first[place] + kids[place].index(letter)
            going.append(i)
        live, depth = going, depth + 1
    reached = bytearray(len(kids))
    reached[0] = 1
    for stretch in stretches:
        place = 0
        for letter in stretch:
            while place and letter not in kids[place]:
                place = back[place]
            step = kids[place].find(letter)
            place = first[place] + step if step >= 0 else 0
            reached[place] = 1
    # A place reached also reaches every shorter end of it. Later places are never nearer the root.
    for place in range(len(kids) - 1, 0, -1):
        if reached[place]:
            reached[back[place]] = 1
    return {name for place, name in ends.items() if reached[place]}

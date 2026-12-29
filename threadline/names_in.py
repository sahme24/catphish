"""Which of many names stand somewhere in a text, found just as `in` finds them, without reading a
long text again for each name."""

from __future__ import annotations

from array import array

# Up to this many names are each looked for on their own. More are found together in one reading.
_MOST_ALONE = 100
# How many letters of names at most are found together, the shortest names first. Far more than an
# email needs: a thousand sites of 300 letters. The rest, longer than any real site's name, are
# each looked for on their own.
_MOST_TOGETHER = 300_000
# A longer name is always looked for on its own: a search for a long name skips through a text
# quickly, and a long name would take far more room together than its text does.
_LONGEST_TOGETHER = 300
# A letter beyond the first 256 takes this much more room, the first time it comes.
_WIDE_LETTER = 8


class Names:
    """Names to look for in texts. Each text is read once for all of them."""

    def __init__(self, names: list[str], room: int = _MOST_TOGETHER):
        """`room` is how many letters at most are found together, such as a part of the text the
        names are looked for in, so that finding them never takes much more room than the text."""
        self._alone, self._together = list(dict.fromkeys(names)), None
        if len(self._alone) > _MOST_ALONE:
            by_length, size, together, wide = sorted(self._alone, key=len), 0, 0, set()
            for name in by_length:
                new = {letter for letter in name if letter > "\xff"} - wide
                size += len(name) + _WIDE_LETTER * len(new)
                if size > min(room, _MOST_TOGETHER) or len(name) > _LONGEST_TOGETHER:
                    break
                wide |= new
                together += 1
            # A few names cost less each on their own than one reading of a long text for them all.
            if together > _MOST_ALONE:
                self._alone, self._together = by_length[together:], _Tree(by_length[:together])

    def found_in(self, text: str, known: set[str] | frozenset[str] = frozenset()) -> set[str]:
        """The names that stand somewhere in the text, besides those already known."""
        found = {name for name in self._alone if name not in known and name in text}
        if self._together:
            found |= self._together.found_in(text) - known
        return found


class _Tree:
    """Names in a tree of places, one place for each start of a name, all found in one reading of
    a text (Aho-Corasick). For every place, `kids` holds the letters that lead on from it, `first`
    the place the first of them leads to, and `back` the place of the longest end of it that is
    also the start of a name."""

    def __init__(self, names: list[str]):
        names = sorted(set(names))
        kids, first, back, ends, kept = [""], array("i", [0]), array("i", [0]), {}, {}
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
                    # Each letter is kept once, however many places it leads on from.
                    kids[place] += kept.setdefault(letter, letter)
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
        self._kids, self._first, self._back, self._ends = kids, first, back, ends

    def found_in(self, text: str) -> set[str]:
        """The names that stand somewhere in the text."""
        kids, first, back = self._kids, self._first, self._back
        reached, place = bytearray(len(kids)), 0
        reached[0] = 1
        for letter in text:
            while place and letter not in kids[place]:
                place = back[place]
            step = kids[place].find(letter)
            place = first[place] + step if step >= 0 else 0
            reached[place] = 1
        # A place reached also reaches every shorter end of it. Later places are never nearer the root.
        for place in range(len(kids) - 1, 0, -1):
            if reached[place]:
                reached[back[place]] = 1
        return {name for place, name in self._ends.items() if reached[place]}

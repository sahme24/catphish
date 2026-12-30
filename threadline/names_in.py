"""Which of many names stand somewhere in a text, found just as `in` finds them, without reading a
long text again for each name."""

from __future__ import annotations

import sys
from array import array
from bisect import bisect_left

# Up to this many names are each looked for on their own. More are found together in one reading.
_MOST_ALONE = 100
# How many letters of names at most are found together, the shortest names first. Far more than an
# email needs: a thousand sites of 300 letters. The rest, longer than any real site's name, are
# each looked for on their own.
_MOST_TOGETHER = 300_000
# How much work cutting a text into pieces may take at most: about one for each letter copied,
# and this much more for each place it holds "://" and each piece.
_MOST_CUT, _CUT = 30_000_000, 100
# The room a kind of link, a place "://" stands and a piece take, besides the piece itself, at
# most: in lists that grow, and while the pieces are put in order.
_KIND_ROOM, _MARK_ROOM, _PIECE_ROOM = 256, 10, 24


class Names:
    """Names to look for in texts. Each text is read once for all of them."""

    def __init__(self, names: list[str]):
        self._alone, self._together = list(dict.fromkeys(names)), None
        if len(self._alone) > _MOST_ALONE:
            by_length, size, together = sorted(self._alone, key=len), 0, 0
            for name in by_length:
                size += len(name)
                if size > _MOST_TOGETHER:
                    break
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


class LinksIn:
    """A text asked again and again whether it holds a link, each time just as `in` would say.
    A link holds "://", so it can stand only where the text does, as far back as the link's own
    first "://". Links as long as each other, with it as far in, are of one kind: the first time
    a kind is asked about, the text is cut into the pieces it could be, and those are kept in
    order, so that each link of the kind is found among them at once."""

    def __init__(self, text: str, room: int):
        """`room` is how many bytes the pieces may take."""
        self._text, self._room, self._work = text, room, _MOST_CUT
        self._marks: array | None = None        # where the text holds "://", once looked for
        self._many = False                       # whether it holds it too often to keep them
        self._kinds: dict[tuple[int, int], list[str] | None] = {}

    def __contains__(self, link: str) -> bool:
        kind = (link.find("://"), len(link))
        pieces = self._kinds.get(kind, False)
        if pieces is False and self._room >= _KIND_ROOM:
            self._room -= _KIND_ROOM
            pieces = self._kinds[kind] = self._cut(*kind)
        if not isinstance(pieces, list):
            return link in self._text
        at = bisect_left(pieces, link)
        return at < len(pieces) and pieces[at] == link

    def _cut(self, back: int, length: int) -> list[str] | None:
        """The pieces of the text that links of a kind could be, in order. None when cutting them
        would take too long or keeping them too much room: each of those links is then looked for
        in the whole text."""
        marks = self._places() if back >= 0 else None
        if marks is None or len(marks) * (length + _CUT) > self._work:
            return None
        self._work -= len(marks) * (length + _CUT)
        text, pieces, room = self._text, [], self._room
        # The most one piece can take, known before it is cut, so no piece goes past the room.
        most = length * (1 if text.isascii() else 4) + 64 + _PIECE_ROOM
        for at in marks:
            if back <= at <= len(text) - length + back:
                if room < most:
                    return None
                piece = text[at - back:at - back + length]
                room -= sys.getsizeof(piece) + _PIECE_ROOM
                pieces.append(piece)
        self._room = room
        pieces.sort()
        return pieces

    def _places(self) -> array | None:
        """Where the text holds "://", found once. None when it does too often to keep them."""
        if self._marks is None and not self._many:
            many = self._text.count("://")
            self._many = many * _CUT > self._work or many * _MARK_ROOM > self._room
            if not self._many:
                self._work, self._room = self._work - many * _CUT, self._room - many * _MARK_ROOM
                self._marks, at = array("i"), self._text.find("://")
                while at >= 0:
                    self._marks.append(at)
                    at = self._text.find("://", at + 1)
        return self._marks

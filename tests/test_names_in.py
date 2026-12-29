"""Which of many names stand in a text, such as the sites an email links to in the note above it."""

import random
import tracemalloc

import pytest
from growth import growth

from threadline.names_in import Names


@pytest.mark.parametrize("alone, together", [(0, 10**6), (0, 0), (0, 12)])
def test_names_stand_where_in_finds_them(monkeypatch, alone, together):
    """Found together or one at a time, a name stands in a text just where `in` finds it:
    inside another name, overlapping one, in odd letters, or empty. Names already known
    are left out."""
    monkeypatch.setattr("threadline.names_in._MOST_ALONE", alone)
    monkeypatch.setattr("threadline.names_in._MOST_TOGETHER", together)
    assert Names(["", "b.co", "ab.co", "b.c", "cox", "a.c", "zz"]).found_in("xab.cox") == {"", "b.co", "ab.co", "b.c", "cox"}
    assert Names(["", "a"]).found_in("") == {""}
    assert Names(["b.co", "ab.co", "zz"]).found_in("xab.cox", {"b.co"}) == {"ab.co"}
    rng = random.Random(5)

    def word(letters, most):
        return "".join(rng.choice(letters + rng.choice(["", " ", "\n", "z"])) for _ in range(rng.randint(0, most)))

    for _ in range(2000):
        letters = rng.choice(["ab", "ab.", "a-b.", "a]\\^-[", "a\0b", "a\u00e9\u65e5.", "\U00020000a\u00e9", "a"])
        names = [word(letters, 6) for _ in range(rng.randint(0, 12))]
        known = set(rng.sample(names, rng.randint(0, len(names))))
        found = Names(names)
        for text in (word(letters, rng.choice([0, 5, 40])), word(letters, 40)):
            assert found.found_in(text) == {name for name in names if name in text}, (names, text)
            assert found.found_in(text, known) == {name for name in names if name in text} - known, (names, text, known)


def test_names_in_rare_letters_are_found_in_time():
    """Names in letters few people use are found in one reading too, however many different
    letters they hold."""
    names = {n: [f"{chr(0x20000 + i)}a.example" for i in range(n)] for n in (150, 1200)}
    assert growth(lambda n: Names(names[n]).found_in("~" * (1000 * n)), 150, 1200) < 3


@pytest.mark.parametrize("kind, room, most", [("long", None, 500_000), ("rare letters", None, 10_000_000),
                                              ("short", 100_000, 3_500_000)])
def test_finding_names_together_takes_little_room(kind, room, most):
    """A name longer than any site's is looked for on its own, a letter beyond the first 256 takes
    room of its own, and no more letters go together than the room given: each name is still found
    just where `in` finds it, without a tree many times the size of the text."""
    names = {"long": [f"{i:05}" + "y" * 2900 for i in range(102)],
             "rare letters": ["://" + "".join(chr(0x20000 + 90 * i + j) for j in range(90)) for i in range(3000)],
             "short": [f"://{i:06}aaaaaaa" for i in range(20000)]}[kind]
    tracemalloc.start()
    try:
        found = Names(names) if room is None else Names(names, room=room)
        assert tracemalloc.get_traced_memory()[1] < most     # without the limits: 5, 30 and 5.6 MB
    finally:
        tracemalloc.stop()
    text = " ".join(names[::7])
    assert found.found_in(text) == {name for name in names if name in text}

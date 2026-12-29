"""Which of many names stand in a text, such as the sites an email links to in the note above it."""

import random

import pytest
from growth import growth

from threadline.names_in import names_in


@pytest.mark.parametrize("alone, together", [(0, 10**6), (0, 0), (0, 12)])
def test_names_stand_where_in_finds_them(monkeypatch, alone, together):
    """Found together or one at a time, a name stands in a text just where `in` finds it:
    inside another name, overlapping one, in odd letters, or empty."""
    monkeypatch.setattr("threadline.names_in._MOST_ALONE", alone)
    monkeypatch.setattr("threadline.names_in._MOST_TOGETHER", together)
    assert names_in(["", "b.co", "ab.co", "b.c", "cox", "a.c", "zz"], "xab.cox") == {"", "b.co", "ab.co", "b.c", "cox"}
    assert names_in(["", "a"], "") == {""}
    rng = random.Random(5)

    def word(letters, most):
        return "".join(rng.choice(letters + rng.choice(["", " ", "\n", "z"])) for _ in range(rng.randint(0, most)))

    for _ in range(2000):
        letters = rng.choice(["ab", "ab.", "a-b.", "a]\\^-[", "a\0b", "a\u00e9\u65e5.", "\U00020000a\u00e9", "a"])
        names = list(dict.fromkeys(word(letters, 6) for _ in range(rng.randint(0, 12))))
        text = word(letters, rng.choice([0, 5, 40]))
        assert names_in(names, text) == {name for name in names if name in text}, (names, text)


def test_names_in_rare_letters_are_found_in_time():
    """Names in letters few people use are found in one reading too, however many different
    letters they hold."""
    names = {n: [f"{chr(0x20000 + i)}a.example" for i in range(n)] for n in (150, 1200)}
    assert growth(lambda n: names_in(names[n], "~" * (1000 * n)), 150, 1200) < 3

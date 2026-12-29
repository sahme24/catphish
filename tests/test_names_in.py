"""Which of many names stand in a text, such as the sites an email links to in the note above it."""

import random
import tracemalloc

import pytest
from growth import growth

from threadline.names_in import LinksIn, Names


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


@pytest.mark.parametrize("room, work", [(10**9, 30_000_000), (0, 30_000_000), (2000, 30_000_000), (10**9, 400), (10**9, 0)])
def test_a_link_stands_where_in_finds_it(monkeypatch, room, work):
    """Found among pieces of the text or in all of it, as room and time allow, a link stands in a
    text just where `in` finds it: inside another, overlapping one, at either end, in odd letters,
    or asked about again."""
    monkeypatch.setattr("threadline.names_in._MOST_CUT", work)
    rng = random.Random(5)

    def word(letters, most):
        return "".join(rng.choice(letters) for _ in range(rng.randint(0, most)))

    for _ in range(1500):
        letters = rng.choice(["ab:/", "a:/.", "a\u00e9:/\u65e5", "\U00020000a:/", "a:/\n "])
        text = "".join(rng.choice([word(letters, 8), "://", "a://b", ":/"]) for _ in range(rng.randint(0, 30)))
        links = []
        for _ in range(rng.randint(0, 20)):
            if text and rng.random() < 0.5:
                start = rng.randrange(len(text))
                link = text[start:start + rng.randint(1, 12)]
            else:
                link = word(letters, 6)
            if "://" not in link:
                at = rng.randint(0, len(link))
                link = link[:at] + "://" + link[at:]
            links.append(link)
        paste = LinksIn(text, room)
        for link in links + links[:5]:
            assert (link in paste) == (link in text), (text, link)


def test_links_of_one_kind_are_found_in_time():
    """Thousands of links as long as each other are each found among the pieces of a long text,
    without reading all of it again for each one."""
    def ask(n):
        paste = LinksIn("a" * (1000 * n) + "".join(f"://{i:05}aaaaaaaa" for i in range(0, n, 7)), 10**9)
        return [f"://{i:05}aaaaaaaa" in paste for i in range(n)]
    assert ask(150) == [i % 7 == 0 for i in range(150)]
    # Read again for each link, the long text would take about 8.
    assert growth(ask, 150, 1200) < 2.5


@pytest.mark.parametrize("room", [100_000, 1_000_000])
def test_pieces_take_no_more_room_than_given(room):
    """However many links of however many kinds are asked about, the pieces kept take no more
    room than given, and every link is still found just where `in` finds it."""
    text = "".join(f"x://{i:06}" for i in range(20_000)) + "\U00020000"
    links = [f"x://{i:06}" for i in range(0, 40_000, 3)] + [f"{'y' * (i % 50)}://{i}" for i in range(5000)]
    found = [False] * len(links)
    tracemalloc.start()
    try:
        paste = LinksIn(text, room)
        for at, link in enumerate(links):
            found[at] = link in paste
        assert tracemalloc.get_traced_memory()[1] < room + 5000
    finally:
        tracemalloc.stop()
    assert found == [link in text for link in links]


def test_a_long_link_is_never_cut_past_the_room():
    """A piece is cut only when the room holds the most it could take, also in wide text."""
    link = "https://" + "\U0001f41f" * 300_000
    finder = LinksIn(f"see {link} now", 100_000)
    tracemalloc.start()
    found = link in finder
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert found and peak < 100_000 + 5000

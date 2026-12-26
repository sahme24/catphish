"""What the cat (text_cat.py) needs from the website: a place in the line for a
check, the check itself, and the day's counts.

Nothing about a message is kept. For a person we keep how many checks they had
today, counted the way a guest's are and cleared with them, and whether they
met the cat or told it to stop. Both under a scrambled name, never the number.
"""

from __future__ import annotations

import io
import os
from contextlib import asynccontextmanager
from typing import Awaitable, Callable

from . import admission, db, ocr
from .text_cat import ALL_FULL, BUSY, DAY_FULL, Problem

# The website's limit for one screenshot.
MOST_BYTES = 5 * 1024 * 1024
# A photo from a phone's camera has more dots than we read. The website makes it
# smaller in the browser, so here it happens on our side.
_MOST_DOTS = 50_000_000
_MOST_OPENED = 26_000_000
_WORDS_BYTES = 256 * 1024
_STANDING = "text-cat:"
_COUNT = "text_cat_checks:"


def _limit(name: str, usual: int) -> int:
    try:
        return max(0, int(os.environ.get(name, "") or usual))
    except ValueError:
        return usual


def smaller(picture: bytes) -> bytes:
    """The picture, small enough to read and the right way up. Too large for our
    small server even then: as it came, and reading it says no."""
    from PIL import Image, ImageOps
    try:
        with Image.open(io.BytesIO(picture)) as image:
            dots = image.width * image.height
            if dots <= ocr._MAX_PIXELS or dots > _MOST_DOTS:
                return picture
            scale = (ocr._MAX_PIXELS * 0.98 / dots) ** 0.5
            size = (int(image.width * scale), int(image.height * scale))
            if dots > _MOST_OPENED:     # a JPEG can be opened at half its size
                image.draft("RGB", (image.width // 2, image.height // 2))
            if image.width * image.height > _MOST_OPENED:
                return picture
            image.load()
            image.thumbnail(size)
            made = io.BytesIO()
            ImageOps.exif_transpose(image).convert("RGB").save(made, "JPEG", quality=92)
            return made.getvalue()
    except Exception:
        return picture


class Book:
    """The few things kept about a person, under a scrambled name."""

    @property
    def each(self) -> int:
        return _limit("CATPHISH_TEXT_DAILY_LIMIT", 10)

    @property
    def everyone(self) -> int:
        return _limit("CATPHISH_TEXT_DAILY_CAP", 100)

    def standing(self, who: str) -> str:
        """"met", "stopped", or "" for somebody new."""
        with db._connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (_STANDING + who,)).fetchone()
        return row[0] if row else ""

    def note(self, who: str, standing: str) -> None:
        with db._connect() as conn:
            conn.execute("INSERT INTO settings (key, value) VALUES (?, ?)"
                         " ON CONFLICT(key) DO UPDATE SET value = excluded.value", (_STANDING + who, standing))

    @staticmethod
    def _together(conn) -> int:
        row = conn.execute("SELECT value FROM metrics WHERE key = ?", (_COUNT + db.utc_day(),)).fetchone()
        return row[0] if row else 0

    def room(self, who: str) -> str:
        """"" when there's a check left today, or the sentence that says there
        isn't. Uses nothing."""
        if db.anon_usage(who)[0] >= self.each:
            return DAY_FULL
        with db._connect() as conn:
            return ALL_FULL if self._together(conn) >= self.everyone else ""

    def take(self, who: str) -> tuple[str, object]:
        """Use one check: ("", what to give back if we fail), or why not."""
        if full := self.room(who):
            return full, None
        allowed, _, _, use = db.consume_anon_quota(who, self.each)
        if not allowed:
            return DAY_FULL, None
        with db._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            room = self._together(conn) < self.everyone
            if room:
                db._bump_metric(conn, _COUNT + db.utc_day())
        if not room:
            db.refund_anon_use(use)
            return ALL_FULL, None
        return "", use

    def give_back(self, use: object) -> None:
        """Once a day for each person, like a guest's: a check that fails can still have cost something."""
        if not db.refund_anon_use(use):
            return
        with db._connect() as conn:
            conn.execute("UPDATE metrics SET value = value - 1 WHERE key = ? AND value > 0", (_COUNT + db.utc_day(),))


class Checks:
    """The website's check for a guest, in the same line as everybody else.
    `scan(words, kind, from_picture)` is app.py's."""

    def __init__(self, scan: Callable[[str, str, bool], Awaitable[dict]], budget: Callable[[], admission.WorkBudget]):
        self.check, self._budget = scan, budget

    @asynccontextmanager
    async def place(self, who: str, pictures: int):
        """A place in line. The pictures arrive inside it, and enter(their
        size) then waits for a turn."""
        try:
            async with admission.outside_work(self._budget(), who, _WORDS_BYTES + pictures * MOST_BYTES) as enter:
                yield enter
        except admission.NoPlace:
            raise Problem(BUSY) from None

    async def read(self, picture: bytes) -> str | None:
        return await admission.in_thread(lambda: ocr.try_text(smaller(picture)))

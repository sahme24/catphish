"""OCR for image-based phishing: reads the text hidden inside images.

Scammers put the entire lure (text + URL) in an image so text-based filters
see nothing. This module extracts that text so the normal URL/urgency
checks can run on it.

Optional capability: requires the Tesseract binary on the system
(`apt install tesseract-ocr`, `choco install tesseract`, or
`brew install tesseract`). Everything fails soft when it's missing, so
scans still work, images just aren't read.
"""

from __future__ import annotations

import io
import os
import re
from contextlib import suppress
from functools import lru_cache

from .mail_links import _ENDINGS

_MAX_PIXELS = 8_500_000  # enough for a 4K screenshot on the small VM


# A phone breaks a long link over two lines, and reading the halves apart names
# the wrong site: "https://parcelpost-" and "redeliver.top/p/8KQ2" looked like a
# link to redeliver.top. The first half is the last thing on its line.
_WRAPPED_LINK = re.compile(
    r"((?<!\S)(?:https?://|www\.)[^\s]{1,300}|(?<!\S)[\w.-]{1,100}-)[ \t]*\n[ \t]*"
    r"(?!https?://|www\.)([^\s]{1,300})", re.IGNORECASE)
_HAS_DOMAIN = re.compile(r"^[\w-]*(?:\.[\w-]+)*\.?[a-z]{2,}/|^[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}$",
                         re.IGNORECASE)


_DATE = re.compile(r"\d{1,2}/\d{1,2}(?:/\d{2,4})?\W?")      # or 24/7


def _is_whole(link: str, rest: str) -> bool:
    """True if a link is a whole address already, and the next line would make
    another site of it: "https://parcel-fee.top", then "bank.com/a"."""
    host = re.sub(r"^(?:https?://)?(?:www\.)?", "", link.lower())
    if re.search(r"[/?#]", host) or host[-1:] == "-" or rest[0] in "/?#:-":
        return False
    name, _, ending = host.rstrip(".,;:!)").rpartition(".")
    if not name or rest[0] == ".":
        return bool(name)
    more = re.match(r"([a-z]*)(?:[/?#:]|$)", rest.lower())
    if more and ending + more[1] in _ENDINGS:
        return False                        # ".co", then "m/login"
    return len(ending) == 2 or ending in _ENDINGS


def join_wrapped_links(text: str) -> str:
    """Put a link back together when the picture showed it on several lines.

    The next line is only taken when it can't be a new sentence: the link
    stopped at a hyphen, or what follows is an address or the rest of a path.
    It is never taken if that would hide the site the first line names."""
    def join(match: re.Match) -> str:
        first, rest = match.groups()
        is_link = first.lower().startswith(("http", "www."))
        if is_link and (_DATE.fullmatch(rest) or _is_whole(first, rest)):
            return match.group(0)
        more = bool(_HAS_DOMAIN.match(rest.rstrip(".,;:!?)")))
        if is_link:
            more = more or first.endswith("-") or bool(
                re.match(r"\.[a-z]", rest, re.I)      # no sentence starts with a dot
                or re.search(r"[/=&?%_]", rest)
                or first[-1] in "/=&?%_" and re.search(r"\d", rest))
        return first + rest if more else match.group(0)

    for _ in range(4):   # a very long link takes several lines
        joined = _WRAPPED_LINK.sub(join, text)
        if joined == text:
            break
        text = joined
    return text


# ---- a picture made easier to read -----------------------------------------

# Phones draw a line under a link. Reading a picture then took a letter with a
# tail for another one, or skipped the link, so the wrong site was checked.
_REACH = 8
_SHORTEST = 60
_CONTRAST = 36
_START = b"\x01" * 8
_RUN = b"\x01" * _SHORTEST
_PIECES = re.compile(rb"\x01{8,}(?:\x00{1,14}\x01{4,})*")   # broken where a tail goes through


def _middle(values: bytes) -> int:
    return sorted(values)[len(values) // 2]


def _share(values: bytes, of: int) -> float:
    return sum(abs(v - of) <= 28 for v in values) / len(values)


def _lines_under_words(grey) -> dict[int, list[tuple[int, int, int, int]]]:
    """{row: [(left, right, its shade, the shade around it)]} of every thin
    line with clear space under it."""
    from PIL import ImageChops
    width, height = grey.size
    step = ImageChops.difference(grey, ImageChops.offset(grey, 0, -_REACH)).point(lambda d: d >= _CONTRAST)
    # A line that reaches the side of the picture must not go on in the next row.
    for edge in ((width - 15, 0, width, height), (0, 0, width, _REACH), (0, height - _REACH, width, height)):
        step.paste(0, edge)
    marks = step.tobytes()
    del step                    # a large picture is a lot of memory on our small server
    data, found, looked, at = grey.tobytes(), {}, 0, marks.find(_START)
    while at >= 0:              # find() skips an empty page far quicker than the pattern
        piece = _PIECES.match(marks, at)
        at = marks.find(_START, piece.end())
        if _RUN not in piece.group():       # a hyphen, or the bars of a few letters
            continue
        looked += 1
        if looked > 4000:
            return {}
        row, left = divmod(piece.start(), width)
        right = left + piece.end() - piece.start()

        def below(down: int) -> bytes:
            return data[(row + down) * width + left:(row + down) * width + right:3]

        shade, around = _middle(below(0)), _middle(below(_REACH))
        if abs(shade - around) >= _CONTRAST and _share(below(0), shade) >= 0.85 and \
                all(_share(below(down), around) >= 0.6 for down in (_REACH - 2, _REACH - 1, _REACH)) and \
                any(_share(below(-up), around) >= 0.5 for up in range(2, _REACH + 1)):
            found.setdefault(row, []).append((left, right, shade, around))
    return found


def _without_underlines(grey):
    """The picture without the lines under its links. The tail of a letter that
    reaches into a line stays."""
    width, height = grey.size
    if width <= _SHORTEST or height <= 3 * _REACH:
        return grey
    rows = _lines_under_words(grey)
    if not rows:
        return grey
    clean, done, room = grey.copy(), set(), 40_000
    old, new = grey.load(), clean.load()

    def beside(row: int, left: int, right: int) -> bool:
        return any(a < right and b > left for a, b, *_ in rows.get(row, ()))

    for row, lines in rows.items():
        for left, right, shade, around in lines:
            top = bottom = row
            while row - top < _REACH and beside(top - 1, left, right):
                top -= 1
            while bottom - row < _REACH and beside(bottom + 1, left, right):
                bottom += 1
            if bottom - top >= _REACH - 2 or (top, left, right) in done:
                continue
            done.add((top, left, right))
            room -= right - left
            if room < 0:
                return grey
            if any(_share(bytes(old[x, y] for x in range(left, right)), shade) > 0.4 for y in (top - 2, bottom + 2)):
                continue                # the bar of a letter, not a line of its own

            def drawn(x: int, y: int) -> bool:
                return abs(old[x, y] - shade) < abs(old[x, y] - around)

            def part(y: int) -> float:
                return sum(drawn(x, y) for x in range(left, right)) / (right - left)

            x, stop, middle = max(0, left - 2), min(width, right + 2), (top + bottom) // 2
            # Drawn right over the tails, it can't be taken out without their ends.
            if part(bottom + 2) < 0.15 and part(top - 2) >= 0.04 and part(middle) == 1:
                continue
            while x < stop:
                end, on = x + 1, drawn(x, middle)
                while end < stop and drawn(end, middle) == on:
                    end += 1            # one piece of the line, or the space beside a letter
                tail = [drawn(at, top - 2) for at in range(x, end)]
                if not (on and end - x < 40 and any(tail)):
                    for at in range(x, end):
                        if not tail[at - x]:
                            for y in range(top - 1, bottom + 2):
                                new[at, y] = around
                x = end
    return clean


def _hides(grey, strong) -> bool:
    """True if words that stand out in `grey` don't in `strong`: yellow ones on
    dark grey, for one."""
    from PIL import ImageChops

    def edges(page, seen):
        return ImageChops.difference(page, ImageChops.offset(page, 2, 0)).point(seen)

    lost, height = 0, 256
    for top in range(0, grey.height, height):       # a strip at a time, to save memory
        strip = (0, top, grey.width, min(grey.height, top + height))
        clear = edges(grey.crop(strip), lambda d: 255 * (d >= 48))
        gone = edges(strong.crop(strip), lambda d: 255 * (d < 16))
        lost += ImageChops.darker(clear, gone).histogram()[255]
    return lost >= 60


def _easier_to_read(img):
    """The picture in grey, as dark words on a light page, with coloured words
    as strong as black ones and no lines under links. None when that would hide
    some of the words."""
    from PIL import Image, ImageChops, ImageOps, ImageStat
    if img.mode in ("I", "F") or img.mode.startswith("I;16"):   # more than 256 shades
        low, high = img.getextrema()
        img = img.convert("F").point(lambda v: v * (255 / ((high - low) or 1)) - low * 255 / ((high - low) or 1)).convert("L")
    if img.mode in ("RGBA", "LA", "PA") or "transparency" in img.info:
        page = Image.new("RGBA", img.size, "white")
        page.alpha_composite(img if img.mode == "RGBA" else img.convert("RGBA"))
        img = page
        del page
    if img.mode != "RGB":
        img = img.convert("RGB")
    grey = img.convert("L")
    dark = ImageStat.Stat(grey.resize((64, 64))).median[0] < 110
    pick = ImageChops.lighter if dark else ImageChops.darker
    strong = pick(pick(img.getchannel("R"), img.getchannel("G")), img.getchannel("B"))
    strong = Image.blend(grey, strong, 0.5)
    del img
    if _hides(grey, strong):
        return None
    del grey
    return _without_underlines(ImageOps.invert(strong) if dark else strong)


@lru_cache(maxsize=1)
def is_available() -> bool:
    try:
        import pytesseract
        from PIL import Image  # noqa: F401
        pytesseract.get_tesseract_version()
        return True
    except Exception:
        return False


def try_text(image_bytes: bytes) -> str | None:
    """The words in an image, "" when it has none, or None when the image
    couldn't be read (too large, damaged, out of time, no Tesseract). Never
    raises. The difference matters: "no words" is an answer and None isn't."""
    if not is_available():
        return None
    try:
        import pytesseract
        from PIL import Image, ImageOps
        # Tesseract splits the work over several threads, and they spin while
        # they wait for each other. On a busy machine that turned a half second
        # read into 40 seconds. One thread is just as fast when it's calm.
        # pytesseract has no option for this, so set the environment it starts
        # Tesseract with and leave the server's own alone.
        pytesseract.pytesseract.environ = {**os.environ, "OMP_THREAD_LIMIT": "1"}
        with Image.open(io.BytesIO(image_bytes)) as img:
            if img.width * img.height > _MAX_PIXELS:
                return None
            with suppress(Exception):       # a phone saves some photos on their side, with a note which way is up
                ImageOps.exif_transpose(img, in_place=True)
            try:
                page = _easier_to_read(img) or img.copy()
            except Exception:
                page = img.copy()   # better read as it is than not at all
        del img                     # so its memory is free while Tesseract works
        return join_wrapped_links(
            pytesseract.image_to_string(page, timeout=10).strip())
    except Exception:
        return None

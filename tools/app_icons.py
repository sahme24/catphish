"""Draw the app icon (white lynx mark on an orange tile) at every size.

Run from the repo root to rewrite the icons in place:

    python tools/app_icons.py

Each size is drawn large and scaled down once, so the edges stay clean.

The tile has smooth rounded corners and is transparent outside them, except
where a phone does the rounding itself. There a transparent corner would turn
black or leave a gap, so these stay full squares with no transparency:

  static/icons/icon-maskable-512.png   Android ("purpose": "maskable")
  static/icons/apple-touch-icon.png    iPhone and iPad
"""

from __future__ import annotations

import math
import re
from pathlib import Path

from PIL import Image, ImageDraw

ORANGE = (227, 138, 46)     # --primary in static/theme.css
WHITE = (255, 255, 255)
GRID = 512                  # the mark's own coordinates
STROKE = 15.0

# The left half of the mark. The right half is its mirror image.
MARK = [
    # ear tip, inner ear, crown
    "M131.9,106.0 C136.3,114.9 140.6,123.9 148.0,130.6 "
    "C156.3,138.2 168.5,142.8 179.7,151.0 C191.4,159.6 201.9,172.1 207.8,181.5 "
    "C211.2,187.1 213.0,191.7 216.7,193.0 C220.5,194.4 226.4,192.3 232.5,190.9 "
    "C240.0,189.2 248.0,188.4 256.0,188.4",
    # outer ear, brow, side of the nose
    "M148.0,130.6 C144.3,144.0 140.6,157.4 138.9,171.4 "
    "C137.1,185.5 137.3,200.2 140.6,213.6 C143.6,226.0 149.2,237.3 157.2,245.8 "
    "C164.6,253.6 174.1,259.2 183.4,262.5 C191.8,265.6 200.0,266.8 207.6,270.7 "
    "C215.5,274.8 222.7,281.7 226.3,291.0 C230.7,302.4 229.7,317.4 228.7,332.3",
    # cheek and muzzle, crossing under the nose
    "M157.2,245.8 C147.1,262.1 137.0,278.5 133.3,295.1 "
    "C130.3,308.8 131.6,322.7 139.7,332.3 C148.5,342.8 165.1,348.2 176.4,357.7 "
    "C186.6,366.4 192.3,378.5 202.9,384.0 C213.5,389.5 229.0,388.4 240.2,381.7 "
    "C250.2,375.7 256.8,365.2 260.9,360.1 C263.2,357.2 264.8,355.9 267.6,353.6 "
    "C271.6,350.4 278.0,345.3 280.5,342.0 C281.9,340.4 282.2,339.2 282.5,338.0",
    # top of the nose
    "M228.9,334.7 C237.9,333.5 247.0,332.3 256.0,332.3",
    # chin
    "M214.4,391.7 C218.0,397.0 221.6,402.3 227.5,406.6 "
    "C234.7,411.8 245.3,415.5 256.0,415.5",
]

# Toolbar sizes get a larger, heavier mark and rounder corners. Next to other
# extensions' icons the thin mark disappears and a small radius looks square.
#        size: (corner radius, share of the tile's side; mark scale; stroke)
TOOLBAR = {16: (0.40, 1.26, 31.0), 32: (0.40, 1.26, 25.0)}
NORMAL = (0.28, 1.0, STROKE)


def _mark(side: int, scale: float, stroke: float) -> Image.Image:
    """The mark as a mask, centred, with round ends and joins."""
    mask = Image.new("L", (side, side))
    draw = ImageDraw.Draw(mask)
    unit = side / GRID
    half = stroke / 2 * unit
    for path in MARK:
        numbers = [float(n) for n in re.findall(r"[0-9.]+", path)]
        points = list(zip(numbers[0::2], numbers[1::2]))
        for i in range(0, len(points) - 1, 3):
            a, b, c, d = points[i:i + 4]
            for step in range(121):
                t = step / 120
                u = 1 - t
                x, y = (u**3 * a[k] + 3 * u * u * t * b[k] + 3 * u * t * t * c[k] + t**3 * d[k]
                        for k in (0, 1))
                y = (y - 260.5) * scale + 256
                for side_x in (256 + (x - 256) * scale, 256 - (x - 256) * scale):
                    draw.ellipse([side_x * unit - half, y * unit - half,
                                  side_x * unit + half, y * unit + half], fill=255)
    return mask


def _tile(side: int, radius: float) -> Image.Image:
    """A square whose corners are superellipses, so the curve starts gently.

    It cuts as deep into the corner as a circle of the given radius does.
    """
    reach = min(1.35 * radius, 0.5) * side
    power = -1 / math.log2(1 - (1 - math.sqrt(0.5)) * radius * side / reach)
    corner = []
    for step in range(401):
        x = step / 400
        corner.append((reach * (1 - x), reach * (1 - (1 - x**power) ** (1 / power))))
    outline = corner[::-1] + [(side - x, y) for x, y in corner]
    outline += [(x, side - y) for x, y in reversed(outline)]
    mask = Image.new("L", (side, side))
    ImageDraw.Draw(mask).polygon(outline, fill=255)
    return mask


def icon(size: int, square: bool = False, shrink: float = 1.0) -> Image.Image:
    radius, scale, stroke = NORMAL if square else TOOLBAR.get(size, NORMAL)
    scale *= shrink
    side = size * max(8, 2048 // size)
    small = (size, size)
    mark = _mark(side, scale, stroke).resize(small, Image.Resampling.BOX)
    image = Image.composite(Image.new("RGB", small, WHITE), Image.new("RGB", small, ORANGE), mark)
    # Transparent pixels keep the orange, so no fringe shows when a browser
    # scales the icon.
    if not square:
        image.putalpha(_tile(side, radius).resize(small, Image.Resampling.BOX))
    return image


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    for size in (16, 32, 48, 128):
        icon(size).save(root / f"extension/icons/icon-{size}.png", optimize=True)
    icons = root / "static/icons"
    icon(32).save(icons / "favicon-32.png", optimize=True)
    for size in (192, 512):
        icon(size).save(icons / f"icon-{size}.png", optimize=True)
    # Android may cut off all but a circle, which the ear tips only just fit in.
    icon(512, square=True, shrink=0.99).save(icons / "icon-maskable-512.png", optimize=True)
    icon(180, square=True).save(icons / "apple-touch-icon.png", optimize=True)
    icon(48).save(root / "static/favicon.ico", sizes=[(16, 16), (32, 32), (48, 48)],
                  append_images=[icon(16), icon(32)])


if __name__ == "__main__":
    main()

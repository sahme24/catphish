"""The app icon files: rounded where the file is shown as it is, and full
squares where a phone rounds it (a clear corner turns black there)."""

import json
import math
from pathlib import Path

import pytest
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
ROUNDED = {f"extension/icons/icon-{n}.png": n for n in (16, 32, 48, 128)} | {
    "static/icons/favicon-32.png": 32, "static/icons/icon-192.png": 192, "static/icons/icon-512.png": 512}
SQUARE = {"static/icons/apple-touch-icon.png": 180, "static/icons/icon-maskable-512.png": 512}


def _corners(image):
    last = image.width - 1
    return [image.getpixel(at)[3] for at in ((0, 0), (last, 0), (0, last), (last, last))]


def _is_rounded(image):
    size = image.width
    edges = [image.getpixel(at)[3] for at in ((size // 2, 0), (0, size // 2), (size - 1, size // 2), (size // 2, size - 1))]
    # The edges still reach the sides, so the tile isn't just smaller.
    return _corners(image) == [0] * 4 and min(edges) > 200


@pytest.mark.parametrize("name,size", ROUNDED.items())
def test_rounded_icons(name, size):
    image = Image.open(ROOT / name).convert("RGBA")
    assert image.size == (size, size)
    assert _is_rounded(image)
    # A clear pixel of another colour shows as a fringe when scaled.
    assert image.getpixel((0, 0))[:3] == image.getpixel((size // 2, 0))[:3]


@pytest.mark.parametrize("name,size", SQUARE.items())
def test_icons_a_phone_rounds_are_full_squares(name, size):
    image = Image.open(ROOT / name).convert("RGBA")
    assert image.size == (size, size)
    assert image.getchannel("A").getextrema() == (255, 255)


def test_favicon_ico_is_rounded_at_every_size():
    ico = Image.open(ROOT / "static/favicon.ico").ico
    assert ico.sizes() == {(16, 16), (32, 32), (48, 48)}
    for size in ico.sizes():
        assert _is_rounded(ico.getimage(size).convert("RGBA")), size


def test_manifest_gives_android_the_full_square():
    icons = json.loads((ROOT / "static/manifest.webmanifest").read_text())["icons"]
    for icon in icons:
        wanted = SQUARE if icon["purpose"] == "maskable" else ROUNDED
        assert icon["src"].lstrip("/") in wanted
        assert "{0}x{0}".format(wanted[icon["src"].lstrip("/")]) == icon["sizes"]
    assert {icon["purpose"] for icon in icons} == {"any", "maskable"}


def test_maskable_mark_stays_in_the_safe_circle():
    # Android may cut everything outside the central 80% circle.
    image = Image.open(ROOT / "static/icons/icon-maskable-512.png").convert("RGB")
    pixels = image.load()
    white = [(x, y) for x in range(512) for y in range(512) if pixels[x, y][2] > 70]
    assert white
    assert max(math.hypot(x + 0.5 - 256, y + 0.5 - 256) for x, y in white) <= 0.4 * 512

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
from functools import lru_cache

_MAX_PIXELS = 8_500_000  # enough for a 4K screenshot on the small VM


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
        from PIL import Image
        # Tesseract splits the work over several threads, and they spin while
        # they wait for each other. On a busy machine that turned a half second
        # read into 40 seconds. One thread is just as fast when it's calm.
        # pytesseract has no option for this, so set the environment it starts
        # Tesseract with and leave the server's own alone.
        pytesseract.pytesseract.environ = {**os.environ, "OMP_THREAD_LIMIT": "1"}
        with Image.open(io.BytesIO(image_bytes)) as img:
            if img.width * img.height > _MAX_PIXELS:
                return None
            return pytesseract.image_to_string(img, timeout=10).strip()
    except Exception:
        return None


def extract_text(image_bytes: bytes) -> str:
    """Best-effort OCR. Returns "" on any failure, never raises."""
    return try_text(image_bytes) or ""

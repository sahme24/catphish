"""OCR (image-based phishing) tests.

The full pipeline test needs the Tesseract binary and is skipped where it
isn't installed (CI installs it). The fail-soft path is always tested.
"""

import io
import os
from email.message import EmailMessage

import pytest

from threadline import ocr
from threadline.scanner import scan


def _email_with_image(png: bytes) -> bytes:
    msg = EmailMessage()
    msg["From"] = "IT Support <alerts@secure-mail-notify.top>"
    msg["To"] = "victim@example.org"
    msg["Subject"] = "Notice"
    msg.set_content("See attached notice.")
    msg.add_attachment(png, maintype="image", subtype="png",
                       filename="notice.png")
    return bytes(msg)


def _phish_png() -> bytes:
    from PIL import Image, ImageDraw, ImageFont
    # Tesseract misreads Pillow's default 10px font, so render at 32px.
    font = ImageFont.load_default(size=32)
    img = Image.new("RGB", (1100, 260), "white")
    draw = ImageDraw.Draw(img)
    draw.text((20, 20), "Your password expires today.", fill="black", font=font)
    draw.text((20, 90), "Verify your account now:", fill="black", font=font)
    draw.text((20, 160), "https://0ffice365-secure.com/reset", fill="black", font=font)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_ocr_never_raises_without_tesseract():
    # extract_text must fail soft on garbage input regardless of install.
    assert ocr.extract_text(b"not an image") == ""


def test_tesseract_gets_one_thread_and_the_server_keeps_its_own(monkeypatch, tmp_path):
    # A stand-in for Tesseract that answers with the limit it was started
    # with, so this checks the real process and never depends on speed.
    import pytesseract
    fake = tmp_path / "tesseract"
    fake.write_text('#!/bin/sh\nprintf "limit=%s" "$OMP_THREAD_LIMIT" > "$2.txt"\n')
    fake.chmod(0o755)
    monkeypatch.setattr(ocr, "is_available", lambda: True)
    monkeypatch.setattr(pytesseract.pytesseract, "tesseract_cmd", str(fake))
    monkeypatch.delenv("OMP_THREAD_LIMIT", raising=False)
    assert ocr.try_text(_phish_png()) == "limit=1"
    assert "OMP_THREAD_LIMIT" not in os.environ


def test_image_email_notes_ocr_state():
    case = scan(_email_with_image(_phish_png()), offline=True)
    categories = {f.category for f in case.findings}
    # With Tesseract: an "image" finding about the hidden link/urgency.
    # Without: the INFO note that images weren't checked. Either way the
    # scan must acknowledge the image.
    assert "image" in categories


@pytest.mark.skipif(not ocr.is_available(), reason="Tesseract not installed")
def test_hidden_link_in_image_is_detected():
    case = scan(_email_with_image(_phish_png()), offline=True)
    image_findings = [f for f in case.findings if f.category == "image"]
    assert any("Link hidden inside an image" in f.title
               for f in image_findings)
    # The OCR'd typosquat joins the URL pipeline and gets flagged there too.
        # OCR may read the zero in "0ffice365" as the letter O, so match the tail.
    assert any("ffice365-secure" in u.url for u in case.urls)
    assert case.verdict in ("MALICIOUS", "SUSPICIOUS")


@pytest.mark.parametrize("seen, link", [
    ("avoid return:\nhttps://parcelpost-\nredeliver.top/p/8KQ2\n\nReport Junk",
     "https://parcelpost-redeliver.top/p/8KQ2"),
    ("pay: parcelpost-\nredeliver.top/p/8KQ2", "parcelpost-redeliver.top/p/8KQ2"),
    ("Go to parcelpost-\nredeliver.top.", "parcelpost-redeliver.top."),
    ("https://parcelpostredeliv\ner.top/p/8KQ2 now", "https://parcelpostredeliver.top/p/8KQ2"),
    ("https://secure-login.\nexample.top/a", "https://secure-login.example.top/a"),
    ("https://a.example/p/\n8KQ2?x=1\nReply STOP", "https://a.example/p/8KQ2?x=1"),
    ("www.parcel-\npost-\nredeliver.top/p", "www.parcel-post-redeliver.top/p"),
])
def test_a_link_split_over_lines_is_put_back(seen, link):
    assert link in ocr.join_wrapped_links(seen).split()


@pytest.mark.parametrize("seen", [
    "See https://canada.ca\nThanks, Dana",
    "See https://canada.ca.\nReply STOP to opt out",
    "Go to https://canada.ca/taxes\nhttps://example.com/b",
    "This is a well-\nknown trick",
    "Call 1-\n800-959-8281 today",
    "https://canada.ca/\n\nReport Junk",
])
def test_ordinary_lines_stay_apart(seen):
    assert ocr.join_wrapped_links(seen) == seen


def test_joining_links_is_quick_on_odd_text():
    import time
    start = time.perf_counter()
    for piece in ("a-", "-\n", "https://a\n", "www." * 3 + "-\n", "a" * 50 + "-\n"):
        ocr.join_wrapped_links(piece * 20_000)
    assert time.perf_counter() - start < 5

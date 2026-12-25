"""Screenshots the way phones really draw them: a line under each link, blue
links in dark mode, and the phone's own notes and buttons around the message.
All messages and pictures are invented."""

import io

import pytest

from threadline import ocr
from threadline.sms import scan_sms
from threadline.text_sender import split_picture, words_of_sender

needs_tesseract = pytest.mark.skipif(not ocr.is_available(), reason="Tesseract not installed")

LIGHT = {"page": "white", "bubble": (233, 233, 235), "words": "black", "link": (0, 122, 255)}
DARK = {"page": "black", "bubble": (38, 38, 41), "words": "white", "link": (11, 132, 255)}
PLAIN = {"page": (18, 18, 22), "bubble": (32, 33, 38), "words": "white", "link": "white"}


def _phone(look: dict, *rows: str, size: int = 44, thick: int = 4, through: bool = False) -> bytes:
    """A message in a bubble. A row that starts with _ is a link: it is
    underlined, with a small gap beside every tail unless `through`."""
    from PIL import Image, ImageDraw, ImageFont
    font, pitch = ImageFont.load_default(size=size), size + 16
    img = Image.new("RGB", (1170, 160 + pitch * len(rows)), look["page"])
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle((40, 40, 1000, 110 + pitch * len(rows)), 40, fill=look["bubble"])
    for n, row in enumerate(rows):
        link, words = row.startswith("_"), row.removeprefix("_")
        left, base = 80, 70 + pitch * n + size
        if link:
            line = base + size // 7
            draw.rectangle((left, line, left + draw.textlength(words, font=font), line + thick - 1), fill=look["link"])
            for at, letter in enumerate(words):
                if letter in "gjpqy/" and not through:
                    x = left + draw.textlength(words[:at], font=font)
                    draw.rectangle((x - 1, line - 1, x + draw.textlength(letter, font=font) + 1, line + thick),
                                   fill=look["bubble"])
        draw.text((left, base), words, fill=look["link" if link else "words"], font=font, anchor="ls")
    out = io.BytesIO()
    img.save(out, "PNG")
    return out.getvalue()


@needs_tesseract
@pytest.mark.parametrize("size, thick", [(34, 3), (56, 5)])
@pytest.mark.parametrize("look", [LIGHT, DARK], ids=["light", "dark"])
def test_an_underlined_link_is_read_as_it_is(look, size, thick):
    text = ocr.try_text(_phone(look, "Your parcel is waiting for you.", "Choose a new day here:",
                               "_https://pay.qpjy.example.com/", "_pq7", "Thank you and see you soon.",
                               size=size, thick=thick))
    assert "https://pay.qpjy.example.com/pq7" in text, text
    assert "Choose a new day here" in text and "Thank you and see you soon" in text


@needs_tesseract
@pytest.mark.parametrize("look", [LIGHT, DARK, PLAIN], ids=["light", "dark", "white link"])
def test_a_link_with_gaps_beside_the_tails_still_reads_well(look):
    text = ocr.try_text(_phone(look, "Choose a new day here:", "_https://dwpqd.example.top/uk", "Thank you."))
    assert "https://dwpqd.example.top/uk" in text and "Thank you" in text, text


@needs_tesseract
@pytest.mark.parametrize("look", [LIGHT, DARK], ids=["light", "dark"])
@pytest.mark.parametrize("link", ["https://majopig-cama.example.top/go", "https://pyyogta-gane.example.top/pay"])
def test_a_link_with_a_line_right_through_its_tails_is_read_well(look, link):
    text = ocr.try_text(_phone(look, "Choose a new day here:", "_" + link, "Thank you.", through=True))
    assert link in text, text


def _changed(img) -> tuple | None:
    """The part of a picture that is drawn differently for reading."""
    from PIL import ImageChops
    return ImageChops.difference(img, ocr._without_underlines(img)).getbbox()


def test_only_a_line_under_words_is_taken_out():
    from PIL import Image, ImageDraw
    for name, box, gone in (("line", (50, 60, 350, 63), True), ("box", (50, 40, 350, 90), False),
                            ("dash", (50, 60, 90, 63), False), ("upright", (50, 20, 53, 110), False)):
        img = Image.new("L", (400, 120), 233)
        ImageDraw.Draw(img).rectangle(box, fill=90)
        assert (_changed(img) is not None) is gone, name


def test_a_tail_that_reaches_the_line_stays():
    from PIL import Image, ImageDraw
    img = Image.new("L", (400, 120), 233)
    draw = ImageDraw.Draw(img)
    draw.rectangle((50, 60, 350, 63), fill=90)
    draw.rectangle((200, 30, 205, 63), fill=90)
    clean = ocr._without_underlines(img)
    assert clean.getpixel((202, 62)) == 90 and clean.getpixel((150, 62)) == 233


def test_a_line_drawn_over_the_tails_stays():
    """Taken out, it would take the ends of those letters with it."""
    from PIL import Image, ImageDraw
    img = Image.new("L", (400, 120), 233)
    draw = ImageDraw.Draw(img)
    draw.rectangle((50, 60, 350, 63), fill=90)
    for x in (100, 180, 260):
        draw.rectangle((x, 30, x + 5, 63), fill=90)
    assert _changed(img) is None
    draw.rectangle((140, 60, 143, 63), fill=233)        # A gap: the phone keeps clear of the tails itself.
    assert _changed(img) is not None


def test_a_row_of_dashes_stays():
    from PIL import Image, ImageDraw
    img = Image.new("L", (400, 120), 233)
    for x in range(50, 350, 30):
        ImageDraw.Draw(img).rectangle((x, 60, x + 20, 63), fill=90)
    assert _changed(img) is None


@pytest.mark.parametrize("page, box, words", [((113, 113, 113),) * 2 + ((255, 255, 0),), ("white", (68, 68, 68), (0, 255, 0)),
                                              ((100, 100, 100),) * 2 + ((155, 0, 0),)], ids=["yellow", "green", "red"])
def test_words_that_would_fade_are_read_in_their_own_colour(page, box, words):
    from PIL import Image, ImageDraw, ImageFont
    img = Image.new("RGB", (1170, 500), page)
    ImageDraw.Draw(img).rectangle((0, 0, 1170, 150), fill=box)
    ImageDraw.Draw(img).text((60, 50), "Thank you and see you soon.", fill=words, font=ImageFont.load_default(size=40))
    assert ocr._easier_to_read(img) is None
    out = io.BytesIO()
    img.save(out, "PNG")
    assert not ocr.is_available() or "Thank you" in ocr.try_text(out.getvalue())


@needs_tesseract
@pytest.mark.parametrize("dark", [False, True])
def test_a_picture_with_more_than_256_shades_is_read(dark):
    from PIL import Image, ImageDraw, ImageFont
    page, words = (3000, 60000) if dark else (60000, 3000)
    img = Image.new("I;16", (1170, 160), page)
    ImageDraw.Draw(img).text((60, 50), "Thank you and see you soon.", fill=words, font=ImageFont.load_default(size=40))
    ready = ocr._easier_to_read(img)
    assert ready.getextrema() == (0, 255) and ready.getpixel((5, 5)) == 255
    out = io.BytesIO()
    img.save(out, "PNG")
    assert "Thank you and see you soon" in ocr.try_text(out.getvalue())


@pytest.mark.parametrize("mode", ["1", "L", "LA", "P", "PA", "RGB", "RGBA", "CMYK", "I;16", "I", "F"])
@pytest.mark.parametrize("size", [(1, 1), (61, 25), (400, 120)])
def test_every_kind_of_picture_can_be_made_ready(mode, size):
    from PIL import Image, ImageDraw
    img = Image.new(mode, size)
    ImageDraw.Draw(img).rectangle((0, size[1] // 2, size[0], size[1] // 2 + 2), fill=(1,) * len(img.getbands())
                                  if len(img.getbands()) > 1 else 1)
    ready = ocr._easier_to_read(img)
    assert ready.size == size and ready.mode == "L"


@needs_tesseract
def test_a_picture_that_cannot_be_made_ready_is_still_read(monkeypatch):
    def broken(img):
        raise ValueError
    monkeypatch.setattr(ocr, "_easier_to_read", broken)
    assert "Thank you" in ocr.try_text(_phone(LIGHT, "Thank you and see you soon."))


def test_a_link_that_goes_on_with_a_dot():
    joined = ocr.join_wrapped_links("Look at https://mapleclinic\n.example.com to cancel")
    assert joined == "Look at https://mapleclinic.example.com to cancel"
    for text in ("See https://a.example.com\n...and more", "See https://a.example.com\n.\nThanks",
                 "It got https://a.example.com/x\n.5 stars"):
        assert ocr.join_wrapped_links(text) == text


# --- The phone's own words around a message ---------------------------------

NOTES = {
    "iPhone": "The sender is not in your contact list.\n\nReport Junk",
    "group": "The sender and other recipients are not in your contact list.\nReport Junk",
    "newer iPhone": "If you did not expect this message from an unknown\nsender, it may be spam.\nReport Spam",
    "newer iPhone, buttons": "If you did not expect this message from an unknown sender, it may\nbe spam.\n"
                             "Delete Mark as Known\n+ Text Message - SMS",
    "newer iPhone, kept 90 days": "This conversation from an unknown sender will be automatically\ndeleted in 90 days.",
    "Android": "10:11 AM\n\nOkay Thanks Yeah I\u2019m sorry\n@) Text message \u00a9 &",
    "Android notice": "Mark as read Reply",
    "menu": "Pin 2g\nMark as Read 2)\nHide Alerts AX\nDelete WwW",
}


@pytest.mark.parametrize("name", NOTES)
@pytest.mark.parametrize("text", [
    "Maple Vet: Biscuit is ready to go home.", "Dana sent you $13. Open the app for more details.",
    "Your code is 482913. Do not share it.", "Your account has been suspended. Verify now: https://a.example.top/x"])
def test_the_phones_notes_are_not_the_message(name, text):
    seen = scan_sms(f"{text}\n\n{NOTES[name]}", offline=True, from_picture=True)
    assert words_of_sender(f"{text}\n{NOTES[name]}") == text
    assert seen.score == scan_sms(text, offline=True).score


def test_a_payment_note_above_a_menu_stays_ordinary():
    text = "Dana sent you $13. Open the app for more details."
    assert scan_sms(f"{text}\n\n{NOTES['menu']}", offline=True, from_picture=True).verdict == "LIKELY CLEAN"


def test_times_between_messages_are_not_the_message():
    text = "Texting with (604) 555-0142 (SMS/MMS)\nUnread\nHello\nToday 7:27 PM\nSunday + 10:11AM\nAre you home?"
    assert words_of_sender(text) == "Hello\nAre you home?"


@pytest.mark.parametrize("line", [
    "Report Junk to 604 555 0142", "Report spam at https://a.example.top", "Unread message: pay now", "Delete this app",
    "Text message us your PIN", "Mark as known by the CRA", "Yes", "No thanks, call me", "Delivered to your door",
    "Today 9:41 AM pay your fine", "The sender is not in your contact list. Pay $40", "iMessage: verify your Apple ID",
    "Hide alerts and send the code", "Block number 7, Elm Street"])
def test_a_message_that_sounds_like_the_phone_is_still_read(line):
    text = f"Hello there\n{line}\nSee you"
    assert words_of_sender(text) == text


@pytest.mark.parametrize("text", [
    "Your parcel was\ndelivered", "To claim your prize, send us a\ntext message", "Please come by\ntoday 5:30 pm",
    "Forward this and\nreport spam", "Your bank account is now\nBlocked", "Status of your parcel:\nDelivered",
    "Are you around?\nText message me at 5", "Your appointment is at 3 PM.\nText message: Y or N"])
def test_the_end_of_a_sentence_is_kept(text):
    assert words_of_sender(text) == text


def test_a_message_of_only_such_words_is_not_lost():
    assert words_of_sender("Unread") == "Unread"


def test_what_is_shown_is_still_the_whole_picture():
    text = "Your code is 482913.\nThe sender is not in your contact list.\nReport Junk"
    assert scan_sms(text, offline=True, from_picture=True).body_preview == text
    assert "Report Junk" in split_picture(text)[1]


@pytest.mark.parametrize("piece", ["yes ", "text message ", "unread\n", "pin a\n", "a ", "- ", "\n"])
def test_odd_text_is_quick(piece):
    import time
    start = time.perf_counter()
    words_of_sender((piece * 20_000)[:20_000])
    assert time.perf_counter() - start < 0.2


@needs_tesseract
@pytest.mark.parametrize("note, stored", [(1, None), (3, "ROTATE_180"), (6, "ROTATE_90"), (8, "ROTATE_270")],
                         ids=["upright", "upside down", "on its left", "on its right"])
def test_a_photo_taken_with_the_phone_turned_is_read_the_right_way_up(note, stored):
    from PIL import Image
    with Image.open(io.BytesIO(_phone(LIGHT, "Your account is locked.", "Confirm your password here:",
                                      "https://bluefinch.example/id"))) as img:
        if stored:
            img = img.transpose(getattr(Image.Transpose, stored))
        exif, out = Image.Exif(), io.BytesIO()
        exif[0x0112] = note         # which way is up
        img.save(out, "JPEG", exif=exif, quality=92)
    text = ocr.try_text(out.getvalue())
    assert "Your account is locked" in text and "https://bluefinch.example/id" in text, text


@needs_tesseract
def test_a_damaged_note_about_which_way_is_up_does_not_matter(monkeypatch):
    from PIL import ImageOps
    monkeypatch.setattr(ImageOps, "exif_transpose", lambda *a, **k: 1 / 0)
    assert "See you soon" in ocr.try_text(_phone(LIGHT, "See you soon"))

"""The sender's number at the top of a screenshot, and texts that say they are
from a Canadian or US office but come from abroad. All messages are invented."""

import time

import pytest
from fastapi.testclient import TestClient

import app as app_module
from threadline import ocr
from threadline.db import _connect
from threadline.sms import scan_sms
from threadline.text_sender import from_abroad, picture_sender, poses_as_office

USPS = ("USPS: Your package is on hold because of an incomplete address.\n"
        "Please update it: https://usps-redeliver.example.top/a")
FULL = "Full phone number, not a shortcode"
ABROAD = "Says it's an office here, sent from abroad"

FOUND = {
    "iPhone": (f"9:41 all 5G @)\n<\n+63 917 555 0142 >\nText Message\nToday 9:41 AM\n{USPS}", "+63 917 555 0142"),
    "iPhone, unread count": (f"9:41\n< 12\n\n+1 (604) 555-0142\n\nText Message • SMS\nToday 9:41 AM\n{USPS}",
                             "+1 (604) 555-0142"),
    "iPhone, count beside it": (f"9:41 ol LTE 84%\n< 12 +44 7700 900142 >\n{USPS}", "+44 7700 900142"),
    "older iPhone": (f"Rogers LTE 9:41 AM 84%\n< Messages\n(604) 555-0142\nToday 9:41 AM\n{USPS}", "(604) 555-0142"),
    "Android": (f"9:41 @ + 84%\n<- +63 917 555 0142 & :\nTuesday, Dec 23 • 9:41 AM\n{USPS}", "+63 917 555 0142"),
    "Android, not spaced": (f"14:05 » 5G\n← +639175550142\n{USPS}", "+639175550142"),
    "Samsung": (f"9:41 @ © Ril 84%\n< +212 612-345678 v\nBlock number\nAdd to contacts\n{USPS}", "+212 612-345678"),
    "dual SIM": (f"9:41 all all 5G 77%\nSIM 1\n< 604-555-0142 SIM 1\nYesterday 21:07\n{USPS}", "604-555-0142"),
    "reading noise": (f"~ 9:41 oil = @\n|\n© +63 917 555 0142 Q |\n{USPS}", "+63 917 555 0142"),
    "contact initial": (f"9:41\nA\n1 604-555-0142\nText Message\n{USPS}", "1 604-555-0142"),
    "email address": (f"9:41 ll 5G\n<\ne\nparcels.desk@example.com >\niMessage\nToday 9:41 AM\n{USPS}",
                      "parcels.desk@example.com"),
    "cropped above the label": (f"+63 917 555 0142\nText Message\nToday 9:41 AM\n{USPS}", "+63 917 555 0142"),
    "number over two lines": (f"9:41 5G\n<\n+63 917\n555 0142 >\nText Message\n{USPS}", "+63 917 555 0142"),
    "local number over two lines": (f"9:41 5G\n(604) 555-\n0142\nText Message\n{USPS}", "(604) 555- 0142"),
}

NOT_FOUND = {
    "empty": "",
    "no header": USPS,
    "contact name": f"9:41 all 5G\n<\nDana\nToday 9:41 AM\n{USPS}",
    "contact name over a number": "9:41 all 5G\n<\nDana\n+1 604 555 0142\nSee you at noon",
    "company name": f"9:41 all 5G\n< USPS >\nToday 9:41 AM\n{USPS}",
    "number in the message": "9:41\n<\nDana\nText Message\nCall 613 555 0142 when you land",
    "number alone on a line of the message": "9:41\n<\nToday 9:41 AM\n613 555 0142\nThat's the plumber",
    "message wraps before the number": "9:41\n<\nPlease call\n613 555 0142\nbefore noon",
    "sentence that starts with a number": "9:41 5G\n<\n613 555 0142\nis my new number",
    "only the message, number first": "613 555 0142\nThat's the plumber, call him",
    "short code": "9:41 5G\n<\n72345\nText Message\nYour code is 482913",
    "one-time code": "9:41 5G\n<\n482913\nis your code",
    "time": "9:41 AM\n10:15\nSee you then",
    "time above a number": "9:41 AM\n613 555 0142\nThat's the plumber",
    "only a time and a number": "10:30\n613 555 0142\nThat's the plumber",
    "words after a time": "3:30 at the gym\n613 555 0142\nAsk for Dana",
    "date": "9:41\n<\n2026-12-23\nSee you then",
    "amount": "9:41\n<\n$1,204,555.01\nPaid to you",
    "order number": "9:41\n<\n4085550142\nText Message\nYour order has shipped",
    "long tracking number": "9:41\n<\n9400 1000 0000 0000 0000 00\nText Message\nOn its way",
    "order number with a sign": "9:41\n<\n#604-555-0142\nText Message\nOn its way",
    "own number in a new message": f"9:41\nNew Message\nTo: +1 604 555 0142\n{USPS}",
    "two numbers": f"9:41\n<\n+1 604 555 0142\n+1 613 555 0142\n{USPS}",
    "nothing under it": "9:41 5G\n<\n+63 917 555 0142\nText Message",
    "picture of an email": "9:41 5G\n<\nnews@shop.example.com\nTo: dana@example.com\nSubject: Sale\nHello Dana",
    "no such country": f"9:41\n<\n+999 917 555 0142\nText Message\n{USPS}",
}


@pytest.mark.parametrize("name", FOUND)
def test_the_sender_at_the_top_is_found(name):
    text, sender = FOUND[name]
    assert picture_sender(text) == sender


@pytest.mark.parametrize("name", NOT_FOUND)
def test_nothing_is_found_when_in_doubt(name):
    assert picture_sender(NOT_FOUND[name]) == ""


def _titles(case) -> set:
    return {f.title for f in case.findings}


def test_a_picture_counts_like_a_typed_number():
    text = FOUND["iPhone"][0]
    before = scan_sms(text, offline=True)               # not a picture: nothing is read from it
    typed = scan_sms(text, "+63 917 555 0142", offline=True, from_picture=True)
    seen = scan_sms(text, offline=True, from_picture=True)
    assert FULL not in _titles(before)
    assert {FULL, ABROAD} <= _titles(typed) and {FULL, ABROAD} <= _titles(seen)
    assert seen.score == typed.score > before.score
    assert seen.verdict == "MALICIOUS"


def test_a_typed_sender_wins():
    case = scan_sms(FOUND["iPhone"][0], "72345", offline=True, from_picture=True)
    assert "Shortcode sender" in _titles(case)
    assert not {FULL, ABROAD} & _titles(case)


@pytest.mark.parametrize("name, digits", [("iPhone", "0142"), ("email address", "parcels.desk")])
def test_the_number_in_a_picture_goes_nowhere_new(name, digits):
    asked = []
    case = scan_sms(FOUND[name][0], offline=True, from_picture=True,
                    enrich=lambda sender, urls: asked.append(sender) or [])
    assert asked == [""]
    assert case.headers["from_addr"] == "" and case.headers["from"] == "unknown sender"
    assert not any(digits in f"{f.title} {f.detail}" for f in case.findings)
    assert not any(digits in node.sub for node in case.chain)
    assert case.case_id == scan_sms(FOUND[name][0], offline=True).case_id


@pytest.mark.parametrize("stream", [False, True])
def test_an_uploaded_picture_uses_it_and_history_does_not_keep_it(monkeypatch, stream):
    from test_api import _MINI_PNG, _signed_in_client
    monkeypatch.setattr(app_module.ocr, "is_available", lambda: True)
    monkeypatch.setattr(app_module.ocr, "try_text", lambda raw: FOUND["iPhone"][0])
    asked = []
    real = app_module.db.prior_sightings
    monkeypatch.setattr(app_module.db, "prior_sightings",
                        lambda sender, domain: asked.append(sender) or real(sender, domain))
    client: TestClient = _signed_in_client()
    reply = client.post("/api/scan/image", files={"file": ("sms.png", _MINI_PNG, "image/png")},
                        data={"offline": "true"},
                        headers={"Accept": "application/x-ndjson"} if stream else {})
    assert reply.status_code == 200 and ABROAD in reply.text
    assert asked == [""]
    with _connect() as conn:
        row = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    assert row["from_addr"] == "" and not any("0142" in str(value) for value in tuple(row))


# --- An office here, a number abroad ---------------------------------------

POSING = [
    USPS,
    "[Canada Post] We could not deliver your parcel. Reply Y to book again",
    "E-ZPass Final Notice: pay your toll of $6.10 today",
    "SunPass - your account has an unpaid balance",
    "Alert: FasTrak Toll Services. You owe $4.15",
    "407 ETR: you have an unpaid trip",
    "407ETR: you have an unpaid trip",
    "CRA: you have a refund of $412.10 waiting",
    "This is Officer Daniels from the Canada Revenue Agency. I need you to call me back today",
    "This is the IRS calling about your return",
    "IRS Notice! Your refund was approved",
    "Service Canada: your benefit is on hold",
    "ServiceOntario: your licence plate sticker has expired",
    "New York DMV: your licence will be suspended",
    "Florida Toll Services: you have an unpaid toll",
    "Superior Court of California: you missed a hearing",
    "Postes Canada : votre colis est en attente",
    "You have an outstanding toll with SunPass. Pay now to avoid fees: https://sunpass-pay.example.top/x",
    "The USPS package has arrived at the warehouse and cannot be delivered. Please confirm your address "
    "in the link https://usps-post.example.top",
    "Your parcel could not be delivered. Fix your address today. Have a nice day, USPS team",
    "Your parcel could not be delivered. Fix your address today.\n- Canada Post",
]
FRIENDS = [
    "Hey, did the USPS parcel arrive yet? I sent it on Monday",
    "USPS lost my parcel again, can you believe it",
    "USPS: still nothing! I give up",
    "This is Canada Post being slow again",
    "Your USPS parcel is here at my place, come and get it",
    "I paid the E-ZPass bill for you, send me the money when you can",
    "Can you ask the CRA about my refund? I land on Friday",
    "Careful, somebody sends fake USPS texts, don't confirm anything: https://usps-post.example.top",
    "Your order has been shipped by USPS. Please confirm you got it: https://shop.example.com/o/1",
    "The court was closed so we played tennis in the park",
    "County Court: your hearing in Leeds is on Monday",
    "We crossed into New York, the toll was $16",
    "The tracking says USPS has it, look: https://tools.usps.com/go/track",
    "The DMV line was two hours long",
]


@pytest.mark.parametrize("text", POSING)
def test_an_office_here_does_not_text_from_abroad(text):
    for sender in ("+63 917 555 0142", "+447700900142", "00212 612 345678", "011 63 917 555 0142",
                   "\u202a+63\u00a0917\u00a0555\u00a00142\u202c"):
        found = [f for f in scan_sms(text, sender, offline=True).findings if f.title == ABROAD]
        assert len(found) == 1 and found[0].category == "sender" and 20 <= found[0].weight <= 25
    for sender in ("", "+1 604 555 0142", "604 555 0142", "63 917 555 0142", "72345", "USPS", "a@example.com"):
        assert ABROAD not in _titles(scan_sms(text, sender, offline=True))


@pytest.mark.parametrize("text", FRIENDS)
def test_a_friend_abroad_may_write_about_a_parcel(text):
    assert ABROAD not in _titles(scan_sms(text, "+63 917 555 0142", offline=True))


def test_the_two_number_signs_alone_never_say_likely_scam():
    case = scan_sms("USPS: your parcel was delivered.", "+63 917 555 0142", offline=True)
    assert {FULL, ABROAD} <= _titles(case) and case.verdict == "SUSPICIOUS"


@pytest.mark.parametrize("number, abroad", [
    ("+63 917 555 0142", True), ("+7 912 555 01 42", True), ("+852 5555 0142", True), ("+1 876 555 0142", False),
    ("+16045550142", False), ("+63", False), ("+999 917 555 0142", False), ("+800 1234 5678", False),
    ("639175550142", False), ("", False),
])
def test_which_numbers_are_abroad(number, abroad):
    assert from_abroad(number) is abroad


# --- Speed and real pictures ------------------------------------------------

@pytest.mark.parametrize("piece", ["1 ", "12345 ", "+1 ", "+63 917\n", "(604) 555-\n", "< ", "9:41 a\n", " ", "\n",
                                   "USPS ", "this is from ", "New York ", "I ", "a@a."])
def test_odd_text_is_quick(piece):
    text = (piece * 20_000)[:20_000]
    start = time.perf_counter()
    picture_sender(text)
    picture_sender("9:41\n<\n" + text)
    poses_as_office(text, True)
    from_abroad(text)
    assert time.perf_counter() - start < 0.1


def _draw(folder, *rows) -> bytes:
    """A small phone screenshot: (left edge, letter size, words) from top to bottom."""
    from PIL import Image, ImageDraw, ImageFont
    img = Image.new("RGB", (780, 60 + sum(size + 34 for _, size, _ in rows)), "white")
    draw, y = ImageDraw.Draw(img), 30
    for left, size, words in rows:
        draw.text((left, y), words, fill="black", font=ImageFont.load_default(size=size))
        y += size + 34
    path = folder / "text.png"
    img.save(path)
    return path.read_bytes()


_BODY = [(40, 32, "USPS: Your package is on hold."), (40, 32, "Please update your address:"),
         (40, 32, "https://usps-redeliver.example.top/a")]


@pytest.mark.skipif(not ocr.is_available(), reason="Tesseract not installed")
@pytest.mark.parametrize("rows, digits", [
    ([(50, 30, "9:41"), (30, 40, "<"), (250, 30, "+63 917 555 0142 >"), (300, 24, "Text Message"),
      (290, 24, "Today 9:41 AM"), *_BODY], "639175550142"),
    ([(50, 30, "9:41      5G  84%"), (30, 36, "<  +1 (604) 555-0142"), (240, 24, "Yesterday 9:41 PM"), *_BODY],
     "16045550142"),
    ([(50, 30, "9:41      5G  84%"), (30, 40, "<"), (330, 30, "Dana"), (290, 24, "Today 9:41 AM"),
      (40, 32, "The plumber's number is"), (40, 32, "613 555 0142"), (40, 32, "Ask for Lee")], ""),
], ids=["iPhone", "Android", "contact name"])
def test_a_real_picture_is_read(tmp_path, rows, digits):
    text = ocr.try_text(_draw(tmp_path, *rows))
    assert "".join(c for c in picture_sender(text) if c.isdigit()) == digits, text

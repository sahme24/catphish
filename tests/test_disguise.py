"""Words written with look-alike letters. Every message is invented."""
import time

import pytest

from threadline.disguise import reveal
from threadline.scanner import scan
from threadline.sms import scan_sms

TITLE = "Words disguised with look-alike letters"


def titles(case):
    return [f.title for f in case.findings]


@pytest.mark.parametrize("text, clean", [
    ("Your parceI is heId, pIease pay", "Your parcel is held, please pay"),
    ("bl0ck on your acc0unt", "block on your account"),
    ("lDENTlTY check", "identity check"),
    ("deIivery faiIed.", "delivery failed."),
    ("аccount lоcked", "account locked"),       # Cyrillic a and o
    ("we|l come: cance|, bi|ling", "we|l come: cance|, billing"),
])
def test_disguised_words_are_repaired(text, clean):
    assert reveal(text)[0] == clean


@pytest.mark.parametrize("text", [
    "Please pay your bill online. Your parcel is held.", "PLEASE CALL YOUR BANK", "iPhone 15 and WiFi",
    "Bill IV, Henry VIII, Order 0011, Tower 1", "LinkedIn, OpenAI, McIntyre, MacIntyre, GoIP",
    "Write to biII@shop.example or see shop.example/biII", "Привет, как дела? Оплата прошла.",
    "می‌خواهم", "👨‍👩‍👧 family", "Kontoübersicht für Ihre Rechnung", "",
])
def test_ordinary_words_are_left_alone(text):
    assert reveal(text) == (text if "‍" not in text and "‌" not in text
                            else text.replace("‍", "").replace("‌", ""), [])


def test_invisible_letters_inside_words():
    text = "Sal⁠utations, Jo​hn! Our te⁣am sent you this"
    clean, found = reveal(text)
    assert clean == "Salutations, John! Our team sent you this" and found


def test_a_disguised_text_is_a_warning_and_the_story_is_read():
    case = scan_sms("Your  parceI  is  heId  due  to  unpaid  fees.  PIease  visit  "
                    "https://parcel-help.example/r", "", offline=True)
    assert TITLE in titles(case) and "Common scam story with a link" in titles(case)
    assert case.verdict == "MALICIOUS"


def test_a_disguised_email_is_a_warning():
    raw = (b"From: Post <a@b.example>\nSubject: Hello\nContent-Type: text/plain; charset=utf-8\n\n"
           b"Your parceI is waiting.")
    assert TITLE in titles(scan(raw, offline=True))


@pytest.mark.parametrize("unseen", ["\u00ad", "\u034f", "\ufe0f"])
def test_letters_nobody_sees_dont_hide_an_email_scam(unseen):
    """In the words, the subject and the sender's name. People are still shown what came."""
    def split(words):
        return " ".join(word[:2] + unseen + word[2:] if len(word) > 3 else word for word in words.split(" "))

    name, subject = "Norton Billing", "Your order is confirmed"
    body = ("Thank you for your order. $499.99 will be charged to your account today for Norton 360. "
            "If you did not make this order, call us at 1-888-555-0143 to cancel it.")
    head = "From: {} <orders4471@gmail.com>\nTo: sam@home.example\nSubject: {}\nContent-Type: text/plain; charset=utf-8\n\n{}\n"
    plain = scan(head.format(name, subject, body), offline=True)
    hidden = scan(head.format(split(name), split(subject), split(body)), offline=True)
    assert plain.score >= 20 and hidden.score >= plain.score
    assert hidden.headers["subject"] == split(subject) and unseen in hidden.body_preview


def test_letters_mixed_up_while_reading_a_picture_prove_nothing():
    text = "Your parceI is here. PIease collect it."
    assert TITLE in titles(scan_sms(text, "", offline=True))
    assert TITLE not in titles(scan_sms(text, "", offline=True, from_picture=True))


def test_a_letter_and_its_mark_are_one_letter():
    text = "Votre re\u0301servation a\u0300 l'ho\u0302tel est confirme\u0301e. A\u0300 biento\u0302t!"
    assert reveal(text) == ("Votre r\u00e9servation \u00e0 l'h\u00f4tel est confirm\u00e9e. \u00c0 bient\u00f4t!", [])


@pytest.mark.parametrize("piece", ["a|", "0I1", "a​b", "bl0ck ", "a" * 30 + "@", "a\u0301", "a\u0301nd "])
def test_long_hostile_text_stays_fast(piece):
    # Only this test's own work counts, so a busy machine doesn't fail it.
    start = time.thread_time()
    reveal(piece * 100_000)
    assert time.thread_time() - start < 2

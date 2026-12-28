"""The answers drawn on the site are the ones CatPhish really gives."""

import html
import re
from email.message import EmailMessage
from pathlib import Path

import pytest

from threadline import outcome
from threadline.scanner import scan
from threadline.sms import scan_sms

STATIC = Path(__file__).resolve().parent.parent / "static"
IPHONE = (STATIC / "iphone.html").read_text()
INDEX = (STATIC / "index.html").read_text()
SMUDGE = '<i class="smudge"></i>'


def answer(case) -> dict:
    return outcome.describe(outcome.for_score(case.score))


def drawn_texts() -> list[str]:
    """The texts on the iPhone example that show where their link goes."""
    return [b for b in re.findall(r'<p class="bubble">(.*?)</p>', IPHONE) if "<u>" in b]


def test_the_iphone_example_shows_one_text_and_no_full_address():
    texts = drawn_texts()
    assert len(texts) == 1
    assert texts[0].count(SMUDGE) == 1


@pytest.mark.parametrize("hidden", ["desk", "hold", "abcd", "9f3k"])
@pytest.mark.parametrize("above", ["", "+1 (416) 555-0142\nText Message · Today 10:21\n"])
def test_the_iphone_example_gets_the_answer_it_shows(hidden, above):
    text = html.unescape(re.sub(r"<[^>]+>", "", drawn_texts()[0].replace(SMUDGE, hidden)))
    real = answer(scan_sms(above + text, offline=True))
    label, advice = re.search(r'<p class="w-answer"><b>([^<]+)</b>([^<]+)</p>', IPHONE).groups()
    assert (real["label"], real["advice"]) == (label, advice)


def drawn_emails() -> dict[str, str]:
    """The email drawn for Gmail and for Mail, as the words on the screen."""
    emails = {}
    for app in ("gmail", "mail"):
        screen = re.search(rf'<div class="phone of-{app}">(.*?)<i class="home">', IPHONE, re.S).group(1)
        words = re.sub(r"</?u>", "", screen.replace(SMUDGE, "{hidden}"))
        emails[app] = html.unescape(re.sub(r"\s*\n\s*", "\n", re.sub(r"<[^>]+>", "\n", words)))
    return emails


@pytest.mark.parametrize("hidden", ["desk", "hold", "abcd", "9f3k"])
@pytest.mark.parametrize("app", ["gmail", "mail"])
def test_the_drawn_emails_get_the_answer_shown(app, hidden):
    words = drawn_emails()[app]
    assert words.count("{hidden}") == 1 and "Your account is locked" in words and "TD Bank" in words
    real = answer(scan_sms(words.replace("{hidden}", hidden), offline=True, from_picture=True))
    label, advice = re.search(r'<p class="w-answer"><b>([^<]+)</b>([^<]+)</p>', IPHONE).groups()
    assert (real["label"], real["advice"]) == (label, advice)


@pytest.mark.parametrize("hidden", ["x7", "northlane", "abc123"])
@pytest.mark.parametrize("way", ["screenshot", "copied words", "whole email", "text"])
def test_the_message_in_the_layers_gets_the_answer_it_shows(way, hidden):
    slip = INDEX.split('<div class="slip">')[1].split("</div>")[0]
    sender, address = re.search(r'<b>([^<]+)</b> <span>([^<]+)</span>', slip).groups()
    assert (sender, address) == ("TD Bank", "alerts@td-help.example")
    assert slip.count('class="smudge"') == 1 and not re.search(r"[a-z0-9-]\.click", slip)
    body = slip.split('<p>')[1].split('</p>')[0]
    if way != "text":
        body = re.sub(r'<span class="in-text">.*?</span>', "", body)
    body = re.sub(r'<i class="smudge".*?</i>', hidden, body)
    body = html.unescape(re.sub(r"<[^>]*>", "", body))
    if way == "whole email":
        message = EmailMessage()
        message["From"] = f"{sender} <{address}>"
        message["To"] = "jo@reader.example"
        message["Authentication-Results"] = "mx.google.com; spf=fail; dkim=fail; dmarc=fail"
        message.set_content(body)
        case = scan(message.as_bytes(), offline=True)
    else:
        if way == "screenshot":
            body = f"{sender}\n{address}\n{body}"
        if way == "text":
            assert body.startswith("TD Bank: ")
        case = scan_sms(body, offline=True, from_picture=way == "screenshot")
    label, advice = re.search(r'<p class="answer">([^<]+)</p>\s*<p>([^<]+)</p>', INDEX).groups()
    real = answer(case)
    assert real["label"] == label == "Likely scam"
    assert real["tone"] == "bad"
    assert real["advice"] == advice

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
TRY_IT = (STATIC / "art" / "try-it-here.js").read_text()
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


def example_inbox() -> dict[str, dict]:
    """The emails in "Try it here" on the front page, by sender."""
    block = TRY_IT.split("const MAIL = [", 1)[1].split("\n  ];", 1)[0]
    mails = {}
    for item in re.split(r"\n    (?=\{ from:)", block):
        if "from:" not in item:
            continue
        one = {key: re.search(rf'\b{key}: "([^"]*)"', item) for key in ("from", "address", "subject", "answer", "button")}
        one = {key: found.group(1) if found else "" for key, found in one.items()}
        one["body"] = re.findall(r'"([^"]*)"', re.search(r"body: \[(.*?)\],\n", item, re.S).group(1))
        mails[one["from"]] = one
    return mails


def as_sent(mail: dict, passes: bool, reply_to: str = "") -> bytes:
    """The example as a real email. Its button, if any, goes to another site."""
    domain, result = mail["address"].split("@")[1], "pass" if passes else "fail"
    message = EmailMessage()
    message["From"] = f'{mail["from"]} <{mail["address"]}>'
    message["To"] = "jo@reader.example"
    message["Subject"] = mail["subject"]
    message["Date"] = "Tue, 22 Dec 2026 10:32:00 -0500"
    message["Message-ID"] = f"<1@{domain}>"
    message["Authentication-Results"] = (
        f'mx.google.com; spf={result} smtp.mailfrom={mail["address"]}; '
        f"dkim={result} header.i=@{domain}; dmarc={result} header.from={domain}")
    if reply_to:
        message["Reply-To"] = reply_to
    message.set_content("\n\n".join(mail["body"]))
    if mail["button"]:
        paragraphs = "".join(f"<p>{line}</p>" for line in mail["body"])
        message.add_alternative(f'{paragraphs}<a href="https://{domain.split(".")[0]}-form.example/now">{mail["button"]}</a>', subtype="html")
    return message.as_bytes()


def test_every_example_email_is_covered_here():
    assert set(example_inbox()) == {"Parcel Desk", "TD Bank", "Dana Wells", "Maya Chen", "Quillbrook Books"}


@pytest.mark.parametrize("sender", ["Parcel Desk", "TD Bank"])
def test_example_scams_get_the_answer_they_show(sender):
    mail = example_inbox()[sender]
    assert answer(scan(as_sent(mail, passes=False), offline=True))["label"] == mail["answer"] == "Likely scam"


def test_the_gift_card_example_is_a_warning_even_before_the_ai_review():
    mail = example_inbox()["Dana Wells"]
    case = scan(as_sent(mail, passes=True, reply_to="dana.wells@elsewhere.example"), offline=True)
    assert outcome.for_score(case.score) != outcome.NOTHING_FOUND


@pytest.mark.parametrize("sender", ["Maya Chen", "Quillbrook Books"])
def test_ordinary_examples_show_nothing_found(sender):
    mail = example_inbox()[sender]
    case = scan(as_sent(mail, passes=True), offline=True)
    assert mail["answer"] == "Nothing found" and outcome.for_score(case.score) == outcome.NOTHING_FOUND

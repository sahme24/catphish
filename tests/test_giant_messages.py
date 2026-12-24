"""A giant message is read in part, and the result says so."""

import time

import pytest

from threadline.scanner import SUSPICIOUS_AT, scan
from threadline.sms import scan_sms

HEAD = "From: A <a@garden.example>\nTo: sam@example.com\nSubject: hello\nContent-Type: text/{}; charset=utf-8\n\n"
MANY = 1_400_000
SCAM = "Your parcel is on hold, pay the fee of $1.99 at https://usps-redelivery.top/pay today or it goes back. "
GIANTS = {"links": "".join(f"https://a{n}.example/x " for n in range(MANY // 25)),
          "short links": "".join(f"a{n}-pay.top/x{n} " for n in range(MANY // 20)),
          "words": "Hello Sam, thanks for the note about the garden club on Thursday. " * (MANY // 66),
          "letters": "\u00e9" * MANY, "lines": "Hi there\n" * (MANY // 9)}


def _titles(case):
    return [finding.title for finding in case.findings]


@pytest.mark.parametrize("giant", GIANTS.values(), ids=GIANTS)
def test_a_giant_text_is_quick_and_the_result_says_it_was_cut(giant):
    started = time.process_time()
    case = scan_sms(giant, offline=True)
    assert time.process_time() - started < 10
    assert "We couldn't read all of this text" in _titles(case) and case.score >= SUSPICIOUS_AT


@pytest.mark.parametrize("name", ["links", "words"])
def test_a_giant_email_is_quick_and_the_result_says_it_was_cut(name):
    started = time.process_time()
    case = scan(HEAD.format("plain") + GIANTS[name], offline=True)
    assert time.process_time() - started < 20
    assert "We couldn't read all of this email" in _titles(case) and case.score >= SUSPICIOUS_AT


@pytest.mark.parametrize("text", [SCAM + GIANTS["words"], GIANTS["words"] + SCAM], ids=["start", "end"])
def test_the_start_and_the_end_are_both_read(text):
    for case in (scan_sms(text, offline=True), scan(HEAD.format("plain") + text, offline=True)):
        assert [url.domain for url in case.urls] == ["usps-redelivery.top"]


def test_a_long_ordinary_message_is_read_in_full():
    long = "Hello Sam, thanks for the note about the garden club on Thursday. " * 1200
    links = "".join(f"<p><a href='https://garden.example/plant/{n}'>Plant {n}</a></p>" for n in range(500))
    assert "We couldn't read all of this text" not in _titles(scan_sms(long, offline=True))
    email = scan(HEAD.format("html") + f"<p>{long}</p>{links}", offline=True)
    assert "We couldn't read all of this email" not in _titles(email) and len(email.urls) == 500

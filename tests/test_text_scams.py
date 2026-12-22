"""Scams told in a text with no link to judge. All messages here are invented."""

import time

import pytest

from threadline.sms import scan_sms
from threadline.stories import text_story_findings

from growth import growth

SCAMS = {
    "Threat to cut you off": [
        "Dear customer your bank account has been blocked, please contact customer care 613 555 0142 now",
        "Your Netbanking will be suspended today. Please update your PAN card, click here link",
        "Dear user your electricity power will be disconnected tonight at 9:30. Call our officer 613 555 0142",
        "Dear customer your ac2count will be BLo0cked today, call 613 555 0142 immediately",
    ],
    "Family member with a new number": [
        "Hi mum, I dropped my phone in the sink. This is my new number, message me on WhatsApp",
        "Hey dad my phone is broken so I'm using this number, can you pay a bill for me?",
    ],
    "Job offer with easy daily pay": [
        "We are hiring for part-time online jobs, you can earn $300 per day. Add WhatsApp to start",
    ],
    "Large sum of money from a stranger": [
        "I have 7.5 million dollars to transfer to you for charity work, reply by email",
    ],
    "Tax refund to claim": [
        "HMRC: you have a pending tax rebate of 276.74. Please follow the link to claim it",
    ],
    "Points about to expire": [
        "Dear customer your credit card points worth 9870 expire today. Redeem in cash by click here",
    ],
    "Parcel with a wrong address": [
        "Your package cannot be delivered because the address is incomplete. Please update your address promptly",
    ],
}

ORDINARY = [
    "TD Alert: Your card ending 4412 was locked because of a suspicious purchase. To unlock it, open the TD app "
    "or call the number on the back of your card.",
    "RBC: Did you make a purchase of $84.12 at SHELL? Reply YES or NO.",
    "Hydro One: Planned outage. Your power will be off on Thursday from 9 AM to 1 PM. No action needed.",
    "Condo notice: water will be shut off Tuesday 9 AM to noon for repairs. Contact the office with questions.",
    "Your library card has expired. Visit any branch with ID to renew it.",
    "Costco: Your membership expires this month. Renew at any warehouse or in the Costco app.",
    "Hi mom, I got a new phone, same number. Talk tonight!",
    "Mom my phone died, using Sara's phone. Pick me up at 5?",
    "Pizza Pizza is hiring part-time staff at Rideau. $17.60 an hour. Apply in store.",
    "Hi Sam, your resume was reviewed and we'd like to set up an interview. Are you free Thursday?",
    "Your tax return is ready to sign. Please come by the office before Friday.",
    "HDFC Bank: Your KYC was updated successfully. No action needed.",
]


@pytest.mark.parametrize("title, text", [(t, x) for t, texts in SCAMS.items() for x in texts])
def test_a_told_scam_is_a_warning(title, text):
    assert [f.title for f in text_story_findings(text, [])] == [title]
    assert scan_sms(text, offline=True).verdict != "LIKELY CLEAN"


@pytest.mark.parametrize("text", ORDINARY)
def test_ordinary_texts_are_not(text):
    assert text_story_findings(text, []) == []
    assert scan_sms(text, offline=True).verdict == "LIKELY CLEAN"


@pytest.mark.parametrize("text, title", [
    ("You added a new payee. If this was NOT you, visit", '"Wasn\'t you?" with an unknown link'),
    ("You are eligible to receive a refund, see", "Refund with an unknown link"),
])
def test_some_only_count_next_to_an_unknown_link(text, title):
    assert [f.title for f in text_story_findings(text, ["k7m2.info"])] == [title]
    assert text_story_findings(text, []) == []
    assert text_story_findings(text, ["canada.ca"]) == []


def test_one_warning_alone_is_not_likely_scam():
    for texts in SCAMS.values():
        for text in texts:
            findings = text_story_findings(text, [])
            assert len(findings) == 1 and findings[0].weight < 45


@pytest.mark.parametrize("text", ["your account is " * 4000, "mum new " * 6000, "1,000," * 9000,
                                  "charity work " * 4000, "a.b.c." * 9000])
def test_long_text_stays_fast(text):
    start = time.perf_counter()
    text_story_findings(text, ["k7m2.info"])
    assert time.perf_counter() - start < 1


def test_time_grows_with_the_length_of_a_text_full_of_sums():
    assert growth(lambda text: text_story_findings(text, []), "1" + ",111" * 62, "1" + ",111" * 496) < 3


@pytest.mark.parametrize("text, found", [
    ("You are next of kin to 12,500,000 dollars", True),
    ("A sum of 1,234,567,890,123 is left for charity work", True),
    ("You are next of kin to 12,500 dollars", False),
])
def test_a_large_sum_is_still_read(text, found):
    assert any(f.title == "Large sum of money from a stranger" for f in text_story_findings(text, [])) is found

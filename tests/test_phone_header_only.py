"""Invented messages as read from a picture, with and without the sender's details."""

from unittest.mock import patch

import pytest

from threadline import sms
from threadline.scanner import SUSPICIOUS_AT
from threadline.text_sender import split_picture

PHONE = ["9:41 all 5G\nText Message\n", "14:02\nMessages\n"]
CALL = "Your account has been locked. Call 1-888-555-0141 now to restore access."
VISIT = "Your appointment is booked. Call 1-888-555-0141 to reschedule."


def _read(text):
    with patch.object(sms, "content_findings", wraps=sms.content_findings) as read:
        case = sms.scan_sms(text, offline=True, from_picture=True)
    assert case.body_preview == text
    return case, read.call_args.args[0], read.call_args.kwargs["kind"]


@pytest.mark.parametrize("prefix", [*PHONE, "8:03 LTE 82%\niMessage\n"])
@pytest.mark.parametrize("body, warn", [(CALL, True), (VISIT, False)])
def test_a_clock_and_messaging_label_without_a_sender(prefix, body, warn):
    case, words, kind = _read(prefix + body)
    assert (words, kind) == (body, "sms")
    assert (case.score >= SUSPICIOUS_AT) == warn
    assert case.score == sms.scan_sms(body, offline=True, from_picture=True).score


@pytest.mark.parametrize("prefix", [
    "9:41 TD 5G\nText Message\n", "9:41\nMessages from Jordan\n", "9:41\nMessages 613 555 0142\n",
    "9:41 613 555 0142\nText Message\n", "9:41\nText Message me at noon\n", "9:41\nBlock number\n",
    "9:41 am at the gym\nMessages\n", "9.41\nMessages\n", "9:41\nMessages cost $5\n",
])
def test_a_clock_or_a_partial_label_is_not_a_header(prefix):
    assert split_picture(prefix + VISIT) == ("", prefix + VISIT)


def test_the_number_under_a_message_label_is_part_of_the_body():
    body = "613 555 0142\nThat is the clinic.\n\nCall before noon."
    assert split_picture(PHONE[0] + body) == ("", body)
    assert split_picture(PHONE[0].strip()) == ("", PHONE[0].strip())

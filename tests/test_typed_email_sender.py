"""An email pasted into the text box, with its sender's address typed next to it, is not a text sent through a
gateway. A scam text that came from an email address still counts as one. All of these messages are made up."""

import pytest

from threadline.models import WARN
from threadline.outcome import check_list
from threadline.sms import scan_sms

GATEWAY = "Sent through an email-to-SMS gateway"
SENDER = "news@larkfield-library.example"

PASTED_EMAILS = {
    "a newsletter": "Hi Sam,\n\nThe spring reading list is up, and the garden club meets again on Tuesday at 7. You can see "
                    "the full calendar at http://larkfield-library.example/calendar\n\nSee you there,\nDana",
    "an answer from a colleague": "Thanks, that works for me. I put my notes at http://notes.dana-wright.example/minutes and will "
                                  "bring the printouts on Thursday.\n\nDana",
    "one that shouts a little": "REMINDER: THE POOL IS CLOSED ON MONDAY FOR CLEANING. THE NEW HOURS ARE AT "
                                "http://larkfield-pool.example/hours AND ON THE DOOR.",
    "no link at all": "Hi Sam, the minutes from last night are attached. Let me know if I missed anything. Dana",
}

SCAM_TEXTS = {
    "a parcel": "USPS: Your package could not be delivered because of incomplete address details. Please confirm your "
                "address in the link. https://parcel-desk-update.example",
    "an account": "(Amazon notice: there is a problem with billing on your account. Details: https://a7k2.billing-desk.example/?id=81 ~) 85C1",
    "a number for a site": "/ - / Thank you CID#5512 Your tablet is ready to ship http://203.0.113.24/tab.php",
}


def _titles(case):
    return [f.title for f in case.findings]


@pytest.mark.parametrize("words", PASTED_EMAILS.values(), ids=PASTED_EMAILS)
def test_typing_the_sender_of_an_ordinary_email_changes_nothing(words):
    without, typed = scan_sms(words, offline=True), scan_sms(words, sender=SENDER, offline=True)
    assert (typed.verdict, typed.score) == ("LIKELY CLEAN", without.score)
    assert GATEWAY not in _titles(typed)
    assert not [f for f in typed.findings if f.category == "sender" and f.severity == WARN]


@pytest.mark.parametrize("words", SCAM_TEXTS.values(), ids=SCAM_TEXTS)
def test_a_scam_text_from_an_email_address_keeps_the_sign(words):
    without, typed = scan_sms(words, offline=True), scan_sms(words, sender="qk81@mail-host.example", offline=True)
    assert GATEWAY in _titles(typed)
    assert typed.score == without.score + 15
    assert typed.verdict != without.verdict


def test_a_page_of_words_is_an_email_even_with_another_sign():
    page = SCAM_TEXTS["a parcel"] + "\n\n" + " ".join(["The garden club meets in the small room behind the library this week."] * 14)
    without, typed = scan_sms(page, offline=True), scan_sms(page, sender=SENDER, offline=True)
    assert without.score >= 10      # there is another sign
    assert GATEWAY not in _titles(typed) and typed.score == without.score


def test_a_picture_of_a_text_from_an_email_address_keeps_the_sign():
    picture = "qk81@mail-host.example\nText Message\nToday 9:41 AM\nHi Sam, the new hours are at https://larkfield-pool.example/hours"
    assert GATEWAY in _titles(scan_sms(picture, offline=True, from_picture=True))


def test_the_address_of_an_ordinary_email_is_not_called_a_number():
    case = scan_sms(PASTED_EMAILS["a newsletter"], sender=SENDER, offline=True)
    said = next(f for f in case.findings if f.category == "sender")
    assert SENDER not in said.title and "number" not in said.title
    line = next(c for c in check_list(case) if c["name"] == "Sender")
    assert "number" not in line["detail"]
    assert next(n for n in case.chain if n.label == "Sender").severity != WARN

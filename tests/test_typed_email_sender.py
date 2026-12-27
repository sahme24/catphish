"""An email pasted into the text box, with its sender's address typed next to it, is not a text sent through a
gateway. A scam text that came from an email address still counts as one. All of these messages are made up."""

import pytest

from threadline import base_models
from threadline.models import WARN, Finding
from threadline.outcome import check_list
from threadline.sms import scan_sms

GATEWAY = "Sent through an email-to-SMS gateway"
SENDER = "news@larkfield-library.example"

PASTED_EMAILS = {
    "a newsletter": "Hi Sam,\n\nThe spring reading list is up, and the garden club meets again on Tuesday at 7. You can see "
                    "the full calendar at http://larkfield-library.example/calendar\n\nSee you there,\nDana",
    "an answer from a colleague": "Hi Sam,\n\nThanks, that works for me. I put my notes at http://notes.dana-wright.example/minutes and will "
                                  "bring the printouts on Thursday.\n\nDana",
    "one that shouts a little": "REMINDER: THE POOL IS CLOSED ON MONDAY FOR CLEANING.\n\nTHE NEW HOURS ARE AT "
                                "http://larkfield-pool.example/hours AND ON THE DOOR.\n\nDANA",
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


SHORT_TEXTS = {
    "a link": "Your new pictures are ready to see at http://picture-desk.example/a81",
    "pressing words": "Act now, your free tickets end tonight. Reply YES",
}


@pytest.mark.parametrize("words", SHORT_TEXTS.values(), ids=SHORT_TEXTS)
def test_a_short_line_from_an_email_address_needs_only_a_small_sign(words):
    without, typed = scan_sms(words, offline=True), scan_sms(words, sender="qk81@mail-host.example", offline=True)
    assert 5 <= without.score < 10
    assert GATEWAY in _titles(typed) and typed.verdict == "SUSPICIOUS"


@pytest.mark.parametrize("gap", ["\n", "\r\n", "\r", "\u2028", "\u2029", "\x85", "\n\n", "\r\n\r\n", "\n \n", "\n\u00a0\n"], ids=ascii)
def test_a_text_may_have_its_link_on_a_line_of_its_own(gap):
    line = SHORT_TEXTS["a link"]
    for words in (line.replace(" at ", f" at{gap}"), f"{line}{gap}Reply STOP to opt out", f"Alert:{gap}{line}{gap}"):
        assert GATEWAY in _titles(scan_sms(words, sender="qk81@mail-host.example", offline=True))


@pytest.mark.parametrize("gap", ["\n", "\r\n", "\u2028", "\n\n"], ids=ascii)
def test_a_small_sign_is_not_enough_in_a_short_email(gap):
    words = f"Hi Sam,{gap}{SHORT_TEXTS['a link']}{gap}Dana"
    assert GATEWAY not in _titles(scan_sms(words, sender=SENDER, offline=True))


def test_one_paragraph_and_a_name_still_look_like_a_text():
    """What two lines cost: nothing tells this email from a text with its link or "Reply STOP" on a line of its own."""
    words = "I put my notes at http://notes.dana-wright.example/minutes\n\nDana"
    assert GATEWAY in _titles(scan_sms(words, sender=SENDER, offline=True))


def test_a_small_sign_is_not_enough_in_a_longer_line():
    words = SHORT_TEXTS["a link"] + " The garden club meets in the small room behind the library." * 3
    assert GATEWAY not in _titles(scan_sms(words, sender=SENDER, offline=True))


@pytest.mark.parametrize("typed", ["", "qk81@mail-host.example"], ids=["not typed", "typed as well"])
def test_a_picture_of_a_text_from_an_email_address_keeps_the_sign(typed):
    picture = "qk81@mail-host.example\nText Message\nToday 9:41 AM\nHi Sam, the new hours are at https://larkfield-pool.example/hours"
    assert GATEWAY in _titles(scan_sms(picture, sender=typed, offline=True, from_picture=True))


@pytest.mark.parametrize("sender", [
    "4165550142@txt.bell.ca", "14165550142@vtext.com", "+1-416-555-0142@mail-host.example", "416.555.0142@mail-host.example",
    "+447700900123@mail-host.example", "Dana.W@TMOMAIL.NET", "alerts@txt.att.net",
    "dana@sms.fido.ca", "dana@vmobile.ca", "dana@txt.bellmobilite.ca", "dana@vzpix.com"])
def test_a_text_gateway_keeps_the_sign_without_another_one(sender):
    case = scan_sms("Hi Sam,\n\nPhotos are at http://pics-here.example/a\n\nDana", sender=sender, offline=True)
    assert GATEWAY in _titles(case) and case.verdict == "SUSPICIOUS"


@pytest.mark.parametrize("sender", [
    "dana1984@mail-host.example", "20261227@mail-host.example", "0100550142000@mail-host.example", "dana@bell.ca", "dana@att.net",
    "bounce-4165550142@mail-host.example", "dana@nottxt.att.net.example"])
def test_an_address_with_digits_in_it_is_no_phone_number(sender):
    assert GATEWAY not in _titles(scan_sms("Hi Sam,\n\nPhotos are at http://pics-here.example/a\n\nDana", sender=sender, offline=True))


def test_a_match_with_a_known_scam_counts_as_another_sign(monkeypatch):
    monkeypatch.setattr(base_models, "_known_scam", lambda text, log: [Finding(WARN, "Known scam", "", weight=20, category="signature")])
    typed = scan_sms("Hi Sam,\n\nPhotos are at http://pics-here.example/a\n\nDana", sender=SENDER, offline=True)
    assert GATEWAY in _titles(typed) and typed.score == 5 + 20 + 15


def test_the_address_does_not_count_as_a_sign_for_the_word_model(monkeypatch):
    """The words of an ordinary email can look a little like a scam. That and the address may not prove each other."""
    monkeypatch.setattr(base_models, "_word_model", lambda text, subject, log: 1.0)
    typed = scan_sms("Hi Sam,\n\nPhotos are at http://pics-here.example/a\n\nDana", sender=SENDER, offline=True)
    assert GATEWAY not in _titles(typed) and typed.score == 5


def test_the_address_of_an_ordinary_email_is_not_called_a_number():
    case = scan_sms(PASTED_EMAILS["a newsletter"], sender=SENDER, offline=True)
    said = next(f for f in case.findings if f.category == "sender")
    assert SENDER not in said.title and "number" not in said.title
    line = next(c for c in check_list(case) if c["name"] == "Sender")
    assert "number" not in line["detail"]
    assert next(n for n in case.chain if n.label == "Sender").severity != WARN

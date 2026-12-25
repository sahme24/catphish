"""A screenshot of an email that shows the sender's address: does the name fit it?
All senders and messages are invented; only the companies' own addresses are real."""

import pytest

from threadline import outcome
from threadline.shown_sender import MISMATCH, sender_in_picture, shown_sender_findings
from threadline.sms import scan_sms

def _gmail(name: str, address: str, subject: str = "A note", message: str = "See the details below.") -> str:
    """Gmail on a phone, with the sender's details open."""
    return (f"9:41 al\n< EH\n{subject} Inbox\n{name} 9:41 AM\nto me v\nFrom {name} {address}\nTo jordan@homepost.example\n"
            f"Date Dec 12, 2025, 10:14 AM\nStandard encryption (TLS). View security details\n{message}\nReply Reply all Forward")


def _broken(name: str, address: str, subject: str = "A note", message: str = "See the details below.") -> str:
    """The same, when the address goes on in the next line."""
    who, site = address.split("@")
    first, last = site.rsplit(".", 1)
    return (f"9:41 al\n< EH\n{subject} Inbox\n{name} 9:41 AM\nto me v\nFrom {name}\n{who}@{first}\n.{last}\nTo jordan@homepost.example\n"
            f"Date Dec 12, 2025, 10:14 AM\nView security details\n{message}\nReply Reply all Forward")


def _web(name: str, address: str, subject: str = "A note", message: str = "See the details below.") -> str:
    """A mail page on a computer."""
    return f"{subject}\n{name} <{address}>\nTo: You\nFriday, 12 December, 21:09\n{message}"


def _outlook(name: str, address: str, subject: str = "A note", message: str = "See the details below.") -> str:
    return f"{subject}\n{name}\n{address}\nTo: You\nFriday, 12 December, 21:09\n{message}"


APPS = pytest.mark.parametrize("app", [_gmail, _broken, _web, _outlook], ids=["Gmail", "Gmail, two lines", "web", "Outlook"])


def _titles(text: str) -> set:
    return {f.title for f in scan_sms(text, offline=True, from_picture=True).findings if f.weight}


@APPS
def test_the_sender_is_read(app):
    shown = sender_in_picture(app("Dana Reyes", "dana@larkfield.example", "Lunch", "See you at noon."))
    assert (shown.name, shown.address) == ("Dana Reyes", "dana@larkfield.example")
    assert "Lunch" in shown.letter and "See you at noon." in shown.letter
    assert not any(word in shown.letter for word in ("larkfield", "homepost", "security details"))


@APPS
@pytest.mark.parametrize(("name", "address"), [
    ("MoonPay", "noreply@larkfield.example"), ("Zelle Pay", "alerts@marlbrook.example"), ("USPS Support", "info@larkfield.example"),
    ("Microsoft account team", "help@marlbrook.example"), ("ChatGPT", "billing@larkfield.example"), ("Netflix", "netflix-help@gmail.com"),
])
def test_a_company_name_over_a_strange_address(app, name, address):
    case = scan_sms(app(name, address), offline=True, from_picture=True)
    assert case.score >= 20 and MISMATCH in _titles(app(name, address))
    assert case.chain[0].sub == "name doesn't fit"


@APPS
@pytest.mark.parametrize(("name", "address"), [
    ("MoonPay", "noreply@moonpay.com"), ("MoonPay", "noreply@rnoonpay.com"), ("Zelle", "alerts@zellepay.com"), ("USPS", "auto-reply@usps.com"),
    ("Microsoft account team", "account-security-noreply@accountprotection.microsoft.com"), ("ChatGPT", "noreply@tm.openai.com"),
    # People and other companies with the same word in their name.
    ("Dana Reyes", "dana@larkfield.example"), ("Zelle Morgan", "zelle@larkfield.example"), ("Chase Reyes", "chase@marlbrook.example"),
    ("Apple Valley Clinic", "desk@applevalleyclinic.example"),
])
def test_a_name_that_fits_gets_no_warning(app, name, address):
    assert not [f for f in shown_sender_findings(*sender_in_picture(app(name, address))) if f.weight]


def _checked(text: str, from_picture: bool = True) -> dict:
    case = scan_sms(text, offline=True, from_picture=from_picture)
    return {c["name"]: (c["status"], c["detail"]) for c in outcome.check_list(case, outcome.Run(screenshot=from_picture))}


def test_the_result_says_what_the_picture_shows_about_the_sender():
    assert outcome._SHOWN_SENDER == MISMATCH
    wrong = _checked(_gmail("MoonPay", "noreply@larkfield.example", message="More at https://larkfield.example/a"))
    assert wrong["Sender"] == ("hit", f"{MISMATCH}.") and MISMATCH not in wrong["Links"][1]
    fine = _checked(_gmail("Dana Reyes", "dana@larkfield.example"))["Sender"]
    assert fine[0] == "done" and "nothing odd" in fine[1] and "number" not in fine[1]
    hidden = _checked("9:41\n< Inbox\nDana Reyes 9:41 AM\nTo: Jordan Reyes >\n\nLunch\n\nSee you at noon.")["Sender"]
    assert hidden[0] == "skipped" and "doesn't show the sender's address" in hidden[1]
    # A text message says what it said before.
    assert _checked("See you at noon.", False)["Sender"] == ("skipped", "No number or address was given.")


def test_an_alarm_makes_it_worse():
    calm = scan_sms(_gmail("MoonPay", "noreply@larkfield.example"), offline=True, from_picture=True).score
    alarm = scan_sms(_gmail("MoonPay", "noreply@larkfield.example", "New sign-in to your account",
                            "Someone signed in to your account. Secure your account now."), offline=True, from_picture=True).score
    assert alarm > calm >= 20


@pytest.mark.parametrize("text", [
    "", "See you at noon.", "Write to me at dana@larkfield.example when you have time.",
    # The one it was sent to, and an address in the message.
    "9:41\nA note\nMoonPay\nTo: jordan@larkfield.example\nSee you at noon.",
    "9:41\n<\nDana\nToday 9:41 AM\nTheir address is MoonPay help@larkfield.example, write to them",
    "To: MoonPay <jordan@larkfield.example>\nFriday, 12 December, 21:09\nSee you at noon.",
])
def test_an_address_that_is_not_the_senders(text):
    assert not shown_sender_findings(*sender_in_picture(text))


@APPS
@pytest.mark.parametrize("subject", ["A note", "An offer for you", "To keep your seat", "From our kitchen", "De bonnes nouvelles"])
def test_a_subject_that_starts_like_a_header(app, subject):
    assert sender_in_picture(app("Dana Reyes", "dana@larkfield.example", subject))[:2] == ("Dana Reyes", "dana@larkfield.example")


def test_a_long_name_goes_on_in_the_next_line():
    text = _gmail("Dana", "dana@larkfield.example").replace("From Dana dana@", "From Larkfield Street Community\nKitchen Team\ndana@")
    assert sender_in_picture(text)[:2] == ("Larkfield Street Community Kitchen Team", "dana@larkfield.example")


def test_the_label_beside_a_subject_is_no_name():
    text = "Your document Inbox\nsales@larkfield.example\nTo: You\nFriday, 12 December, 21:09\nPlease see below."
    assert "Inbox" not in sender_in_picture(text).name


def test_a_pasted_message_is_judged_as_before():
    text = _web("MoonPay", "noreply@larkfield.example")
    assert MISMATCH not in {f.title for f in scan_sms(text, offline=True).findings}

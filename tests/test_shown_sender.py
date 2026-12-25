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
    ("MoonPay", "noreply@larkfield.example"), ("Zelle Pay", "zelle.alerts@gmail.com"), ("USPS Support", "info@larkfield.example"),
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


@APPS
@pytest.mark.parametrize(("name", "address"), [
    ("Canada Post", "donotreply@canadapost.postescanada.ca"), ("Zelle", "alerts@ealerts.bankofamerica.com"), ("Zelle", "notes@larkfieldcu.example"),
    ("Microsoft OneDrive", "photos@mail.onedrive.com"), ("Microsoft Edge", "news@engage.windows.com"),
])
def test_other_addresses_a_company_writes_from(app, name, address):
    assert MISMATCH not in _titles(app(name, address))


# The same words, with and without the sender's address in the picture.
LETTERS = [
    "Thank you for your interest in the apartment. I am out of the country, so I can't show it to you. Send the first month and the deposit "
    "by e-transfer and I will mail you the keys.\nUnsubscribe",
    "jordan@homepost.example has exceeded its mailbox quota and will be deactivated today.\nClick below to keep your mailbox.",
    "Dear customer, your account is locked. Learn more\nVerify your account now or it will be closed. Sign in below.",
    "Your account is suspended today 5:00\nDear customer, verify your account. Sign in below.",
    "We have a remote job for you, $300 a day. Reply YES to learn more.",
]


@pytest.mark.parametrize("message", LETTERS)
def test_an_address_never_makes_a_warning_smaller(message):
    hidden = scan_sms(f"9:41\n<\nA note Inbox\nRental desk 3 hours ago\nto me v\n{message}\nReply Reply all Forward", offline=True, from_picture=True)
    assert hidden.score >= 20
    for app in (_gmail, _web, _outlook):
        shown = scan_sms(app("Rental desk", "desk@larkfield.example", message=message), offline=True, from_picture=True)
        assert sender_in_picture(app("Rental desk", "desk@larkfield.example", message=message)).address and shown.score >= hidden.score


# The first line of the email can start like a line of the app.
@pytest.mark.parametrize("message", [
    "To: keep your account, verify your webmail now.\nContinue below.",
    "Sent today at 5:00 to warn that your mailbox is locked.\nVerify your email account to restore access.",
    "Date: Today at 5:00 your mailbox is locked.\nClick below to keep it.",
    "To jordan@homepost.example, your mailbox is locked.\nClick below to keep it.",
    "DATE: MAILBOX SUSPENDED.\nClick below to keep it.",
    "TO: MAILBOX LOCKED.\nClick below to restore your mailbox.",
    "CC: FINAL NOTICE.\nYour mailbox is suspended. Click below to restore it.",
])
def test_a_first_line_that_looks_like_the_app(message):
    for app in (_gmail, _web, _outlook):
        case = scan_sms(app("Mail Admin", "admin@larkfield.example", message=message), offline=True, from_picture=True)
        assert case.score >= 20, {f.title: f.weight for f in case.findings if f.weight}


@pytest.mark.parametrize("line", [
    "To: Jordan, Dana and 3 others", "To Jordan Reyes jordan@homepost.example", "Date: December 22, 2025, 9:14 AM", "Cc: Dana Reyes", "Sent: Monday, December 22, 2025 9:14 AM",
])
def test_the_lines_of_the_app_are_left_out(line):
    text = f"9:41\n<\nLunch Inbox\nDana Reyes 9:41 AM\nto me v\nFrom Dana Reyes dana@larkfield.example\n{line}\nTo jordan@homepost.example\nSee you at noon."
    letter = sender_in_picture(text).letter
    assert "See you at noon." in letter and line not in letter


@pytest.mark.parametrize("text", [
    "9:41\n<\nSam\nToday 9:30 AM\nHow do I pay you back?\nMy PayPal\nsam@larkfield.example\nToday 9:41 AM\nThanks!",
    "9:41\n<\nSam\nToday 9:30 AM\nWhat email is the account under?\nNetflix\nsam@larkfield.example\nYesterday I changed it",
    "9:41\n< Contacts\nEdit\nPayPal Sam\nsam@larkfield.example\nMonday\nmobile +1 613 555 0100",
    "9:41\n<\nSam\nMy PayPal\nsam@larkfield.example\nWed, Dec 24 at 9:41 AM\nThanks!",
])
def test_an_address_in_a_chat_is_not_a_sender(text):
    assert sender_in_picture(text).address == "" and MISMATCH not in _titles(text)


def test_outlook_without_a_line_for_you():
    text = "Important update\nNetflix\nx81@larkfield.example\nWednesday 15 October, 11:20am\nPlease see below."
    assert MISMATCH in _titles(text)


def test_a_wrong_name_says_nothing_about_a_good_link():
    case = scan_sms(_web("PayPal", "billing@larkfield.example", message="Your receipt is ready at https://www.paypal.com/activity"),
                    offline=True, from_picture=True)
    assert MISMATCH in {f.title for f in case.findings}
    steps = {node.label: (node.sub, node.severity) for node in case.chain}
    assert steps["Sender"][0] == "name doesn't fit" and steps["Lure"][0] != "brand impersonation"
    assert steps["Link"] == ("paypal.com", "ok") and steps["Landing Page"][0] == "not visited"
    assert case.highlights == []


LINKED = "Your account is limited. Visit https://{}/login to use it again."


@pytest.mark.parametrize("app", [
    lambda name, message: f"9:41\n< Inbox\n{name} 9:41 AM\nTo: Jordan Reyes >\nA note\n{message}",
    lambda name, message: f"9:41\n<\nA note Inbox\n{name} 3 hours ago\nto me v\n{message}\nReply Reply all Forward",
    lambda name, message: _outlook(name, "x81@marlbrook.example", message=message),
], ids=["Mail", "Gmail", "Outlook"])
def test_a_company_whose_link_goes_elsewhere(app):
    case = scan_sms(app("PayPal", LINKED.format("larkfield.example")), offline=True, from_picture=True)
    assert 'Brand lure: "PayPal"' in {f.title for f in case.findings} and case.score >= 20
    checks = {c["name"]: c["status"] for c in outcome.check_list(case, outcome.Run(screenshot=True))}
    assert checks["Links"] == "hit" and next(n for n in case.chain if n.label == "Link").severity == "bad"
    # Its own link, a shop that names it, and a person.
    for name, link in (("PayPal", "www.paypal.com"), ("Cedar Shop", "cedarshop.example"), ("Dana Reyes", "larkfield.example")):
        case = scan_sms(app(name, f"Thanks for paying with PayPal. See https://{link}/order"), offline=True, from_picture=True)
        assert not [f for f in case.findings if f.title.startswith("Brand lure")]


def test_the_company_s_own_link_at_the_end_hides_nothing():
    """Copied footers link to the real company. What counts is the link the email wants you to use."""
    head = "9:41\n< Inbox\nPayPal 9:41 AM\nTo: Jordan Reyes >\n\nNotice\n"
    message = "Your PayPal account is limited. Sign in at https://accountdesk.example/login\nPrivacy: https://www.paypal.com/privacy"
    case = scan_sms(head + message, offline=True, from_picture=True)
    assert case.score >= 20
    # PayPal's own link, and one that the email only mentions.
    fine = "Your receipt is ready. Sign in at https://www.paypal.com/activity\nPicture by https://larkfield.example/photos"
    case = scan_sms(head + fine, offline=True, from_picture=True)
    assert case.score < 20 and not [f for f in case.findings if f.title.startswith("Brand lure")]


@pytest.mark.parametrize("message", [
    "Your PayPal account is limited. {}\nPrivacy: https://www.paypal.com/privacy",
    "Your PayPal account is limited. {}\nUpdate your email preferences at https://www.paypal.com/prefs",
    "Your PayPal account is limited. {}\nReview our privacy policy at https://www.paypal.com/privacy",
    "Your PayPal account is limited. {}\nCancel notifications at https://www.paypal.com/unsub",
    "Help center: https://www.paypal.com/help\nYour PayPal account is limited. {}",
    "Sign in at https://www.paypal.com/login or {}",
])
@pytest.mark.parametrize("wish", [
    "Please sign in at https://accountdesk.example/login", "Complete verification at https://accountdesk.example/a",
    "Cliquez ici pour v\u00e9rifier votre identit\u00e9 : https://accountdesk.example/verif",
])
def test_the_result_blames_the_right_link(message, wish):
    """Whatever stands around it, the strange link gets the blame and PayPal's own never does."""
    case = scan_sms(f"9:41\n< Inbox\nPayPal 9:41 AM\nTo: Jordan Reyes >\n\nNotice\n{message.format(wish)}", offline=True, from_picture=True)
    assert {f.title: f.weight for f in case.findings if f.weight}['Brand lure: "PayPal"'] == 30
    steps = {node.label: (node.sub, node.severity) for node in case.chain}
    assert steps["Link"] == ("accountdesk.example", "bad"), steps
    marked = [mark for mark in case.highlights if "://" in mark]
    assert marked and all("accountdesk.example" in mark for mark in marked)
    checks = {c["name"]: c["status"] for c in outcome.check_list(case, outcome.Run(screenshot=True))}
    assert checks["Links"] == "hit"


def test_one_strange_site_in_the_address_and_in_the_link():
    text = "9:41\n< Inbox\nFrom: PayPal <billing@accountdesk.example>\nTo: Jordan Reyes >\n\nNotice\nSign in at https://accountdesk.example/login"
    case = scan_sms(text, offline=True, from_picture=True)
    weights = {f.title: f.weight for f in case.findings if f.weight}
    assert weights == {MISMATCH: 25, 'Brand lure: "PayPal"': 5}, "the same thing counts once"
    checks = _checked(text)
    assert checks["Sender"][0] == checks["Links"][0] == "hit"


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

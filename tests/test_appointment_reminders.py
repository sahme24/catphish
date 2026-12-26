"""Reminders from clinics, vets and salons tell you how to change or cancel the visit. That is
something you may do, not a threat to cut you off. All messages are invented."""

import pytest

from threadline.sms import scan_sms
from threadline.stories import _cut_words


def _mail(message: str) -> str:
    return f"14:32 ul >\n\n< Inbox nN vv\nLarkfield Clinic 9:41 AM\nTo: Jordan Reyes >\n\nYour appointment\n\n{message}"


REMINDERS = (
    "This is a reminder of your appointment with Dr. Lam on Tuesday, January 5 at 10:15 a.m. Please bring your health card and "
    "arrive 10 minutes early. To change or cancel, call us at 613-555-0128 at least 24 hours before.",
    "Your vet appointment is on Tuesday at 3. Please bring the vaccine card. To move or cancel the appointment, contact us at "
    "613-555-0118 by Monday.",
    "Larkfield Dental: see you Thursday at 2:30. Bring your insurance card. To reschedule or cancel, call 613-555-0131.",
    "Reminder: your eye exam is Monday at 9. Please bring your health card. Need to change or cancel? Call us at 613-555-0142.",
    "Your salon booking is Friday at 4. Bring your loyalty card. To confirm or cancel, reply to this message or call 613-555-0136.",
    "Physio on Wednesday at 8:30. Please bring your benefits card. To update or cancel your visit, call 613-555-0139.",
    "Your appointment is on Friday at 11. Please bring your health card. To change/cancel, call us at 613-555-0128.",
)
# Scams that only borrow the reminder's words still get a warning.
THREATS = (
    "Your health card is suspended. To avoid cancellation, call 1-888-555-0141 now.",
    "Your bank card has been blocked. Call us at 1-888-555-0141 to restore access today.",
    "Your account will be cancelled today. To keep it, call 1-888-555-0141 now.",
    "A routine security review found missing details on your bank profile. To avoid suspension of card purchases, confirm "
    "your identity within 24 hours: https://profile-check.example/verify",
    "Your service will be paused or cancelled tonight. Pay the balance at https://hydro-pay.example/p",
    "Your account is due for cancel today. Call 1-888-555-0141 now.",
    "Dear customer your account will be verify or cancel today. Call 1-888-555-0141 now.",
    "Your Norton membership is set to renew for $399.99. To dispute or cancel, Click here: https://acct-check.example/v",
    "Your account will be charged $499.99. To change or cancel, call 1-888-555-0141.",
    "Your appointment for a passport renewal is booked. Your account will be charged $120. To change or cancel, call "
    "1-888-555-0141.",
    "Your account will be change or cancel today. Visit https://acct-check.example/v",
    "Your reservation is confirmed and your account will be charged 499.99. To change or cancel, call 1-888-555-0141.",
    "Your account appointment is due. To change or cancel your card, call 1-888-555-0141 now.",
    "Your reservation: your card is not verified. To confirm or cancel, call 1-888-555-0141.",
    "Your visa appointment: your documents are not verified. To confirm or cancel, visit https://visa-check.example/c",
    "Your appointment: your membership is set to renew today. To change or cancel, call 1-888-555-0141.",
    "Your appointment: your profile is incomplete. To confirm or cancel, call 613-555-0141.",
    "Your appointment: to keep your account active, to confirm or cancel call 613-555-0141.",
    "Your appointment is today. Unauthorized activity was found. Bring your bank card. To confirm or cancel, call "
    "613-555-0141 now.",
    "CRA: your appointment is Monday. Bring your SIN card. To confirm or cancel, call 613-555-0141 or an officer will be sent.",
    "Booking 6: bring your card. To confirm or cancel call 613-555-0141 now",
)
# Reminders that tell of a card on file that ran out keep what they get today: no warning.
AS_TODAY = (
    "Your appointment is Monday. Your benefits card on file has expired. Confirm by phone, or to change or cancel, bring "
    "your new one.",
    "Your salon booking is Friday. The card on file has expired. Please confirm by phone, or to change or cancel, ask for "
    "your stylist.",
    "Booking reminder: your membership is on hold. Please update us by Friday to change or cancel, or bring your new one.",
)


@pytest.mark.parametrize("message", REMINDERS)
def test_a_reminder_that_says_how_to_cancel_gets_none(message):
    for case in (scan_sms(message, offline=True), scan_sms(_mail(message), offline=True, from_picture=True)):
        assert case.score < 20, [(f.title, f.weight) for f in case.findings if f.weight]


@pytest.mark.parametrize("message", THREATS)
def test_a_threat_to_cancel_still_gets_one(message):
    case = scan_sms(message, offline=True)
    assert case.score >= 20, [(f.title, f.weight) for f in case.findings if f.weight]


@pytest.mark.parametrize("message", AS_TODAY)
def test_a_reminder_with_trouble_in_it_stays_as_it_was(message):
    for case in (scan_sms(message, offline=True), scan_sms(_mail(message), offline=True, from_picture=True)):
        assert case.score < 20, [(f.title, f.weight) for f in case.findings if f.weight]


PLAIN = "Your appointment is on Friday at 11. Please bring your health card. To change or cancel, call us at 613-555-0128."


def test_a_plain_reminder_has_only_its_cancel_blanked():
    read = _cut_words(PLAIN)
    assert "cancel" not in read
    assert read == PLAIN.replace("cancel,", "      ,")


@pytest.mark.parametrize("changed", (
    PLAIN.replace("Your appointment is", "It is"),
    PLAIN.replace("at 11.", "at 11. Bring $25 for parking."),
    PLAIN.replace("at 11.", "at 11. Please arrive early for the security check."),
    PLAIN.replace("613-555-0128", "https://clinic.example/c"),
    PLAIN.replace("613-555-0128", "1-888-555-0128"),
    PLAIN.replace("health card", "bank card"),
    PLAIN.replace("health card.", "health card. Your account is ready."),
    PLAIN.replace("To change or cancel,", "To change or cancel your card,"),
))
def test_anything_more_and_the_reminder_is_read_as_it_was(changed):
    assert _cut_words(changed) == changed

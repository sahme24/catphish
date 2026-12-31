"""An email pasted without its From and Subject lines is still an email. All invented."""

import pytest

import test_ai_gate as gate
from threadline import outcome
from threadline.sms import scan_sms

website = gate.website
provider = gate.provider

# A full page without mail app labels. The same context appears on both sides.
PAGE = (
    "This note follows our discussion at the last monthly meeting of the local arts association. "
    "We have moved the weekly planning calls to the library so that everyone can attend. "
    "The committee meets next Tuesday in the upstairs reading room and will be taking minutes as usual. "
    "The first item for discussion is the timetable for the summer programme. "
    "There will also be a chance to talk about the exhibition and the annual dinner. "
    "The volunteers who helped with refreshments last year are welcome to come along again. "
    "Printed copies of the agenda and the full record of the previous meeting are available at reception. "
    "For those who were unable to attend the workshop last week, a short report will be included in the next newsletter. "
    "The date of the next meeting will be announced at the end of the session."
)
PASSWORD = "Your mailbox password expires tomorrow. Please keep your current password."
WIRE = ("Our bank account is under audit. Please send the payment for invoice 240 to our new bank account today. "
        "Please confirm the wire transfer.")
LETTERS = {
    "password": f"Dear colleague,\n\n{PASSWORD}\n\nRegards,\nMail team",
    "bank_change": f"Hello Jamie,\n\n{WIRE}\n\nThank you,\nPat",
    "long_password": f"{PAGE}\n\n{PASSWORD}",
    "long_wire": f"{WIRE} {PAGE}",
    "long_rental": (f"{PAGE}\n\nI am out of the country and cannot show you the apartment. "
                    "Send the deposit by e-transfer and I will mail you the keys."),
    "title_below": f"Hi Jamie,\n\n{WIRE}\n\nBest regards,\nPat Lane\nAccounts",
    "one_line_goodbye": f"Hello Jamie,\n\n{WIRE}\n\nThanks, Pat",
    "no_greeting": f"{PASSWORD}\n\nRegards,\nMail team",
    "payroll": ("Hello,\n\nI recently changed banks and need to update my direct deposit before the next payroll. "
                "What information do you need from me? Can it take effect on this pay date?\n\nThank you,\nSarah Whitcombe"),
    "held_mail": ("Hello,\n\nFive messages addressed to you are being held in quarantine because your mailbox storage is full. "
                  "Release the messages now or they will be deleted.\n\nSincerely,\nMail Administrator"),
    "voicemail": ("Hello,\n\nYou have a new voice message, 0:47 seconds long. Log in with your email password to listen to it."
                  "\n\nThank you,\nVoicemail System"),
}
ORDINARY = {
    "signup": "Hi Robin,\n\nThank you for signing up for the neighbourhood club. Confirm your email to finish registration. "
              "If you did not request this, ignore this email.\n\nThanks,\nThe club",
    "renewal": "Dear colleague,\n\nYour password expires tomorrow. Choose a new one in settings.\n\nRegards,\nMail team",
    "invoice": "Hi Jamie,\n\nOur records show that invoice 240 was paid by wire transfer yesterday.\n\nThank you,\nPat",
    "rental": f"{PAGE} The apartment is available for viewing this weekend. No deposit is required.",
    "password_reset": f"{PAGE} If you did not request a password reset, you can keep using your current password.",
    "bulletin": (f"Phishing awareness bulletin. {PAGE} Beware of scams and never share a code. If in doubt, hang up. Victims reported a fake notice "
                 "in town. I hacked your computer and recorded you is a line they use."),
    "no_greeting": "Your mailbox password was changed yesterday, as you asked.\n\nRegards,\nMail team",
    "goodbye_text": "Can you grab milk and bread on the way home?\n\nThanks,\nMo",
    "minutes": f"{PAGE} Our bank account was audited last quarter. The treasurer presented the report.",
    "payroll": ("Hello everyone,\n\nPayroll runs a day early this month because of the holiday. If your bank details changed this year, "
                "update them yourself in the employee portal by the 20th.\n\nThank you,\nSarah in HR"),
    "held_mail": ("Hello,\n\nYour mailbox is at 80% of its size. Deleting old attachments or emptying the bin frees up room. "
                  "Nothing will be deleted for you.\n\nSincerely,\nMail Administrator"),
    "pay_form_in_person": ("Hi Alex,\n\nI need to update my direct deposit details. Can I stop by your office this afternoon "
                           "to fill in the form?\n\nThanks,\nMorgan"),
    "pay_no_change": "Hi Alex,\n\nI do not need to change my direct deposit details. Can you close the ticket?\n\nThanks,\nMorgan",
    "pay_never_by_email": "Hi Alex,\n\nPlease never change my direct deposit by email. Can you add that note to my file?\n\nThanks,\nMorgan",
    "pay_blank_form": ("Hi Alex,\n\nWhere can I find a blank form to update my direct deposit? I'll fill it out in person "
                       "when I come in tomorrow.\n\nThanks,\nMorgan"),
    "full_own_site": ("Hello Jordan,\n\nYour mailbox is almost full. Sign in to free up space or get more storage: "
                      "https://outlook.live.com/mail/options\n\nThanks,\nThe Microsoft account team"),
    "full_control_panel": ("Hello Jo,\n\nYour mailbox info@jos-bakery.example is 91% full. Log in to your control panel to delete old mail "
                           "or change your plan.\n\nThank you,\nNorthhost Support"),
    "card_in_app": ("Dear customer,\n\nYour payment could not be processed. Please update your card in the My Telus app to avoid a late fee."
                    "\n\nThank you,\nTelus"),
    "voicemail": "Hello,\n\nThe office phones will be down on Saturday morning for maintenance. Voicemail will keep working.\n\nThank you,\nFacilities",
}


@pytest.mark.parametrize("case", LETTERS)
def test_a_pasted_letter_reads_like_its_picture(case):
    body = LETTERS[case]
    picture = f"14:32 ul >\n\n< Inbox nN vv\nRiley Reed 9:41 AM\nTo: Jamie >\n\nA note\n\n{body}"
    expected = scan_sms(picture, from_picture=True, offline=True)
    assert expected.score >= outcome.SUSPICIOUS_AT, "picture control"
    pasted = scan_sms(body, offline=True)
    assert pasted.score >= outcome.SUSPICIOUS_AT
    assert {f.title for f in expected.findings if f.weight >= 20} & {f.title for f in pasted.findings if f.weight >= 20}


@pytest.mark.parametrize("case", ORDINARY)
def test_ordinary_letters_stay_quiet(case):
    assert scan_sms(ORDINARY[case], offline=True).score < outcome.SUSPICIOUS_AT


FULL = "Your mailbox is almost full. Sign in to get more storage"
CARD = "Your payment could not be processed. Please update your card in the app"


@pytest.mark.parametrize("notice", [
    f"{FULL}: https://larkfield-mail.top/options", f"{FULL}: https://outlook.live.com/mail or https://larkfield-mail.top/options",
    f"{FULL}: https://docs.google.com/forms/d/e/1FAIpQLSc/viewform", f"{FULL} with the button below.", f"{FULL}.",
    f"{FULL} in settings, or reply to this email.", f"{CARD} at https://larkfield-pay.top/card", f"{CARD} or call 1-888-555-0142.",
    f"{CARD}. Click here to open it.", f"{CARD} or at larkfield-pay . com.", f"{CARD} or write to billing@larkfield-pay.top.",
])
def test_a_notice_with_a_way_in_still_warns(notice):
    """An app or a real site named beside it doesn't clear a link, a button, a number or an address."""
    assert scan_sms(f"Dear customer,\n\n{notice}\n\nThank you,\nSupport", offline=True).score >= outcome.SUSPICIOUS_AT


JOBS = {
    "id_and_bank": ("Congratulations, you are selected for the data entry job. Pay is $600 weekly and training is free. Send a photo of your "
                    "driver's licence and your online banking login. Message me on WhatsApp at +1 613 555 0142."),
    "cheque": ("Congratulations, you are selected for the data entry job. Pay is $600 weekly and training is free. We will mail you a check. "
               "Deposit it at your bank and order your laptop from our vendor. Add our manager on Telegram @anna_hr_desk to begin."),
}


@pytest.mark.parametrize("case", JOBS)
def test_a_fake_job_pasted_as_a_letter_keeps_its_answer(case):
    """The warning for emails must not take the place of the ones that say more."""
    alone = scan_sms(JOBS[case], offline=True).score
    assert alone >= outcome.MALICIOUS_AT
    assert scan_sms(f"Hi Jamie,\n\n{JOBS[case]}\n\nThanks,\nPat", offline=True).score >= alone


def test_a_text_from_a_phone_number_is_no_letter():
    assert scan_sms(LETTERS["held_mail"], "613 555 0142", offline=True).score == scan_sms(
        LETTERS["held_mail"].replace("\n\n", " ").replace("\n", " "), "613 555 0142", offline=True).score


@pytest.mark.parametrize("danger", [True, False], ids=["warning", "ordinary"])
def test_final_answer_with_fixed_ai(provider, danger):
    provider.says = gate.FINE
    message = LETTERS["bank_change"] if danger else ORDINARY["invoice"]
    answer = gate._scan(provider, message, kind="sms", sender="")
    expected = {outcome.CANT_CONFIRM, outcome.LIKELY_SCAM} if danger else {outcome.NOTHING_FOUND}
    assert answer["outcome"]["key"] in expected
    assert answer["outcome"]["label"] in ({"Be careful", "Likely scam"} if danger else {"Nothing found"})

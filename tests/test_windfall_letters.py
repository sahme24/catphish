"""Short letters that say a windfall is yours, next to honest mail that uses the same words.
Every message, name and address is invented."""

import pytest
from test_email_scams import mail

from threadline import auth, imposters, mail_offers
from threadline.scanner import SUSPICIOUS_AT, scan

FORTUNE = "A stranger offering a fortune"
ELSEWHERE = {"Reply-To": "Claims Desk <claims.desk77@replies.test>"}


@pytest.fixture(autouse=True)
def free_mailbox(monkeypatch):
    """freemail.example stands in for a free mail service."""
    for module in (auth, imposters, mail_offers):
        monkeypatch.setattr(module, "FREEMAIL", auth.FREEMAIL | {"freemail.example"})


SCAMS = {
    "donation gift in one line": (
        "Info Desk <info@tractorparts.example>", "Hello",
        "Hello Kindly be informed that you have a personal donation gift of 3.5M from Dana Whitfield reply for more info.", ELSEWHERE),
    "awarded a donation sum": (
        "Office <office@gardenclub.example>", "Re:",
        "Greetings and congratulation. On behalf of the Lakeview Children's Fund, you have been awarded a donation sum of ( 3 Million Euro ) as a "
        "Humanitarian Community Donation to help the less privileged children in your community. For more information please contact the "
        "organization management.\n\nBest Wishes\nMrs Laura Penfold", ELSEWHERE),
    "lucky winners of a lottery": (
        "Prize Board <board@freemail.example>", "You are a Winner",
        "Dear Recipient,\n\nWe are pleased to inform you that you are one of the lucky winners of the Harbour International Lottery. You have won "
        "AUD $2,500,000. Contact our claims department immediately to claim your prize.", ELSEWHERE),
    "package in your name": (
        "Regulatory Office <office@freemail.example>", "URGENT ATTENTION",
        "This message is from Mr. John Fairley, a senior official at the World Regulatory Office. We wish to inform you that a package has been "
        "registered in your name. The package contains an ATM Card valued at USD $45,000,000.00. Reply to me with your full name and phone number."),
    "next of kin to a diamond": (
        "Treasure Company <ceo@oakbakery.example>", "Re:Your Inheritance Is Ready",
        "Good day,\n\nRegarding the diamond valued at thirty million US dollars (USD 30,000,000.00) that I hold in my care, the deceased named you as "
        "his next of kin. Please complete the following information for your certification. Current Address: Mobile Phone Number: Age:",
        ELSEWHERE),
    "estate beneficiary": (
        "Joseph Daniels <jdaniels@freemail.example>", "Have you been informed about this?",
        "Attn; On behalf of my client Peter Alder Sr, whose estate you are included in. I'm deeply saddened to announce the passing of Peter "
        "Alder Sr, who named you as his beneficiary. Kindly get back to me as soon as possible.\n\nBest regards,\nJoseph Daniels", ELSEWHERE),
    "rich stranger picks individuals": (
        "Sir Leonard Hale <office@malerei.example>", "Donation from Hale Industries",
        "Good day, My name is Sir Leonard Hale. You are among the individuals selected to receive a donation from my company. I have decided to "
        "give $600,000.00 each to randomly selected individuals worldwide. Upon receiving this email, you can consider yourself one of the "
        "lucky recipients. Kindly reply at your earliest convenience so that I can confirm your email address is valid.", ELSEWHERE),
    "lucky ones paid daily": (
        "Payments Office <payments@freemail.example>", "Attention,",
        "Attention, Following the instruction to pay all victims $15.6 Million each by the IMF, we wish to inform you that your email address was "
        "one of the lucky ones to receive this prize. You will be receiving $5000 daily until the whole amount is transferred to you, but you must "
        "confirm the following: 1. Name 2. Address 3. Phone 4. Occupation 5. Age"),
}

HONEST = {
    "research grant award": (
        "Research Office <grants@northmoor.example>", "Your grant application",
        "Dear Dr Okafor,\n\nYou have been awarded a research grant of $250,000 over three years by the Northmoor Research Office. The award letter "
        "and terms are in your Northmoor grants portal. For more information contact the research office at grants@northmoor.example.\n\n"
        "Northmoor Research Office"),
    "grant round notice from a list": (
        "Dana Whitfield <dana@apache-like.example>", "[DISCUSS] donating the code to the foundation",
        "Hi all,\n\nWe would like to donate the codebase to the foundation. The company has approved the software grant, and it is ready for "
        "release under the Apache License. One of the lucky side effects is that the 1,200,000 lines of tests come along too.\n\n"
        "If you are interested, please reply to this thread with your questions.\n\nDana", {"List-Id": "<dev.project.apache-like.example>"}),
    "news about lottery winners": (
        "Harbour Daily <news@harbourdaily.example>", "This week in Harbour",
        "Two lucky winners from Harbour shared a $2,500,000 lottery prize on Saturday, the lottery board said. Both winners asked not to be named. "
        "For more details read the full story on harbourdaily.example.\n\nHarbour Daily"),
    "gig platform payout": (
        "Taskly Payments <payments@taskly.example>", "Your payout is on its way",
        "Hi Sam,\n\nYour weekly payout of $1,250.00 has been approved and is ready for release to your bank account ending in 42. It usually "
        "arrives in 2 business days. You can see every payout in the Taskly app.\n\nTaskly Payments"),
    "police recovered funds": (
        "City Police <news@citypolice.example>", "Fraud team update",
        "The fraud team has recovered $1,300,000 stolen from local seniors. The funds were recovered from accounts overseas and will be returned to "
        "the victims through the courts. For more information contact the fraud team at news@citypolice.example."),
    "supplier asks to confirm details": (
        "Accounts <accounts@oakbakery.example>", "New supplier form",
        "Hello, to set up your account with Oak Bakery please confirm the following: company name, address and the contact for invoices. "
        "Our yearly orders are about $1,200,000. Reply to this email with the form.\n\nOak Bakery Accounts"),
    "friend shares good luck": (
        "Priya <priya@freemail.example>", "guess what",
        "Hi! We were the lucky ones this year: the school picked our names for the 2 free seats on the trip. I will tell you more on Sunday, reply if "
        "you want to come along. Call me on WhatsApp."),
}


def read(message, html):
    case = scan(mail(*message, html=html), offline=True)
    return case.score, {f.title: f.weight for f in case.findings if f.weight}


@pytest.mark.parametrize("html", [False, True], ids=["text", "html"])
@pytest.mark.parametrize("name", SCAMS)
def test_windfall_letter_is_caught(name, html):
    score, reasons = read(SCAMS[name], html)
    assert score >= SUSPICIOUS_AT and FORTUNE in reasons, reasons


@pytest.mark.parametrize("html", [False, True], ids=["text", "html"])
@pytest.mark.parametrize("name", HONEST)
def test_honest_mail_with_the_same_words_stays_quiet(name, html):
    score, reasons = read(HONEST[name], html)
    assert score < SUSPICIOUS_AT and FORTUNE not in reasons, reasons

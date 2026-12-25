"""What nobody honest asks for in an email (threadline/email_asks.py), and what shops, schools and offices
write that sounds a little like it."""

import time

import pytest

from threadline.email_asks import email_asks
from threadline.playbooks import _BY_FINDING
from threadline.sms import scan_sms


def _mail(body: str) -> str:
    return f"9:41\n< Inbox\nLarkfield Office 9:41 AM\nTo: Jordan Reyes >\n\nA note\n\n{body}"


def _gmail(body: str) -> str:
    return f"9:41\n<\nA note Inbox\nLarkfield Office 3 hours ago\nto me v\n{body}\nReply Reply all Forward"


def _outlook(body: str) -> str:
    return f"9:41\n<\nA note\nLarkfield Office\n9:14 AM\nTo: You\n{body}\nReply all Forward"


APPS = pytest.mark.parametrize("app", [_mail, _gmail, _outlook], ids=["Mail", "Gmail", "Outlook"])
CHEQUE, WALLET = "A job that starts with a cheque", "Wants you to verify a crypto wallet"
INSIDE, INFECTED = "Wants to get into your computer", "Says your device is infected"
DETAILS, PASSWORD = "Asks for your ID and bank details", "Wants your email password to show you something"
WAITS, OUTSIDE = "Money that waits until you do something", "Wants you to pay outside the site"
ARREST, CARDS = "Threat of arrest or seizure", "Asks you to buy gift cards"

ASKED = {
    CHEQUE: ["Your task: deposit the cheque at your bank, keep $300 as your pay and wire the remaining $1,400 to our auditor.",
             "The printer's money got added by mistake. Deposit the cheque, keep your $500 and send the difference to my printer.",
             "D\u00e9posez le ch\u00e8que, gardez 300 $ pour vous et envoyez le reste \u00e0 notre agent."],
    WALLET: ["To keep your coins safe, verify your 24-word recovery phrase on our page today.",
             "Please enter your secret recovery phrase below to finish the update.",
             "Confirmez votre phrase de r\u00e9cup\u00e9ration pour garder l'acc\u00e8s."],
    INSIDE: ["Your refund of $399.99 is ready. Call +1 (888) 555-0141 and install AnyDesk so our desk can send it to your bank account.",
             "Appelez le 1 888 555-0141 et t\u00e9l\u00e9chargez TeamViewer pour recevoir votre remboursement."],
    INFECTED: ["Your computer is infected with a trojan. Call our support desk at 1-888-555-0141 immediately.",
               "Your router was hacked last night. Do not restart it. Call us at +1 (888) 555-0141 within 2 hours.",
               "Votre ordinateur est infect\u00e9 par un virus. Appelez le 1 888 555-0141 imm\u00e9diatement."],
    DETAILS: ["To release your rebate, submit your SSN, date of birth and bank routing number on the form.",
              "Reply with your card number and PIN to keep your card working.",
              "Confirmez votre num\u00e9ro d'assurance sociale et vos coordonn\u00e9es bancaires avant jeudi."],
    PASSWORD: ["You have a new voicemail. Confirm your email password to listen to the recording.",
               "To open the document, verify your corporate login credentials below.",
               "Connectez-vous avec votre mot de passe courriel pour \u00e9couter le message vocal.",
               "Log in with your work credentials to sign, otherwise your VPN and payroll access will be paused."],
    WAITS: ["Your buyer already paid. To release the funds you must pay a $60 refundable courier insurance.",
            "Pay the $45 activation fee and we will release the money to you."],
    OUTSIDE: ["The villa is free that week. To avoid Vrbo's fees, wire the full amount to our manager.",
              "Skip the Airbnb fee and send me an e-transfer instead."],
    ARREST: ["An arrest warrant is ready. Settle the fine of $900 today to avoid it.",
             "You will be arrested unless you pay $1,200 by tonight."],
    CARDS: ["Could you please send $500 in Apple gift cards to my assistant? I'm stuck at the airport.",
            "I need you to pay $900 in Bitcoin or gift cards before my flight."],
}
HONEST = [
    "I'll send you a cheque for $200. Keep $50 for gas and use the rest for groceries.",
    "Your refund cheque for $84.20 is in the mail. Keep this email for your records.",
    "The band gets a cheque at the door. Keep the receipt and send the rest of the forms to Sam.",
    "Write down your 24-word recovery phrase and keep it somewhere safe. Never share your recovery phrase with anyone.",
    "Nobody from our team will ask you to verify your recovery phrase.",
    "Our technician can connect with TeamViewer on Monday to set up the printer. There is no charge. Questions? 613-555-0144.",
    "Never let a caller talk you into installing AnyDesk to get a refund. Call us at 1-800-555-0144 if that happens.",
    "Your laptop is ready. It had a virus, which we removed. Call 613-555-0144 to arrange a pickup.",
    "We will never ask you to confirm your PIN or card number by email.",
    "To pay by phone, enter your account number and then your card number.",
    "Please provide your passport number and card details at check-in.",
    "Update your card details and billing address in the app.",
    "Sign in with your email and password to see your invoice.",
    "Sign in with your work account to open the document.",
    "All staff: log in with your network credentials by 5 PM to finish the training.",
    "The PDF statement is protected. Its password is the last four digits of your phone number.",
    "Pay the $50 refundable deposit to hold the hall. You get the money back after the party.",
    "Lift insurance is $20. Pay it with the form, and we collect the money on Monday.",
    "Avoid the service fee: pay your bill by e-transfer or at your bank.",
    "An officer will visit the school on Friday. Pay $5 for pizza or bring your own lunch.",
    "In this week's news: the city says drivers who skip the $50 fine could be arrested.",
    "I'll send $25 in gift cards to the winners of the raffle.",
    "You can pay up to $100 of your order with gift cards.",
    "Hi Jordan,\n\nWelcome to the team! For payroll, please send your SIN and your bank details to our office, or bring them on Monday.",
    "Welcome, Jordan!\n\nBefore your first payday, enter your bank routing number and your date of birth in the payroll app.",
]


@APPS
@pytest.mark.parametrize(("title", "message"), [(title, message) for title, messages in ASKED.items() for message in messages])
def test_one_request_is_enough(app, title, message):
    case = scan_sms(app(message), offline=True, from_picture=True)
    assert title in {f.title for f in case.findings} and case.score >= 20
    assert title in _BY_FINDING or case.plan_type() != "generic" or title == CARDS


@APPS
@pytest.mark.parametrize("message", HONEST)
def test_honest_messages_that_sound_alike(app, message):
    assert not email_asks(" ".join(message.split()), by_name=message.startswith(("Hi Jordan", "Welcome, Jordan")))
    case = scan_sms(app(message), offline=True, from_picture=True)
    assert case.score < 20, {f.title: f.weight for f in case.findings if f.weight}


@pytest.mark.parametrize("notice", [
    "Your mailbox has reached 90% of its space. Sign in to webmail to delete older messages, or move large files to your computer.",
    "Your mailbox is almost full (47 GB of 50 GB). Please move older emails to the archive folder. After that, sending is blocked until there is room.",
    "Your storage is 92% full. You've used 13.8 GB of your 15 GB of free storage across Google Drive, Gmail, and Google Photos. "
    "Without room, you won't be able to send or receive emails.",
])
@APPS
def test_a_real_notice_about_a_full_mailbox(app, notice):
    case = scan_sms(app(notice), offline=True, from_picture=True)
    assert case.score < 20, {f.title: f.weight for f in case.findings if f.weight}
    # The same words with what only the fake ones want.
    asked = scan_sms(app(f"{notice} Click below to verify your account and keep your mailbox."), offline=True, from_picture=True)
    assert asked.score >= 20


@APPS
def test_what_a_story_with_a_link_is_worth(app):
    def score(message: str) -> int:
        return scan_sms(app(message), offline=True, from_picture=True).score

    assert score("Your parcel is on hold because the address is incomplete. Update it: https://larkfield.example/a") >= 20
    # Shops write about payments all day, so a strange link next to one says little, unless its name was made up for this.
    assert score("We couldn't process the payment for your account. Review it here: https://larkfield.example/a") < 20
    assert score("We couldn't process the payment for your account. Review it here: https://account-billing-larkfield.example/a") >= 20


@pytest.mark.parametrize("text", [
    "keep $400 " * 3_000, "verify your " * 3_000, "your computer " * 3_000, "send $5 " * 4_000, "to open the document confirm " * 1_500, "submit your ssn " * 2_500,
    "pay $5 or " * 3_000, "please send $5 in " * 2_000, "avoid airbnb " * 2_500,
])
def test_long_texts_take_no_longer(text):
    begun = time.process_time()
    email_asks(text[:20_000])
    assert time.process_time() - begun < 5

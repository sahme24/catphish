"""Common scam emails in a screenshot, and the ordinary emails that use the same words.
All messages are invented."""

import time

import pytest

from threadline.email_tricks import WANTS_DETAILS, email_tricks
from threadline.sms import scan_sms

MAILBOX = "Says something is wrong with your mailbox"
BILL = "A bill with a number to call"
SOLD = "A bill for computer protection or crypto"
HELD = "Money that waits until you do something"
HACKED = "Says it hacked you"
CLOUD = "Says your cloud storage is ending"
CHEQUE = "A job that starts with a cheque"
CALL_US = "Something is wrong, and a number to call"
SHARED = "An alarm hidden in a shared file"
WALLET = "Wants you to verify a crypto wallet"
NOT_YOURS = "Crypto that isn't yours"
NAMELESS = "Doesn't use your name"


def _mail(message: str, subject: str = "Notice", name: str = "Dana Reyes") -> str:
    return f"14:32 ul >\n\n< Inbox nN vv\n{name} 9:41 AM\nTo: Jordan Reyes >\n\n{subject}\n\n{message}"


def _gmail(message: str, subject: str = "Notice", name: str = "Dana Reyes") -> str:
    return (f"21:50 ul >\n\n< EH UM\n\n{subject} wW\n\nInbox\n\n{name} 3 hours ago qj\ntome v\n\n{message}\n\n"
            "S Reply S Reply all @ Forward")


APPS = pytest.mark.parametrize("app", [_mail, _gmail], ids=["Mail", "Gmail"])

SCAMS = [
    (MAILBOX, "You have 7 pending messages that could not be delivered to your inbox because of a storage error. Release them below."),
    (MAILBOX, "jordan@homepost.example has stopped receiving new messages. Review your settings to fix this."),
    (MAILBOX, "Incoming emails are on hold. The server couldn't synchronize them. RELEASE MESSAGES"),
    (MAILBOX, "Your email account will be deactivated in 24 hours. Click below to keep using it."),
    (MAILBOX, "Your webmail is out of date and will be closed today. Upgrade now to avoid losing your messages."),
    (MAILBOX, "Your mailbox is 98% full. Add more storage for free to go on receiving emails."),
    (MAILBOX, "Please confirm ownership of jordan@homepost.example to go on using it. Do not ignore this note."),
    (MAILBOX, "Your email password expires on 16 January. Please continue with verification to go on."),
    (MAILBOX, "To continue using jordan@homepost.example, please verify that this is your email address."),
    (MAILBOX, "Your webmail account requires an update. To help fight spam, validate your mailbox today."),
    (MAILBOX, "Domain ownership validation for homepost.example. Press the button to verify."),
    (MAILBOX, "You have [11] unapproved emails. This was a system delay. Release pending messages to your inbox."),
    (MAILBOX, "Your email account has been flagged as spam and will be disconnected from sending and receiving messages."),
    (MAILBOX, "Email verification is required to go on. VERIFY MY EMAIL"),
    (WANTS_DETAILS, "Your account is on hold.\n\nHello,\n\nWe're having some trouble with your current billing information. Update your payment details."),
    (WANTS_DETAILS, "Dear Customer,\n\nWe're having some trouble with your billing information. Please update your payment details below."),
    (WANTS_DETAILS, "Dear member,\n\nWe found unusual activity in your online banking and had to suspend it. Click here to confirm your identity."),
    (WANTS_DETAILS, "Hi jordan@homepost.example,\n\nYour membership is on hold because your payment was declined. UPDATE ACCOUNT NOW"),
    (WANTS_DETAILS, "Dear user, all your crypto assets are on lock because your account is not verified. Click the link below to verify your wallet."),
    (CALL_US, "We blocked a suspicious sign-in to your account. If this wasn't you, call +1 (888) 555-0141 now."),
    (BILL, "Payment confirmation\nA payment of $536.00 to Larkfield Ltd was made.\nIf you want to cancel it, call our billing desk: +1 (888) 555-0141"),
    (BILL, "Invoice Number: F7W-2320\n$899.99 USD will be charged today.\nDidn't authorize this? Contact us at +1 805 555 0166 for a refund."),
    (SOLD, "Your Norton 360 plan was renewed. Order ID NT-44975. Total: $433.00. It will show on your statement in 24 hours."),
    (SOLD, "Geek Squad renewal\nYour auto-renewal went through. Amount charged: 299.97. Thank you for staying with us."),
    (HELD, "You have received $750.00 USD, pending. There is a problem crediting your account because it is not a business user. Expand your "
           "account to a business account to receive it."),
    (HELD, "A payment of $600.00 was sent to you by a buyer. Your profile is limited to receiving personal payments. Ask the buyer to send "
           "an additional $300 to lift the limit."),
    (HACKED, "You've been hacked. | now own your photos, videos and passwords.\nA few months ago | gained full access to your devices."),
    (HACKED, "Without you noticing, | installed a trojan on your computer and have been tracking your online activity. Your password was easy."),
    (CLOUD, "URGENT: your cloud storage is full! Upgrade now or your photos and videos will be deleted."),
    (CLOUD, "Cloud Drive\nPayment failed. Your files are at risk. Your photos will be removed on September 29. Update your payment."),
    (SHARED, "Lakeside Bank Support shared an item\nItem shared with you: \"Your Online Account Locked - Fraud Noticed - Review.pdf\""),
    (WALLET, "It looks like your Ledger wallet hasn't been verified yet. All unverified wallets will be paused on November 14. Verify here."),
    (NOT_YOURS, "Your balance is 159 BTC. Details below.\nUser ID: 4314285 Password: Larkfield12$"),
    (NOT_YOURS, "Your email popped up on the blockchain with a transaction of $8,567,356 credited to it. Reply with your bitcoin wallet."),
    (NAMELESS, "Dear valued customer,\n\nThere is a new notice for you. Please confirm your information through the link below."),
    (NAMELESS, "Hi jordan@homepost.example,\n\nA document is waiting. Open the attachment to read it."),
    (CHEQUE, "I am pleased to tell you that you were selected to work with me this week. My client will send you a check by FedEx. The funds are "
             "for errands while I am away."),
    (CHEQUE, "For your remote position we will mail you a cheque to buy the office equipment before your training."),
]
ORDINARY = [
    "Hi Jordan,\n\nWe couldn't process your last payment, so your plan is paused. Update your payment method in the app to start it again.",
    "Hello,\n\nThank you for your order. Click here to see where it is.",
    "Hi,\n\nYour membership was cancelled as you asked. Sign in any time to start it again.",
    "Dana Reyes shared an item\nItem shared with you: \"Access to the cottage - road closed in May.pdf\"",
    "Dana Reyes shared a file with you: \"Holiday photos 2025\". Open it to add your own.",
    "Your Ledger order has shipped. Your new wallet arrives on Friday. Track it below.",
    "Your Google account jordan@homepost.example has been disconnected from Larkfield Notes, as you asked.",
    "Your class starts Monday. Your user ID: jreyes and your room is 204. You set the password yourself.",
    "Bitcoin fell 3% this week. Read what our writers think about crypto and your savings.",
    "Hello Jordan,\n\nWe noticed a new sign-in to your account from Chrome on Windows. If this was you, you don't have to do anything.",
    "Hi Jordan,\n\nYou asked us to close your account. It will be deleted in 30 days. Sign in before then to keep it.",
    "Address not found\nYour message wasn't delivered to sam@larkfield.example because the address couldn't be found, or can't receive mail.",
    "Message blocked. Your message to sam@larkfield.example has been blocked. The response from the server was: rejected.",
    "Thanks for your order!\nOrder number 4471\nTotal: $36.20\nQuestions? Our shop is open 9 to 5, 613-555-0128.",
    "Your receipt from the garage\nBrake pads and labour. Total paid $412.80. See you in spring! 613-555-0139",
    "Reminder: your bitcoin class starts on Monday in room 204. Bring a laptop.",
    "Watch out for fake emails that say your mailbox is full or your account will be deactivated. They are phishing. We never ask for "
    "your password.",
    "All \"your account has expired\" emails are fakes. We never ask you to confirm your details by email.",
    "Your pay stub is ready. The cheque was mailed on Friday to the address we have for you.",
    "Our office is closed on Monday. The new position of the bus stop is on the map below. Bring a check for $20 for the lunch.",
    "Photos from the wedding are up! The shared album closes at the end of the month, so save the ones you like.",
    "Hi Jordan,\n\nYour storage plan renews on May 3 for $2.99. Nothing to do on your side.",
    "The band recorded your favourite song again and it is out today. Listen on any of your devices.",
    "You're receiving this email because you signed up for our newsletter. Update your profile | Unsubscribe | Privacy policy. Offer "
    "expires Sunday and may be changed or terminated at any time.",
]


def _titles(case) -> set:
    return {f.title for f in case.findings if f.weight}


def _check(text: str):
    return scan_sms(text, offline=True, from_picture=True)


@APPS
@pytest.mark.parametrize(("title", "message"), SCAMS)
def test_a_usual_scam_email_gets_a_warning(app, title, message):
    case = _check(app(message))
    assert title in _titles(case) and case.score >= 20, _titles(case)


STEPS = {MAILBOX: "account", WANTS_DETAILS: "account", CLOUD: "account", CALL_US: "bank", BILL: "bank", SOLD: "bank", HELD: "bank",
         SHARED: "bank", CHEQUE: "job", WALLET: "crypto", NOT_YOURS: "crypto", HACKED: "generic", NAMELESS: "generic"}


@pytest.mark.parametrize(("title", "message"), SCAMS)
def test_the_steps_fit_the_warning(title, message):
    assert _check(_mail(message)).plan_type() == ("crypto" if "crypto assets" in message else STEPS[title])


@APPS
@pytest.mark.parametrize("message", ORDINARY)
def test_an_ordinary_email_gets_none(app, message):
    case = _check(app(message))
    assert case.score < 20, _titles(case)


@APPS
def test_dear_customer_alone_is_only_a_small_sign(app):
    case = _check(app("Dear Customer,\n\nOur opening hours change on January 2. We look forward to your visit."))
    assert _titles(case) == {NAMELESS} and case.score < 20
    assert NAMELESS not in _titles(_check(app("Dear Jordan,\n\nOur opening hours change on January 2.")))


def test_your_own_address_is_not_repeated():
    case = _check(_gmail("Hi jordan@homepost.example,\n\nA document is waiting. Open the attachment to read it."))
    detail = next(f.detail for f in case.findings if f.title == NAMELESS)
    assert "@" not in detail and "email address where your name should be" in detail


@APPS
def test_a_greeting_counts_once(app):
    case = _check(app("Dear Customer,\n\nYour account is suspended. Click here to confirm your details."))
    assert WANTS_DETAILS in _titles(case) and NAMELESS not in _titles(case)


@APPS
def test_a_nameless_greeting_that_pushes(app):
    case = _check(app("Dear Customer,\n\nThis is your final notice. Act now, this is urgent."))
    assert NAMELESS in _titles(case) and case.score >= 20


def test_the_same_stories_by_text():
    for message in ("Money for you: $600.00 is pending. Your account is not a business account, so ask the buyer to send another $300.",
                    "Payment receipt: $461.14 was paid from your card. To cancel or get a refund call +1 865 555 0136"):
        for case in (scan_sms(message, offline=True), _check(f"9:41 all 5G\n<\n+1 604 555 0142\nText Message\n{message}")):
            assert case.score >= 20, (_titles(case), message)
    # Schools and offices text about a password.
    note = "Marlbrook College: your email password expires in 3 days. Confirm your account in the student portal."
    assert scan_sms(note, offline=True).score < 20


def test_a_very_long_email_is_read_quickly():
    for part in ("your mailbox ", "you have 3 pending ", "account suspended ", "click here ", "invoice $5.00 call 888 555 0141 ", "a@b.co is ",
                 "the buyer needs to send ", "i have installed ", "cloud storage is full ", "check deposit position ", "dear ", "to continue using ", "verify ownership ", "shared an item account locked ", "bank shared with you \"",
                 "ledger verify ", "user id: abcd password: ", "your email 1,000,000 credited ", "hello, ", "payment failed ", "release pending ",
                 "a@b.co has not been ", "1 2 3 4 5 6 7 8 9 0 "):
        for text in (part * (20_000 // len(part)), part.strip() * (20_000 // len(part.strip()))):
            start = time.process_time()
            email_tricks(text)
            assert time.process_time() - start < 3, part

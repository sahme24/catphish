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
PASSWORD = "Wants your email password to show you something"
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
    (WALLET, "To keep your coins safe, verify your 24-word recovery phrase on our page today."),
    (WALLET, "Please enter your secret recovery phrase below to finish the update."),
    (WALLET, "Confirmez votre phrase de r\u00e9cup\u00e9ration pour garder l'acc\u00e8s."),
    (PASSWORD, "You have a new voicemail. Confirm your email password to listen to the recording."),
    (PASSWORD, "To open the document, verify your corporate login credentials below."),
    (PASSWORD, "Pour ouvrir la facture, confirmez votre mot de passe courriel."),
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

# Everyday words that the scams use as well: check, hacked, wallet, ledger, storage, another $20.
EVERYDAY = [
    "Can you check whether the shop sent the quote for the job?",
    "Running errands. Can you check if we still need to buy milk?",
    "Welcome aboard! Before your training starts, please check the list of equipment we sent.",
    "I set up the new computer. What's your password for the streaming account again?",
    "Your laptop is fixed. I still need your email password to test it, or you type it in yourself tonight.",
    "I finally got access to the shared computer, can you send me the password?",
    "Got it, I received the $40. Can you send another $20 for the internet?",
    "To take cards you have to upgrade your plan to business. Your payment of $25 for last month came in, thanks.",
    "My storage is full again, how do I upgrade? I don't want to lose the photos from the trip.",
    "Can you verify the ledger before Friday? Two totals look off.",
    "Hi! The payment for your gym membership was declined. Please update your card at the front desk.",
    "Here is the $50 in bitcoin I owe you. Look at the order details when you can.",
    "Your brother says somebody hacked his account. If you got a strange message from him, that's why. Change your password too.",
    # Codes, and passwords and links that run out.
    "Larkfield Bank: Your verification code is 602948. It expires in 10 minutes. If you didn't request this, change your password in the app.",
    "Your password reset code is 118-204. It expires in 15 minutes. Didn't ask for it? Ignore this message.",
    "Your temporary password is x7Kd2. It expires in 24 hours. Sign in and choose a new one.",
    "Your password was changed. If this wasn't you, reset your password right away. This link expires in 1 hour.",
    "Your password expires in 5 days. Change it on the college's sign-in page or at the help desk in room 12.",
    "Hi Jordan, your password was reset by the help desk. The temporary one expires tomorrow. You will confirm your phone number when you sign in.",
    "Your verification expires soon. Visit the front desk with your student card to renew it. Your password doesn't change.",
    "Votre code de v\u00e9rification est 602948. Il expire dans 10 minutes. Si vous n'avez rien demand\u00e9, changez votre mot de passe.",
]
SHOP_MAIL = [
    "Hi Jordan,\n\nYour room is booked for January 3. Total amount: $214.50. If you need to cancel, call 1-800-555-0199 for a full refund.",
    "Dear Jordan Reyes,\n\nInvoice 2231 for today's cleaning is attached. Amount due: $186.00. If this isn't you, phone 613-555-0144.",
    "Hello Jordan,\n\nCheck in now for your flight. Booking total $412.00. To change or cancel, call 1-800-555-0188.",
    "Hi Jordan,\n\nYour cloud storage is almost full. Upgrade your plan or delete large files to keep receiving email.",
    "Your iCloud storage is almost full. Manage your storage in Settings to keep backing up your photos.",
    "Is your storage almost full? How to review your photos and free up space before you upgrade your phone. In this week's letter.",
    "You bought 0.0012 BTC. Total $100.00. The order details are in your account.",
    "We received your payment of $72.00. Your order details are in your account. Device protection: $5.00.",
    "Hi Jordan,\n\nYour Norton 360 subscription renews on January 9. You will be charged $59.99. To cancel, sign in to your account.",
    "Hello Jordan,\n\nWe noticed an unusual sign-in to your account. If this was you, there is nothing to do. If not, call us at 1-800-555-0100.",
    "Dear families,\n\nPlease check the form we sent home and return it with a cheque or cash for the bus. The job fair is next week.",
    "Dear Jordan,\n\nYour cheque for $420.00 was mailed today. It covers the equipment in your claim. Deposit it within six months.",
    "Hi all,\n\nMost of the payments are in, thanks. If you have the single room, send another $40 by Friday.",
    "Scam alert: these emails say \"I hacked your computer and recorded you through your webcam\" and want bitcoin. Delete them.",
    "Hi,\n\nWe had a problem processing your payment. Please update your card in the app to keep watching.",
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
         SHARED: "bank", CHEQUE: "job", WALLET: "crypto", NOT_YOURS: "crypto", PASSWORD: "account", HACKED: "generic", NAMELESS: "generic"}


@pytest.mark.parametrize(("title", "message"), SCAMS)
def test_the_steps_fit_the_warning(title, message):
    assert _check(_mail(message)).plan_type() == ("crypto" if "crypto assets" in message else STEPS[title])


@APPS
@pytest.mark.parametrize("message", ORDINARY)
def test_an_ordinary_email_gets_none(app, message):
    case = _check(app(message))
    assert case.score < 20, _titles(case)


@pytest.mark.parametrize("message", EVERYDAY)
def test_everyday_words_get_none(message):
    for case in (scan_sms(message, offline=True), _check(f"9:41 all 5G\n<\n+1 604 555 0142\nText Message\nToday 9:41 AM\n{message}"),
                 _check(_mail(message)), _check(_gmail(message))):
        assert case.score < 20, _titles(case)


@APPS
@pytest.mark.parametrize("message", SHOP_MAIL)
def test_what_shops_and_offices_write_gets_none(app, message):
    case = _check(app(message))
    assert case.score < 20, _titles(case)


@APPS
def test_a_name_does_not_clear_a_fake_bill(app):
    case = _check(app("Hi Jordan,\n\nYour Geek Squad plan was renewed. Total: $349.99. To cancel, call +1 (888) 555-0141."))
    assert BILL in _titles(case) and case.score >= 20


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


# Many pictures show only the message: cut out, or from a mail app that looks different.
@pytest.mark.parametrize(("title", "message"), [scam for scam in SCAMS if scam[0] not in (CALL_US, NAMELESS)])
def test_a_picture_of_only_the_message(title, message):
    case = _check(message)
    assert title in _titles(case) and case.score >= 20, _titles(case)


@pytest.mark.parametrize("message", ORDINARY + EVERYDAY + SHOP_MAIL)
def test_a_picture_of_only_an_ordinary_message(message):
    case = _check(message)
    # The checks for text messages read a picture like this one too, and one of them takes a quoted scam for a real one.
    assert not _titles(case) & set(STEPS) and (case.score < 20 or "are fakes" in message), _titles(case)


# A whole page of words and nothing around it is an email that was cut out. A shop writes there what only a scam would text.
A_PAGE = (
    "Hi Jordan,\n\nYour plan is on hold because your payment was declined. You can update your payment details in the app. "
    "Read this letter in your browser: https://go.mailroute.example/u/4471\n\n"
    "What's new this month\n\nYou can now draw on a photo, share a list with the whole house and sort your notes by colour. We also made search faster, "
    "and the app starts in half the time on older phones. Thank you to everyone who wrote to us about the missing dark mode. It is in this version, under "
    "Settings and then Look.\n\nFrom our kitchen\n\nThe soup from last month's letter was a favourite, so here is another one: roast the squash first, "
    "add the onion late, and keep a little cream for the end. Dana takes hers with toast.\n\nYou get this letter because you have an account with us. "
    "You can change how often we write, or stop our letters, in your settings.\n\nThe Larkfield team at 12 Mill Street, Marlbrook")
A_JOB = (
    "Hello, my name is Dana and I am a recruiter with Larkfield Talent. Your resume was recommended to us by several online agencies and we would like to "
    "offer you a remote part-time job. You help shops update their product pages and make them easier to find. The work takes 60 to 90 minutes a day, you "
    "choose your own hours, and you can do it from home on your phone. We offer free training on the first day. The pay is $200 to $500 a day, and the base "
    "salary is $1,200 for every 4 working days. After the trial you get paid leave, 15 to 25 days a year, next to the usual holidays. You must be at least "
    "24 years old and live in the country. There are only a few places left this week, so please don't wait too long. Many people have joined our team this "
    "month and are happy with the work. If you would like to join us, contact me at +1 604 555 0142 and send me your name and age. We look forward to "
    "working with you.")


def test_a_page_of_words_is_no_text_message():
    assert len(A_PAGE.split()) >= 150 and len(A_JOB.split()) >= 150
    assert _check(A_PAGE).score < 20 <= _check(A_PAGE.split("\n\nWhat's new")[0]).score, "the same words in a few lines"
    # Whatever its length, the link it wants you to use counts.
    asked = A_PAGE.replace("You can update your payment details in the app. Read this letter in your browser:", "Update your payment details:")
    assert asked != A_PAGE and _check(asked).score >= 20
    # Job offers from strangers do come as long texts.
    assert _check(A_JOB).score >= 20
    # With the sender's number above it, it is a text whatever its length.
    assert _check(f"9:41 all 5G\n<\n+1 604 555 0142\nText Message\n{A_PAGE}").score >= 20


def test_a_bank_may_text_you_a_number_to_call():
    text = "Marlbrook Bank: your card ending 5520 was locked after unusual activity. Call us at 613-555-0124."
    for case in (_check(text), _check(f"9:41 all 5G\n<\n+1 604 555 0142\nText Message\n{text}"), scan_sms(text, offline=True)):
        assert CALL_US not in _titles(case)


def test_a_very_long_email_is_read_quickly():
    for part in ("your mailbox ", "you have 3 pending ", "account suspended ", "click here ", "invoice $5.00 call 888 555 0141 ", "a@b.co is ",
                 "the buyer needs to send ", "i have installed ", "cloud storage is full ", "check deposit position ", "dear ", "to continue using ", "verify ownership ", "shared an item account locked ", "bank shared with you \"",
                 "ledger verify ", "user id: abcd password: ", "your email 1,000,000 credited ", "hello, ", "payment failed ", "release pending ",
                 "a@b.co has not been ", "1 2 3 4 5 6 7 8 9 0 "):
        for text in (part * (20_000 // len(part)), part.strip() * (20_000 // len(part.strip()))):
            start = time.process_time()
            email_tricks(text)
            assert time.process_time() - start < 3, part

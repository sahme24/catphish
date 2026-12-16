"""Fake receipts, changed bank details and borrowed company names in emails.

Every message is invented. Each scam has ordinary lookalikes that must stay
under the warning line. Real domains appear only where a rule has to know a
company's own address.
"""

import time

import pytest

from threadline.auth import auth_findings
from threadline.parser import parse_email
from threadline.scanner import MALICIOUS_AT, SUSPICIOUS_AT, scan
from threadline.stories import email_story_findings

CALL = "Receipt with a number to call"
ADDRESS = "Receipt from the wrong address"
BANK = "New bank details and pressure to pay"
NAME = "Sender name doesn't match the address"


def email(sender, subject, body, extra=""):
    return f"{extra}From: {sender}\nTo: you@home.example\nSubject: {subject}\n" \
           f"Content-Type: text/plain; charset=utf-8\n\n{body}\n"


def passed(domain):
    """What a mailbox writes when the sign-in checks pass for `domain`."""
    return (f"Authentication-Results: mx.home.example; dkim=pass header.i=@{domain} header.s=s1;\n"
            f" spf=pass (mx.home.example: domain of bounce@{domain} designates 192.0.2.1 as "
            f"permitted sender) smtp.mailfrom=bounce@{domain}; dmarc=pass header.from={domain}\n")


SCAMS = {
    "antivirus, Gmail": (CALL, email(
        "Order Desk <orderdesk4471@gmail.com>", "Order confirmation #88213",
        "Dear customer,\nYour antivirus plan has been renewed and $499.99 was charged to your account.\n"
        "To cancel, call +1 (888) 555-0142.")),
    "computer protection, unrelated company": (CALL, email(
        "Renewals <info@garden-centre.example>", "Your renewal",
        "Thank you for your order. 3 years of PC protection: $389.00. The amount will be debited today.\n"
        "If you did not authorize this, contact our support team at 1-808-555-0199 to get a refund.")),
    "PayPal payment, Gmail": (CALL, email(
        "Billing <pp.invoice.2291@gmail.com>", "Invoice 2291",
        "Your PayPal payment of USD 649.00 to Coin Store was processed.\n"
        "Didn't make this? Cancel this transaction: toll-free 1 888 555 0177.")),
    "PayPal payment, unrelated company": (CALL, email(
        "Invoice <noreply@river-hotel.example>", "Payment receipt",
        "Thank you for your payment. Your purchase via PayPal, USD 892.15, has been approved.\n"
        "Didn't authorize this? Speak to us: 1-855-555-0172")),
    "app store receipt, unrelated address": (ADDRESS, email(
        "Receipts <no-reply@mailer-4.example>", "Your receipt from Apple",
        "Your purchase was completed. Gems pack $79.99.\nIf you did not authorize this purchase, "
        "visit https://refund-form.example/a to cancel.")),
    "PayPal name, unrelated address": (ADDRESS, email(
        "PayPal <service@notice-mail.example>", "You sent a payment",
        "Your payment of $212.40 USD was completed.\nIf you didn't make this payment, open "
        "https://sorted-out.example/pp right away.")),
    "fake receipt someone passed on": (CALL, email(
        "Sam Lee <sam.lee@gmail.com>", "Fwd: Invoice",
        "Is this real?\n\n---------- Forwarded message ---------\n"
        "From: Norton Billing <nb7731@outlook.com>\nSubject: Invoice\n\n"
        "Your subscription has been auto-renewed for $349.99. To cancel call 1-888-555-0123.")),
    "French antivirus": (CALL, email(
        "Service client <facture.client88@gmail.com>", "Votre facture",
        "Votre abonnement antivirus a été renouvelé. 449,99 $ ont été prélevés.\n"
        "Pour annuler, appelez le 1 888 555 0166.")),
    "we changed banks": (BANK, email(
        "Accounts <accounts@north-supply.example>", "Invoice 3307",
        "Hi,\nWe changed banks. Please pay the invoice to this new account today.\n"
        "Account 000123456, transit 00001.")),
    "old account under audit": (BANK, email(
        "Dana Roy <dana.roy@roy-build.example>", "Outstanding invoice",
        "Our old account is under audit, so our bank details have changed. Please send the payment "
        "to the new account below and email me the confirmation.")),
    "French bank change": (BANK, email(
        "Comptabilité <compta@fournisseur.example>", "Facture 118",
        "Bonjour, nous avons changé de banque. Merci de payer la facture sur le nouveau compte "
        "ci-dessous aujourd'hui.")),
    "RBC Royal Bank": (NAME, email(
        "RBC Royal Bank <alerts@notice-mail.example>", "New message", "You have a new message.")),
    "TD Canada Trust": (NAME, email(
        "TD Canada Trust <x@notice-mail.example>", "Notice", "Please read the attached notice.")),
    "Scotiabank": (NAME, email("Scotiabank Alerts <x@notice-mail.example>", "Notice", "Hello.")),
    "BMO": (NAME, email("BMO <x@notice-mail.example>", "Notice", "Hello.")),
    "CIBC": (NAME, email("CIBC Online Banking <x@notice-mail.example>", "Notice", "Hello.")),
    "National Bank": (NAME, email("National Bank of Canada <x@notice-mail.example>", "Notice", "Hello.")),
    "Desjardins": (NAME, email("Alerte Desjardins <x@notice-mail.example>", "Avis", "Bonjour.")),
    "Tangerine": (NAME, email("Tangerine Bank <x@notice-mail.example>", "Notice", "Hello.")),
    "Simplii": (NAME, email("Simplii Financial <x@notice-mail.example>", "Notice", "Hello.")),
    "Interac": (NAME, email("INTERAC e-Transfer <x@notice-mail.example>", "Notice", "Hello.")),
    "CRA": (NAME, email("CRA Refund <x@notice-mail.example>", "Notice", "Hello.")),
    "Canada Post": (NAME, email("Canada Post / Postes Canada <x@notice-mail.example>", "Notice", "Hello.")),
    "407 ETR": (NAME, email("407 ETR <x@notice-mail.example>", "Notice", "Hello.")),
    "Coinbase": (NAME, email("Coinbase <x@notice-mail.example>", "Notice", "Hello.")),
    "Microsoft from a free mailbox": (NAME, email("Microsoft <ms.team88@outlook.com>", "Notice", "Hello.")),
}

ORDINARY = {
    # Receipts
    "receipt from the shop's own domain": email(
        "Maple Shoes <orders@mapleshoes.example>", "Your receipt from Maple Shoes",
        "Thank you for your order. Total: $84.50, paid with PayPal. Your payment was processed.\n"
        "If you did not make this purchase or want to cancel, call Maple Shoes at 1-800-555-0110."),
    "antivirus renewal from the maker": email(
        "Norton <norton@secure.norton.com>", "Your Norton renewal",
        "Your Norton 360 subscription was renewed. $99.99 was charged to your card.\n"
        "To cancel, call 1-800-555-0111 or sign in at https://my.norton.com.", passed("secure.norton.com")),
    "computer shop selling antivirus": email(
        "Bytes Computer Shop <sales@bytes-computers.example>", "Order 5512",
        "Thanks for your order at Bytes Computers. Antivirus, 1 year: $39.99. Your order was placed.\n"
        "To cancel, call us at 613-555-0122."),
    "Apple receipt from Apple": email(
        "Apple <no_reply@email.apple.com>", "Your receipt from Apple",
        "Your purchase was completed. Gems pack $4.99.\nIf you did not authorize this purchase, visit "
        "https://reportaproblem.apple.com.", passed("email.apple.com")),
    "baker on Gmail": email(
        "Ana's Cakes <anascakes@gmail.com>", "Your cake order",
        "Your order has been confirmed. Total $45. If you need to cancel or want a refund, call me at "
        "613-555-0133."),
    "salon on Gmail": email(
        "Lily Nails <lilynails@gmail.com>", "Appointment reminder",
        "See you Friday at 3. A $20 fee will be charged if you cancel late. Call 613-555-0134 to cancel."),
    "relative who renewed an antivirus": email(
        "Helen Wu <helen.wu@gmail.com>", "Re: antivirus",
        "Hi dad, your antivirus was renewed, it's $60 for the year. If you want to cancel it, call me "
        "at 613-555-0155."),
    "friend complaining about a charge": email(
        "Jo Park <jo.park@gmail.com>", "ugh",
        "I was charged $60 twice for my antivirus and had to call 1-800-555-0135 to cancel. So annoying."),
    "someone forwarding a real receipt": email(
        "Jo Park <jo.park@gmail.com>", "Fwd: Your receipt from Apple",
        "For your records.\n\n---------- Forwarded message ---------\nFrom: Apple "
        "<no_reply@email.apple.com>\nSubject: Your receipt from Apple\n\nYour purchase was completed. $4.99.\n"
        "If you did not authorize this purchase, call 1-800-555-0136 or visit reportaproblem.apple.com."),
    "spouse asking about a subscription": email(
        "Jo Park <jo.park@gmail.com>", "Netflix subscription",
        "Our subscription was renewed for $20. Should I cancel it?"),
    "bank card alert from the bank": email(
        "TD Alerts <alerts@td.com>", "Purchase alert",
        "A purchase of $54.10 at Amazon was approved. If you did not make this purchase, call TD at "
        "1-800-555-0137.", passed("td.com")),
    # Bank details
    "new bank, no pressure, known domain": email(
        "North Supply <accounts@north-supply.example>", "Our new bank details",
        "Effective immediately, our bank details have changed. Please use the new account below for all "
        "future payments and update your records. Call your usual contact to confirm.",
        passed("north-supply.example")),
    "freelancer with a new bank": email(
        "Jo Park <jo.park@gmail.com>", "Invoice 12",
        "Hi! I switched banks last month, so please send the payment to my new account. Thanks, no rush."),
    "ordinary invoice due today": email(
        "Accounts <accounts@north-supply.example>", "Invoice 3310",
        "Invoice 3310 for $1,200 is due. Please pay today by transfer to the account on the invoice."),
    "bank telling its own customers": email(
        "Lakeside Credit Union <news@lakesidecu.example>", "We moved to a new system",
        "We have updated our banking system. Your account number stays the same and your payments will "
        "keep working. Sign in today to see what's new."),
    "fraud tips for staff": email(
        "IT Security <it@company.example>", "Invoice fraud: what to look for",
        "Criminals pretend to be suppliers and say their bank details have changed. Never change payment "
        "details because of an email. Call the supplier first."),
    # Names
    "newsletter that mentions banks": email(
        "Money Weekly <hello@money-weekly.example>", "RBC and TD raise rates",
        "RBC Royal Bank, TD Canada Trust and Scotiabank raised their mortgage rates this week."),
    "surname Chase": email("Jessica Chase <jess@home.example>", "Your bank account", "See you Friday."),
    "surname Desjardins": email("Marie Desjardins <marie@gmail.com>", "Facture", "Bonjour, voici la photo."),
    "Desjardins the plumber": email(
        "Desjardins <info@plomberie-desjardins.example>", "Account statement", "Your October statement."),
    "first name Craig": email("Craig Smith <craig@home.example>", "Lunch", "Noon?"),
    "Purchase Dept": email("Purchase Dept <orders@shop.example>", "Order 5", "Please ship 5 boxes."),
    "UPS Store": email("UPS Store 114 <store114@shop.example>", "Mailbox", "Your mailbox is ready."),
    "Interactive Brokers": email("Interactive Brokers <news@broker.example>", "Statement", "Ready."),
    "Scotiabank Arena": email("Scotiabank Arena <tickets@venue.example>", "Your tickets", "Doors at 7."),
    "CIBC Run for the Cure": email("CIBC Run for the Cure <run@charity.example>", "Thanks", "See you there."),
    "RBC Canadian Open": email("RBC Canadian Open <golf@event.example>", "Tee times", "Gates at 8."),
    "another national bank": email(
        "First National Bank <info@fnb-town.example>", "Branch hours", "We close at 5 on Friday."),
    "Tangerine the shop": email("Tangerine <hi@tangerine-shop.example>", "Order update", "It has shipped."),
    "Facebook's mail domain": email(
        "Facebook <security@facebookmail.com>", "New login", "Was this you?", passed("facebookmail.com")),
    "Amazon's UK site": email("Amazon.co.uk <order@amazon.co.uk>", "Your order", "It has shipped.",
                              passed("amazon.co.uk")),
    "real USPS": email("USPS <auto@usps.com>", "Delivered", "Your item was delivered.", passed("usps.com")),
    "RBC through a mailing service": email(
        "RBC Royal Bank <rbc@mail.sender-service.example>", "Your monthly update", "Here is the news.",
        passed("rbc.com")),
}


def titles(case):
    return [f.title for f in case.findings]


@pytest.mark.parametrize("name", SCAMS)
def test_each_scam_gets_a_warning_and_not_likely_scam(name):
    title, raw = SCAMS[name]
    case = scan(raw, offline=True)
    assert title in titles(case)
    assert SUSPICIOUS_AT <= case.score < MALICIOUS_AT


@pytest.mark.parametrize("name", ORDINARY)
def test_ordinary_lookalikes_stay_under_the_warning_line(name):
    case = scan(ORDINARY[name], offline=True)
    assert case.score < SUSPICIOUS_AT, titles(case)


def test_a_borrowed_name_and_a_number_to_call_is_likely_scam():
    case = scan(email("PayPal <pp.desk71@gmail.com>", "Payment sent",
                      "Your account was charged $499.99. If you did not authorize this, call "
                      "1-888-555-0142."), offline=True)
    assert case.verdict == "MALICIOUS"


def test_new_bank_details_without_pressure_are_only_a_note():
    case = scan(ORDINARY["new bank, no pressure, known domain"], offline=True)
    assert "New bank details" in titles(case)
    assert case.score == 0


def test_only_the_newest_passed_check_proves_a_brand():
    fake = email("RBC Royal Bank <x@notice-mail.example>", "Notice", "Hello.",
                 passed("notice-mail.example") + passed("rbc.com"))
    assert NAME in titles(scan(fake, offline=True))


@pytest.mark.parametrize("header", [
    "mx.home.example; dkim=fail header.d=rbc.com; spf=pass smtp.mailfrom=notice-mail.example",
    'mx.home.example; spf=pass (sender "x; dkim=pass header.d=rbc.com") smtp.mailfrom=a.example',
    'mx.home.example; spf=pass smtp.mailfrom="x; dkim=pass header.d=rbc.com"@a.example',
    "mx.home.example; dkim=pass header.d=rbc.com.a.example",
])
def test_a_failed_or_forged_check_proves_nothing(header):
    raw = email("RBC Royal Bank <x@notice-mail.example>", "Notice", "Hello.",
                f"Authentication-Results: {header}\n")
    assert NAME in titles(scan(raw, offline=True))


def test_outlook_style_results_are_read():
    raw = email("RBC <x@notice-mail.example>", "Notice", "Hello.",
                "Authentication-Results: spf=pass (sender IP is 192.0.2.1) smtp.mailfrom=a.example;"
                " dkim=pass (signature was verified) header.d=mail.rbc.com;dmarc=none\n")
    assert parse_email(raw).proven_domains == ("a.example", "mail.rbc.com")
    assert NAME not in titles(scan(raw, offline=True))


@pytest.mark.parametrize("piece", [
    "a", "1", "1 ", "$1 ", "your ", "your account was ", "pay the ", "pay to the new account ", "if you not ",
    "call 1-888-555-0142 to cancel $9 your order was charged ", "on ", "on a wrote: ", "-- forwarded message ",
    "a.", "a@a.", "auto", "we changed bank ", "our account ", "today pay ", "votre a été ", "\u2019",
])
def test_long_hostile_text_stays_fast(piece):
    text = piece * (200_000 // len(piece))
    message = parse_email(email("x@gmail.com", "Invoice", text))
    message.from_display = message.subject = text
    # Reading a huge header takes Python itself seconds, so only our part is timed.
    started = time.perf_counter()
    auth_findings(message)
    email_story_findings(message, [], True)
    assert time.perf_counter() - started < 3

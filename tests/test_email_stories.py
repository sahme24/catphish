"""Fake receipts, changed bank details and borrowed company names in emails.

Every message is invented. Each scam has ordinary lookalikes that must stay
under the warning line. Real domains appear only where a rule has to know a
company's own address. About a third of them moved to tests/holdout, which
tuning never looks at.
"""

import time

import pytest

from threadline.auth import auth_findings
from threadline.parser import parse_email
from threadline.scanner import MALICIOUS_AT, SUSPICIOUS_AT, scan
from threadline.stories import email_story_findings

CALL = "Receipt with a number to call"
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
    "PayPal payment, Gmail": (CALL, email(
        "Billing <pp.invoice.2291@gmail.com>", "Invoice 2291",
        "Your PayPal payment of USD 649.00 to Coin Store was processed.\n"
        "Didn't make this? Cancel this transaction: toll-free 1 888 555 0177.")),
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
    "French bank change, no calls": (BANK, email(
        "Comptabilité <compta@fournisseur.example>", "Changement de coordonnées bancaires",
        "Bonjour, veuillez procéder au règlement de la facture 118 aujourd'hui vers notre nouveau compte "
        "bancaire. Inutile d'appeler, je suis en réunion.")),
    "RBC Royal Bank": (NAME, email(
        "RBC Royal Bank <alerts@notice-mail.example>", "New message", "You have a new message.")),
    "Scotiabank": (NAME, email("Scotiabank Alerts <x@notice-mail.example>", "Notice", "Hello.")),
    "National Bank": (NAME, email("National Bank of Canada <x@notice-mail.example>", "Notice", "Hello.")),
    "Desjardins": (NAME, email("Alerte Desjardins <x@notice-mail.example>", "Avis", "Bonjour.")),
    "Tangerine": (NAME, email("Tangerine Bank <x@notice-mail.example>", "Notice", "Hello.")),
    "Simplii": (NAME, email("Simplii Financial <x@notice-mail.example>", "Notice", "Hello.")),
    "Interac": (NAME, email("INTERAC e-Transfer <x@notice-mail.example>", "Notice", "Hello.")),
    "Canada Post": (NAME, email("Canada Post / Postes Canada <x@notice-mail.example>", "Notice", "Hello.")),
    "Microsoft from a free mailbox": (NAME, email("Microsoft <ms.team88@outlook.com>", "Notice", "Hello.")),
}

ORDINARY = {
    # Receipts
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
    "relative who renewed an antivirus": email(
        "Helen Wu <helen.wu@gmail.com>", "Re: antivirus",
        "Hi dad, your antivirus was renewed, it's $60 for the year. If you want to cancel it, call me "
        "at 613-555-0155."),
    "someone forwarding a real receipt": email(
        "Jo Park <jo.park@gmail.com>", "Fwd: Your receipt from Apple",
        "For your records.\n\n---------- Forwarded message ---------\nFrom: Apple "
        "<no_reply@email.apple.com>\nSubject: Your receipt from Apple\n\nYour purchase was completed. $4.99.\n"
        "If you did not authorize this purchase, call 1-800-555-0136 or visit reportaproblem.apple.com."),
    # Bank details
    "new bank, no pressure, known domain": email(
        "North Supply <accounts@north-supply.example>", "Our new bank details",
        "Effective immediately, our bank details have changed. Please use the new account below for all "
        "future payments and update your records. Call your usual contact to confirm.",
        passed("north-supply.example")),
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
    "Interactive Brokers": email("Interactive Brokers <news@broker.example>", "Statement", "Ready."),
    "Scotiabank Arena": email("Scotiabank Arena <tickets@venue.example>", "Your tickets", "Doors at 7."),
    "CIBC Run for the Cure": email("CIBC Run for the Cure <run@charity.example>", "Thanks", "See you there."),
    "RBC Canadian Open": email("RBC Canadian Open <golf@event.example>", "Tee times", "Gates at 8."),
    "another national bank": email(
        "First National Bank <info@fnb-town.example>", "Branch hours", "We close at 5 on Friday."),
    "Facebook's mail domain": email(
        "Facebook <security@facebookmail.com>", "New login", "Was this you?", passed("facebookmail.com")),
    "Amazon's UK site": email("Amazon.co.uk <order@amazon.co.uk>", "Your order", "It has shipped.",
                              passed("amazon.co.uk")),
    "real USPS": email("USPS <auto@usps.com>", "Delivered", "Your item was delivered.", passed("usps.com")),
    "RBC through a mailing service": email(
        "RBC Royal Bank <rbc@mail.sender-service.example>", "Your monthly update", "Here is the news.",
        passed("rbc.com").replace("header.from=rbc.com", "header.from=mail.sender-service.example")),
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
    # Reading a huge header takes Python itself seconds, so only our part is timed, and only its own
    # work, so a busy machine doesn't fail it.
    started = time.thread_time()
    auth_findings(message)
    email_story_findings(message, [], True)
    assert time.thread_time() - started < 3


# --- The common scam stories (parcel, fine, refund, prize, account) in emails.
# Texts get these from the same rule. An email needs a second sign before the
# story alone is a warning, because newsletters, banks and shops use the same
# words every day.

STORY = "Common scam story with a link"


def failed(domain):
    """What a mailbox writes when the sign-in checks fail for `domain`."""
    return (f"Authentication-Results: mx.home.example; dkim=none; spf=fail smtp.mailfrom={domain};"
            f" dmarc=fail header.from={domain}\n")


STORY_SCAMS = {
    "parcel on hold, failed checks": email(
        "Delivery Service <notice@parcel-notice.example>", "Your parcel is on hold",
        "We were unable to deliver your parcel because the address is incomplete.\n"
        "Update your address within 48 hours: https://redeliver-now.example/a1",
        failed("parcel-notice.example")),
    "unpaid toll from a free mailbox": email(
        "Toll Services Department <tollservices.notice@outlook.com>", "Toll balance",
        "Your toll account has a balance of $6.99 that is past due.\n"
        "Please pay the balance online: https://tollpay-center.example/p"),
    "tax refund from a free mailbox": email(
        "Revenue Refund Office <refund.office2291@gmail.com>", "Refund notification",
        "You are eligible for a tax refund of $412.60.\nSubmit your claim here: "
        "https://refund-portal.example/c"),
    "gift card prize, failed checks": email(
        "Customer Rewards <rewards@promo-mailer.example>", "You have been selected",
        "Congratulations! You won a $500 gift card. Claim it before Friday: "
        "https://claim-reward.example/g", failed("promo-mailer.example")),
    "account on hold, failed checks": email(
        "Account Services <alert@acct-services.example>", "About your account",
        "Your account is on hold after a sign-in from a new device.\n"
        "Review it here: https://secure-verify.example/login",
        failed("acct-services.example")),
    "French parcel fees from a free mailbox": email(
        "Service Livraison <service.livraison77@gmail.com>", "Votre colis",
        "Votre colis est en attente. Des frais de livraison de 1,99 EUR sont dus.\n"
        "Payez ici : https://colis-suivi.example/f"),
    "a buyer who already paid": email(
        "Marketplace Support Team <market.support.desk@outlook.com>", "Your item sold",
        "Good news, the buyer has paid for your item. Confirm your details to receive the money: "
        "https://safe-pay-confirm.example/r"),
    "parking fine, failed checks": email(
        "Parking Enforcement <tickets@city-parking.example>", "Parking violation",
        "A parking violation was issued to your vehicle. The fine is outstanding.\n"
        "Settle it online today: https://parking-pay.example/t", failed("city-parking.example")),
    "lost phone found, failed checks": email(
        "Device Locator <notify@locator-mail.example>", "Your lost iPhone",
        "Your lost iPhone was located. See where it is on the map: https://map-locate.example/m",
        failed("locator-mail.example")),
}

STORY_ORDINARY = {
    "shop's delivery notice with a tracking site": email(
        "Maple Goods <orders@maplegoods.example>", "Your package is on its way",
        "Your package has shipped. Delivery is pending and it should arrive Tuesday.\n"
        "Track it here: https://track.parcel-tracker.example/123",
        passed("maplegoods.example")),
    "bank statement with an online banking site": email(
        "Northern Credit Union <statements@ncu.example>", "Your statement is ready",
        "Your account statement for November is ready. Review it in online banking: "
        "https://online.ncu-banking.example/statements", passed("ncu.example")),
    "newsletter about tax refunds": email(
        "Money Weekly <hello@money-weekly.example>", "When will my tax refund arrive?",
        "This week: most people who filed online get their tax refund in two weeks. If you are "
        "eligible for the new rebate, it is added automatically.\nRead more: "
        "https://news.money-weekly-media.example/refunds\nUnsubscribe: https://lists.example/u"),
    "store announcing contest winners": email(
        "Corner Books <news@cornerbooks.example>", "Our summer contest winners",
        "Congratulations to the three winners of our reading contest! Each won a $50 gift card. "
        "We will contact them this week.\nSee the photos: https://photos.example/contest",
        passed("cornerbooks.example")),
    "friend whose own parcel was held": email(
        "Priya Nair <priya.nair@gmail.com>", "my package",
        "Ugh, my package was held at customs and I had to pay a fee before they would deliver it. "
        "Here is the tracking page if you are curious: https://tracker.example/abc"),
    "bank's fraud tips": email(
        "Northern Credit Union <security@ncu.example>", "How to spot a fake message",
        "If a message says your account is suspended and asks you to verify your card, do not "
        "click. Learn the signs: https://www.getcybersafe.gc.ca", passed("ncu.example")),
    "city's parking newsletter": email(
        "City News <news@mytown.example>", "Winter parking rules",
        "Overnight parking tickets are issued during snow clearing. You can pay a parking fine "
        "online or appeal it. Details: https://snow.mytown-info.example/parking",
        passed("mytown.example")),
    "marketplace tips newsletter": email(
        "Sellers Digest <digest@sellers-digest.example>", "Selling tips",
        "Never ship before the buyer has paid. Watch for anyone who says they paid for your item "
        "and sends you a link. More tips: https://blog.example/safe-selling"),
    "courier's own notice, mailing service": email(
        "Purolator <notify@mail.sender-service.example>", "Delivery attempted",
        "We attempted to deliver your package. Reschedule delivery at "
        "https://www.purolator.com/r/1", passed("purolator.com")),
}


@pytest.mark.parametrize("name", STORY_SCAMS)
def test_a_scam_story_email_with_a_second_sign_is_flagged(name):
    case = scan(STORY_SCAMS[name], offline=True)
    assert STORY in titles(case)
    assert case.score >= SUSPICIOUS_AT, titles(case)


@pytest.mark.parametrize("name", STORY_ORDINARY)
def test_ordinary_email_with_story_words_stays_clean(name):
    case = scan(STORY_ORDINARY[name], offline=True)
    assert case.score < SUSPICIOUS_AT, titles(case)
    assert STORY not in [f.title for f in case.findings if f.weight >= 20]


def test_the_story_alone_from_an_unknown_sender_is_not_a_warning():
    raw = email("Delivery Service <notice@parcel-notice.example>", "Your parcel is on hold",
                "We were unable to deliver your parcel. Update your address: "
                "https://redeliver-now.example/a1")
    story = [f for f in scan(raw, offline=True).findings if f.title == STORY]
    assert story and story[0].weight < SUSPICIOUS_AT


def test_a_link_to_the_senders_own_site_is_not_the_story():
    raw = email("Delivery Service <notice@parcel-notice.example>", "Your parcel is on hold",
                "We were unable to deliver your parcel. Update your address: "
                "https://track.parcel-notice.example/a1", failed("parcel-notice.example"))
    assert STORY not in titles(scan(raw, offline=True))


def test_story_words_far_apart_in_a_long_email_are_not_a_story():
    raw = email("Deals <deals@freemail-deals.example>", "Weekly deals",
                "Your account page has a new look. " + "Lots of other news here. " * 40
                + "Orders over $50 ship free and will be delivered within a week. Verify nothing. "
                "https://shop.example/deals", failed("freemail-deals.example"))
    assert STORY not in titles(scan(raw, offline=True))

"""A company's real phone number is as good as its real link. Any other number isn't."""

import json
from pathlib import Path

import pytest

from threadline import known_numbers
from threadline.known_numbers import as_links, in_digits, site_of, without_payees
from threadline.sms import scan_sms
from threadline.stories import vouched_for

LISTED = json.loads((Path(known_numbers.__file__).with_name("patterns") / "own_numbers.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("written", ["1-800-769-2555", "(800) 769-2555", "1 800 769 2555", "18007692555", "+1 800.769.2555", "800-769-2555", "1 (800) 769\u20112555"])
def test_a_number_is_found_however_it_is_written(written):
    assert site_of(written)
    assert as_links(f"Call {written}, or visit a branch")[0] == f"Call www.{site_of(written)}/tel, or visit a branch"


@pytest.mark.parametrize("letters,digits", [
    ("1-877-CALL-BMO", "1-877-2255266"), ("1-800-GO-FEDEX", "1-800-4633339"), ("1 888 SHIP-123", "1 888 7447123"), ("1-800-CONTACTS", "1-800-2668228"),
])
def test_letters_are_read_as_the_keys_you_press(letters, digits):
    assert in_digits(f"Call {letters} now") == f"Call {digits} now"


@pytest.mark.parametrize("text", ["Call 1-800-555-0134 NOW", "Order 800 IN STOCK TODAY", "Room 888 IS READY", "Your code is 448120", "Pay $1,800.00 by 5 PM", "Bus 855 STOPS HERE"])
def test_other_words_and_sums_are_left_alone(text):
    assert as_links(text) == (text, [])


# Strangers can send a bill, a form or an offer from these sites, so a link there vouches for nobody.
# The phone number is still the company's.
ONLY_THE_NUMBER = {"adobe.com", "cash.app", "docusign.com", "dropbox.com", "etsy.com", "roblox.com", "stripe.com"}


def test_the_list_holds_numbers_of_sites_we_vouch_for():
    assert len(LISTED) > 100
    for site, numbers in LISTED.items():
        assert vouched_for(site) is not (site in ONLY_THE_NUMBER), site
        for number in numbers:
            assert number.isdigit() and 6 <= len(number) <= 12, (site, number)
            assert not number.startswith(("900", "976")) and number[3:8] != "55501", (site, number)


GENUINE = """
    RBC: we blocked your card to protect you. Please call us today at 1-800-769-2555.
    Royal Bank: your card has been blocked. Call 1-800-769-2555 to unblock it. https://www.rbc.com
    Bank of Montreal: your card has been blocked. Call 1-877-CALL-BMO to unblock it.
    Rogers: your service will be suspended for non-payment. Pay now at rogers.com/pay or call 1-888-764-3771.
    RBC: a purchase of $640.00 was made on your card. If this was not you, call 1-800-769-2511.
    BMO: unusual activity on your card. Call us at 1-877-225-5266 right away.
    CIBC: a new phone was added to your account. If this wasn't you, call 1-800-465-2422.
    PayPal: you sent $84.10 to Larkfield Shoes. Not you? Call 1-888-221-1161.
    Desjardins : votre carte a été bloquée. Appelez le 1-800-224-7737 pour la débloquer.
    Rogers : votre ligne sera suspendue. Appelez le 1-888-764-3771 pour payer.
""".strip().splitlines()

SCAMS = """
    RBC: we blocked your card to protect you. Please call us today at 1-800-769-2556.
    RBC: your card has been blocked. Call 1-888-555-0141 to unblock it. Our old number was 1-800-769-2555.
    RBC: your card has been blocked. Unblock it at rbc-secure-login.top or call 1-800-769-2555.
    RBC: your card is blocked. Call 1-800-769-2555 or reply with your card number and PIN.
    RBC: an agent calls you from 1-800-769-2555 in 5 minutes. Read them the 6-digit code we just sent you.
    PayPal: your account is locked. Call 1-888-PAY-SAFE now to unlock it. https://www.paypal.com
    RBC : appelez le 1-800-769-2555 et ayez votre mot de passe en main. rbc.com
""".strip().splitlines()


@pytest.mark.parametrize("text,site", [
    ("Experian: your dispute is closed. Questions? Call 1-800-685-1111.", "experian.com"), ("Synchrony: your dispute is closed. Questions? Call 1-800-685-1111.", "synchrony.com"),
    ("Medicare: your card is in the mail. Questions? 1-800-633-4227", "medicare.gov"), ("Aetna: your card is in the mail. Questions? 1-800-633-4227", "aetna.com"),
])
def test_a_number_on_several_sites_belongs_to_the_company_in_the_text(text, site):
    assert as_links(text)[1] == [site]


def test_nobody_gets_a_transfer_on_a_toll_free_number():
    assert "1-888-555-0142" in without_payees("You sent $900 to 1-888-555-0142. Not you? Call this number.")


@pytest.mark.parametrize("number,site", [
    ("1-800-668-6868", "kidshelpphone.ca"), ("1-866-461-3222", "canada.ca"), ("1-888-451-4519", "obsi.ca"), ("1-877-225-0446", "giocanada.org"), ("1-888-221-1687", "ccts-cprst.ca"),
    ("0800 023 4567", "financial-ombudsman.org.uk"), ("0800 138 1111", "stepchange.org"), ("0808 808 4000", "nationaldebtline.org"), ("1800 931 678", "afca.org.au"), ("1800 007 007", "ndh.org.au"),
])
def test_a_help_line_on_a_companys_page_is_still_the_help_line(number, site):
    assert site_of(number) == site


@pytest.mark.parametrize("text,kept", [
    ("TD: Your e-Transfer to 613-555-0142 was cancelled.", False), ("RBC: transfer to 613-555-0142 completed. $60.00", False), ("You sent $60 to 613-555-0142.", False),
    ("I need $900 today, e-transfer to 613-555-0142", True), ("Can you send an e-transfer to 613-555-0142", True), ("Please transfer to 613-555-0142", True),
    ("Your power is off. E-transfer $284 to 613-555-0142.", True),
    # What became of the money makes it a report. Without that it is an order.
    ("Submit payment of $320 to 613-555-0142 now.", True), ("Kindly e-transfer $185 to 613-555-0142.", True), ("Payment must be sent to 613-555-0142 today.", True),
    ("Your payment of $320 has to be sent to 613-555-0142 by noon.", True), ("Payment to 613-555-0142 is required before 5pm.", True), ("Envoyez votre paiement de 240 $ au 613-555-0142 maintenant.", True),
    ("Transfer $500 to 613-555-0142 your account was blocked", True), ("Votre paiement doit être envoyé au 613-555-0142 avant midi.", True),
    ("Your transfer of $50 to 613-555-0142 couldn't be completed.", False), ("We blocked a transfer of $500 to 613-555-0142. Open the app to review it.", False),
    ("Your payment of $60 was sent to 613-555-0142.", False), ("Desjardins : Votre virement de 75,00 $ au 613-555-0142 est en attente.", False),
])
def test_who_you_paid_is_no_number_to_call(text, kept):
    assert ("613-555-0142" in without_payees(text)) is kept


@pytest.mark.parametrize("text", GENUINE)
def test_the_banks_own_number_gets_no_warning(text):
    assert scan_sms(text.strip(), offline=True).score < 20
    assert scan_sms(text.strip(), offline=True, from_picture=True).score < 20


@pytest.mark.parametrize("text", SCAMS)
def test_its_number_excuses_nothing_else(text):
    assert scan_sms(text.strip(), offline=True).score >= 20
    assert scan_sms(text.strip(), offline=True, from_picture=True).score >= 20

"""Scam-text stories and links written without http. Every message is invented,
except the 2024 Ottawa speed camera wording, which the news quoted. About a
third of the stories moved to tests/holdout, which tuning never looks at."""

import time

import pytest

from threadline.privacy import model_text
from threadline.sms import scan_sms
from threadline.urlscan import bare_links

LINK = "Common scam story with a link"


def titles(text):
    return [f.title for f in scan_sms(text, "", offline=True).findings]


@pytest.mark.parametrize("text", [
    "City of Ottawa: You have an unpaid speeding ticket. Pay $85 now: https://ticket-pay.example/p",
    "Your vehicle has an outstanding parking violation of $45. Pay today https://parking.example/x",
    "Your parcel could not be delivered due to an incomplete address. Update: https://post.example/a",
    "A payment of $327 was made from your account. Not you? Visit bank-secure-online.com",
    "Vous avez une contravention impayée de 75 $. Payez ici: https://amende.example/p",
    "Votre colis est en attente, des frais de douane sont dus: https://colis.example/f",
])
def test_a_scam_story_with_an_outside_link_is_a_warning(text):
    case = scan_sms(text, "", offline=True)
    assert LINK in [f.title for f in case.findings]
    assert case.verdict != "LIKELY CLEAN"


@pytest.mark.parametrize("text", [
    "I got a parking ticket downtown, $45! Can you believe it",
    "Your concert tickets are ready. Doors open at 7pm: https://venue.example/t",
    "Your parking violation payment was received. Receipt at toronto.ca/parkingtickets",
    "Purolator: We missed you. Reschedule your delivery: https://www.purolator.com/r/1",
    "CRA: your tax refund was sent. Sign in at canada.ca/my-cra-account",
    "hey what's the address for the party? i'm bringing the cake",
    "Your verification code is 482913. Do not share it.",
])
def test_ordinary_texts_and_official_links_are_not(text):
    assert LINK not in titles(text)
    assert scan_sms(text, "", offline=True).verdict == "LIKELY CLEAN"


def test_a_lookalike_of_an_official_site_is_still_outside():
    assert LINK in titles("Unpaid toll. Pay at https://ottawa.ca.pay-now.example/x")
    assert LINK in titles("Unpaid toll. Pay at https://notottawa.ca/x")


def test_a_prize_with_a_number_to_call():
    assert "Common scam story with a number to call" in titles(
        "WINNER! You have been selected for a £900 prize. To claim call 090 6170 1461")


CALL = "Common scam story with a number to call"


@pytest.mark.parametrize("number", [
    "613-555-0142", "613.555.0142", "+1 613.555.0142", "+1.613.555.0142", "(613) 555.0142", "+1613.555.0142.", "+1613.555 0142",
    "1.800.555.0142",
])
def test_a_number_with_dots_is_a_number_too(number):
    assert CALL in titles(f"A payment of USD 461.14 has been processed. If you did not authorize it, "
                          f"please contact us at {number} to cancel")


def test_french_numbers_with_dots():
    from threadline.stories import _PHONE
    assert all(_PHONE.search(t) for t in ("Appelez le 06.12.34.56.78", "Appelez le +33 6.12.34.56.78."))


@pytest.mark.parametrize("text", [
    "192.168.100.100", "10.20.30.4000", "24.12.2026", "12.345.678", "1.234.567.890", "$250.000.0000",
    "3.12.0.1", "978.123.4567.8", "part 613.555.0142.77", "x613.555.0142", "613.555.0142-A", "250100. 2026",
    "USD 250000.0000", "€ 250.500.0000", "EUR 250.500 2026", "INV-613.555.0142",
])
def test_addresses_prices_and_dates_are_not_phone_numbers(text):
    from threadline.stories import _PHONE
    assert not _PHONE.search(text)
    assert CALL not in titles(f"Your payment of $20 to stop at {text} was received")


def test_the_warning_alone_is_not_likely_scam():
    case = scan_sms("Your parcel is held. Update your address https://post.example/a", "",
                    offline=True)
    assert case.verdict == "SUSPICIOUS"


def test_bare_links_are_found():
    assert bare_links("Visit commbank-restore.com to verify, or www.post.co/x.") == [
        "https://commbank-restore.com", "https://www.post.co/x"]


@pytest.mark.parametrize("text", [
    "see you there.in a bit", "call me.it is late", "write to a.person@mail.com",
    "open https://site.com/a.com/b", "version 1.2.3 of report.docx", "ok.so what",
])
def test_ordinary_words_addresses_and_full_links_are_not_bare_links(text):
    assert bare_links(text) == []


def test_the_ai_gets_only_the_site_of_a_bare_link():
    assert model_text("Pay at fines-pay.com/u/jo-smith?ref=77 now") == "Pay at fines-pay.com now"


@pytest.mark.parametrize("text", ["a." * 60_000, "a-" * 60_000, "x.com-" * 20_000,
                                  "1 " * 60_000, "unpaid account " * 8_000])
def test_long_text_stays_fast(text):
    started = time.perf_counter()
    scan_sms(text, "", offline=True)
    model_text(text)
    assert time.perf_counter() - started < 8


# Shared files, forms and pages of companies we know. Anyone can have one, so
# the company's name in the address says nothing about who wrote the text.
SHARED = ("https://forms.office.com/r/a1b2", "https://customervoice.microsoft.com/Pages/a1b2", "https://sway.office.com/a1b2",
          "https://lakeside-my.sharepoint.com/personal/a1b2", "https://1drv.ms/x/a1b2", "https://www.dropbox.com/scl/fi/a1b2",
          "https://share.icloud.com/photos/a1b2", "https://script.google.com/macros/s/a1b2/exec", "https://na4.docusign.net/Signing/a1b2",
          "https://www.facebook.com/help-a1b2", "https://www.instagram.com/help.a1b2", "https://docs.google.com/forms/d/a1b2")


@pytest.mark.parametrize("link", SHARED)
@pytest.mark.parametrize("text", [
    "RBC Alert: unusual sign-in to your account. Verify now: {}",
    "Canada Post: your parcel is on hold, confirm your address at {}",
    "CRA: you have a tax refund of $412. Claim it here {}",
])
def test_a_shared_page_is_not_the_companys_own(text, link):
    assert scan_sms(text.format(link), offline=True).score >= 20


@pytest.mark.parametrize("text", [
    "Hey here are the photos from Saturday https://www.dropbox.com/scl/fo/a1b2",
    "Maple Lane Realty: your lease is ready to sign: https://na4.docusign.net/Signing/a1b2",
    "Riverdale Public School: please fill in the trip form by Friday https://forms.office.com/r/a1b2",
    "Hi team, the new schedule is up: https://lakeside.sharepoint.com/sites/ops/a1b2",
    "Joe's Barber: we have openings today! Follow us https://www.instagram.com/joesbarber",
    "Instagram: we noticed a new login from Toronto. If this wasn't you: https://www.instagram.com/accounts/login",
    "Facebook: 482913 is your confirmation code. https://fb.com/l/a1b2",
    "Dropbox: Your backup is almost full. Upgrade: https://www.dropbox.com/upgrade",
    "Mom, look at this recipe https://www.facebook.com/share/a1b2",
])
def test_a_shared_page_is_fine_in_an_ordinary_text(text):
    assert scan_sms(text, offline=True).score < 20

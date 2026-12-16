"""Scam-text stories and links written without http. Every message is invented,
except the 2024 Ottawa speed camera wording, which the news quoted."""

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
    "You have an unpaid toll balance of $6.99. Settle it at tolls-pay.com/i",
    "Ottawa Traffic Safety Bureau. Our speed radar has identified your vehicle exceeding the "
    "authorized limit while going 42 km/h in a school zone. https://safety.example/fine",
    "Your parcel could not be delivered due to an incomplete address. Update: https://post.example/a",
    "A payment of $327 was made from your account. Not you? Visit bank-secure-online.com",
    "ATO: your tax refund is ready to claim at refund-mygov.com",
    "Vous avez une contravention impayée de 75 $. Payez ici: https://amende.example/p",
    "Votre colis est en attente, des frais de douane sont dus: https://colis.example/f",
])
def test_a_scam_story_with_an_outside_link_is_a_warning(text):
    case = scan_sms(text, "", offline=True)
    assert LINK in [f.title for f in case.findings]
    assert case.verdict != "LIKELY CLEAN"


@pytest.mark.parametrize("text", [
    "I got a parking ticket downtown, $45! Can you believe it",
    "ugh forgot to pay my speeding ticket, can i do it online?",
    "Your concert tickets are ready. Doors open at 7pm: https://venue.example/t",
    "Your parking violation payment was received. Receipt at toronto.ca/parkingtickets",
    "Purolator: We missed you. Reschedule your delivery: https://www.purolator.com/r/1",
    "Amazon: Your package was delivered. Track: https://amzn.to/3xYz",
    "Your phone bill is overdue. Please pay at rogers.com/pay",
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

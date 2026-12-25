"""Links in scam texts from outside North America: written without https, or
on an address that looks like a government's."""

import time

import pytest

from threadline.sms import scan_sms
from threadline.urlscan import analyze_url, bare_links


@pytest.mark.parametrize("text, link", [
    ("Your card is blocked. Follow the steps here:\nMybank365secure.online", "https://mybank365secure.online"),
    ("Unlock your card here: fernbanksecure.live", "https://fernbanksecure.live"),
    ("Rebook your parcel at rebookparcel.shop.", "https://rebookparcel.shop"),
    ("rewardsclub.top\nClaim before Friday", "https://rewardsclub.top"),
    ("Go to fern24bank.support and sign in", "https://fern24bank.support"),
])
def test_a_link_without_https_is_seen(text, link):
    assert bare_links(text) == [link]


@pytest.mark.parametrize("text", [
    "ends tonight.Shop now for half price", "it was fun.live a little", "sorry I'm late.one sec",
    "see you at 5.it was great", "can't talk at work.help me later", "ok.so\nwhat", "I'm on my own.help",
    "meet at 10.30 on level 3.top floor", "Is it on\nme.in a minute then",
])
def test_a_missing_space_is_not_a_link(text):
    assert bare_links(text) == []


@pytest.mark.parametrize("text", [
    "Your order of paper towels has shipped. \u00a9 2025 Amazon.com.ca, Inc. or its affiliates.",
    "Sold by Amazon.com.ca ULC", "Vendu par Amazon.com.ca ULC. Livraison pr\u00e9vue demain.",
])
def test_amazons_name_in_canada_is_not_a_link(text):
    for from_picture in (False, True):
        case = scan_sms(text, offline=True, from_picture=from_picture)
        assert not case.urls and case.score == 0


@pytest.mark.parametrize("text", [
    "Sign in at https://amazon.com.ca/login", "amazon.com.ca/verify", "www.amazon.com.ca", "login.amazon.com.ca", "my-amazon.com.ca",
])
def test_an_address_that_looks_like_that_name_is_one(text):
    assert any(url.flags for url in scan_sms(text, offline=True).urls)


@pytest.mark.parametrize("site", [
    "dot.gov-xkw.cc", "revenue.nswgovpay.info", "ausgovfines.click", "tax.newgov-au.top", "mygovau.online",
    "gov-uk-refund.com", "my-gov-au.com", "refund-uk-gov.org", "vehicle-tax-gov.uk", "refund-govt.nz", "cra-gc.ca",
])
def test_an_address_that_poses_as_a_government(site):
    assert any("impersonates" in flag for flag in analyze_url(f"https://{site}/pay").flags)


@pytest.mark.parametrize("site", [
    "www.gov.uk", "service.nsw.gov.au", "my.gov.au", "www.ird.govt.nz", "dmv.ny.gov", "www.gov.ie", "canada.ca", "www.cra-arc.gc.ca",
    "denvergov.org", "flgov.com", "acgov.org", "mygov.scot", "mygov.be", "mygov.in", "gov.scot", "e-gov.go.jp", "govt.nz",
    "content.govdelivery.com", "www.governmentjobs.com", "www.govx.com", "yougov.com", "www.egov.com", "govloop.com",
    "trgovina.shop", "razgovor.info", "govori.online", "good-governance.info",
])
def test_real_sites_do_not(site):
    assert not any("impersonates" in flag for flag in analyze_url(f"https://{site}/a").flags)


@pytest.mark.parametrize("text, least", [
    ("Please pay your parking fine today at https://city-fines.example/pay to avoid extra fees", 20),
    ("Final reminder: settle the overdue penalties using https://pay-desk.example/x", 20),
    ("Process your fines and pay now: https://revenue.nswgovpay.info/fines", 45),
    ("Your card is on hold. Follow the steps here:\nMybank365secure.online", 20),
])
def test_these_texts_get_a_warning(text, least):
    assert scan_sms(text, offline=True).score >= least


@pytest.mark.parametrize("text", [
    "Service NSW: pay your fine at https://www.service.nsw.gov.au/fines or in the app.",
    "You can pay your library fine at https://books.example/fines",
    "Pay for your concert tickets at https://box-office.example/pay",
    "The weather is fine, pay me back whenever: https://photos.example/a",
])
def test_these_do_not(text):
    assert scan_sms(text, offline=True).score < 20


@pytest.mark.parametrize("gap", [" ", "\t", " \t", ". "])
def test_a_long_gap_after_an_address_is_read_quickly(gap):
    began = time.perf_counter()
    assert bare_links("Follow the steps here: name.online" + gap * (16_000 // len(gap)) + "x") == []
    assert time.perf_counter() - began < 1


@pytest.mark.parametrize("end", ["", " ", ".", " . ", "!\t", " \nThanks"])
def test_an_address_at_the_end_of_a_line_is_a_link(end):
    assert bare_links("Follow the steps here: name.online" + end) == ["https://name.online"]


def test_long_texts_stay_quick():
    began = time.perf_counter()
    for piece in ("a1.", "here: ab.", "gov-", "pay your ", "\n x.online "):
        bare_links(piece * (200_000 // len(piece)))
    analyze_url("https://" + "gov-uk" * 40 + ".com/")
    assert time.perf_counter() - began < 6

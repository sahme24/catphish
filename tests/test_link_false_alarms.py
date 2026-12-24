"""Ordinary shop and newsletter mail that was called a scam, and a disguised link that wasn't."""
import pytest

from threadline.scanner import scan
from threadline.sms import scan_sms
from threadline.urlscan import PLAIN_HTTP, analyze_url, extract_urls, match_brand


def mail(sender, body, kind="text/plain", extra=""):
    return (f"From: {sender}\nTo: you@home.example\nSubject: Hello\n{extra}MIME-Version: 1.0\n"
            f"Content-Type: {kind}; charset=utf-8\n\n{body}").encode()


def titles(case):
    return [f.title.split(":")[0] for f in case.findings if f.weight]


@pytest.mark.parametrize("domain", [
    "images-amazon.com", "ssl-images-amazon.com", "media-amazon.com", "s-microsoft.com",
    "google-analytics.com", "onedrive.com", "dhl.ca", "logistics.dhl", "amazonmusic.com", "primevideo.com",
    "store.google", "learn.microsoft", "x.y.apple"])
def test_a_brands_own_addresses_are_not_imitations(domain):
    assert match_brand(domain) is None


@pytest.mark.parametrize("domain", [
    "images-amazon.example", "images-amazon.com.example", "media-amazon.co", "ssl-images-amazon.net",
    "my-dhl.com", "dhl.example", "schemas-microsoft.com", "google-analytics.example",
    "google.store", "store-google.com", "apple.example", "google.com-store.example"])
def test_lookalikes_of_them_still_are(domain):
    assert match_brand(domain)


# A family name, a town or a fruit, not the company.
@pytest.mark.parametrize("name, site, body", [
    ("Chase Miller", "chase-miller.com", "Hi, it's Chase. You can pay for the lesson here: https://{}/pay"),
    ("Chevy Chase Dental", "chevy-chase-dental.com", "Your appointment is on Tuesday. Confirm: https://www.{}/book"),
    ("The Chase Hotel", "the-chase-hotel.co.uk", "Your booking for Friday: https://{}/booking"),
    ("Cannock Chase Cycling", "cannock-chase-cycling.co.uk", "The spring rides are up: https://{}/rides"),
    ("Paper Chase", "paper-chase.co.uk", "20% off cards this week https://{}/cards"),
    ("Green Apple Books", "green-apple-books.com", "Your books are in: https://{}/shelf"),
    ("Big Apple Pizza", "big-apple-pizza.com", "Two slices for one tonight https://{}/menu"),
    ("Oak Pop-Ups", "oak-pop-ups.ca", "Your spot at the market is booked https://{}/market"),
    ("Start-Ups Oakville", "start-ups.ca", "See you Tuesday https://{}/event"),
    ("Chase Plumbing", "chase-plumbing.ca", "Here is the invoice for the kitchen tap: https://{}/invoice/12"),
    ("Apple Orchard", "apple-orchard.ca", "Your apples are ready for pickup. Pay here: https://{}/checkout"),
    ("Ups Electric", "ups-electric.ca", "Here is your invoice for the panel work: https://{}/pay")])
def test_a_small_company_that_shares_a_famous_name(name, site, body):
    body = body.format(site)
    assert scan(mail(f"{name} <office@{site}>", body), offline=True).score < 20
    assert scan_sms(f"{name}: {body}", offline=True).score < 20


@pytest.mark.parametrize("site", ["chase-plumbing-login.com", "apple-id-orchard.com", "chase-secure.com", "ups-delivery.com", "apple-repair.ca",
                                  "apple-music.ca", "amazon-orders.net", "secure-apple-farm.com", "app1e-orchard.ca", "amazon.ca-tours.example",
                                  "chase-alerts.com", "chase-7261.com", "chase-v.com", "the-chase-bank.com", "chase-miller-login.com", "ch4se-miller.com",
                                  "chase-miller.top", "red-apple-id.com", "big-apple-support.com", "pop-ups-parcel.com",
                                  "chase-plumbing.paypal-help.com", "big-apple-netflix.com"])
def test_a_fake_that_borrows_the_name_is_still_one(site):
    assert any("impersonates" in f for f in analyze_url(f"https://{site}/a").flags)


def test_a_link_from_googles_share_button_is_a_short_link_and_no_fake():
    assert analyze_url("https://share.google/aB3dE").flags == analyze_url("https://bit.ly/aB3dE").flags != []


def test_a_namespace_is_not_a_link_but_the_same_address_in_a_link_is():
    name = "http://schemas-microsoft.com/office/2004/12/omml"
    assert extract_urls("", f'<html xmlns:m="{name}"><p>Hi</p>') == []
    assert [u for u, _ in extract_urls("", f'<html xmlns:m="{name}"><a href="{name}">Hi</a>')] == [name]


def test_only_a_page_counts_as_an_old_style_link():
    assert analyze_url("http://shop.example/logo.png").flags == []
    assert analyze_url("http://shop.example/sale").flags == [PLAIN_HTTP]
    assert analyze_url("http://shop.example/sale?next=logo.png").flags == [PLAIN_HTTP]
    assert any("impersonates" in f for f in analyze_url("http://paypa1-login.example/logo.png").flags)


def test_replies_to_the_same_site_are_not_a_mismatch():
    header = "Reply-To: help@{}\n"
    same = scan(mail("Shop <a@news.shop.example>", "Sale", extra=header.format("shop.example")), offline=True)
    assert not any("mismatch" in t for t in titles(same))
    for sender, other in (("a@shop.example", "shop.example.net"), ("a@one.github.io", "two.github.io")):
        case = scan(mail(f"Shop <{sender}>", "Sale", extra=header.format(other)), offline=True)
        assert any("mismatch" in t for t in titles(case)), other


def test_an_address_hidden_with_odd_letters_is_a_warning():
    case = scan(mail("Loans <a@loans.example>", "See https://www.food.example//de\u2097t\u2090.example?x"), offline=True)
    assert case.score >= 20 and "Suspicious link" in titles(case)
    assert analyze_url("https://en.wikipedia.org/wiki/CO\u2082").flags == []
    assert analyze_url("https://example.org/caf\u00e9/\u6771\u4eac").flags == []


def test_a_curly_quote_is_not_part_of_an_address():
    links = [u for u, _ in extract_urls("Go to \u201chttps://www.amazon.ca\u201d today")]
    assert links == ["https://www.amazon.ca"] and analyze_url(links[0]).flags == []


def test_a_phone_number_and_an_app_link_are_not_warnings():
    assert analyze_url("http://+1").flags == []
    assert analyze_url("https://shop.app.link/x").flags == []
    assert analyze_url("https://shop.example.link/x").flags


def test_one_outside_company_counts_once():
    case = scan(mail("Shop <a@shop.example>", "Sale", extra="Reply-To: a@e.mailer.example\n"
                     "Return-Path: <b@bounce.e.mailer.example>\n"), offline=True)
    assert [t for t in titles(case) if "mismatch" in t] == ["Reply-To mismatch"]


@pytest.mark.parametrize("sender,reply,same", [
    ("news.shop.example", "shop.example", True), ("news.shop.example", "help.shop.example", True),
    ("news.ibm.ca", "ibm.ca", True), ("one.or.jp", "two.or.jp", False), ("one.on.ca", "two.on.ca", False),
    ("one.co.uk", "two.co.uk", False), ("one.github.io", "two.github.io", False)])
def test_replies_to_another_address_of_the_same_site(sender, reply, same):
    case = scan(mail(f"Shop <a@{sender}>", "Hi.", extra=f"Reply-To: b@{reply}\n"), offline=True)
    assert ("Reply-To mismatch" not in titles(case)) == same

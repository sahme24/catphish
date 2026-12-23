"""Canada Post's own link over two lines, as a phone reads it from a
screenshot. All messages here are invented."""

import time

import pytest

from threadline.sms import scan_sms
from threadline.stories import rejoin_post_link

POST = "Canada Post: your item 7023 will be delivered today. Track it at "


@pytest.mark.parametrize("link", [
    "https://www.canadapost-\npostescanada.ca/track-reperage/en",
    "https://www.canadapost-  \n  postescanada.ca/track-reperage/en",
    "https://www.canadapost-\r\npostescanada.ca/track-reperage/en",
    "www.canadapost-\npostescanada.ca/track-reperage/en",
    "canadapost-\npostescanada.ca/track-reperage/en",
    "https://www.postescanada-\ncanadapost.ca/track-reperage/fr",
    "https://www.canadapost-\npostescanada.ca.",
    "https://www.canadapost-\npostescanada.ca\nReply STOP to opt out",
])
def test_the_genuine_link_over_two_lines_gets_no_warning(link):
    whole = link.replace("-  \n  ", "-").replace("-\r\n", "-").replace("-\n", "-")
    assert rejoin_post_link(POST + link) == POST + whole
    assert scan_sms(POST + link, offline=True).score == scan_sms(POST + whole, offline=True).score < 20


# On a phone, the first or the last part of these opens by itself. Joining them
# would check a site nobody is sent to, and miss the one that opens.
@pytest.mark.parametrize("text", [
    "https://refund.shop\n.app/pay",
    "https://refund.quebec\n.ca/claim",
    "https://hsbc.co\n.uk/login",
    "https://paypa1.shop\n.app/login",
    "https://paypal.co\nm/login",
    "https://t-\nmobile.com/pay",
    "https://duke-\nenergy.com/pay",
    "https://refund.top-\ncra.canada.ca/refund",
    "https://refund.top\n.canadapost-postescanada.ca/pay",
    "https://refund.top/canadapost-\npostescanada.ca/pay",
    "https://refund.top.canadapost-\npostescanada.ca/pay",
    "https://refund.top@canadapost-\npostescanada.ca/pay",
    "https://canadapost-\npostescanada.ca@refund.top/pay",
    "https://canadapost-\npostescanada.ca:x@refund.top/pay",
    "https://canadapost-\npostescanada.ca.refund.top/pay",
    "https://canadapost-\npostescanada.ca-refund.top/pay",
    "https://canadapost-\npostescanada.cab/pay",
    "https://canadapost-\npostescanada.top/pay",
    "https://canadapost-\ncanadapost.ca/pay",
    "https://canadapost-\nredelivery.top/pay",
    "https://www.canadapost-postescanada.ca\nReply STOP to opt out",
    "This is a well-\nknown trick",
])
def test_nothing_else_is_joined(text):
    assert rejoin_post_link(text) == text


@pytest.mark.parametrize("site", [
    "canadapost.ca", "postescanada.ca", "canadapost-postescanada.ca", "postescanada-canadapost.ca",
])
@pytest.mark.parametrize("words", ["Canada Post: track your item at ", "Postes Canada : suivez votre colis : "])
def test_each_address_of_theirs_is_known_in_both_languages(words, site):
    assert scan_sms(f"{words}https://www.{site}/track", offline=True).score < 20


def test_a_lookalike_of_the_french_address_still_warns():
    for site in ("postescanada-canadapost.top", "postescanada-canadapost.ca.refund.top", "postes-canada-canadapost.ca"):
        assert scan_sms(f"Postes Canada : votre colis est retenu. Payez 1,99 $ : https://{site}/colis", offline=True).score >= 45


def test_a_split_scam_link_still_warns():
    text = "Canada Post: your parcel is held. Pay 1.99 at https://canadapost-\nredelivery.top/pay"
    assert scan_sms(text, offline=True).score >= 45


def test_it_is_quick_on_odd_text():
    start = time.perf_counter()
    for piece in ("canadapost-", "canadapost-\n", "canadapost-" + " " * 50, "https://www.", " \n", "canadapost-\npostescanada.ca"):
        rejoin_post_link(piece * 20_000)
    rejoin_post_link("canadapost-" + " " * 200_000)
    assert time.perf_counter() - start < 5

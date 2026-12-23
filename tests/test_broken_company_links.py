"""A company's own link that runs over two lines, as a phone reads it from a
screenshot. All messages here are invented."""

import time

import pytest

from threadline.sms import scan_sms
from threadline.stories import rejoin_company_links

POST = "Canada Post: your item 7023 will be delivered today. Track it at "


@pytest.mark.parametrize("link", [
    "https://www.canadapost-\npostescanada.ca/track-reperage/en",
    "https://www.canadapost-  \n  postescanada.ca/track-reperage/en",
    "www.canadapost-\npostescanada.ca/track-reperage/en",
    "canadapost-\npostescanada.ca/track-reperage/en",
    "https://www.canadapost-postescanada\n.ca/track-reperage/en",
    "https://www.canadapost-\npostescanada.ca.",
])
def test_a_genuine_link_over_two_lines_gets_no_warning(link):
    whole = "".join(link.split())
    assert rejoin_company_links(POST + link) == POST + whole
    assert scan_sms(POST + link, offline=True).score == scan_sms(POST + whole, offline=True).score < 20


# Tapped on a phone, the first or the last part opens by itself. Nothing may be
# joined, or the check would look at a genuine site and miss the real one.
@pytest.mark.parametrize("text", [
    "https://paypal.co\nm/login",
    "https://paypal.co\n.uk/login",
    "https://evil.example\n.canada.ca/refund",
    "https://refund.top-\ncra.canada.ca/refund",
    "https://refund.top\n.canadapost-postescanada.ca/pay",
    "https://203.0.113.7-\nmy.canada.ca/refund",
    "https://refund.zip-\nmy.canada.ca/refund",
    "https://refund.top/canadapost-\npostescanada.ca/pay",
    "https://canadapost-\npostescanada.top/pay",
    "https://canadapost-\nredelivery.top/pay",
    "parcel-\nredelivery.top/pay",
    "https://www.canadapost-postescanada.ca\nReply STOP to opt out",
    "This is a well-\nknown trick",
])
def test_nothing_else_is_joined(text):
    assert rejoin_company_links(text) == text


def test_a_split_scam_link_still_warns():
    text = "Canada Post: your parcel is held. Pay 1.99 at https://canadapost-\nredelivery.top/pay"
    assert scan_sms(text, offline=True).score >= 45


def test_it_is_quick_on_odd_text():
    start = time.perf_counter()
    for piece in ("a-", "-\n", "https://a-\n", "www." * 3 + "-\n", "a" * 100 + "-\n", ".a\n", "a.\n.a"):
        rejoin_company_links(piece * 20_000)
    assert time.perf_counter() - start < 5

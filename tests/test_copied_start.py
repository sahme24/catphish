"""A link can start with somebody's address and go on after a hyphen, like
gov.uk-refund.top. On a phone only the honest-looking start is seen."""

import pytest

from threadline.scanner import scan
from threadline.sms import scan_sms
from threadline.urlscan import analyze_url, bare_links


def _says(url):
    return [flag for flag in analyze_url(url).flags if flag.startswith("impersonates")]


@pytest.mark.parametrize("url, copied, site", [
    ("https://ezpassnj.com-abcd.xin/pay", "ezpassnj.com", "com-abcd.xin"),
    ("https://gov.uk-dwpqd.top/uk", "gov.uk", "uk-dwpqd.top"),
    ("https://www.gov.uk-claim.com/", "gov.uk", "uk-claim.com"),
    ("https://hmrc.gov.uk-claim.cfd/", "hmrc.gov.uk", "uk-claim.cfd"),
    ("https://canada.ca-refund.top/x", "canada.ca", "ca-refund.top"),
    ("https://www.ontario.ca-fines.com/", "ontario.ca", "ca-fines.com"),
    ("https://www.gov.bc.ca-ticket.com/", "gov.bc.ca", "ca-ticket.com"),
    ("https://saaq.gouv.qc.ca-amende.top/", "saaq.gouv.qc.ca", "ca-amende.top"),
    ("https://www.canadapost.ca-parcel.icu/", "canadapost.ca", "ca-parcel.icu"),
    ("https://support.apple.com-id.net/", "apple.com", "com-id.net"),
    ("https://linkt.com.au-pay.top/", "linkt.com.au", "au-pay.top"),
    ("https://michigan.gov-tix.cfd/pay", "michigan.gov", "gov-tix.cfd"),
    ("https://impots.gouv.fr-avis.com/", "impots.gouv.fr", "fr-avis.com"),
    ("https://bayareafastrak.org-pay.xin/", "bayareafastrak.org", "org-pay.xin"),
    ("https://407etr.com-fttx.org/i", "407etr.com", "com-fttx.org"),
    ("https://gov.uk-refund.workers.dev/", "gov.uk", "workers.dev"),        # anyone gets an address there
    ("http://EZPassNJ.com-abcd.xin/", "ezpassnj.com", "com-abcd.xin"),
])
def test_an_address_that_goes_on_after_a_hyphen_is_a_disguise(url, copied, site):
    [flag] = _says(url)
    assert f"impersonates {copied}:" in flag and flag.endswith(site)


@pytest.mark.parametrize("url", [
    "https://www.net-a-porter.com/en-ca/shop", "https://cdn.net-a-porter.com/a.js",       # a real shop
    "https://abo.com-magazin.de/", "https://support.com-four.de/", "https://www.shop.com-magazin.de/",
    "https://canada.ca-cib.com/", "https://portal.de-cix.net/", "https://www.ca-paris.fr/",
    "https://shop.us-store.com/", "https://my.ca-bank.com/", "https://m.uk-tv.com/",      # nobody's address in front
    "https://www.com-tech.de/", "https://bids.gov-auctions.org/", "https://com-tech.de/",
    "https://agence.com-unik.info/", "https://www.shop.com-tech.top/",
    "https://billing.net-ops.workers.dev/", "https://preview.com-website.pages.dev/",     # a customer's own name there
    "https://www.company.com.hs-sites.com/promo", "https://www.journal.com.tu-berlin.de/a",
    "https://www.example.com-v2.edgekey.net/",                                            # a delivery network's own name
    "https://files.s3.ca-central-1.amazonaws.com/a.pdf", "https://canada.ca-central-1.amazonaws.com/a.pdf",
    "https://us-east-1.console.aws.amazon.com/", "https://www.canadapost-postescanada.ca/track",
    "https://canada.ca/refund", "https://www.gov.uk/pay-fine", "https://service.gov.uk/x-y",
])
def test_ordinary_addresses_with_a_hyphen_stay_ordinary(url):
    assert not _says(url)


def test_a_toll_text_from_nobody_we_know_gets_a_warning():
    for link in ("https://ezpassnj.com-abcd.xin/pay", "ezpassnj.com-abcd.xin/pay", "https://sunpass.com-1a2b.vip/i"):
        case = scan_sms(f"Your balance is due today: {link}", offline=True)
        assert case.score >= 20, link


def test_an_email_with_such_a_link_gets_the_same_warning():
    mail = ("From: Tolls <news@mailer.example>\nSubject: Balance\nContent-Type: text/html\n\n"
            '<p>Your balance is due.</p><a href="https://ezpassnj.com-abcd.xin/pay">Pay now</a>')
    assert any("impersonates ezpassnj.com: " in finding.detail and finding.weight >= 20 for finding in scan(mail, offline=True).findings)


@pytest.mark.parametrize("url", ["https://paypal-login.top/x", "https://gov.uk-dwpqd.top/uk", "https://ezpassnj.com-abcd.xin/pay"])
def test_a_dot_at_the_end_changes_nothing(url):
    dotted = url.replace("/x", "./x").replace("top/uk", "top./uk").replace("xin/", "xin./")
    assert dotted != url and _says(url) and analyze_url(dotted).flags == analyze_url(url).flags
    assert not analyze_url("https://www.paypal.com./x").flags


@pytest.mark.parametrize("url", ["https://ezpassnj.\u0441om-abcd.xin/pay", "https://p\u0430ypal-help.net/", "https://g\u03bfv-refund.net/"])
def test_a_foreign_letter_among_plain_ones_is_a_disguise(url):
    assert any("look-alike" in flag for flag in analyze_url(url).flags)


@pytest.mark.parametrize("url", ["https://\u043f\u0440\u0435\u0437\u0438\u0434\u0435\u043d\u0442.\u0440\u0444/", "https://m\u00fcnchen.de/", "https://1\u0441.ru/",
                                 "https://\u043c\u0430\u0433\u0430\u0437\u0438\u043d.com/", "https://ru.wikipedia.org/wiki/x\u0441",
                                 "https://t.me/share/url?url=https://example.com&text=\u041f\u0440\u0438\u0432\u0435\u0442%2C\u043c\u0438\u0440"])
def test_a_name_in_another_alphabet_is_not(url):
    assert not any("look-alike" in flag for flag in analyze_url(url).flags)


@pytest.mark.parametrize("text", ["Hi Dr.Xin, your payment of $50 was declined", "Trading.CFD is risky", "Your payment was declined. Talk to Dr.Xin"])
def test_a_name_after_a_full_stop_is_no_link(text):
    assert not bare_links(text)

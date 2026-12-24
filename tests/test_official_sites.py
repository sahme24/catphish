"""A real company's own site is never called a copy of another company."""

from urllib.parse import quote

import pytest

from threadline.scanner import scan
from threadline.stories import _COMPANIES, OPEN_SITES, TEXT_SITES
from threadline.urlscan import (
    _BRAND_ASSETS, _GOOGLE, ANYONES_PAGE, BRANDS, NAME_ONLY, REAL_SITES, analyze_url, is_shared_site, match_brand,
)

# Sites people in Canada see every day: the big names' country sites, and the
# second sites of banks, phone companies and couriers.
SEEN_HERE = """
    google.ca google.com google.co.uk google.com.au google.fr google.co.jp google.de google.com.br google.com.mx google.co.in
    amazon.ca amazon.com amazon.co.uk amazon.fr amazon.cn amazon.jobs ebay.ca ebay.com ebay.co.uk ebay.fr ebay.com.au
    paypal.com paypal.me paypalobjects.com apple.com apple.co cdn-apple.com icloud.com itunes.com
    microsoft.com microsoft365.com cloud.microsoft office.com live.com live.ca msn.com netflix.com netflix.shop
    dhl.com dhl.ca dhl.de dhl.co.uk dhl.fr fedex.com fedex.ca ups.com theupsstore.ca facebook.net messenger.com
    canadapost.ca canadapost-postescanada.ca postescanada-canadapost.ca postescanada.ca purolator.com purolator.ca canpar.com
    intelcom.ca gls-canada.com nationex.com loomis-express.com interac.ca
    rbc.com rbcroyalbank.com rbcinsurance.com td.com tdcanadatrust.com tdinsurance.com bmo.com bmo.ca bmoharris.com cibc.com
    simplii.com pcfinancial.ca nbc.ca bnc.ca nbdb.ca scotiabank.com scotiabank.cl scotiabank.com.mx scotiaitrade.com tangerine.ca
    desjardins.com disnat.com laurentianbank.ca banquelaurentienne.ca eqbank.ca manulifebank.ca motusbank.ca meridiancu.ca
    vancity.com atb.com koho.ca neofinancial.com wealthsimple.com questrade.com rogersbank.com
    rogers.com bell.ca bellmts.ca bellaliant.ca virginplus.ca luckymobile.ca telus.com koodomobile.com publicmobile.ca fido.ca
    chatrwireless.com freedommobile.ca videotron.com fizz.ca shaw.ca sasktel.com cogeco.ca eastlink.ca teksavvy.com
""".split()
OFFICIAL = {*TEXT_SITES, *_COMPANIES, *OPEN_SITES, *_BRAND_ASSETS, *REAL_SITES, *_GOOGLE, *SEEN_HERE,
            *(site for names in (BRANDS, NAME_ONLY) for sites in names.values() for site in sites)}


def impersonates(host):
    return any("impersonates" in flag for flag in analyze_url(f"https://{host}/x").flags)


def test_no_official_site_is_called_a_copy():
    assert len(OFFICIAL) > 300
    called = [host for site in sorted(OFFICIAL) for host in (site, "www." + site, "track." + site) if impersonates(host)]
    assert called == []


@pytest.mark.parametrize("host", [
    "lnterac.example", "interac.example", "ontrac.com.evil-interac.example", "interrac.com",
    "google.example", "google-ca.example", "google.cam", "google.co", "google.tk", "google.ml", "g00gle.ca",
    "google-login.ca", "googie-google.ca", "my-google.co.uk",
    "amaz0n.ca", "paypal.example", "paypa1.ca", "netflix.example", "netfl1x.ca", "microsoft-365.example", "microsoft.example",
    "fedex.example", "fedex-ca.example", "scotiabank.example", "canadapost.example", "share-google.example",
    "apple.example", "apple.co.example", "appie-apple.co", "dhl.example", "dhl.de.dhl-parcel.example", "my-dhl.de"])
def test_look_alikes_are_still_caught(host):
    assert impersonates(host)


def test_an_address_under_a_companys_own_ending_is_no_copy():
    """Nobody else can get one there. Google's share button makes short links to any site at all."""
    for host in ("store.google", "domains.google", "learn.microsoft", "www.dhl"):
        assert analyze_url(f"https://{host}/x").flags == []
    assert not impersonates("share.google") and is_shared_site("share.google") and analyze_url("https://share.google/x").flags


def test_shared_google_pages_are_judged_as_before():
    for host in ("sites.google.com", "docs.google.com", "drive.google.com", "forms.gle", "storage.googleapis.com"):
        assert analyze_url(f"https://{host}/view/x").flags == []


def test_pages_anyone_can_make_on_a_real_site_keep_a_sign():
    """The company is real, the page isn't its own. Nor is anything on the last three."""
    for host in ("sway.cloud.microsoft", "forms.cloud.microsoft", "loop.cloud.microsoft"):
        assert analyze_url(f"https://{host}/abc").flags == [ANYONES_PAGE] and is_shared_site(host)
        case = scan(f"From: A <a@mail.example>\n\nPlease look: https://{host}/abc", offline=True)
        assert max(f.weight for f in case.findings if f.category == "url") == 20
    assert analyze_url("https://teams.cloud.microsoft/abc").flags == []
    for host in ("apple.news", "aax-eu.amazon-adsystem.com", "community.paypal-community.com"):
        assert impersonates(host)


def test_storage_anyone_can_rent_is_not_left_out():
    link = "https://storage.googleapis.com/kit/login.html"
    page = "From: a@b.example\nContent-Type: text/html\n\n" + '<link href="https://fonts.googleapis.com/css"><a href="{}">https://www.paypal.com/</a>'
    for url in (link, "https://firebasestorage.googleapis.com/v0/b/x/o/a.html", "https://www.youtube.com/redirect?q=" + quote(link, safe="")):
        [case_url, _] = scan(page.format(url), offline=True).urls
        assert case_url.url == url and case_url.flags == ["link text shows paypal.com but points to googleapis.com"]
        assert is_shared_site(case_url.domain)


def test_a_courier_named_a_little_like_a_company_is_no_copy_of_it():
    for site in ("ontrac.com", "ontrac.net", "ontrac-pay.example"):
        assert match_brand(site) is None
    assert not warned("OnTrac", "noreply@ontrac.com", "")


def warned(name, address, proof):
    """Whether the sender gets a warning. `proof` is what the mailbox wrote on top: "pass dhl.de"."""
    top = "Authentication-Results: mx.home.example; spf={0} smtp.mailfrom={1}; dkim={0} header.d={1}; dmarc={0} header.from={1}\n"
    message = f"From: {name} <{address}>\nTo: you@home.example\nSubject: Your parcel\n\nIt arrives today."
    case = scan((top.format(*proof.split()) if proof else "") + message, offline=True)
    return any(f.category == "domain" and f.weight for f in case.findings)


@pytest.mark.parametrize("name, address", [
    ("DHL", "noreply@dhl.de"), ("Google", "noreply@google.ca"), ("FedEx", "tracking@fedex.ca")])
def test_a_sender_there_has_to_be_proven(name, address):
    site = address.split("@")[1]
    assert warned(name, address, "") and warned(name, address, f"fail {site}") and not warned(name, address, f"pass {site}")


@pytest.mark.parametrize("name, address", [
    ("DHL", "noreply@dhl-parcel.example"), ("DHL", "noreply@google.ca"), ("PayPal", "noreply@dhl.de"), ("Google", "noreply@google-help.example")])
def test_proof_of_another_site_is_no_proof_of_the_company(name, address):
    assert warned(name, address, "pass " + address.split("@")[1])

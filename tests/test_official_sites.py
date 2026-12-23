"""A real company's own site is never called a copy of another company."""

import pytest

from threadline.scanner import scan
from threadline.stories import _COMPANIES, OPEN_SITES, TEXT_SITES
from threadline.urlscan import _BRAND_ASSETS, _GOOGLE, BRANDS, NAME_ONLY, REAL_SITES, analyze_url, match_brand

# Sites people in Canada see every day: the big names' country sites, and the
# second sites of banks, phone companies and couriers.
SEEN_HERE = """
    google.ca google.com google.co.uk google.com.au google.fr google.co.jp google.de google.com.br google.com.mx google.co.in
    amazon.ca amazon.com amazon.co.uk amazon.fr amazon.cn amazon.jobs ebay.ca ebay.com ebay.co.uk ebay.fr ebay.com.au
    paypal.com paypal.me paypalobjects.com paypal-community.com apple.com apple.co apple.news cdn-apple.com icloud.com itunes.com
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
    "lnterac.example", "interac.example", "ontrac.net", "ontrac.example", "ontrac.com.evil-interac.example", "interrac.com",
    "google.example", "google-ca.example", "google.cam", "google.co", "google.tk", "google.ml", "g00gle.ca",
    "google-login.ca", "googie-google.ca", "my-google.co.uk",
    "amaz0n.ca", "paypal.example", "paypa1.ca", "netflix.example", "netfl1x.ca", "microsoft-365.example", "microsoft.example",
    "fedex.example", "fedex-ca.example", "scotiabank.example", "canadapost.example", "share.google",
    "apple.example", "apple.co.example", "appie-apple.co", "dhl.example", "dhl.de.dhl-parcel.example", "my-dhl.de"])
def test_look_alikes_are_still_caught(host):
    assert impersonates(host)


def test_shared_google_pages_are_judged_as_before():
    for host in ("sites.google.com", "docs.google.com", "drive.google.com", "forms.gle", "storage.googleapis.com"):
        assert analyze_url(f"https://{host}/view/x").flags == []


def test_a_name_built_on_a_courier_reads_as_before():
    assert match_brand("ontrac-pay.example") is None    # no company on our list is that close


@pytest.mark.parametrize("name, address", [
    ("DHL", "noreply@dhl.de"), ("Google", "noreply@google.ca"), ("FedEx", "tracking@fedex.ca"), ("OnTrac", "noreply@ontrac.com")])
def test_a_sender_there_has_to_be_proven(name, address):
    site = address.split("@")[1]
    top = "Authentication-Results: mx.home.example; spf={0} smtp.mailfrom={1}; dkim={0} header.d={1}; dmarc={0} header.from={1}\n"
    message = f"From: {name} <{address}>\nTo: you@home.example\nSubject: Your parcel\n\nIt arrives today."

    def warned(result):
        case = scan((top.format(result, site) if result else "") + message, offline=True)
        return any(f.category == "domain" and f.weight for f in case.findings)
    assert warned("") and warned("fail") and not warned("pass")

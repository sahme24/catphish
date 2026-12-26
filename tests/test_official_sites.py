"""A real company's own site is never called a copy of another company."""

import json
from pathlib import Path
from urllib.parse import quote

import pytest

from threadline import urlscan
from threadline.scanner import scan
from threadline.sms import scan_sms
from threadline.stories import _COMPANIES, OPEN_SITES, TEXT_SITES, anyone_can_post, vouched_for
from threadline.urlscan import (
    _ABOUT_THEM, _BRAND_ASSETS, _CHEAPEST, _GOOGLE, ANYONES_PAGE, BRANDS, NAME_ONLY, REAL_SITES, analyze_url, is_own_site,
    is_shared_site, match_brand,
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
OFFICIAL = {*TEXT_SITES, *_COMPANIES, *OPEN_SITES, *_BRAND_ASSETS, *REAL_SITES, *_GOOGLE, *_ABOUT_THEM, *SEEN_HERE,
            *(site for names in (BRANDS, NAME_ONLY) for sites in names.values() for site in sites)}


def impersonates(host):
    return any("impersonates" in flag for flag in analyze_url(f"https://{host}/x").flags)


def test_no_official_site_is_called_a_copy():
    assert len(OFFICIAL) > 300
    called = [host for site in sorted(OFFICIAL) for host in (site, "www." + site, "track." + site) if impersonates(host)]
    assert called == []


@pytest.mark.parametrize("host", [
    "lnterac.example", "interac.example", "ontrac.com.evil-interac.example", "interrac.com",
    "google.example", "google-ca.example", "google.cam", "google.tk", "google.ml", "g00gle.ca",
    "google-login.ca", "googie-google.ca", "my-google.co.uk",
    "amaz0n.ca", "paypal.example", "paypa1.ca", "netflix.example", "netfl1x.ca", "microsoft-365.example", "microsoft.example",
    "fedex.example", "fedex-ca.example", "scotiabank.example", "canadapost.example", "share-google.example",
    "apple.example", "apple.co.example", "appie-apple.co", "dhl.example", "dhl.de.dhl-parcel.example", "my-dhl.de",
    "apple-news.example", "netflix.top", "netflix.gr", "metamask.example", "paypal.cc", "whats-on-netflix.example",
    "cra.example", "cra.top", "cra-refund.org", "paypal.gov.cc", "ups-edu.example"])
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
    """The company is real, the page isn't its own. Nor is anything on the last two."""
    for host in ("sway.cloud.microsoft", "forms.cloud.microsoft", "loop.cloud.microsoft"):
        assert analyze_url(f"https://{host}/abc").flags == [ANYONES_PAGE] and is_shared_site(host)
        case = scan(f"From: A <a@mail.example>\n\nPlease look: https://{host}/abc", offline=True)
        assert max(f.weight for f in case.findings if f.category == "url") == 20
    assert analyze_url("https://teams.cloud.microsoft/abc").flags == []
    for host in ("aax-eu.amazon-adsystem.com", "community.paypal-community.com"):
        assert impersonates(host)
        assert not is_own_site(host)


# What people send each other all day, and a company's own address in another country.
EVERYDAY = """
    apple.news/AbC4dEf5GhIjKlMnOpQrS maps.apple/p/AbC4dEf5 apple.co/3XyZ store.google/ca/product/pixel amazon.eu/dp/B0ABC
    netflix.ca/title/8001 paypal.co.uk/myaccount turbotax.ca/continue quickbooks.ca/reports chase.co.uk/cards
    google.org/programs jobs-ups.com/interview mercadolibre.cl/compras
    metamask.com/download binance.th/en hdfc.bank.in/cards zelle.com/faq atoz.amazon.work/shifts paypal-ads.com/start
""".split()
# Anyone can put up a page on the first ones, and the last ones are only about a company.
NOT_THE_COMPANY = """
    linkedin.de/in/someone facebook.ca/events/12 facebook.de/groups/5 dropbox.co.uk/s/x translate.google.ca/x groups.google.de/g/x ebay.de/itm/1
    9to5google.com/2026/12/pixel-update whats-on-netflix.com/news/january rmoutlook.com/local-news/canmore cra.org/events
""".split()


@pytest.mark.parametrize("link", EVERYDAY + NOT_THE_COMPANY)
def test_everyday_links_get_no_warning(link):
    for text in ("Look at this https://{} haha", "Hey, here's the link for tonight: https://{} See you there!"):
        assert scan_sms(text.format(link), offline=True).score == 0
    if link in EVERYDAY:
        assert scan_sms(f"New on Netflix, Apple and UPS this week: https://{link}", offline=True).score == 0
    mail = scan(f"From: Dana Hill <dana@mail.example>\nTo: you@home.example\nSubject: Have a look\n\nI liked this one: https://{link}", offline=True)
    assert mail.score == 0


@pytest.mark.parametrize("link", NOT_THE_COMPANY)
def test_only_the_companys_own_page_speaks_for_it(link):
    """A page anyone can put up on facebook.de says as little as one on facebook.com, and so does a fan site."""
    host = link.split("/")[0]
    assert not vouched_for(host) and not impersonates(host)
    case = scan_sms(f"Netflix: your payment failed. Update your card today or lose your account: https://{link}", offline=True)
    assert case.score >= 35 and any(f.title.startswith("Brand lure") for f in case.findings)


def test_a_site_with_a_famous_name_that_is_somebody_elses_keeps_its_warning():
    for link in ("office365.ie/keep", "maicrosoft.eu/keep"):
        assert scan_sms(f"Microsoft: your password expires today. Keep your password: https://{link}", offline=True).score >= 45
    for site in ("cra.me", "cra.co", "cra.com", "cra.ca", "whatsapp.top", "facebook.top", "ebay.top"):
        assert not anyone_can_post(site) and not vouched_for(site)
        assert scan_sms(f"CRA: you have a $482.19 refund waiting. Claim it now: https://{site}/refund", offline=True).score >= 45


@pytest.mark.parametrize("ending", ["de", "fr", "com.au", "co.th"])
def test_a_mailbox_anyone_can_open_is_not_microsofts(ending):
    """People abroad write from outlook.de. That proves who wrote as little as outlook.com does."""
    site = f"outlook.{ending}"
    top = "Authentication-Results: mx.home.example; spf=pass smtp.mailfrom={0}; dkim=pass header.d={0}; dmarc=pass header.from={0}\n".format(site)
    friend = scan(top + f"From: Hans Weber <hans.weber@{site}>\nTo: you@home.example\nSubject: Sunday\n\nAre you still coming on Sunday? We eat at six.", offline=True)
    assert friend.score == 0
    fake = scan(top + f"From: Outlook Team <admin@{site}>\nTo: you@home.example\nSubject: Mailbox full\n\n"
                "Your mailbox is almost full. Verify your account to keep receiving mail: https://mbx.example/v", offline=True)
    assert fake.score >= 45 and not is_own_site(site)


def test_a_scam_gains_nothing_from_a_companys_other_sites():
    """A page anybody can put up isn't one of them, and a real link next to a fake one vouches for nothing."""
    for link in ("share.google/AbC", "sites.google.ca/view/x", "forms.cloud.microsoft/r/AbC", "netflix-ca.example/pay",
                 "netflix.ca.example/pay", "netflix.gr/pay"):
        text = f"Netflix: your payment failed. Update your card today or lose your account: https://{link}"
        for case in (scan_sms(text, offline=True), scan_sms(text + " Questions? https://about.google/", offline=True)):
            assert case.score >= 35 and any(f.title.startswith("Brand lure") for f in case.findings), link


def test_the_added_addresses_are_the_companies_own_names():
    """A list like this must not let anything else in: no cheap ending, no shared site, no name but the company's."""
    names = {site.split(".")[0] for sites in BRANDS.values() for site in sites} | set(BRANDS)
    listed = json.loads((Path(urlscan.__file__).parent / "patterns" / "own_sites.json").read_text(encoding="utf-8"))
    assert set(listed) <= names and sum(len(endings.split()) for endings in listed.values()) > 700
    assert [site for site in REAL_SITES if site.rsplit(".", 1)[-1] in _CHEAPEST] == ["amazon.work"]    # where Amazon's own people sign in
    for name, endings in listed.items():
        assert endings.split() == sorted(set(endings.split()))
        for ending in endings.split():
            assert is_own_site(f"www.{name}.{ending}") and ending.rsplit(".", 1)[-1] not in _CHEAPEST


def test_names_nobody_can_buy_copy_nobody():
    for site in ("ups.edu", "cra.gov.qa", "trezor.gov.rs", "docusign.mil", "cra.org", "cra.cz"):
        assert match_brand(site) is None


def test_storage_anyone_can_rent_is_not_left_out():
    link = "https://storage.googleapis.com/kit/login.html"
    page = "From: a@b.example\nContent-Type: text/html\n\n" + '<link href="https://fonts.googleapis.com/css"><a href="{}">https://www.paypal.com/</a>'
    for url in (link, "https://firebasestorage.googleapis.com/v0/b/x/o/a.html", "https://www.youtube.com/redirect?q=" + quote(link, safe="")):
        [case_url, _] = scan(page.format(url), offline=True).urls
        assert case_url.url == url and case_url.flags == ["link text shows paypal.com but points to googleapis.com"]
        assert is_shared_site(case_url.domain)


def test_a_courier_named_a_little_like_a_company_is_no_copy_of_it():
    assert match_brand("ontrac.com") is None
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


# Real companies and offices we didn't know write like this every day.
GENUINE = """
    Revenu Qu\u00e9bec : votre avis de cotisation est pr\u00eat. Consultez-le dans Mon dossier : https://www.revenuquebec.ca/fr/citoyens/mon-dossier/
    Revenu Qu\u00e9bec n'envoie jamais de remboursement d'imp\u00f4t par virement Interac. Pour en savoir plus : https://www.revenuquebec.ca/fraude
    Purolator: we missed you. Pick up your parcel from 4 PM at 12 Main St. Details: https://www.purolator.com/en/pickup
    Equifax Canada: there is a change on your credit report. Sign in to see it: https://www.equifax.ca/personal/
    Manitoba Hydro: your bill of $142.60 is due March 3. Pay online: https://www.hydro.mb.ca/accounts/
    Ottawa Public Library: a hold is ready. Your card expires on March 3, renew it at https://biblioottawalibrary.ca/en/card
    SchoolCash Online: a new fee of $12.00 for the field trip on March 4 is ready. Pay by Friday: https://ocdsb.schoolcashonline.com/
    Clic Sant\u00e9 : votre rendez-vous pour la grippe est confirm\u00e9 pour lundi 10 h. Pour l'annuler : https://portal3.clicsante.ca/
    Crave: your payment didn't go through. Update your card in your account: https://www.crave.ca/account
    Disney+: your payment method was declined. Please update it: https://www.disneyplus.com/account
    Pass this on to Grandma: fake CRA refund texts are going around https://www.ctvnews.ca/canada/article/cra-refund-scam/
    Visa: we never text you a link to unlock your card. Read more: https://www.visa.ca/fraud
""".strip().splitlines()
COPIES = """
    Revenu Qu\u00e9bec : vous avez un remboursement d'imp\u00f4t de 412,60 $. R\u00e9clamez-le ici : https://revenuquebec-remboursement.example/depot
    Purolator: your parcel is held. Pay the $2.99 redelivery fee: https://purolator-redelivery.example/pay
    Equifax: your credit file is locked. Verify your identity today: https://equifax-verify.example/id
    Disney+: your payment was declined. Update it today or lose your account: https://disneyplus-billing.example/
    Crave: your account is suspended. Update your card: https://crave-account.example/update
    Samsung: you won a Galaxy S30! Pay $4.95 shipping: https://samsung-winner.example/s30
""".strip().splitlines()


@pytest.mark.parametrize("text", GENUINE)
def test_a_message_with_the_companys_own_site_gets_no_warning(text):
    assert scan_sms(text.strip(), offline=True).score < 20
    assert scan_sms(text.strip(), offline=True, from_picture=True).score < 20


@pytest.mark.parametrize("text", COPIES)
def test_the_same_story_with_a_copied_site_keeps_its_warning(text):
    assert scan_sms(text.strip(), offline=True).score >= 20


def test_known_sites_are_written_once_and_nobody_can_post_there():
    assert len(TEXT_SITES) == len(set(TEXT_SITES)) and all(site == site.lower().strip("./") for site in TEXT_SITES)
    assert not set(TEXT_SITES) & set(OPEN_SITES)
    assert not [site for site in TEXT_SITES if anyone_can_post(site)]


# Forums, stalls and fundraising pages on well-known sites are written by strangers.
@pytest.mark.parametrize("host", ["community.sonos.com", "eu.community.samsung.com", "forums.garmin.com", "forum.avast.com", "answers.microsoft.com", "discussions.apple.com",
                                  "forums.moneysavingexpert.com", "community.aarp.org", "www.canadahelps.org", "www.wish.com", "www.cdiscount.com", "www.ancestry.com",
                                  "www.newegg.com", "www.newegg.ca"])
def test_a_page_strangers_write_does_not_speak_for_the_company(host):
    assert not vouched_for(host)
    assert scan_sms(f"Your account is suspended, verify your identity now https://{host}/verify", offline=True).score >= 20


@pytest.mark.parametrize("text", [
    "Sonos Community: your question has a new answer. https://community.sonos.com/t/8841",
    "Look at this thread, same problem as ours: https://community.roku.com/t5/x",
    "Hi! I'm running 10 km for the food bank, can you chip in? https://www.canadahelps.org/en/pages/dana-runs/",
    "AliExpress: your order 8190 has shipped. Track it: https://www.aliexpress.com/track/8190",
    "Ancestry: your DNA results are in! https://www.ancestry.ca/dna",
    "Newegg: your order 4471 has shipped. Track it at https://www.newegg.com/orders",
])
def test_an_everyday_link_to_such_a_page_is_fine(text):
    assert scan_sms(text, offline=True).score < 20


@pytest.mark.parametrize("host", ["www.sonos.com", "quebec.communauto.com", "www.discover.com", "www.canada.ca", "epay.boardofhealth.canada.ca"])
def test_a_name_that_only_looks_like_a_forum_is_none(host):
    assert vouched_for(host)

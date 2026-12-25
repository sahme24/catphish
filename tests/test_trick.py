"""What is circled on the picture of a scam page: only on a page that surely is
the scam, only with words that are true, and without changing anything else."""

import asyncio
import base64
import copy
import json
import sqlite3
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import app as app_module
from threadline import ai, browser_rpc, copied_page, db, feeds, open_link, outcome, sandbox, scanner, sms, trick, urlscan
from threadline.models import Finding, UrlInfo
from threadline.sms import scan_sms

JPEG = base64.b64encode(b"\xff\xd8\xff" + b"0" * 60).decode()
CARD = {"kind": "card", "box": [0.1, 0.6, 0.8, 0.05]}
CVV = {"kind": "cvv", "box": [0.1, 0.7, 0.4, 0.05]}
PASSWORD = {"kind": "password", "box": [0.1, 0.2, 0.8, 0.05]}
SCAM = outcome.LIKELY_SCAM


@pytest.fixture(autouse=True)
def invented_brand(monkeypatch):
    """A made-up bank with a made-up address, as in test_copied_page.py."""
    monkeypatch.setitem(copied_page.BRAND_DOMAINS, "maplecrestbank.test", "maplecrest")
    monkeypatch.setitem(copied_page.DISPLAY_NAMES, "maplecrest", ("Maplecrest Bank",))
    monkeypatch.setitem(urlscan.BRANDS, "maplecrest", ("maplecrestbank.test",))
    monkeypatch.setitem(urlscan.BRAND_PATTERNS, "maplecrest", urlscan._brand_regex("maplecrest"))
    monkeypatch.setitem(trick.REAL, "maplecrest", ("Maplecrest Bank", ("maplecrestbank.test",)))


def link(url, flags=()):
    return UrlInfo(url=url, domain=trick._site_of(url), defanged=url, flags=list(flags))


def message(*urls, kind="sms", text="", sender=""):
    return SimpleNamespace(kind=kind, urls=[u if isinstance(u, UrlInfo) else link(u) for u in urls],
                           body_preview=text, headers={"from": sender, "subject": ""}, findings=[])


def registered(site, days):
    """What a scan says about the age of a site: nothing when the lookup failed."""
    said = f"was registered {days} day(s) ago." if days <= 30 else f"was registered {days} days ago." if days <= 180 \
        else f"registered {days // 365} year(s) ago."
    return Finding("info", "Domain age", f"{site} {said}", category="reputation")


def visit(url, final="", **changes):
    result = sandbox._blank_result()
    final = final or url
    result.update({"url": url, "final_url": final, "landed_on": trick._site_of(final), "status": 200, "text_length": 90,
                   "input_count": 2, "credential_fields": ["card"], "threat_level": "suspicious", **changes})
    del result["traps"]
    return result


def shown(url="https://parcel-fee.top/pay?e=ann@mail.test", traps=(CARD,), ended=SCAM, case=None, picture=True, days=None, **changes):
    case, page = case or message(url), visit(url, **changes)
    if days is not None:
        case.findings.append(registered(trick._host(page) and trick._site(trick._host(page)), days))
    return trick.for_page(case, page, list(traps), ended, picture)


# ---- when there is one ---------------------------------------------------

def test_the_shape():
    got = shown(final="https://pay.maplecrest-help.test/login?e=ann@mail.test", traps=[CARD, PASSWORD], title="Maplecrest Bank: Log in", days=9)
    assert got == {"address": "pay.maplecrest-help.test", "site": "maplecrest-help.test", "marks": [
        {"on": "address", "text": "This isn’t Maplecrest Bank’s address. The real one ends in maplecrestbank.test.",
         "strong": "maplecrestbank.test"},
        {"on": "password", "box": PASSWORD["box"], "strong": "password",
         "text": "This box asks for your password. Whoever made this page can read it."},
        {"on": "card", "box": CARD["box"], "strong": "card number",
         "text": "This box asks for your card number. Whoever made this page gets it."}], "share": False}
    json.dumps(got)


PACKED = base64.b64encode(b"ann@mail.test").decode()


@pytest.mark.parametrize("url, changes, share", [
    ("https://parcel-fee.top/ca", {}, True),
    ("https://parcel-fee.top/ca", {"final_url": "https://parcel-fee.top/ca/index.php?step=1"}, True),
    ("https://parcel-fee.top/VerifyYourParcelNow", {}, True),
    ("http://172.82.216.13/pay", {}, True),                                 # a site without a name is not a phone number
    ("https://parcel-fee.top/ca?e=1", {}, False),
    ("https://parcel-fee.top/ca#ann", {}, False),
    ("https://parcel-fee.top/ann@mail.test", {}, False),
    ("https://parcel-fee.top/ann%40mail.test", {}, False),
    (f"https://parcel-fee.top/{PACKED}", {}, False),
    (f"https://parcel-fee.top/go/{PACKED.rstrip('=')}/start", {}, False),
    ("https://parcel-fee.top/416-555-0123", {}, False),
    ("https://ann-example-4165550123.parcel-fee.top/", {}, False),
    ("http://172.82.216.13/4165550123", {}, False),
    ("https://bit.ly/3abc", {"final_url": f"https://parcel-fee.top/?u={PACKED}"}, False),
    ("https://bit.ly/3abc", {"final_url": "https://parcel-fee.top/", "redirects": [
        {"from": "https://bit.ly/3abc", "to": "https://parcel-fee.top/?u=ann@mail.test", "status": 302}]}, False),
    ("https://parcel-fee.top/ca", {"by_request": True}, False),             # it looked personal, or it wouldn't have been asked for
    # The first link says nothing, a later stop does.
    ("https://bit.ly/3abc", {"final_url": "https://parcel-fee.top/?n=Ann%20Example"}, False),
    ("https://bit.ly/3abc", {"final_url": "https://parcel-fee.top/start?step=1&n=Anna"}, False),
    ("https://bit.ly/3abc", {"final_url": "https://parcel-fee.top/#Anna"}, False),
    ("https://bit.ly/3abc", {"final_url": f"https://parcel-fee.top/?n={base64.b64encode(b'Ann Example!').decode()}"}, False),
    ("https://bit.ly/3abc", {"final_url": "https://parcel-fee.top/?n=QW5uIEV4YW1wbGU="}, False),     # "Ann Example", with a "=" at the end
    ("https://bit.ly/3abc", {"final_url": "https://parcel-fee.top/start?QW5uYQ=="}, False),
    ("https://bit.ly/3abc", {"final_url": "https://parcel-fee.top/#QW5uIEV4YW1wbGU="}, False),
    ("https://bit.ly/3abc", {"final_url": "https://parcel-fee.top/#QW5uIEV4YW1wbGU%3D"}, False),
    ("https://bit.ly/3abc", {"final_url": "https://parcel-fee.top/start?step=1&p=ca"}, True),
    ("https://bit.ly/3abc", {"final_url": "https://parcel-fee.top/start?email=&step=2#"}, True),
    ("https://parcel-fee.top/track&trace", {}, True),
    # Packed, with a few letters set before or behind it, or in another alphabet.
    (f"https://parcel-fee.top/id-{PACKED.rstrip('=')}", {}, False),
    (f"https://parcel-fee.top/u_{PACKED.rstrip('=')}", {}, False),
    (f"https://parcel-fee.top/{PACKED.rstrip('=')}_1", {}, False),
    (f"https://parcel-fee.top/{base64.urlsafe_b64encode('renée@mail.test'.encode()).decode().rstrip('=')}", {}, False),
    (f"https://parcel-fee.top/{b'ann@mail.test'.hex()}", {}, False),
    # A phone number, however it is written.
    ("https://parcel-fee.top/416_555_0123", {}, False),
    ("https://parcel-fee.top/+1+416+555+0123", {}, False),
    ("https://parcel-fee.top/416/555/0123", {}, False),
    ("https://parcel-fee.top/416--555--0123", {}, False),
    ("https://parcel-fee.top/(416)%20555-0123", {}, False),
    ("https://parcel-fee.top/2026/12/customs-clearance-payment/step-2", {}, True),
])
def test_a_page_that_may_name_the_person_is_never_offered_for_sending(url, changes, share):
    """A page can print what its link carried, and then it stands on the picture for the family."""
    page = visit(url, changes.pop("final_url", ""), **changes)
    assert trick._names_nobody(page) is share


@pytest.mark.parametrize("ended", [outcome.CANT_CONFIRM, outcome.NOTHING_FOUND, "", None, "LIKELY SCAM"])
def test_only_when_the_whole_result_is_a_scam(ended):
    assert shown() and shown(ended=ended) is None


@pytest.mark.parametrize("changes", [
    {"threat_level": "none"}, {"threat_level": "unverified"}, {"error": "timeout"}, {"bot_blocked": True},
    {"unread": True}, {"personal": True}, {"final_url": ""}, {"final_url": "about:blank"},
    {"final_url": "https://<b>x.test/"}, {"final_url": "https://a b.test/"}, {"final_url": "https://[bad/"}])
def test_nothing_on_a_page_that_was_not_judged_or_not_seen(changes):
    assert shown(**changes) is None


@pytest.mark.parametrize("url", [
    "https://www.paypal.com/signin", "https://login.microsoftonline.com/x", "https://docs.google.com/forms/x",
    "https://www.facebook.com/login", "https://m.x.com/", "https://www.canada.ca/en", "https://www.gov.uk/pay",
    "https://pay.somewhere.gov.uk/", "https://irs.gov/pay", "https://town.gov.br/x", "https://www.service.gov.au/",
    "https://www.ontario.ca/pay", "https://checkout.stripe.com/c/pay", "https://www.canadiantire.ca/checkout",
    "https://company.okta.com/login", "https://www.maplecrestbank.test/login", "https://turbotax.intuit.ca/",
    "https://www.dhl.com.mx/pay", "https://scotiabank.co.cr/login", "https://www.dhl.de/x"])
def test_a_real_companys_or_official_page_is_never_circled(url):
    worst = {"threat_level": "malicious", "title": "Maplecrest Bank", "has_password_field": True}
    assert shown(url, [CARD, PASSWORD], **worst) is None


def test_the_real_page_next_to_the_fake_one_gets_nothing():
    """A scam message often carries the real company's link too, and both can be
    flagged, for example because they went through a tracking link."""
    fake = visit("https://harbor-verify.test/a", title="Maplecrest Bank")
    real = visit("https://track.test/x", "https://www.maplecrestbank.test/login")
    shop = visit("https://track.test/y", "https://harbor-shop.test/checkout")
    case = message(fake["url"], real["url"], shop["url"])
    got = [trick.for_page(case, page, [CARD], SCAM) for page in (fake, real, shop)]
    assert got[0] and got[1:] == [None, None]


SHOP = "Harbor Shop: your invoice is overdue. Pay today to avoid a late fee."


@pytest.mark.parametrize("text, url, title, asks", [
    (SHOP, "https://harbor-shop.test/checkout", "Checkout - Harbor Shop", "card"),
    (SHOP, "https://harbor-shop.test/checkout", "Checkout", "card"),
    (SHOP + " We take PayPal.", "https://harbor-shop.test/checkout", "PayPal checkout - Harbor Shop", "card"),
    (SHOP + " Pay by PayPal.", "https://paypal.harbor-shop.test/checkout", "PayPal checkout - Harbor Shop", "card"),
    ("Food bank: give by Interac e-Transfer today", "https://foodbank.test/give", "Donate by Interac - Food Bank", "card"),
    ("Your Netflix gift card is ready", "https://harbor-gifts.test/pay", "Netflix gift cards - Harbor Gifts", "password"),
    ("Your apples are ready for pickup.", "https://apple-orchard.test/checkout", "Checkout - Apple Orchard Farm", "card"),
    ("Your apples are ready for pickup.", "https://apple-orchard.test/checkout", "Checkout", "card"),
    ("UPS Electric: here is your invoice.", "https://ups-electric.test/pay", "Your invoice - UPS Electric", "card"),
    ("Ups Electric: here is your invoice.", "https://ups-electric.test/pay", "Pay", "card"),
    ("Amazon Adventures: pay for your tour", "https://amazon-adventures.test/pay", "Amazon Adventures", "card"),
    ("Phase Studio: invoice overdue", "https://phase.xyz/pay", "Phase Studio", "card"),           # one letter from a bank
    ("Integra Dental: your invoice is overdue. Pay by Interac e-Transfer or here", "https://integra.test/pay", "Integra Dental", "card"),
    ("Integra Dental: your invoice is overdue. Pay by Interac e-Transfer or here", "https://integra.test/pay", "Pay", "card"),
    ("Sedex: your parcel is on hold, like with FedEx", "https://sedex.test/pay", "Sedex - Pagamento", "card"),
    ("Chase Plumbing: your invoice is overdue", "https://chase-plumbing.test/pay", "Pay your invoice - Chase Plumbing", "card"),
    ("Hi, it's Chase. You can pay for the lesson here", "https://chase-miller.test/pay", "Pay for a lesson", "card"),
    ("Hi, it's Chase from Miller Photography", "https://chase-miller.test/login", "Chase Miller Photography - Login", "password"),
    ("Harbor Grill: your deposit is due", "https://harbor-grill.rest/pay", "Deposit - Harbor Grill", "card"),
    ("IT: your mailbox is full", "https://mail.harbor.test/owa", "Outlook Web App", "password"),       # their own mail server
    ("Harbor College: your password expires", "https://login.harbor.test/", "Microsoft 365 Login - Harbor College", "password"),
    ("Maplecrest Bank: your parcel is on hold", "https://harbor-shop.test/checkout", "Checkout - Harbor Shop", "card"),
    # A checkout or a page about paying that is named after how one pays.
    (SHOP, "https://harbor-shop.test/pay", "PayPal Checkout", "card"),
    (SHOP + " PayPal: pay here.", "https://harbor-shop.test/pay", "Secure payment | PayPal", "card"),
    (SHOP, "https://harbor-shop.test/pay", "PayPal", "card"),
    (SHOP, "https://harbor-shop.test/pay", "Google Pay - Secure Checkout", "card"),
    ("Interac: your payment is on hold", "https://curling.test/pay", "Pay by Interac", "card"),
    ("You received an Interac e-Transfer", "https://curling.test/pay", "INTERAC e-Transfer", "card"),
    ("Amazon Tours: pay today", "https://amazon-river-tours.test/pay", "Amazon - Payment", "card"),
    # A name that somebody else has too.
    ("RBC: your account is suspended", "https://members.baptist.test/login", "RBC Member Login", "password"),
    ("Norton: your account is locked", "https://portal.norton-plumbing.test/login", "Norton - Client Portal", "password"),
    ("Marie Norton: please sign today", "https://files.nortonlaw.test/in", "Sign in | Norton", "password"),
    ("Desjardins: your account is suspended", "https://md-compta.test/client", "Portail client - Marc Desjardins", "password"),
    ("Steam: your account is locked", "https://book.steam-cleaners.test/login", "Steam - Sign in", "password"),
    ("UPS ALERT: battery low", "http://203.0.113.5/", "UPS Management", "password"),
    ("Motion at your door", "http://203.0.113.7/", "Network Camera", "password"),
    ("Discord: your account is locked", "https://club.test/login", "Discord - Members", "card"),
    ("Your seats at the arena are ready", "https://arena.test/pay", "Wells Fargo Center - Pay", "card"),
    ("Your request is closed", "https://desk.test/login", "Customer Service Canada - Login", "password"),
    # The name is somewhere in a longer title, and the message is from them.
    ("Netflix: your plan is on hold", "https://help.console.test/", "Console Support: How to Sign In To Netflix", "password"),
    ("Netflix: your plan is on hold", "https://news.test/", "Netflix launched this handy speed test for its members", "password"),
    ("Wells Fargo: your account is locked", "https://arena.test/", "Phila - Wells Fargo Center - Official Online Store", "password"),
    ("Barclaycard: your account is locked", "https://home.barclaycard/", "Home | Barclaycard", "password"),
    # Tools that a school or an office signs in to.
    ("Office 365: your account is suspended", "https://login.college.test/signin", "Office 365 Sign in", "password"),
    ("Dropbox: your account is suspended", "https://files.harborlegal.test/dropbox", "Dropbox - Secure Login", "password"),
    ("Bitwarden: your vault is locked", "https://vault.harborlegal.test/", "Log in | Bitwarden", "password"),
    ("Your phone is ready for pickup", "https://harbor-repair.test/pickup", "iCloud Help", "password"),
])
@pytest.mark.parametrize("level", ["none", "suspicious", "malicious"])
@pytest.mark.parametrize("short", [False, True])
@pytest.mark.parametrize("days", [None, 100, 4000])
def test_an_honest_business_is_never_circled(text, url, title, asks, level, short, days):
    """However the message was judged, and also behind a short link."""
    start = "https://bit.ly/3abcd" if short else url
    page = {"title": title, "threat_level": level, "cross_domain": short, "has_password_field": asks == "password",
            "credential_fields": [asks]}
    traps = [PASSWORD] if asks == "password" else [CARD, PASSWORD]
    assert shown(start, traps, final=url, case=message(start, text=text), days=days, **page) is None


# Sites with a company's name that are its own, or that somebody else has had for years.
@pytest.mark.parametrize("site, name", [
    ("dhlparcel.nl", "DHL"), ("att-mail.com", "AT&T"), ("whatsappbusiness.com", "WhatsApp"), ("costcoauto.com", "Costco"),
    ("lloydsbanking.com", "Lloyds Bank"), ("wellsfargorewards.com", "Wells Fargo"), ("microsoftidentity.com", "Microsoft"),
    ("usbankrewardscard.com", "U.S. Bank"), ("capitalone360.com", "Capital One"), ("walmartmoneycard.com", "Walmart"),
    ("facebookpay.com", "Facebook"), ("verizonbusiness.com", "Verizon"), ("natwestinternational.com", "NatWest"),
    ("netflix.net", "Netflix"), ("scotiabank.com.pa", "Scotiabank"), ("hsbc.com.mt", "HSBC"), ("adobe.net", "Adobe"),
    ("9to5google.com", "Google"), ("steam250.com", "Steam"), ("amazonwatch.org", "Amazon"), ("td88.net", "TD"), ("cn-app13.com", "Apple")])
@pytest.mark.parametrize("days", [None, 200, 9000])
def test_a_site_that_may_be_the_companys_own_is_never_circled(site, name, days):
    """Also when everything about the page and the message names that company."""
    case = message(f"https://{site}/", text=f"{name}: your account is locked", sender=f"{name} <no-reply@{site}>")
    page = {"title": f"{name} Online Banking - Sign in", "has_password_field": True, "threat_level": "malicious"}
    assert shown(f"https://{site}/", [PASSWORD], case=case, days=days, **page) is None


@pytest.mark.parametrize("text, url, title, asks, whose", [
    # The title says who they pretend to be, and nothing else.
    ("Your parcel is on hold", "https://parcel-desk.test/pay", "Canada Post - Redelivery fee", "card", "Canada Post’s"),
    ("Your parcel is on hold", "https://parcel-desk.test/pay", "USPS.com® - USPS Tracking® Results", "card", "USPS’s"),
    ("You received $250", "https://deposit-now.test/", "INTERAC e-Transfer - Deposit your funds", "card", "Interac’s"),
    ("You are owed a refund", "https://rebate-claim.test/", "GOV.UK - Claim your tax refund", "card", "the UK government’s"),
    ("Unusual activity", "https://secure-review.test/", "Scotiabank | Online Banking - Sign in", "password", "Scotiabank’s"),
    ("Unusual activity", "https://secure-review.test/", "PayPal: Log In", "password", "PayPal’s"),
    ("Unusual activity", "https://secure-review.test/", "RBC Online Banking", "password", "RBC’s"),
    ("Unusual activity", "https://secure-review.test/", "Sign in to your Microsoft account", "password", "Microsoft’s"),
    ("Your storage is full", "https://harbor.weebly.com/", "Outlook Web App", "password", "Microsoft’s"),
    # Its letters only look like the plain ones: nobody does that by accident.
    ("Unusual activity", "https://secure-review.test/", "PαyPαl", "password", "PayPal’s"),
    # Somebody broke into an honest site and put it there.
    ("Unusual activity", "https://harbor-shop.test/wp-content/a/", "PayPal", "card", "PayPal’s"),
    # It asks for a password in the name the message came in.
    ("Netflix: your membership is on hold", "https://member-desk.test/", "Netflix - Sign in | Watch anywhere, cancel anytime", "password", "Netflix’s"),
    # The address has the name, and something else says it too.
    ("Your PayPal account is limited", "https://paypal-resolution.test/", "Log in to your account", "password", "PayPal’s"),
    ("Your account is limited", "https://paypal-resolution.top/", "Log in", "password", "PayPal’s"),
    ("Your account is limited", "https://paypa1-resolution.test/", "Log in", "password", "PayPal’s"),
    ("Your Apple ID is locked", "https://apple-unlock.test/", "Sign in", "password", "Apple’s"),
])
def test_a_page_that_poses_as_somebody_is(text, url, title, asks, whose):
    got = shown(url, [CARD if asks == "card" else PASSWORD], case=message(url, text=text), title=title, threat_level="none",
                has_password_field=asks == "password", credential_fields=[asks], days=12 if "-" in url.split(".")[0] else None)
    assert got["marks"][0]["text"].startswith(f"This isn’t {whose} address. The real one ends in ")


def test_a_message_from_somebody_is_read_from_its_sender_too():
    page = {"title": "Netflix - Sign in | Watch anywhere, cancel anytime", "has_password_field": True, "threat_level": "none"}
    url = "https://member-desk.test/"
    assert shown(url, case=message(url, kind="email", sender="Netflix <info@member-desk.test>"), **page)
    assert shown(url, case=message(url, kind="email", sender="Harbor Gifts <hi@member-desk.test>", text="Netflix gift cards"), **page) is None


def test_other_proof_is_enough():
    page = {"title": "Continue", "threat_level": "suspicious"}
    assert shown("https://harbor-shop.test/", **page) is None
    assert shown("https://harbor-shop.top/", **page)                                       # hardly any shop has that ending
    assert shown("https://harbor-shop.top/", **{**page, "threat_level": "none"}) is None
    assert shown("https://harbor-shop.test/", form_targets=["mailto:"], **page) is None   # an old club's page
    assert shown("https://harbor-shop.test/", form_targets=["data:"], **page)
    assert shown("https://bit.ly/3", final="https://harbor-shop.test/", run_command="likely", **page)
    phrase = [{"kind": "phrase", "box": CARD["box"]}]
    assert shown("https://pine-wallet.test/", phrase, **page) is None                      # a small wallet that is real
    assert shown("https://pine-wallet.test/", phrase, days=200, **page) is None
    assert shown("https://pine-wallet.test/", phrase, days=9, **page)
    assert shown("https://pine-wallet.top/", phrase, **{**page, "threat_level": "none"})
    assert shown("https://203.0.113.9/", **{**page, "threat_level": "none"})               # a card on a site without a name


def test_a_scam_list_counts_only_for_the_page_itself(monkeypatch):
    listed = {}

    def check(urls):
        urls = list(urls)
        return {key: [trick._site_of(u) for u in urls if trick._site_of(u) in sites] for key, sites in listed.items()}
    monkeypatch.setattr(feeds, "check", check)
    page, url = {"threat_level": "none"}, "https://parcel-fee.test/pay"
    assert shown(url, **page) is None
    listed[feeds.PHISHDESTROY.key] = ["parcel-fee.test"]    # volunteers: "it can be wrong about a site"
    assert shown(url, **page) is None
    for source in (feeds.CERT, feeds.PHISHING_DATABASE):
        listed.clear()
        listed[source.key] = ["parcel-fee.test"]
        assert shown(url, **page)
        # The listed link sent people on to an honest site.
        assert shown(url, final="https://harbor-shop.test/checkout", **page) is None
        assert shown("https://harbor-shop.test/", case=message("https://harbor-shop.test/", url)) is None


@pytest.mark.parametrize("url", ["https://paypal-refund.top/x", "https://gov-uk-claims.com/pay", "https://ezpassnj.com-abcd.xin/pay"])
def test_an_address_that_imitates_is_enough(url):
    assert shown(url, threat_level="none")


# ---- the words -----------------------------------------------------------

def address_text(**kw):
    marks = (shown(**kw) or {"marks": []})["marks"]
    return next((mark["text"] for mark in marks if mark["on"] == "address"), "")


def test_what_is_said_about_the_address():
    assert address_text(url="https://canadapost-fee.top/x") == \
        "This isn’t Canada Post’s address. The real one ends in canadapost.ca or canadapost-postescanada.ca."
    assert address_text(url="https://gov.uk-claims.test/pay") == \
        "This isn’t the UK government’s address. The real one ends in gov.uk."
    assert address_text(url="https://desjardins.secure.top/x", title="Desjardins").startswith("This isn’t Desjardins’ address.")
    # True for somebody in England as well, whose real one is ebay.co.uk.
    assert shown(url="https://ebay-refund.top/x")["marks"][0] == {"on": "address", "strong": "ebay.com", "text":
        "This isn’t eBay’s address. The real one ends in ebay.com or your country’s own, like ebay.ca."}
    # An insurer in the United States, a building society in England.
    assert address_text(url="https://nationwide-online-banking.top/x", title="Nationwide: Log in to online banking") == \
        "This isn’t Nationwide’s address. The real one ends in nationwide.com or nationwide.co.uk."
    # It starts like somebody's address: that is said when we have no name for them.
    assert address_text(url="https://www.ezpassnj.com-abcd.xin/pay") == \
        "This address starts like ezpassnj.com, but the site is really com-abcd.xin."
    assert address_text(url="https://tn.gov-xyz.win/pay") == "This address starts like tn.gov, but the site is really gov-xyz.win."
    assert address_text(url="https://www.paypal.com-verify.top/x").startswith("This isn’t PayPal’s address.")
    # Nobody it pretends to be: then what the message showed.
    assert address_text(url="https://bit.ly/abc", final="https://parcel-fee.top/pay") == "The link said bit.ly, but it goes here."
    assert address_text() == ""
    # An email's link can be behind "Click here", so only what its words showed counts.
    url = "https://track.test/abc"
    mail = {"url": url, "final": "https://parcel-fee.top/pay"}
    assert address_text(**mail, case=message(url, kind="email")) == ""
    flagged = link(url, ["link text shows harbor-shop.test but points to track.test"])
    assert address_text(**mail, case=message(flagged, kind="email")) == "The link said harbor-shop.test, but it goes here."


def test_a_name_on_a_page_without_boxes_is_not_enough_to_name_the_brand():
    assert "Maplecrest" in address_text(title="Maplecrest Bank")
    assert "Maplecrest" not in address_text(credential_fields=[], input_count=0, traps=[], title="Maplecrest Bank")


def test_a_brand_whose_real_address_we_do_not_know_is_not_named():
    assert address_text(url="https://mercadopago-pago.top/x") == ""


@pytest.mark.parametrize("title, brand", [
    ("Netflix", "netflix"), ("NETFLIX - SIGN IN", "netflix"), ("Sign in to your Microsoft account", "microsoft"),
    ("RBC Royal Bank - Sign In to Online Banking", "rbc"), ("Canada Post | Postes Canada", "canadapost"), ("IRS Tax Refund Status", "irs"),
    ("Desjardins - AccèsD", "desjardins"), ("Outlook Web App", "outlook"), ("PαyPαl", "paypal"), ("ΝΕΤFLΙΧ", "netflix"),
    ("Netflix gift cards - Harbor Gifts", ""), ("PayPal checkout - Maple Bikes", ""), ("First refund", ""), ("sin irs", ""),
    ("Checkout", ""), ("", ""), ("Apple Federal Credit Union", ""), ("UPS Electric", ""), ("Netflix 拉面", ""), ("Pay your fine", ""),
    ("Wells Fargo Center", ""), ("Customer Service Canada", ""), ("Pay with Interac", ""), ("Google or PayPal", "")])
def test_whose_title_it_is(title, brand):
    assert trick._read_title(title).brand == brand


@pytest.mark.parametrize("title, sure", [
    ("RBC Member Login", False), ("RBC Online Banking", True), ("UPS Management", False), ("UPS - Track your package", True),
    ("Chase", False), ("Chase Bank", True), ("Norton - Client Portal", False), ("Norton Antivirus", True), ("Scotiabank", True),
    ("Marc Desjardins", False), ("Royal Bank of Canada", True)])
def test_a_shared_name_needs_the_trade_next_to_it(title, sure):
    assert trick._read_title(title).sure is sure


@pytest.mark.parametrize("host, how", [
    ("netflix-billing.test", {"netflix": "posing"}), ("netflixbilling.test", {"netflix": "posing"}), ("netflix24.test", {"netflix": "only"}),
    ("canada-post-delivery.test", {"canadapost": "posing"}), ("canadapostdelivery24.test", {"canadapost": "posing"}),
    ("login.scotiabank.harbor.test", {"scotiabank": "part"}), ("apple-orchard.test", {"apple": "part"}), ("ups-tracking.test", {"ups": "posing"}),
    ("pineapple.test", {}), ("groups.test", {}), ("zoominfo.test", {}), ("theledger.test", {}), ("purchase.test", {}), ("evening.test", {}),
    ("netflix-login.web.app", {"netflix": "posing"}), ("203.0.113.9", {}), ("harbor-shop.test", {})])
def test_whose_name_is_in_an_address(host, how):
    assert trick._named_by_address(host, trick._site(host)) == how


def test_a_companys_name_in_an_address_needs_something_else():
    """The address alone: "Continue" is all its page says."""
    def told(url, text="", **changes):
        return bool(address_text(url=url, case=message(url, text=text), title="Continue", threat_level="none", traps=[], **changes))
    text, url = "Your Netflix plan is on hold", "https://netflix-billing.test/"
    assert told(url, text, days=3) and told(url, text, days=180)
    assert not told(url, text) and not told(url, text, days=181) and not told(url, text, days=2000)     # it can be theirs
    assert not told(url, "Your plan is on hold", days=3)                                                # nobody says Netflix
    assert told("https://netflix-billing.top/") and told("https://netflix-billing.web.app/", text)
    assert told("https://netflix-billing.test/.well-known/x/", text) and not told("https://netflix.github.io/", text)
    assert not told("https://chase-miller.test/", "Hi, it's Chase", days=3) and not told("https://chase-miller.top/", "Hi, it's Chase")
    assert not told("https://ledger.top/", "Your order") and not told("https://phase.xyz/", "Chase: pay", days=3)
    assert not told("https://paypal.harbor-shop.test/", "Pay with PayPal", days=3)                      # a shop's page for it
    # A name that is only similar.
    text, url = "Netflix: your plan is on hold", "https://netfliix.test/"
    assert told(url, text, days=3) and told("https://netfliix.top/", text)
    assert not told(url, text) and not told(url, text, days=100) and not told(url, "Your plan is on hold", days=3)
    assert told("https://interrac.test/", "Interac: you received $250", days=3)
    assert not told("https://integra.test/", "Your invoice. Pay by Interac e-Transfer", days=3)         # a new clinic
    assert told("https://netf1ix.test/", "Your plan is on hold")


@pytest.mark.parametrize("host, brand", [
    ("m.facebook.com-check-12.harbor.test", "facebook"), ("icloud.com.harbor.test", "apple"), ("booking.com-admin.test", "bookingcom"),
    ("dhl.com-parcel.harbor.test", "dhl"), ("irs.gov.harbor.test", "irs"), ("hsbc.co.uk.harbor.test", "hsbc"),
    ("canada.ca-refund.harbor.test", "canada"), ("intuit.com.harbor.test", "intuit"),
    # Not theirs to begin with, too short to be sure, or a service in between.
    ("dhl.com.harbor.test", ""), ("myfacebook.com.harbor.test", ""), ("walmart.com.mx", ""), ("walmart.com.vc", ""), ("facebook.com", ""),
    ("abo.com-magazin.test", ""), ("www.linkedin.com.ezproxy.library.test", ""), ("outlook.office365.com.mcas.ms", ""),
    ("www.netflix.com.s3.amazonaws.com", ""), ("www.paypal.com.akadns.net", "")])
def test_an_address_that_starts_with_a_whole_real_one(host, brand):
    assert trick._starts_like(host, trick._site(host)) == brand
    if brand:
        assert "This isn’t " in address_text(url=f"https://{host}/", traps=[], title="", threat_level="none")


@pytest.mark.parametrize("said, days", [
    ("harbor.test was registered 0 day(s) ago.", 0), ("harbor.test was registered 30 day(s) ago.", 30),
    ("harbor.test was registered 180 days ago.", 180), ("harbor.test registered 0 year(s) ago.", 181),
    ("harbor.test registered 9 year(s) ago.", 3285), ("other.test was registered 3 day(s) ago.", None), ("", None)])
def test_how_old_the_site_is(said, days):
    case = message("https://harbor.test/")
    case.findings.append(Finding("info", "Domain age", said))
    assert trick._days_old(case, "harbor.test") == days


def test_a_message_stuffed_with_names_takes_no_time():
    case = message("https://a.top/", text="hi", sender="with PayPal " * 1700)
    case.headers["subject"] = "with PayPal " * 1700
    started = time.perf_counter()
    trick._from(case)
    assert time.perf_counter() - started < 0.5


def test_every_sentence():
    assert set(trick.BOXES) == set(browser_rpc.TRAP_KINDS)
    said = [trick._mark("card", *words) for words in trick.BOXES.values()]
    for brand in trick.REAL:
        whose, real, strong = trick._pretends_to_be([brand], "")
        said.append(trick._mark("address", trick.NOT_THEIRS.format(whose=trick._whose(whose), real=real), strong))
    for mark in said:
        assert mark["text"].count(mark["strong"]) == 1 and len(mark["text"]) <= 118
        assert not set("'\u2014\u2013") & set(mark["text"])


def test_the_lists_of_names_belong_together():
    known = {**urlscan.BRANDS, **urlscan.NAME_ONLY, "canada": ("canada.ca",), "govuk": ("gov.uk",), "australia": ("gov.au",), "irs": ("irs.gov",)}
    for brand, (_, real) in trick.REAL.items():
        assert brand not in known or set(real) & set(known[brand]), brand
        assert all(trick._known(site) for site in real), brand
        if brand not in ("icloud", "kraken", "govbr", "gouvfr"):
            assert trick._names(brand) or brand in trick.TITLE_NAMES, brand      # its pages can be told by their title
    lists = (trick.MORE_NAMES, trick.TITLE_NAMES, trick.ADDRESS_NAMES, trick.NOT_BY_ADDRESS, trick.TOOLS, trick.EVERYDAY,
             trick.ON_HONEST_PAGES, trick.BY_COUNTRY, *trick.FAMILIES)
    assert set().union(*lists) <= set(trick.REAL)
    said = {name for brand in trick.REAL for name in trick._names(brand) + trick.TITLE_NAMES.get(brand, ())}
    assert set(trick.SHARED) | trick.EXACT | trick.THEIR_OWN_TITLE <= said
    assert all(word == word.lower() for word in trick.PLAIN)


def test_marks_are_few_and_in_order():
    traps = [CVV, CARD, {"kind": "sin", "box": [0.1, 0.8, 0.4, 0.05]}, PASSWORD]
    marks = shown(traps=traps)["marks"]
    assert [m["on"] for m in marks] == ["password", "card", "cvv"]
    marks = shown("https://canadapost-fee.top/x", traps=traps)["marks"]
    assert [m["on"] for m in marks] == ["address", "password", "card"]
    # Without the picture there is nothing to circle on it.
    assert shown(picture=False) is None
    assert [m["on"] for m in shown("https://canadapost-fee.top/x", picture=False)["marks"]] == ["address"]


@pytest.mark.parametrize("host, site", [
    ("a.b.parcel-fee.co.uk", "parcel-fee.co.uk"), ("PARCEL-fee.test.", "parcel-fee.test"), ("203.0.113.9", "203.0.113.9"),
    ("xn--pcel-fee-1ya.test", "xn--pcel-fee-1ya.test"), ("ann.pages.dev", "pages.dev")])
def test_the_site_is_the_end_of_the_address(host, site):
    got = shown(f"https://{host}/pay?card=1", title="Maplecrest Bank")
    assert got["site"] == site and got["address"].endswith(site) and "/" not in got["address"]


# ---- a worker that lies --------------------------------------------------

def answer(traps, **changes):
    template = sandbox._blank_result()
    return browser_rpc._check_result({**template, "screenshot": JPEG, "traps": traps, **changes}, "", template)


def test_an_honest_worker_is_believed():
    for traps in ([], [CARD], [PASSWORD, CARD, CVV], [{"kind": "pin", "box": [0, 0, 1, 1]}], [{"kind": "pin", "box": [0.0, 0.3, 0.7, 0.7]}]):
        assert answer(traps)["traps"] is traps


def placed(*numbers):
    return [{"kind": "card", "box": list(numbers)}]


@pytest.mark.parametrize("traps", [
    None, {}, "card", 1, True, [None], ["card"], [[]], [{}], [{"kind": "card"}], [{"box": CARD["box"]}], [{**CARD, "text": "x"}],
    [{**CARD, "kind": "name"}], [{**CARD, "kind": "<b>"}], [{**CARD, "kind": None}], [{**CARD, "kind": ["card"]}],
    [{**CARD, "box": None}], [{**CARD, "box": {}}], [{**CARD, "box": "0.1"}],
    placed(), placed(.1, .1, .1), placed(.1, .1, .1, .1, .1), placed(*[.1] * 100_000), placed(True, .1, .1, .1), placed(.1, .1, True, .1),
    placed("0.1", .1, .1, .1), placed(None, .1, .1, .1), placed([.1], .1, .1, .1), placed(float("nan"), .1, .1, .1),
    placed(.1, .1, float("inf"), .1), placed(float("-inf"), .1, .1, .1), placed(-.1, .1, .1, .1), placed(.1, .1, 0, .1),
    placed(.1, .1, .1, 0.0), placed(.1, .1, -.1, .1), placed(.6, .1, .5, .1), placed(.1, .95, .1, .1), placed(10 ** 400, .1, .1, .1),
    placed(1.1, .1, .1, .1), placed(.12345, .1, .1, .1), [CARD, CARD], [CARD, PASSWORD], [CARD] * 5, [CARD] * 100_000])
def test_a_worker_that_lies_about_the_boxes_is_refused(traps):
    with pytest.raises(ValueError):
        answer(traps)
    if traps is not None:
        with pytest.raises(ValueError):    # as it comes over the socket, NaN and Infinity included
            answer(json.loads(json.dumps(traps)))


def test_boxes_need_their_picture_and_their_key():
    with pytest.raises(ValueError):
        answer([CARD], screenshot=None)
    template = sandbox._blank_result()
    with pytest.raises(ValueError):
        browser_rpc._check_result({k: v for k, v in template.items() if k != "traps"}, "", template)


# ---- through the website -------------------------------------------------

FAKE = "https://maplecrest-verify.test/card"
TEXT = f"Maplecrest Bank: your account is locked. Confirm your card now or it will be closed today: {FAKE}"


@pytest.fixture
def site(monkeypatch, tmp_path):
    """The website with a stand-in browser, for its owner. `set_up.traps` is what it
    finds, and `set_up.looked` says for each visit whether it was asked to look."""
    set_up = SimpleNamespace(traps=[CARD, CVV], briefs=[], score=95, number=0, looked=[])
    monkeypatch.setenv("REPORTIT_ADMIN_EMAILS", "a@example.org")

    class Session:
        async def __aenter__(self):
            return object()

        async def __aexit__(self, *exc):
            return False

    async def opened(url, **kwargs):
        await asyncio.sleep(0)
        set_up.looked.append(kwargs.get("boxes", False))
        result = {**visit(url, threat_level="malicious", threat_signals=["asks for credentials"], title="Maplecrest Bank",
                          copied_signs=["its tab title says Maplecrest Bank"]), "screenshot": JPEG,
                  "traps": copy.deepcopy(set_up.traps) if set_up.looked[-1] else []}
        return result

    def review(case, **kwargs):
        set_up.briefs.append((ai.case_brief(case), json.dumps(case, sort_keys=True, default=str)))
        return {"risk_score": set_up.score, "confidence": "HIGH", "summary": "stub", "actions": []}

    def fresh():
        set_up.number += 1
        set_up.db = tmp_path / f"{set_up.number}.db"
        monkeypatch.setenv("REPORTIT_DB_PATH", str(set_up.db))
        db.init_db()
        client = TestClient(app_module.app, base_url="https://testserver")
        user = db.upsert_google_user("a@example.org", "Test", "a@example.org")["id"]
        client.cookies.set(app_module._COOKIE, db.create_session(user))
        return client

    set_up.fresh = fresh
    for module in (scanner, sms):
        monkeypatch.setattr(module, "reputation_findings", lambda *a, **kw: [registered("maplecrest-verify.test", 3)])
    monkeypatch.setattr(app_module, "_CLOAKING_ON", False)
    monkeypatch.setattr(app_module, "_OPEN_CLAIMS", open_link.Claims())
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: True)
    monkeypatch.setattr(app_module.sandbox, "browser_session", Session)
    monkeypatch.setattr(app_module.sandbox, "detonate_bounded", opened)
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "should_skip_ai", lambda case: False)
    monkeypatch.setattr(app_module.ai, "analyze_case", review)
    return set_up


def streamed(client, **body):
    with client.websocket_connect("/ws/scan", headers={"origin": "https://testserver"}) as ws:
        ws.send_json({"raw": TEXT, "kind": "sms", "offline": False, **body})
        events = []
        while not events or events[-1]["type"] not in ("scan_complete", "error"):
            events.append(ws.receive_json())
    return events


def posted(client):
    return client.post("/api/scan", json={"raw": TEXT, "kind": "sms"}).json()


def test_both_ways_to_scan_show_the_same_trick(site):
    result = posted(site.fresh())
    assert result["outcome"]["key"] == SCAM
    trick_ = result["sandbox"][0]["trick"]
    assert trick_["address"] == "maplecrest-verify.test" and [m["on"] for m in trick_["marks"]] == ["address", "card", "cvv"]
    events = streamed(site.fresh())
    assert events[-1]["data"]["sandbox"][0]["trick"] == trick_
    assert "traps" not in json.dumps(events) + json.dumps(result)
    assert all("trick" not in json.dumps(event) for event in events[:-1])


def test_no_trick_when_the_ai_finds_it_less_certain(site, monkeypatch):
    monkeypatch.setattr(app_module.ai, "apply_opinion", lambda *a: {"score": 40, "verdict": "SUSPICIOUS", "confidence": "LOW"})
    result = posted(site.fresh())
    assert result["outcome"]["key"] == outcome.CANT_CONFIRM
    assert result["sandbox"][0]["trick"] is None


def saved(path):
    with sqlite3.connect(path) as conn:
        return "\n".join(line for line in conn.iterdump())


def test_nothing_else_changes(site, monkeypatch):
    """The same scan with and without boxes: everything but `trick` is the same,
    and neither key is in what goes to the AI, the database, a ticket or a report."""
    tickets = []
    real = app_module._open_ticket
    monkeypatch.setattr(app_module, "_open_ticket", lambda uid, state, *a: tickets.append(json.dumps(state)) or real(uid, state, *a))
    seen = []
    for traps in ([CARD, CVV], []):
        site.traps, site.briefs = traps, []
        result = posted(site.fresh())
        given = result["sandbox"][0].pop("trick")
        assert len(given["marks"]) == (3 if traps else 1)
        stored = saved(site.db)
        for text in (*(part for brief in site.briefs for part in brief), stored, result["report_markdown"], *tickets):
            assert "traps" not in text and '"trick"' not in text and "This box asks" not in text
        assert tickets and site.briefs
        for key in ("case_id", "open_links", "history_row"):
            result.pop(key, None)
        seen.append((result["score"], result["verdict"], result["findings"], result["checks"], result["sandbox"],
                     [brief[0] for brief in site.briefs]))
    assert seen[0] == seen[1]


def test_a_trick_sent_back_by_the_page_never_reaches_the_ai(site):
    result = posted(site.fresh())
    assert "This box asks" in json.dumps(result)
    assert "This box asks" not in ai.case_brief(result) and "0.6" not in ai.case_brief(result)


def test_the_extension_gets_what_it_always_got(site):
    events = []

    async def send(kind, **payload):
        events.append({"type": kind, **payload})
        return True
    site.fresh()
    user = {"id": 1, "email": "a@example.org", "name": "Test"}
    access = app_module._ScanAccess(ai_enabled=False, full=True)
    asyncio.run(app_module._stream_scan(TEXT, "sms", "", False, user, None, access, True, send))
    assert events[-1]["type"] == "scan_complete" and events[-1]["data"]["sandbox"]
    assert "traps" not in json.dumps(events) and '"trick"' not in json.dumps(events) and site.looked == [False]


PERSONAL = "https://maplecrest-verify.test/confirm?token=abc123"


@pytest.mark.parametrize("who", ["somebody else", "nobody signed in"])
def test_for_now_only_the_owner_sees_it(site, monkeypatch, who):
    """For everyone else the browser doesn't even look, so their picture is the one they always got."""
    monkeypatch.setenv("REPORTIT_ADMIN_EMAILS", "owner@example.org")

    def client():
        client = site.fresh()
        if who == "nobody signed in":
            client.cookies.clear()
        return client
    result, events = posted(client()), streamed(client())
    assert result["outcome"]["key"] == events[-1]["data"]["outcome"]["key"] == SCAM and result["sandbox"]
    asker = client()
    first = asker.post("/api/scan", json={"raw": TEXT.replace(FAKE, PERSONAL), "kind": "sms"}).json()
    opened = asker.post("/api/open-link", json={"ticket": first["open_links"]["ticket"], "link": 0}).json()
    assert opened["page"]["screenshot"]
    assert site.looked and not any(site.looked)
    assert not any(words in json.dumps([result, events, opened]) for words in ('"trick"', '"marks"', "traps", "This box asks"))


def test_open_it_anyway_shows_the_trick_too(site):
    client = site.fresh()
    first = client.post("/api/scan", json={"raw": TEXT.replace(FAKE, PERSONAL), "kind": "sms"}).json()
    assert first["sandbox"][0].get("trick") is None or first["open_links"]["links"]
    opened = client.post("/api/open-link", json={"ticket": first["open_links"]["ticket"], "link": 0}).json()
    marks = opened["page"]["trick"]["marks"]
    assert opened["case"]["outcome"]["key"] == SCAM and [m["on"] for m in marks] == ["address", "card", "cvv"]
    assert "token" not in json.dumps(opened["page"]["trick"])
    assert '"trick"' not in json.dumps(opened["case"]) and "traps" not in json.dumps(opened)
    assert '"trick"' not in opened["open_links"]["ticket"]["evidence"] and "traps" not in saved(site.db)


def test_a_deeper_look_never_sees_the_boxes(site):
    site.fresh()
    page = asyncio.run(app_module._agent_open_page(FAKE, "sms"))
    assert page["screenshot"] and "traps" not in page


def test_a_mistake_here_never_costs_the_result(site, monkeypatch):
    def broken(*args):
        raise RuntimeError("no")
    monkeypatch.setattr(trick, "for_page", broken)
    result = posted(site.fresh())
    assert result["outcome"]["key"] == SCAM and result["sandbox"][0]["trick"] is None


def test_a_real_scan_of_a_text_has_the_links_it_needs():
    case = scan_sms(TEXT, offline=True)
    assert [u.url for u in case.urls] == [FAKE]

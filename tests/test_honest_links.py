"""Sloppy but harmless links in ordinary newsletters, and the tricks that look like them.

Each trick has the weight its links had before the harmless shapes were let
through, so none of them can get weaker without a test failing here."""
import base64
import json
import time

import pytest

from threadline import mail_links, urlscan
from threadline.scanner import scan
from threadline.sms import scan_sms
from threadline.urlscan import analyze_url, extract_urls

CLUB = "River Club <news@riverclub.ca>"
SHOP = "Corner Shop <hello@cornershop.example>"
COUNT = "https://riverclub.us1.list-manage.com/track/click?u=1&id=2"
GRID = "https://u123.ct.sendgrid.net/ls/click?upn=u001.abc"
AMAZON_SES = "https://abc123.r.us-east-1.awstrack.me/L0/"


def mail(body, sender=CLUB, text="", passed=True):
    site = sender.rsplit("@", 1)[-1].rstrip(">")
    proof = f"spf=pass smtp.mailfrom={site}; dkim=pass header.d={site}; dmarc=pass header.from={site}" if passed else "none"
    head = f"Authentication-Results: mx.home.example; {proof}\nFrom: {sender}\nTo: you@home.example\nSubject: Our autumn programme\nMIME-Version: 1.0\n"
    if text:
        return (head + 'Content-Type: multipart/alternative; boundary="b"\n\n'
                f"--b\nContent-Type: text/plain; charset=utf-8\n\n{text}\n"
                f"--b\nContent-Type: text/html; charset=utf-8\n\n{body}\n--b--\n").encode()
    kind = "html" if "<" in body else "plain"
    return (head + f"Content-Type: text/{kind}; charset=utf-8\n\n{body}\n").encode()


def mandrill(url):
    inside = json.dumps({"u": 1, "v": 1, "url": url, "id": "ab"})
    code = base64.urlsafe_b64encode(json.dumps({"s": "x", "v": 1, "p": inside}).encode()).decode().rstrip("=")
    return "https://mandrillapp.com/track/click/3025/riverclub.ca?p=" + code


def mailjet(url):
    return "https://06jg8.mjt.lu/lnk/CAAAAA/6/bXJu_ec0/" + base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def weight(raw):
    return sum(f.weight for f in scan(raw, offline=True).findings if f.category == "url")


def a(href, text="our programme"):
    return f'<p>Hello, here is <a href="{href}">{text}</a> for autumn.</p>'


HONEST = {
    # An email address typed into the link box
    "own address": (a("http://office@riverclub.ca/"), CLUB, "", 5),
    "own address, no slash": (a("https://office@riverclub.ca", "office@riverclub.ca"), CLUB, "", 0),
    "own address, first and last name": (a("https://mary.tremblay@riverclub.ca/"), CLUB, "", 0),
    "own address on www": (a("https://mary@www.riverclub.ca/"), CLUB, "", 0),
    "own address with mailto": (a("https://mailto:office@riverclub.ca"), CLUB, "", 0),
    "own address in plain words": ("Write to https://office@riverclub.ca/ to join.", CLUB, "", 0),
    "own address, two words": (a("https://camp-registration@riverclub.ca/"), CLUB, "", 0),
    "own address, accounts": (a("https://accounts@riverclub.ca/"), CLUB, "", 0),
    # Anybody's address, if the link says so
    "a clinic's address": (a("https://counselling@mapleclinic.ca/", "counselling@mapleclinic.ca"), CLUB, "", 0),
    "a clinic's address, old http": (a("http://counselling@mapleclinic.ca/", "Counselling@MapleClinic.ca "), CLUB, "", 5),
    "a clinic's address with mailto": (a("https://mailto:mary.roy@mapleclinic.ca", "mailto:mary.roy@mapleclinic.ca"), CLUB, "", 0),
    "a clinic's address with a number": (a("https://mary12@mapleclinic.ca", "mary12@mapleclinic.ca"), CLUB, "", 0),
    # A link the template left empty
    "empty": (a("http://"), CLUB, "", 0),
    "empty with a colon": (a("http://:"), CLUB, "", 0),
    "empty with three slashes": (a("https:///"), CLUB, "", 0),
    "several empty ones": (a("http://") + a("http://:") + a("https:///") + a("https://"), CLUB, "", 0),
    "empty in the text part": (a("https://riverclub.ca/"), CLUB, "Programme: http://: and https:///", 0),
    # A link pasted twice
    "pasted twice": (a("https://www.amazon.cahttps://www.amazon.ca/sale"), "Amazon <a@amazon.ca>", "", 0),
    "pasted twice, one with www": (a("https://paypal.comhttps://www.paypal.com/ca/"), CLUB, "", 0),
    "pasted three times": (a("https://dhl.comhttps://dhl.comhttps://dhl.com/track"), CLUB, "", 0),
    "pasted twice in the words shown": (
        a("https://www.amazon.ca/sale", "https://www.amazon.cahttps://www.amazon.ca/sale"), CLUB, "", 0),
    # The click counter of a mailing service
    "counter": (a(COUNT, "https://www.riverclub.ca"), CLUB, "", 5),
    "two counters": (a(COUNT, "https://www.riverclub.ca") + a(GRID, "https://riverclub.ca/map"), CLUB, "", 5),
    "counter of a proven bank's own newsletter": (a(GRID, "https://www.rbc.com/branch"), "RBC <news@rbc.com>", "", 5),
    "counter that names the same site": (
        a("https://x.awstrack.me/L0/https:%2F%2Fwww.riverclub.ca%2Fmap/1/010-0/ab=1", "https://riverclub.ca/map"), CLUB, "", 0),
    "counter that names a courier's site and goes there": (
        a("https://abc.r.us-east-1.awstrack.me/L0/https:%2F%2Fintelcom.ca%2Fen%2Ftrack%3Fid=1/1/0100/abc", "https://intelcom.ca/en/track"),
        CLUB, "", 0),
    "deep address of a counter": (a(AMAZON_SES + "https:%2F%2Friverclub.ca%2F/1/0100/abc"), CLUB, "", 0),
    "Mailchimp's counter with a readable link": (a(mandrill("https://riverclub.ca/map"), "https://riverclub.ca/map"), CLUB, "", 0),
    "Postmark's counter": (a("https://click.pstmrk.it/3s/riverclub.ca%2Fmap/Ra0/tC/AQ/51f/1/C91", "https://riverclub.ca/map"), CLUB, "", 0),
    # It has a number of its own as well, so we don't know what it follows.
    "Mailjet's counter": (a(mailjet("https://riverclub.ca/map"), "https://riverclub.ca/map"), CLUB, "", 5),
    "a counter in a counter": (a(mandrill(AMAZON_SES + "https:%2F%2Friverclub.ca%2F/1/0100/abc"), "https://riverclub.ca"), CLUB, "", 0),
    # A shop that shows the short link it passes on to. The short link counts, once.
    "shop's forwarder": (
        a("https://www.cornershop.example/wa_rd?rd_url=https%3A%2F%2Fbit.ly%2F3zAMFK", "https://bit.ly/3zAMFK"), SHOP, "", 10),
    "shop's forwarder in both parts": (
        a("https://www.cornershop.example/wa_rd?rd_url=https%3A%2F%2Fbit.ly%2F3zAMFK", "https://<b>bit.ly</b>/3zAMFK"), SHOP,
        "Our sale: https://bit.ly/3zAMFK", 10),
    "shop's forwarder in another country": (
        a("https://www.cornershop.ca/wa_rd?rd_url=https%3A%2F%2Fbit.ly%2F3zAMFK", "https://bit.ly/3zAMFK"),
        "Corner Shop <hello@cornershop.com>", "", 10),
    "counter and an old http link": (
        a(COUNT, "https://www.riverclub.ca") + a("http://lakeclub.ca/"), CLUB, "", 5),
    # A picture nobody can click
    "logo on a long address": (
        '<p>Hello <img src="https://a.img.cdn.eu.riverclub.ca/logo.png"> all</p>', CLUB, "", 0),
    "background picture": (
        '<table background="https://a.img.cdn.eu.riverclub.ca/back.jpg"><tr><td>Hello</td></tr></table>', CLUB, "", 0),
    "logo inside a link": (
        '<a href="https://riverclub.ca/"><img src="https://a.img.cdn.eu.riverclub.ca/logo.png?w=1&amp;h=2"></a>', CLUB, "", 0),
}


@pytest.mark.parametrize("name", HONEST)
def test_a_harmless_link_is_not_a_warning(name):
    body, sender, text, most = HONEST[name]
    assert weight(mail(body, sender, text)) <= most


EVIL = "Accounts <mail@evil.example>"
# name: (body, sender, weight before this change). A second site stuck to the
# first one wasn't looked at before, so those count for more now.
TRICKS = {
    # A well-known site in front of the @
    "site before the @": (a("https://paypal.com@evil.example"), CLUB, 20),
    "site before the @, own domain": (a("https://paypal.com@evil.example/"), EVIL, 20),
    "site and port before the @": (a("https://www.bank.com:443@evil.example/"), EVIL, 20),
    "site before the @ and a page": (a("https://office@evil.example/login"), EVIL, 20),
    "question after the host": (a("https://office@evil.example/?id=1"), EVIL, 20),
    "anchor after the host": (a("https://office@evil.example#login"), EVIL, 20),
    "port after the host": (a("https://office@evil.example:8443/"), EVIL, 20),
    "percent-encoded site": (a("https://paypal%2Ecom@evil.example/"), EVIL, 20),
    "percent-encoded slash": (a("https://paypal.com%2Fsignin@evil.example/"), EVIL, 20),
    "very long name": (a("https://" + "office" * 20 + "@evil.example/"), EVIL, 20),
    "brand name only": (a("https://paypal@evil.example/"), EVIL, 20),
    "brand with other letters": (a("https://paypa1@evil.example/"), EVIL, 20),
    "brand inside a name": (a("https://my-netflix-team@evil.example/"), EVIL, 20),
    "brand with a letter too many": (a("https://paypall@evil.example/"), EVIL, 20),
    "small .com before the @": (a("https://lakeclub.com@evil.example/"), EVIL, 20),
    "bank not on our list": (a("https://firstcoastalbank@evil.example/"), CLUB, 20),
    "short bank name": (a("https://rbc@evil.example/"), EVIL, 20),
    "mail service": (a("https://yahoo@evil.example/"), EVIL, 20),
    "chat app": (a("https://whatsapp@evil.example/"), EVIL, 20),
    "phone company": (a("https://rogers@evil.example/"), EVIL, 20),
    "tax office": (a("https://irs.gov@evil.example/"), EVIL, 20),
    "small site before the @": (a("https://lakeclub.ca@evil.example/"), EVIL, 20),
    "unknown ending before the @": (a("https://lakeclub.hu@evil.example/"), EVIL, 20),
    "www before the @": (a("https://www.lakeclub@evil.example/"), EVIL, 20),
    "sign-in word": (a("https://secure-login@evil.example/"), CLUB, 20),
    "first and last name at a stranger's site": (a("https://mary.tremblay@evil.example/"), CLUB, 20),
    "two @ signs": (a("https://office@paypal.com@evil.example/"), EVIL, 20),
    "password part": (a("https://office:riverclub@evil.example/"), EVIL, 20),
    "mailto and a site": (a("https://mailto:paypal.com@evil.example/"), EVIL, 20),
    "number for a host": (a("http://office@3232235777/"), EVIL, 28),
    "IP address for a host": (a("https://office@192.0.2.7/"), EVIL, 20),
    "odd letters in the name": (a("https://p\u0430ypal@evil.example/"), EVIL, 20),
    "odd letters in the host": (a("https://office@e\u2097il.example/"), EVIL, 20),
    "backslash": (a("https://office\\@evil.example/"), EVIL, 20),
    "reader's address after the site": (a("https://wallet.pages.dev#you@home.example"), CLUB, 20),
    "mail address on a copied brand": (a("https://office@paypa1-login.example/"), "A <a@paypa1-login.example>", 20),
    "mail address on a risky ending": (a("https://office@evil.top/"), "A <a@evil.top>", 20),
    "mail address that shows a bank": (a("https://office@evil.example/", "https://www.rbc.com"), EVIL, 20),
    # The same, one word at a stranger's site
    "name with a slip": (a("https://whatsap@evil.example/"), CLUB, 20),
    "name with odd strokes": (a("https://p-a-y-p-a-l@evil.example/"), EVIL, 20),
    "name split": (a("https://net-flix@evil.example/"), EVIL, 20),
    "name with a zero": (a("https://micros0ft@evil.example/"), EVIL, 20),
    "bank and a word": (a("https://rbconline@evil.example/"), CLUB, 20),
    "bank and a dash": (a("https://td-online@evil.example/"), EVIL, 20),
    "bank in short": (a("https://cibc@evil.example/"), EVIL, 20),
    "courier and a word": (a("https://dhlexpress@evil.example/"), CLUB, 20),
    "tax office in short": (a("https://irsgov@evil.example/"), CLUB, 20),
    "tax office online": (a("https://craonline@evil.example/"), CLUB, 20),
    "shop and a country": (a("https://amazonca@evil.example/"), CLUB, 20),
    "site with a dash": (a("https://paypal-com@evil.example/"), EVIL, 20),
    "site with a dash, small": (a("https://lakeclub-ca@evil.example/"), CLUB, 20),
    "cloud with a wrong letter": (a("https://lcloud@evil.example/"), CLUB, 20),
    "bank with a wrong letter": (a("https://desjardlns@evil.example/"), CLUB, 20),
    "transfer": (a("https://etransfer@evil.example/"), CLUB, 20),
    "airline": (a("https://aircanada@evil.example/"), EVIL, 20),
    "power company": (a("https://hydro-quebec@evil.example/"), EVIL, 20),
    "number": (a("https://3232235777@evil.example/"), EVIL, 20),
    "number in code": (a("https://0x7f000001@evil.example/"), EVIL, 20),
    "longer than a name": (a("https://counsellingcounsellingcounselling@evil.example/"), EVIL, 20),
    "sign-in page": (a("https://webmail@evil.example/"), CLUB, 20),
    "official": (a("https://official-notice@evil.example/"), CLUB, 20),
    "word with a number": (a("https://store10410recipient@evil.example/"), CLUB, 20),
    "word at a site made to look like another": (a("https://recipient@example.com6.evil.example/"), EVIL, 20),
    "word with a number at a stranger's site": (a("https://mary12@evil.example/"), CLUB, 20),
    "word at a page anyone can make": (a("https://counselling@lakeside.github.io/"), EVIL, 20),
    # The review's: an ordinary word at a stranger's site, and words that aren't the address
    "ordinary word at a stranger's site": (a("https://support@evil.example/", "View statement"), CLUB, 20),
    "ordinary word, shows another address": (a("https://support@evil.example/", "support@riverclub.ca"), CLUB, 20),
    "ordinary word, shows more than the address": (a("https://support@evil.example/", "Bank: support@evil.example"), CLUB, 20),
    "ordinary word, one of two texts lies": (
        a("https://support@evil.example/", "support@evil.example") + a("https://support@evil.example/", "Sign in"), CLUB, 20),
    "ordinary word at a stranger's site, plain text": ("Sign in: https://support@evil.example/", CLUB, 20),
    "site before the @, shown as it is": (a("https://paypal.com@evil.example/", "paypal.com@evil.example"), CLUB, 20),
    "brand before the @, shown as it is": (a("https://paypal@evil.example/", "paypal@evil.example"), CLUB, 20),
    "shown address on a page anyone can make": (a("https://info@lakeside.github.io/", "info@lakeside.github.io"), CLUB, 20),
    "address on a coded site": (a("https://info@xn--lakeclb-n2a.example/", "info@xn--lakeclb-n2a.example"), CLUB, 20),
    "address at a free mailbox": (a("https://office@gmail.com/"), "A <a@gmail.com>", 20),
    "ordinary word and a page": (a("http://info@evil.example/login/x"), EVIL, 20),
    "ordinary word and two slashes": (a("https://counselling@evil.example//"), EVIL, 20),
    "ordinary word and a dot": (a("https://counselling@evil.example./"), EVIL, 20),
    "ordinary word and an encoded slash": (a("https://accounts.google.com%2Fx@evil.example/"), EVIL, 20),
    "ordinary word and an encoded host": (a("https://counselling@%65vil.example/"), EVIL, 20),
    "ordinary word and a bare name": (a("https://counselling@evil/"), EVIL, 20),
    "ordinary word and a coded host": (a("https://counselling@xn--pypal-4ve.com/"), EVIL, 20),
    "ordinary word, shows a site": (a("https://counselling@evil.example/", "https://mapleclinic.ca"), EVIL, 20),
    "ordinary word with a password": (a("https://counselling:x@evil.example/"), EVIL, 20),
    # An empty link that isn't
    "three slashes and a site": (a("https:///evil.example/login"), EVIL, 10),
    "one slash and a site": (a("https:/evil.example/login"), EVIL, 10),
    "colon and a site": (a("http://:@evil.example/"), EVIL, 20),
    "empty ones around a real one": (a("http://") + a("https:///evil.example/") + a("http://:"), EVIL, 30),
    # The empty link itself used to add 10 here. The copied brand counts as before.
    "empty ones around a copied brand": (a("http://") + a("https://paypa1-login.example/"), EVIL, 20),
    # Two sites stuck together
    "copied brand stuck on a club": (a("https://riverclub.cahttps://paypa1-login.example/"), CLUB, 20),
    "bank stuck on another site": (a("https://paypal.comhttps://evil.example/"), EVIL, 20),
    "bank stuck on a copied brand": (a("https://paypal.comhttps://paypa1-login.example/"), EVIL, 20),
    "copied brand pasted twice": (a("https://paypa1-login.examplehttps://paypa1-login.example/x"), EVIL, 20),
    "pasted twice with a hidden site": (a("https://paypal.comhttps://paypal.com@evil.example/"), EVIL, 20),
    "risky ending pasted twice": (a("https://evil.tophttps://evil.top/x"), EVIL, 0),
    "pasted twice, shows a bank": (
        a("https://evil.examplehttps://evil.example/x", "https://www.rbc.com"), EVIL, 10),
    "same link, a harmless double text first": (
        a("https://evil.example/x", "https://evil.examplehttps://evil.example/x")
        + a("https://evil.example/x", "https://www.paypal.com"), EVIL, 10),
    # A click counter that shows somebody who matters
    "counter shows a payment company": (a(GRID, "https://www.paypal.com/signin"), EVIL, 10),
    "counter shows a bank": (a(COUNT, "https://www.rbcroyalbank.com"), EVIL, 10),
    "counter shows a small bank": (a(COUNT, "https://firstcoastalbank.example"), EVIL, 10),
    "counter shows a courier": (a(GRID, "https://www.canadapost-postescanada.ca/track"), EVIL, 10),
    "counter shows another courier": (a(GRID, "https://www.purolator.com/track"), EVIL, 10),
    "counter shows a government": (a(GRID, "https://www.canada.ca/refund"), EVIL, 10),
    "counter shows a province": (a(GRID, "https://www.revenuquebec.gouv.qc.ca/"), EVIL, 20),
    "counter shows a foreign government": (a(GRID, "https://www.gov.uk/tax"), EVIL, 10),
    "counter shows a wallet": (a(GRID, "https://verification.metamask.io/KYC"), EVIL, 10),
    "counter shows a bank and a club": (a(GRID, "https://riverclub.ca https://www.rbc.com"), EVIL, 10),
    "counter shows a site before the @": (a(GRID, "https://paypal.com@riverclub.ca/"), EVIL, 30),
    "counter shows a bank in odd letters": (a(GRID, "https://p\u0430ypal.com"), EVIL, 30),
    "counter shows a copied brand": (a(GRID, "https://paypa1.example"), EVIL, 30),
    "counter says it goes elsewhere": (
        a("https://x.awstrack.me/L0/https:%2F%2Fevil.example%2Fx/1/010-0/ab=1", "https://riverclub.ca"), CLUB, 10),
    "other counter says it goes elsewhere": (
        a("https://mandrillapp.com/track/click/3025/evil.example?p=ey", "https://riverclub.ca"), CLUB, 10),
    "counter in the path only": (a("https://evil.example/ls/click?upn=u001.abc", "https://riverclub.ca"), CLUB, 10),
    "counter in the name only": (a("https://sendgrid.net.evil.example/ls/click", "https://riverclub.ca"), CLUB, 10),
    "counter look-alike": (a("https://my-sendgrid.net/ls/click", "https://riverclub.ca"), CLUB, 10),
    "counter before the @": (a("https://ct.sendgrid.net@evil.example/ls/click", "https://riverclub.ca"), CLUB, 20),
    "same counter link, a harmless text first": (
        a(GRID, "https://riverclub.ca") + a(GRID, "https://www.paypal.com"), CLUB, 10),
    "address box on a counter, shows a bank": (
        a("https://office@u1.ct.sendgrid.net/", "https://www.rbc.com"), EVIL, 20),
    "counter that goes to a copied brand": (a(AMAZON_SES + "https:%2F%2Fpaypa1-login.example%2Fx/1/0100/abc"), EVIL, 10),
    "counter that shows a bank and goes elsewhere": (
        a(AMAZON_SES + "https:%2F%2Fevil.example%2F/1/0100/abc", "https://www.rbc.com"), EVIL, 10),
    "Mailchimp's counter shows a bank": (a(mandrill("https://evil.example/"), "https://www.rbc.com"), EVIL, 10),
    "Mailchimp's counter names one site and goes to another": (a(mandrill("https://evil.example/"), "https://riverclub.ca"), EVIL, 10),
    "counter hides a site after an @": (a(AMAZON_SES + "https:%2F%2Fpaypal.com@evil.example%2F/1/0100/abc"), EVIL, 20),
    "counter that can't be read": (a(AMAZON_SES + "xyz/1/0100/abc"), EVIL, 10),
    "copy of Amazon's counter": (
        a("https://awstrack.me.evil.example/L0/https:%2F%2Friverclub.ca%2F/1/0100/abc", "https://riverclub.ca"), EVIL, 10),
    "copy of Amazon's counter before the @": (
        a("https://abc.awstrack.me@evil.example/L0/https:%2F%2Friverclub.ca%2F/1/0100/abc", "https://riverclub.ca"), EVIL, 20),
    # A counter that shows any site but the sender's own
    "counter shows a bank before the @ of the own site": (a(GRID, "https://paypal.com@riverclub.ca/"), CLUB, 30),
    "counter shows the page next door": (a(GRID, "https://hillside.github.io/x"), "A <a@lakeside.github.io>", 10),
    "counter shows another club": (a(GRID, "https://lakeclub.ca/map"), CLUB, 10),
    "counter shows the own site and another": (a(GRID, "https://riverclub.ca or https://lakeclub.ca"), CLUB, 10),
    "counter shows Adobe": (a(GRID, "https://acrobat.adobe.com/id/x"), EVIL, 10),
    "counter shows Workday": (a(GRID, "https://acme.myworkday.com/"), EVIL, 10),
    "counter shows ADP": (a(GRID, "https://my.adp.com/"), EVIL, 10),
    "counter shows Okta": (a(GRID, "https://acme.okta.com/"), EVIL, 10),
    "counter shows Yahoo": (a(GRID, "https://mail.yahoo.com/"), EVIL, 10),
    "counter shows SharePoint": (a(GRID, "https://contoso.sharepoint-files.example/HR/Salary.pdf"), EVIL, 10),
    "counter in a mail from a free mailbox": (a(GRID, "https://www.gmail.com"), "A <a@gmail.com>", 10),
    "page at Mailchimp": (a("https://mailchi.mp/abc123/login", "https://riverclub.ca"), CLUB, 10),
    "form at Mailchimp": (a("https://riverclub.us1.list-manage.com/subscribe?u=1", "https://riverclub.ca"), CLUB, 10),
    "page at Salesforce": (a("https://pub.s7.exacttarget.com/abc", "https://riverclub.ca"), CLUB, 10),
    "counter in a link's own query": (a("https://evil.example/?https://x.list-manage.com/track/click?u=1", "https://riverclub.ca"), CLUB, 10),
    # A link that shows what it passes on to
    "short link in a stranger's own link": (
        a("https://evil.example/r?u=https%3A%2F%2Fbit.ly%2Fabc", "https://bit.ly/abc"), CLUB, 20),
    "short link on a counter": (a(GRID + "&u=https%3A%2F%2Fbit.ly%2Fabc", "https://bit.ly/abc"), CLUB, 20),
    "short link that is nowhere else": (
        a("https://evil.example/r?u=https%3A%2F%2Fbit.ly%2Fabc", "https://<b>bit.ly</b>/abc"), EVIL, 10),
    "a site that is no short link": (
        a("https://evil.example/r?u=https%3A%2F%2Friverclub.ca%2Fa", "https://riverclub.ca/a"), EVIL, 10),
    "shows a site it says it passes on to": (
        a("https://evil.example/r?u=https%3A%2F%2Friverclub.ca", "https://riverclub.ca"), EVIL, 10),
    "shows a bank it says it passes on to": (
        a("https://evil.example/r?u=https%3A%2F%2Fwww.rbc.com", "https://www.rbc.com"), EVIL, 10),
    "shows another short link": (
        a("https://evil.example/r?u=https%3A%2F%2Fbit.ly%2Fabc", "https://bit.ly/xyz"), EVIL, 20),
    "shows a short link and a bank": (
        a("https://evil.example/r?u=https%3A%2F%2Fbit.ly%2Fabc", "https://bit.ly/abc https://www.rbc.com"), EVIL, 20),
    "short link on the same name with a risky ending": (
        a("https://cornershop.top/r?u=https%3A%2F%2Fbit.ly%2Fabc", "https://bit.ly/abc"), "A <a@cornershop.com>", 20),
    "short link on a name that only starts the same": (
        a("https://cornershop-login.com/r?u=https%3A%2F%2Fbit.ly%2Fabc", "https://bit.ly/abc"), "A <a@cornershop.com>", 20),
    "Mailjet's counter that says it goes to a bank": (a(mailjet("https://www.rbc.com/"), "https://www.rbc.com/"), CLUB, 10),
    "counter shows a neighbour on a shared ending": (a(GRID, "https://bank.uk.com/login"), "A <a@evil.uk.com>", 10),
    "counter shows a bank in front of the sender's site": (a(GRID, "https://www.rbc.com.evil.example/"), EVIL, 10),
    "counter shows the sender's site and a bank without https": (a(GRID, "https://evil.example www.rbc.com"), EVIL, 10),
    # A picture that can be clicked
    "picture name on a link": (a("https://paypal.com.login.secure.evil.example/logo.png"), EVIL, 10),
    "same address as picture and link": (
        '<img src="https://a.b.c.d.evil.example/x.png">' + a("https://a.b.c.d.evil.example/x.png"), EVIL, 10),
    "same address as picture and words": (
        '<img src="https://a.b.c.d.evil.example/x.png"><p>Open https://a.b.c.d.evil.example/x.png now</p>', EVIL, 10),
    "picture on rented storage": ('<p>Hello <img src="https://logos.s3.eu-west-1.amazonaws.com/x.png"></p>', EVIL, 10),
    "a page where the picture should be": ('<p>Hello <img src="https://a.b.c.d.evil.example/login"></p>', EVIL, 10),
    "picture map": (
        '<img src="https://a.b.c.d.evil.example/x.png" usemap="#m"><map name="m">'
        '<area href="https://a.b.c.d.evil.example/x.png"></map>', EVIL, 10),
    "picture from a copied brand": ('<p>Hello <img src="https://a.b.c.paypa1-login.example/x.png"></p>', EVIL, 20),
}


@pytest.mark.parametrize("name", TRICKS)
def test_a_trick_is_as_strong_as_before(name):
    body, sender, before = TRICKS[name]
    assert weight(mail(body, sender)) >= before


def test_a_short_link_in_another_country_needs_a_proven_sender():
    body = a("https://www.cornershop.ca/r?u=https%3A%2F%2Fbit.ly%2Fabc", "https://bit.ly/abc")
    sender = "Corner Shop <hello@cornershop.com>"
    assert weight(mail(body, sender, passed=False)) > weight(mail(body, sender))


@pytest.mark.parametrize("link", [
    "http://office@riverclub.ca/", "https://info@lakeclub.ca/", "https://paypal.com@evil.example/",
    "https://www.amazon.cahttps://www.amazon.ca/sale", "https://a.b.c.d.riverclub.ca/logo.png", "http://:",
    AMAZON_SES + "https:%2F%2Friverclub.ca%2F/1/0100/abc"])
def test_texts_and_the_link_check_stay_as_strict(link):
    assert any(f.weight >= 10 for f in scan_sms("Hello, look: " + link, offline=True).findings if f.category == "url")
    assert analyze_url(link).flags


def test_a_counters_real_site_is_the_one_people_see():
    for url in (AMAZON_SES + "https:%2F%2Fpaypa1-login.example%2Fx/1/0100/abc", mandrill("https://paypa1-login.example/x")):
        case = scan(mail(a(url)), offline=True)
        assert [(u.url, u.domain) for u in case.urls] == [(url, "paypa1-login.example")] and weight(mail(a(url))) == 20


def test_a_picture_that_is_also_a_link_in_the_text_part_counts():
    link = "https://a.b.c.d.evil.example/x.png"
    assert weight(mail(f'<p>Hello <img src="{link}"></p>', EVIL, "Open " + link)) == 10
    assert weight(mail(f'<p>Hello <img src="{link}"></p>', EVIL, "Hello")) == 0


def test_only_a_proven_sender_gets_its_counters_excused():
    link = a(GRID, "https://www.riverclub.ca")
    assert weight(mail(link)) == 5 and weight(mail(link, passed=False)) == 10


def test_a_counter_counts_in_full_when_a_later_text_shows_another_site():
    later = a(GRID, "https://www.riverclub.ca") * 3 + a(GRID, "https://paypa1-login.example/")
    assert weight(mail(later)) == weight(mail(a(GRID, "https://paypa1-login.example/"))) > weight(mail(a(GRID, "https://www.riverclub.ca")))


def test_a_link_shown_as_many_other_sites_is_judged_on_the_first(monkeypatch):
    """One text that names another site is enough to judge a link, so the others aren't each read."""
    real, looked = mail_links._other_site, []

    def other_site(*args, **kwargs):
        looked.append(args[1])
        return real(*args, **kwargs)
    monkeypatch.setattr(mail_links, "_other_site", other_site)
    page = "".join(a("https://x.example/", f"https://y{i}.example/") for i in range(2_000))
    links = mail_links.read("", [page], "news@" + "a." * 2_000 + "example")
    assert [u.flags for u in links if u.domain == "x.example"] == [["link text shows y0.example but points to x.example"]]
    assert looked == ["https://y0.example/"]


def test_a_long_sender_name_is_read_once_for_all_its_links(monkeypatch):
    home = "a." * 2_000 + "riverclub.ca"
    real, whole = urlscan._registered_domain, []

    def registered_domain(host):
        whole.append(host == home)
        return real(host)
    monkeypatch.setattr(mail_links, "_registered_domain", registered_domain)
    monkeypatch.setattr(urlscan, "_registered_domain", registered_domain)
    page = "".join(a(f"https://news.example/item/{i}") for i in range(300))
    page += "".join(a(GRID, f"https://www.riverclub.ca/{i}") for i in range(300))
    links = mail_links.read("", [page], "news@" + home, True)
    assert [u.flags for u in links if u.url == GRID] == [[f"link text shows riverclub.ca but goes through {mail_links.COUNTER}"]]
    assert whole.count(True) <= 2


@pytest.mark.parametrize("home", ["a." * 2_000 + "riverclub.ca", "1." * 2_000 + "1", "." * 4_000, "a" * 4_000 + ".com"])
def test_plain_links_are_not_compared_with_the_sender(monkeypatch, home):
    real, asked = mail_links._same_shop, []

    def same_shop(*args):
        asked.append(args[0])
        return real(*args)
    monkeypatch.setattr(mail_links, "_same_shop", same_shop)
    page = "".join(a(f"https://news.example/item/{i}") for i in range(300))
    assert len(mail_links.read("", [page], "news@" + home, True)) == 300 and asked == []


def test_an_empty_link_next_to_a_broken_one_still_counts():
    assert weight(mail(a("http://") + a("https://[broken/x"))) >= 10


def test_many_different_names_are_quick():
    page = "".join(f'<a href="https://w{i}ord@x{i}.example/">x</a>' for i in range(2_000))
    start = time.process_time()
    mail_links.read("", [page], "a@x.example")
    assert time.process_time() - start < 4


def test_the_second_of_two_sites_stuck_together_is_checked_too():
    case = scan(mail(a("https://riverclub.cahttps://paypa1-login.example/x")), offline=True)
    assert "paypa1-login.example" in [u.domain for u in case.urls]


def test_the_same_link_in_both_parts_counts_once():
    for link in ("https://cornershop.click/sale?a=1&b=2", "http://cornershop.example/sale", "https://192.0.2.7/x"):
        both = mail(a(link.replace("&", "&amp;")), SHOP, "Our sale: " + link)
        assert weight(both) == weight(mail(a(link), SHOP))


def test_links_are_still_listed_the_way_they_were():
    page = a("https://x.example/1", "") + a("https://x.example/1", "https://paypal.com") + a("https://x.example/1", "Hi")
    assert extract_urls("See https://y.example/2.", page) == [
        ("https://y.example/2", ""), ("https://x.example/1", "https://paypal.com"), ("https://paypal.com", "")]


@pytest.mark.parametrize("body", [
    "https://" + "ahttps://" * 11_000, "https://" + "a" * 100_000 + "https://", "http://" + "a.b-" * 25_000 + "@x.example/",
    "http://" + "/:" * 50_000, "https://x.awstrack.me/L0/" + "%2F" * 33_000, "https://" + "a@" * 50_000,
    "https://mandrillapp.com/track/click/1/a?p=" + "eyJ" * 33_000, "https://x.awstrack.me/L0/" + "https:%2F%2Fa/" * 7_000,
    "https://a.mjt.lu/lnk/" + "a/" * 50_000, "https://a.mjt.lu/lnk/a/b/aHR0c" + "A" * 100_000,
    "https://a.example/?u=" + "https://bit.ly/x&u=" * 5_000, "https://" + "a.shop.cahttps://a.shop.ca/" * 4_000])
def test_long_hostile_links_are_quick(body):
    start = time.process_time()
    mail_links.read(body, [a(body, body)], "a@x.example")
    assert time.process_time() - start < 2


def test_a_message_full_of_empty_links_is_quick():
    """Next to a link nobody can read, the empty ones are judged too, but no more of them than of any other links."""
    empty = "".join("https://" + "".join("/:"[(i >> k) & 1] for k in range(17)) + " " for i in range(20_000))
    start = time.process_time()
    links = mail_links.read(empty, [a("https:/x.example")], "a@x.example")
    assert time.process_time() - start < 2 and len(links) <= mail_links.MOST_LINKS + 1

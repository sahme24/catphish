"""Fake notices about your own mailbox, and misspelt company names."""
import pytest

from threadline.scanner import scan

OWN = "Pretends to be your own email provider"
BOX = "Says your mailbox is about to stop working"
NAME = "Sender name doesn't match the address"
LINK = "\n\nhttps://files.other.example/keep"


def titles(sender, subject, body, to="jo@birchwood.example", extra=""):
    raw = (f"From: {sender}\nTo: {to}\nSubject: {subject}\n{extra}MIME-Version: 1.0\n"
           f"Content-Type: text/plain; charset=utf-8\n\n{body}").encode()
    case = scan(raw, offline=True)
    return {f.title for f in case.findings if f.weight}, case.score


@pytest.mark.parametrize("sender", [
    '"birchwood.example Admin" <a@shop.example>', '"Birchwood IT Support" <a@shop.example>',
    '"portal.birchwood.example" <a@shop.example>', '"Birchwood HR Department" <a@shop.example>'])
def test_a_stranger_using_your_own_domains_name(sender):
    found, score = titles(sender, "Password expiry", "Your password expires today." + LINK)
    assert OWN in found and score >= 20


@pytest.mark.parametrize("text", [
    "Several messages failed to deliver to your inbox.", "You have 9 undelivered messages.",
    "Some emails for you are pending delivery.", "Your email account requires verification."])
def test_a_stranger_with_news_only_your_provider_has(text):
    assert OWN in titles('"Birchwood Support" <a@shop.example>', "Notice", text + LINK)[0]


@pytest.mark.parametrize("sender,body", [
    ('"Birchwood IT Support" <it@birchwood.example>', "Your password expires today." + LINK),
    ('"Birchwood IT Support" <it@mail.birchwood.example>', "Your password expires today." + LINK),
    ('"Birchwood Garden Tours" <a@shop.example>', "Please confirm your booking." + LINK),
    ('"Jo at jo@birchwood.example" <a@shop.example>', "Please confirm your booking." + LINK),
    ('"Birchwood IT Support" <a@shop.example>', "Lunch is at noon.")])
def test_your_real_provider_and_other_names_are_fine(sender, body):
    assert OWN not in titles(sender, "Hello", body)[0]


@pytest.mark.parametrize("text", [
    "The mailbox jo@birchwood.example is almost full and will be closed.",
    "Your email account jo@birchwood.example has been suspended.",
    "Inbox almost full: jo@birchwood.example", "jo@birchwood.example: mailbox is 98% full",
    "jo@birchwood.example: keep my current password",
    "Several incoming messages for jo@birchwood.example were quarantined."])
def test_a_mailbox_about_to_stop(text):
    found, score = titles("Notice <a@shop.example>", "Notice", text + LINK)
    assert BOX in found and score >= 20


@pytest.mark.parametrize("text", [
    "Please verify your email address jo@birchwood.example to finish signing up.",
    "Sale! Our mailbox range is closing out. Sent to jo@birchwood.example.",
    "Registration is closed. Check your inbox for details. Sent to jo@birchwood.example.",
    "Check your inbox for full details. Sent to jo@birchwood.example.",
    "Check your mailbox for full details. Sent to jo@birchwood.example.",
    "Look in your inbox before the offer expires. Sent to jo@birchwood.example.",
    "Your order for jo@birchwood.example has shipped."])
@pytest.mark.parametrize("link", ["https://shop.example/x", "https://events.example/x"])
def test_ordinary_mail_about_your_address(text, link):
    assert not titles("Shop <a@shop.example>", "Hello", f"{text}\n\n{link}")[0] & {BOX, OWN}


def test_your_own_it_department():
    text = "Your mailbox jo@birchwood.example is almost full.\n\n"
    passed = "Authentication-Results: mx.birchwood.example; dmarc=pass header.from=birchwood.example\n"
    it = "IT <it@birchwood.example>"
    assert titles(it, "Storage", text + "https://support.microsoft.com/") == (set(), 0)
    assert BOX not in titles(it, "Storage", text + LINK, extra=passed)[0]
    assert BOX in titles(it, "Storage", text + LINK)[0]     # anyone can write that address
    assert BOX in titles(it, "Storage", text + "https://forms.gle/x")[0]


def test_a_company_your_employer_pays():
    benefits = "Please review your benefits." + LINK
    assert titles("Birchwood HR <hr@benefits.example>", "Hello", benefits) == (set(), 0)
    assert OWN in titles("birchwood.example HR <hr@benefits.example>", "Hello", benefits)[0]


def test_the_order_of_a_list_of_people_does_not_matter():
    people = ["jo@birchwood.example", "Sam <sam@elm.example>"]
    text = "Your password expires today." + LINK
    first, second = (titles("birchwood.example HR <a@shop.example>", "Hello", text, to=", ".join(to))
                     for to in (people, people[::-1]))
    assert first == second


def test_a_real_provider_can_warn_about_a_mailbox():
    text = "Your mailbox jo@birchwood.example is almost full." + LINK
    assert BOX not in titles("Microsoft <a@microsoft.com>", "Storage", text)[0]
    assert BOX not in titles("postmaster@outlook.com", "Undeliverable", text)[0]
    assert BOX in titles("postmaster@shop.example", "Undeliverable", text)[0]


@pytest.mark.parametrize("name", ["NeftIix", "Nettlix", "NlTFLlX", "Docu_Sign", "Pay\u200bPaI", "WeTransfer",
                                  "Capital One", "Charles Schwab", "E-Sign via SharePoint", "Vanguard Group"])
def test_company_names_used_by_a_stranger(name):
    assert NAME in titles(f"{name} <a@shop.example>", "Hello", "Hi.")[0]


@pytest.mark.parametrize("sender", [
    "PayPay <a@paypay.example>", "Payal <payal@gmail.com>", "NetFlow <info@netflow.example>",
    "Capital One <info@capitalone.co.uk>", "Netlify <a@netlify.example>", "Capital One Shopping <a@shopping.example>",
    "Eric Schwab <eric@home.example>", "Vanguard Cleaning <a@vanguardcleaning.example>",
    "WeTransfer <noreply@wetransfer.com>", "Netflix <info@account.netflix.com>"])
def test_other_companies_and_the_real_ones(sender):
    assert NAME not in titles(sender, "Hello", "Hi.")[0]

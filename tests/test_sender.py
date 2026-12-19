"""Who sent it is found however the sender's name is written."""

import pytest

from threadline.parser import parse_email
from threadline.scanner import scan


@pytest.mark.parametrize("sender, name, address", [
    ("john@work.example", "", "john@work.example"),
    ("<john@work.example>", "", "john@work.example"),
    ('"Smith, John" <John@Work.example>', "Smith, John", "john@work.example"),
    ("john@work.example (John Smith)", "John Smith", "john@work.example"),
    ("John <john@work.example> via Docs", "John via Docs", "john@work.example"),
    # Python finds no address in these.
    ("Smith, John <john@work.example>", "Smith, John", "john@work.example"),
    ("Canada Post, <a@evil.example>", "Canada Post", "a@evil.example"),
    ("Smith, John (Sales) <john@work.example>", "Smith, John (Sales)", "john@work.example"),
    ("Shop <a@shop>, Shop <a@shop.example>", "Shop <a@shop>, Shop", "a@shop.example"),
    ("bounce+1=2=sam@home.example=shop@mail.example", "", "bounce+1=2=sam@home.example=shop@mail.example"),
    # And the wrong one in these.
    ("Shop [EU]; Sales <a@shop.example>", "Shop [EU]; Sales", "a@shop.example"),
    ("info@bank.example <a@evil.example>", "info@bank.example", "a@evil.example"),
    ('"Bank Support"@bank <a@evil.example>', "Bank Support@bank", "a@evil.example"),
    ('Shop <"a@shop.example">', "Shop", "a@shop.example"),
    ('Shop " <a@shop.example>', "Shop", "a@shop.example"),
    ('x" <info@bank.example> "y <a@evil.example>', "x <info@bank.example> y", "a@evil.example"),
    ("=?utf-8?q?Shop_=3Ca=40shop.example=3E?=", "Shop", "a@shop.example"),
    ("Shop <=?utf-8?q?a=40shop.example?=>", "Shop", "a@shop.example"),
    ("Shop <a@shop.example", "Shop", "a@shop.example"),
    (f"{'Shop ' * 3000}<a@shop.example>", " ".join(["Shop"] * 2000), "a@shop.example"),
    # One address after another, or a note with others in it.
    ("Shop <a@evil.example> <info@bank.example>", "Shop <info@bank.example>", "a@evil.example"),
    ('Shop <a@evil.example> "<info@bank.example>', "Shop <info@bank.example>", "a@evil.example"),
    ("Shop <a@evil.example> (b (c) <info@bank.example>)", "Shop (b (c) <info@bank.example>)", "a@evil.example"),
    ("a@evil.example (Sam (HR) cc info@bank.example)", "(Sam (HR) cc info@bank.example)", "a@evil.example"),
    ("Shop \\<info@bank.example> <a@evil.example>", "Shop \\<info@bank.example>", "a@evil.example"),
    ('Shop <a@evil.example> "b, c" <info@bank.example>', "Shop b, c <info@bank.example>", "a@evil.example"),
    # In a list it's the last one.
    ("info@bank.example, a@evil.example", "info@bank.example", "a@evil.example"),
    ("Shop <info@bank.example>, a@evil.example (b)", "Shop <info@bank.example>, (b)", "a@evil.example"),
    # Rare, but correct.
    ("Shop <a(b)@evil(c).example>", "Shop", "a@evil.example"),
    ("a (Shop)@evil.example", "", "a@evil.example"),
    ("Shop < a @ evil . example >", "Shop", "a@evil.example"),
    ("Shop <@b.example,@c.example:a@evil.example>", "Shop", "a@evil.example"),
    ('Shop <"a b"@evil.example>', "Shop", '"a b"@evil.example'),
    ('"a, b"@evil.example', "", '"a, b"@evil.example'),
    ("Shop <a@[192.0.2.1]>", "Shop", "a@[192.0.2.1]"),
    ("shop . a @ evil . example (Shop)", "Shop", "shop.a@evil.example"),
    ("(Shop) shop .a@evil.example", "Shop", "shop.a@evil.example"),
    ('"(Shop)" <a@evil.example>', "(Shop)", "a@evil.example"),
    ("=?utf-8?q?=28Shop=29?= <a@evil.example>", "(Shop)", "a@evil.example"),
    # And not.
    ("Shop <@evil.example>", "Shop", "@evil.example"),
    ('"Shop" <>', "Shop", ""),
    (f'"{" " * 10_005}Shop" <a@evil.example>', "Shop", "a@evil.example"),
    (f"<a@evil.example>{' ' * 10_005}(Shop)", "Shop", "a@evil.example"),
    ("Shop <mailto:a@evil.example>", "Shop", "a@evil.example"),
    ("Shop, Inc. a@evil.example", "Shop, Inc.", "a@evil.example"),
    ("Shop <a@evil.example.>", "Shop", "a@evil.example"),
    ("Shop <a@evil.example;b>", "Shop", "a@evil.example"),
    ("Shop <info@bank.example@evil.example>", "Shop", "info@bank.example@evil.example"),
    ('"Bank Support""@evil.example', "Bank", "support@evil.example"),
    ('Bank "Support" "@evil.example', "Bank", "support@evil.example"),
    ("(Bank)@evil.example", "", "bank@evil.example"),
    ("(a@evil.example)", "", "a@evil.example"),
    # A name alone isn't an address.
    ("John Smith", "John Smith", ""),
    ("", "", ""),
])
def test_the_sender_is_found(sender, name, address):
    email = parse_email(f"From: {sender}\nReply-To: {sender}\nSubject: Hi\n\nHello\n")
    assert (email.from_display, email.from_addr, email.reply_to) == (name, address, address)


@pytest.mark.parametrize("name", ["PayPal", "PayPal,", "PayPal, Inc.", "PayPal; Support", "service@paypal.com", '"PayPal"@x'])
def test_a_borrowed_name_is_noticed_however_its_written(name):
    case = scan(f"From: {name} <a@evil.example>\nSubject: Hi\n\nHello\n", offline=True)
    assert "Sender name doesn't match the address" in [finding.title for finding in case.findings]


def test_a_sender_without_an_address_is_shown_by_name():
    assert scan("From: John Smith\nSubject: Hi\n\nHello\n", offline=True).headers["from"] == "John Smith"
    assert scan("Subject: Hi\n\nHello\n", offline=True).headers["from"] == ""

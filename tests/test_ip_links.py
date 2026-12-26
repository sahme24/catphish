"""Links that go to a computer's number instead of a site's name. Every message is invented."""

from email.message import EmailMessage

import pytest

from threadline import reputation
from threadline.scanner import SUSPICIOUS_AT, scan
from threadline.urlscan import _registered_domain, analyze_url, is_ip


def mail(page, sender="Desk <desk@parcels.example>", subject="Hi"):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = sender, "sam@home.example", subject
    m.set_content(f"<html><body>{page}</body></html>", subtype="html")
    return m.as_bytes()


def link_finding(case):
    return next(f for f in case.findings if f.title.startswith("Suspicious link"))


@pytest.mark.parametrize("href, number", [
    ("http://192.168.10.20/verify", "192.168.10.20"),
    ("http://[2001:db8::7]/verify", "2001:db8::7"),
])
def test_a_site_name_on_a_link_to_a_bare_number_is_a_strong_sign(href, number):
    case = scan(mail(f'<a href="{href}">https://www.paypal.com/signin</a>'), offline=True)
    found = link_finding(case)
    assert (found.severity, found.title) == ("bad", f"Suspicious link: {number}")
    assert f"link text shows paypal.com but points to {number}" in found.detail
    assert case.score >= SUSPICIOUS_AT


def test_a_link_that_shows_its_own_number_stays_a_small_sign():
    page = '<p>A new device joined your network.</p><a href="http://192.168.1.1/">http://192.168.1.1/</a>'
    case = scan(mail(page, "Home Router <admin@router.example>", "New device joined"), offline=True)
    assert link_finding(case).severity == "warn"
    assert case.score < SUSPICIOUS_AT


def test_plain_words_on_a_link_to_a_number_stay_a_small_sign():
    case = scan(mail('<a href="http://203.0.113.9/status">See the status page</a>'), offline=True)
    found = link_finding(case)
    assert (found.severity, found.title) == ("warn", "Suspicious link: 203.0.113.9")


@pytest.mark.parametrize("host, site", [
    ("192.168.10.20", "192.168.10.20"), ("192.168.10.20.", "192.168.10.20"), ("2001:db8::7", "2001:db8::7"),
    ("www.paypal.com", "paypal.com"), ("mail.example.co.uk", "example.co.uk"), ("1password.com", "1password.com"),
])
def test_an_ip_address_is_one_computer(host, site):
    assert _registered_domain(host) == site


@pytest.mark.parametrize("host", ["192.168.10.20", "8.8.8.8", "2001:db8::7", "::ffff:192.168.10.20"])
def test_numbers_are_ip_addresses(host):
    assert is_ip(host)


@pytest.mark.parametrize("host", ["paypal.com", "cafe.be", "dead.beef", "1password.com", "123.example", ""])
def test_names_are_not_ip_addresses(host):
    assert not is_ip(host)


def test_an_ip_address_is_not_looked_up_as_a_domain(monkeypatch):
    asked = []
    monkeypatch.setattr(reputation, "domain_age_days", lambda domain: asked.append(domain))
    monkeypatch.setattr(reputation.redirects, "trace_url", lambda url, kind="email": None)
    links = [analyze_url("http://192.168.10.20/verify"), analyze_url("https://shop.example/cart")]
    reputation.reputation_findings("", links)
    assert asked == ["shop.example"]

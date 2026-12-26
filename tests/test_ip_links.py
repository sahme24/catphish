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


@pytest.mark.parametrize("number", ["1.2.3.4", "45.61.136.12"])
def test_a_site_name_on_a_link_to_a_number_on_the_internet_is_a_strong_sign(number):
    case = scan(mail(f'<a href="http://{number}/verify">https://www.paypal.com/signin</a>'), offline=True)
    found = link_finding(case)
    assert (found.severity, found.title) == ("bad", f"Suspicious link: {number}")
    assert f"link text shows paypal.com but points to {number}" in found.detail
    assert case.score >= SUSPICIOUS_AT


# Nobody can collect anything at a home network's address or the device's own,
# and routers, printers and home servers name themselves on such links.
@pytest.mark.parametrize("sender, subject, page", [
    ("Router <admin@router.example>", "New device joined",
     '<p>A new device joined your network.</p><a href="http://192.168.0.1/">http://tplinkwifi.net</a>'),
    ("Printer <printer@home.example>", "Toner low", '<a href="http://192.168.1.20/">http://printer.local</a>'),
    ("Storage <nas@home.example>", "Backup done", '<a href="http://10.0.0.5:5000/">https://nas.local:5000</a>'),
    ("Docs <docs@dev.example>", "Your docs", '<a href="http://127.0.0.1:8080/docs">http://localhost:8080/docs</a>'),
    ("Desk <desk@parcels.example>", "Hi", '<a href="http://192.168.10.20/verify">https://www.paypal.com/signin</a>'),
])
def test_a_name_on_a_link_to_a_home_network_stays_a_small_sign(sender, subject, page):
    found = link_finding(scan(mail(page, sender, subject), offline=True))
    assert found.severity == "warn"


def test_a_link_that_shows_its_own_number_stays_a_small_sign():
    page = '<p>A new device joined your network.</p><a href="http://192.168.1.1/">http://192.168.1.1/</a>'
    case = scan(mail(page, "Home Router <admin@router.example>", "New device joined"), offline=True)
    assert link_finding(case).severity == "warn"
    assert case.score < SUSPICIOUS_AT


def test_the_warning_names_the_whole_address():
    case = scan(mail('<a href="http://203.0.113.9/status">See the status page</a>'), offline=True)
    found = link_finding(case)
    assert (found.severity, found.title) == ("warn", "Suspicious link: 203.0.113.9")


@pytest.mark.parametrize("host, site", [
    ("192.168.10.20", "192.168.10.20"), ("192.168.10.20.", "192.168.10.20"), ("2001:db8::7", "2001:db8::7"),
    ("::ffff:192.168.10.20", "::ffff:192.168.10.20"),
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


@pytest.mark.parametrize("landed, asked", [("93.184.216.34", []), ("new-shop.example", ["new-shop.example"])])
def test_a_link_that_ends_at_an_ip_address_is_not_looked_up_either(monkeypatch, landed, asked):
    seen = []
    monkeypatch.setattr(reputation, "domain_age_days", lambda domain: seen.append(domain))
    monkeypatch.setattr(reputation.redirects, "trace_url", lambda url, kind="email": {"stopped": "landed"})
    monkeypatch.setattr(reputation.redirects, "redirect_findings", lambda trace: [])
    monkeypatch.setattr(reputation.redirects, "landing_domain", lambda trace: landed)
    reputation._redirect_job("https://short.example/a", [], "email")
    assert seen == asked

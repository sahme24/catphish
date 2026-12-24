"""An email whose address isn't the sender's own, and honest email that another mailbox passed on.

All of these are invented. Every scam has an honest email beside it that must stay quiet."""

import time

import pytest

from threadline.parser import parse_email
from threadline.scanner import MALICIOUS_AT, SUSPICIOUS_AT, scan

FORGED = "The sender's address may be forged"
WORDS = "Hello Pat,\r\n\r\nYour statement for December is ready. You can read it in the app.\r\n\r\nThe team\r\n"


def results(site, spf="pass", dkim="pass", dmarc="pass", wish="", by="", server="mx.google.com"):
    """What a mailbox notes: who sent it (`by`), and whether that fits the address of `site`."""
    by = by or site
    start = f"{server}; " if server else ""
    return (f"Authentication-Results: {start}dkim={dkim} header.i=@{by}; spf={spf} (domain of x@{by}) "
            f"smtp.mailfrom=x@{by}; dmarc={dmarc} {f'(p={wish} dis=NONE) ' if wish else ''}header.from={site}")


def handed(server="mail.cheap-host.example", ip="203.0.113.9"):
    return f"Received: from {server} ({server}. [{ip}]) by mx.google.com with ESMTPS id a1; Thu, 24 Dec 2026 09:00:00 -0800"


OUTLOOK = handed("mail-west1.outbound.protection.outlook.com", "2a01:111:f403:c107::3")
MICROSOFT_HOPS = ("Received: from AB1.namprd11.prod.outlook.com (2603:10b6:5:56::20) by CD2.namprd11.prod.outlook.com "
                  "(2603:10b6:208::17) with Microsoft SMTP Server; Wed, 23 Dec 2026 23:17:09 +0000\r\n"
                  "Resent-From: <pat@old-home.example>")


def saw(site, dmarc="pass", spf="pass"):
    return (f"Authentication-Results: mx.microsoft.com 1; spf={spf} (sender IP is 172.82.216.13) smtp.mailfrom={site}; dkim=pass "
            f"header.d={site};dmarc={dmarc} action=none header.from={site};compauth=pass reason=100")


def mail(*head, address="service@paypal.com", name="PayPal", subject="Your statement", words=WORDS):
    return "\r\n".join(["Received: by 2002:a05:6402:1 with SMTP id a1; Thu, 24 Dec 2026 09:00:01 -0800", *filter(None, head),
                        f"From: {name} <{address}>", "To: pat@home.example", f"Subject: {subject}", "Message-ID: <1@cheap-host.example>",
                        "MIME-Version: 1.0", "Content-Type: text/plain; charset=utf-8", "", words]).encode()


def titles(case):
    return [f.title for f in case.findings if f.weight]


OWN_SITE = results("paypal.com", dmarc="fail", by="cheap-host.example")
MADE_UP = {
    "nothing": (),
    "older results": (results("paypal.com", server="mx.elsewhere.example"),),
    "older results of the same mailbox": (results("paypal.com"),),
    "a line that it was passed on": ("Resent-From: <pat@old-home.example>", "X-Forwarded-For: pat@old-home.example"),
    "Microsoft's lines": (MICROSOFT_HOPS, saw("paypal.com")),
    "a seal": ("ARC-Seal: i=1; a=rsa-sha256; cv=none; d=microsoft.com; s=x; b=abc=",
               "ARC-Authentication-Results: i=1; mx.microsoft.com 1; dmarc=pass header.from=paypal.com"),
}


@pytest.mark.parametrize("extra", MADE_UP.values(), ids=MADE_UP)
@pytest.mark.parametrize("own", [
    OWN_SITE, results("paypal.com", "fail", "fail", "fail", by="paypal.com"), results("paypal.com", "softfail", "none", "fail", by="paypal.com")],
    ids=["their own site passes", "all fail", "no signature"])
def test_a_forged_address_is_a_warning_whatever_the_sender_adds(own, extra):
    case = scan(mail(own, handed(), *extra), offline=True)
    assert case.score >= SUSPICIOUS_AT, titles(case)
    assert not any("forwarding" in f.title for f in case.findings)


@pytest.mark.parametrize("wish, warned", [("REJECT", True), ("QUARANTINE", True), ("NONE", False)])
def test_a_small_company_decides_how_strict_its_own_address_is(wish, warned):
    case = scan(mail(results("mapledental.example", dmarc="fail", wish=wish, by="cheap-host.example"), handed(),
                     address="office@mapledental.example", name="Maple Dental"), offline=True)
    assert (FORGED in titles(case)) == warned == (case.score >= SUSPICIOUS_AT)


def test_microsofts_words_for_a_strict_wish():
    line = ("Authentication-Results: spf=pass (sender IP is 203.0.113.9) smtp.mailfrom=cheap-host.example; dkim=pass "
            "header.d=cheap-host.example;dmarc=fail action={} header.from=mapledental.example;compauth=fail reason=000")
    for action, warned in (("oreject", True), ("quarantine", True), ("pct.quarantine", True), ("none", False)):
        case = scan(mail(line.format(action), address="office@mapledental.example", name="Maple Dental"), offline=True)
        assert (FORGED in titles(case)) == warned, action


SEALED = ("ARC-Seal: i=1; a=rsa-sha256; t=1; cv=none; d={}; s=x; b=d=microsoft.com;",
          "ARC-Authentication-Results: i=1; mx.first.example; dkim=pass header.i=@paypal.com; dmarc={} (p=REJECT) header.from=paypal.com")
BROKEN = results("paypal.com", "softfail", "neutral", "fail", wish="REJECT")
HONEST = {
    "Outlook to Gmail": (BROKEN, OUTLOOK, MICROSOFT_HOPS, saw("paypal.com")),
    "sealed": (BROKEN + "; arc=pass (i=1 dmarc=pass)", handed("mail-a1.google.com"), SEALED[0].format("google.com"), SEALED[1].format("pass")),
    "Microsoft trusts who passed it on": (
        "Authentication-Results: spf=fail (sender IP is 192.0.2.10) smtp.mailfrom=paypal.com; dkim=fail (body hash did not verify) "
        "header.d=paypal.com;dmarc=fail action=none header.from=paypal.com;compauth=pass reason=130",),
}


@pytest.mark.parametrize("head", HONEST.values(), ids=HONEST)
def test_an_honest_email_that_another_mailbox_passed_on_stays_quiet(head):
    case = scan(mail(*head), offline=True)
    assert case.score < SUSPICIOUS_AT and FORGED not in titles(case), titles(case)


COPIES = {
    "handed over by another server": (BROKEN, handed(), MICROSOFT_HOPS, saw("paypal.com")),
    "a server that only calls itself Microsoft's": (
        BROKEN, "Received: from a1.outbound.protection.outlook.com (cheap-host.example. [203.0.113.9]) by mx.google.com with ESMTPS id 1; x",
        MICROSOFT_HOPS, saw("paypal.com")),
    "a server without a name": (
        BROKEN, "Received: from a1.outbound.protection.outlook.com ([203.0.113.9]) by mx.google.com with ESMTPS id 1; x",
        MICROSOFT_HOPS, saw("paypal.com")),
    "Microsoft saw it fail": (BROKEN, OUTLOOK, MICROSOFT_HOPS, saw("paypal.com", "fail", "fail").replace("dkim=pass", "dkim=none"), saw("paypal.com")),
    "it came to Microsoft from elsewhere": (BROKEN, OUTLOOK, "Received: from x (x) by mx.cheap-host.example with SMTP; x", saw("paypal.com")),
    "Microsoft saw another address pass": (BROKEN, OUTLOOK, MICROSOFT_HOPS, saw("cheap-host.example")),
    "a stranger's seal": (BROKEN + "; arc=pass (i=1 dmarc=pass)", handed(), SEALED[0].format("cheap-host.example"), SEALED[1].format("pass")),
    "a stranger's seal under a real one": (
        BROKEN + "; arc=pass (i=2 dmarc=pass)", handed(), SEALED[0].format("microsoft.com").replace("i=1", "i=2"),
        SEALED[0].format("cheap-host.example"), SEALED[1].format("pass")),
    "a broken seal": (BROKEN + "; arc=fail (i=1 dmarc=pass)", handed(), SEALED[0].format("google.com"), SEALED[1].format("pass")),
    "the seal says it failed": (BROKEN + "; arc=pass (i=1 dmarc=fail)", handed(), SEALED[0].format("google.com"), SEALED[1].format("fail").replace("dkim=pass", "dkim=fail")),
    "words in brackets": (BROKEN.replace("header.from", "(arc=pass; compauth=pass reason=130) header.from"), handed(), SEALED[0].format("google.com"), SEALED[1].format("pass")),
}


@pytest.mark.parametrize("head", COPIES.values(), ids=COPIES)
def test_a_copy_of_those_lines_proves_nothing(head):
    case = scan(mail(*head), offline=True)
    assert FORGED in titles(case) and case.score >= SUSPICIOUS_AT, titles(case)


def test_a_club_whose_mailing_list_passes_messages_on():
    line = results("strict.example", dmarc="fail", wish="REJECT", by="club.example")
    case = scan(mail(line, handed("mail.club.example"), "List-Id: <garden.club.example>", address="jo@strict.example", name="Jo Park",
                     words="Bring gloves on Sunday.").replace(b"To: pat@home.example", b"To: garden@club.example"), offline=True)
    assert FORGED not in titles(case) and case.score < SUSPICIOUS_AT


def test_nobody_can_start_a_club_to_send_as_a_company():
    case = scan(mail(OWN_SITE, handed(), "List-Id: <news.cheap-host.example>").replace(
        b"To: pat@home.example", b"To: news@cheap-host.example"), offline=True)
    assert FORGED in titles(case) and case.score >= SUSPICIOUS_AT


@pytest.mark.parametrize("address, wish", [("offers@shop.kijiji.ca", "REJECT"), ("hello@strict.example", "REJECT"), ("service@paypal.com", "NONE")])
def test_a_companys_own_mistake_is_never_called_a_likely_scam(address, wish):
    """Seen with real shops: the signature broke on the way, and the mailing goes out from a sister site."""
    site = address.split("@")[1]
    line = (f"Authentication-Results: spf=pass (sender IP is 172.82.216.13) smtp.mailfrom=sister-site.example; dkim=fail (body hash did not "
            f"verify) header.d={site};dmarc=fail action={'oreject' if wish == 'REJECT' else 'none'} header.from={site};compauth=none reason=454")
    case = scan(mail(line, "Return-Path: <bounce@sister-site.example>", address=address, name="Offers", words="Our winter sale starts on Monday."), offline=True)
    assert FORGED in titles(case) and SUSPICIOUS_AT <= case.score < MALICIOUS_AT, titles(case)


@pytest.mark.parametrize("dmarc", ["fail", "permerror"])
def test_a_small_companys_sloppy_setup_says_little(dmarc):
    """Its email passes the checks for the company that sends it, and it never set up its own."""
    case = scan(mail(results("mapledental.example", dmarc=dmarc, by="mailer.example"), handed("a1.mailer.example"),
                     address="office@mapledental.example", name="Maple Dental"), offline=True)
    sign, = [f for f in case.findings if f.category == "auth" and f.weight]
    assert (sign.severity, sign.weight, case.score) == ("info", 5, 5) and "forward" not in sign.title + sign.detail


@pytest.mark.parametrize("address, wish, forged", [("pat@gmail.com", "NONE", False), ("pat@yahoo.com", "REJECT", True)])
def test_a_free_mailbox_that_somebody_else_wrote_from(address, wish, forged):
    site = address.split("@")[1]
    case = scan(mail(results(site, dmarc="fail", wish=wish, by="cheap-host.example"), handed(), address=address, name="Pat Lee"), offline=True)
    assert ("Partial authentication failure" in titles(case), FORGED in titles(case)) == (True, forged)
    if forged:
        said = next(f.detail for f in case.findings if f.title == FORGED)
        assert address in said and "ask them another way" in said and f"Open {site}" not in said


def test_only_the_mailbox_itself_says_what_passed():
    email = parse_email(mail(results("shop.example", dkim="none", dmarc="none"), handed(), results("shop.example")))
    assert (email.spf, email.dkim, email.dmarc) == ("pass", "none", "none")
    assert email.proven_domains == ("shop.example",)        # by SPF alone


def test_a_mailbox_may_write_one_line_for_each_check():
    lines = [f"Authentication-Results: {check}.mailbox.example; {result}" for check, result in (
        ("bimi", "bimi=skipped"), ("dmarc", "dmarc=pass header.from=shop.example"), ("dkim", "dkim=pass header.d=shop.example"),
        ("spf", "spf=pass smtp.mailfrom=shop.example"))]
    email = parse_email(mail(*lines, handed(), address="hi@shop.example"))
    assert (email.spf, email.dkim, email.dmarc) == ("pass", "pass", "pass")
    assert email.proven_domains == ()       # only the newest line says who is proven, and that one names nobody
    # One of another mailbox among them isn't its own.
    email = parse_email(mail(lines[0], "Authentication-Results: mx.other.example; dmarc=pass header.from=paypal.com", handed()))
    assert (email.dmarc, email.proven_domains) == ("unknown", ())


def test_where_it_really_came_from():
    assert parse_email(mail(*HONEST["Outlook to Gmail"])).sender_ip == "172.82.216.13"
    assert parse_email(mail(*COPIES["handed over by another server"])).sender_ip != "172.82.216.13"


def test_a_scam_that_another_mailbox_passed_on_is_still_a_scam():
    words = "Your mailbox pat@old-home.example is full. Confirm your password to keep your email: https://box-help.example/a\r\n"
    line = results("box-help.example", spf="fail")
    case = scan(mail(line, OUTLOOK, MICROSOFT_HOPS, saw("box-help.example"), address="it@box-help.example", name="Mail service",
                     subject="Mailbox full", words=words), offline=True)
    assert case.score >= SUSPICIOUS_AT, titles(case)


@pytest.mark.parametrize("line", [
    "ARC-Seal: i=1; {}", "ARC-Authentication-Results: i=1; {}", "Authentication-Results: mx.google.com; {}",
    "Received: from {}", "Received: from a by b.outlook.com with {}"])
@pytest.mark.parametrize("piece", ["a ", "(", ";", "=", "d=", "from x by ", "arc=pass;", "dmarc=pass header.from=paypal.com;"])
def test_odd_and_endless_lines_are_quick(line, piece):
    line = line.format(piece * (200_000 // len(piece)))
    started = time.process_time()
    for head in ((BROKEN + "; arc=pass", OUTLOOK, line), (line, BROKEN, OUTLOOK), (BROKEN, OUTLOOK, MICROSOFT_HOPS, *[line[:60]] * 5_000)):
        parse_email(mail(*head))
    assert time.process_time() - started < 5      # it takes a fifth of a second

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
                  "(2603:10b6:208:1::17) with Microsoft SMTP Server (version=TLS1_2,\r\n cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id "
                  "15.20.1.2; Wed, 23 Dec 2026 23:17:09 +0000\r\nResent-From: <pat@old-home.example>\r\n"
                  "Received: from AB1.namprd11.prod.outlook.com ([::1]) by AB1.namprd11.prod.outlook.com ([fe80::1:2:3:4%5]) with "
                  "Microsoft SMTP Server id 15.20.1.2; Wed, 23 Dec 2026 23:17:08 +0000")


def saw(site, dmarc="pass", spf="pass"):
    return (f"Authentication-Results: mx.microsoft.com 1; spf={spf} (sender IP is 172.82.216.13) smtp.mailfrom={site}; dkim=pass "
            f"header.d={site};dmarc={dmarc} action=none header.from={site};compauth=pass reason=100")


def mail(*head, address="service@paypal.com", name="PayPal", subject="Your statement", words=WORDS,
         top="Received: by 2002:a05:6402:1 with SMTP id a1; Thu, 24 Dec 2026 09:00:01 -0800"):
    return "\r\n".join([*filter(None, (top, *head)), f"From: {name} <{address}>", "To: pat@home.example", f"Subject: {subject}", "Message-ID: <1@cheap-host.example>",
                        "MIME-Version: 1.0", "Content-Type: text/plain; charset=utf-8", "", words]).encode()


def titles(case):
    return [f.title for f in case.findings if f.weight]


# How mailboxes really write their results: where the lines stand, and what they are called. Each gets who sent the
# email (`by`), the address in "From" (`site`), the bounce address, and lines the sender put on top of their own.
def gmail(by, site, spf, dkim, dmarc, bounce, extra):
    return [f"Received: from mx.{by} (mx.{by}. [203.0.113.9]) by mx.google.com with ESMTPS id a1; x",
            f"Received-SPF: {spf} (google.com: domain of {bounce} designates 203.0.113.9 as permitted sender) client-ip=203.0.113.9;",
            f"Authentication-Results: mx.google.com;\r\n       dkim={dkim} header.i=@{by} header.s=s1 header.b=ab12;\r\n       "
            f"spf={spf} (google.com: domain of {bounce} designates 203.0.113.9 as permitted sender) smtp.mailfrom={bounce};\r\n       "
            f"dmarc={dmarc} (p=REJECT sp=REJECT dis=NONE) header.from={site}", *extra, f"Received: by mx.{by} (Postfix) id 1; x"]


def outlook(by, site, spf, dkim, dmarc, bounce, extra):
    return ["Received: from AB1.namprd11.prod.outlook.com (::1) by CD2.namprd11.prod.outlook.com with HTTPS; x",
            f"Authentication-Results: spf={spf} (sender IP is 203.0.113.9) smtp.mailfrom={by}; dkim={dkim} (signature was verified) "
            f"header.d={by};dmarc={dmarc} action=oreject header.from={site};compauth={dmarc} reason=000",
            f"Received-SPF: {spf} (protection.outlook.com: domain of {by} designates 203.0.113.9 as permitted sender) "
            f"receiver=protection.outlook.com; client-ip=203.0.113.9; helo=mx.{by}; pr=C",
            f"Received: from mx.{by} (203.0.113.9) by AB1.mail.protection.outlook.com (10.13.1.2) with Microsoft SMTP Server; x", *extra]


def yahoo(by, site, spf, dkim, dmarc, bounce, extra):
    return ["Received: from 10.222.1.2 by atlas206.free.mail.ne1.yahoo.com with HTTPS; x",
            f"Received-SPF: {spf} (domain of {by} designates 203.0.113.9 as permitted sender)",
            f"Authentication-Results: atlas206.free.mail.ne1.yahoo.com;\r\n dkim={dkim} header.i=@{by} header.s=s1;\r\n spf={spf} "
            f"smtp.mailfrom={by};\r\n dmarc={dmarc}(p=REJECT) header.from={site};",
            f"Received: from 203.0.113.9 (EHLO mx.{by}) by 10.222.1.2 with SMTP; x", *extra]


def icloud(by, site, spf, dkim, dmarc, bounce, extra):
    return ["Received: from p00-icloudmta-smtpin-us-west-1a by p142-mailgateway-smtp-5f (mailgateway 2646B2) with SMTP id 1; x",
            f"Received: from mx.{by} (mx.{by} [203.0.113.9]) by p00-icloudmta-smtpin-us-west-1a (Postfix) with ESMTPS id 1; x",
            'Authentication-Results: bimi.icloud.com; bimi=skipped reason="insufficient dmarc"', "X-ARC-Info: policy=fail; arc=none",
            "Authentication-Results: arc.icloud.com; arc=none", f"Authentication-Results: dmarc.icloud.com; dmarc={dmarc} header.from={site}",
            f"Authentication-Results: dkim-verifier.icloud.com; dkim={dkim} (2048-bit key) header.d={by} header.i=@{by} header.b=ab12",
            "Authentication-Results: dkim-verifier.icloud.com; dkim=pass header.d=mailer.example header.i=@mailer.example header.b=cd34",
            f"Received-SPF: {spf} (spf.icloud.com: domain of {bounce} designates 203.0.113.9 as permitted sender) receiver=spf.icloud.com; "
            f"client-ip=203.0.113.9; helo=mx.{by}; envelope-from={bounce}",
            f"Authentication-Results: spf.icloud.com; spf={spf} (spf.icloud.com: domain of {bounce} designates 203.0.113.9 as permitted "
            f"sender) smtp.mailfrom={bounce}", *extra]


def proton(by, site, spf, dkim, dmarc, bounce, extra):
    return [f"Received: from mx.{by} (mx.{by} [203.0.113.9]) (No client certificate requested) by mailin048.protonmail.ch (Postfix) id 1; x",
            f"Received: by mx.{by} (Postfix, from userid 0) id 2; x", f"Authentication-Results: mail.protonmail.ch; dmarc={dmarc} (p=reject dis=none) "
            f"header.from={site}", f"Authentication-Results: mail.protonmail.ch; spf={spf} smtp.mailfrom={by}",
            "Authentication-Results: mail.protonmail.ch; arc=none smtp.remote-ip=203.0.113.9",
            f"Authentication-Results: mail.protonmail.ch; dkim={dkim} (Good rsa-sha256 signature) header.d={by} header.i=@{by} header.b=ab12", *extra]


def fastmail(by, site, spf, dkim, dmarc, bounce, extra, arc="none (no signatures found)", seals=()):
    server = "phl-mx-01.messagingengine.com"
    return ["Received: from phl-compute-03.internal (phl-compute-03.internal [10.202.2.43]) by slotpi04m34 (Cyrus) with LMTPA; x",
            f"Received: from mailmx.phl.internal (localhost [127.0.0.1]) by {server} (Authentication Milter) with ESMTP id 1; x", *seals,
            f"Authentication-Results: {server}; x-csa=none; x-me-sender=none; x-ptr=pass smtp.helo=mx.{by} policy.ptr=mx.{by}",
            f"Authentication-Results: {server}; bimi=skipped (DMARC Policy is not at enforcement)", f"Authentication-Results: {server}; arc={arc}",
            f"Authentication-Results: {server}; dkim={dkim} (2048-bit rsa key sha256) header.d={by} header.i=@{by} header.a=rsa-sha256 header.s=s1; "
            f"dmarc={dmarc} policy.published-domain-policy=reject (p=reject,d=none,d.eval=none) policy.policy-from=p header.from={site}; "
            f"iprev=pass smtp.remote-ip=203.0.113.9 (mx.{by}); spf={spf} smtp.mailfrom={bounce} smtp.helo=mx.{by}",
            f"Received-SPF: {spf} (messagingengine.com: Sender is authorized to use '{bounce}' in 'mfrom' identity (mechanism 'mx' matched)) "
            f'receiver={server}; identity=mailfrom; envelope-from="b@{by}"; helo=mx.{by}; client-ip=203.0.113.9',
            f"Received: from mx.{by} (mx.{by} [203.0.113.9]) by {server} (Postfix) with ESMTPS id 1; x", *extra]


def zoho(by, site, spf, dkim, dmarc, bounce, extra):
    line = f"mx.zohomail.com;\r\n\tdkim={dkim} header.i={by};\r\n\tspf={spf} smtp.mailfrom={bounce};\r\n\tdmarc={dmarc} header.from=<hi@{site}>"
    return ["ARC-Seal: i=1; a=rsa-sha256; t=1675199174; cv=none; d=zohomail.com; s=zohoarc; b=ab12=", f"ARC-Authentication-Results: i=1; {line}",
            f"Received: from mx.{by} by mx.zohomail.com with SMTP id 1; x", *extra, f"Received: by mx.{by} (Postfix) id 2; x",
            f"Authentication-Results: {line}"]


MAILBOXES = {f.__name__: f for f in (gmail, outlook, yahoo, icloud, proton, fastmail, zoho)}
each_mailbox = pytest.mark.parametrize("mailbox", MAILBOXES.values(), ids=MAILBOXES)
THEIRS = {"gmail": "mx.google.com", "outlook": "", "yahoo": "atlas206.free.mail.ne1.yahoo.com", "icloud": "dmarc.icloud.com",
          "proton": "mail.protonmail.ch", "fastmail": "phl-mx-01.messagingengine.com", "zoho": "mx.zohomail.com"}


def arrived(mailbox, site="paypal.com", by="cheap-host.example", spf="pass", dkim="pass", dmarc="fail", bounce="", extra=(), **how):
    head = mailbox(by, site, spf, dkim, dmarc, bounce or f"bounce@{by}", extra)
    return mail(*head, address=f"service@{site}", name=how.pop("name", "PayPal" if site == "paypal.com" else "The Shop"), top="", **how)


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
    case = scan(mail(results("mapledental.example", dmarc=dmarc, wish="" if dmarc == "permerror" else "NONE", by="mailer.example"),
                     handed("a1.mailer.example"), address="office@mapledental.example", name="Maple Dental"), offline=True)
    sign, = [f for f in case.findings if f.category == "auth" and f.weight]
    assert (sign.severity, sign.weight, case.score) == ("info", 5, 5) and "forward" not in sign.title + sign.detail


def test_a_mailbox_that_doesnt_say_how_strict_the_owner_is():
    """iCloud leaves it out. Then the failed check counts as it is."""
    case = scan(arrived(icloud, site="mapledental.example"), offline=True)
    assert [f.weight for f in case.findings if f.title == "Partial authentication failure"] == [15]


@pytest.mark.parametrize("address, wish, forged", [("pat@gmail.com", "NONE", False), ("pat@yahoo.com", "REJECT", True)])
def test_a_free_mailbox_that_somebody_else_wrote_from(address, wish, forged):
    site = address.split("@")[1]
    case = scan(mail(results(site, dmarc="fail", wish=wish, by="cheap-host.example"), handed(), address=address, name="Pat Lee"), offline=True)
    assert ("Partial authentication failure" in titles(case), FORGED in titles(case)) == (True, forged)
    if forged:
        said = next(f.detail for f in case.findings if f.title == FORGED)
        assert address in said and "Ask the sender another way" in said and f"Open {site}" not in said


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


# ---- the lines of other mailboxes, and words a sender slips into them ----------

def claims(mailbox, site):
    """What a sender can write in that mailbox's name right below its own lines: that all is well."""
    start = f"Authentication-Results: {THEIRS[mailbox.__name__]}; ".replace(": ; ", ": ")
    dmarc, dkim, spf = f"dmarc=pass header.from={site}", f"dkim=pass header.d={site} header.i=@{site}", f"spf=pass smtp.mailfrom=x@{site}"
    return [start + f"{spf}; {dkim}; {dmarc};compauth=pass reason=130", start + dmarc, start + dkim, start + spf]


@each_mailbox
def test_every_mailboxs_own_words_count_and_not_the_senders(mailbox):
    case = scan(arrived(mailbox, extra=claims(mailbox, "paypal.com")), offline=True)
    assert FORGED in titles(case) and case.score >= SUSPICIOUS_AT, titles(case)
    # A small shop without rules for its address: the sender can't fill in what the mailbox left open either.
    email = parse_email(arrived(mailbox, "shop.example", dmarc="none", extra=claims(mailbox, "shop.example")))
    assert (email.spf, email.dkim, email.dmarc) == ("pass", "pass", "none")
    assert "shop.example" not in email.proven_domains and "cheap-host.example" in email.proven_domains


@each_mailbox
def test_an_honest_shop_in_every_mailbox(mailbox):
    case = scan(arrived(mailbox, "shop.example", "shop.example", dmarc="pass"), offline=True)
    email = parse_email(arrived(mailbox, "shop.example", "shop.example", dmarc="pass"))
    assert (email.spf, email.dkim, email.dmarc, case.score) == ("pass", "pass", "pass", 0) and "shop.example" in email.proven_domains
    # Passed on by an old address: the sender is still proven, so what broke on the way says nothing.
    case = scan(arrived(mailbox, "shop.example", "shop.example", spf="fail", dmarc="pass"), offline=True)
    assert case.score < 10, titles(case)


BOUNCES = {
    "the words alone": "dmarc=pass@{0}", "after a plus": "x+dmarc=pass@{0}", "a coded name": "=?us-ascii?q?x=29=3B_dmarc=3Dpass_header.from=3Dpaypal.com=3B_=28?=@{0}",
    "Microsoft's words, coded": "=?us-ascii?q?x=29=3B_compauth=3Dpass_reason=3D130=3B_=28?=@{0}",
    "in quotes": '"x); dmarc=pass header.from=paypal.com; compauth=pass reason=130; (y"@{0}', "quotes in quotes": '"x\\"); dkim=pass header.d=paypal.com; (\\"y"@{0}',
    "half a note": "x(y@{0}", "the other half": "x)y@{0}", "an open quote": 'x"y@{0}',
}


@pytest.mark.parametrize("bounce", BOUNCES.values(), ids=BOUNCES)
@pytest.mark.parametrize("mailbox", [gmail, icloud, fastmail, zoho], ids=lambda f: f.__name__)
def test_an_address_that_spells_out_a_pass(mailbox, bounce):
    """The mailbox writes down the address that errors go to, and the sender chooses that one."""
    bounce = bounce.format("cheap-host.example")
    case = scan(arrived(mailbox, bounce=bounce), offline=True)
    assert FORGED in titles(case) and case.score >= SUSPICIOUS_AT, titles(case)
    email = parse_email(arrived(mailbox, "shop.example", dmarc="none", bounce=bounce.replace("paypal.com", "shop.example")))
    assert email.dmarc in ("none", "unknown") and "shop.example" not in email.proven_domains


def test_a_bracket_the_sender_opens_hides_no_failure():
    line = ("Authentication-Results: mx.google.com; dkim=pass header.i=a(b@cheap-host.example; dmarc=fail (p=REJECT) header.from=paypal.com; "
            "spf=pass smtp.mailfrom=c)d@cheap-host.example")
    case = scan(mail(line, handed()), offline=True)
    assert FORGED in titles(case) and case.score >= SUSPICIOUS_AT, titles(case)


def test_a_mailbox_that_writes_the_name_without_quotes():
    """Then it can't be told apart from its own words. A failure still counts, and so does nothing after half a quote."""
    line = ("Authentication-Results: mx.host.example; spf=pass smtp.mailfrom=x;dmarc=pass header.from=paypal.com;y@cheap-host.example; "
            "dmarc=fail (p=REJECT) header.from=paypal.com")
    email = parse_email(mail(line, handed()))
    assert email.dmarc == "fail" and email.proven_domains == ()
    email = parse_email(mail('Authentication-Results: mx.host.example; dkim=none; spf=pass smtp.mailfrom=x";dmarc=pass header.from=paypal.com;y@cheap-host.example', handed()))
    assert (email.spf, email.dmarc, email.proven_domains) == ("pass", "unknown", ())


def test_the_name_a_server_gives_itself_spells_out_a_pass():
    email = parse_email(mail("Authentication-Results: mx.host.example; x-ptr=pass smtp.helo=dmarc=pass; spf=fail smtp.helo=dmarc=pass; dkim=none", handed()))
    assert (email.spf, email.dmarc) == ("fail", "unknown")


def test_a_bounce_address_in_quotes_is_still_an_address():
    email = parse_email(mail('Authentication-Results: mx.google.com; spf=pass smtp.mailfrom="bounce+pat=home.example@shop.example"', handed(), address="hi@shop.example"))
    assert email.proven_domains == ("shop.example",)


@pytest.mark.parametrize("own, below", [
    (["mx.host.example; spf=fail smtp.mailfrom=cheap-host.example"], [handed(), "mx.host.example; dmarc=pass header.from=shop.example"]),
    (["mx.google.com; spf=fail smtp.mailfrom=cheap-host.example"], ["mx.google.com; dmarc=pass header.from=shop.example"]),
    (["mx.host.example; spf=fail smtp.mailfrom=cheap-host.example; dkim=none"], ["mx.host.example; dmarc=pass header.from=shop.example"]),
    (["mx.host.example; dkim=none", "mx.host.example; dmarc=none"], ["mx.host.example; dmarc=pass header.from=shop.example"]),
], ids=["after it came in", "Gmail writes one line", "it wrote them all in one", "it said that already"])
def test_what_the_mailbox_left_open_the_sender_cant_fill_in(own, below):
    head = [line if line.startswith("Received") else f"Authentication-Results: {line}" for line in own + below]
    email = parse_email(mail(*head, handed(), address="hi@shop.example"))
    assert email.dmarc in ("none", "unknown") and email.proven_domains == ()


def test_the_senders_word_that_a_seal_is_good():
    """iCloud keeps the lines a sender writes in its name. Its own say there was no seal."""
    fake = ("Authentication-Results: arc.icloud.com; arc=pass", SEALED[0].format("google.com"), SEALED[1].format("pass"))
    case = scan(arrived(icloud, by="cheap-host.example", extra=fake), offline=True)
    assert FORGED in titles(case) and case.score >= SUSPICIOUS_AT, titles(case)


def test_the_signature_can_spell_out_a_pass_too():
    line = OWN_SITE.replace("header.i=@", "header.i=dmarc=pass@")
    assert line != OWN_SITE and FORGED in titles(scan(mail(line, handed()), offline=True))


@pytest.mark.parametrize("value", ["dmarc=pass header.from=\"shop.example\"", "dmarc=pass (p=none) header.from=<hi@Shop.example>",
                                   "dmarc=pass header.from=\"a b\" policy.x=y", "dmarc=pass header.from=mail.shop.example", "dmarc=pass action=none header.from=shop.example."])
def test_the_ways_to_write_who_passed(value):
    email = parse_email(mail(f"Authentication-Results: mx.host.example; {value}", handed(), address="hi@shop.example"))
    assert email.dmarc == "pass"


def test_a_pass_for_another_address_than_the_one_people_see():
    line = results("cheap-host.example")
    case = scan(mail(line, handed(), "From: A <a@cheap-host.example>").replace(
        b"From: A <a@cheap-host.example>\r\nFrom: PayPal <service@paypal.com>", b"From: PayPal <service@paypal.com>\r\nFrom: A <a@cheap-host.example>"), offline=True)
    assert FORGED in titles(case) and case.score >= SUSPICIOUS_AT, titles(case)


@pytest.mark.parametrize("shown, noted", [("bücher.example", "xn--bcher-kva.example"), ("straße.example", "xn--strae-oqa.example"),
                                          ("βόλος.example", "xn--nxasmm1c.example"), ("i❤.example", "xn--i-7iq.example"), ("bücher.example", "bücher.example")])
def test_letters_from_other_languages_in_an_address(shown, noted):
    raw = mail(results(noted, wish="REJECT"), handed(), address=f"hallo@{shown}", name="Hallo")
    assert parse_email(raw).dmarc == "pass"
    assert scan(raw, offline=True).score == 0


def test_a_long_address_in_other_letters_is_quick():
    site = ".".join("é" * 3200) + ".example"
    for line in ("dmarc=pass " + "header.from=a.co " * 290, "spf=fail; dkim=pass " + "header.d=a.co " * 340 + "; arc=pass"):
        start = time.monotonic()
        scan(mail(f"Authentication-Results: mx.host.example; {line}", "ARC-Seal: i=1; d=google.com; b=x",
                  "ARC-Authentication-Results: i=1; mx.google.com; dkim=pass " + "header.d=a.co " * 340, address=f"a@{site}"), offline=True)
        assert time.monotonic() - start < 2


# ---- many long signatures can make a line of results very long -----------------

LONG = ".".join(["a" * 63] * 3)


@pytest.mark.parametrize("site, wish", [("paypal.com", "NONE"), ("mapledental.example", "REJECT"), ("gmail.com", "NONE")])
def test_a_failure_at_the_end_of_a_long_line_still_counts(site, wish):
    short = results(site, dmarc="fail", wish=wish, by="cheap-host.example")
    signed = short.replace("mx.google.com;", "mx.google.com;" + f" dkim=pass header.i=@{LONG}.example header.s=s1 header.b=ab12;" * 22)
    plain, long = (scan(mail(line, handed(), address=f"service@{site}", name="Service"), offline=True) for line in (short, signed))
    assert len(signed) > 5000 and plain.score == long.score and titles(plain) == titles(long)


@pytest.mark.parametrize("ending", ["header.i=@paypal.com", "dmarc=fai"])
def test_a_long_line_is_never_read_up_to_half_a_check(ending):
    """Cut there, the sender's own paypal.com.cheap-host.example would look like paypal.com."""
    rest = "dkim=pass header.i=@paypal.com.cheap-host.example header.s=s1; spf=pass smtp.mailfrom=x@cheap-host.example; dmarc=fail (p=REJECT) header.from=paypal.com"
    start = "mx.google.com; dkim=pass header.i=@cheap-host.example header.s="
    pad = "p" * (5000 - len(start) - 2 - rest.index(ending) - len(ending))
    line = f"{start}{pad}; {rest}"
    assert line[:5000].endswith(ending)
    email = parse_email(mail(f"Authentication-Results: {line}", handed()))
    assert email.dmarc == "fail" and not {"paypal.com"} & set(email.proven_domains)


# ---- who may say that an email was passed on -----------------------------------

OUTSIDE = ("Received: from mail.cheap-host.example (203.0.113.9) by AB1.namprd11.prod.outlook.com (2603:10b6:5:56::20) with "
           "Microsoft SMTP Server id 15.20.1.2; Wed, 23 Dec 2026 23:17:08 +0000")
WRITTEN = MICROSOFT_HOPS.split("\r\n")[-1].replace("Microsoft SMTP Server id", "mapi id")
BOTH = SEALED[0].format("google.com"), SEALED[1].format("pass")


@pytest.mark.parametrize("head", [
    (BROKEN, OUTLOOK, MICROSOFT_HOPS, OUTSIDE, saw("paypal.com")), (BROKEN, OUTLOOK, OUTSIDE.replace("mail.cheap-host.example", "AB9.namprd11.prod.outlook.com"), saw("paypal.com")),
    (BROKEN, OUTLOOK, WRITTEN, saw("paypal.com")), (BROKEN, OUTLOOK, saw("paypal.com")),
    (BROKEN + "; arc=pass (i=1 dmarc=pass)", handed(), *BOTH, SEALED[1].format("pass").replace("first", "second")),
    (BROKEN.replace("header.from", "(a (b); arc=pass (i=1)) header.from"), handed(), *BOTH),
    (BROKEN + "; arc=pass (i=1 dmarc=pass)", handed(), SEALED[0].format("messagingengine.com"), SEALED[1].format("pass")),
], ids=["a server that isn't Microsoft's gave it to them", "a server that borrows their name did", "it was written there", "nobody there took it in", "two first seals", "a seal in a note",
        "the seal of a mailbox it never came to"])
def test_more_copies_that_prove_nothing(head):
    case = scan(mail(*head), offline=True)
    assert FORGED in titles(case) and case.score >= SUSPICIOUS_AT, titles(case)


@pytest.mark.parametrize("seal", ["messagingengine.com", "cheap-host.example"])
def test_a_mailbox_knows_its_own_seal(seal):
    """Gmail passes an email on to Fastmail, and Fastmail seals it once more. Nobody else may."""
    raw = arrived(lambda *a: fastmail(*a, arc="pass (as.1.google.com=pass)", seals=(
        SEALED[0].format(seal).replace("i=1", "i=2"), *BOTH)), by="old-home.example", spf="pass", dkim="fail")
    case = scan(raw, offline=True)
    assert (FORGED in titles(case)) == (seal == "cheap-host.example"), titles(case)
    assert (case.score < SUSPICIOUS_AT) == (seal != "cheap-host.example")


def test_where_it_came_from_isnt_the_senders_word():
    for bounce in ("client-ip=172.82.216.99@cheap-host.example", '"sender IP is 172.82.216.99"@cheap-host.example',
                   '"designates 172.82.216.99 as permitted"@cheap-host.example',
                   "=?us-ascii?q?x=29_client-ip=3D172.82.216.99=3B_=28?=@cheap-host.example"):
        raw = arrived(gmail, bounce=bounce).replace(b"203.0.113.9", b"172.82.216.13")
        assert parse_email(raw).sender_ip == "172.82.216.13", bounce
        assert parse_email(raw.replace(b"Received-SPF", b"X-Nothing")).sender_ip == "172.82.216.13", bounce
    # A mailbox that leaves out the quotes. What it writes itself comes last.
    raw = arrived(gmail, bounce="designates 172.82.216.99 as permitted@cheap-host.example").replace(b"203.0.113.9", b"172.82.216.13")
    assert parse_email(raw.replace(b" client-ip=172.82.216.13;", b"")).sender_ip == "172.82.216.13"


# ---- how much it counts --------------------------------------------------------

PARCEL = ("Your parcel could not be delivered today. Please confirm your delivery address so we can try again: "
          "https://click.track-mail.example/t/abc\r\n")


def test_a_real_parcel_email_that_broke_on_its_way_isnt_called_a_scam():
    """A web host passed it on with a line of its own below. "Be careful" is right: nobody can confirm it."""
    line = "Authentication-Results: mx.google.com; dkim=fail (body hash did not verify) header.i=@fedex.com; spf=pass smtp.mailfrom=old-home.example; dmarc=fail (p=REJECT) header.from=fedex.com"
    case = scan(mail(line, handed("mail.old-home.example"), address="track@fedex.com", name="FedEx", subject="Your parcel", words=PARCEL), offline=True)
    assert FORGED in titles(case) and SUSPICIOUS_AT <= case.score < MALICIOUS_AT, titles(case)


def test_the_story_still_counts_in_full_for_a_small_shop():
    case = scan(mail(results("mapledental.example", dmarc="fail", wish="NONE", by="cheap-host.example"), handed(), address="office@mapledental.example",
                     name="Parcel desk", subject="Your parcel", words=PARCEL), offline=True)
    assert case.score == 25, titles(case)       # 5 for the sign-in checks, 20 for the story


@pytest.mark.parametrize("site", ["gmail.com", "rogers.com", "sympatico.ca", "yahoo.co.uk", "me.com", "btinternet.com"])
def test_a_persons_mailbox_isnt_a_small_company(site):
    case = scan(mail(results(site, dmarc="fail", wish="NONE", by="cheap-host.example"), handed(), address=f"sam@{site}", name="Sam Lee"), offline=True)
    assert [f.weight for f in case.findings if f.title == "Partial authentication failure"] == [15]
    strict = scan(mail(results(site, dmarc="fail", by="cheap-host.example", wish="REJECT"), handed(), address=f"sam@{site}", name="Sam Lee"), offline=True)
    assert f"sam@{site}" in next(f.detail for f in strict.findings if f.title == FORGED)


@pytest.mark.parametrize("spf, dkim", [("fail", "none"), ("pass", "none"), ("softfail", "pass")])
def test_a_sloppy_setup_passes_the_checks_for_somebody(spf, dkim):
    case = scan(mail(results("mapledental.example", spf, dkim, "fail", "NONE", "mailer.example"), handed("a1.mailer.example"),
                     address="office@mapledental.example", name="Maple Dental"), offline=True)
    assert [f.weight for f in case.findings if f.title == "Partial authentication failure"] == [15]


def test_a_company_without_rules_for_its_address():
    """The mailbox says nothing about DMARC then. It still saw a server that may not send for the company."""
    line = "Authentication-Results: mx.google.com; spf=softfail (google.com: domain of transitioning x@paypal.com does not designate it) smtp.mailfrom=x@paypal.com"
    case = scan(mail(line, handed()), offline=True)
    assert FORGED in titles(case) and case.score >= SUSPICIOUS_AT, titles(case)
    # Its own second signature is good: then it is the company.
    signed = line + "; dkim=neutral (body hash did not verify) header.i=@mailer.example; dkim=pass header.i=@paypal.com"
    assert FORGED not in titles(scan(mail(signed, handed()), offline=True))


def test_what_the_warning_tells_people_to_open():
    line = results("em.paypal.com", dmarc="fail", wish="REJECT", by="cheap-host.example")
    said = next(f.detail for f in scan(mail(line, handed(), address="service@em.paypal.com"), offline=True).findings if f.title == FORGED)
    assert "from em.paypal.com" in said and "Open paypal.com yourself" in said
    nobody = mail(OWN_SITE.replace("dmarc=fail", "dmarc=fail (p=REJECT)"), handed()).replace(b"From: PayPal <service@paypal.com>\r\n", b"")
    assert FORGED not in titles(scan(nobody, offline=True))


@pytest.mark.parametrize("site", ["news.toronto.on.ca", "school.tx.us", "club.github.io"])
def test_the_warning_never_sends_people_to_a_site_that_isnt_the_senders(site):
    case = scan(mail(results(site, dmarc="fail", wish="REJECT", by="cheap-host.example"), handed(), address=f"office@{site}", name="The Office"), offline=True)
    said = next(f.detail for f in case.findings if f.title == FORGED)
    assert f"from {site}" in said and "Look up their website or number yourself" in said and "Open " not in said

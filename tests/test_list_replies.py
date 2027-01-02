"""Replies to a mailing list, and scams that only pretend to be one. Every message is invented."""

import pytest

from threadline.auth import auth_findings, group_mail
from threadline.parser import parse_email
from threadline.scanner import SUSPICIOUS_AT, scan

MISMATCH = "Reply-To mismatch"

PATCH = "Hi all,\n\nI pushed a patch for the flaky consumer test. Reviews welcome.\n\nThanks,\nJo\n"
STEAL = ("Dear user,\n\nYour mailbox password expires today. Verify your account now or it will be closed "
         "within 24 hours:\nhttps://mail-verify-account.example/login\n\nIT Helpdesk\n")
PAY = ("Are you at your desk? I need you to send a wire transfer of $18,400 to a new supplier today. "
       "It is urgent and confidential, reply to me only with the confirmation.\n\nSent from my phone\n")


def mail(headers: dict, body: str = PATCH) -> bytes:
    head = {"Date": "Tue, 10 Dec 2026 10:00:00 +0000", "Message-ID": "<a1@home.example>",
            "Subject": "[DISCUSS] flaky consumer test", **headers}
    lines = "".join(f"{name}: {value}\r\n" for name, value in head.items() if value is not None)
    return (lines + "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + body).encode()


def mismatch(raw: bytes) -> bool:
    return MISMATCH in [f.title for f in auth_findings(parse_email(raw))]


# A list that sets replies to go to the list, as many project lists do.
PROJECT = {"From": "Jo Park <jo.park@gmail.com>", "To": "dev@parser.lists.example", "Reply-To": "dev@parser.lists.example",
           "List-Id": "<dev.parser.lists.example>", "List-Post": "<mailto:dev@parser.lists.example>",
           "Precedence": "list", "Return-Path": "<dev-return-12@parser.lists.example>"}

LISTS = {
    # The list's own server checked the person who wrote: it keeps what it passes on.
    "checked by the list's server": {**PROJECT, "Authentication-Results": "mx2.lists.example (amavisd); dkim=pass header.d=gmail.com"},
    "checked by the list's server, name only": {**PROJECT, "List-Post": None,
                                                "Authentication-Results": "lists.example; dkim=pass header.d=gmail.com"},
    "the list in Cc": {**PROJECT, "To": "sam@home.example", "Cc": "dev@parser.lists.example",
                       "Authentication-Results": "mx2.lists.example; dkim=pass header.d=gmail.com"},
    "checked by the mailbox, the list proven": {**PROJECT, "Authentication-Results":
                                                "mx.home.example; dkim=pass header.d=gmail.com; spf=pass smtp.mailfrom=parser.lists.example"},
    "no checks shown": PROJECT,
    "a list that names its bounce address": {
        "From": "Bo Lind <bo@tools.example>", "To": "bug-tools@lists.tools-project.example",
        "Reply-To": "bug-tools@lists.tools-project.example", "List-Id": "Tools bugs <bug-tools.lists.tools-project.example>",
        "List-Post": "<mailto:bug-tools@lists.tools-project.example>",
        "Return-Path": "<bug-tools-bounces+sam=home.example@lists.tools-project.example>",
        "Authentication-Results": "lists.tools-project.example; dkim=pass header.d=tools.example"},
}


@pytest.mark.parametrize("name", LISTS)
def test_replies_to_the_list_are_not_a_mismatch(name):
    raw = mail(LISTS[name])
    assert group_mail(parse_email(raw)), name
    assert not mismatch(raw), name
    assert scan(raw, offline=True).score < SUSPICIOUS_AT, name


# Scams that write a list's headers of their own.
PRETEND = {
    # A made-up list of the victim's company, and replies to a free mailbox.
    "a company list, replies to gmail": ({
        "From": "IT Helpdesk <helpdesk@uni-mail.example>", "To": "staff@uni.example", "Reply-To": "helpdesk.uni@gmail.com",
        "List-Id": "<staff.uni.example>", "List-Post": "<mailto:staff@uni.example>", "Precedence": "bulk",
        "Authentication-Results": "mx.uni.example; spf=pass smtp.mailfrom=uni-mail.example; dkim=none; dmarc=none"}, STEAL),
    "a company list, replies to gmail, no checks": ({
        "From": "IT Helpdesk <helpdesk@uni-mail.example>", "To": "staff@uni.example", "Reply-To": "helpdesk.uni@gmail.com",
        "List-Id": "<staff.uni.example>", "List-Post": "<mailto:staff@uni.example>"}, STEAL),
    # A "list" that lives at a free mailbox, named everywhere a list is named.
    "a list at a free mailbox": ({
        "From": "Microsoft 365 <no-reply@m365-notice.example>", "To": "you@outlook.com", "Cc": "helpdesk.desk@outlook.com",
        "Reply-To": "helpdesk.desk@outlook.com", "List-Id": "<helpdesk.desk.outlook.com>",
        "List-Post": "<mailto:helpdesk.desk@outlook.com>", "Precedence": "list"}, STEAL),
    "a list at a free mailbox, the free mailbox checked it": ({
        "From": "Microsoft 365 <no-reply@m365-notice.example>", "To": "you@outlook.com", "Cc": "helpdesk.desk@outlook.com",
        "Reply-To": "helpdesk.desk@outlook.com", "List-Id": "<helpdesk.desk.outlook.com>",
        "List-Post": "<mailto:helpdesk.desk@outlook.com>",
        "Authentication-Results": "mail.protection.outlook.com; spf=pass smtp.mailfrom=m365-notice.example; dkim=none; dmarc=none"}, STEAL),
    # A "list" at the victim's own mailbox provider, which checked it.
    "a list at the victim's mailbox provider": ({
        "From": "Support <support@parcel-desk.example>", "To": "sam@webmail.example", "Cc": "desk.help@webmail.example",
        "Reply-To": "desk.help@webmail.example", "List-Id": "<desk.help.webmail.example>",
        "List-Post": "<mailto:desk.help@webmail.example>", "Return-Path": "<desk.help@webmail.example>",
        "Authentication-Results": "mx.webmail.example; spf=none smtp.mailfrom=webmail.example; dkim=none"}, STEAL),
    "a list at the victim's mailbox provider, victim not shown": ({
        "From": "Support <support@parcel-desk.example>", "To": "desk.help@webmail.example", "Delivered-To": "sam@webmail.example",
        "Reply-To": "desk.help@webmail.example", "List-Post": "<mailto:desk.help@webmail.example>",
        "Return-Path": "<desk.help@webmail.example>",
        "Authentication-Results": "mx.webmail.example; spf=none smtp.mailfrom=webmail.example; dkim=none"}, STEAL),
    "a list whose bounces go elsewhere": ({
        **PROJECT, "From": "Accounts <billing@invoice-desk.example>", "Return-Path": "<b@invoice-desk.example>",
        "Authentication-Results": "mx2.lists.example; spf=pass smtp.mailfrom=invoice-desk.example"}, STEAL),
    "a list whose bounce address failed its check": ({
        **PROJECT, "From": "Accounts <billing@invoice-desk.example>",
        "Authentication-Results": "mx2.lists.example; spf=fail smtp.mailfrom=parser.lists.example"}, STEAL),
    # The list named is another site than the server that checked it.
    "a list its server never saw": ({
        **PROJECT, "From": "Accounts <billing@invoice-desk.example>", "Reply-To": "dev@parser.lists.example",
        "Authentication-Results": "mx.other-host.example; spf=pass smtp.mailfrom=invoice-desk.example"}, STEAL),
    # The boss asks for money, with a list header to look routine.
    "an urgent payment, replies to outlook": ({
        "From": "Dana Reyes <ceo@corp.example>", "To": "all@corp.example", "Reply-To": "dana.reyes.ceo@outlook.com",
        "List-Id": "<all.corp.example>", "List-Post": "<mailto:all@corp.example>", "Subject": "Quick favour"}, PAY),
    # Only a List-Id, and the list is nowhere among who it was sent to.
    "a bare List-Id": ({
        "From": "Payroll <payroll@hr-portal.example>", "To": "sam@home.example", "Reply-To": "payroll.team@gmail.com",
        "List-Id": "<payroll.hr-portal.example>"}, STEAL),
}


LIST_HEADERS = ("List-Id", "List-Post", "Precedence", "Cc")


@pytest.mark.parametrize("name", PRETEND)
def test_a_pretend_list_still_gets_the_mismatch(name):
    headers, body = PRETEND[name]
    raw = mail(headers, body)
    assert mismatch(raw), name
    # Writing a list's headers never lowers the score of a scam.
    plain = mail({key: value for key, value in headers.items() if key not in LIST_HEADERS}, body)
    assert scan(raw, offline=True).score >= scan(plain, offline=True).score, name
    if body is STEAL:
        assert scan(raw, offline=True).score >= SUSPICIOUS_AT, name


def test_a_list_at_a_free_mailbox_is_no_list():
    headers, body = PRETEND["a list at a free mailbox"]
    assert not group_mail(parse_email(mail(headers, body)))

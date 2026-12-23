"""Newsletters that only look odd because another company sends them, and the scams next to them.
Every message is invented."""

import pytest
from test_email_scams import mail

from threadline.auth import through_mailing_service, vouched_sender
from threadline.parser import parse_email
from threadline.scanner import SUSPICIOUS_AT, scan

BUTTON = {"List-Unsubscribe": "<mailto:off@mailer.example>, <https://mailer.example/u/1>", "List-Unsubscribe-Post": "List-Unsubscribe=One-Click"}


def checks(text):
    return {"Authentication-Results": "mx.home.example; " + text}


# The company that runs the shop sends its mail and takes its replies. The shop's own records were never set up.
RUN_FOR = {**BUTTON, "Reply-To": "help@fanatics.com", "Return-Path": "<b-1@fanaticsretailgroup.com>",
           **checks("spf=pass smtp.mailfrom=fanaticsretailgroup.com; dkim=none; dmarc=fail (p=NONE) header.from=fernlamps.example")}
# A club's newsletter through a mailing service, with replies to the club.
CLUB = {**BUTTON, "Reply-To": "news@rowingclub.example", "Return-Path": "<b-1@mail7.mcsv.net>",
        **checks("spf=pass smtp.mailfrom=mail7.mcsv.net; dkim=pass header.d=mcsv.net; dmarc=fail (p=NONE) header.from=rowingclub.example")}
SHOP = ("Fern Lamps <news@fernlamps.example>", "NEW LAMPS ARE HERE",
        "FERN LAMPS WINTER SALE. Three new lamps and free delivery this week. https://mailer.example/c/1 https://photos.example/a")
NEWS = ("Rowing Club <news@rowingclub.example>", "Club news",
        "RIVER OPEN AGAIN SATURDAY MORNING. Bring a warm coat. http://go.mailer.example/c/1")
QUIET = {
    "shop run by another company": (*SHOP, RUN_FOR),
    "club through a mailing service": (*NEWS, CLUB),
    "club that names nobody": ("The Committee <news@rowingclub.example>", "News",
                               "Boats are back in the water. Unsubscribe any time. http://go.tracker.example/c/1", CLUB),
    "proven shop with replies elsewhere": (*SHOP[:2], SHOP[2].replace("https://photos", "http://photos"), {**BUTTON, "Reply-To": "help@deskhelp.example"}),
    "sign-in check broken on the way": ("Fern Lamps <news@fernlamps.example>", "Your order", "YOUR FERN LAMPS ORDER SHIPPED. http://fernlamps.example/o", checks(
        "spf=pass smtp.mailfrom=fernlamps.example; dkim=fail header.d=fernlamps.example; dmarc=pass header.from=fernlamps.example")),
    "bounces to a part of the same site": ("Fern Lamps <news@fernlamps.example>", "News", "FERN LAMPS HAS NEW LAMPS!!! http://fernlamps.example/o", {
        "Return-Path": "<b@bounce.fernlamps.example>", **checks("spf=none; dkim=none; dmarc=none")}),
    "investor letter": ("Ada Cole <ada@coleletter.example>", "The Cole Letter",
                        "Dear friend, this is the Cole Letter. My name is Ada Cole. The fund manager will invest the money, over $4,500,000, and give the profit "
                        "to charity, donating it to people with cancer. For more details reply to me."),
    "charity letter": ("Hillside Hospice <hello@hillsidehospice.example>", "Our year",
                       "Dear friend, donors gave Hillside Hospice a total sum of $4,500,000 for people with cancer. A bequest is a gift you leave to a charity. "
                       "For more information contact us at hello@hillsidehospice.example."),
}
QUIET["charity with a guide"] = (
    "Hillside Hospice <hello@hillsidehospice.example>", "Annual report and estate-planning guide",
    "Hillside Hospice was the beneficiary of a $4,500,000 estate last spring. My name is Jo Park, and I oversee donor relations. Your passport is never "
    "required for our free estate-planning guide. For more information contact us.",
    checks("spf=pass smtp.mailfrom=hillsidehospice.example; dkim=pass header.d=hillsidehospice.example; dmarc=pass header.from=hillsidehospice.example"))
QUIET["charity letter through a mailing service"] = (*QUIET["charity letter"], {
    **CLUB, "Reply-To": "hello@hillsidehospice.example",
    **checks("spf=pass smtp.mailfrom=mail7.mcsv.net; dkim=pass header.d=mcsv.net; dmarc=fail (p=NONE) header.from=hillsidehospice.example")})


def weighed(case):
    return [(f.title, f.weight) for f in case.findings if f.weight]


@pytest.mark.parametrize("html", [False, True], ids=["text", "html"])
@pytest.mark.parametrize("name", QUIET)
def test_newsletter_stays_quiet(name, html):
    case = scan(mail(*QUIET[name], html=html), offline=True)
    assert case.score < SUSPICIOUS_AT, weighed(case)


PARCEL = "Your parcel is on hold. Pay the customs fee of $2.99 to release it: https://pay.parcelfee.example/a"
FORTUNE = QUIET["investor letter"]
LOUD = {
    # The same mailing, with a scam in it.
    "scam in a newsletter's clothes": ("Fern Lamps <news@fernlamps.example>", "Parcel on hold", PARCEL, RUN_FOR),
    "scam through a mailing service": ("Rowing Club <news@rowingclub.example>", "Parcel on hold", PARCEL, CLUB),
    # The same odd signs without the button, or with nobody proven.
    "no unsubscribe button": (*SHOP, {k: v for k, v in RUN_FOR.items() if not k.startswith("List-")}),
    "no company behind it": (*SHOP, {**RUN_FOR, **checks("spf=fail smtp.mailfrom=fanaticsretailgroup.com; dkim=none; dmarc=fail header.from=fernlamps.example")}),
    "a company nobody knows": (*SHOP, {**RUN_FOR, "Reply-To": "help@mailer.example", "Return-Path": "<b-1@mailer.example>",
                                       **checks("spf=pass smtp.mailfrom=mailer.example; dkim=none; dmarc=fail (p=NONE) header.from=fernlamps.example")}),
    "unsubscribe by email only": (*SHOP, {**RUN_FOR, "List-Unsubscribe": "<mailto:off@mailer.example>"}),
    "a button that isn't one": (*SHOP, {**RUN_FOR, "List-Unsubscribe-Post": "yes"}),
    "almost a button": (*SHOP, {**RUN_FOR, "List-Unsubscribe-Post": "List-Unsubscribe=One-Click-Preview"}),
    "a button to nowhere": (*SHOP, {**RUN_FOR, "List-Unsubscribe": "<https://>"}),
    # Addresses that are somebody's to protect.
    "free mailbox": ("Fern Lamps <fernlamps@gmail.com>", *SHOP[1:], RUN_FOR),
    "well-known company": ("News <news@paypal.com>", *SHOP[1:], RUN_FOR),
    "your own company": ("Office <office@home.example>", *SHOP[1:], RUN_FOR),
    "sender who asks for strict checks": (*SHOP, {**RUN_FOR, **checks("spf=pass smtp.mailfrom=fanaticsretailgroup.com; dkim=none; dmarc=fail (p=REJECT) header.from=fernlamps.example")}),
    # A proven address proves only itself.
    "parcel scam with free replies": ("Parcel Desk <a@oakbakery.example>", "Parcel on hold", PARCEL, {**BUTTON, "Reply-To": "desk77@gmail.com"}),
    "advert that names nobody": ("Garden Sheds <deals@oakbakery.example>", "Half price sheds", "New sheds for less. Unsubscribe here. https://go.bright.example/a",
                                 checks("spf=pass smtp.mailfrom=bounce.mailer.example; dmarc=none")),
    "fortune from an address it never names": ("Ada Cole <ada@oakbakery.example>", *FORTUNE[1:]),
    # Its own name and address prove who writes, not that the money exists.
    "fortune for you, signed": ("Cole Trust <ada@coletrust.example>", "Your payment", "Dear friend, my name is Ada Cole of Cole Trust. You are the beneficiary of "
                                "$4,500,000 from a late client. We will release the funds to you. For more details reply to me with your full names."),
    # A list anybody can write on an email.
    "borrowed list": ("Fern Lamps <news@fernlamps.example>", "Notice", "Please answer today.", {
        "List-Id": "<garden.lists.example>", "To": "garden@lists.example", "Reply-To": "garden@lists.example", "Return-Path": "<b@mailer.example>",
        **checks("spf=pass smtp.mailfrom=mailer.example; dkim=none; dmarc=none")}),
    "list that sends replies elsewhere": ("Fern Lamps <news@fernlamps.example>", "Notice", "PLEASE ANSWER THIS TODAY OR TOMORROW.", {
        "List-Id": "<garden.lists.example>", "To": "garden@lists.example", "Reply-To": "desk77@gmail.com", "Return-Path": "<b@elsewhere.example>",
        **checks("spf=pass smtp.mailfrom=lists.example; dkim=none; dmarc=none")}),
    "fortune with replies elsewhere": (*FORTUNE, {"Reply-To": "ada.cole77@gmail.com"}),
    "fortune from an address nobody proves": (*FORTUNE, checks("spf=none; dkim=none; dmarc=none")),
}


@pytest.mark.parametrize("name", LOUD)
def test_scam_next_to_it_is_still_caught(name):
    case = scan(mail(*LOUD[name], html=True), offline=True)
    assert case.score >= SUSPICIOUS_AT, weighed(case)


def test_failed_dmarc_is_never_a_proven_sender():
    text = "spf=pass smtp.mailfrom=fernlamps.example; dmarc={} header.from=fernlamps.example"
    assert vouched_sender(parse_email(mail(*SHOP, checks(text.format("none")))))
    assert not vouched_sender(parse_email(mail(*SHOP, checks(text.format("fail")))))


def test_a_pass_the_sender_wrote_does_not_count():
    # Mailboxes put theirs on top. This one checked nothing but SPF, and that failed.
    raw = b"Authentication-Results: mx.home.example; spf=fail smtp.mailfrom=fernlamps.example\n" + mail(*SHOP, BUTTON)
    assert not vouched_sender(parse_email(raw))
    assert "One sign-in check failed, but the sender is proven" not in {f.title for f in scan(raw, offline=True).findings}


def test_an_older_check_the_sender_wrote_explains_nothing():
    # The mailbox saw the shop fail. The line under it claims a well-known mailing company passed.
    raw = b"Authentication-Results: mx.home.example; spf=fail smtp.mailfrom=fernlamps.example; dkim=none; dmarc=none\n" + mail(*NEWS, CLUB)
    assert not through_mailing_service(parse_email(raw))


def test_mailing_service_needs_both_unsubscribe_headers():
    assert through_mailing_service(parse_email(mail(*SHOP, RUN_FOR)))
    for name in BUTTON:
        assert not through_mailing_service(parse_email(mail(*SHOP, {k: v for k, v in RUN_FOR.items() if k != name})))

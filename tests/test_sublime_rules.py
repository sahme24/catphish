"""threadline/sublime_rules.py: checks ported from Sublime Security's open rules.

Every rule gets an invented scam it catches and an invented ordinary message it
leaves alone. All the mail here is made up for these tests.
"""
from email.message import EmailMessage

import pytest

from threadline import outcome
from threadline.parser import parse_email
from threadline.scanner import SUSPICIOUS_AT, scan
from threadline.sublime_rules import MOST, RULES, STRONG, SOURCE_COMMIT, _Mail, sublime_findings

from growth import growth


def mail(text="Hello, see you soon.", subject="Hello", frm="Pat Lee <pat@lakeview-dental.example>",
         html=None, reply_to=None, headers=(), files=()):
    msg = EmailMessage()
    msg["From"] = frm
    msg["To"] = "you@home.example"
    msg["Subject"] = subject
    if reply_to:
        msg["Reply-To"] = reply_to
    for name, value in headers:
        msg[name] = value
    msg.set_content(text)
    if html is not None:
        msg.add_alternative(html, subtype="html")
    for name in files:
        msg.add_attachment(b"BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n", maintype="text", subtype="calendar",
                           filename=name)
    return msg.as_bytes()


def page(body):
    return f"<html><body>{body}</body></html>"


LONG = " ".join(["This paragraph is filler text that nobody is meant to read on screen."] * 4)

# rule id -> (an invented scam it catches, an invented ordinary message it leaves alone)
CASES = {
    # Links
    "98e31dcf-f42c-5968-a6c7-0f664bb1217c": (
        mail("Your transcript is ready: https://news.campus-mail.example/redirect/redirect/aHR0cA"),
        mail("Tracking: https://parcel.example/redirect/track?id=55")),
    "c5f4af12-9328-5d83-9a6d-c2ea569ab709": (
        mail("Access paused: https://mailbox-help.example/a~V~Nq~V~Rf~V~hj/login"),
        mail("Menu: https://cafe-lune.example/menu~2024/lunch")),
    "dc5e3700-1f29-5fed-8378-38631e0ceea1": (
        mail("Review the file: https://files-share.example/doc/view.html#-k9x2b01101"),
        mail("Read more: https://library.example/guide.html#chapter-2")),
    "51f51aa0-4e62-5140-8baa-014cd95f7a46": (
        mail("Open: https://docs-view.example/v.html#.html/?" + "a1." * 13),
        mail("Version: https://downloads.example/notes.html#1.2.3")),
    "4e659d28-53fa-51ca-888d-a7cab1e4bcad": (
        mail("Invoice", html=page('<a href="https:/\\pay-portal.example/inv">View invoice</a>')),
        mail("Invoice", html=page('<a href="https://billing.lakeview-dental.example/inv">View invoice</a>'))),
    "f3424a81-3843-5a3e-8fc8-126cf7037cfa": (
        mail("Sign in", html=page('<a href="hTTPs://account-check.example/in">Sign in</a>')),
        mail("Sign in", html=page('<a href="https://account.lakeview-dental.example/in">Sign in</a>'))),
    "caacf30c-fd89-5869-a945-c660ff9bda40": (
        mail("Open: http://[::ffff:192.0.2.44]/login"),
        mail("Router guide: http://[2001:db8::1]/setup")),
    "7d639d89-02ee-5729-8d6d-67a963fa5861": (
        mail("Open: http://3221226028/login"),
        mail("Printer page: http://192.0.2.10/status")),
    "a1ccdfa2-4945-545f-a90c-08f9ac1bf458": (
        mail("Your mailbox is full, open https://telegra.ph/mailbox-upgrade-11-02"),
        mail("Our hiking notes are at https://trailclub.example/notes")),
    "aa1a842d-ddd9-5e0e-8f17-bbcab4818195": (
        mail("Statement: https://secure-docs.example/files/statement.pdf.html"),
        mail("Statement: https://lakeview-dental.example/files/statement.pdf")),
    "e366f316-6e63-593f-aaeb-330ec90fb845": (
        mail("Click: https://ship-notice.example/7Kq3x-ab9c10110"),
        mail("Click: https://ship.example/7/orders")),
    "92f9d241-ebd2-53b8-9c67-6f9ec3e263b8": (
        mail("View: https://hop.example/r?u=https://one-site.example/x/https://two-site.example/y/"
             "https://three-site.example/z"),
        mail("View: https://hop.example/r?u=https://shop.example/cart")),
    "12069f5b-a774-53ba-8473-633291f71e84": (
        mail("Sign in: https://bank-help.example∕secure∕login"),
        mail("Sign in: https://bank.example/secure/login")),
    # The email's HTML
    "0f86851f-3ec4-50b6-ba1a-cba096642d0e": (
        mail("", html=page("<script>document.write(atob('PGgxPkhpPC9oMT4='))</script>")),
        mail("", html=page("<p>The code is atob in our docs, and we document.write about it.</p>"))),
    "82ae8c19-3c3d-5350-b038-980c92a9fba9": (
        mail("Loading", html=page("<script>var a='moc.elpmaxe-live//:sptth';"
                                  "window.location.href=a.split('').reverse().join('')</script>")),
        mail("Loading", html=page("<script>window.location.href='https://shop.example/home'</script>"))),
    "9c7f6db1-2e4e-50db-ab74-eaa29822189e": (
        mail("Payroll", html=page('Go to https:/<span style="display:none">X7Q2LM</span>/payroll-hr.example')),
        mail("Payroll", html=page('Go to <span>https://payroll.lakeview-dental.example</span>'))),
    "10375948-f8dd-542c-bd58-e258ef82076d": (
        mail("Open", html=page('<a href="https://split-trick.example">h</a>'
                               '<a href="https://split-trick.example">ttps://split-trick.example</a>')),
        mail("Open", html=page('<a href="https://shop.example">Shop</a> <a href="https://shop.example/help">Help</a>'))),
    "160cc681-dfb3-5820-aa03-37f0289bd0e2": (
        mail("Hi", html='<html><head><base href="https://evil-base.example\u200e/></head><body>Hi</body></html>'),
        mail("Hi", html='<html><head><base href="https://shop.example/"/></head><body>Hi</body></html>')),
    "f93940d2-0713-5a4c-8864-3d3441b5fd5a": (
        mail("Hi", html=page('<bdo dir="rtl">tnuocca</bdo> <bdo dir="rtl">yfirev</bdo> <bdo dir="rtl">won</bdo>')),
        mail("Hi", html=page('<p dir="rtl">مرحبا بكم</p>'))),
    "a9bd4f3f-3c8e-5807-9779-337498fc05e5": (
        mail("Hi", html=page('<div style="width:calc(100% - 100%)">hidden words</div>')),
        mail("Hi", html=page('<div style="width:calc(100% - 20px)">sidebar</div>'))),
    "ca09550e-7f33-535c-a178-3455faa5143b": (
        mail("Hi", html=page(f'<div style="clip-path: inset(100%)">{LONG}</div>')),
        mail("Hi", html=page(f'<div style="clip-path: inset(10%)">{LONG}</div>'))),
    # Words
    "39779945-7b08-5240-a9c6-bb55fb57c064": (
        mail(subject="Ac\ufe01count lo\ufe02cked"),
        mail(subject="Happy birthday \u2764\ufe0f")),
    "45a895a6-b1ba-53d1-9116-7c3cf21c4e99": (
        mail("Please pay" + "".join(chr(0xE0041 + i) for i in range(12)) + "now"),
        mail("Go team \U0001F3F4\U000E0067\U000E0062\U000E0073\U000E0063\U000E0074\U000E007F")),
    "179ee1ff-b9d3-572f-b7d9-466e58e81c75": (
        mail("This sender has been verified frоm safe senders list. Open the invoice below."),
        mail("Our office will be closed on Monday. See you Tuesday.")),
    "55912c58-3e02-5b38-8fee-fcbf8621bdc1": (
        mail("Lee has shared a statement with you. Important viewing note: open AnyDesk, "
             "select 'Allow' and wait for the installation to finish."),
        mail("Our IT team uses TeamViewer for remote support. Book a time if you need help.")),
    "1f712b4c-597b-53a4-b9b8-fc3d77d9086e": (
        mail("This correspondence concerns an investigation. Case reference: 8812.",
             subject="AFP case notice"),
        mail("The AFP photo desk sent the pictures from the game.", subject="AFP photos")),
    "0243cdaa-b9c9-5df2-a309-debf06d909a7": (
        mail("Hi, I am Anna from Kyiv. Please can I talk to you?", frm="Anna Smith <anna.s1990@gmail.com>"),
        mail("Hi, I am Anna from the book club. Can I talk to you about Thursday?",
             frm="Anna Smith <anna@bookclub.example>")),
    "bb31efbc-e96d-5697-80ce-343881ee221f": (
        mail("someone.else@home.example", subject="hi", frm="Kim <kim.r8812@gmail.com>"),
        mail("someone.else@home.example", subject="hi", frm="Kim <kim@lakeview-dental.example>")),
    # Sender and headers
    "bc3d8db5-dc83-5b77-bee4-9cf62f32b6de": (
        mail(frm="Support <help@xn--pple-43d.example>"),
        mail(frm="Support <help@apple-orchard.example>")),
    "2506206e-b879-57fa-bcfd-95c66eb02db8": (
        mail(headers=[("X-Authenticated-Sender", "anonymousfox-k2j@compromised.example")]),
        mail(headers=[("X-Authenticated-Sender", "pat@lakeview-dental.example")])),
    "89da670a-4b03-52f7-891c-48820bb2362a": (
        mail("Please see the file.", subject="Document", frm="Team <a**b**c@shared-box.example>",
             headers=[("In-Reply-To", "<old@shared-box.example>")]),
        mail("Sounds good, thanks.", subject="Re: Document", frm="Pat <pat@lakeview-dental.example>",
             headers=[("In-Reply-To", "<old@lakeview-dental.example>")])),
    "952eb868-38eb-50d1-a0c4-b07a8d3d3b1d": (
        mail(headers=[("X-Mailer", "Mailer-x8k2p9q")]),
        mail(headers=[("X-Mailer", "Apple Mail (2.3774)")])),
    "b3318772-815b-56b4-970b-4bb793f7a6f4": (
        mail(headers=[("X-Mailer", "Microsoft Outlook, Build 16.5")]),
        mail(headers=[("X-Mailer", "Microsoft Outlook, Build 10.0.6626")])),
    "e0b74072-3210-5511-9ad9-2c945ab28abb": (
        mail(headers=[("X-Mailer", "iPhone Mail (xyz)")]),
        mail(headers=[("X-Mailer", "iPhone Mail (21A350)")])),
    "8e005a22-5946-5614-a77d-89cef4ee754a": (
        mail("Are you at your desk? I need a quick favour.", frm="Office <ceo2291@gmail.com>"),
        mail("Are you at your desk? I need a quick favour.", frm="Office <ceo@lakeview-dental.example>")),
    "fcd831d0-9e03-5c9a-aa2f-af37d3a8c156": (
        mail(frm="Pat <pat.l5521@gmail.com>", reply_to="pat.lee.office@outlook.com"),
        mail(frm="Pat <pat.l5521@gmail.com>", reply_to="pat.l5521+club@gmail.com")),
    # Attachments
    "57079e1d-299a-5c08-aa6f-05dda993efd8": (
        mail("See the attached.", files=["remittance.pdf.ics"]),
        mail("See the attached.", files=["team-lunch.ics"])),
}


def _fires(raw: bytes, rule_id: str) -> bool:
    rule = next(r for r in RULES if r.id == rule_id)
    return rule.check(_Mail(parse_email(raw)))


def test_every_rule_has_a_case_and_a_unique_id():
    assert sorted(CASES) == sorted(r.id for r in RULES)
    assert 20 <= len(RULES) <= 40
    assert len({r.id for r in RULES}) == len(RULES)
    assert SOURCE_COMMIT and len(SOURCE_COMMIT) < 12


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_rule_catches_its_scam(rule_id):
    assert _fires(CASES[rule_id][0], rule_id)


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_rule_leaves_ordinary_mail_alone(rule_id):
    assert not _fires(CASES[rule_id][1], rule_id)


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_ordinary_examples_fire_no_ported_rule(rule_id):
    assert sublime_findings(parse_email(CASES[rule_id][1])) == []


def test_only_the_strong_rules_flag_a_message_alone():
    for rule in RULES:
        assert (rule.weight >= SUSPICIOUS_AT) == (rule.weight >= STRONG), rule.name
        assert rule.category in ("url", "content", "domain", "attachment")


def test_a_weak_rule_alone_does_not_flag_a_message():
    raw = mail("Our hiking notes are at https://telegra.ph/club-notes-11-02",
               frm="Pat Lee <pat@trailclub.example>")
    case = scan(raw, offline=True)
    assert any(f.title == "Link goes to a free page anyone can make" for f in case.findings)
    assert case.score < SUSPICIOUS_AT


def test_rules_together_add_at_most_the_cap():
    raw = mail("", subject="Ac\ufe01count", frm="Office <ceo2291@gmail.com>",
               headers=[("X-Mailer", "Mailer-x8k2p9q")],
               html=page("<script>document.write(atob('PGgxPkhpPC9oMT4='))</script>"
                         'Go to https:/<span style="display:none">X7Q2LM</span>/payroll-hr.example'))
    found = sublime_findings(parse_email(raw))
    assert len(found) >= 4
    assert sum(f.weight for f in found) == MOST


def test_a_fired_rule_shows_in_what_we_checked_in_plain_words():
    case = scan(CASES["0f86851f-3ec4-50b6-ba1a-cba096642d0e"][0], offline=True)
    assert case.verdict != "LIKELY CLEAN"
    checks = outcome.check_list(case)
    shown = " ".join(c["detail"] for c in checks if c["status"] == "hit")
    assert "Hidden code builds the email as you open it" in shown
    finding = next(f for f in case.findings if f.title == "Hidden code builds the email as you open it")
    assert "Sublime Security" in finding.detail


def test_broken_input_never_raises():
    for raw in (b"", b"\xff\xfe", b"From: \n\n<a href='http://[::1'>x</a>", mail(html="<a href=")):
        sublime_findings(parse_email(raw))


_LINKS = "https://a.example/1 https://b.example/2"
# (the rule it is for, the plain text, the HTML); {} is where the repeated part goes
LONG_MAIL = {
    "slashes": ("{}", None, "http://a"),
    "slashes in one word": ("{}", None, "https://a.example/x?u=//b"),
    "pdf": ("https://a.example/{}", None, ".pdf"),
    "script": ("Hi", "<script>location atob</script{}", "<script"),
    "links": (_LINKS, "{}", "<a "),
    "links with an address": (_LINKS, "{}", "<a href=https:x>"),
    "links with no end": (_LINKS, "{}", "<a href=https:x"),
    "link with tags inside": (_LINKS, "<a href=https:x>{}</a>", "<"),
    "backwards": ("Hi", "{}", "unicode-bidi:bidi-override "),
    "rating": ("Hi", '<bdo dir="rtl"><bdo dir="rtl"><bdo dir="rtl">{}', ".rating"),
    "clipped": ("Hi", "clip-path {}", "<div "),
    "clipped with no end": ("Hi", "{}", '<div style="clip-path:inset(100%'),
    "romance": ("a@gmail.com\n{}", None, "I am "),
    "romance, two parts": ("a@gmail.com\n{}", None, "I am x from "),
    "romance, short word": ("a@gmail.com\n{}", None, "cm"),
    "romance, address": ("{}", None, "a"),
    "reply, dashes": ("{}", None, "-"),
    "reply, empty lines": ("{}", None, "\n"),
}


@pytest.mark.parametrize("name", LONG_MAIL)
def test_time_grows_with_the_length_of_the_message(name):
    text, markup, part = LONG_MAIL[name]

    def message(size):
        many = part * (size // len(part))
        email = parse_email(mail("x", frm="Mr Lee <lee@gmail.com>", headers=[("In-Reply-To", "<a@b.example>")]))
        email.body_text = email.body_seen = text.replace("{}", many)
        email.pages = [markup.replace("{}", many)] if markup else []
        return email

    assert growth(sublime_findings, message(4_000), message(32_000)) < 3


@pytest.mark.parametrize("text, fires", [
    ("Go to https://bank.example\u2044login now", True),
    ("Go to HTTP://bank.example\u2215login now", True),
    ("Half \u2044 of it: https://bank.example/login", False),
    ("Add 1\u20442 cup, see https://cafe.example/menu", False),
    ("See https://cafe.example \u2044 menu", False),
    ("See https://cafe.example\u2044 now", True),
])
def test_fake_slashes_count_only_in_a_link(text, fires):
    email = parse_email(mail())
    email.body_text = email.body_seen = text
    rule = next(r for r in RULES if r.name.startswith("URL with Unicode U+2044"))
    assert rule.check(_Mail(email)) is fires

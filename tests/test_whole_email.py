"""An email is read to its end, however it was copied and however it's built."""

import base64
import re
import time

import pytest

from threadline.parser import parse_email
from threadline.scanner import SUSPICIOUS_AT, scan

SCAM = ("Your Netflix account is suspended. Verify your password and card number within 24 hours "
        "or it will be closed: http://netflix-billing-update.xyz/login")
HI = "Hi, see you on Monday."
CODED = base64.b64encode(f"<p>{SCAM}</p>".encode()).decode()
EMAIL = ("Delivered-To: me@home.example\nReceived: by mx.home.example; Thu, 17 Dec 2026 04:00:00 -0800\n"
         "From: Netflix <a@evil.example>\nReply-To: b@other.example\nSubject: Account\nMIME-Version: 1.0\n"
         f"Content-Type: text/html; charset=utf-8\nContent-Transfer-Encoding: base64\n\n{CODED}\n")
# Gmail's "Show original", with the whole page selected.
GMAIL_PAGE = ("Original Message\n\nMessage ID\t<abc@evil.example>\nCreated at:\tThu, Dec 17, 2026 at 7:00 AM\n"
              "From:\tNetflix <a@evil.example>\nTo:\tme@home.example\nSubject:\tAccount\n"
              "SPF:\tFAIL with IP 203.0.113.9 Learn more\nDKIM:\t'PASS' with domain evil.example Learn more\n"
              "DMARC:\t'FAIL' Learn more\n\n\nDownload Original\n\nCopy to clipboard\n\n")
LINK = "http://netflix-billing-update.xyz/login"


def links(case) -> list[str]:
    return [url.url for url in case.urls]


def part(kind: str, text: str, extra: str = "") -> str:
    return f"--b\nContent-Type: {kind}\n{extra}\n{text}\n"


def mail(*parts: str, kind: str = "mixed") -> str:
    return ("From: Sam <sam@home.example>\nSubject: Hello\nMIME-Version: 1.0\n"
            f"Content-Type: multipart/{kind}; boundary=b\n\n{''.join(parts)}--b--\n")


@pytest.mark.parametrize("above", [
    "\n", "\r\n \r\n", "   ", "\ufeff", "Is this real?\n\n", "Is this one real\n", "Question: is it real?\n\n",
    "From the bank: is it real?\n\n", ">From a@b Thu Dec 17 10:00:00 2026\n", GMAIL_PAGE, GMAIL_PAGE + " \n",
    "Urgent: is it real?\n", "x\n" * 50_000])
def test_words_above_an_email_dont_hide_it(above):
    alone, case = scan(EMAIL, offline=True), scan(above + EMAIL, offline=True)
    assert alone.score >= SUSPICIOUS_AT
    assert (case.verdict, case.score, links(case)) == (alone.verdict, alone.score, links(alone))
    email = parse_email(above + EMAIL)
    assert (email.from_addr, email.reply_to, email.subject) == ("a@evil.example", "b@other.example", "Account")
    # They're read as well: the scam could stand above an email someone made up.
    assert all(word in email.body_seen for word in re.sub("(SPF|DKIM|DMARC):.*", "", above).strip("\ufeff").split())
    assert not email.cut


@pytest.mark.parametrize("above", ["", "From a@b Thu Dec 17 10:00:00 2026\n", ">From a@b Thu Dec 17 10:00:00 2026\n",
                                   "X-Note: a\n", "Thread-Topic: a\n b\n"])
def test_a_short_email_is_found_below_the_line_of_a_mailbox_file(above):
    email = parse_email(f"{above}Received-SPF: fail (x)\nFrom: Sam <a@evil.example>\nSubject: Hi\n\nHello\n")
    assert (email.from_addr, email.spf, email.subject) == ("a@evil.example", "fail", "Hi")


@pytest.mark.parametrize("above", [f"{LINK}\n", f"Is it real?\n{LINK}\n", f"Hi\nUrgent: go to {LINK}\n"])
def test_a_link_right_above_an_email_is_read(above):
    case = scan(above + EMAIL.replace(CODED, base64.b64encode(b"Hello").decode()), offline=True)
    assert links(case) == [LINK]
    assert case.headers["from_addr"] == "a@evil.example"


def test_words_that_look_like_an_email_dont_hide_what_follows():
    log = "Content-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\n"
    assert links(scan(f"Hello, this is the log:\n{log}{SCAM}", offline=True)) == [LINK]


def test_a_line_with_only_spaces_doesnt_end_the_headers():
    email = parse_email("Hi\n" + EMAIL.replace("From:", " \nFrom:"))
    assert (email.from_addr, email.body_seen) == ("a@evil.example", SCAM + "\n\nHi")


def test_a_scam_above_a_made_up_email_is_read():
    case = scan(f"{SCAM}\n\n" + EMAIL.replace(CODED, base64.b64encode(b"Hello").decode()), offline=True)
    assert "http://netflix-billing-update.xyz/login" in links(case)


@pytest.mark.parametrize("words", [
    f"Reminder: {SCAM}", f"Dear customer:\n\n{SCAM}", f"Important: please read\n{SCAM}",
    "http://netflix-billing-update.xyz/login\nYour Netflix account is suspended. Verify your password.",
    "Notice: account\nStatus: suspended\nLink: http://netflix-billing-update.xyz/login\nVerify your password",
    "From: Netflix\nSubject: Account\nStatus: suspended\nLink: http://netflix-billing-update.xyz/login\nVerify it",
    f"To: suspended customers, log in at {LINK}\nVerify your password", f"Reminder: {'x' * 250_000} {SCAM}",
])
def test_only_the_words_of_an_email_are_read(words):
    case = scan(words, offline=True)
    assert case.score >= SUSPICIOUS_AT
    assert links(case) == ["http://netflix-billing-update.xyz/login"]
    assert "suspended" in parse_email(words).body_seen


def test_the_first_letter_stays_as_it_is():
    # Full-width signs start with the same byte as the mark some files start with.
    for words in ("（重要）お荷物のお届け", "！Hello", "é: hello", "\u200bHello"):
        assert parse_email(f"\ufeff\n{words}").body_seen == words


@pytest.mark.parametrize("email", [
    mail(part("text/html", HI), part("text/html", SCAM)),
    mail(part("text/html", HI), part("text/html", SCAM), kind="related"),
    mail(part("text/html", ""), part("text/html", SCAM)),
    mail(part("text/html", HI), part("text/plain", SCAM)),
    mail(part("text/plain", HI), part("text/plain", SCAM)),
    mail(part("text/plain", HI), part("text/html", HI), part("text/html", SCAM), kind="alternative"),
    mail(part("text/plain", HI), part("text/html", SCAM, "Content-Disposition: attachment\n")),
    mail(part("text/plain", HI), part("message/rfc822", f"From: x@y.example\nSubject: Account\n\n{SCAM}")),
    mail(part("text/plain", HI), part("application/xhtml+xml", f"<p>{SCAM}</p>")),
    # A line between two parts only has to start with the boundary.
    mail(part("text/plain", HI), part("text/html", SCAM)).replace("--b\n", "--b_two\n"),
])
def test_a_scam_in_any_part_is_read(email):
    case = scan(email, offline=True)
    assert case.score >= SUSPICIOUS_AT
    assert links(case) == ["http://netflix-billing-update.xyz/login"]
    assert "suspended" in parse_email(email).body_seen


def test_the_plain_copy_of_a_page_isnt_on_screen():
    email = parse_email(mail(part("text/plain", "Only here"), part("text/html", HI), kind="alternative"))
    assert (email.body_text, email.body_seen) == ("Only here", HI)


def test_a_file_without_a_name_is_checked():
    program = base64.b64encode(b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00\xb8\x00").decode()
    case = scan(mail(part("text/plain", HI), part("application/octet-stream", program,
                                                  "Content-Transfer-Encoding: base64\n")), offline=True)
    assert [file["filename"] for file in case.attachments] == ["file without a name"]
    assert case.score >= SUSPICIOUS_AT
    for kind in ("application/pgp-signature", "application/pgp-encrypted", "application/xhtml+xml"):
        assert not parse_email(mail(part("text/plain", HI), part(kind, "Version: 1"))).attachments


def test_the_words_of_a_link_that_lie_are_kept():
    lie, plain = f'<a href="{LINK}">https://www.netflix.com</a>', f'<a href="{LINK}">{{}}</a>'
    for page in (lie + plain.format("Go"), plain.format("Go") + lie, lie + plain.format(LINK), plain.format(LINK) + lie):
        assert "link text shows netflix.com" in str(scan(mail(part("text/html", page)), offline=True).urls[0].flags)


TOP = "From: a@b.example\nSubject: x\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0\n\n"


def nested(kind: str, levels: int) -> str:
    return "".join(f"--b{n}\nContent-Type: {kind}; boundary=b{n + 1}\n\n" for n in range(levels))


@pytest.mark.parametrize("email", [
    TOP + nested("multipart/mixed", 2000) + "hello",
    TOP + nested("=?utf-8?q?m=75ltipart/mixed?=", 2000) + "x\n" * 100_000,
    TOP + "--b0\n" + "Content-Type: message/rfc822\n\n" * 40_000 + "hello",
    TOP + nested("multipart/mixed", 200) + "--x\n" * 300_000,
    TOP + "--b0\n\nx\n" * 200_000,
    TOP + "--b0\nContent-Type: text/html; name=a\n\nx\n" * 35_000,
    "Received: from =?utf-7?q?x+2D0-?= by b\n" * 34_000 + "\nhello",
    "".join(f"Received: {n} {'=?utf-7?q?x+2D0-?= ' * 90}\n" for n in range(600)) + "\nhello",
    "".join(f"Received: {n} {'=?utf-8?q?a=20b?= ' * 550}\n" for n in range(145)) + "\nhello",
])
def test_an_email_built_to_be_slow_is_cut(email):
    started = time.perf_counter()
    assert parse_email(email).cut
    assert time.perf_counter() - started < 10      # on live: up to 33 s, or an error


@pytest.mark.parametrize("email", [
    # Microsoft adds its own long header to every email it delivers.
    f"X-Microsoft-Antispam-Message-Info: {'a' * 300_000}\nReferences: {'<a@b.example> ' * 900}\n{EMAIL}",
    EMAIL.replace("text/html", "text/plain").replace("base64", "7bit") + "hello\n" * 200_000,
])
def test_a_long_email_is_read_in_full(email):
    read = parse_email(email)
    assert (read.from_addr, read.cut) == ("a@evil.example", False)
    assert read.body_seen == SCAM or read.body_seen.count("hello") == 200_000

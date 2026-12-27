"""Headers Python needs minutes for, so one message can't tie up the server."""

import time

import pytest

import app
from threadline.parser import parse_email
from threadline.scanner import SUSPICIOUS_AT, scan

LIMIT_S = 5     # each takes well under a second. With Python's own grammar: minutes


@pytest.mark.parametrize("name", ["From", "Reply-To", "Return-Path", "Subject",
                                  "Received", "Authentication-Results", "Received-SPF", "Content-Type"])
@pytest.mark.parametrize("piece", ["a ", '"', "(", ";", 'a*0="b";', "=?utf-8?q?a?= "])
def test_one_huge_header_is_quick(name, piece):
    started = time.process_time()
    email = parse_email(f"To: b@b.example\n{name}: x {piece * (200_000 // len(piece))}\nX-Last: y\n\nhello\n")
    assert time.process_time() - started < LIMIT_S
    assert email.body_seen == "hello\n"
    # How to read it is never cut, and neither is the sender's address. A name is, and it ends before ";;;".
    assert email.cut == (name != "Content-Type" and not (piece == ";" and name in ("From", "Reply-To", "Return-Path")))


def test_many_attachments_with_slow_headers_are_all_listed():
    part = '--zz\nContent-Type: text/plain; name={}' + '"" ' * 19 + "x " * 1000 + "\n\nhi\n"
    started = time.process_time()
    email = parse_email("From: a@b.example\nContent-Type: multipart/mixed; boundary=zz\n\n"
                        + "".join(part.format(n) for n in range(600)) + "--zz--\n")
    assert time.process_time() - started < LIMIT_S
    assert (len(email.attachments), email.cut) == (600, False)


def test_a_huge_upload_header_is_cut():
    body = b'--zz\r\nContent-Disposition: form-data; name=' + b'"' * 200_000 + b"\r\n\r\nhi\r\n--zz--\r\n"
    started = time.process_time()
    app._parse_multipart("multipart/form-data; boundary=zz", body)
    assert time.process_time() - started < LIMIT_S


def test_a_cut_header_is_a_warning():
    case = scan("From: a@b.example\nSubject: " + "Hi " * 5000 + "\n\nHello.\n", offline=True)
    assert case.score >= SUSPICIOUS_AT
    assert "We couldn't read all of this email" in [f.title for f in case.findings]


def test_ordinary_long_headers_are_left_alone():
    everyone = ", ".join(f"Person {n} <person{n}@home.example>" for n in range(900))
    name = "%E8%AB%8B" * 80     # 80 Japanese letters, encoded
    email = parse_email(
        f'From: "Lee, Sam (Sales)" <sam@shop.example>\nTo: {everyone}\nSubject: Files\n'
        "Content-Type: multipart/mixed; boundary=zz\n\n--zz\nContent-Type: text/plain\n\nHello.\n"
        f"--zz\nContent-Type: application/pdf\nContent-Disposition: attachment; filename*=UTF-8''{name}.pdf\n"
        "\nx\n--zz--\n")
    assert not email.cut
    assert email.from_addr == "sam@shop.example"
    assert email.attachments[0]["filename"] == "請" * 80 + ".pdf"
    assert email.to_addr == ""      # which of them is you?


@pytest.mark.parametrize("lines", [150, 205, 400])
@pytest.mark.parametrize("end", ["\n", "\r\n"])
def test_a_long_top_is_read_the_same_whatever_ends_its_lines(lines, end):
    raw = (("X-Pad: " + "a" * 990 + end) * lines + "From: Your Bank <alerts@bank.example>" + end
           + "Reply-To: help@other.example" + end
           + "Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail header.from=bank.example" + end
           + "Subject: Your account" + end + end + "Hello." + end)
    email = parse_email(raw.encode())
    assert (email.from_addr, email.reply_to, email.spf, email.dkim, email.dmarc) == (
        "alerts@bank.example", "help@other.example", "fail", "fail", "fail")
    assert email.body_seen.strip() == "Hello."

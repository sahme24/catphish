"""Headers Python reads slowly are cut, so one message can't tie up the server."""

import time

import pytest

import app
from threadline.parser import parse_email
from threadline.scanner import SUSPICIOUS_AT, scan

LIMIT_S = 5     # each takes well under a second. Without the limits: minutes


@pytest.mark.parametrize("name", ["From", "Reply-To", "Return-Path", "Resent-From", "Subject",
                                  "Received", "Authentication-Results", "Received-SPF", "Content-Type"])
@pytest.mark.parametrize("piece", ["a ", '"', "(", ";", 'a*0="b";', "=?utf-8?q?a?= "])
def test_one_huge_header_is_cut(name, piece):
    started = time.perf_counter()
    email = parse_email(f"To: b@b.example\n{name}: x {piece * (200_000 // len(piece))}\nX-Last: y\n\nhello\n")
    assert time.perf_counter() - started < LIMIT_S
    assert email.cut


def test_many_attachments_with_slow_headers_are_cut():
    part = '--zz\nContent-Type: text/plain; name={}' + '"" ' * 19 + "x " * 1000 + "\n\nhi\n"
    started = time.perf_counter()
    email = parse_email("From: a@b.example\nContent-Type: multipart/mixed; boundary=zz\n\n"
                        + "".join(part.format(n) for n in range(600)) + "--zz--\n")
    assert time.perf_counter() - started < LIMIT_S
    assert email.cut


def test_a_huge_upload_header_is_cut():
    body = b'--zz\r\nContent-Disposition: form-data; name=' + b'"' * 200_000 + b"\r\n\r\nhi\r\n--zz--\r\n"
    started = time.perf_counter()
    app._parse_multipart("multipart/form-data; boundary=zz", body)
    assert time.perf_counter() - started < LIMIT_S


def test_a_cut_header_is_a_warning():
    case = scan("From: " + '"' * 5000 + " <a@b.example>\nSubject: Hi\n\nHello.\n", offline=True)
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

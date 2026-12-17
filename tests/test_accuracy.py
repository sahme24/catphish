"""Ordinary mail that used to be flagged, and scams that used to slip by."""
import pytest

from threadline import ai
from threadline.excerpt import GAP, MAX_CHARS, OPENING, excerpt
from threadline.parser import parse_email
from threadline.scanner import scan
from threadline.urlscan import extract_urls

HEAD = "From: {}\nTo: you@home.example\nSubject: {}\nMIME-Version: 1.0\n"


def email(sender, subject, body, kind="text/plain; charset=utf-8", extra=""):
    return (HEAD.format(sender, subject) + extra + f"Content-Type: {kind}\n\n").encode() + (
        body if type(body) is bytes else body.encode())


def links(case):
    return [f for f in case.findings if f.title.startswith("Suspicious link")]


def test_old_style_links_count_once():
    body = "Our July news.\n" + "\n".join(f"http://www.shop{n}.example/a" for n in range(6))
    case = scan(email("News <news@club.example>", "July", body), offline=True)
    assert [f.weight for f in links(case)] == [5]
    assert links(case)[0].title == "Suspicious link: shop0.example and 5 more"


def test_old_style_link_still_counts_with_a_real_warning():
    case = scan(email("Bank <a@b.example>", "Hi", "http://paypa1-login.example/x"), offline=True)
    assert links(case)[0].weight == 20 and "unencrypted" in links(case)[0].detail


@pytest.mark.parametrize("extra", [
    "Reply-To: list@lists.example\n",
    "Return-Path: <bounce@mailer.example>\n",
])
def test_a_mailing_list_with_an_old_link_is_not_a_warning(extra):
    case = scan(email("Jo <jo@home.example>", "[club] Minutes", "See http://club.example/minutes",
                      extra=extra), offline=True)
    assert 0 < case.score < 20


def test_a_failed_sender_check_with_an_old_link_still_is():
    case = scan(email("Jo <jo@home.example>", "Hello", "See http://club.example/minutes",
                      extra="Authentication-Results: mx.example; spf=fail; dkim=pass\n"), offline=True)
    assert case.score >= 20


def test_link_hidden_behind_html_codes_is_read():
    page = '<form action="http://www&#46;evil-site&#46;xyz/login">Sign in</form>'
    assert [u for u, _ in extract_urls("", page)] == ["http://www.evil-site.xyz/login"]


def test_link_in_an_anchor_is_listed_once():
    assert extract_urls("", '<a href="https://a.example/?x=1&amp;y=2">Go</a>') == [
        ("https://a.example/?x=1&y=2", "Go")]


@pytest.mark.parametrize("charset", ["", "; charset=us-ascii", "; charset=made-up-9", "; charset=utf-8"])
@pytest.mark.parametrize("kind", ["text/plain", "text/html"])
def test_a_missing_or_made_up_coding_does_not_hide_the_message(kind, charset):
    raw = email("A <a@b.example>", "Hi", "Didn’t make this payment? Enter your password", kind + charset)
    assert "Didn’t make this payment" in parse_email(raw).body_seen
    assert any(f.title == "Asks for sensitive information" for f in scan(raw, offline=True).findings)


def test_a_coding_for_web_addresses_isnt_used_for_a_message():
    # Python needs minutes for a long text in it, and turns this one into nonsense.
    raw = email("A <a@b.example>", "Hi", "Enter your password on our well-known page", 'text/plain; charset=" PUNYCODE "')
    assert parse_email(raw).body_seen == "Enter your password on our well-known page"


def test_old_western_coding_is_read():
    raw = email("A <a@b.example>", "Hi", "Votre carte a été bloquée".encode("cp1252"), "text/plain")
    assert "été bloquée" in parse_email(raw).body_seen


def test_short_message_is_shown_whole():
    assert excerpt("x" * MAX_CHARS) == "x" * MAX_CHARS


def test_long_message_keeps_the_part_that_asks():
    filler = "We value your business and hope you enjoy our service. " * 30
    text = filler + "To cancel this payment call support at 1-888-555-0142 today. " + filler
    short = excerpt(text)
    assert short.startswith(text[:OPENING]) and GAP in short
    assert "call support at 1-888-555-0142" in short
    assert len(short) <= MAX_CHARS
    assert "1-888-555-0142" not in text[:OPENING]


def test_the_ai_is_given_the_part_that_asks():
    text = "Thank you for being with us. " * 60 + "Call the refund desk about invoice 5 to cancel."
    case = scan(email("Pay <a@b.example>", "Receipt", text), offline=True).to_dict()
    assert "refund desk" in ai.case_brief(case)


def test_long_message_that_asks_nothing_is_just_its_opening():
    text = "The garden looked lovely this spring, and the roses did well. " * 40
    assert excerpt(text) == text[:OPENING]


def test_a_huge_message_is_cut_quickly():
    import time
    for piece in ("1-2 ", "call 555 ", "(1)(2)(3)", "9" * 50 + " "):
        start = time.perf_counter()
        assert len(excerpt(piece * 200_000)) <= MAX_CHARS
        assert time.perf_counter() - start < 1


def test_a_plain_transfer_notice_is_read_as_english():
    from threadline.content import detect_language
    assert detect_language("INTERAC e-Transfer: Your transfer of $1,200 to Fern Court Holdings "
                           "was accepted.") == "en"

"""Emails that only have an HTML version are read like any other."""

import time

import pytest

from threadline import ai, clickfix, htmltext
from threadline.scanner import scan

ASK = ("Dear customer, your account will be suspended within 24 hours. "
       "Enter your password and your card number to keep your account.")


def _email(body: str, subtype: str = "html") -> bytes:
    return ("From: Account Team <help@notice.example.com>\r\nTo: me@example.org\r\n"
            "Subject: Please confirm your details\r\nMIME-Version: 1.0\r\n"
            f"Content-Type: text/{subtype}; charset=utf-8\r\n\r\n{body}").encode()


def _content(case) -> list:
    return [(f.title, f.weight) for f in case.findings if f.category == "content"]


def test_html_and_plain_versions_get_the_same_wording_findings():
    plain = scan(_email(ASK, "plain"), offline=True)
    page = scan(_email("<!DOCTYPE html><html><head><title>x</title><style>p{color:red}</style>"
                       f"</head><body><table><tr><td><p>{ASK}</p></td></tr></table></body></html>"),
                offline=True)
    assert _content(plain) and _content(page) == _content(plain)
    assert page.body_preview == ASK


def test_the_ai_reads_the_message_and_not_the_style_rules():
    css = "<style>" + ".row{margin:0;padding:0}" * 200 + "</style>"
    case = scan(_email(f"<html><head>{css}</head><body>{ASK}</body></html>"), offline=True)
    brief = ai.case_brief(case.to_dict())
    assert "Enter your password" in brief and "margin" not in brief


def test_the_version_on_screen_is_read_when_there_are_two():
    both = ("From: a@b.example\r\nSubject: hello\r\nMIME-Version: 1.0\r\n"
            "Content-Type: multipart/alternative; boundary=B\r\n\r\n"
            "--B\r\nContent-Type: text/plain\r\n\r\nView this email in your browser.\r\n"
            f"--B\r\nContent-Type: text/html\r\n\r\n<p>{ASK}</p>\r\n--B--\r\n").encode()
    case = scan(both, offline=True)
    assert case.body_preview == ASK and _content(case)


def test_a_picture_only_html_part_falls_back_to_the_plain_copy():
    both = ("From: a@b.example\r\nSubject: hello\r\nMIME-Version: 1.0\r\n"
            "Content-Type: multipart/alternative; boundary=B\r\n\r\n"
            f"--B\r\nContent-Type: text/plain\r\n\r\n{ASK}\r\n"
            "--B\r\nContent-Type: text/html\r\n\r\n<img src=cid:a>\r\n--B--\r\n").encode()
    assert scan(both, offline=True).body_preview.strip() == ASK


@pytest.mark.parametrize("markup, visible", [
    ("enter your <b>pass</b>word", "enter your password"),
    ("pass<span style='font-size:0'>zq</span>word", "password"),
    ("pass​word and pass&#8203;word", "password and password"),
    ("enter\n   your&nbsp;password", "enter your password"),
    ("<p>one<p>two<br>three", "one\ntwo\nthree"),
    ("<script>bad()</script><style>a{}</style><title>t</title>text", "text"),
    ("<head><p>no closing head", "no closing head"),
    ("<noscript>shown in mail apps</noscript>", "shown in mail apps"),
    ("<p style='opacity:0.5'>faint</p>", "faint"),
    ("<p style='font-size:10px'>small</p>", "small"),
    # Layout wrappers that set zero and give the real size inside.
    ("<td style='font-size:0px'><div style='font-size:13px'>body</div></td>", "body"),
])
def test_visible_text(markup, visible):
    assert htmltext.read(markup)[0] == visible


@pytest.mark.parametrize("wrap", [
    "<div style='display:none'>{}</div>", "<div style='DISPLAY : NONE'><b>{}</b></div>",
    "<span style='visibility:hidden'>{}</span>", "<div style='max-height:0;overflow:hidden'>{}</div>",
    "<div style='opacity:0'>{}</div>", "<div style='font-size:0.0px'>{}</div>", "<div hidden>{}</div>",
])
def test_hidden_text_stays_out_of_the_excerpt_but_is_still_checked(wrap):
    assert htmltext.read(wrap.format("quiet") + "<p>seen</p>") == ("seen", "quiet")
    padded = scan(_email(wrap.format("All fine here. " * 100) + f"<p>{ASK}</p>"), offline=True)
    assert padded.body_preview.startswith("Dear customer")
    assert _content(scan(_email(wrap.format(ASK) + "<p>Hello</p>"), offline=True))


@pytest.mark.parametrize("code, shown", [
    ("&#65;", "A"), (f"&#{'0' * 5000}65;", "A"), (f"&#{'0' * 5000}", "\ufffd"), (f"&#{'9' * 5000};", "\ufffd"),
    (f"&#x{'0' * 5000}41;", "A"),
])
def test_a_long_character_code_doesnt_stop_a_scan(code, shown):
    for body in (f"<p>{code}</p><p>{ASK}</p>", f"<p title='{code}'>{shown}</p><p>{ASK}</p>"):
        case = scan(_email(body), offline=True)
        assert case.body_preview == f"{shown}\n{ASK}" and _content(case)
    assert _content(scan(_email(f"{code}\n{ASK}", "plain"), offline=True))
    assert clickfix.assess_page("", f"<p>{code}</p>") == clickfix.NONE


def test_broken_markup_is_read_in_reasonable_time():
    start = time.perf_counter()
    for markup in ("<div style='display:none'>" * 5000 + "</p>" * 40000, "<a b='" * 30000,
                   "<!--" * 30000, "<div hidden>" * 15000 + "</div>" * 15000,
                   *(f"<p style='{style}:{'0' * 500_000}1'>x</p>" for style in ("opacity", "font-size", "max-height"))):
        htmltext.read(markup)
    assert time.perf_counter() - start < 5

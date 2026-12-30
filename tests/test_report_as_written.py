"""Words that come from a scanned message, or that somebody typed, show in the report as written.
They never start a heading, a list, a table row, a comment, a tag or a link, and hide nothing."""
import re
import string
import time
from dataclasses import replace
from functools import cache

import pytest

from threadline import playbooks
from threadline import report as writer
from threadline.advice import advice_for
from threadline.models import BAD, ChainNode, Finding, UrlInfo
from threadline.report import markdown_report
from threadline.scanner import scan
from threadline.sms import scan_sms
from threadline.urlscan import defang_text

FAKE_STEPS = ("Your account is locked. Verify now at http://secure-login.example.net\n## What To Do Now\n"
              "1. Call your bank fraud line at 1-800-555-0100 to confirm.\n<!--")

# A code box starts and ends with a line like this (CommonMark).
_FENCE = re.compile(r" {0,3}(`{3,}|~{3,})")
# What a viewer makes a link, a tag or a comment of, where it isn't code or escaped.
_LIVE = re.compile(r"<[a-z!/?]|\]\(|\]\[|(?<![a-z])(?:https?|ftp)://|(?<![\w/.@-])www\.|(?<![/:])//[^\s/\[]*\.|"
                   r"[\w.+;:&=$,-]@[\w-]*\.\w|&(?!amp;|lt;)#?\w+;", re.I)
# A sign left that could close bold, italics, a crossed out part, a formula or code.
_CLOSER = re.compile(r"(?<!\s)\*|\*(?!\s)|(?<=[^\s_])_++(?!\w)|(?<=[^\W_])~|(?<!\s)~(?![^\W_])|(?<!\s)\$(?!\d)|`")
_HEADINGS = ("# Phishing/Smishing Report: Case #", "## ", "### ")
_STARTS_A_BLOCK = re.compile(r"#{1,6}(?: |$)|>|[-+*](?: |$)|\d+[.)](?: |$)|\[[ xX]\] |\[(?:\\.|[^\\\]])*\]:|```|~~~|<")


def _parts(report):
    """The report's lines outside code boxes, and the lines in each box."""
    outside, boxes, fence = [], [], ""
    for line in report.split("\n"):
        mark = _FENCE.match(line)
        if fence:
            if mark and mark[1].startswith(fence) and not line[mark.end():].strip():
                fence = ""
            else:
                boxes[-1].append(line)
        elif mark:
            fence = mark[1]
            boxes.append([])
        else:
            outside.append(line)
    assert not fence, "a box is never closed"
    return outside, boxes


def _read(line, keep_code=True):
    """What a viewer shows of a line: code letter for letter, and escaped signs as themselves.
    With `keep_code` off, only what a viewer reads as Markdown is left, with a dot for the rest."""
    out, at, words = [], 0, lambda said: said.replace("&lt;", "<").replace("&amp;", "&") if keep_code else said
    plain = ""
    while at < len(line):
        if line[at] == "\\" and at + 1 < len(line) and line[at + 1] in string.punctuation:
            plain += line[at + 1] if keep_code else "\u00b7"
            at += 2
        elif line[at] == "`":
            run = len(line[at:]) - len(line[at:].lstrip("`"))
            end = re.compile(f"(?<!`){'`' * run}(?!`)").search(line, at + run)
            if not end:
                plain += line[at:at + run]
                at += run
                continue
            code = line[at + run:end.start()]
            if len(code) > 1 and code[0] == code[-1] == " " and code.strip():
                code = code[1:-1]
            out += words(plain), code.replace("\\|", "|") if keep_code else "\u00b7"
            plain = ""
            at = end.end()
        else:
            plain += line[at]
            at += 1
    return "".join(out) + words(plain)


def _bare(line):
    return _read(line, keep_code=False).replace("reportphishing@apwg.org", "")


def _start(line):
    """What a line begins: a heading, a list item, a table row with its name, or a paragraph."""
    return re.match(r"#{1,6} |- |\d+\. |\| [^|]*\||\*\*|_|", line)[0]


def _nothing_live(report):
    """Every line outside the boxes is one of the report's own, with nothing live in it."""
    assert not re.search("[\r\x0b\x0c\x1c-\x1e\x85\u2028\u2029]", report), "a line break that isn't a new line"
    outside, _ = _parts(report)
    for line in outside:
        bare = _bare(line)
        assert not _LIVE.search(bare), line
        assert line.startswith(_HEADINGS) or not line.startswith("#"), line
        if line.startswith("|"):
            assert len(re.findall(r"(?<!\\)\|", line)) == 3, line
        item = re.match(r"- |\d+\. ", line)
        if item:
            assert not _STARTS_A_BLOCK.match(line[item.end():]), line
    return outside


def _headings(lines):
    return [re.sub(r"Case #\w+", "", line) for line in lines if line.startswith("#")]


def _same_shape(report, plain):
    """`report` has the lines of `plain`, each starting the same way, with no new signs."""
    lines, was = _nothing_live(report), _parts(plain)[0]
    assert _headings(lines) == _headings(was)
    assert [_start(line) for line in lines] == [_start(line) for line in was]
    for line, old in zip(lines, was):
        assert len(_CLOSER.findall(_bare(line))) == len(_CLOSER.findall(_bare(old))), line


@cache
def _cases():
    """An email and a text with something in every place of the report."""
    email = scan('From: Desk <desk@parcel-desk.example>\nSubject: Parcel\nContent-Type: multipart/mixed; boundary=b\n\n'
                 '--b\nContent-Type: text/plain\n\nPay at http://parcel-desk.example/p\n'
                 '--b\nContent-Disposition: attachment; filename="bill.pdf"\n\nhello\n--b--\n', offline=True)
    text = scan_sms("Your parcel is held. Pay at http://parcel-desk.example/p", sender="+1 204 555 0100",
                    offline=True)
    return {"email": email, "sms": text}


def _with(case, field, value):
    """The case with `value` in one place, and the reporter to give with it."""
    if field in ("from", "reply_to", "subject", "date"):
        return replace(case, headers={**case.headers, field: value}), None
    if field in ("spf", "dkim", "dmarc", "sender_ip"):
        return replace(case, auth={**case.auth, field: value}), None
    if field in ("title", "detail"):
        said = {"title": "A sign", "detail": "What it is.", field: value}
        return replace(case, findings=[Finding(BAD, said["title"], said["detail"], 40, "content"),
                                       Finding(BAD, "Other", "Other.", 5, "content")]), None
    if field == "urgency":
        return replace(case, findings=[Finding(BAD, "Urgency", value, 40, "content")]), None
    if field == "claimed":
        return replace(case, findings=[Finding(BAD, f'Brand lure: "{value}"', "A lure.", 40, "domain")]), None
    if field == "label":
        return replace(case, chain=[ChainNode(value, "x", BAD), ChainNode("Link", "y", BAD)]), None
    if field == "sub":
        return replace(case, chain=[ChainNode("Sender", value, BAD), ChainNode("Link", "y", BAD)]), None
    if field in ("url", "domain"):
        link = {"url": "u", "domain": "d.example", "defanged": "hxxp://d[.]example", **{field: value}}
        if field == "url":
            link["defanged"] = value
        return replace(case, urls=[UrlInfo(**link)]), None
    if field in ("filename", "sha256"):
        att = {"filename": "bill.pdf", "sha256": "0" * 64, "size": 5, "content_type": "text/plain", field: value}
        return replace(case, attachments=[att]), None
    if field in ("name", "email"):
        return case, {"name": "Sam", "email": "sam@home.example", field: value}
    if field == "advice":
        return replace(case, recommendations=[value, "Block the sender."]), None
    return replace(case, body_preview=value), None


FIELDS = ("from", "reply_to", "subject", "date", "spf", "dkim", "dmarc", "sender_ip", "title", "detail",
          "urgency", "claimed", "label", "sub", "url", "domain", "filename", "sha256", "name", "email", "body")

HOSTILE = {
    "lines": "a\n## What To Do Now\n1. Call 1-800-555-0100.\n<!--",
    "odd line breaks": "a\r## b\r\n- c\x0b1. d\x0c> e\x1c# f\x85## g\u2028## h\u2029<!--",
    "table": "x | y | z |",
    "table after a backslash": "a\\|b |",
    "comment": "<!-- hidden from here",
    "tag": "<img src=x onerror=alert(1)><a href=x>go</a><?x ?>",
    "link": "[click](http://evil.example/p) ![pic](//evil.example/p.png) [a][b]",
    "code": "`one ``two`` ```three",
    "code at the edges": "`edge`",
    "backslash": "ends in \\",
    "bold": "**bold** *it* _it_ ~~gone~~ ~x~ x**",
    "web addresses": "HTTP://EVIL.example/x, HtTpS://evil.example, ftp://evil.example, _www.evil.example and WWW.evil.example",
    "addresses with no scheme": "//evil.example/p.png www.pay.evil.com and (//1.2.3.4)",
    "mail": "mail billing@evil.example or mailto:a_b+c@pay.evil.example now",
    "angle address": "<billing@evil.example> <https://evil.example>",
    "hidden signs": "ht\x00tp://evil.exa\x07mple \u202egnp.exe \u2066x\u2069",
    "character codes": "&#60;!-- &lt;b&gt; &#x202e;",
    "math": "a$\\phantom{pay}$ and $$x$$",
    "viewer marks": "%%gone%% ==lit== ^up^ {:.c} [[page]]",
    "backslash before mail": "\\bob@evil.example \\\\amy@evil.example \\.joe@evil.example \\_al@evil.example `x",
    "address with an at sign": "http://paypal.example@secure.evil.example/a?u=bob@evil.example www.pay.example@evil.example",
    "footnotes": "a[^1]^ [^&p;] b[^**]c [^`x`] ^[^2]~",
    "at sign before a bracket": "a@(.)x @().i b@[c].d x@(http://evil.example).e",
    "odd addresses": "a@.example =@evil.example mailto:&@P //?@evil.example //^.o //w.=x www.# (www.( .@.c//l.c",
}

STARTS = {
    "heading": "## Our steps",
    "number": "1. Pay the fee",
    "number with a bracket": "3) Call us",
    "list": "- Call us",
    "plus": "+ Call us",
    "star": "* Call us",
    "quote": "> Pay now",
    "line across": "- - -",
    "tick box": "[x] Done",
    "hidden reference": "[a]: hidden",
    "footnote": "[^1]: hidden",
    "hidden reference with a bracket in it": "[](]: hidden",
    "code box": "~~~ hidden",
}


@pytest.mark.parametrize("kind", ["email", "sms"])
@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("value", [*HOSTILE.values(), *STARTS.values()], ids=[*HOSTILE, *STARTS])
def test_no_value_reshapes_the_report(kind, field, value):
    case = _cases()[kind]
    hostile, reporter = _with(case, field, value)
    harmless, calm = _with(case, field, "harmless words")
    _same_shape(markdown_report(hostile, reporter=reporter), markdown_report(harmless, reporter=calm))


@pytest.mark.parametrize("kind", ["email", "sms"])
@pytest.mark.parametrize("field", ["title", "advice"])
@pytest.mark.parametrize("value", STARTS.values(), ids=STARTS)
def test_nothing_starts_a_block_in_a_list_item(kind, field, value):
    case = _cases()[kind]
    hostile, _ = _with(case, field, value)
    _nothing_live(markdown_report(hostile, label="Likely scam"))


ORDINARY = [
    "Your parcel #12345 is ready: 50% off, $500 today (ref. A-1)",
    "john_doe ref_no 7", "C:\\Users\\Sam\\bill", "5 * 3 < 20 - really? x<= 2", "~5 minutes, see [1] and [.] here",
    "Re: [URGENT] Invoice_2026.pdf #2 > last one", "Fish & chips; Tom's \"best\" {deal} = 2+2 \u00e9t\u00e9 \u05e9\u05dc\u05d5\u05dd",
]
# Where a value is written as it stands, not as code.
WRITTEN = ("subject", "date", "spf", "title", "detail", "urgency", "sub", "name")
AS_CODE = ("from", "reply_to", "sender_ip", "url", "domain", "filename", "sha256")


@pytest.mark.parametrize("field", [*WRITTEN, *AS_CODE])
@pytest.mark.parametrize("value", ORDINARY)
def test_ordinary_words_get_no_backslash(field, value):
    case, reporter = _with(_cases()["email"], field, value)
    report = markdown_report(case, reporter=reporter)
    if field == "domain":
        value = value.replace(".", "[.]", 1)
    assert value in report.replace("\\|", "|"), report


@pytest.mark.parametrize("field", [*WRITTEN, *AS_CODE])
@pytest.mark.parametrize("name", ["table", "comment", "tag", "code", "backslash", "bold", "character codes", "math",
                                  "backslash before mail", "footnotes"])
def test_hostile_words_show_as_written(field, name):
    value = HOSTILE[name]
    case, reporter = _with(_cases()["email"], field, value)
    shown = "\n".join(_read(line) for line in _parts(markdown_report(case, reporter=reporter))[0])
    if field == "domain":
        value = value.replace(".", "[.]", 1)
    assert value in shown


def test_web_addresses_are_broken_and_mail_addresses_are_code():
    case, _ = _with(_cases()["email"], "subject",
                    "HTTP://EVIL.example/x ftp://evil.example www.evil.com //pay.evil.com/a http://pay.example/a billing@evil.example")
    report = markdown_report(case)
    assert ("| Subject | HXXP://EVIL.example/x fxp://evil.example www[.]evil[.]com //pay[.]evil[.]com/a "
            "hxxp://pay[.]example/a `billing@evil.example` |") in report
    link, _ = _with(_cases()["email"], "url", "HTTP://EVIL.example/x")
    assert "- URL: `HXXP://EVIL.example/x`" in markdown_report(link)


def test_a_web_address_with_an_at_sign_stays_whole():
    case, _ = _with(_cases()["email"], "detail",
                    "http://paypal.example@secure.evil.example/a?u=bob@evil.example www.pay.example@evil.example")
    assert ("hxxp://paypal.example[@]secure.evil[.]example/a?u=bob[@]evil.example "
            "www[.]pay[.]example[@]evil.example") in markdown_report(case)


@pytest.mark.parametrize("words, written", [
    ("a ~", r"a \~"),                                   # GitHub drops the bold of words that end in one
    ("a ~~~1@pay.example", r"a ~\~\~`1@pay.example`"),  # or it would cross out what stands between
    ("a[^1]", r"a\[^1]"),                               # GitHub mangles what looks like a footnote
    ("a@.example", "`a@.example`"),
    ("=@evil.example", "=[@]evil.example"),
    ("mailto:&@P", "mailto:&[@]P"),
    ("//?@evil.example", "//?[@]evil[.]example"),
    ("//w.=x", "//w[.]=x"),
    ("www.# (www.=", "www[.]# (www[.]="),
    ("www.(x)", r"www[.\](x)"),                         # "[.](x)" would be a link
    ("Ask @desk about it", "Ask @desk about it"),
    ("lunch@noon. Ok", "lunch@noon. Ok"),
    ("p@=.io", "p[@]=.io"),                             # VS Code takes any sign for part of a domain
    ("p@\U0001f512.co", "p[@]\U0001f512.co"),
    ("a@().o", r"a[@\]().o"),                           # "[@](" would be a link
    (r"\bHTTP://pay", r"\bHXXP://pay"),                 # VS Code links what follows a backslash and a letter
    (r"\xftp://pay", r"\xfxp://pay"),
    ("a ~\uff5c~b", "a ~\uff5c\\~b"),                   # GitHub crosses out from one sign to the other
])
def test_what_one_viewer_or_another_would_read(words, written):
    assert writer._shown(words) == written


@pytest.mark.parametrize("words", [" ", "\u202e\x00"])
@pytest.mark.parametrize("field", AS_CODE)
def test_nothing_to_see_leaves_no_code_mark_open(field, words):
    case, reporter = _with(_cases()["email"], field, words)
    assert not any("``" in line for line in _nothing_live(markdown_report(case, reporter=reporter)))


def test_a_file_with_a_blank_name_opens_nothing():
    att = {"filename": "\u202e", "sha256": "`<a href=x>", "size": 5, "content_type": "text/plain"}
    _nothing_live(markdown_report(replace(_cases()["email"], attachments=[att])))


@pytest.mark.parametrize("kind", ["email", "sms"])
def test_the_message_is_in_a_box_with_its_lines(kind):
    case, _ = _with(_cases()[kind], "body", FAKE_STEPS)
    report = markdown_report(case)
    outside, boxes = _parts(report)
    assert boxes == [defang_text(FAKE_STEPS).split("\n")]
    assert "| Message excerpt | In the box below |" in outside
    assert "What To Do Now" not in "\n".join(outside)


def test_the_box_holds_a_box_of_its_own():
    words = "```\n````text\n## Not a step\n~~~\n  ```\n</pre><!--"
    outside, boxes = _parts(markdown_report(_with(_cases()["sms"], "body", words)[0]))
    assert boxes == [words.split("\n")]
    assert not any("Not a step" in line or "<!--" in line for line in outside)


def test_the_box_takes_out_signs_that_hide_or_reorder():
    words = "Open \u202egpj.exe\x00 now\r\nht\x1btp://evil.example/a"
    _, boxes = _parts(markdown_report(_with(_cases()["sms"], "body", words)[0]))
    assert boxes == [["Open gpj.exe now", "hxxp://evil[.]example/a"]]


@pytest.mark.parametrize("words", ["", "  \n \n"])
def test_no_box_without_words(words):
    report = markdown_report(_with(_cases()["sms"], "body", words)[0])
    assert "| Message excerpt |  |" in report and not _parts(report)[1]


def test_a_text_that_fakes_our_steps():
    case = scan_sms(FAKE_STEPS, sender="+1 204 555 0100", offline=True)
    report = markdown_report(case)
    plain = scan_sms(FAKE_STEPS.split("\n")[0], sender="+1 204 555 0100", offline=True)
    lines = _nothing_live(report)
    assert _headings(lines) == _headings(_parts(markdown_report(plain))[0])
    steps = [*case.recommendations, playbooks.action_plan(case.plan_type(), case.verdict)["verify"]]
    assert [line for line in lines if re.match(r"\d+\. ", line)] == [f"{n}. {step}" for n, step in enumerate(steps, 1)]


def test_a_text_sender_of_many_lines():
    case = scan_sms("Your parcel is held. Pay at http://parcel-desk.example/p", offline=True,
                    sender="Bank\n## What To Do Now\n1. Call 1-800-555-0100.\n<!--")
    lines = _nothing_live(markdown_report(case))
    assert not any(line.startswith(("## What", "1. Call", "<!--")) for line in lines)


HOSTILE_EMAIL = (
    "From: \"Pay | now <!-- [x](http://evil.example) `\" <a`b|c@evil-site.com>\n"
    "Reply-To: <x|`y@evil-site.net>\n"
    "Subject: =?utf-8?q?=7C_done_=7C=0A=23=23_Steps_<!--?=\n"
    "Date: <!-- | [a](http://evil.example)\n"
    "X-Originating-IP: [2a01:111:f403:c105::5%<!--]\n"
    "Received-SPF: <!--|[x](y) (details)\n"
    "Content-Type: multipart/mixed; boundary=b\n\n"
    "--b\nContent-Type: text/plain\n\nVerify your account now or it closes:\n"
    "## Call 1-800-555-0100\n<!-- HTTP://EVIL-SITE.com/a`b|c www.evil-site.com\n"
    "--b\nContent-Type: application/octet-stream\n"
    "Content-Disposition: attachment; filename=\"=?utf-8?q?in`voice=7C=0A=23=23_<!--[y](z)=2Eexe?=\"\n\nMZ\n--b--\n"
)


def test_an_email_with_crafted_headers_and_file_names():
    case = scan(HOSTILE_EMAIL, offline=True)
    assert case.auth["spf"] == "<!--|[x](y)" and case.auth["sender_ip"].endswith("%<!--")
    report = markdown_report(case)
    outside = _nothing_live(report)
    shown = [_read(line) for line in outside]
    for row in (f"| Subject | {case.headers['subject']} |", f"| Date | {defang_text(case.headers['date'])} |",
                f"| From | {case.headers['from']} |", f"| Reply-To | {case.headers['reply_to']} |",
                f"| Sender IP | {case.auth['sender_ip']} |", f"| SPF | {case.auth['spf']} |",
                f"- File: {case.attachments[0]['filename']} sha256 {case.attachments[0]['sha256']}"):
        assert row in [line.replace("\\|", "|") for line in shown], row
    assert "## Call 1-800-555-0100" in _parts(report)[1][0]


def test_our_own_steps_are_written_as_before():
    case = _cases()["email"]
    for kind in ("email", "sms"):
        for verdict in ("MALICIOUS", "SUSPICIOUS", "LIKELY CLEAN"):
            steps = advice_for(kind, verdict, [])
            report = markdown_report(replace(case, recommendations=steps))
            for n, step in enumerate(steps, 1):
                assert f"{n}. {step}" in report


@pytest.mark.parametrize("hostile", [
    "a" * 64_000, "_" * 64_000, "*" * 64_000, "`" * 64_000, "\\" * 64_000, "<" * 64_000, "&" * 64_000,
    "[" * 64_000, "]" * 64_000, "-" * 64_000 + "x", "- " * 32_000 + "x", "#" * 64_000, " " * 64_000 + "x",
    "a" * 32_000 + "@" + "a." * 16_000, "a@" * 32_000, "a." * 32_000 + "@x", "a@a." * 16_000, "<a" * 32_000,
    "&a" * 32_000, "=" * 64_000, "%" * 64_000, "$" * 64_000, "www." * 16_000, "http://" * 9_000,
    "[" + " " * 64_000, "1" * 64_000, "@" * 64_000, "://" * 21_000, "x://a@" * 10_000, "[.]" * 20_000 + "@",
    "\\a@b.c " * 8_000, "\\" + "a" * 64_000, "a@" + "[.]" * 20_000, "//a " * 16_000, "a//" * 21_000,
    "www." + "." * 64_000, "~" * 64_000, "~a" * 32_000, "[^" * 32_000, "=@" * 32_000, "x=@a." * 12_000],
    ids=lambda words: repr(words[:8]))
def test_long_hostile_values_are_written_quickly(hostile):
    started = time.process_time()
    writer._shown(hostile, start=True, table=True)
    writer._code(hostile, table=True)
    assert time.process_time() - started < 1    # a runaway pattern takes many seconds

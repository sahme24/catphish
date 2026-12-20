"""Half characters, odd letter codings and broken headers never stop a scan."""

import asyncio
import json
import time

import pytest

from threadline import ai, redirects, sandbox
from threadline.parser import parse_email
from threadline.scanner import scan
from threadline.sms import scan_sms

HALF = "\ud83d"     # the first half of an emoji


def sent(value) -> str:
    """The value as the app sends it. A half character makes this fail."""
    return json.dumps(value, ensure_ascii=False).encode().decode()


def with_file(name: str) -> str:
    return ("From: a@b.example\nSubject: Bill\nMIME-Version: 1.0\n"
            "Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: application/octet-stream\n"
            f"Content-Disposition: attachment; {name}\n\nabc\n--b--\n")


@pytest.mark.parametrize("sender, name, address", [
    ("=?utf-8?q?Canada=0APost?= <a@b.example>", "Canada Post", "a@b.example"),
    ("=?utf-8?b?Q2FuYWRhIFBvc3QNCg==?= <a@b.example>", "Canada Post", "a@b.example"),
    ("=?utf-7?q?Shop_+2D0-?= <a@b.example>", "Shop \ufffd", "a@b.example"),
    # A name can't pass for the address, whatever it holds.
    ("=?utf-8?q?Bank_=3Cinfo=40bank.example=3E=0A?= <a@evil.example>",
     "Bank <info@bank.example>", "a@evil.example"),
    ("=?utf-8?q?Bank=22_=3Cinfo=40bank.example=3E=2C=0A?= <a@evil.example>",
     'Bank" <info@bank.example>', "a@evil.example"),
])
def test_a_senders_name_python_gives_up_on_is_read(sender, name, address):
    email = parse_email(f"From: {sender}\nSubject: Hi\n\nHello\n")
    assert (email.from_display.strip(), email.from_addr) == (name, address)
    assert not email.cut


@pytest.mark.parametrize("name, read", [
    ("filename*=utf-7''bill+2D0-.exe", "bill\ufffd.exe"),
    ("filename*=idna''bill..exe", "bill..exe"),
    ("filename*=cp424''%82%89%93%93.exe", "bill"),
    ('filename="=?utf-7?q?bill_+2D0-.exe?="', "bill \ufffd.exe"),
    ("filename==?utf-8?q?bill.exe?=", "bill.exe"),
    ("filename=my bill.exe", "my bill.exe"),
    ("filename=my bill.exe (x)", "my bill.exe"),
    ("filename = 'my' bill.exe ; size=5", "'my' bill.exe"),
    ('filename="a\\"b; c.exe"', 'a"b; c.exe'),
    ('filename="my bill.exe', "my bill.exe"),
    ('filename="my" bill.exe', "my bill.exe"),
    ("filename*1*=%C3%A9.exe; filename*0*=utf-8'en'caf", "caf\u00e9.exe"),
    ("filename*0*=shift_jis''%90%BF; filename*1*=%8B%81; filename*2=\".exe\"", "\u8acb\u6c42.exe"),
    ("filename=bill.exe; filename=photo.png", "bill.exe"),
    ('filename=""; x="bill.exe"', "file without a name"),
])
def test_a_file_name_written_in_an_odd_way_is_read(name, read):
    case = scan(with_file(name), offline=True).to_dict()
    assert case["attachments"][0]["filename"].startswith(read)
    assert sent(case)


@pytest.mark.parametrize("name", [
    '(a (b) ";c) filename="bill.js" (draft)', 'filename="=?utf-8?q?=62ill.js?="; size="=?utf-8?q?=22?="',
    "filename=bill.js x", "filename=bill.js(1)", 'filename="bill.js\t"', 'filename="bill\\.js"', "filename *0 *=''bill; filename *1=.js",
    # Mail programs don't agree on which one counts.
    "filename=photo.png; filename=bill.js", 'filename="bill.js"; filename*0="photo"; filename*1=".png"',
    "filename*0=photo; filename*1=.png; filename=bill.js", "filename=photo.png\nContent-Type: x/y; name=bill.js",
    "filename*00000=bill.js", "filename=photo.png; filename*=utf-8''bill.js; filename=photo.png",
    # An empty one says nothing, and a piece given twice can be either.
    "filename*=; filename*=utf-8''bill.js; filename*=", "filename*=utf-8''photo.png; filename*=utf-8''bill.js; filename*=",
    'filename*00000="photo.png"; filename*0="bill.js"', 'filename*10000="bill.js"', 'filename=""; filename=bill.js',
    # Many of them: mail programs read the first or the last, and some prefer filename*=.
    "; ".join(f"filename*=utf-8'{n}'" for n in range(20)) + "; filename*=utf-8''bill.js",
    "; ".join(f"filename*=utf-8''photo{n}.png" for n in range(20)) + "; filename*=utf-8''bill.js",
    "; ".join(f"filename=photo{n}.png" for n in range(20)) + "; filename*=utf-8''bill.js",
    # Among names that are empty or can't be names.
    "; ".join(f"filename*=utf-8'{n}'%20" for n in range(5)) + "; filename*=utf-8''bill.js; " + "; ".join(f"filename*=utf-8'{n}'%20" for n in range(5, 20)),
    "; ".join(f"filename=/{n}" for n in range(5)) + "; filename=bill.js; " + "; ".join(f"filename=/{n}" for n in range(5, 20)),
])
def test_a_risky_file_is_noticed_however_its_named(name):
    case = scan(with_file(name).replace("Content-Type: application/octet-stream\n", "Content-Type: x/y\n" * ("x/y" not in name)), offline=True)
    assert [file["filename"] for file in case.attachments] == ["bill.js"]
    assert "Executable attachment" in [finding.title for finding in case.findings]


def test_a_file_has_the_name_the_email_gives_it():
    for name in ('filename="photo.png"; x="; filename=bill.js"', 'x="=?utf-8?q?=22=3B_filename=3Dbill.js?="; filename=photo.png',
                 'filename="photo.png"; filename*=utf-8\'\'ph%C3%B6to.png', "filename=photo.png (b.js)"):
        assert [file["filename"] for file in parse_email(with_file(name)).attachments] == ["photo.png"]


def test_a_file_name_without_the_word_attachment_is_read():
    email = parse_email(with_file("filename=bill.exe").replace("attachment; ", ""))
    assert [file["filename"] for file in email.attachments] == ["bill.exe"]


@pytest.mark.parametrize("coding", ["utf-7", "unicode-escape", "raw-unicode-escape", "utf-16-le", "idna",
                                    "punycode", "undefined", "cp424", "iso2022_jp", "x-made-up", "a" * 300])
def test_no_letter_coding_stops_a_scan(coding):
    for word in ("Sale_+2D0-", "Sale_=5Cud83d", "=3D=D8=0A", ""):
        coded = f"=?{coding}?q?{word}?="
        case = scan(f"From: {coded} <a@b.example>\nSubject: Hi {coded}\nReply-To: <{coded}@b.example>\n"
                    "Content-Type: multipart/mixed; boundary=b\n\n"
                    f"--b\nContent-Type: text/plain; charset={coding}\n"
                    f"Content-Transfer-Encoding: quoted-printable\n\n{word} https://x.example/a\n"
                    f"--b\nContent-Disposition: attachment; filename*={coding}''{word.replace('=', '%')}.pdf\n\na\n"
                    f'--b\nContent-Disposition: attachment; filename="{coded}.pdf"\n\na\n--b--\n', offline=True)
        assert sent(case.to_dict())
        assert case.attachments


def test_reading_a_broken_header_again_is_quick():
    broken = "=?utf-7?q?+2D0-?= "
    started = time.process_time()
    for piece in ("*=", "*='", "*=a'b'", "=?", "=?a?b?", broken):
        email = parse_email(f"Subject: {broken}{piece * (9_900 // len(piece))}\n" * 50 + "\nhello\n")
        assert sent(email.subject)
    assert time.process_time() - started < 5


def test_a_text_message_with_half_an_emoji_gets_a_result():
    case = scan_sms(f"Parcel waiting {HALF} https://x.example/a", sender=f"{HALF}123", offline=True)
    assert "Parcel waiting \ufffd" in sent(case.to_dict())


def test_the_ais_answer_is_tidied():
    answer = '{"risk_score": 9, "confidence": "HIGH", "summary": "Fine \\ud83d", "actions": ["Go \\ud83d"]}'
    assert sent(ai.parse_opinion(answer))
    with pytest.raises(ValueError):
        ai.parse_opinion('{"risk_score": ' + "[" * 100_000)


def test_a_page_that_redirects_in_an_odd_coding_is_followed(monkeypatch):
    class Page:
        encoding = "utf-7"
        headers = {"Content-Type": "text/html; charset=utf-7"}

        class raw:
            parts = [b"<meta http-equiv=refresh content='0;url=https://x.example/+2D0-'>", b""]

            @classmethod
            def read1(cls, *args, **kwargs):
                return cls.parts.pop(0)

    monkeypatch.setattr(redirects, "_can_decode", lambda response: True)       # not about how it was sent
    cutoff = redirects._Cutoff(30)
    try:
        html, _ = redirects._read_start_of_page(Page, "https://a.example/", cutoff)
    finally:
        cutoff.stop()
    assert sent(redirects.page_redirect(html, "https://a.example/")[1]).startswith('"https://x.example/')


def test_what_a_page_wrote_can_always_be_sent(monkeypatch):
    # A page picks its own address and title, as long and as odd as it likes.
    url = "https://a.example/" + "u" * 3000
    page = {**sandbox._blank_result(), "url": url, "screenshot": "x" * 3000,
            "title": f"Sale {HALF}", "final_url": "https://a.example/" + "x" * 1_900_000,
            "redirects": [{"from": url, "to": "y" * 200_000, "status": 302}] * 10,
            "third_party_hosts": ["h" * 1_000_000], "console_errors": [f"bad {HALF}"]}

    async def detonate(*args, **kwargs):
        return page

    monkeypatch.setattr(sandbox, "detonate", detonate)
    result = asyncio.run(sandbox.detonate_bounded(url))
    assert len(sent(result)) < 100_000
    assert result["title"] == "Sale \ufffd"
    assert (result["url"], result["screenshot"]) == (url, "x" * 3000)
    assert result.keys() == page.keys()
    assert sent(asyncio.run(sandbox.detonate_bounded(f"https://a.example/{HALF}")))

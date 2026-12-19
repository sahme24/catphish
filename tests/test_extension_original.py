"""content/original.js: the whole Gmail email, with attachment contents emptied."""

import json
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "extension" / "content" / "original.js"

EMAIL = "\r\n".join([
    "Received: from mx.example.net by mail.example.org; Tue, 15 Dec 2026 10:00:00 +0000",
    "Message-ID: <abc@example.net>", "Date: Tue, 15 Dec 2026 10:00:00 +0000",
    "From: Shop <news@example.net>", "Subject: Your order",
    'Content-Type: multipart/mixed; boundary="outer"', "",
    "--outer", 'Content-Type: multipart/alternative; boundary="inner"', "",
    "--inner", "Content-Type: text/plain", "", "Thanks for your order.",
    "--inner", "Content-Type: text/html", "", "<p>Thanks for your order.</p>",
    "--inner--",
    "--outer", 'Content-Type: application/pdf; name="invoice.pdf"',
    'Content-Disposition: attachment; filename="invoice.pdf"',
    "Content-Transfer-Encoding: base64", "", "SECRETPDFBYTES", "",
    "--outer", "Content-Type: image/png", "Content-Transfer-Encoding: base64", "",
    "SECRETIMAGEBYTES",
    "--outer--", ""])

RUN = """
globalThis.location = {origin: "https://mail.google.com", pathname: "/mail/u/1/"};
const doc = {querySelectorAll: () => [{textContent: 'var GLOBALS=[null,null,1,"a",2,"b",null,0,"x","0123abcd89"];'}],
             querySelector: () => null};
require(process.argv[1]);
const o = globalThis.CatPhishOriginal;
const input = JSON.parse(require("fs").readFileSync(0, "utf8"));
console.log(JSON.stringify({
  stripped: o.stripAttachments(input),
  delivered: o.looksDelivered(input),
  typed: o.looksDelivered("From: a@b.example\\r\\nSubject: hi\\r\\n\\r\\nhello"),
  url: o.originalUrl("#msg-f:1786430192374615", location, doc),
  bad: o.originalUrl("#msg-f:1\\" onload=", location, doc),
}));
"""


def run():
    done = subprocess.run(["node", "-e", RUN, str(SCRIPT)], input=json.dumps(EMAIL),
                          capture_output=True, text=True, timeout=30, check=True)
    return json.loads(done.stdout)


def test_attachment_contents_never_leave_the_browser():
    out = run()
    assert "SECRETPDFBYTES" not in out["stripped"] and "SECRETIMAGEBYTES" not in out["stripped"]
    assert 'filename="invoice.pdf"' in out["stripped"]
    assert "Thanks for your order." in out["stripped"] and "<p>Thanks" in out["stripped"]
    assert out["stripped"].startswith("Received: from mx.example.net")


def test_only_a_delivered_email_is_sent_whole():
    out = run()
    assert out["delivered"] is True and out["typed"] is False


def test_the_original_is_asked_of_gmail_for_this_message_only():
    out = run()
    assert out["url"] == ("https://mail.google.com/mail/u/1/?view=om"
                          "&permmsgid=msg-f%3A1786430192374615&ik=0123abcd89")
    assert out["bad"] == ""


# ---- crafted emails: nothing but readable text and headers may leave -------

STRIP = """
require(process.argv[1]);
const emails = JSON.parse(require("fs").readFileSync(0, "utf8"));
console.log(JSON.stringify(emails.map((e) => globalThis.CatPhishOriginal.stripAttachments(e))));
"""

TOP = ["Received: from mx.example.net by mail.example.org; Tue, 15 Dec 2026 10:00:00 +0000",
       "Message-ID: <x@example.net>", "Date: Tue, 15 Dec 2026 10:00:00 +0000",
       "From: Shop <news@example.net>", "To: me@example.org", "Subject: Hello"]


def mail(*lines):
    return "\r\n".join([*TOP, *lines, ""])


def strip(*emails):
    done = subprocess.run(["node", "-e", STRIP, str(SCRIPT)], input=json.dumps(list(emails)),
                          capture_output=True, text=True, timeout=30, check=True)
    return json.loads(done.stdout)


def decoded(raw):
    """Every body as a mail program would read it, after the stripping."""
    import email
    from email import policy

    msg = email.message_from_string(raw, policy=policy.compat32)
    out = []
    for part in msg.walk():
        payload = part.get_payload(decode=True)
        if payload:
            out.append(payload.decode("latin-1"))
    return "\n".join(out)


def leaks(raw, secret="SECRET"):
    return secret in raw or secret in decoded(raw)


def test_text_attachments_and_named_parts_are_emptied():
    cases = [
        ("Content-Type: text/csv", "", "name,card\r\nSECRET,4111"),
        ("Content-Type: text/calendar; method=REQUEST", "", "BEGIN:VCALENDAR\r\nSUMMARY:SECRET"),
        ("Content-Type: text/vcard", "", "BEGIN:VCARD\r\nFN:SECRET"),
        # Apple Mail: inline, but with a file name.
        ("Content-Type: text/plain", 'Content-Disposition: inline; filename="notes.txt"', "SECRET notes"),
        ('Content-Type: text/plain; name="notes.txt"', "", "SECRET notes"),
        ("Content-Type: text/plain", "Content-Disposition: inline; filename*=UTF-8''notes.txt", "SECRET"),
        ("Content-Type: text/plain", "Content-Disposition: attachment", "SECRET"),
        ("Content-Type: application/octet-stream", "", "SECRET"),
    ]
    for ctype, disp, body in cases:
        part = [ctype] + ([disp] if disp else [])
        raw = strip(mail('Content-Type: multipart/mixed; boundary="b"', "", "--b",
                         "Content-Type: text/plain", "", "Hi there.", "--b", *part, "", body, "--b--"))[0]
        assert not leaks(raw), (ctype, disp, raw)
        assert "Hi there." in raw and ctype in raw


def test_plain_and_html_bodies_stay_readable():
    raw = strip(mail('Content-Type: multipart/alternative; boundary="b"', "", "--b",
                     "Content-Type: text/plain; charset=utf-8", "Content-Transfer-Encoding: quoted-printable", "",
                     "Caf=C3=A9 =3D good, and a long line " + "word " * 30 + "end",
                     "--b", "Content-Type: text/html", "Content-Transfer-Encoding: base64", "",
                     "PHA+UGxlYXNlIHZlcmlmeSB5b3VyIGFjY291bnQ8L3A+", "--b--"))[0]
    text = decoded(raw)
    assert "Café = good".encode().decode("latin-1") in text and "word " * 30 + "end" in text
    assert "<p>Please verify your account</p>" in text


def test_data_uris_are_removed_from_html():
    html = ('<p>Pay now</p><img src="data:image/png;base64,SECRETPNG\r\n  SECRETMORE">'
            '<div style="background:url(data:image/gif;base64,SECRETGIF)"></div>'
            '<img src="data&colon;image/png;base64,SECRETENT">'
            '<img src=\'data&#58;image/png;base64&#44;SECRETNUM\'>')
    import base64
    import quopri

    plain = mail("Content-Type: text/html", "", html)
    qp = mail("Content-Type: text/html", "Content-Transfer-Encoding: quoted-printable", "",
              quopri.encodestring(html.encode()).decode())
    b64 = mail("Content-Type: text/html", "Content-Transfer-Encoding: base64", "",
               base64.encodebytes(html.encode()).decode())
    for raw in strip(plain, qp, b64):
        assert not leaks(raw), raw
        assert "<p>Pay now</p>" in decoded(raw)


def test_uuencoded_and_written_out_files_are_removed_from_text():
    uu = ["Before the file.", "begin 644 SECRET.exe", "M4V5C<F5T(&9I;&4@8V]N=&5N=',@SECRET", "`", "end", "After the file."]
    open_ended = ["Before.", "begin 600 x.bin", "MSECRETSECRET"]
    blob = ["Here it is:", *(["QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAx"] * 6),
            "U0VDUkVU", "Thanks."]
    one, two, three = strip(mail("", *uu), mail("", *open_ended), mail("", *blob))
    assert "Before the file." in one and "After the file." in one and "M4V5C" not in one
    assert "begin 644 SECRET.exe" in one          # the name stays, like an attachment's
    assert "MSECRET" not in two and "Before." in two
    assert "QUJDREVG" not in three and "Thanks." in three


def test_what_cannot_be_read_for_certain_is_dropped():
    secret_part = ["Content-Type: text/plain", "", "SECRET in a part"]
    cases = {
        # The inner boundary starts with the outer one.
        "nested prefix": mail('Content-Type: multipart/mixed; boundary="b"', "", "--b",
                              'Content-Type: multipart/mixed; boundary="b1"', "", "--b1", *secret_part,
                              "--b1--", "--b--"),
        # A boundary written inside another parameter's quotes.
        "hidden boundary": mail('Content-Type: multipart/mixed; x="a; boundary=fake"; boundary="real"', "",
                                "--real", "Content-Type: text/plain", "", "Visible.",
                                "--fake", "Content-Type: application/pdf", "", "SECRETPDF", "--real--"),
        # An embedded email in base64.
        "coded rfc822": mail('Content-Type: multipart/mixed; boundary="b"', "", "--b",
                             "Content-Type: message/rfc822", "Content-Transfer-Encoding: base64", "",
                             "U0VDUkVUIG1lc3NhZ2U=", "--b--"),
        "two content types": mail("Content-Type: application/pdf", "Content-Type: text/plain", "", "SECRET"),
        "comment in type": mail("Content-Type: text/plain (SECRET is text)", "", "SECRET"),
        "open quote": mail('Content-Type: multipart/mixed; boundary="b', "", "--b", *secret_part, "--b--"),
        "no boundary": mail("Content-Type: multipart/mixed", "", "--b", *secret_part, "--b--"),
        "2231 boundary": mail("Content-Type: multipart/mixed; boundary*=''b", "", "--b", *secret_part, "--b--"),
        "unknown coding": mail("Content-Type: text/plain", "Content-Transfer-Encoding: x-uuencode", "", "SECRET"),
        "bad base64": mail("Content-Type: text/plain", "Content-Transfer-Encoding: base64", "", "SECRET!!"),
        "utf-7": mail("Content-Type: text/html; charset=utf-7", "", "+ADw-img src+AD0-SECRET"),
        "preamble": mail('Content-Type: multipart/mixed; boundary="b"', "", "SECRET preamble", "--b",
                         "Content-Type: text/plain", "", "Visible.", "--b--", "SECRET epilogue"),
        "broken part header": mail('Content-Type: multipart/mixed; boundary="b"', "", "--b",
                                   "this is not a header", "Content-Type: text/plain", "", "SECRET", "--b--"),
    }
    names = list(cases)
    for name, raw in zip(names, strip(*cases.values())):
        assert not leaks(raw.replace("SECRET is text", "")), (name, raw)
        assert raw.startswith("Received: from mx.example.net"), name
    # Read either way, the PDF could be an attachment: the whole part goes.
    assert "SECRETPDF" not in strip(cases["hidden boundary"])[0]


def test_bcc_never_leaves_the_browser():
    raw = strip("\r\n".join([*TOP, "Cc: team@example.org", "Bcc: SECRET@example.org,", " SECRET2@example.org",
                             "Resent-Bcc: SECRET3@example.org", "BCC : SECRET4@example.org",
                             'Content-Type: multipart/mixed; boundary="b"', "", "--b",
                             "Content-Type: message/rfc822", "", "Bcc: SECRET5@example.org", "Subject: inner", "",
                             "Inner text.", "--b--", ""]))[0]
    assert "SECRET" not in raw
    assert "Cc: team@example.org" in raw and "To: me@example.org" in raw and "Inner text." in raw


def test_second_review_cases_send_nothing_private():
    import base64

    pay = "SECRETATTACHMENTPAYLOAD" * 20
    p64 = base64.b64encode(pay.encode()).decode()

    def chunks(text, n):
        return [text[i:i + n] for i in range(0, len(text), n)]

    utf16 = base64.b64encode(f'<img src="data:image/png;base64,{p64}">'.encode("utf-16-le")).decode()
    cases = {
        "scheme split by a line break": (mail("Content-Type: text/html", "", '<img src="da',
                                              "ta:image/png;base64,", *chunks(p64, 39), '">'), p64[40:78]),
        "scheme letter as a reference": (mail("Content-Type: text/html", "",
                                              f'<img src="d&#97;ta:image/png;base64,{p64}">'), p64[:60]),
        "CSS escape": (mail("Content-Type: text/html", "",
                            f'<div style="background:url(dat\\61:image/png;base64,{p64})">'), p64[:60]),
        "39-character base64 lines": (mail("Content-Type: text/plain", "", *chunks(p64, 39)), p64[39:78]),
        "base64 words of 50": (mail("Content-Type: text/plain", "", " ".join(chunks(p64, 50))), p64[50:100]),
        "UTF-16 by another name": (mail("Content-Type: text/html; charset=ISO-10646-UCS-2",
                                        "Content-Transfer-Encoding: base64", "", utf16), utf16[:40]),
        "EBCDIC": (mail("Content-Type: text/plain; charset=IBM037", "", "SECRET"), "SECRET"),
        "boundary with more after it": (mail('Content-Type: multipart/mixed; boundary="b"', "", "--b",
                                             "Content-Type: text/plain", "", "hi", "--b junk",
                                             "Content-Type: application/pdf; name=a.pdf", "", "SECRETJUNK",
                                             "--b--"), "SECRETJUNK"),
        "indented boundary": (mail('Content-Type: multipart/mixed; boundary="b"', "", "--b",
                                   "Content-Type: text/plain", "", "hi", " --b",
                                   "Content-Type: application/pdf; name=a.pdf", "", "SECRETINDENT", "--b--"),
                              "SECRETINDENT"),
        "bare CR before Bcc": (mail("Subject: hi\rBcc: SECRETBCC@example.org", "Content-Type: text/plain", "", "x"),
                               "SECRETBCC"),
        "X-Bcc and Original-Bcc": (mail("X-Bcc: SECRETXBCC@x", "X-Original-Bcc: SECRETXBCC2@x",
                                        "Content-Type: text/plain", "", "x"), "SECRETXBCC"),
        "base64 with no type": (mail('Content-Type: multipart/mixed; boundary="b"', "", "--b",
                                     "Content-Transfer-Encoding: base64", "",
                                     base64.b64encode(b"%PDF-1.7 SECRETRAWPDF \x00\x01").decode(), "--b--"),
                                base64.b64encode(b"%PDF-1.7 SECRETRAWPDF").decode()[:16]),
    }
    outs = strip(*(raw for raw, _ in cases.values()))
    for (name, (_, secret)), out in zip(cases.items(), outs):
        assert secret not in out and "SECRET" not in decoded(out), (name, out[-400:])


def test_links_and_words_around_files_stay():
    link = "https://news.example.com/track/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQrStUvWxYz?id=42"
    html = (f'<p>Your data: is safe. <a href="{link}">Read</a></p>'
            '<img src="data:image/png;base64,AAAA"> after the picture')
    out = strip(mail("Content-Type: text/html", "", html), mail("Content-Type: text/plain", "", f"See {link} now"))
    assert link in out[0] and "Your data: is safe." in out[0] and "after the picture" in out[0]
    assert "AAAA" not in out[0] and f"See {link} now" in out[1]


def test_a_hostile_original_cannot_hold_up_gmail():
    run_timed = """
require(process.argv[1]);
const o = globalThis.CatPhishOriginal;
const top = "Received: a\\r\\nMessage-ID: <a@b>\\r\\nDate: x\\r\\n";
const n = 2000000;   // the largest original that is read
const bodies = {
  base64_words: "Content-Type: text/plain\\r\\n\\r\\n" + ("A".repeat(199) + " ").repeat(n / 200),
  long_lines: "Content-Type: text/plain\\r\\n\\r\\n" + ("A".repeat(45) + "\\r\\n").repeat(3).concat("x\\r\\n").repeat(n / 142),
  data_tokens: "Content-Type: text/html\\r\\n\\r\\n" + "data:x ".repeat(n / 7),
  open_tags: "Content-Type: text/html\\r\\n\\r\\n" + "<a data&#x3a ".repeat(n / 13),
  quoted_printable: "Content-Type: text/html\\r\\nContent-Transfer-Encoding: quoted-printable\\r\\n\\r\\n" + "=C3=A9".repeat(n / 6),
  tiny_parts: 'Content-Type: multipart/mixed; boundary="b"\\r\\n\\r\\n' + "--b\\r\\nContent-Type: text/plain\\r\\n\\r\\nx\\r\\n".repeat(n / 36),
  headers: "X-A: b\\r\\n".repeat(n / 8) + "\\r\\nhi",
};
const out = {};
for (const [name, body] of Object.entries(bodies)) {
  const start = performance.now();
  o.stripAttachments(top + body);
  out[name] = performance.now() - start;
}
console.log(JSON.stringify(out));
"""
    done = subprocess.run(["node", "-e", run_timed, str(SCRIPT)], capture_output=True, text=True,
                          timeout=120, check=True)
    times = json.loads(done.stdout)
    # Base64 words made the old pattern backtrack: over 2 s at 1.4 MB, about
    # 0.05 s now. The rest are linear and about 1 s at most on a laptop; the
    # budgets leave room for a slow CI runner.
    assert times["base64_words"] < 1000, times
    assert all(ms < 3000 for ms in times.values()), times


def test_an_original_over_the_limit_is_never_read():
    run_fetch = """
globalThis.location = {origin: "https://mail.google.com", pathname: "/mail/u/0/"};
globalThis.document = {querySelectorAll: () => [], querySelector: () => null};
require(process.argv[1]);
const o = globalThis.CatPhishOriginal;
const good = "Received: a\\r\\nMessage-ID: <a@b>\\r\\nDate: x\\r\\nContent-Type: text/plain\\r\\n\\r\\nhi\\r\\n";
const serve = (body) => async () => ({ ok: true, headers: { get: () => "text/plain" }, text: async () => body });
(async () => {
  const out = [];
  for (const body of [good, good + "a b\\r\\n".repeat(2000000 / 5)]) {
    globalThis.fetch = serve(body);
    out.push(await o.fetchGmail("#msg-f:1786430192374615"));
  }
  console.log(JSON.stringify(out));
})();
"""
    done = subprocess.run(["node", "-e", run_fetch, str(SCRIPT)], capture_output=True, text=True,
                          timeout=60, check=True)
    small, big = json.loads(done.stdout)
    assert small.startswith("Received: a") and big == ""

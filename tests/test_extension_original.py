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

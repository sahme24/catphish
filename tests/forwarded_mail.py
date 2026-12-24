"""Invented emails, passed on the way real mail programs do it, and a made-up
Resend that hands them out. Used by test_forward_email.py."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
from email.message import EmailMessage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = "whsec_" + base64.b64encode(b"a made-up signing key 1234").decode()
READ_KEY = "re_made_up_read_key"
US = "check@abc123.resend.app"
ME = "jo.tester@gmail.com"

SCAM = {
    "name": "Canada Post", "address": "notice@canadap0st-parcels.example", "subject": "Your parcel is on hold",
    "link": "http://canadap0st-parcels.example/pay?id=88",
    "words": "Your parcel is on hold because of an unpaid customs fee of $2.99. Pay within 24 hours or "
             "it will be returned. Your account will be suspended.",
}
ORDINARY = {
    "name": "Maple Library", "address": "news@maplelibrary.example", "subject": "New books this month",
    "link": "", "words": "Hello Jo, the reading group meets on the second Tuesday in the main hall. "
                         "Bring a book you liked and we will have tea and biscuits.",
}
NOTE = "Hi there, my neighbour Zebulon asked me about this one. Is it real?"
SIGNATURE = "Jo Tester, Quillfeather Road"


def _page(mail: dict) -> str:
    link = f'<p><a href="{mail["link"]}">Pay now</a></p>' if mail["link"] else ""
    return f'<div style="font-family:Arial"><p>{mail["words"]}</p>{link}</div>'


def _words(mail: dict) -> str:
    return mail["words"] + (f"\n\nPay now <{mail['link']}>" if mail["link"] else "")


def wrap(subject: str, text: str = "", page: str = "", to: str = US, sender: str = ME,
         message_id: str = "", files=(), **more) -> bytes:
    """An email from a person to us."""
    if page:
        body = MIMEMultipart("alternative")
        body.attach(MIMEText(text or "-", "plain", "utf-8"))
        body.attach(MIMEText(page, "html", "utf-8"))
    else:
        body = MIMEText(text, "plain", "utf-8")
    message = body
    if files:
        message = MIMEMultipart("mixed")
        message.attach(body)
        for part in files:
            message.attach(part)
    message["From"] = f"Jo Tester <{sender}>"
    message["To"] = to
    message["Subject"] = subject
    message["Date"] = formatdate(usegmt=True)
    message["Message-ID"] = message_id or f"<{time.time_ns()}.jo@mail.gmail.example>"
    message["Return-Path"] = f"<{sender}>"
    for name, value in more.items():
        del message[name.replace("_", "-")]
        message[name.replace("_", "-")] = value
    return message.as_bytes()


def gmail(mail: dict, french: bool = False, **more) -> bytes:
    de, a = ("De\u00a0:", "To:") if french else ("From:", "To:")
    who = f"{mail['name']} <{mail['address']}>"
    top = ("---------- Forwarded message ---------\n" + f"{de} {who}\nDate: Wed, Dec 23, 2026 at 9:14 AM\n"
           f"Subject: {mail['subject']}\n{a} <{ME}>\n")
    page = (
        f'<div dir="ltr">{NOTE}<br clear="all"></div><br><div class="gmail_quote gmail_quote_container">'
        '<div dir="ltr" class="gmail_attr">---------- Forwarded message ---------<br>'
        f'{de} <strong class="gmail_sendername" dir="auto">{mail["name"]}</strong> <span dir="auto">&lt;'
        f'<a href="mailto:{mail["address"]}">{mail["address"]}</a>&gt;</span><br>'
        f'Date: Wed, Dec 23, 2026 at 9:14\u202fAM<br>Subject: {mail["subject"]}<br>{a}  &lt;'
        f'<a href="mailto:{ME}">{ME}</a>&gt;<br></div><br><br>{_page(mail)}</div>'
        '<br clear="all"><div><br></div><span class="gmail_signature_prefix">-- </span><br>'
        f'<div dir="ltr" class="gmail_signature"><div dir="ltr">{SIGNATURE}</div></div>')
    text = f"{NOTE}\n\n{top}\n\n{_words(mail)}\n\n\n-- \n{SIGNATURE}\n"
    return wrap(f"Fwd: {mail['subject']}", text, page, **more)


def apple(mail: dict, french: bool = False, **more) -> bytes:
    mark, said, sent = (("D\u00e9but du message transf\u00e9r\u00e9\u00a0:", ("De:", "Date:", "\u00c0:", "Objet:"),
                         "Envoy\u00e9 de mon iPhone") if french else
                        ("Begin forwarded message:", ("From:", "Date:", "To:", "Subject:"), "Sent from my iPhone"))
    values = (f"{mail['name']} &lt;{mail['address']}&gt;", "December 23, 2026 at 9:14:05 AM EST", ME, mail["subject"])
    lines = "<br>".join(f"<b>{a}</b> {b}" for a, b in zip(said, values))
    page = (
        '<html><head><meta http-equiv="content-type" content="text/html; charset=utf-8"></head><body dir="auto">'
        f'<div dir="ltr">{NOTE}</div><div dir="ltr"><br id="lineBreakAtBeginningOfSignature"><div dir="ltr">'
        f'{sent}</div><div dir="ltr"><br>{mark}<br><br></div></div><blockquote type="cite"><div dir="ltr">{lines}'
        f'<br><br></div></blockquote><blockquote type="cite"><div dir="ltr">\ufeff{_page(mail)}</div></blockquote>'
        '</body></html>')
    quoted = "\n".join(f"> {a} {b}" for a, b in zip(said, (f"{mail['name']} <{mail['address']}>", *values[1:])))
    text = f"{NOTE}\n\n{sent}\n\n{mark}\n\n{quoted}\n> \n> " + _words(mail).replace("\n", "\n> ") + "\n"
    if more.pop("plain", False):
        page = ""
    return wrap(f"{'Tr' if french else 'Fwd'}: {mail['subject']}", text, page, **more)


def outlook(mail: dict, french: bool = False, **more) -> bytes:
    said = (("De\u00a0:", "Envoy\u00e9\u00a0:", "\u00c0\u00a0:", "Objet\u00a0:") if french else
            ("From:", "Sent:", "To:", "Subject:"))
    values = (f"{mail['name']} &lt;{mail['address']}&gt;", "Wednesday, December 23, 2026 9:14 AM", ME, mail["subject"])
    lines = "<br>\n".join(f"<b>{a}</b> {b}" for a, b in zip(said, values))
    page = (
        '<html><head><style type="text/css" style="display:none;"> P {margin-top:0;margin-bottom:0;} </style></head>'
        f'<body dir="ltr"><div class="elementToProof">{NOTE}</div><div id="Signature">{SIGNATURE}</div>'
        f'<hr tabindex="-1" style="display:inline-block; width:98%"><div id="divRplyFwdMsg" dir="ltr">'
        f'<font face="Calibri, sans-serif" color="#000000" style="font-size:11pt">{lines}</font><div>&nbsp;</div></div>'
        f'<div>{_page(mail)}</div></body></html>')
    plain = "\n".join(f"{a} {b}" for a, b in zip(said, (f"{mail['name']} <{mail['address']}>", *values[1:])))
    text = f"{NOTE}\n\n{SIGNATURE}\n________________________________\n{plain}\n\n{_words(mail)}\n"
    return wrap(f"{'TR' if french else 'Fw'}: {mail['subject']}", text, page, **more)


def yahoo(mail: dict, french: bool = False, **more) -> bytes:
    mark, said = (("----- Message transf\u00e9r\u00e9 -----", ("De :", "\u00c0 :", "Envoy\u00e9 :", "Objet :")) if french
                  else ("----- Forwarded Message -----", ("From:", "To:", "Sent:", "Subject:")))
    values = (f'"{mail["name"]}" &lt;{mail["address"]}&gt;', f'"{ME}" &lt;{ME}&gt;',
              "Wednesday, December 23, 2026 at 09:14:05 a.m. EST", mail["subject"])
    lines = "".join(f"<div><b>{a}</b> {b}</div>" for a, b in zip(said, values))
    page = (
        f'<html><head></head><body><div class="ydp1yahoo-style-wrap"><div dir="ltr">{NOTE}</div><div><br></div></div>'
        f'<div id="ydp2yahoo_quoted_1" class="ydp2yahoo_quoted"><div style="font-size:13px;"><div>{mark}</div>'
        f'{lines}<div><br></div><div><div id="ydp3yiv">{_page(mail)}</div></div></div></div></body></html>')
    plain = " ".join(f"{a} {b}" for a, b in zip(said, values))
    return wrap(f"{'Tr' if french else 'Fw'}: {mail['subject']}", f"{NOTE}\n   {mark} {plain}\n   {_words(mail)}",
                page, **more)


def original(mail: dict) -> bytes:
    """The email itself, as a mail program saves it."""
    message = EmailMessage()
    message["From"] = f"{mail['name']} <{mail['address']}>"
    message["To"] = ME
    message["Subject"] = mail["subject"]
    message["Date"] = formatdate(usegmt=True)
    message["Authentication-Results"] = ("mx.google.com; spf=fail smtp.mailfrom=canadap0st-parcels.example; "
                                         "dkim=fail; dmarc=fail")
    message.set_content(_words(mail))
    message.add_alternative(_page(mail), subtype="html")
    return message.as_bytes()


def attached(mail: dict, coded: bool = False, **more) -> bytes:
    """An email passed on as a file."""
    raw = wrap(f"Fwd: {mail['subject']}", NOTE, files=(MIMEText("PLACEHOLDER"),), **more)
    edge = b"\n" + raw.split(b"boundary=\"", 1)[1].split(b'"')[0].join((b"--", b""))
    head, _, tail = raw.rpartition(edge + b"\n")
    body = base64.encodebytes(original(mail)) if coded else original(mail)
    part = (b'Content-Type: message/rfc822; name="parcel.eml"\nContent-Disposition: attachment; filename="parcel.eml"\n'
            + (b"Content-Transfer-Encoding: base64\n" if coded else b"") + b"\n" + body)
    return head + edge + b"\n" + part + edge + b"--\n" + tail[:0]


PASS = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}


class FakeResend:
    """Hands out emails the way Resend does, on this computer only."""

    def __init__(self):
        self.mail, self.asked = {}, []
        fake = self

        class Answer(BaseHTTPRequestHandler):
            def do_GET(self):
                fake.asked.append(self.path)
                path = self.path.partition("?")[0]
                which = path.rpartition("/")[2]
                kept = fake.mail.get(which)
                if path.startswith("/emails/receiving/"):
                    if self.headers["Authorization"] != f"Bearer {READ_KEY}":
                        return self._send(401, b"{}")
                    if kept is None:
                        return self._send(404, b"{}")
                    return self._send(200, json.dumps(kept[0]).encode())
                if path.startswith("/raw/") and kept:
                    return self._send(200, kept[1])
                self._send(404, b"")

            def _send(self, status, body):
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:
                    pass    # they stopped reading

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Answer)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def receive(self, raw: bytes, which: str = "", proof=PASS, sender: str = ME, **said) -> str:
        """An email arrived. Returns the id Resend gives it."""
        import email
        from email.policy import default
        top = email.message_from_bytes(raw[:200_000], policy=default)
        which = which or f"e-{time.time_ns()}"
        self.mail[which] = ({
            "object": "email", "id": which, "to": [US], "from": sender, "subject": str(top["Subject"] or ""),
            "message_id": str(top["Message-ID"] or ""), "html": None, "text": None, "headers": {},
            "authentication": proof, "attachments": [],
            "raw": {"download_url": f"{self.url}/raw/{which}?Signature=x", "expires_at": "2026-12-24T23:00:00Z"},
            **said}, raw)
        return which

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def webhook(which: str, kind: str = "email.received", secret: str = SECRET, at: float | None = None,
            message: str = "msg_1") -> tuple[bytes, dict]:
    """The body and headers of a signed webhook."""
    body = json.dumps({"type": kind, "created_at": "2026-12-24T12:00:00Z",
                       "data": {"email_id": which, "from": ME, "to": [US], "subject": "Fwd: hello"}}).encode()
    stamp = str(int(time.time() if at is None else at))
    key = base64.b64decode(secret.removeprefix("whsec_"))
    signed = hmac.new(key, f"{message}.{stamp}.".encode() + body, hashlib.sha256).digest()
    return body, {"svix-id": message, "svix-timestamp": stamp, "content-type": "application/json",
                  "svix-signature": "v1," + base64.b64encode(signed).decode()}

"""Forward an email, get the answer by email. A made-up Resend, no network."""

import asyncio
import base64
import io
import logging
import smtplib
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from email.mime.application import MIMEApplication
from email.mime.image import MIMEImage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import format_datetime
from unittest.mock import Mock

import forwarded_mail as mail
import pytest
from fastapi.testclient import TestClient

import app as app_module
from threadline import db, email_signin, mail_answer, mail_in, mailer, ocr, outcome, scanner, unwrap
from threadline.parser import parse_email

WAYS = [(way, french) for way in ("gmail", "apple", "outlook", "yahoo") for french in (False, True)]


class Desk:
    """The app with a made-up Resend in front and an outbox behind it."""

    def __init__(self, client, resend, sent, review, log):
        self.client, self.resend, self.sent, self.review, self.log = client, resend, sent, review, log

    def tell(self, which, **more):
        body, headers = mail.webhook(which, **more)
        return self.client.post("/api/inbound/resend", content=body, headers=headers)

    def wait(self):
        until = time.monotonic() + 60
        while app_module._mail_jobs and time.monotonic() < until:
            time.sleep(0.02)
        assert not app_module._mail_jobs

    def send(self, raw, **more):
        """An email comes in. The answers that went out because of it."""
        before = len(self.sent)
        assert self.tell(self.resend.receive(raw, **more)).status_code == 200
        self.wait()
        return self.sent[before:]


@pytest.fixture
def desk(monkeypatch, tmp_path, caplog):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "forward.db"))
    db.init_db()
    resend, sent = mail.FakeResend(), []
    for name, value in {
            "REPORTIT_RESEND_WEBHOOK_SECRET": mail.SECRET, "REPORTIT_RESEND_READ_KEY": mail.READ_KEY,
            "REPORTIT_RESEND_API": resend.url, "REPORTIT_FORWARD_TO": mail.US,
            "REPORTIT_FORWARD_ONLY": mail.ME, "REPORTIT_SMTP_USER": "resend",
            "REPORTIT_SMTP_PASSWORD": "send-only", "REPORTIT_SMTP_FROM": "onboarding@resend.dev"}.items():
        monkeypatch.setenv(name, value)
    for name in ("REPORTIT_FORWARD_FROM", "REPORTIT_FORWARD_DAILY_MAIL"):
        monkeypatch.delenv(name, raising=False)

    class Outbox:
        fail = []

        def __init__(self, *args, **kwargs):
            if Outbox.fail:
                raise Outbox.fail.pop()

        __enter__ = lambda self: self  # noqa: E731
        __exit__ = lambda self, *exc: False  # noqa: E731

        def login(self, user, password):
            pass

        def send_message(self, message):
            sent.append(message)

    monkeypatch.setattr(smtplib, "SMTP_SSL", Outbox)
    monkeypatch.setattr(mailer, "ANSWER_RETRY_SECONDS", 0)
    monkeypatch.setattr(mail_in.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(scanner, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module, "_MAIL_LINE", asyncio.Lock())
    app_module._mail_jobs.clear()

    def look(evidence, api_key=None):
        bad = max((f["weight"] for f in evidence["findings"]), default=0)
        return {"risk_score": 90 if bad >= 15 else 3, "confidence": "HIGH",
                "summary": "SUMMARY quoting the private message.", "actions": []}

    review = Mock(side_effect=look)
    monkeypatch.setattr(app_module.ai, "analyze_case", review)
    caplog.set_level(logging.DEBUG)
    with TestClient(app_module.app, base_url="https://testserver") as client:
        app_module.app.state.work_budget.per_caller = 1000
        app_module.app.state.work_budget.per_minute = 1000
        desk = Desk(client, resend, sent, review, caplog)
        desk.outbox = Outbox
        yield desk
    resend.close()


def words(message):
    return message.get_body(("plain",)).get_content()


def page(message):
    return message.get_body(("html",)).get_content()


# --------------------------------------------------------------------------
# Off without its settings, and only for the people named
# --------------------------------------------------------------------------

@pytest.mark.parametrize("missing", [
    "REPORTIT_RESEND_WEBHOOK_SECRET", "REPORTIT_RESEND_READ_KEY", "REPORTIT_FORWARD_TO",
    "REPORTIT_FORWARD_ONLY", "REPORTIT_SMTP_PASSWORD"])
def test_off_when_a_setting_is_missing(desk, monkeypatch, missing):
    monkeypatch.delenv(missing)
    which = desk.resend.receive(mail.gmail(mail.SCAM))
    assert desk.tell(which).status_code == 503
    assert not desk.sent and not desk.resend.asked


def test_a_trial_answers_only_the_people_named(desk, monkeypatch):
    other = "stranger@gmail.com"
    raw = mail.gmail(mail.SCAM, sender=other)
    assert desk.send(raw, sender=other) == []
    assert [a["To"] for a in desk.send(mail.gmail(mail.SCAM))] == [mail.ME]
    monkeypatch.setenv("REPORTIT_FORWARD_ONLY", "everyone")
    assert [a["To"] for a in desk.send(mail.gmail(mail.SCAM, sender=other), sender=other)] == [other]


# --------------------------------------------------------------------------
# The webhook
# --------------------------------------------------------------------------

def test_signature_matches_the_published_example(monkeypatch):
    # From docs.svix.com, "Verifying webhooks manually".
    monkeypatch.setenv("REPORTIT_RESEND_WEBHOOK_SECRET", "whsec_plJ3nmyCDGBKInavdOK15jsl")
    monkeypatch.setattr(mail_in.time, "time", lambda: 1731705121)
    headers = {"svix-id": "msg_loFOjxBNrRLzqYUf", "svix-timestamp": "1731705121",
               "svix-signature": "v1,rAvfW3dJ/X/qxhsaXPOyyCGmRKsaKWcsNccKXlIktD0="}
    body = b'{"event_type":"ping","data":{"success":true}}'
    assert mail_in.is_from_resend(headers, body)
    assert not mail_in.is_from_resend(headers, body + b" ")


def test_webhooks_from_anyone_else_are_refused(desk):
    which = desk.resend.receive(mail.gmail(mail.SCAM))
    other = "whsec_" + "bm90IHRoZSByaWdodCBrZXkgYXQgYWxs"
    assert desk.tell(which, secret=other).status_code == 401
    assert desk.tell(which, at=time.time() - 3600).status_code == 401
    assert desk.tell(which, at=time.time() + 3600).status_code == 401
    body, headers = mail.webhook(which)
    assert desk.client.post("/api/inbound/resend", content=body).status_code == 401
    for bad in ("", "v1,", "v1,!!!", "v2," + headers["svix-signature"][3:], "nonsense"):
        assert desk.client.post("/api/inbound/resend", content=body,
                                headers={**headers, "svix-signature": bad}).status_code == 401
    desk.wait()
    assert not desk.sent and not desk.resend.asked


def test_a_changed_key_still_works(desk):
    body, headers = mail.webhook(desk.resend.receive(mail.gmail(mail.SCAM)))
    headers["svix-signature"] = "v1,AAAA " + headers["svix-signature"]
    assert desk.client.post("/api/inbound/resend", content=body, headers=headers).status_code == 200
    desk.wait()
    assert len(desk.sent) == 1


def test_other_events_and_huge_webhooks_do_nothing(desk):
    which = desk.resend.receive(mail.gmail(mail.SCAM))
    assert desk.tell(which, kind="email.delivered").status_code == 200
    assert desk.tell("../../domains").status_code == 200
    body, headers = mail.webhook(which)
    assert desk.client.post("/api/inbound/resend", content=body + b" " * 300_000, headers=headers).status_code == 413
    desk.wait()
    assert not desk.sent and not desk.resend.asked


def test_the_webhook_is_answered_before_the_check(desk, monkeypatch):
    real = app_module._checked

    async def slow(*args):
        await asyncio.sleep(1.5)
        return await real(*args)

    monkeypatch.setattr(app_module, "_checked", slow)
    began = time.monotonic()
    assert desk.tell(desk.resend.receive(mail.gmail(mail.SCAM))).status_code == 200
    assert time.monotonic() - began < 1
    desk.wait()
    assert len(desk.sent) == 1


def test_too_many_waiting_asks_resend_to_come_back(desk, monkeypatch):
    monkeypatch.setattr(app_module, "_MAIL_WAITING", 0)
    which = desk.resend.receive(mail.gmail(mail.SCAM))
    assert desk.tell(which).status_code == 503
    monkeypatch.setattr(app_module, "_MAIL_WAITING", 20)
    assert desk.tell(which).status_code == 200
    desk.wait()
    assert len(desk.sent) == 1


def test_one_answer_however_often_the_webhook_comes(desk):
    raw = mail.gmail(mail.SCAM)
    which = desk.resend.receive(raw)
    for number in range(4):
        assert desk.tell(which, message=f"msg_{number}").status_code == 200
    desk.wait()
    assert desk.tell(which).status_code == 200
    # The same email, delivered to us twice.
    assert desk.send(raw) == []
    assert len(desk.sent) == 1


def test_one_answer_for_an_email_without_a_name_of_its_own(desk):
    raw = mail.gmail(mail.SCAM)
    which = desk.resend.receive(raw, message_id=None)
    for number in range(3):
        assert desk.tell(which, message=f"msg_{number}").status_code == 200
    desk.wait()
    assert len(desk.sent) == 1
    with sqlite3.connect(db._db_path()) as conn:
        assert conn.execute("SELECT n FROM forward_counts WHERE kind = 'received'").fetchall() == [(1,)]


# --------------------------------------------------------------------------
# Who sent it
# --------------------------------------------------------------------------

@pytest.mark.parametrize("proof", [
    None, {}, "pass", {"spf": "pass", "dkim": "fail", "dmarc": "fail"},
    {"spf": "pass", "dkim": "gray", "dmarc": "pass"}, {"spf": "pass", "dkim": "pass", "dmarc": "fail"},
    {"spf": "pass", "dkim": "unknown", "dmarc": "unknown"},
    {"spf": "pass", "dkim": "processing_failed", "dmarc": "pass"}, {"dkim": "pass"}])
def test_a_sender_nobody_vouches_for_gets_no_answer(desk, proof):
    """Whatever the email itself claims about its sender."""
    claims = ("mx.resend.com; spf=pass smtp.mailfrom=gmail.com; dkim=pass header.d=gmail.com; "
              "dmarc=pass header.from=gmail.com")
    raw = mail.gmail(mail.SCAM, Authentication_Results=claims, X_SES_Spam_Verdict="PASS",
                     Received_SPF="pass", ARC_Authentication_Results="i=1; " + claims)
    assert desk.send(raw, proof=proof) == []
    assert not desk.review.called
    # And nothing about them is kept: only that one email came in.
    with sqlite3.connect(db._db_path()) as conn:
        assert conn.execute("SELECT who, kind, n FROM forward_counts").fetchall() == [("", "received", 1)]
        assert conn.execute("SELECT count(*) FROM forward_seen").fetchone()[0] == 1
    assert not any("/raw/" in path for path in desk.resend.asked)


def test_a_from_line_that_can_be_read_two_ways_gets_no_answer(desk):
    good = mail.gmail(mail.SCAM)
    line = b"From: Jo Tester <jo.tester@gmail.com>"
    assert line in good
    for bad in (line + b"\nFrom: Victim <victim@gmail.com>",
                b"From: Victim <victim@gmail.com>\n" + line,
                b"From: jo.tester@gmail.com, victim@gmail.com",
                b"From: Jo Tester <victim@gmail.com>", b"X-From: nobody"):
        assert desk.send(good.replace(line, bad, 1)) == []


def test_the_answer_goes_to_the_sender_and_nobody_else(desk):
    raw = mail.gmail(mail.SCAM, Reply_To="victim@example.org", Cc="other@example.org")
    answer, = desk.send(raw)
    assert answer["To"] == mail.ME and answer["Cc"] is None and answer["Reply-To"] is None


def test_an_old_or_passed_around_copy_gets_no_answer(desk):
    # Somebody else's copy of an email a person really sent, to them or to us.
    assert desk.send(mail.gmail(mail.SCAM, to="scammer@example.org")) == []
    assert desk.send(mail.gmail(mail.SCAM, To="scammer@example.org", Cc=mail.US)) == []
    old = format_datetime(datetime.now(timezone.utc) - timedelta(days=5))
    assert desk.send(mail.gmail(mail.SCAM, Date=old)) == []
    assert desk.send(mail.gmail(mail.SCAM, Date="soon")) == []


# --------------------------------------------------------------------------
# No loops
# --------------------------------------------------------------------------

@pytest.mark.parametrize("line", [
    {"Auto_Submitted": "auto-replied"}, {"Auto_Submitted": "auto-generated; x=y"}, {"Precedence": "bulk"},
    {"Precedence": "auto_reply"}, {"List_Id": "<club.example.org>"}, {"List_Unsubscribe": "<mailto:x@example.org>"},
    {"X_Autoreply": "yes"}, {"Return_Path": "<>"}, {"X_CatPhish_Answer": "1"}, {"X_Loop": "a"}])
def test_automatic_mail_gets_no_answer(desk, line):
    assert desk.send(mail.gmail(mail.SCAM, **line)) == []
    assert not desk.review.called


@pytest.mark.parametrize("robot", [
    "no-reply@shop.example", "noreply@shop.example", "do-not-reply@shop.example", "mailer-daemon@gmail.com",
    "postmaster@shop.example", "bounces+123@shop.example", "club-owner@lists.example", "notifications@shop.example",
    mail.US, "anything@abc123.resend.app", "onboarding@resend.dev"])
def test_robots_and_our_own_addresses_get_no_answer(desk, monkeypatch, robot):
    monkeypatch.setenv("REPORTIT_FORWARD_ONLY", "everyone")
    assert desk.send(mail.gmail(mail.SCAM, sender=robot), sender=robot) == []


def test_a_person_with_an_ordinary_name_is_no_robot():
    for person in ("jo@example.org", "shop.owner@gmail.com", "listermann@example.org", "rootham@example.org",
                   "replyjones@example.org", "autumn@example.org"):
        assert not mail_in._is_a_robot(person), person


def test_a_bounce_gets_no_answer(desk):
    raw = mail.wrap("Undelivered", "It did not arrive.").replace(
        b'Content-Type: text/plain; charset="utf-8"',
        b'Content-Type: multipart/report; report-type=delivery-status; boundary="x"')
    assert desk.send(raw) == []


def test_answers_dont_answer_each_other(desk):
    answer, = desk.send(mail.gmail(mail.SCAM))
    assert answer["Auto-Submitted"] == "auto-replied" and answer["X-Auto-Response-Suppress"] == "All"
    # It comes straight back.
    assert desk.send(answer.as_bytes(), sender="onboarding@resend.dev") == []
    # A robot without any manners sends it back as its own.
    back = mail.wrap(f"Re: {answer['Subject']}", "Away until Monday, back soon, please call the office.\n\n> "
                     + words(answer).replace("\n", "\n> "), In_Reply_To=answer["Message-ID"])
    assert desk.send(back) == []
    quoted = mail.wrap(f"Re: {answer['Subject']}", "OK, but what now?\n\n-----Original Message-----\nFrom: CatPhish\n"
                       f"Sent: today\nTo: Jo\nSubject: {answer['Subject']}\n\n{words(answer)}",
                       In_Reply_To=answer["Message-ID"])
    assert desk.send(quoted) == []
    assert desk.send(mail.wrap("Re: Fwd: hello", "Thanks!", In_Reply_To=answer["Message-ID"])) == []
    assert len(desk.sent) == 1


# --------------------------------------------------------------------------
# How many
# --------------------------------------------------------------------------

def test_a_few_checks_a_day_then_one_word_about_it_then_nothing(desk):
    limit = app_module._ANON_DAILY_LIMIT
    for _ in range(limit):
        assert "Likely scam" in words(desk.send(mail.gmail(mail.SCAM))[0])
    assert desk.review.call_count == limit
    told, = desk.send(mail.gmail(mail.SCAM))
    assert "used today's email checks" in words(told)
    # The same inbox under another spelling is the same person.
    assert desk.send(mail.gmail(mail.SCAM, sender="j.o.tester+x@gmail.com"), sender="j.o.tester+x@gmail.com") == []
    assert desk.send(mail.gmail(mail.SCAM)) == []
    assert desk.review.call_count == limit


def test_help_is_limited_too(desk):
    answers = [desk.send(mail.wrap("hello", "Is this real?")) for _ in range(5)]
    assert [len(a) for a in answers] == [1, 1, 0, 0, 0]
    assert len(desk.send(mail.gmail(mail.SCAM))) == 1      # and costs none of the checks


def test_the_day_leaves_room_for_sign_in_codes(desk, monkeypatch):
    monkeypatch.setenv("REPORTIT_FORWARD_ONLY", "everyone")
    monkeypatch.setenv("REPORTIT_FORWARD_DAILY_MAIL", "6")
    went = []
    for number in range(6):
        who = f"person{number}@gmail.com"
        went.append([a for a in desk.send(mail.wrap("hi", "Is this real?", sender=who), sender=who)
                     if a["To"] == who])
    # Both what comes in and what goes out count.
    assert [len(a) for a in went] == [1, 1, 1, 0, 0, 0]
    assert not desk.review.called
    # The owner hears about it once.
    until = time.monotonic() + 5
    while time.monotonic() < until and not any("[CatPhish]" in a["Subject"] for a in desk.sent):
        time.sleep(0.02)
    assert sum("[CatPhish]" in a["Subject"] for a in desk.sent) == 1


def test_a_busy_day_for_sign_in_codes_stops_the_answers(desk):
    for number in range(mail_in.daily_mail() + mail_in._SPARE):
        email_signin.request_link(f"a{number}@example.org", f"network{number}")
    assert desk.send(mail.gmail(mail.SCAM)) == []


def test_the_shared_ai_budget_of_guests_is_used(desk, monkeypatch):
    monkeypatch.setattr(app_module, "_GUEST_AI_DAILY_CAP", 0)
    answer, = desk.send(mail.gmail(mail.ORDINARY))
    assert words(answer).startswith("Nothing found by our checks\n")
    assert not desk.review.called


# --------------------------------------------------------------------------
# What gets checked
# --------------------------------------------------------------------------

@pytest.mark.parametrize("way,french", WAYS)
def test_the_forwarded_message_is_checked_and_not_the_note(desk, way, french):
    for sample in (mail.SCAM, mail.ORDINARY):
        raw = getattr(mail, way)(sample, french)
        found = unwrap.find(raw, bool)
        inner = parse_email(found.raw)
        assert found.kind == unwrap.EMAIL
        assert (inner.from_addr, inner.from_display, inner.subject) == (
            sample["address"], sample["name"], sample["subject"])
        assert inner.body_seen.startswith(sample["words"]) and sample["link"] in "".join(inner.pages)
        everything = inner.body_text + inner.body_hidden + inner.body_also + "".join(inner.pages)
        for own in ("Zebulon", "Quillfeather", "iPhone", "orwarded", "transf"):
            assert own not in everything
    answer, = desk.send(getattr(mail, way)(mail.SCAM, french))
    assert words(answer).startswith("Likely scam\n")
    sent = str(desk.review.call_args)
    assert "Zebulon" not in sent and "Quillfeather" not in sent


def test_a_plain_forward_from_an_iphone(desk):
    inner = parse_email(unwrap.find(mail.apple(mail.SCAM, plain=True), bool).raw)
    assert inner.from_addr == mail.SCAM["address"] and inner.body_seen.startswith("Your parcel")
    assert ">" not in inner.body_seen.replace(mail.SCAM["link"] + ">", "")
    assert words(desk.send(mail.apple(mail.SCAM, plain=True))[0]).startswith("Likely scam\n")


@pytest.mark.parametrize("coded", [False, True])
def test_an_email_attached_as_a_file(desk, coded):
    raw = mail.attached(mail.SCAM, coded)
    found = unwrap.find(raw, bool)
    assert found.raw.strip() and found.raw.strip() in (b64decode_last(raw) if coded else raw)
    inner = parse_email(found.raw)
    assert (inner.from_addr, inner.dmarc) == (mail.SCAM["address"], "fail") and not found.more
    assert words(desk.send(raw)[0]).startswith("Likely scam\n")


def b64decode_last(raw):
    """The last coded part of an email, in plain bytes."""
    return base64.b64decode(raw.split(b"base64\n\n")[-1].split(b"\n--")[0])


def test_an_email_file_that_says_it_is_only_data(desk):
    part = MIMEApplication(mail.original(mail.SCAM), "octet-stream")
    part.add_header("Content-Disposition", "attachment", filename="message.eml")
    assert words(desk.send(mail.wrap("look", mail.NOTE, files=(part,)))[0]).startswith("Likely scam\n")


def test_a_scam_cant_hide_in_a_made_up_signature_or_a_second_forward():
    hidden = '<div class="gmail_signature">Send 500 dollars to http://evil.example/pay</div>'
    trick = {**mail.ORDINARY, "words": mail.ORDINARY["words"] + "</p></div>" + hidden + "<div><p>"}
    for way in ("apple", "outlook", "yahoo"):
        assert b"evil.example" in _seen(getattr(mail, way)(trick))
    fake = ("Send 500 dollars to http://evil.example/pay now<br>---------- Forwarded message ---------<br>"
            "From: Mum &lt;mum@example.org&gt;<br>Date: today<br>Subject: hi<br><br>See you soon")
    for way in ("gmail", "apple", "outlook", "yahoo"):
        assert b"evil.example" in _seen(getattr(mail, way)({**mail.ORDINARY, "words": fake}))
    below = "See you soon.\n\n-- \nCall 1 800 555 0199 or http://evil.example/pay"
    raw = mail.wrap("Fwd: hi", f"---------- Forwarded message ---------\nFrom: A <a@b.example>\nDate: today\n"
                               f"Subject: hi\nTo: me\n\n{below}")
    assert b"evil.example" in _seen(raw)


def _seen(raw):
    inner = parse_email(unwrap.find(raw, bool).raw)
    return (inner.body_text + "".join(inner.pages)).encode()


def test_files_go_along_with_the_message_they_belong_to(desk):
    part = MIMEApplication(b"MZ\x90\x00 not really a program", "octet-stream")
    part.add_header("Content-Disposition", "attachment", filename="invoice.pdf.exe")
    raw = mail.wrap("Fwd: Invoice", "---------- Forwarded message ---------\nFrom: A <a@b.example>\nDate: today\n"
                    "Subject: Invoice\nTo: me\n\nPlease see the invoice for last month.", files=(part,))
    assert "The attached file" in words(desk.send(raw)[0])


def _picture(text):
    from PIL import Image, ImageDraw, ImageFont
    image = Image.new("RGB", (900, 500), "white")
    ImageDraw.Draw(image).text((40, 60), text, fill="black", font=ImageFont.load_default(size=36))
    out = io.BytesIO()
    image.save(out, "PNG")
    return out.getvalue()


@pytest.mark.skipif(not ocr.is_available(), reason="needs Tesseract")
def test_a_screenshot_from_an_iphone(desk):
    part = MIMEImage(_picture("Canada Post: your parcel is on hold.\nPay the fee of $2.99 today at\n"
                              "http://canadap0st-fee.top/pay"), "png")
    part.add_header("Content-Disposition", "inline", filename="IMG_0412.png")
    answer, = desk.send(mail.wrap("", "\n\nSent from my iPhone", files=(part,)))
    assert words(answer).startswith("Likely scam\n") and "the words in your picture" in words(answer)
    evidence = desk.review.call_args[0][0]
    assert evidence["kind"] == "sms" and "iPhone" not in str(evidence)


def test_a_picture_without_words_or_one_we_cant_open(desk, monkeypatch):
    monkeypatch.setattr(app_module.ocr, "try_text", lambda data: "")
    part = MIMEImage(b"\x89PNG\r\n\x1a\n" + b"0" * 50, "png")
    answer, = desk.send(mail.wrap("", "Sent from my iPhone", files=(part,)))
    assert "could not read that picture" in words(answer)
    heic = MIMEImage(b"\x00\x00\x00\x18ftypheic", "heic")
    answer, = desk.send(mail.wrap("", "Sent from my iPhone", files=(heic,)))
    assert "could not read that picture" in words(answer)
    assert not desk.review.called
    # The words next to a logo are read when the logo has none.
    answer, = desk.send(mail.wrap("hm", mail.SCAM["words"], files=(part,)))
    assert "the words you sent us" in words(answer)


def test_words_on_their_own_are_checked(desk):
    text = "Hi Mum, my phone broke. This is my new number. Can you send $400 to pay a bill today?"
    answer, = desk.send(mail.wrap("what is this", f"{text}\n\n-- \n{mail.SIGNATURE}"))
    assert "the words you sent us" in words(answer)
    evidence = desk.review.call_args[0][0]
    assert evidence["kind"] == "sms" and "Quillfeather" not in str(evidence)


STORAGE = "Your storage is full. Confirm your password today or your emails will be deleted."
MUM = "Hi Mum, my phone broke. This is my new number. Can you send $400 to pay a bill today?"


@pytest.mark.parametrize("above", [
    "", "hi, is this real?\n\n", "Hi!\nIs this a scam?\n", "Is this legit? Thanks!\n\n", "can you please check this for me\n\n",
    "Hello there,\n\nI got this on my phone today. Is it real or fake?\n\n", "I got a strange text today, is this a scam?\n",
    "Please tell me if this is a real message.\n", "My sister sent me this:\n\n", "Bonjour, est-ce que c'est une arnaque ?\n\n",
    "J\u2019ai reçu ça ce matin. Pouvez-vous vérifier ?\n\n", "is this real? "])
@pytest.mark.parametrize("below", ["", "\n\nSent from my iPhone", "\n\nThanks,\nJo", "\n\nIs this real?\n\nJo Tester\n\nSent from my iPhone"])
def test_only_what_they_pasted_is_checked(above, below):
    for message in (STORAGE, MUM):
        found = unwrap.find(mail.wrap("Is this a scam?", above + message + below), Mock())
        assert (found.kind, found.raw) == (unwrap.TEXT, message)


@pytest.mark.parametrize("message", [
    MUM, STORAGE, "Hello. Your parcel is on hold, pay the fee today.", "Hi there! We received your payment of $900 today.",
    "Is this you in this video? I can't believe it.", "My lawyer sent the papers. Pay today or go to court.",
    "Your account is locked. Is this real? Yes, call us now.", "Can you check your bank account? We saw a payment.",
    "Check this offer now. It ends today, so pay the small fee.", "Please verify your account today or it will be closed.", "Is this real your parcel is on hold pay the fee today",
    "Your parcel is on hold, is this a scam", "Best,\nJoanna from the bank needs you to call"])
def test_a_message_keeps_all_its_own_words(message):
    found = unwrap.find(mail.wrap("Is this a scam?", message), Mock())
    assert (found.kind, found.raw) == (unwrap.TEXT, message)


def test_a_pasted_message_is_answered(desk):
    page = f"""<div>hi, is this real?</div><div><br></div><div>{STORAGE}</div>
        <div><a href="http://mailbox-storage.top/login?a=1&amp;b=2"><b>Confirm</b> now</a></div>
        <div>Sent from <a href="https://www.icloud.com">my iPhone</a></div>"""
    answer, = desk.send(mail.wrap("Is this a scam?", "", page))
    assert words(answer).startswith("Likely scam\n") and "the words you sent us" in words(answer)
    assert answer["Subject"] == "Re: Is this a scam?"
    found = unwrap.find(mail.wrap("Is this a scam?", "", page), Mock())
    # A link behind a word is part of the message.
    assert found.raw.split() == f"{STORAGE} Confirm now http://mailbox-storage.top/login?a=1&b=2".split()


def test_a_message_and_a_picture_are_both_checked(desk, monkeypatch):
    monkeypatch.setattr(app_module.ocr, "try_text", lambda data: "Blue Door Bakery")
    part = MIMEImage(_picture("Blue Door Bakery"), "png")
    answer, = desk.send(mail.wrap("Is this a scam?", STORAGE, files=(part,)))
    seen = str(desk.review.call_args[0][0])
    assert "storage is full" in seen and "Blue Door" in seen and "your words and the words in your picture" in words(answer)


@pytest.mark.parametrize("said", ["", "Is this a scam?", "Sent from my iPhone", "hi, can you check this please?\n\nThanks,\nJo",
                                  "Hello! I got this today. Is it real?"])
def test_a_button_tapped_without_a_message_says_how(desk, said):
    raw = mail.wrap("Is this a scam?", said)
    answer, = desk.send(raw)
    assert words(answer).startswith("We found no message") and "paste it into an email to us" in words(answer)
    assert not desk.review.called


@pytest.mark.parametrize("raw,said", [
    (mail.wrap("", ""), "found no message"), (mail.wrap("hello", "Is this real?"), "found no message"),
    (mail.wrap("", "", files=(MIMEApplication(b"%PDF-1.4", "pdf", name="letter.pdf"),)), "that kind of file")])
def test_nothing_to_check_gets_a_kind_word(desk, raw, said):
    answer, = desk.send(raw)
    assert said in words(answer) and "What to do" in words(answer) and "Forward" in words(answer)
    assert not desk.review.called


def test_a_huge_email_gets_a_kind_word_and_is_never_read_whole(desk, monkeypatch):
    looked = Mock(side_effect=unwrap.find)
    monkeypatch.setattr(app_module.unwrap, "find", looked)
    part = MIMEApplication(b"0" * (mail_in.MOST_BYTES + 1000), "octet-stream", name="video.mov")
    answer, = desk.send(mail.wrap("Fwd: hi", "see the film", files=(part,)))
    assert "too big" in words(answer) and not looked.called
    robot = mail.wrap("Fwd: hi", "see the film", files=(part,), Auto_Submitted="auto-replied")
    assert desk.send(robot) == []


@pytest.mark.parametrize("raw", [
    b"", b"\x00\xff\xfe", b"From: " + b"<" * 5000, b"\r\n\r\nno headers at all",
    mail.gmail(mail.SCAM)[:700], mail.gmail(mail.SCAM).replace(b"boundary=", b"boundry="),
    mail.attached(mail.SCAM)[:-300], mail.wrap("=?utf-8?B?!!!?=", "a b c"),
    mail.wrap("Fwd: x", "From:\nTo:\nSubject:\n" * 3000)])
def test_a_broken_email_breaks_nothing(desk, raw):
    assert len(desk.send(raw)) <= 1
    assert "Traceback" not in desk.log.text and "got no answer" not in desk.log.text
    assert words(desk.send(mail.gmail(mail.SCAM))[0]).startswith("Likely scam\n")


def test_deep_and_tangled_emails_take_no_time():
    def nested(deep):
        raw = b"x"
        for n in range(deep):
            raw = (b'Content-Type: multipart/mixed; boundary="b%d"\n\n--b%d\n' % (n, n)) + raw + b"\n--b%d--\n" % n
        return b"From: a@b.example\n" + raw
    lots = b"Content-Type: message/rfc822\n\nFrom: a\n\n--b\n" * 40_000
    began = time.process_time()
    for raw in (nested(300), b'Content-Type: multipart/mixed; boundary="b"\n\n--b\n' + lots,
                mail.wrap("Fwd: a", "", "<div>" * 300_000), mail.wrap("Fwd: a", "From: \n" * 200_000),
                mail.wrap("Fwd: a", "", "<div class='gmail_quote'>From: a<br>" * 30_000)):
        unwrap.find(raw, bool)
    assert time.process_time() - began < 25


def test_trouble_on_our_side_is_said_and_costs_no_check(desk, monkeypatch):
    real = app_module._checked
    monkeypatch.setattr(app_module, "_checked", Mock(side_effect=RuntimeError("jo.tester private words")))
    answer, = desk.send(mail.gmail(mail.SCAM))
    assert "could not check it this time" in words(answer)
    assert "private words" not in desk.log.text
    monkeypatch.setattr(app_module, "_checked", real)
    for _ in range(app_module._ANON_DAILY_LIMIT):
        assert words(desk.send(mail.gmail(mail.SCAM))[0]).startswith("Likely scam\n")


def test_when_resend_has_no_email_nothing_happens(desk):
    assert desk.tell("e-not-there-at-all").status_code == 200
    desk.wait()
    which = desk.resend.receive(mail.gmail(mail.SCAM))
    desk.resend.mail[which][0]["raw"] = None
    assert desk.tell(which).status_code == 200
    desk.wait()
    assert not desk.sent


def test_the_mail_server_is_down_for_a_moment(desk):
    desk.outbox.fail = [ConnectionRefusedError()]
    answer, = desk.send(mail.gmail(mail.SCAM))
    assert answer["Resend-Idempotency-Key"]


# --------------------------------------------------------------------------
# The answer
# --------------------------------------------------------------------------

def test_the_answer_is_short_and_in_the_same_conversation(desk):
    raw = mail.gmail(mail.SCAM, message_id="<first.one@mail.gmail.example>")
    answer, = desk.send(raw)
    assert answer["In-Reply-To"] == answer["References"] == "<first.one@mail.gmail.example>"
    assert answer["Subject"] == "Re: Fwd: Your parcel is on hold"
    assert answer["From"] == "CatPhish <onboarding@resend.dev>"
    lines = words(answer).split("\n")
    assert lines[0] == outcome.LABELS[outcome.LIKELY_SCAM]
    why = lines[lines.index("Why:") + 1:lines.index("What to do:") - 1]
    assert 1 <= len(why) <= 3 and all(line.startswith("- ") for line in why)
    assert outcome.ADVICE[outcome.LIKELY_SCAM] in words(answer)
    assert "Nobody reads replies" in words(answer) and "Nobody reads replies" in page(answer)
    assert len(words(answer).split()) < 130


@pytest.mark.parametrize("way", ["gmail", "attached"])
def test_nothing_of_the_message_is_in_the_answer(desk, way):
    bait = {**mail.SCAM, "name": "Zanzibar Bank", "subject": "Hold",
            "words": mail.SCAM["words"] + " Call 1-800-555-0199. Pass word: hunter2. See https://evil.example/a "
                                          "and www.evil.example or write to bad@evil.example."}
    answer, = desk.send(getattr(mail, way)(bait))
    both = (words(answer) + page(answer)).lower()
    for secret in ("example", "zanzibar", "555", "hunter2", "2.99", "customs", "canadap", "http:", "https:", "href",
                   "[.]", "jo.tester", "summary", "<img", "src="):
        assert secret not in both, secret


def test_no_finding_can_carry_words_of_the_message_into_the_answer():
    for title in ('Brand lure: "Secret Shop"', "Suspicious link: secret.example and 2 more",
                  "Landing page imitates Secret: secret.example", "Mail from me@secret.example", "Call 555 0199"):
        for kind in ("url", "sender", "sandbox", "content", ""):
            said = mail_answer._reasons({"findings": [
                {"severity": "bad", "weight": 9, "title": title, "category": kind, "detail": "Secret"}]})
            assert "ecret" not in said[0] and "555" not in said[0]


def test_nothing_found_is_never_a_promise(desk, monkeypatch):
    answer, = desk.send(mail.gmail(mail.ORDINARY))
    text = words(answer)
    assert text.startswith("Nothing found\n") and "not a guarantee" in text
    assert "listed below" not in text
    monkeypatch.setattr(app_module.ai, "analyze_case", Mock(side_effect=RuntimeError))
    answer, = desk.send(mail.gmail(mail.ORDINARY))
    text = words(answer)
    assert text.startswith("Nothing found by our checks\n") and "not a guarantee" in text
    for claim in ("safe", "clean", "legit", "genuine", "trust it"):
        assert claim not in text.lower().replace("unsafe", "")


@pytest.mark.parametrize("theirs,ours", [
    ("Fwd: Lunch", "Re: Fwd: Lunch"), ("Re: Fwd: Lunch", "Re: Fwd: Lunch"),
    ("Fwd: go to evil.com/pay", None), ("Fwd: see http://evil.example", None), ("Fwd: call 1 800 555 0199", None),
    ("write to bad@evil.example", None), ("", None), ("a" * 300, None),
    ("Fwd: a\r\nBcc: victim@example.org", None), ("Fwd: a\r\nBcc: victim", "Re: Fwd: a Bcc: victim")])
def test_the_subject(theirs, ours):
    assert mail_answer.subject(theirs) == (ours or "Re: the message you sent us")


def test_a_message_id_cant_add_lines(desk):
    for bad in ("<a@b>\r\nBcc: victim@example.org", "<a b>", "a@b", ""):
        answer, = desk.send(mail.wrap("x", "Is this real?", sender=mail.ME), message_id=bad) or [None]
        assert answer["In-Reply-To"] is None and answer["Bcc"] is None
        with sqlite3.connect(db._db_path()) as conn:
            conn.execute("DELETE FROM forward_counts")


# --------------------------------------------------------------------------
# Privacy, and the same check a guest gets
# --------------------------------------------------------------------------

def test_nothing_private_is_stored_or_logged(desk, monkeypatch):
    desk.send(mail.gmail(mail.SCAM))
    desk.send(mail.wrap("x", "Is this real?"))
    desk.send(mail.gmail(mail.SCAM), proof=None)
    monkeypatch.setattr(app_module, "_checked", Mock(side_effect=ValueError("jo.tester")))
    desk.send(mail.gmail(mail.ORDINARY))
    desk.outbox.fail = [smtplib.SMTPRecipientsRefused({mail.ME: (550, b"no")})]
    desk.send(mail.gmail(mail.ORDINARY))
    with sqlite3.connect(db._db_path()) as conn:
        kept = "\n".join(conn.iterdump())
        assert conn.execute("SELECT count(*) FROM scans").fetchone()[0] == 0
    for private in ("jo.tester", "tester", "gmail.com", "canadap0st", "maplelibrary", "parcel", "Zebulon",
                    "Quillfeather", "customs", "mail.gmail.example", "e-1"):
        assert private.lower() not in kept.lower(), private
        if private not in ("e-1", "gmail.com"):
            assert private.lower() not in _our_log(desk).lower(), private


def _our_log(desk):
    return "\n".join(r.getMessage() + str(r.exc_text or "") for r in desk.log.records)


def test_the_counts_are_forgotten(desk):
    desk.send(mail.gmail(mail.SCAM))
    with sqlite3.connect(db._db_path()) as conn:
        assert conn.execute("SELECT count(*) FROM forward_counts").fetchone()[0]
        conn.execute("UPDATE forward_counts SET day = '2026-01-01'")
        conn.execute("UPDATE forward_seen SET created_at = '2026-01-01'")
    db.purge_stale()
    with sqlite3.connect(db._db_path()) as conn:
        assert not conn.execute("SELECT count(*) FROM forward_counts").fetchone()[0]
        assert not conn.execute("SELECT count(*) FROM forward_seen").fetchone()[0]


def test_the_ai_gets_what_it_gets_from_a_website_guest(desk):
    desk.send(mail.gmail(mail.SCAM))
    by_mail = desk.review.call_args[0][0]
    raw = unwrap.find(mail.gmail(mail.SCAM), bool).raw.decode()
    reply = desk.client.post("/api/scan", json={"raw": raw})
    assert reply.status_code == 200
    on_site = desk.review.call_args[0][0]
    assert by_mail.keys() == on_site.keys()
    for part in ("body_preview", "findings", "urls", "headers", "kind", "score"):
        assert by_mail[part] == on_site[part], part
    assert mail.ME not in str(by_mail["body_preview"])


def test_a_guest_on_the_website_still_gets_a_place(desk):
    """Emails are done one at a time, in the line everyone stands in."""
    at_work, most = [0], [0]
    real = app_module._checked

    async def watched(*args):
        at_work[0] += 1
        most[0] = max(most[0], at_work[0])
        await asyncio.sleep(0.1)
        try:
            return await real(*args)
        finally:
            at_work[0] -= 1

    app_module._checked = watched
    try:
        for _ in range(3):
            desk.tell(desk.resend.receive(mail.gmail(mail.SCAM)))
        desk.wait()
    finally:
        app_module._checked = real
    assert most == [1] and len(desk.sent) == 3
    assert not app_module.app.state.work_budget._active and not app_module.app.state.work_budget._held


def test_the_line_is_kept_and_given_back():
    from threadline import admission

    async def run():
        budget = admission.WorkBudget()
        budget.slots, budget.wait_s = 1, 0.2
        async with admission.background_place(budget, "a", 10, 5):
            assert budget._active == {"a"}
            with pytest.raises(TimeoutError):
                async with admission.background_place(budget, "b", 10, 0):
                    pass
        assert not budget._active and not budget._held and not budget._line

    asyncio.run(run())


def test_mixed_parts_are_all_read():
    """Apple Mail cuts a message in pieces around its pictures."""
    whole = MIMEMultipart("mixed")
    whole["From"], whole["Subject"], whole["To"] = mail.ME, "Fwd: hi", mail.US
    first = ("<div>note Zebulon</div><div>Begin forwarded message:</div><blockquote><b>From:</b> A &lt;a@b.example&gt;"
             "<br><b>Subject:</b> hi<br><b>Date:</b> today<br><br>One</blockquote>")
    for part in (MIMEText(first, "html"), MIMEImage(_picture("x"), "png"), MIMEText("<p>Two http://evil.example/x</p>", "html")):
        whole.attach(part)
    inner = parse_email(unwrap.find(whole.as_bytes(), bool).raw)
    assert "Two" in inner.body_seen and "Zebulon" not in inner.body_seen and len(inner.images) == 1

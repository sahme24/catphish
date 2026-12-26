"""Text the cat, from a signed webhook to the text that goes back, against a
stand-in for the messaging company (text_standin.py). All messages, numbers
and pictures are invented."""

import asyncio
import io
import json
import logging
import time

import pytest
from fastapi.testclient import TestClient
from text_standin import KEYS, LINE, OWNER, SECRET, Sendblue, message, signature

import app as app_module
from threadline import db, ocr, sendblue, text_cat, text_desk

needs_tesseract = pytest.mark.skipif(not ocr.is_available(), reason="Tesseract not installed")
STRANGER = "+14165550199"
SCAM = ("Bluefinch Bank: We blocked a payment of $489.00 on your card. If it wasn't you, confirm your card number "
        "and PIN within 24 hours: https://bluefinch-verify.example/id")
HONEST = "Hi Sam, it's the dentist. Reminder of your cleaning on Tuesday at 10:30. See you then."
QUICK = text_cat.Pace(gather=0.25, gather_most=1, looking=30, longest=30)


def picture(*rows, size=44) -> bytes:
    from PIL import Image, ImageDraw, ImageFont
    font = ImageFont.load_default(size=size)
    img = Image.new("RGB", (1170, 160 + (size + 16) * len(rows)), "white")
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle((40, 40, 1130, 110 + (size + 16) * len(rows)), 40, fill=(233, 233, 235))
    for n, row in enumerate(rows):
        draw.text((80, 70 + (size + 16) * n), row, fill="black", font=font)
    out = io.BytesIO()
    img.save(out, "PNG")
    return out.getvalue()


@pytest.fixture(scope="module")
def standin(tmp_path_factory):
    with Sendblue(tmp_path_factory.mktemp("standin")) as them:
        yield them


@pytest.fixture
def them(standin, monkeypatch, tmp_path):
    """The trial switched on, with a fresh database and nothing said yet."""
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "db.sqlite"))
    monkeypatch.setenv("REPORTIT_SANDBOX", "off")
    monkeypatch.setenv("REPORTIT_REDIRECTS", "off")
    db.init_db()
    for name, value in standin.environment().items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(sendblue, "API", standin.home + "/api/")
    monkeypatch.setattr(sendblue, "public_ip", lambda host, port: "127.0.0.1")
    standin.sent, standin.typed, standin.files, standin.refuse, standin.redirect, standin.fetched = [], [], {}, [], "", []
    cat = app_module._TEXT_DOOR.cat
    monkeypatch.setattr(cat, "pace", QUICK)
    cat._people.clear()
    cat._quiet.clear()
    cat._heard.clear()
    standin.cat = cat
    return standin


@pytest.fixture
def phone(them):
    """Sends texts to the server, and waits for what comes back."""
    with TestClient(app_module.app) as client:
        class Phone:
            def post(self, what, **headers):
                body = what if isinstance(what, bytes) else json.dumps(what).encode()
                return client.post(sendblue.WEBHOOK, content=body, headers={
                    "X-Sendblue-Signature": signature(body), **headers})

            def text(self, content="", media_url="", wait=True, **more):
                assert self.post(message(content, media_url, **more)).status_code == 200
                return self.settle() if wait else None

            def settle(self, seconds=30):
                until = time.monotonic() + seconds
                while (app_module._TEXT_DOOR.working or them.cat.busy()) and time.monotonic() < until:
                    time.sleep(0.02)
                return them.words

        sender = Phone()
        sender.client = client
        yield sender


@pytest.fixture
def friend(phone, them):
    """A phone that already met the cat."""
    text_desk.Book().note(sendblue.scrambled(OWNER), "met")
    return phone


# ---- the whole way ----------------------------------------------------------

@needs_tesseract
def test_a_scam_as_a_picture_gets_an_answer(friend, them):
    url = them.keep(picture("Bluefinch Bank: We blocked a payment", "of $489.00 on your card. If it wasn't you,",
                            "confirm your card number and PIN within", "24 hours:", "https://bluefinch-verify.example/id"))
    [said] = friend.text(media_url=url)
    assert said.startswith("🚩 Likely scam.") and "bluefinch-verify (dot) example" in said
    assert them.sent[0]["number"] == OWNER and them.sent[0]["from_number"] == LINE
    assert them.typed and them.typed[0]["number"] == OWNER


def test_a_scam_as_words(friend):
    [said] = friend.text(SCAM)
    assert said.startswith("🚩 Likely scam.") and "bluefinch-verify (dot) example" in said
    assert "Don't click or reply." in said and said.endswith(text_cat.WHY_HINT)


@needs_tesseract
@pytest.mark.parametrize("as_picture", [True, False])
def test_an_honest_message_is_never_called_safe(friend, them, as_picture):
    url = them.keep(picture("Hi Sam, it's the dentist.", "Reminder of your cleaning on", "Tuesday at 10:30.",
                            "See you then."))
    [said] = friend.text(*(("", url) if as_picture else (HONEST,)))
    assert said.startswith("Nothing found by our checks.") and "not a guarantee" in said
    assert "safe" not in said.lower()


# ---- off, and who is let in --------------------------------------------------

@pytest.mark.parametrize("missing", ["KEY_ID", "KEY_SECRET", "WEBHOOK_SECRET", "NUMBER", "ALLOWED"])
def test_it_is_off_until_every_setting_is_there(phone, them, monkeypatch, missing):
    monkeypatch.delenv("CATPHISH_TEXT_" + missing)
    assert sendblue.settings() is None
    assert phone.post(message(SCAM)).status_code == 404


def test_a_short_secret_is_no_secret(them, monkeypatch):
    monkeypatch.setenv("CATPHISH_TEXT_WEBHOOK_SECRET", "fifteen letters")
    assert sendblue.settings() is None
    monkeypatch.setenv("CATPHISH_TEXT_WEBHOOK_SECRET", "sixteen letters!")
    assert sendblue.settings()


def test_off_by_default(monkeypatch):
    for name in ("KEY_ID", "KEY_SECRET", "WEBHOOK_SECRET", "NUMBER", "ALLOWED"):
        monkeypatch.delenv("CATPHISH_TEXT_" + name, raising=False)
    client = TestClient(app_module.app)
    body = b"{}"
    assert client.post(sendblue.WEBHOOK, content=body, headers={"X-Sendblue-Signature": signature(body, "")}).status_code == 404
    assert client.get("/api/text/anything/CatPhish.vcf").status_code == 404


@pytest.mark.parametrize("on", [True, False], ids=["on", "off"])
@pytest.mark.parametrize("method", ["GET", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"])
def test_a_plain_visit_finds_nothing_there(them, monkeypatch, method, on):
    if not on:
        monkeypatch.delenv("CATPHISH_TEXT_NUMBER")
    client = TestClient(app_module.app)
    nowhere = client.request(method, "/api/text/nowhere")
    for address in (sendblue.WEBHOOK, "/api/text/anything/CatPhish.vcf"):
        got = client.request(method, address)
        assert (got.status_code, got.content, "allow" in got.headers) == (404, nowhere.content, False)


def test_only_a_good_and_fresh_signature_gets_in(friend, them):
    body = json.dumps(message(SCAM)).encode()
    now = time.time()
    good = signature(body)
    for header in ("", "t=1", "v1=" + good[-64:], signature(body, "another secret"), signature(body, at=now - 301),
                   signature(body, at=now + 400), signature(body + b" "), good[:-1], good.replace("t=", "t=1"),
                   "t=²,v1=" + good[-64:], good[-64:]):
        got = friend.post(body, **{"X-Sendblue-Signature": header.encode("latin-1")}).status_code
        assert got == 401, header
    # The older header alone proves nothing.
    assert friend.post(body, **{"X-Sendblue-Signature": "", "sb-signing-secret": SECRET}).status_code == 401
    assert friend.settle() == []


def test_requests_nobody_signed_cannot_fill_the_log(phone, caplog):
    refused = app_module._TEXT_DOOR.refused
    refused.update(said=float("-inf"), since=0)
    for _ in range(30):
        assert phone.post(b"{}", **{"X-Sendblue-Signature": "t=1"}).status_code == 401
    assert caplog.text.count("without a good signature") == 1 and refused["since"] == 29


def test_a_signature_needs_a_secret():
    assert not sendblue.signed("", signature(b"x", ""), b"x")
    assert sendblue.signed("s", signature(b"x", "s"), b"x")


@pytest.mark.parametrize("more", [
    {"from_number": STRANGER}, {"from_number": "+1613555012"}, {"from_number": "72627"}, {"from_number": None},
    {"group_id": "a-group"}, {"participants": [OWNER, LINE, STRANGER]},
    {"is_outbound": True}, {"is_outbound": None}, {"from_number": LINE}, {"status": "SENT"},
    {"message_type": "reaction"}, {"message_handle": ""}, {"message_handle": None}, {"message_handle": ["x"]},
    {"sendblue_number": "+15125550111"},
    {"content": "Liked “See you then”"}, {"content": "Loved an image"}, {"content": "Reacted 🔥 to “ok”"},
    {"content": "Removed a heart from “ok”"}, {"content": "A aimé « ok »"},
    {"content": "Liked “🚩 Likely scam.\n\nIt tries to rush you.”"}, {"content": "Laughed at an image"},
    {"content": "I’m driving with Focus turned on. I’ll see your message when I get where I’m going."},
    {"content": "(I’m not receiving notifications. If this is urgent, reply “urgent” to send a notification through with your original message.)"},
    {"opted_out": True},
    {"content": "", "media_url": ""}, {"content": None, "media_url": None}, {"content": 5, "media_url": 5},
], ids=str)
def test_what_gets_no_answer_and_costs_nothing(friend, them, monkeypatch, more):
    looked = []
    monkeypatch.setattr(sendblue, "fetch_picture", lambda *a: looked.append(a))
    assert friend.text(**{"content": SCAM, **more}) == [] and them.typed == [] and looked == []
    assert db.anon_usage(sendblue.scrambled(OWNER))[0] == 0


@pytest.mark.parametrize("words", [
    "Auto reply: your parcel is held, a fee is due soon. https://parcel-pay.example/x",
    "I'm driving so can't call. Please send me 200 dollars in gift cards", "Liked a video of yours, you won 500 dollars",
    "Liked “your photo”? See who did: https://who-liked.example/a", "Automatic response needed: your account is away from its owner",
    "Removed a hold from your account. Call back to confirm",
    "I'm driving so I can't talk. This is your boss. Reply to me on WhatsApp right now, it is urgent",
    "Auto-reply: I am away in a meeting. Your Netflix is suspended, log in at netflix-help.example soon",
    'Liked "your message" please visit https://bluefinch-verify.example/id "now"',
    "Liked “your message” and call 1 (800) 555-0142 “today”", "Loved “your profile”, write to me@friends.example “soon”"])
def test_a_scam_that_starts_like_a_phones_own_answer_is_checked(friend, words):
    said = friend.text(words)
    assert len(said) == 1 and db.anon_usage(sendblue.scrambled(OWNER))[0] == 1


def test_a_picture_is_never_a_phones_own_answer(friend, them):
    url = them.keep(b"%PDF-1.7", "a.pdf")
    for n, words in enumerate(("I'm driving right now, can you check this?", "Liked “this”",
                               "I’m driving with Focus turned on. I’ll see your message when I get where I’m going."), 1):
        assert len(friend.text(words, url)) == n


@pytest.mark.parametrize("words", ["I'm driving right now. I'll text you later.", "I'm driving with Do Not Disturb While Driving turned on.", "Je conduis, je te rappelle",
                                   "Auto-reply: I'm in a meeting and will call you later"])
def test_a_phone_that_answers_the_cat_is_answered_once(friend, monkeypatch, words):
    assert len(friend.text(words)) == 1
    for _ in range(3):
        assert len(friend.text(words)) == 1
    monkeypatch.setattr(sendblue, "_AT_ONCE", 0)        # the same words, but not at once: somebody wrote them
    assert len(friend.text(words)) == 2


def test_a_reaction_to_anything_the_cat_says_gets_no_answer(friend):
    answers = [*text_cat.FIXED, *friend.text(SCAM), text_cat.steps("BANK"), text_cat.plain("Call +1 613 555 0123 or see https://pay.example/x")]
    before = len(friend.settle())
    for said in answers:
        assert sendblue._from_the_phone(f"Loved “{said}”"), said
    assert len(friend.text(f"Loved “{answers[-1]}”")) == before


def test_half_an_emoji_is_no_trouble(friend):
    body = json.dumps(message(SCAM + " \ud800", message_handle="x\ud800")).encode()
    assert friend.post(body).status_code == 200
    [said] = friend.settle()
    assert said.startswith("🚩 Likely scam.")


def test_the_same_message_twice_gets_one_answer(friend, them):
    what = message(SCAM)
    for _ in range(3):
        assert friend.post(what).status_code == 200
    assert len(friend.settle()) == 1
    assert friend.post(what).status_code == 200 and len(friend.settle()) == 1


@pytest.mark.parametrize("body, status", [(b"not json", 400), (b"[" * 60_000, 400), (b"[]", 200), (b"null", 200),
                                          (b"x" * 70_000, 413)], ids=["words", "deep", "list", "null", "big"])
def test_a_strange_body(friend, body, status):
    assert friend.post(body).status_code == status and friend.settle() == []


def test_a_big_body_is_not_read_to_its_end():
    class Endless:
        headers = {}
        read = 0

        async def stream(self):
            while True:
                self.read += 1
                yield b"x" * 10_000

    request = Endless()
    with pytest.raises(app_module.HTTPException) as no:
        asyncio.run(sendblue._body(request))
    assert no.value.status_code == 413 and request.read < 10


@pytest.mark.parametrize("written, meant", [
    ("+1 (613) 555-0123", OWNER), ("613-555-0123", OWNER), ("16135550123", OWNER), (OWNER, OWNER),
    ("Owner@Example.com", "owner@example.com"), ("72627", ""), ("", ""), (None, ""), ("+44 7700 900123", "+447700900123")])
def test_how_a_number_can_be_written(written, meant):
    assert sendblue.number(written) == meant


# ---- pictures ----------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "http://files.example/box/a.png", "https://other.example/box/a.png", "https://files.example/other/a.png",
    "https://files.example/boxes/a.png", "https://files.example/box/", "https://files.example/box/../other/a.png",
    "https://files.example/box/%2e%2e/other/a.png", "https://files.example:8443/box/a.png",
    "https://files.example@evil.example/box/a.png", "https://evil.example\\@files.example/box/a.png",
    "https://files.example.evil.example/box/a.png", "file:///etc/passwd", "https://127.0.0.1/box/a.png", "", "https://[",
    "https://files.example/box/a.png\n", "https://files.example/box/" + "a" * 2000])
def test_a_picture_from_anywhere_else_is_refused(url):
    assert not sendblue._is_theirs(url, ("https://files.example/box/",))
    with pytest.raises(text_cat.Problem) as no:
        sendblue.fetch_picture(url, ("https://files.example/box/",))
    assert no.value.words == text_cat.NO_PICTURE


def test_a_picture_from_them_is_taken():
    assert sendblue._is_theirs("https://files.example/box/ab_c-1.png", ("https://files.example/box/",))
    assert sendblue._is_theirs("https://storage.googleapis.com/inbound-file-store/a.jpeg", (sendblue._MEDIA,))


def test_a_private_address_is_never_asked(monkeypatch):
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("10.0.0.5", 443))])
    monkeypatch.setattr(sendblue.requests.Session, "get", lambda *a, **k: pytest.fail("asked"))
    with pytest.raises(text_cat.Problem):
        sendblue.fetch_picture("https://files.example/box/a.png", ("https://files.example/box/",))


@needs_tesseract
def test_a_picture_that_leads_elsewhere_is_not_followed(friend, them):
    there = them.keep(picture("Your parcel is on hold.", "Pay the fee today."), "there.png")
    assert len(friend.text(media_url=there)) == 1 and them.fetched == ["there.png"]     # it works when asked for itself
    them.redirect, them.fetched = there, []
    assert friend.text(media_url=them.keep(b"x", "first.png"))[1:] == [text_cat.NO_PICTURE]
    assert them.fetched == ["first.png"]


def _heic() -> bytes:
    return b"\x00\x00\x00\x24ftypheic\x00\x00\x00\x00mif1heic" + b"\0" * 200


@pytest.mark.parametrize("data, said", [
    (b"\x89PNG\r\n\x1a\n" + b"x" * (5 * 1024 * 1024), text_cat.TOO_BIG),
    (b"\x89PNG\r\n\x1a\nbroken", text_cat.UNREADABLE),
    (b"<html>hello</html>", text_cat.FILE), (b"%PDF-1.7", text_cat.FILE), (_heic(), text_cat.PHOTO_TYPE),
    (b"\x00\x00\x00\x20ftypavif" + b"\0" * 40, text_cat.PHOTO_TYPE),
    (b"\x00\x00\x00\x14ftypqt  " + b"\0" * 40, text_cat.VIDEO), (b"\x00\x00\x00\x18ftypmp42" + b"\0" * 40, text_cat.VIDEO),
    (b"caff\x00\x01" + b"\0" * 40, text_cat.VOICE), (b"\x00\x00\x00\x1cftypM4A " + b"\0" * 40, text_cat.VOICE),
    (b"#!AMR\n", text_cat.VOICE), (b"BEGIN:VCARD\r\nFN:Sam", text_cat.CONTACT), (b"", text_cat.NO_PICTURE)],
    ids=["too big", "broken", "page", "pdf", "heic", "avif", "mov", "mp4", "voice", "m4a", "amr", "contact", "empty"])
def test_what_cannot_be_read_gets_its_own_sentence(friend, them, data, said):
    assert friend.text(media_url=them.keep(data)) == [said]
    assert db.anon_usage(sendblue.scrambled(OWNER))[0] == 0     # nothing was checked, so nothing was used


@needs_tesseract
def test_a_check_fills_the_days_limit_also_without_an_answer(friend, them, monkeypatch):
    monkeypatch.setenv("CATPHISH_TEXT_DAILY_CAP", "2")
    both = [them.keep(picture("The gym class moves to six", "on Friday, see you there."), "a.png"), them.keep(b"%PDF-1.7", "a.pdf")]
    for _ in range(3):
        said = friend.text(media_url=both)
    assert said == [text_cat.NOT_ALL_READ, text_cat.NOT_ALL_READ, text_cat.ALL_FULL]


@needs_tesseract
def test_a_picture_without_words(friend, them):
    assert friend.text(media_url=them.keep(picture())) == [text_cat.NO_WORDS]


def test_a_picture_that_is_gone(friend, them):
    assert friend.text(media_url=them.media + "gone.png") == [text_cat.NO_PICTURE]


# ---- sending -----------------------------------------------------------------

def test_a_text_they_did_not_take_is_sent_again(friend, them, monkeypatch):
    monkeypatch.setattr(sendblue.time, "sleep", lambda s: None)
    them.refuse = [(500, {}), (429, {"error_code": 5509})]
    assert friend.text("help") == [text_cat.HELP]


def test_a_text_they_refuse_is_not_sent_again_and_names_nobody(friend, them, caplog):
    them.refuse = [(400, {"status": "DECLINED", "error_key": "OPTED_OUT", "error_reason": "+16135550123 opted out"})]
    assert friend.text("help") == [] and them.refuse == []
    assert "OPTED_OUT" in caplog.text and "613" not in caplog.text


def test_the_first_text_ever_gets_a_hello_and_the_contact_card(phone, them):
    said = phone.text("Hi CatPhish")
    assert said == [text_cat.HELLO, text_cat.SAVE_ME]
    card = them.sent[1]["media_url"]
    assert card.startswith("https://catphish.example/api/text/") and card.endswith("/CatPhish.vcf")
    got = phone.client.get(card.removeprefix("https://catphish.example"))
    assert got.status_code == 200 and got.headers["content-type"].startswith("text/vcard")
    lines = got.text.replace("\r\n ", "").split("\r\n")
    assert "FN:CatPhish" in lines and f"TEL;TYPE=CELL,VOICE,pref:{LINE}" in lines
    import base64
    photo = next(line for line in lines if line.startswith("PHOTO")).split(":", 1)[1]
    assert base64.b64decode(photo) == sendblue._LOGO.read_bytes()
    assert "http" not in got.text and all(len(line) <= 75 for line in got.text.split("\r\n"))
    assert phone.client.get("/api/text/" + "0" * 32 + "/CatPhish.vcf").status_code == 404


def test_nothing_about_a_message_is_logged_or_saved(friend, them, caplog, tmp_path):
    caplog.set_level(logging.DEBUG)
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    friend.text(SCAM)
    friend.text("why")
    friend.text(media_url=them.media + "private-name.png")
    friend.text(from_number=STRANGER, content="another private word")
    kept = b"".join(p.read_bytes() for p in tmp_path.glob("db.sqlite*"))
    for secret in ("bluefinch", "Bluefinch", "489", OWNER[2:], STRANGER[2:], "private", SECRET, KEYS["sb-api-secret-key"]):
        assert secret not in caplog.text, secret
        assert secret.encode() not in kept, secret


def test_the_webhook_secret_stays_out_of_the_server_log():
    """They also send the secret itself in an older header, and Caddy writes headers down."""
    from pathlib import Path
    caddy = (Path(app_module.__file__).parent / "deploy" / "Caddyfile").read_text()
    assert "request>headers>Sb-Signing-Secret delete" in caddy
    assert "request>headers>X-Sendblue-Signature delete" in caddy


def test_settings_never_show_their_keys(them):
    assert "standin" not in repr(sendblue.settings())

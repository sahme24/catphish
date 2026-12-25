"""An email nobody can read gets an honest answer (threadline/unread.py), not "Nothing found"."""

import base64
import io
import os
import tempfile

os.environ.setdefault("THREADLINE_DB", os.path.join(tempfile.mkdtemp(), "test.db"))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from PIL import Image  # noqa: E402

import app as app_module  # noqa: E402
from threadline import db, ocr, outcome  # noqa: E402
from threadline.models import case_from_dict  # noqa: E402
from threadline.scanner import scan  # noqa: E402

db.init_db()
HEAD = "From: Dana <dana@example.org>\nTo: sam@example.com\nSubject: {}\nDate: Thu, 24 Dec 2026 10:00:00 -0500\nMIME-Version: 1.0\n"
NONSENSE = "letters" * 4 + "\n=abcd\n"
PGP = f"-----BEGIN PGP MESSAGE-----\n\n{NONSENSE}-----END PGP MESSAGE-----\n"


def _email(rest: str, subject: str = "Notes") -> str:
    return HEAD.format(subject) + rest


def _picture() -> str:
    out = io.BytesIO()
    Image.new("RGB", (60, 40), "white").save(out, "PNG")
    return base64.encodebytes(out.getvalue()).decode()


LOCKED = {
    "PGP": _email('Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="b"\n\n'
                  "--b\nContent-Type: application/pgp-encrypted\n\nVersion: 1\n\n"
                  f'--b\nContent-Type: application/octet-stream; name="encrypted.asc"\n\n{PGP}\n--b--\n'),
    "S/MIME": _email('Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name="smime.p7m"\n'
                     'Content-Transfer-Encoding: base64\nContent-Disposition: attachment; filename="smime.p7m"\n\nMIIBqQYJKoZIhvcNAQcDoIIB\n'),
    "pasted PGP": _email(f"Content-Type: text/plain\n\n{PGP}"),
    "cut off": _email(f"Content-Type: text/plain\n\n-----BEGIN PGP MESSAGE-----\n\n{NONSENSE}"),
}
_WEB = '<img src="https://example.org/a.png" {}>'
WEB_PICTURE = {
    "picture": '<a href="https://example.org/a"><img src="https://example.org/a.png" width="600"></a>',
    "address without https": "<img src='//example.org/a.png'>",
    "background": '<table background="https://example.org/a.png"><tr><td height="600">&nbsp;</td></tr></table>',
    "background in the style": '<div style="background-image: url(https://example.org/a.png)">&nbsp;</div>',
    "no border": _WEB.format('style="border-width:0"'),
    "smallest size": _WEB.format('style="min-height:0;max-width:2in"'),
    "size in inches": _WEB.format('style="height:2.5in"'),
    "invisible signs": "\u034f \u200c \u034f\ufe0f" + _WEB.format('width="600"'),
    "hidden words": '<div style="display:none">A note about your order</div>' + _WEB.format('width="600"'),
}
FILE = _email('Content-Type: multipart/mixed; boundary="b"\n\n--b\nContent-Type: text/plain\n\n\n'
              '--b\nContent-Type: application/pdf; name="notes.pdf"\nContent-Disposition: attachment; filename="notes.pdf"\n\n%PDF-1.4\n--b--\n')
SENT_PICTURE = _email('Content-Type: multipart/mixed; boundary="b"\n\n--b\nContent-Type: text/plain\n\n\n--b\nContent-Type: image/png; name="a.png"\n'
                      f'Content-Transfer-Encoding: base64\nContent-Disposition: attachment; filename="a.png"\n\n{_picture()}\n--b--\n')


def _html(page: str) -> str:
    return _email(f"Content-Type: text/html\n\n<html><body>{page}</body></html>")


def _shown(raw: str) -> dict:
    case = scan(raw, offline=True)
    return {**case.shown(), "checks": outcome.check_list(case)}


def _check(shown: dict, name: str) -> dict:
    return next((c for c in shown["checks"] if c["name"] == name), {})


def _says(shown: dict, words: str) -> None:
    assert shown["outcome"]["key"] == outcome.NOTHING_FOUND
    assert shown["outcome"]["label"] == shown["verdict_label"] == "We couldn't read this email"
    assert shown["outcome"]["tone"] == "neutral"
    assert words in shown["outcome"]["advice"] and words in _check(shown, "Reading the email")["detail"]
    assert _check(shown, "Reading the email")["status"] == outcome.FAILED
    assert not _check(shown, "Wording") and len(shown["checks"]) <= 11


@pytest.mark.parametrize("raw", LOCKED.values(), ids=LOCKED)
def test_a_locked_email_is_called_locked(raw):
    _says(_shown(raw), "It's locked, so we only saw who sent it and the subject.")


@pytest.mark.parametrize("page", WEB_PICTURE.values(), ids=WEB_PICTURE)
def test_a_picture_from_a_website_asks_for_a_screenshot(page):
    shown = _shown(_html(page))
    _says(shown, "It's only a picture from a website, and we don't load those.")
    assert "Take a screenshot of the email and check that instead." in shown["outcome"]["advice"]


def test_a_file_without_a_word_is_never_nothing_found():
    _says(_shown(FILE), "It has no words, only a file, and we never open files.")


def test_a_picture_written_into_the_email_came_with_it():
    _says(_shown(_html('<img src="data:image/png;base64,iVBORw0//8A">')), "It's only a picture, and we couldn't read any words in it.")


@pytest.mark.parametrize("read", ["", None, "@ 3"], ids=["no words", "not read", "odd signs"])
def test_a_picture_we_could_not_read(monkeypatch, read):
    monkeypatch.setattr(ocr, "is_available", lambda: True)
    monkeypatch.setattr(ocr, "try_text", lambda data: read)
    _says(_shown(SENT_PICTURE), "It's only a picture, and we couldn't read any words in it.")


def test_a_picture_we_did_read_counts_as_read(monkeypatch):
    monkeypatch.setattr(ocr, "is_available", lambda: True)
    monkeypatch.setattr(ocr, "try_text", lambda data: "Bake sale on Friday at the school")
    shown = _shown(SENT_PICTURE)
    assert shown["outcome"]["label"] == outcome.CHECKS_ONLY and not _check(shown, "Reading the email")


@pytest.mark.parametrize("raw", [
    _email("\n\n", subject="Lunch at noon?"),                                   # there's nothing more to read
    _html('<img src="https://example.org/open.gif" width="1" height="1">'),     # nor here: it only counts readers
    _html('<img src="https://example.org/a.png"><p>The hall is booked for Friday.</p>'),
    _email("Content-Type: text/plain\n\nhttps://example.org/notes\n"),
    _email(f"Content-Type: text/plain\n\nHere is the key we talked about.\n\n{PGP}"),
    _email("Content-Type: text/plain\n\n明日の会議は中止です。\n"),
    _html('<img src="https://example.org/open.gif" style="width:1px;height:1px">'),
    FILE.replace("text/plain\n\n\n", "text/plain; charset=utf-8\n\nहाँ, मैं हूँ।\n"),
    FILE.replace("text/plain\n\n\n", "text/plain; charset=utf-8\n\nمَرْحَبًا\n"),
    FILE.replace("text/plain\n\n\n", "text/plain; charset=utf-8\n\n好\n"),
    FILE.replace("text/plain\n\n\n", "text/plain\n\nVersion: 2\n"),
    _email("Content-Type: text/plain\n\nVersion: 2\n"),
    FILE.replace("notes.pdf", "smime.p7s").replace("application/pdf", "application/pkcs7-signature"),
], ids=["only a subject", "a dot that counts readers", "words and a picture", "only a link", "words and a locked part", "Japanese",
        "a dot by its style", "Hindi", "Arabic", "one Chinese sign", "a short note and a file", "a short note", "only a signature"])
def test_an_email_we_read_keeps_its_answer(raw):
    shown = _shown(raw)
    assert shown["outcome"]["label"] == outcome.CHECKS_ONLY and not _check(shown, "Reading the email")


@pytest.mark.parametrize("raw", [
    FILE.replace("Subject: Notes", "Subject: Your account will be suspended within 24 hours, act now"),
    FILE.replace("notes.pdf", "notes.html"),
], ids=["the subject", "the kind of file"])
def test_one_small_sign_next_to_it_means_be_careful(raw):
    shown = _shown(raw)
    assert shown["outcome"]["key"] == outcome.CANT_CONFIRM
    assert shown["outcome"]["advice"].startswith("We couldn't read this email. There are warning signs. ")


def test_an_ai_that_saw_only_the_subject_changes_nothing():
    case = scan(LOCKED["PGP"], offline=True)
    shown = outcome.present(case, outcome.Run(ai=outcome.AI_DONE))
    assert shown["outcome"]["label"] == outcome.NOT_READ and shown["outcome"]["tone"] == "neutral"


def test_the_answer_survives_a_trip_through_the_page():
    case = case_from_dict(scan(FILE, offline=True).to_dict())
    assert case.shown()["verdict_label"] == outcome.NOT_READ
    assert outcome.from_label(outcome.NOT_READ) == outcome.NOTHING_FOUND


def test_history_and_the_report_say_the_same():
    user = db.upsert_google_user("unread@example.com", "Tester", "unread-sub")
    client = TestClient(app_module.app)
    client.cookies.set("__session", db.create_session(user["id"]))
    answer = client.post("/api/scan", json={"raw": LOCKED["PGP"], "offline": True})
    assert answer.status_code == 200 and answer.json()["verdict_label"] == outcome.NOT_READ
    assert outcome.NOT_READ in answer.json()["report_markdown"]
    [line] = db.user_scans(user["id"])
    assert (line["outcome"], line["verdict_label"], line["tone"]) == (outcome.NOTHING_FOUND, outcome.NOT_READ, "neutral")


@pytest.mark.parametrize("text", ["<img" * 40_000, "-----BEGIN PGP MESSAGE-----" * 6_000, "background" * 15_000, "<img " + "width " * 30_000,
                                  "background:" + " " * 100_000, "http://" * 20_000])
def test_odd_emails_take_no_longer(text):
    import time
    begun = time.process_time()
    _shown(_html(text))
    assert time.process_time() - begun < 20

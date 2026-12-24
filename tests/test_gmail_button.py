"""The button inside Gmail, run from its real files against a stand-in for
Google (tests/gmail_addon/standin.js), card by card. The server's side is in
test_gmail_addon.py."""

import base64
import json
import re
import shutil
import socket
import subprocess
import threading
import time
from email import message_from_string, policy
from pathlib import Path

import pytest
import uvicorn

import app as app_module
from test_gmail_addon import HONEST, SCAM, gmail, token  # noqa: F401  (gmail is a fixture)

ROOT = Path(__file__).resolve().parents[1]
BUTTON = ROOT / "gmail-addon"
STANDIN = ROOT / "tests" / "gmail_addon" / "standin.js"
CHECK_IT, SHOW_IT, WHOLE, AGAIN = ("Check this email", "Show the answer", "See the whole result", "Try again")
pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")

RAW = ("Received: from mail.example\r\nFrom: Parcel Desk <desk@parcels.example>\r\n"
       "To: sam@home.example\r\nSubject: Hi\r\n\r\nHello there.\r\n")
ANSWER = {
    "label": "Looks like a scam", "tone": "bad", "advice": "Don't do what it asks.", "warned": True,
    "reasons": [{"title": "Odd <sender>", "detail": "It says \"A & B\"."},
                {"title": "Second", "detail": "Two."}, {"title": "Third", "detail": "Three."}],
    "next": ["Don't reply.", "Call the company."], "ai": "It asks for money.",
    "checks": [{"name": "Sender", "status": "hit", "detail": "Not theirs."},
               {"name": "Links", "status": "done", "detail": "None."},
               {"name": "Files", "status": "skipped", "detail": "None."},
               {"name": "Age", "status": "failed", "detail": "No reply."}],
    "plan": [{"heading": "Don't", "lines": ["Don't pay."]}],
}


def done(**changes):
    return {"status": 200, "body": {"status": "done", "ticket": "t1", "answer": {**ANSWER, **changes}}}


WORKING = {"status": 200, "body": {"status": "working", "ticket": "t1"}}


def run(*taps, replies=(), raw=RAW, **given):
    given.setdefault("email", {"raw": raw})
    made = subprocess.run(["node", str(STANDIN)], capture_output=True, text=True, timeout=60,
                          input=json.dumps({"taps": taps, "replies": list(replies), **given}))
    assert made.returncode == 0, made.stderr
    return json.loads(made.stdout)


def words(card):
    """Everything the card says, as a person reads it."""
    lines = []
    for section in card["sections"]:
        lines += [section["header"]] if section["header"] else []
        for widget in section["widgets"]:
            line = re.sub(r"<br>", "\n", widget["text"]) if widget["kind"] == "text" else widget["text"]
            line = re.sub(r"</?b>|<font color=\"#[0-9A-F]{6}\">|</font>", "", line)
            assert "<" not in line and ">" not in line
            lines.append(line.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&"))
    return "\n".join(lines)


def buttons(card):
    return [w["text"] for s in card["sections"] for w in s["widgets"] if w["kind"] == "button"]


def last(made):
    return made["steps"][-1]["card"]


# ---- before the tap --------------------------------------------------------

def test_opening_an_email_reads_nothing_and_sends_nothing():
    made = run()
    assert made["calls"] == [] and made["sent"] == []
    assert buttons(last(made)) == [CHECK_IT]
    said = words(last(made))
    for part in ("When you tap", "this one email goes to CatPhish", "don't save it", "An AI company",
                 "We may open its links, which can alert the sender"):
        assert part in said


def test_with_no_email_open_it_says_what_to_do():
    made = run(home=True)
    assert made["calls"] == [] and "Open an email" in words(last(made))


def test_it_asks_google_for_the_least():
    manifest = json.loads((BUTTON / "appsscript.json").read_text())
    assert sorted(manifest["oauthScopes"]) == [
        "https://www.googleapis.com/auth/gmail.addons.current.message.action",
        "https://www.googleapis.com/auth/gmail.addons.execute",
        "https://www.googleapis.com/auth/script.external_request", "openid"]
    assert manifest["urlFetchWhitelist"] == ["https://catphishai.com/api/gmail/"]
    assert "openLinkUrlPrefixes" not in json.dumps(manifest)
    assert manifest["exceptionLogging"] == "NONE"


# ---- the tap ---------------------------------------------------------------

def test_one_tap_sends_the_open_email_once_to_catphish_only():
    made = run(CHECK_IT, replies=[done()])
    [request] = made["sent"]
    assert request["url"] == "https://catphishai.com/api/gmail/check"
    assert request["options"]["payload"] == RAW
    assert request["options"]["headers"] == {"Authorization": "Bearer a.b.c", "X-CatPhish-Guest-AI": "gmail-v1"}
    assert request["options"]["followRedirects"] is False
    assert request["options"]["timeoutSeconds"] < 30
    assert made["steps"][-1]["how"] == "update"


def test_the_answer_in_short():
    card = last(run(CHECK_IT, replies=[done()]))
    assert words(card) == "\n".join([
        "Looks like a scam", "Don't do what it asks.", "Why", "Odd <sender>", 'It says "A & B".',
        "Second", "Two.", "Third", "Three.", "What to do now", "1. Don't reply.", "2. Call the company.",
        WHOLE, "A second opinion, not a guarantee."])


@pytest.mark.parametrize("tone, color", [("bad", "#C9271B"), ("warn", "#8A5A00"), ("ok", "#13773A"),
                                         ("neutral", None)])
def test_the_result_has_its_colour(tone, color):
    first = last(run(CHECK_IT, replies=[done(tone=tone)]))["sections"][0]["widgets"][0]["text"]
    assert re.findall(r'color="(.*?)"', first) == ([color] if color else [])


def test_an_answer_without_warnings():
    card = last(run(CHECK_IT, replies=[done(label="Nothing found", tone="ok", warned=False, next=["Ask them."])]))
    said = words(card)
    assert "What we noticed" in said and "Why" not in said
    assert "What to do now\nAsk them." in said
    quiet = words(last(run(CHECK_IT, replies=[done(warned=False, reasons=[])])))
    assert "What we noticed" not in quiet and "What to do now" in quiet


def test_the_whole_result_opens_on_top_and_the_email_is_not_sent_again():
    made = run(CHECK_IT, WHOLE, replies=[done(), done()])
    assert made["steps"][-1]["how"] == "push"
    assert made["sent"][1]["url"] == "https://catphishai.com/api/gmail/answer"
    assert made["sent"][1]["options"]["payload"] == "t1"
    assert made["calls"].count("getRawContent") == 1
    said = words(last(made))
    for part in ("What we checked", "Sender: Warning sign", "Links: Done", "Files: Skipped", "Age: Didn't work",
                 "What the AI review said\nIt asks for money.", "Don't\nDon't pay."):
        assert part in said
    assert "AI review" not in words(last(run(CHECK_IT, WHOLE, replies=[done(), done(ai="")])))


# ---- slow checks -----------------------------------------------------------

def test_a_slow_check_has_one_button_that_shows_the_answer():
    made = run(CHECK_IT, SHOW_IT, SHOW_IT, replies=[WORKING, WORKING, done()])
    for step in made["steps"][1:3]:
        assert buttons(step["card"]) == [SHOW_IT]
        assert "Still looking" in words(step["card"])
    assert "Looks like a scam" in words(last(made))
    assert [r["options"]["payload"] for r in made["sent"]] == [RAW, "t1", "t1"]


def test_losing_the_connection_while_waiting_does_not_lose_the_check():
    made = run(CHECK_IT, SHOW_IT, AGAIN, replies=[WORKING, {"offline": True}, done()])
    assert [r["options"]["payload"] for r in made["sent"]] == [RAW, "t1", "t1"]
    assert "Looks like a scam" in words(last(made))


# ---- when it can't answer --------------------------------------------------

@pytest.mark.parametrize("reply, title, after", [
    ({"offline": True}, "We couldn't finish the check", [AGAIN]),
    ({"status": 503, "body": {"detail": "x"}}, "We couldn't finish the check", [AGAIN]),
    ({"status": 502, "body": "<html>Bad gateway</html>"}, "We couldn't finish the check", [AGAIN]),
    ({"status": 200, "body": "<html>hotel wifi</html>"}, "We couldn't finish the check", [AGAIN]),
    ({"status": 200, "body": {}}, "We couldn't finish the check", [AGAIN]),
    ({"status": 200, "body": "null"}, "We couldn't finish the check", [AGAIN]),
    ({"status": 302, "body": {}}, "We couldn't finish the check", [AGAIN]),
    ({"status": 429, "body": {"detail": {"needs_auth": True}}}, "You've used today's checks", []),
    ({"status": 429, "body": {"detail": {"message": "busy"}}}, "CatPhish is busy", [AGAIN]),
    ({"status": 429, "body": {}}, "CatPhish is busy", [AGAIN]),
    ({"status": 401, "body": {}}, "Google didn't tell us who is asking", [AGAIN]),
    ({"status": 404, "body": {}}, "Checking from Gmail is switched off", []),
    ({"status": 413, "body": {}}, "This email is too long for us", []),
    ({"status": 400, "body": {}}, "There is nothing to check here", []),
])
def test_every_problem_is_said_plainly_and_never_looks_like_an_answer(reply, title, after):
    card = last(run(CHECK_IT, replies=[reply]))
    said = words(card)
    assert said.startswith(title) and buttons(card) == after
    assert "don't click its links, don't reply and don't pay" in said
    assert not re.search(r"\bsafe\b|nothing found|\d{3}\b", said, re.I)


def test_trying_again_checks_again():
    made = run(CHECK_IT, AGAIN, replies=[{"offline": True}, done()])
    assert [r["options"]["payload"] for r in made["sent"]] == [RAW, RAW]


def test_no_note_from_google_sends_nothing():
    made = run(CHECK_IT, token=None)
    assert made["sent"] == [] and "Google didn't tell us" in words(last(made))


def test_an_email_gmail_will_not_give_sends_nothing():
    made = run(CHECK_IT, email={"gone": True})
    assert made["sent"] == [] and words(last(made)).startswith("We couldn't read this email")


def test_an_answer_that_is_gone_offers_a_new_check():
    made = run(CHECK_IT, WHOLE, CHECK_IT, replies=[done(), {"status": 410, "body": {}}, done()])
    assert buttons(made["steps"][2]["card"]) == [CHECK_IT]
    assert made["sent"][2]["options"]["payload"] == RAW


# ---- unusual emails --------------------------------------------------------

def test_an_email_the_person_wrote():
    said = words(last(run(CHECK_IT, raw=RAW.split("\r\n", 1)[1], replies=[done()])))
    assert "looks like an email you wrote yourself" in said
    assert "wrote yourself" not in words(last(run(CHECK_IT, replies=[done()])))
    # Words inside the email don't make it an email that arrived.
    fake = RAW.split("\r\n", 1)[1] + "Received: from nowhere\r\n"
    assert "wrote yourself" in words(last(run(CHECK_IT, raw=fake, replies=[done()])))


def big(size, body='<a href="https://parcels.example/pay">Pay</a>', disposition="attachment"):
    return ("Received: from mail.example\r\nFrom: a@b.example\r\nSubject: Invoice\r\n"
            "Content-Type: multipart/mixed;\r\n boundary=\"x+(1)\"\r\n\r\nskip me\r\n--x+(1)\r\n"
            "Content-Type: multipart/alternative; boundary=inner\r\n\r\n--inner\r\n\r\nPlain words\r\n--inner\r\n"
            f"Content-Type: text/html; name=body.html\r\n\r\n{body}\r\n--inner--\r\n--x+(1)\r\n"
            f"Content-Type: application/pdf; name=\"bill.pdf\"\r\nContent-Disposition: {disposition};\r\n"
            f" filename=\"bill.pdf\"\r\n\r\n{'QUJD' * (size // 4)}\r\n--x+(1)--\r\n")


@pytest.mark.parametrize("disposition", ["attachment", "inline"])
def test_a_very_large_email_goes_without_its_files_and_the_card_says_so(disposition):
    made = run(CHECK_IT, raw=big(2_000_000, disposition=disposition), replies=[done()])
    went = message_from_string(made["sent"][0]["options"]["payload"], policy=policy.default)
    assert len(made["sent"][0]["options"]["payload"]) < 2_000
    assert went["Subject"] == "Invoice" and went["Received"]
    parts = [p for p in went.walk() if not p.is_multipart()]
    assert [p.get_content_type() for p in parts] == ["text/plain", "text/html", "application/pdf"]
    assert "Plain words" in parts[0].get_content() and "parcels.example/pay" in parts[1].get_content()
    assert parts[2].get_filename() == "bill.pdf" and not parts[2].get_payload().strip()
    assert "We didn't look inside them" in words(last(made))


def test_an_ordinary_attachment_goes_along():
    raw = big(200_000)
    made = run(CHECK_IT, raw=raw, replies=[done()])
    assert made["sent"][0]["options"]["payload"] == raw
    assert "left out" not in words(last(made))


def test_too_much_text_is_not_sent_at_all():
    made = run(CHECK_IT, raw=big(8, body="word " * 400_000))
    assert made["sent"] == [] and words(last(made)).startswith("This email is too long")


def test_when_gmail_only_gives_the_parts():
    made = run(CHECK_IT, replies=[done()], email={
        "no_raw": True, "plain": "Payez ici: caf\u00e9 \U0001f431", "html": "<p>Payez</p>" * 40,
        "headers": {"From": "a@b.example", "Subject": "Bonjour\r\nX-Injected: 1", "Message-ID": "<1@b.example>"}})
    went = message_from_string(made["sent"][0]["options"]["payload"], policy=policy.default)
    assert went["From"] == "a@b.example" and went["X-Injected"] is None
    assert went.get_body(("plain",)).get_content().strip() == "Payez ici: caf\u00e9 \U0001f431"
    assert went.get_body(("html",)).get_content().strip() == "<p>Payez</p>" * 40
    assert "Gmail only gave us a part of this email" in words(last(made))


# ---- the button and the real server together -------------------------------

@pytest.fixture
def server(gmail):      # noqa: F811
    """The real app on a port of this computer, with keys made for the test."""
    with socket.socket() as spot:
        spot.bind(("127.0.0.1", 0))
        port = spot.getsockname()[1]
    running = uvicorn.Server(uvicorn.Config(app_module.app, host="127.0.0.1", port=port,
                                            log_level="warning", lifespan="off"))
    thread = threading.Thread(target=running.run, daemon=True)
    thread.start()
    until = time.monotonic() + 20
    while not running.started and time.monotonic() < until:
        time.sleep(0.02)
    yield f"http://127.0.0.1:{port}"
    running.should_exit = True
    thread.join(20)


@pytest.mark.skipif(shutil.which("curl") is None, reason="curl is not installed")
def test_from_the_tap_to_the_real_answer(server):
    scam = run(CHECK_IT, WHOLE, raw=SCAM.decode(), server=server, token=token())
    assert "scam" in words(scam["steps"][1]["card"]).splitlines()[0].lower()
    assert "Sender: Warning sign" in words(last(scam))
    honest = words(last(run(CHECK_IT, raw=HONEST.decode(), server=server, token=token())))
    assert honest.startswith("Nothing found by our checks") and "What we noticed" in honest
    assert "Google didn't tell us" in words(last(run(CHECK_IT, server=server, token=token(aud="x"))))


# ---- the owner's setup, and the words --------------------------------------

def test_setting_up_prints_our_name_and_nothing_else():
    def part(data):
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")
    made = run(token=f"{part({'kid': '1'})}.{part({'aud': 'ours.example', 'sub': '42'})}.sig", run="showClientId")
    assert made["printed"] == ["ours.example"] and made["sent"] == []


def test_the_files_say_what_they_should():
    code = "".join(p.read_text() for p in sorted(BUTTON.glob("*.gs")))
    assert not re.search(r"\bsafe\b", code, re.I)
    assert "\u2014" not in code and "\u2013" not in code
    # Only the one documented way out, only one place that logs, and no store.
    assert code.count("UrlFetchApp.") == 1 and code.count("console.") == 1
    for name in ("PropertiesService", "CacheService", "Logger", "DriveApp", "MailApp", "setOpenLink"):
        assert name not in code

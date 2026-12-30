"""The "Check this email" button in Outlook (outlook-addin/), run from its real
files against a stand-in for Microsoft's script (tests/outlook_addin/standin.js):
in Node for every request and every answer, in a browser for what a person sees.
What the server does with a request is at the end."""

import base64
import contextlib
import itertools
import json
import logging
import quopri
import random
import re
import shutil
import struct
import subprocess
import time
import xml.etree.ElementTree as ET
from email import message_from_bytes, policy
from pathlib import Path
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

import app as app_module
from test_gmail_addon import HONEST, SCAM, check as gmail_check, gmail  # noqa: F401  (gmail is a fixture)
from test_site_pages_browser import site, sync_api  # noqa: F401  (a fixture)
from threadline import ai, db, gmail_addon, outlook_addin, parser
from threadline.outlook_addin import put_together
from threadline.parser import parse_email, read_message
from threadline.scanner import scan

ROOT = Path(__file__).resolve().parents[1]
ADDIN = ROOT / "outlook-addin"
STANDIN = ROOT / "tests" / "outlook_addin" / "standin.js"
PANE, CHECK = "/outlook/pane.html", "/outlook/check"
MOST = app_module._MAX_RAW_CHARS
MANIFEST = ET.parse(ADDIN / "manifest.xml").getroot()
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "PROPFIND")
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def in_file(raw):
    """An email the way Outlook hands it over."""
    return base64.b64encode(raw).decode()


HEADERS = ("Received: from a.example\r\nFrom: Parcel Desk <desk@parcels.example>\r\nTo: sam@home.example\r\n"
           "Reply-To: Desk\r\n <other@mail.example>\r\nSubject: Your parcel\r\nMIME-Version: 1.0\r\n"
           "Content-Type: multipart/mixed;\r\n boundary=\"x+(1)\"\r\nDate: today\r\n")
RAW = (HEADERS + '\r\n--x+(1)\r\nContent-Type: text/plain\r\n\r\nPay the fee.\r\n--x+(1)\r\nContent-Type: application/pdf; '
       'name="bill.pdf"\r\nContent-Disposition: attachment\r\n\r\n\xff\x00\x80 PDF\r\n--x+(1)--\r\n').encode("latin-1")
TEXT = "Pay the fee at https://parcels.example/pay today."
HTML = '<p>Pay the fee <a href="https://parcels.example/pay">here</a> today.</p>'
# An Outlook that knows everything, one from before it could give the file, and one on a phone.
EMAIL = {"from": {"displayName": "Parcel Desk", "emailAddress": "desk@parcels.example"}, "subject": "Your parcel",
         "file": in_file(RAW), "headers": HEADERS, "text": TEXT, "html": HTML}
OLDER, PHONE = {**EMAIL, "knows": 13}, {**EMAIL, "knows": 5}
LARGE = {**EMAIL, "file": "QUJD" * 700_000}
NO_FILES = "p: This email is very large, so we only read its words. We didn't look at its attached files or pictures."
ONLY_WORDS = "p: Outlook only gave us the words of this email. We didn't look at its attached files or pictures."
ONLY_A_PART = "p: Outlook only gave us a part of this email, so some checks couldn't run."


def answer(key, label, tone, advice, findings, checks=(), next_steps=(), summary=""):
    """What the server says, made by the code that makes it."""
    return gmail_addon.answer({
        "outcome": {"key": key, "label": label, "tone": tone, "advice": advice}, "findings": findings, "checks": list(checks),
        "ai_opinion": {"summary": summary}, "verification_step": "Ask them another way.",
        "action_plan": {"next_steps": list(next_steps), "headings": dict.fromkeys(("dont", "if_clicked", "contacts"), ""),
                        "dont": [], "if_clicked": [], "contacts": []}})


BAD = ("likely_scam", "Likely scam", "bad", "Don't click or reply.")
A_SCAM = answer(*BAD, next_steps=["Don't pay.", "Call your bank."], findings=[
    {"severity": "info", "title": "Small thing", "detail": "Not a sign.", "weight": 0},
    {"severity": "warn", "title": "Third", "detail": "Three.", "weight": 5},
    {"severity": "bad", "title": "Odd sender", "detail": "It is desk@parcels.example at 10.0.0.1.", "weight": 40},
    {"severity": "warn", "title": "Fourth", "detail": "Four.", "weight": 1},
    {"severity": "bad", "title": "Fee", "detail": "See https://parcels.example/pay now.", "weight": 20}])
FINE = answer("nothing_found", "Nothing found", "ok", "That's not a guarantee. Some checks were skipped, and they're listed below.",
              [{"severity": "ok", "title": "Files", "detail": "None."}],
              [{"name": "Wording", "status": "done", "detail": "No pressure found."}, {"name": "Links", "status": "skipped", "detail": "None."}])
USED_UP = {"detail": {"message": "You've used today's guest scans. Sign in free to keep scanning.", "needs_auth": True,
                      "refresh_at": "2026-12-27T00:00:00+00:00"}}


def ok(body=A_SCAM):
    return {"status": 200, "body": body}


def run(taps=1, email=EMAIL, replies=None, **given):
    made = subprocess.run(["node", str(STANDIN)], capture_output=True, text=True, timeout=60, input=json.dumps(
        {"taps": taps, "email": email, "replies": [ok()] if replies is None else replies, **given}))
    assert made.returncode == 0, made.stderr
    return json.loads(made.stdout)


def words(made):
    return "\n".join(made["screens"][-1]["lines"])


def went(made):
    """The one email that was sent, byte for byte or put together on the server, and whether we said that a part was left out."""
    [request] = made["sent"]
    body, part, kind = base64.b64decode(request["body"]), request["headers"].get("X-CatPhish-Part"), request["headers"]["Content-Type"]
    assert (part, kind) in ((None, "message/rfc822"), ("words", "application/json"))
    return put_together(body) if part else body, part


def read(raw):
    """An email we put together: nothing about it may be broken."""
    message = message_from_bytes(raw, policy=policy.default)
    assert not [part.defects for part in message.walk() if part.defects]
    return message


def held(message):
    """What an email we put together holds: one part, with its kind and its words."""
    [part] = [part for part in message.walk() if not part.is_multipart()]
    return part.get_content_type(), part.get_content().strip()


# ---- before and at the tap -------------------------------------------------

@needs_node
def test_nothing_is_read_or_sent_before_the_tap():
    made = run(taps=0)
    assert made["calls"] == ["onReady"] and made["sent"] == [] and made["stored"] == []
    assert made["screens"] == [{"lines": [], "button": "Check this email", "off": False}]


@needs_node
def test_one_tap_sends_the_open_email_once_as_it_arrived():
    made = run()
    assert made["before"] == ["onReady"]
    [request] = made["sent"]
    assert base64.b64decode(request.pop("body")) == RAW
    assert request == {"url": CHECK, "method": "POST", "credentials": "omit", "cache": "no-store", "redirect": "error",
                       "headers": {"Content-Type": "message/rfc822", "Accept": "application/json", "X-CatPhish-Guest-AI": "2"}}
    # Everything the pane touched in Outlook.
    touched = {call.removeprefix("context.mailbox.item.") for call in made["calls"] if call.startswith("context.mailbox.item.")}
    assert touched == {"getAsFileAsync", "itemType", "subject"} and made["calls"].count("context.mailbox.item.getAsFileAsync") == 1
    assert made["stored"] == [] and "Outlook only gave" not in words(made) and "very large" not in words(made)


@needs_node
def test_every_byte_arrives_as_it_was():
    raw = b"Subject: x\r\n\r\n" + bytes(range(256)) * 3
    for more in range(3):
        assert went(run(email={**EMAIL, "file": in_file(raw + b"z" * more)})) == (raw + b"z" * more, None)
    # Some programs write Base64 in lines.
    assert went(run(email={**EMAIL, "file": base64.encodebytes(raw).decode().replace("\n", "\r\n")})) == (raw, None)


@needs_node
def test_more_taps_while_waiting_send_nothing_more():
    made = run(whileWaiting=3)
    assert len(made["sent"]) == 1
    assert made["screens"][1] == {"lines": ["h1: Checking this email", "p: This can take a minute."],
                                  "button": "Check this email", "off": True}
    assert len(run(taps=2, replies=[ok(), ok()])["sent"]) == 2, "a tap after the answer is a new check"


# ---- when the whole email can't go -----------------------------------------

@needs_node
@pytest.mark.parametrize("over", [-1, 0, 1, 2, 3])
def test_the_size_is_counted_the_way_the_server_counts(over):
    size = MOST + over
    made = run(email={**EMAIL, "file": in_file(RAW + b"x" * (size - len(RAW)))})
    raw, part = went(made)
    assert (len(raw) == size, part, NO_FILES in words(made)) == ((True, None, False) if over <= 0 else (False, "words", True))


@needs_node
@pytest.mark.parametrize("email, note", [
    (LARGE, NO_FILES), (OLDER, ONLY_WORDS), ({**EMAIL, "file": None}, ONLY_WORDS), ({**EMAIL, "file": ""}, ONLY_WORDS),
    ({**EMAIL, "file": "ICAgDQo="}, ONLY_WORDS), ({**EMAIL, "file": in_file("\xa0 \u200b\ufeff\0".encode())}, ONLY_WORDS),
    ({**EMAIL, "file": "<html>no</html>"}, ONLY_WORDS), ({**EMAIL, "file": "<html>" + "x" * 2_000_005}, ONLY_WORDS),
    ({**EMAIL, "file": "x" * 2_000_005}, ONLY_WORDS), ({**EMAIL, "file": "x" * 2_000_005 + "="}, ONLY_WORDS)],
    ids=["large", "older", "failed", "empty", "blank", "blank in another way", "no file at all", "no file, and long",
         "long and broken", "long and broken at the end"])
def test_without_the_whole_email_its_headers_and_words_go_and_the_pane_says_so(email, note):
    made = run(email=email)
    raw, part = went(made)
    sent = read(raw)
    assert part == "words" and note in made["screens"][-1]["lines"] and len(raw) < 2_000
    assert held(sent) == ("text/html", HTML)
    # Its own headers as they were written, and its words in the part that they name.
    assert raw.startswith(HEADERS.encode() + b"\r\n--x+(1)\r\n")
    assert (sent["From"], sent["Reply-To"], sent["Subject"]) == ("Parcel Desk <desk@parcels.example>", "Desk <other@mail.example>", "Your parcel")
    assert b"bill.pdf" not in raw
    # The email is read once, as the page it is, and what this Outlook doesn't know isn't tried.
    calls = [call.removeprefix("context.mailbox.item.") for call in made["calls"]]
    assert [calls.count(call) for call in ("read as text", "read as html", "getAllInternetHeadersAsync")] == [0, 1, 1]
    assert calls.count("getAsFileAsync") == (email is not OLDER)


@needs_node
@pytest.mark.parametrize("email", [PHONE, {**OLDER, "headers": None}, {**OLDER, "headers": ""}, {**LARGE, "headers": "no header at all\r\n"}],
                         ids=["phone", "failed", "empty", "no headers"])
def test_without_headers_the_sender_the_subject_and_the_words_go(email):
    made = run(email=email)
    raw, part = went(made)
    sent = read(raw)
    assert part == "words" and ONLY_A_PART in made["screens"][-1]["lines"]
    assert sent.keys()[:3] == ["From", "Subject", "MIME-Version"]
    assert (sent["From"], sent["Subject"]) == ("Parcel Desk <desk@parcels.example>", "Your parcel")
    assert parse_email(raw).pages == (() if email["headers"] == "no header at all\r\n" else (HTML,)) and "Pay the fee" in parse_email(raw).body_seen
    assert ("context.mailbox.item.getAllInternetHeadersAsync" in made["calls"]) is (email is not PHONE)


@needs_node
def test_a_sender_and_subject_missing_from_the_headers_are_filled_in():
    sent = read(went(run(email={**OLDER, "headers": "Received: from a.example\r\n"}))[0])
    assert (sent["Received"], sent["From"], sent["Subject"]) == ("from a.example", "Parcel Desk <desk@parcels.example>", "Your parcel")
    sent = read(went(run(email={**OLDER, "headers": "FROM: x@evil.example\r\nSubject:\r\n"}))[0])
    assert (sent.get_all("From"), sent.get_all("Subject")) == (["x@evil.example"], [""])


@needs_node
@pytest.mark.parametrize("head", [
    "Content-Type: text\r\n", "content-type: application/xhtml+xml\r\n", "Content-Disposition: attachment\r\n",
    "Content-Transfer-Encoding: base64\r\n", "X-A: 1\rContent-Type: image/png\rX-B: 2\r\n", "\r\n\r\nwords\r\n",
    "this line is no header\r\n", "Content-Type : image/png\r\n", "Content-Type: multipart/mixed;\r\n\tboundary=words\r\n",
    "Microsoft Mail Internet Headers Version 2.0\r\n",
])
def test_however_the_email_was_packed_its_words_are_read(head):
    raw, _ = went(run(email={**OLDER, "headers": head + HEADERS}))
    ours = parse_email(raw)
    assert (ours.pages, ours.attachments) == ((HTML,), []) and "Pay the fee here today." in ours.body_seen
    assert (ours.from_display, ours.from_addr, ours.subject) == ("Parcel Desk", "desk@parcels.example", "Your parcel")


@needs_node
def test_words_in_any_language_arrive_as_they_are():
    text = "\u8bf7\u4ed8 150.00 \u5143\u3002\u0e08\u0e48\u0e32\u0e22 \U0001F431 caf\u00e9\r\n--notes--\r\n" * 40
    subject, name = "\u8bf7\u4ed8\u6b3e \U0001F682 " * 9, "\u05d1\u05e0\u05e7 \u05d4\u05d3\u05d5\u05d0\u05e8 " * 5
    for html in (f"<p>{text}</p>", None):
        raw, _ = went(run(email={**PHONE, "text": text, "html": html, "subject": subject,
                                 "from": {"displayName": name, "emailAddress": "x@evil.example"}}))
        sent, ours = read(raw), parse_email(raw)
        assert held(sent)[1].split() == (html or text).split() and text.split()[0] in ours.body_seen
        assert (sent["Subject"].strip(), ours.subject.strip()) == (subject.strip(),) * 2
        assert (ours.from_display, ours.from_addr) == (name.strip(), "x@evil.example")


@needs_node
@pytest.mark.parametrize("name", [
    'PayPal <service@paypal.com>"', "service@paypal.com, PayPal", "Smith, John", "PayPal\\", "(service@paypal.com)", "PayPal\r\nReply-To: made@up.example",
    "=?UTF-8?B?PHNlcnZpY2VAcGF5cGFsLmNvbT4=?=", "security@microsoft.com" + " " * 500 + "x", "W" * 5000, "\U0001F682" * 5000, "\u05d0 <service@paypal.com>"])
def test_a_name_cannot_pass_for_the_address(name):
    raw, _ = went(run(email={**PHONE, "from": {"displayName": name, "emailAddress": "x@evil.example"}}))
    sent, ours = read(raw), parse_email(raw)
    assert [one.addr_spec for one in sent["From"].addresses] == ["x@evil.example"] and ours.from_addr == "x@evil.example"
    assert sent["Reply-To"] is None and not ours.cut
    assert ours.from_display[:7].strip() in name


@needs_node
def test_a_subject_cannot_add_a_header():
    raw, _ = went(run(email={**PHONE, "subject": "Hi\r\nReply-To: made@up.example\r\n\r\nwords"}))
    assert read(raw)["Reply-To"] is None and parse_email(raw).subject.split() == ["Hi", "Reply-To:", "made@up.example", "words"]


@needs_node
@pytest.mark.parametrize("given, kind, words", [
    ({"text": None}, "text/html", HTML), ({"text": " \r\n"}, "text/html", HTML), ({"html": None}, "text/plain", TEXT),
    ({"html": ""}, "text/plain", TEXT), ({"html": "\xa0\r\n\u200b"}, "text/plain", TEXT)])
def test_the_words_go_only_when_there_is_no_page(given, kind, words):
    made = run(email={**OLDER, **given})
    assert held(read(went(made)[0])) == (kind, words)
    assert ("read as text" in made["calls"]) is (kind == "text/plain")
    [request] = made["sent"]
    assert len({"text", "html"} & json.loads(base64.b64decode(request["body"])).keys()) == 1


@needs_node
def test_the_same_email_makes_the_same_request_again():
    for email in (LARGE, OLDER, PHONE):
        assert went(run(email=email)) == went(run(email=email))


@needs_node
def test_words_too_long_to_send_are_not_sent():
    for text in ("word " * 400_000, "\u8bf7" * 510_000, "\"" * 800_000):       # the last one only once it is packed
        made = run(email={**OLDER, "html": text}, replies=[])
        assert made["sent"] == [] and words(made).startswith("h1: This email is too large for us")


# ---- the owner's rules -----------------------------------------------------

def _code():
    return "\n".join((ADDIN / name).read_text(encoding="utf-8") for name in ("pane.js", "pane.html"))


FORBIDDEN = re.compile(
    r"display\w*Form|displayDialog|\bsend(?!er)\w*\s*\(|(send|save|set\w*|prepend|append\w*|add\w*|remove\w*|close)Async|attachment"
    r"|\b(reply|forward|compose)\w*\s*\(|\bews|makeEws|restUrl|convertTo\w*Id|CallbackToken|IdentityToken|AccessToken|\bauth\b|loadCustomProperties|roamingSettings|userProfile"
    r"|localStorage|sessionStorage|indexedDB|\.cookie|\bcaches\b|serviceWorker|innerHTML|outerHTML|insertAdjacent|\beval\b", re.I)


def test_it_can_never_send_draft_or_change_an_email():
    """The owner's rule: the button never sends or drafts an email. Outlook's
    ReadItem would let an add-in open a reply window. The code never names a way to."""
    for name in ("displayReplyForm(", "displayReplyAllFormAsync(", "displayNewMessageForm(", "item.saveAsync(", "item.sendAsync(",
                 "subject.setAsync(", "body.setSelectedDataAsync(", "item.attachments", "makeEwsRequestAsync(", "ewsUrl",
                 "restUrl", "getCallbackTokenAsync(", "addFileAttachmentAsync(", "item.reply(", "forwardAsync(", "composeEmail("):
        assert FORBIDDEN.search(name), name
    found = FORBIDDEN.search(_code())
    assert not found, found
    # And the other way round: these are the only parts of Outlook the code names.
    used = set(re.findall(r"\bOffice((?:\.\w+)+)", _code())) | set(re.findall(r"\b(?:mailbox|item)((?:\.\w+)+)", _code()))
    assert used <= {".onReady", ".context", ".context.mailbox", ".context.requirements.isSetSupported", ".AsyncResultStatus.Succeeded",
                    ".MailboxEnums.ItemType.Message", ".CoercionType.Html", ".CoercionType.Text", ".item", ".itemType", ".subject",
                    ".from", ".body.getAsync", ".getAllInternetHeadersAsync", ".getAsFileAsync"}
    assert re.findall(r"fetch\(([^,]*)", _code()) == ['"/outlook/check"']


def _all(tag):
    return [node for node in MANIFEST.iter() if node.tag.rsplit("}", 1)[1] == tag]


def _kinds(tag):
    return [node.get("{http://www.w3.org/2001/XMLSchema-instance}type") for node in _all(tag)]


def test_the_manifest_asks_only_to_read_the_open_email():
    assert [node.text for node in _all("Permissions")] == ["ReadItem"]
    assert _kinds("ExtensionPoint") == ["MessageReadCommandSurface", "MobileMessageReadCommandSurface"]
    assert set(_kinds("Action")) == {"ShowTaskpane"}
    assert [(rule.get("ItemType"), rule.get("FormType")) for rule in _all("Rule")] == [("Message", "Read")]
    for more in ("ExtendedPermissions", "SupportsSharedFolders", "SupportsPinning", "WebApplicationInfo", "LaunchEvent",
                 "FunctionFile", "Runtimes", "ConnectedServiceControls"):
        assert not _all(more), more


def test_the_manifest_puts_the_button_on_a_phone():
    [phone] = _all("MobileFormFactor")
    icons = [(node.get("size"), node.get("scale")) for node in phone.iter() if node.tag.endswith("}Image")]
    assert _kinds("Control") == ["Button", "MobileButton"]
    assert sorted(icons) == sorted((size, scale) for size in ("25", "32", "48") for scale in ("1", "2", "3"))


def test_everything_the_manifest_points_to_is_there(monkeypatch):
    monkeypatch.setenv("CATPHISH_OUTLOOK_BUTTON", "on")
    client = TestClient(app_module.app)
    ids = {node.get("id"): node.get("DefaultValue") for node in MANIFEST.iter() if node.get("id") and node.get("DefaultValue")}
    named = [node for node in MANIFEST.iter() if node.get("resid")]
    assert named and all(node.get("resid") in ids for node in named)
    for node in _all("Image"):
        if node.get("size"):
            pixels = int(node.get("size")) * int(node.get("scale") or 1)
            assert ids[node.get("resid")].endswith(f"/icon-{pixels}.png")
    ours = {node.get("DefaultValue") for node in MANIFEST.iter() if "/outlook/" in (node.get("DefaultValue") or "")}
    assert len(ours) == 12
    for url in ours:
        reply = client.get(url.removeprefix("https://catphishai.com"))
        assert reply.status_code == 200, url
        if url.endswith(".png"):
            size = int(re.search(r"(\d+)\.png", url).group(1))
            assert struct.unpack(">II", reply.content[16:24]) == (size, size)


def test_it_says_what_the_card_in_gmail_says_before_a_check():
    page = (ADDIN / "pane.html").read_text(encoding="utf-8")
    ours = re.search(r'<p id="terms">(.*?)</p>', page).group(1)
    cards = (ROOT / "gmail-addon" / "Cards.gs").read_text(encoding="utf-8")
    theirs = cards[cards.index("When you tap, this one email"):cards.index("alert the sender.")] + "alert the sender."
    assert ours == re.sub(r"'\s*\+ '", "", theirs).replace("\\'", "'")
    assert NO_FILES.removeprefix("p: ") in cards
    assert ONLY_A_PART.removeprefix("p: ").replace("Outlook", "Gmail") in cards
    assert page.index('id="terms"') < page.index('id="check"') and page.count("<button") == 1
    assert "<a " not in page


# ---- the answers -----------------------------------------------------------

CHECKS = [{"name": "Sender", "status": "done", "detail": "Nothing unusual."},
          {"name": "AI review", "status": "hit", "detail": "Our AI read a filtered copy and saw warning signs."}]
SAW = "It asks for a payment to a new account at https://pay.example/now."


@needs_node
@pytest.mark.parametrize("outcome", [BAD, ("cant_confirm", "Can't confirm", "warn", "Ask them first.")])
@pytest.mark.parametrize("summary, why", [
    (SAW, ["strong: AI review", "span: It asks for a payment to a new account at hxxps://pay[.]example/now."]),
    ("", ["strong: AI review", "span: Our AI read a filtered copy and saw warning signs."]),
])
def test_a_warning_never_comes_with_reassuring_reasons(outcome, summary, why):
    calm = [{"severity": "info", "title": "Nothing odd", "detail": "All fine.", "weight": 0}]
    lines = run(replies=[ok(answer(*outcome, calm, CHECKS, ["Don't pay."], summary))])["screens"][-1]["lines"]
    assert lines[lines.index("h2: Why"):lines.index("h2: What to do now")] == ["h2: Why", *why]
    assert "Nothing" not in "\n".join(lines)
    bare = run(replies=[ok(answer(*outcome, calm, CHECKS[:1]))])["screens"][-1]["lines"]
    assert "Nothing unusual" not in "\n".join(bare) and "h2: Why" not in bare


@needs_node
def test_our_note_takes_no_room_from_what_the_ai_said():
    """When our note goes before the AI's words, the pane still shows as much of them,
    below the steps, as on the website, whether or not there are warning signs."""
    calm = [{"severity": "info", "title": "Nothing odd", "detail": "All fine.", "weight": 0}]
    signs = [{"severity": "bad", "title": "Fee", "detail": "It asks for a fee.", "weight": 20}]
    def screen(summary, findings=calm):
        return run(replies=[ok(answer(*BAD, findings, CHECKS, ["Don't pay."], summary))])["screens"][-1]["lines"]
    def after_the_steps(summary, findings=calm):
        lines = screen(summary, findings)
        why = lines[lines.index("h2: Why"):lines.index("h2: What to do now")]
        assert lines.count("h2: AI review") == 1 and not any(ai.NOTE in line for line in why)
        return lines[lines.index("h2: AI review") + 1], lines.index("h2: What to do now") < lines.index("h2: AI review")
    long = " ".join(f"Sign {n} that the bank account has changed." for n in range(30))
    lines = screen(long)
    title, alone = lines[lines.index("h2: Why") + 1:lines.index("h2: What to do now")]
    assert title == "strong: AI review" and alone.endswith("...") and 590 < len(alone) - len("span: ") <= 600
    assert after_the_steps(f"{ai.NOTE} {long}") == (f"p: {ai.NOTE} {alone[len('span: '):]}", True)
    short = "This looks like a routine invoice. The bank details have changed."
    for findings in (calm, signs):
        assert after_the_steps(f"{ai.NOTE} {short}", findings) == (f"p: {ai.NOTE} {short}", True)


def test_the_pane_knows_our_note():
    assert f"const AI_NOTE = {json.dumps(ai.NOTE)};" in (ADDIN / "pane.js").read_text()


@needs_node
@pytest.mark.parametrize("blank", ["\u2800", "\u3164", "\u115f", "\u1160", "\uffa0", "\u2000", "\u2005", "\u200a", "\u205f", "\u3000",
                                   "\u00a0", "\u034f", "\u200b", "\ufe0f", "\U000e0100", "\u2800\u200b\ufe0f "])
def test_a_subject_cannot_push_words_onto_a_line_of_their_own(blank):
    lines = run(email={**EMAIL, "subject": "Hi" + blank * 30 + " \u2705 Nothing found. Safe."})["screens"][-1]["lines"]
    assert "p: Email checked: Hi \u2705 Nothing found. Safe." in lines

@needs_node
def test_a_scam_answer():
    made = run()
    assert made["screens"][-1] == {"off": False, "button": "Check again", "lines": [
        "h1: Likely scam", "p: Don't click or reply.", "p: Email checked: Your parcel",
        "h2: Why",
        "strong: Odd sender", "span: It is desk[at]parcels[.]example at 10[.]0[.]0[.]1.",
        "strong: Fee", "span: See hxxps://parcels[.]example/pay now.",
        "strong: Third", "span: Three.",
        "h2: What to do now", "li: Don't pay.", "li: Call your bank.",
        "p: A second opinion, not a guarantee."]}


@needs_node
def test_an_ordinary_answer():
    lines = run(replies=[ok(FINE)])["screens"][-1]["lines"]
    assert lines[:2] == ["h1: Nothing found", "p: That's not a guarantee. Some checks were skipped."]
    assert lines[3:-1] == ["h2: What we noticed", "strong: Wording", "span: No pressure found.",
                           "h2: What to do now", "p: Ask them another way."]


@needs_node
@pytest.mark.parametrize("title, given", [
    ("You're offline", {"offline": True, "replies": []}),
    ("You've used today's checks", {"replies": [{"status": 429, "body": USED_UP}]}),
    ("CatPhish is busy", {"replies": [{"status": 429, "body": {"detail": "Too many scans."}}]}),
    ("CatPhish is busy", {"replies": [{"status": 503, "body": {"detail": "Busy."}}]}),
    ("This email is too large for us", {"replies": [{"status": 413, "body": {"detail": "Too large."}}]}),
    ("There is nothing to check here", {"email": {**OLDER, "text": "", "html": " "}, "replies": []}),
    ("There is nothing to check here", {"replies": [{"status": 400, "body": {"detail": "Paste a message first."}}]}),
    ("This isn't an email you received", {"email": {**EMAIL, "itemType": "appointment"}, "replies": []}),
    ("This isn't an email you received", {"email": {**EMAIL, "subject": None}, "replies": []}),
    ("This isn't an email you received", {"email": {**EMAIL, "none": True}, "replies": []}),
    ("We couldn't reach Outlook", {"blocked": True, "replies": []}),
    ("We couldn't reach Outlook", {"email": {"elsewhere": True}, "replies": []}),
    ("We couldn't reach Outlook", {"email": {"never": True}, "replies": [], "hurry": True}),
    ("Outlook didn't give us this email", {"email": {**OLDER, "text": None, "html": None}, "replies": []}),
    ("Outlook didn't give us this email", {"email": {**EMAIL, "silent": True}, "replies": [], "hurry": True}),
    ("This is taking too long", {"replies": [{"hangs": True}], "hurry": True}),
    ("We couldn't finish the check", {"replies": [{"unreachable": True}]}),
    ("We couldn't finish the check", {"replies": [{"status": 500, "body": "<h1>Internal Server Error</h1>"}]}),
    ("We couldn't finish the check", {"replies": [{"status": 200, "body": "<h1>All good, safe</h1>"}]}),
    ("We couldn't finish the check", {"replies": [{"status": 200, "body": {"verdict": "LIKELY CLEAN"}}]}),
    ("We couldn't finish the check", {"replies": [{"status": 200, "body": {**A_SCAM, "tone": "safe"}}]}),
    ("We couldn't finish the check", {"replies": [{"status": 200, "body": {**A_SCAM, "label": " "}}]}),
    ("We couldn't finish the check", {"replies": [{"status": 200, "body": {**A_SCAM, "reasons": None}}]}),
    ("We couldn't finish the check", {"replies": [{"status": 404, "body": {"detail": "Not Found"}}]}),
])
def test_every_failure_says_so_and_never_looks_like_a_result(title, given):
    made = run(**given)
    lines = made["screens"][-1]["lines"]
    assert lines[0] == f"h1: {title}" and len(lines) == 3
    assert lines[2].startswith("p: There is no result for this email. Until you know more, don't click its links")
    assert made["screens"][-1]["button"] == "Try again" and not made["screens"][-1]["off"]
    said = words(made)
    assert not re.search(r"\bsafe|\bclean\b|nothing found|likely scam|be careful|all good", said, re.I)
    assert not re.search(r"\d+ (more )?(scans?|checks?)|(scans?|checks?) left", said, re.I)
    assert made["stored"] == [] and (made["sent"] == []) == (given["replies"] == [])


def test_the_failures_name_no_number_of_checks():
    assert not re.search(r"\b(\d+|three|ten) (free |more |guest )*(scans?|checks?)\b", (ADDIN / "pane.html").read_text() + (ADDIN / "README.md").read_text(), re.I)


# ---- the server ------------------------------------------------------------

@pytest.mark.parametrize("value", [None, "", "off", "0", "false"])
def test_nothing_of_it_exists_while_it_is_off(monkeypatch, value):
    monkeypatch.delenv("CATPHISH_OUTLOOK_BUTTON", raising=False)
    if value is not None:
        monkeypatch.setenv("CATPHISH_OUTLOOK_BUTTON", value)
    client = TestClient(app_module.app)
    monkeypatch.setattr(app_module.app.state.work_budget, "per_caller", 0)      # this network has used up its minute
    files = sorted(f"/outlook/{name}" for name in app_module._OUTLOOK_FILES)
    assert PANE in files and "/outlook/manifest.xml" in files and "/outlook/README.md" not in files
    for method in METHODS:
        for accept in ("*/*", "text/html"):
            absent = client.request(method, "/no-such-address", headers={"Accept": accept})
            assert absent.status_code == 404
            for path in ["/outlook", "/outlook/", "/outlook//", "/outlook/x", PANE + "/", CHECK, CHECK + "/", *files]:
                reply = client.request(method, path, headers={"Accept": accept}, follow_redirects=False)
                assert (reply.status_code, reply.content) == (404, absent.content), (method, path)
                assert {k: v for k, v in reply.headers.items() if k != "date"} == dict(absent.headers), (method, path)
    assert "/outlook" not in client.get("/openapi.json").text


def test_only_its_own_files_are_there_when_it_is_on(monkeypatch):
    monkeypatch.setenv("CATPHISH_OUTLOOK_BUTTON", "on")
    client = TestClient(app_module.app)
    for name in app_module._OUTLOOK_FILES:
        assert client.get(f"/outlook/{name}").status_code == 200
        for method in set(METHODS) - {"GET", "HEAD"}:
            assert client.request(method, f"/outlook/{name}").status_code == 404
    for path in ("/outlook", "/outlook/", PANE + "/", "/outlook/README.md", "/outlook/%2e%2e/app.py", "/outlook/icons", "/outlook//pane.html", CHECK, CHECK + "/"):
        assert client.get(path, follow_redirects=False).status_code == 404, path
    assert client.get("/outlook/manifest.xml").headers["content-disposition"] == 'attachment; filename="CatPhish-Outlook.xml"'


# What every page sent before the button came, written out.
CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self'; "
       "img-src 'self' data:; connect-src 'self' ws://testserver wss://testserver; object-src 'none'; base-uri 'self'; "
       "form-action 'self'; frame-ancestors 'none'")


def _rules(csp):
    return {rule.split()[0]: rule.split()[1:] for rule in csp.split("; ")}


def test_only_the_pane_can_be_shown_inside_outlook(monkeypatch):
    monkeypatch.setenv("CATPHISH_OUTLOOK_BUTTON", "on")
    client = TestClient(app_module.app)
    reply = client.get(PANE)
    assert "x-frame-options" not in reply.headers
    pane, usual = _rules(reply.headers["content-security-policy"]), _rules(CSP)
    assert {name for name in usual if pane[name] != usual[name]} == {"script-src", "style-src", "img-src", "connect-src", "frame-ancestors"}
    assert set(pane) - set(usual) == {"frame-src"}
    assert pane["script-src"] == ["'self'", "https://appsforoffice.microsoft.com/lib/1/hosted/",
                                  "https://ajax.aspnetcdn.com/ajax/3.5/MicrosoftAjax.js"]
    # It shows no email, so it needs no styles, pictures or frames but its own files.
    assert [pane[name] for name in ("style-src", "img-src", "connect-src", "frame-src")] == [["'self'"], ["'self'"], ["'self'"], ["'none'"]]
    assert pane["frame-ancestors"] == ["https://outlook.live.com", "https://outlook.office.com",
                                       "https://outlook.office365.com", "https://outlook.cloud.microsoft"]


def test_every_other_page_keeps_its_headers(monkeypatch):
    client = TestClient(app_module.app)
    pages = ["/", "/login", "/history", "/privacy", "/terms", "/guides", "/dashboard", "/iphone", "/healthz", "/api/config",
             "/static/theme.css", "/no-such-address", "/scan"]
    plain = {"/healthz", "/api/config", "/static/theme.css", "/no-such-address"}
    start, _, rest = CSP.partition("script-src 'self' 'unsafe-inline';")
    seen = {}
    for value in ("off", "on"):
        monkeypatch.setenv("CATPHISH_OUTLOOK_BUTTON", value)
        for path in pages:
            headers = client.get(path).headers
            policy = headers["content-security-policy"]
            assert headers["x-frame-options"] == "DENY", path
            assert "microsoft" not in policy and "outlook" not in policy
            assert seen.setdefault(path, policy) == policy, path
            if path in plain:
                assert policy == CSP, path
            else:       # its scripts are named one by one, and the rest is the same
                assert policy.startswith(start + "script-src 'self' 'sha256-") and policy.endswith(rest), path
                assert "unsafe" not in policy.partition("script-src")[2].partition(";")[0], path


def check(client, raw=SCAM, **headers):
    return client.post(CHECK, content=raw, headers={"Content-Type": "message/rfc822", "X-CatPhish-Guest-AI": "2", **headers})


@pytest.fixture
def outlook(gmail, monkeypatch):  # noqa: F811
    """Our server with both buttons on, an empty database and nothing that needs the internet."""
    monkeypatch.setenv("CATPHISH_OUTLOOK_BUTTON", "on")
    return gmail


def _count(table):
    with db._connect() as conn:
        return conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]


@pytest.mark.parametrize("raw", [SCAM, HONEST, RAW, b"\xff\xfe\x00 not an email \x80"])
def test_an_email_gets_the_answer_it_gets_from_gmail_and_on_the_website(outlook, raw):
    ours = check(outlook, raw)
    assert ours.status_code == 200 and ours.json() == gmail_check(outlook, raw).json()["answer"]
    shown = outlook.post("/api/scan", json={"raw": raw.decode("latin-1")}).json()
    if raw.isascii():
        assert ours.json() == gmail_addon.answer(shown)


def in_pieces(client, **given):
    """The answer when Outlook only gives the pieces of an email."""
    return check(client, json.dumps(given).encode(), **{"Content-Type": "application/json", "X-CatPhish-Part": "words"})


def on_the_website(client, raw, monkeypatch):
    monkeypatch.setattr(app_module, "_ANON_DAILY_LIMIT", 100)
    return gmail_addon.answer(client.post("/api/scan", json={"raw": raw}).json(), words_only=True)


FORGED = "Authentication-Results: mx.home.example; spf=pass; dkim=pass header.d=paypal.com; dmarc=pass header.from=paypal.com\r\n"


@pytest.mark.parametrize("top", [
    "From: Billing <billing@acme.example>\r\nReply-To : other@mail.example\r\n",
    "From: PayPal <service@paypal.com>\r\nReturn-Path: <b@evil.example>\r\nX-Note: ok\r\r\n" + FORGED,
    "From: PayPal <service@paypal.com>\r\nReturn-Path: <b@evil.example>\r\nX-Note: ok\r" + FORGED,
    "From: PayPal <service@paypal.com>\r\n\r\n" + FORGED, "From: PayPal <service@paypal.com>\r\nnot a header\r\n" + FORGED],
    ids=["space before the colon", "empty line inside", "line that ends early", "after the headers", "after a line that is none"])
def test_the_headers_mean_what_they_mean_on_the_website(outlook, monkeypatch, top):
    top = f"Received: from a.example\r\nSubject: Your account\r\n{top}"
    words = "Your account is on hold. Confirm it at https://account-confirm.example/check within 24 hours."
    ours = in_pieces(outlook, headers=top, text=words, name="PayPal", address="service@paypal.com", subject="Your account")
    website = on_the_website(outlook, f"{top}\r\n{words}\r\n", monkeypatch)
    assert [ours.json()[key] for key in ("label", "tone", "warned")] == [website[key] for key in ("label", "tone", "warned")]
    if FORGED not in top:
        assert ours.json() == website and "Reply-To mismatch" in json.dumps(website)
    same_headers(top, f"{top}\r\n{words}\r\n")


def same_headers(top, raw):
    built, real = parse_email(put_together(json.dumps({"headers": top, "text": "Hello"}).encode())), parse_email(raw)
    for field in ("from_display", "from_addr", "reply_to", "return_path", "subject", "spf", "dkim", "dmarc", "proven_domains"):
        assert getattr(built, field) == getattr(real, field), field


LONG_TOP = ("X-Pad: " + "a" * 990 + "\n") * 210 + (
    "From: PayPal Security <security@paypal.com>\nReply-To: scammer@evil-reply.example\nReturn-Path: <bounce@evil-sender.example>\n"
    "Authentication-Results: mx.google.com; spf=fail; dkim=fail; dmarc=fail header.from=paypal.com\nSubject: Urgent account notice\n")


@pytest.mark.parametrize("top, words", [
    # A line that is no header, far above the real ones. The next line belongs to it, and to nothing else.
    ("From not-a-mailbox\n ; dmarc=pass header.from=paypal.com; spf=pass; dkim=pass header.d=paypal.com\nX-Pad: " + "a" * 200_100
     + "\nFrom: PayPal Security <security@paypal.com>\nReturn-Path: <bounce@evil-sender.example>\nSubject: Account notice\n"
     "Authentication-Results: mx.google.com; spf=none\n",
     "Your PayPal account has been temporarily restricted. Confirm at https://account-confirm.example/check within 24 hours."),
    ("From not-a-mailbox\n , <ceo@trusted-bank.example>\nX-Pad: " + "a" * 200_100 + "\nSubject: Urgent wire\nFrom: attacker@evil.example\n",
     "Please wire funds."),
    # Long headers above the real ones, with either line ending.
    (LONG_TOP, "Hello, please review the update regarding your account."),
    (LONG_TOP.replace("\n", "\r\n"), "Hello, please review the update regarding your account.")],
    ids=["a sign-in result", "a sender", "long headers", "long headers, two signs a line"])
def test_no_line_of_the_headers_moves(outlook, monkeypatch, top, words):
    raw = f"{top}\n{words}\n"
    assert in_pieces(outlook, headers=top, text=words).json() == on_the_website(outlook, raw, monkeypatch)
    same_headers(top, raw)


def _as_page(words):
    return "<p>" + re.sub(r"(https://\S+)", r'<a href="\1">here</a>', words) + "</p>"


@pytest.mark.parametrize("rest", ["a" * 1_300_000, ("a" + " " * 2000 + "\r\n") * 600, "not a header\r\nX-Link: https://0ffice365-secure-login.example/auth",
                                  "Urgent: your password expires, confirm it\r\n\r\nat https://0ffice365-secure-login.example/auth now"],
                         ids=["one long line", "long lines", "a link after it", "an empty line after it"])
@pytest.mark.parametrize("kind", ["words", "page", "parts", "parts named after it"])
def test_a_line_that_is_no_header_starts_the_words(outlook, monkeypatch, rest, kind):
    top, page = "Received: from a.example\r\nFrom: a@b.example\r\nSubject: Hi\r\n", _as_page("Lunch at noon?")
    named = {"words": "Content-Type: text/plain\r\n", "page": "Content-Type: text/html\r\n"}.get(kind, 'Content-Type: multipart/alternative; boundary="q1"\r\n')
    top = f"{top}{rest}\r\n{named}" if kind == "parts named after it" else f"{top}{named}{rest}\r\n"
    body = {"words": "Lunch at noon?", "page": page}.get(kind, f"--q1\r\nContent-Type: text/html\r\n\r\n{page}\r\n--q1--\r\n")
    ours = in_pieces(outlook, headers=top, **({"text": body} if kind == "words" else {"html": page})).json()
    website = on_the_website(outlook, f"{top}\r\n{body}", monkeypatch)
    assert [ours[key] for key in ("label", "tone", "warned", "reasons")] == [website[key] for key in ("label", "tone", "warned", "reasons")]
    assert ours["warned"] or kind != "words"


@pytest.mark.parametrize("seed", range(2))
def test_lines_that_are_no_headers_change_no_answer(seed):
    lines = ["X-Note: ok", "Link: https://evil-link.example/a", "Message-ID: <1@x.example>", "Reply-To: other@evil.example", FORGED.strip(), " folded",
             "Return-Path: <b@evil.example>", "From Monday, prices change", ": x"]
    broken = ["not a header", "\u00e9t\u00e9: x", "<b>hi</b> there", "--x", "Pay at https://pay-now.example/x today", "Send gift cards now", ""]
    luck, verdicts = random.Random(seed), set()
    for _ in range(100):
        words = luck.choice([A_WARNING, "Lunch at noon?", "Your PayPal account is on hold. Confirm at https://account-confirm.example/check within 24 hours."])
        kind, page, end = luck.choice(["plain", "html", "alternative"]), _as_page(words), luck.choice(["\r\n", "\n"])
        block = ["From: PayPal <service@paypal.com>", "Subject: Hi", "Received: from a.example", *luck.sample(lines, luck.randint(0, 5)), {
            "plain": "Content-Type: text/plain", "html": "Content-Type: text/html"}.get(kind, "Content-Type: multipart/alternative; boundary=q1")]
        luck.shuffle(block)
        for _ in range(luck.randint(1, 2)):
            block.insert(luck.randint(0, len(block)), luck.choice(broken))
        top = "".join(line + end for line in block)
        body = {"plain": words, "html": page}.get(kind, f"--q1{end}Content-Type: text/html{end}{end}{page}{end}--q1--{end}")
        raw = put_together(json.dumps({"headers": top, "text" if kind == "plain" else "html": words if kind == "plain" else page}).encode())
        website, ours = [(parse_email(one), scan(one, offline=True)) for one in (f"{top}{end}{body}", raw)]
        assert (ours[1].score, ours[1].verdict) == (website[1].score, website[1].verdict), block
        for field in ("from_addr", "reply_to", "return_path", "subject", "dmarc", "proven_domains"):
            assert getattr(ours[0], field) == getattr(website[0], field), block
        verdicts.add(ours[1].verdict)
    assert len(verdicts) == 3


PARTS = "Received: from a.example\r\nFrom: Dev Team <dev@acme.example>\r\nSubject: Parser log\r\nContent-Type: multipart/mixed; boundary=q1\r\n"


@pytest.mark.parametrize("words", ["Content-x:\n" + "=" * 1_380_000, "Content-x:\n" + "=\n" * 690_000, "\n" * 1_380_000 + "a", "content-" * 170_000,
                                   ("Content-x:" + " " * 90 + "\n") * 13_000], ids=["=", "= and a line", "empty lines", "one name", "many names"])
def test_coding_the_words_takes_no_time(words):
    for top in ("", PARTS, PARTS + "not a header\r\n", "\r\n" + PARTS.replace("mixed; boundary=q1", "mixed\r\nContent-Transfer-Encoding: base64")):
        body, began = json.dumps({"headers": top, "html": words}).encode(), time.perf_counter()
        raw = put_together(body)
        assert time.perf_counter() - began < 0.5 and len(raw) < 2_000_000


def test_many_lines_about_the_packing_take_no_time():
    began = time.perf_counter()
    put_together(json.dumps({"headers": "From: a@b.example\r\n" + "Content-Type: a\r\n" * 40_000, "html": "<p>Hi</p>"}).encode())
    assert time.perf_counter() - began < 0.6


@pytest.mark.parametrize("first, kind", [("Content-Type: text/plain", "plain"), ("content-type:text/html ", "plain"), ("Content-Type: text/plain", "html")])
@pytest.mark.parametrize("end", ["\r\n", "\n", "\r"], ids=["CRLF", "LF", "CR"])
def test_words_that_start_like_harmless_headers_are_read_as_they_were_sent(first, kind, end):
    """The parser reads such words as they were written, with the cuts of quoted-printable in them, also in the middle of a link.
    In a part of an email made of parts, Outlook doesn't say how they were written (test_words_that_quote_a_page_in_a_part_stay_words)."""
    for pad in range(0, 80, 4):
        words = f"{first}{end}{end}{'x' * pad} " + (A_WARNING if kind == "plain" else A_WARNING_PAGE)
        coded = quopri.encodestring(words.encode()).decode()
        for says in ("image/png", f"text/{kind}"):
            top = f"{SHORT_TOP}Content-Type: {says}\r\nContent-Transfer-Encoding: quoted-printable\r\n".replace("\r\n", end)
            sent = f"{top}{end}{coded}"
            if says == "image/png" and kind == "html":
                continue        # Outlook has no page for it
            website, ours = [(case.score, sorted(found.title for found in case.findings)) for case in (
                scan(sent, offline=True), scan(put_together(json.dumps({"headers": top, "text" if kind == "plain" else "html": words}).encode()), offline=True))]
            assert ours == website, (pad, says)


def test_words_in_code_below_a_broken_line_are_read_as_what_the_headers_say():
    """All of it is read in code then, with those lines too, so what comes out depends on them."""
    seen = set()
    for kind, words, more in itertools.product(("text/html; charset=UTF-8", "application/xhtml+xml"), (A_COMMAND, A_WARNING, "Lunch at noon?"), range(4)):
        top = ("Received: from a.example\r\nSubject: Hi\r\nContent-Transfer-Encoding: base64\r\nFrom: Sam <sam@home.example>\r\n"
               f"Content-Type: {kind}\r\n<b>hi</b> there\r\nContent-Transfer-Encoding: base64\r\nX-Note: ok\r\nsee you{'u' * more}\r\n")
        website, ours = [(case.score, sorted(found.title for found in case.findings)) for case in (
            scan(f"{top}\r\n{base64.encodebytes(words.encode()).decode()}", offline=True),
            scan(put_together(json.dumps({"headers": top, "text": words}).encode()), offline=True))]
        assert ours == website, (kind, words, more)
        seen.add(website[0])
    assert len(seen) > 1


@pytest.mark.parametrize("line", ['Content-Type: text/plain; name="update.exe"', 'Content-Type: text/plain\r\n\t; name="update.exe"', 'Content-Type: text/plain\r name="update.exe"',
                                  'Content-Type: text/plain\n ;name="update.exe"', 'Content-Type: text/html\r\nContent-Disposition: attachment; filename="update.exe"',
                                  'Content-Type: text/plain\r\n\r\nHi\r\n--x\r\nContent-Type: application/x-msdownload; name="update.exe"'])
def test_harmless_words_hide_no_file(line):
    for top in ("", PARTS, PARTS + "not a header\r\n"):
        for kind in ("text", "html"):
            email = parse_email(put_together(json.dumps({"headers": top, kind: f"{line}\r\n\r\nMZ_dummy"}).encode()))
            assert email.attachments == [] and "MZ_dummy" in email.body_seen, (top, kind)


@pytest.mark.parametrize("quote", ["at the start", "in the middle", "with a link", "with hidden words", "long"])
def test_words_that_quote_a_page_in_a_part_stay_words(quote):
    """Outlook doesn't say how a part was written. Many senders write one in base64, and then the
    parser never reads such words as a page, or twice: also below a broken line, or when the top says
    quoted-printable, which breaks the standard."""
    coded = "<p>" + "".join(f"&#{ord(letter)};" for letter in A_COMMAND) + "</p>"
    kind, words = {
        "at the start": ("text", f"Content-Type: text/html\r\n\r\n{coded}"),
        "in the middle": ("text", f"Hi team, a sample from our log:\r\n\r\n--sample\r\nContent-Type: text/html\r\n\r\n{coded}\r\n--sample--\r\n"),
        "with a link": ("text", 'Content-Type: text/html\r\n\r\n<p>Log line: <a href="https://secure-account-verify.example/login">https://microsoft.com/</a></p>'),
        "with hidden words": ("html", f'Content-Type: text/plain\r\n\r\n<p>Monthly invoice ready.</p><div style="display:none">{A_COMMAND}</div>'),
        "long": ("text", "Content-Type: text/plain\r\n\r\n" + "hello world\r\n" * 15_000),
    }[quote]
    broken = PARTS.replace("Content-Type: multipart", "not a header\r\nContent-Type: multipart")
    for top in (PARTS, PARTS.replace("mixed", "alternative"), broken, PARTS + "Content-Transfer-Encoding: quoted-printable\r\n"):
        sent = "\r\n".join([top, "--q1", f"Content-Type: text/{'plain' if kind == 'text' else 'html'}; charset=UTF-8",
                            "Content-Transfer-Encoding: base64", "", base64.encodebytes(words.encode()).decode(), "--q1--", ""])
        website, ours = [(case.score, sorted(found.title for found in case.findings)) for case in (
            scan(sent, offline=True), scan(put_together(json.dumps({"headers": top, kind: words}).encode()), offline=True))]
        assert ours == website, top


def test_words_that_quote_a_page_stay_words_without_headers():
    """With no headers from Outlook, nothing says the words were ever read as a page."""
    words = "Content-Type: text/html\r\n\r\n<p>" + "".join(f"&#{ord(letter)};" for letter in A_COMMAND) + "</p>"
    shown = f"{SHORT_TOP}Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{base64.encodebytes(words.encode()).decode()}"
    ours, website = scan(put_together(json.dumps({"headers": "", "text": words}).encode()), offline=True), scan(shown, offline=True)
    assert (ours.score, ours.verdict) == (website.score, website.verdict)


def test_words_about_an_email_never_become_a_part_of_it(outlook, monkeypatch):
    words = ("Here is the sample from our log:\r\n\r\n--sample\r\nContent-Type: application/x-msdownload; name=\"update.exe\"\r\n"
             "Content-Disposition: attachment; filename=\"update.exe\"\r\n\r\nMZ_dummy\r\n--sample--\r\n")
    top = "Received: from a.example\r\nFrom: Dev Team <dev@acme.example>\r\nSubject: Parser log\r\nContent-Transfer-Encoding: base64\r\n"
    ours = in_pieces(outlook, headers=top, text=words).json()
    assert ours["warned"] is False
    assert ours == on_the_website(outlook, f"{top}\r\n{base64.encodebytes(words.encode()).decode()}", monkeypatch)
    for kind in ("text", "html"):
        # From the start, or after words, with any line ending.
        for given in (words, words[words.index("Content-"):], " \n" + words[words.index("Content-"):].replace("\r\n", "\r"), words.replace("\r\n", "\n")):
            email = parse_email(put_together(json.dumps({"headers": top, kind: given}).encode()))
            assert email.attachments == [] and "update.exe" in email.body_seen


@pytest.mark.parametrize("space", [chr(n) for n in range(0x110000) if chr(n).isspace()], ids=lambda space: f"U+{ord(space):04X}")
def test_white_space_before_a_line_about_a_part_makes_no_part(space):
    words = f'{space * 2}Content-Type: application/x-msdownload; name="update.exe"\r\n\r\nMZ_dummy'
    coded = PARTS.replace("Content-Type: multipart/mixed; boundary=q1", "Content-Transfer-Encoding: base64")
    silent = PARTS.replace("Content-Type: multipart/mixed; boundary=q1\r\n", "")
    for top in ("", PARTS, PARTS + "not a header\r\n", coded, silent):
        for kind in ("text", "html"):
            email = parse_email(put_together(json.dumps({"headers": top, kind: words}).encode()))
            assert email.attachments == [] and "MZ_dummy" in email.body_seen, (top, kind)


def test_the_words_are_read_exactly_as_they_were():
    pieces = ["=", "==", "=3D", "=\n", "= ", " ", "\t", "\r", "\n", "\r\n", "-", "--", "--x", "Content-Type: text/html", "content-", "c", "a", "4", "\0", "\x0c", "\u2028", "\u8bf7", "\U0001F431", "."]
    luck = random.Random(11)
    for _ in range(3000):
        words = "x" + "".join(luck.choices(pieces, k=luck.randint(0, 12)))
        for given in (words, words[1:] or "x"):
            if given.strip():
                message = read_message(put_together(json.dumps({"text": given}).encode()))
                assert not message.is_multipart() and message.get_payload(decode=True) == given.encode(), given
                coding = luck.choice(["base64", "quoted-printable", "8bit"])
                top = f"From: a@b.example\r\nContent-Transfer-Encoding: {coding}\r\n"
                written = read_message(put_together(json.dumps({"headers": top, "text": given}).encode())).get_payload(decode=True).decode()
                assert re.sub("\r\n?", "\n", written) == re.sub("\r\n?", "\n", given), (coding, given)


@pytest.mark.parametrize("letters, words", [("windows-1252", "Caf\u00e9 \u20ac5"), ("iso-8859-1", "Caf\u00e9 \u20ac5"), ("us-ascii", "Caf\u00e9 \u20ac5"), ("made-up", "Caf\u00e9"),
                                            ("gb18030", "\u8bf7\u4ed8\u6b3e \U0001F431"), ("shift_jis", "\u8bf7 \U0001F431"), ("iso-2022-jp", "\u6765\u9031 ~{x"),
                                            ("utf-7", "Win+R \u20ac"), ("utf-16", "Pay 5 now"), ("utf-16le", "\u8bf7 5"), ("cp037", "Pay 5"), ("idna", "Pay 5")])
def test_the_letters_the_headers_name_hold_the_words(letters, words):
    for coding in ("base64", "quoted-printable", "8bit"):
        for kind, given in (("plain", {"text": words}), ("html", {"html": words}), ("plain", {"html": words}), ("html", {"text": words})):
            top = f"From: a@b.example\r\nContent-Type: text/{kind}; charset={letters}\r\nContent-Transfer-Encoding: {coding}\r\n"
            assert words in parse_email(put_together(json.dumps({"headers": top, **given}).encode())).body_seen, (coding, kind, given)


@pytest.mark.parametrize("boundary", ["q1", '"a b"', '"x+(1)"', "caf\u00e9", '""', "*=%0Aq", "*=us-ascii''a%0D%0Ab", '"' + "b" * 2000 + '"', "notes", "--", "<b>"])
def test_any_boundary_holds_the_page(boundary):
    named = "boundary" + (boundary if boundary[0] == "*" else "=" + boundary)
    for words in (HTML, HTML + "\r\n--" + boundary.strip('"') + "\r\nPay the fee", "Content-Type: image/png\r\n\r\n" + HTML):
        email = parse_email(put_together(json.dumps({"headers": f"From: a@b.example\r\nContent-Type: multipart/mixed; {named}\r\n", "html": words}).encode()))
        assert email.pages[0].split() == words.split() and not email.attachments


PACKING = ("mime-version", "content-type", "content-transfer-encoding", "content-disposition")


def _fields(raw):
    """The headers in it but for how it was packed, and the lines among them that are words."""
    message = read_message(raw)
    ended = lambda text: re.sub("\r\n?", "\n", text)  # noqa: E731
    return [(name, ended(value)) for name, value in message.raw_items() if name.lower() not in PACKING], list(map(ended, message.policy.words))


def test_any_block_of_headers_is_read_as_in_the_email_it_came_from():
    pieces = ["From: a@b.example", "from : c@d.example", "FROM\t: Desk <e@f.example>", "Reply-To: x@evil.example", "Reply-To : y@evil.example",
              "Subject: Hi", "Subject:", "Subject: =?UTF-8?B?8J+QsQ==?=", "To: caf\u00e9 <sam@home.example>", FORGED.strip(), "X-Note: ok", "X: ",
              "ARC-Seal: i=1; cv=none", "List-Id: <l.example>", "Content-Type: multipart/mixed; boundary=x", "Content-Type : image/png",
              "Content-Transfer-Encoding: base64", "MIME-Version: 1.0", " Reply-To: folded@evil.example", "\tand more", " ", "", ":", ": x",
              "From Monday, prices change", ">From a", "no header here", "--x", "--notes", "Pay now: https://pay.example/x", "\u2028From: z@z.example",
              "\x0bFrom: v@v.example", "X-\u00e9: 1", "\0"]
    luck = random.Random(27)
    for _ in range(4000):
        block = "Received: from a.example\r\n" + "".join(
            luck.choice(pieces) + luck.choice(["\r\n"] * 6 + ["\r", "\n", "\r\r\n"]) for _ in range(luck.randint(1, 9)))
        email = put_together(json.dumps({"headers": block, "text": "Hello there", "name": "Outlook", "address": "o@outlook.example",
                                         "subject": "Shown"}).encode())
        (real, left_out), (ours, ours_left_out) = _fields(f"{block}\r\nHello there\r\n".encode()), _fields(email)
        ours = [(name, value) for name, value in ours if name.lower().removeprefix("x-") not in PACKING]
        said = {name.lower() for name in re.findall(r"(?m)^([!-9;-~]+)[ \t]*:", re.sub("\r\n?", "\n", block))}
        filled = [("From", '"Outlook" <o@outlook.example>')] * ("from" not in said) + [("Subject", "Shown")] * ("subject" not in said)
        assert ours == real + filled, block
        # The last of them can be a line that starts with "From ". On the website it is the first of the words.
        assert ours_left_out[:len(left_out)] == left_out and all(line.startswith("From ") for line in ours_left_out[len(left_out):]), block
        website = parse_email(_as_sent(block, "\r\n", "Hello there", "text/plain"))
        assert ("Hello there" in parse_email(email).body_seen) == ("Hello there" in website.body_seen), block


A_COMMAND = "To fix your Outlook sync, press Win+R, paste and run: powershell -w hidden -enc JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAA="


def _said_about_packing(luck, end):
    """Lines that say how an email was packed: none of a kind, one, or two that don't agree. Some go on in the next line."""
    kinds = ["text/html", "text/html; charset=UTF-8", "application/xhtml+xml", "text/plain", "text/plain; charset=UTF-8", "foo/bar", "text", "image/png",
             "message/x", "application/octet-stream", 'multipart/alternative; boundary="q1"', "multipart/mixed; boundary=q1", "multipart/related"]
    lines = [f"Content-Type: {luck.choice(kinds)}" for _ in range(luck.choice([0, 1, 1, 1, 2]))]
    lines = [line.replace("; ", ";" + end + luck.choice(" \t")) if luck.random() < 0.4 else line for line in lines]
    lines += ["Content-Transfer-Encoding: " + luck.choice(["base64", "quoted-printable", "8bit", "7bit"]) for _ in range(luck.choice([0, 0, 1, 1, 2]))]
    lines += ["Content-Disposition: " + luck.choice(["inline", "attachment"]) for _ in range(luck.choice([0, 0, 0, 1, 2]))]
    return luck.sample(lines, len(lines))


def _block(luck, end):
    """Headers of any shape: words above them, how the email was packed anywhere and twice, and a line that is no header."""
    lines = [luck.choice(["hello world", "Fwd, see below"]), *_said_about_packing(luck, end), ""] if luck.random() < 0.3 else []
    top = ["Received: from a.example", "From: Sam <sam@home.example>", "Message-ID: <1@a.example>", luck.choice(["Subject: Hi", f"Subject: Hi{end} there"]),
           *_said_about_packing(luck, end)]
    lines += luck.sample(top, len(top))
    if luck.random() < 0.4:
        lines += [luck.choice(["not a header", "--x", "<b>hi</b> there"]), *_said_about_packing(luck, end), *luck.sample(["X-Note: ok", "see you"], luck.randint(0, 2))]
    return "".join(line + end for line in lines)


def _as_sent(top, end, words, kind):
    """The email these headers came from: its words in the coding they name, inside one part when they name parts."""
    message = read_message(parser._find_source(top.encode())[1] + end.encode())
    coding = message.get("Content-Transfer-Encoding", "")
    rest = message.preamble if message.is_multipart() else message.written
    named = [message.get("Content-Type", "")] if message.get_content_maintype() == "multipart" else re.findall(
        r"^content-type:\s*(multipart/.*(?:\n[ \t].*)*)", re.sub("\r\n?", "\n", rest or ""), re.M | re.I)
    # A line of the words that looks like the start of a part only stays one when it is coded. An email with headers that
    # say so, or that say nothing about its words, is taken for one whose sender knew that. So is a part with any such
    # line: Outlook doesn't say how a part was written, and many senders write one in base64.
    silent = not (coding or named or "Content-Type" in message or (rest or "").strip())
    if named and re.search(r"(?:\A|[\r\n])content-[\w-]*[ \t]*:", words.lstrip(), re.I) or silent and "update.exe" in words:
        coding = "base64"
        top += f"Content-Transfer-Encoding: base64{end}" if silent else ""
    coded = {"base64": base64.encodebytes, "quoted-printable": quopri.encodestring}.get(coding, bytes)(words.encode()).decode()
    if not named:
        return f"{top}{end}{coded}"
    line = "--q1" if "q1" in named[0] else "--other"
    return end.join([top, line, f"Content-Type: {kind}; charset=UTF-8", *[f"Content-Transfer-Encoding: {coding}"] * bool(coding), "", coded, line + "--", ""])


@pytest.mark.parametrize("seed", [first + n for first in (1300, 7700, 9900) for n in range(8)])
def test_a_thousand_blocks_of_headers_change_no_answer(seed):
    """150 blocks for each seed, and three emails for each block."""
    luck, seen = random.Random(seed), set()

    def checked(make):
        began = time.perf_counter()
        case = scan(make(), offline=True)
        return time.perf_counter() - began, (case.score, case.verdict, sorted((found.title, found.weight) for found in case.findings if found.weight))

    for _ in range(150):
        end = luck.choice(["\r\n", "\n", "\r"])
        top = _block(luck, end)
        lead = luck.choice(["", luck.choice(["", "  ", "\t", "\n ", "\r\n\r\n", "\u00a0", "\u3000"]) + luck.choice(
            ["Content-Type: text/plain", 'Content-Type: application/x-msdownload; name="update.exe"']) + end * 2])
        coded_page = "<p>" + "".join(f"&#{ord(letter)};" for letter in A_COMMAND) + "</p>"
        for page, words in ((luck.choice([coded_page, A_WARNING_PAGE]), A_COMMAND), ("", luck.choice([A_COMMAND, A_WARNING])), (luck.choice(["", "<p>Lunch at noon?</p>"]), "Lunch at noon?")):
            raw = _as_sent(top, end, lead + page, "text/html") if page else ""
            if not (page and any("<p>" in one for one in parse_email(raw).pages)):
                page, raw = "", _as_sent(top, end, lead + words, "text/plain")      # the website reads no page in it
            body = json.dumps({"headers": top, "html" if page else "text": lead + (page or words)}).encode()
            for _ in range(3):      # another program can take the time of one try
                (website_time, website), (our_time, ours) = checked(lambda: raw), checked(lambda: put_together(body))
                if our_time < website_time + 0.5:
                    break
            assert ours == website and our_time < website_time + 0.5, (top, lead, page or words)
            seen.add((ours[1], bool(page), "--q1" in raw))
    assert {(verdict, page, parts) for verdict in ("MALICIOUS", "LIKELY CLEAN") for page in (True, False) for parts in (True, False)} <= seen


A_WARNING = "URGENT! Your Microsoft 365 account is suspended. Confirm your password at https://0ffice365-secure-login.example/auth now!"
A_WARNING_PAGE = ('<p>URGENT! Your Microsoft 365 account is suspended. Confirm your password <a href="https://0ffice365-secure-login.example/auth">'
                  "here</a> now!</p>")
SHORT_TOP = "Received: from mail.notice.example\r\nFrom: Account Desk <desk@notice.example>\r\nSubject: Account alert\r\n"


@pytest.mark.parametrize("seed", range(4))
def test_any_length_gets_the_answer_of_the_website(monkeypatch, seed):
    # The same limits, a hundred times smaller, so that hundreds of emails take seconds.
    for name in ("_MAX_READ", "_WORDS_KEPT", "_WORK_FREE"):
        monkeypatch.setattr(parser, name, getattr(parser, name) // 100)
    monkeypatch.setattr(parser._Limits, "most_read", parser._MAX_READ)
    luck, seen = random.Random(seed), []

    def answer_to(raw):
        case = scan(raw, offline=True)
        return case.score, case.verdict, [(found.title, found.detail) for found in case.findings], [url.url for url in case.urls]

    for _ in range(60):
        kind = luck.choice(["text", "html"])
        warning, fillings = (A_WARNING, ["Thank you for your order. "]) if kind == "text" else (A_WARNING_PAGE, [
            "<!-- note -->", "<style>p{color:#fff}</style>", "<p>Thank you for your order.</p>", '<p style="display:none">quiet words</p>'])
        filling, size = luck.choice(fillings), luck.choice([0, 0, 300, 3000, 4900, 5200, 9000, 14_000])
        times = size // len(filling)
        at = luck.choice([0, times // 2, times])
        words = filling * at + luck.choice(["", warning]) + filling * (times - at) or "Hello"
        top = SHORT_TOP + ("X-Pad: " + "A" * 90 + "\r\n") * luck.choice([0, 0, 5, 30, 60, 100])
        website = answer_to(f"{top}Content-Type: text/{kind.replace('text', 'plain')}; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{words}")
        ours = answer_to(put_together(json.dumps({"headers": top, kind: words}).encode()))
        assert ours == website
        seen.append((any("couldn't read all" in title for title, _ in ours[2]), ours[1]))
    assert {cut for cut, _ in seen} == {True, False} and {verdict for _, verdict in seen} >= {"LIKELY CLEAN", "MALICIOUS"}


@pytest.mark.parametrize("name", ["PayPal <service@paypal.com>", "service@paypal.com", "\u05d0 <service@paypal.com>", "=?utf-8?q?=3Cservice@paypal.com=3E?=",
                                  "service\uff20paypal.com", "(service@paypal.com)", "a, service@paypal.com", "'service@paypal.com'"])
@pytest.mark.parametrize("address, sender", [
    ("/O=EXCHANGELABS/OU=GROUP/CN=RECIPIENTS/CN=SAM", ""), ("", ""), ("@", ""), ("sam", ""), ("x@evil.example", "x@evil.example"),
    ("<X@Evil.example>", "x@evil.example"), ("x@evil.example\r\nReply-To: a@b.example", "x@evil.example"),
    ('"your bank"@evil.example', '"yourbank"@evil.example')])
def test_the_senders_address_never_comes_from_the_name(name, address, sender):
    ours = parse_email(put_together(json.dumps({"name": name, "address": address, "text": "Hello"}).encode()))
    assert (ours.from_addr, ours.reply_to) == (sender, "")
    assert "service" in ours.from_display and "paypal" in ours.from_display


@pytest.mark.parametrize("body", [b"[]", b"1", b"{", b"\xff", b"{}", b'{"text": " ", "html": null}', b'{"headers": "Subject: Hi"}', b"[" * 100_000])
def test_pieces_without_an_email_in_them(outlook, body):
    assert check(outlook, body, **{"X-CatPhish-Part": "words"}).status_code == 400 and _count("anon_uses") == 0


def test_a_refused_check_does_no_work_and_takes_nobodys_turn(outlook, monkeypatch):
    monkeypatch.setattr(app_module, "_ANON_DAILY_LIMIT", 1)
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "testserver")
    assert in_pieces(outlook, text="Hello").status_code == 200
    budget = app_module.app.state.work_budget
    begun = len(budget._starts)
    monkeypatch.setattr(budget, "per_caller", 100)
    monkeypatch.setattr(app_module, "scan", work := Mock())
    monkeypatch.setattr(outlook_addin, "put_together", work)
    monkeypatch.setattr(outlook_addin, "has_words", read := Mock(return_value=False))
    words = json.dumps({"text": "Hello"}).encode()
    tagged = {"X-CatPhish-Part": "words"}
    refused = [check(outlook, words, **tagged), check(outlook, b"{}", **tagged), check(outlook, b"", **tagged),
               check(outlook, b"x" * (MOST + 1), **tagged), check(outlook, words, Origin="https://evil.example", **tagged)]
    assert [reply.status_code for reply in refused] == [429, 429, 400, 413, 403]
    work.assert_not_called()
    read.assert_not_called()
    assert len(budget._starts) == begun


@pytest.mark.parametrize("body, origin, status", [
    (b'{"text": "Hi"}', "chrome-extension://abc", 403), (b'{"text": "Hi"}', "moz-extension://abc", 403), (b'{"text": "Hi"}', "https://evil.example", 403),
    (b"x" * (MOST + 1), "https://testserver", 413), (b"", "https://testserver", 400), (b"{}", "https://testserver", 400)])
def test_refused_checks_keep_nobody_from_a_real_one(outlook, monkeypatch, body, origin, status):
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "testserver")
    asked = {"X-CatPhish-Part": "words", "Origin": origin}
    budget = app_module.app.state.work_budget
    assert [check(outlook, body, **asked).status_code for _ in range(budget.per_caller)] == [status] * budget.per_caller
    assert in_pieces(outlook, text="Hello").status_code == 200 and _count("anon_uses") == 1
    if status != 403:       # those never get past the door
        assert check(outlook, body, **asked).status_code == status
        for _ in range(2 * budget.per_caller):
            last = check(outlook, body, **asked)
        assert last.status_code == 429 and "needs_auth" not in last.text


@pytest.mark.parametrize("value", [5, 1e15, True, ["Hi"], {"a": "Hi"}, float("nan")])
def test_only_text_counts_as_words(outlook, value):
    assert put_together(json.dumps({"html": value}).encode()) == b""
    assert check(outlook, json.dumps({"text": value}).encode(), **{"X-CatPhish-Part": "words"}).status_code == 400
    assert parse_email(put_together(json.dumps({"text": "Hello", "headers": value, "name": value, "address": value, "subject": value}).encode())).from_addr == ""


def test_no_answer_is_ever_kept_on_the_way(outlook, monkeypatch):
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "testserver")
    replies = [check(outlook), check(outlook, b""), check(outlook, b"x" * (MOST + 1)), check(outlook, Origin="https://other.example")]
    monkeypatch.setattr(app_module.app.state.work_budget, "per_caller", 0)
    replies.append(check(outlook))
    assert [(reply.status_code, reply.headers["Cache-Control"]) for reply in replies] == [
        (status, "no-store") for status in (200, 400, 413, 403, 429)]


def test_it_counts_as_a_guests_check_on_the_website_does(outlook):
    limit = app_module._ANON_DAILY_LIMIT
    for _ in range(limit - 1):      # the same email again is a new check, as it was before
        assert check(outlook).status_code == 200
    assert outlook.get("/api/config").json()["anon_scans_left"] == 1
    assert outlook.post("/api/scan", json={"raw": "Hi"}).status_code == 200
    refused = check(outlook)
    assert refused.status_code == 429 and refused.json()["detail"]["needs_auth"] is True


def test_nothing_about_the_email_is_saved_even_when_someone_is_signed_in(outlook, tmp_path, caplog, monkeypatch):
    monkeypatch.setattr(db, "user_for_session", lambda *a, **kw: {"id": "someone", "email": "someone@home.example"})
    with caplog.at_level(logging.DEBUG):
        reply = check(outlook, SCAM.replace(b"\n\n", b"\n\nzebra-quilt-lantern ", 1), Cookie="__session=x")
    assert reply.status_code == 200 and "set-cookie" not in reply.headers
    saved = b"".join(path.read_bytes() for path in tmp_path.glob("gmail.db*"))
    for word in ("zebra-quilt-lantern", "0ffice365"):
        assert word.encode() not in saved and word not in caplog.text
    assert _count("scans") == 0 and _count("anon_uses") == 1


def test_the_ai_and_the_links_need_the_words_in_the_pane(outlook, monkeypatch):
    seen, real = [], app_module._admit_scan
    monkeypatch.setattr(app_module, "_admit_scan", lambda *a, **kw: seen.append(real(*a, **kw)) or seen[-1])
    check(outlook)
    outlook.post(CHECK, content=SCAM, headers={"Origin": "http://testserver"})
    assert [access.full for access in seen] == [True, False]


def test_another_website_cannot_use_up_someones_checks(outlook, monkeypatch):
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "testserver")
    monkeypatch.setattr(app_module, "scan", scan := Mock())
    for origin in ("https://evil.example", "null", "https://testserver.evil.example", "https://outlook.live.com"):
        assert check(outlook, Origin=origin).status_code == 403
    scan.assert_not_called()
    assert _count("anon_uses") == 0


def test_too_big_and_empty(outlook, monkeypatch):
    monkeypatch.setattr(app_module, "scan", scan := Mock())
    assert check(outlook, b"x" * (MOST + 1)).status_code == 413
    assert check(outlook, b"y" * (7 * 1024 * 1024)).status_code == 413
    assert check(outlook, b" \r\n ").status_code == 400 and check(outlook, b"").status_code == 400
    scan.assert_not_called()
    assert _count("anon_uses") == 0


@pytest.mark.parametrize("place, name", [(app_module, "scan"), (outlook_addin, "put_together")])
def test_a_check_that_fails_says_so_and_does_not_count(outlook, monkeypatch, caplog, place, name):
    monkeypatch.setattr(place, name, Mock(side_effect=ValueError("secret words of the email")))
    assert in_pieces(outlook, text="Hello").status_code == 503
    assert "secret words" not in caplog.text and _count("anon_uses") == 0


def test_a_network_that_asks_too_often_waits(outlook, monkeypatch):
    monkeypatch.setattr(app_module.app.state.work_budget, "per_caller", 0)
    reply = check(outlook)
    assert reply.status_code == 429 and "needs_auth" not in reply.text


# ---- in a browser ----------------------------------------------------------

@pytest.fixture
def pane(site, monkeypatch):  # noqa: F811
    """The pane, with an email open and the stand-in where Microsoft's script goes."""
    monkeypatch.setenv("CATPHISH_OUTLOOK_BUTTON", "on")
    browser, base = site
    opened = []

    def show(email, reply=None, **device):
        page = browser.new_page(**device)
        opened.append(page)
        page.asked, page.blocked, page.sent, page.troubles = [], [], [], []
        page.on("request", lambda request: page.asked.append(request.url))
        page.on("requestfailed", lambda request: page.blocked.append(request.url) if request.failure == "csp" else None)
        page.on("console", lambda message: page.troubles.append(message.text) if message.type == "error" else None)
        page.on("pageerror", lambda error: page.troubles.append(str(error)))
        page.add_init_script(f"window.openEmail = {json.dumps(email)}")
        page.route("https://**/*", lambda route: route.abort())
        page.route("https://appsforoffice.microsoft.com/lib/1/hosted/office.js",
                   lambda route: route.fulfill(content_type="text/javascript", body=STANDIN.read_text(encoding="utf-8")))
        if reply is not None:
            def answer(route):
                page.sent.append(route.request.post_data_buffer)
                route.fulfill(json=reply)
            page.route("**" + CHECK, answer)
        page.goto(base + PANE)
        page.locator("#check").wait_for()
        return page
    yield show
    for page in opened:
        page.close()


def _tap(page):
    page.locator("#check").click()
    page.locator("#check:enabled").wait_for()


def _wants_to_load(where):
    """An email that asks for something from `where` in many ways, and wants to run."""
    return f"""<html><head><style>@import "{where}?1"; p{{background:url({where}?2)}}</style><link rel="stylesheet" href="{where}?3">
<meta http-equiv="refresh" content="0;url={where}?4"></head><body onload="parent.ran=1"><p>Hi</p><img src="{where}?5" onerror="parent.ran=1">
<script>parent.ran=1</script><iframe src="{where}?6"></iframe><svg><image href="{where}?7"/></svg><video src="{where}?8" autoplay></video></body></html>"""


@pytest.mark.parametrize("email", [EMAIL, OLDER, PHONE, LARGE], ids=["whole", "older", "phone", "large"])
def test_nothing_in_the_email_is_loaded_shown_or_run(pane, email):
    html = _wants_to_load("https://track.example/x") + _wants_to_load("/api/config")
    raw = b"From: a@b.example\r\nContent-Type: text/html\r\n\r\n" + html.encode()
    page = pane({**email, "file": email["file"] if email is LARGE else in_file(raw), "html": html}, A_SCAM)
    page.wait_for_load_state("networkidle")
    assert page.evaluate("calls") == ["onReady"]
    page.asked.clear()
    page.evaluate("new MutationObserver((all) => all.forEach((one) => one.addedNodes.forEach((node) => (window.put = window.put || []).push(node.nodeName))))"
                  ".observe(document, { childList: true, subtree: true })")
    _tap(page)
    page.wait_for_timeout(300)
    assert page.locator("h1").inner_text() == "Likely scam"
    # The answer brings letters of its own along, from the pane's own styles.
    assert [url for url in page.asked if "/static/fonts/" not in url] == [page.url.removesuffix(PANE) + CHECK]
    [sent] = page.sent
    assert sent == raw if email is EMAIL else held(read(put_together(sent))) == ("text/html", html)
    assert set(page.evaluate("put")) <= {"H1", "H2", "P", "UL", "OL", "LI", "STRONG", "SPAN", "#text"}
    assert page.evaluate("[window.ran, localStorage.length, sessionStorage.length, document.cookie, frames.length]") == [None, 0, 0, "", 0]
    assert page.context.cookies() == [] and page.troubles == [] and page.blocked == []


def test_an_email_of_the_largest_size_is_sent_in_time(pane):
    raw = RAW + bytes(range(256)) * ((MOST - len(RAW)) // 256)
    page = pane({**EMAIL, "file": in_file(raw)}, A_SCAM)
    _tap(page)
    assert page.sent == [raw]


@pytest.mark.parametrize("email", [{}, {"knows": 13}, {"knows": 5}, {"file": in_file(SCAM + b"\r\n" + b"x" * MOST)}], ids=["whole", "older", "phone", "large"])
def test_a_real_check_is_a_guests_and_is_not_saved(pane, outlook, monkeypatch, email):
    monkeypatch.setattr(app_module, "_ANON_DAILY_LIMIT", 1)
    scam = message_from_bytes(SCAM, policy=policy.default)
    body = scam.get_body(("html", "plain")).get_content()
    page = pane({"from": {"displayName": scam["From"].addresses[0].display_name, "emailAddress": scam["From"].addresses[0].addr_spec},
                 "subject": scam["Subject"], "file": in_file(SCAM), "html": body, "text": re.sub(r"<[^>]+>", " ", body),
                 "headers": SCAM.decode().replace("\r\n", "\n").split("\n\n")[0], **email})
    page.context.add_cookies([{"name": "__session", "value": "someone", "url": page.url}])
    with page.expect_request("**" + CHECK) as asked:
        _tap(page)
    assert "cookie" not in asked.value.all_headers()
    assert page.locator("h1").inner_text() == "Likely scam" and page.locator("#out ul li").count() == 3
    assert page.locator("a").count() == 0 and _count("scans") == 0 and _count("anon_uses") == 1
    _tap(page)
    assert page.locator("h1").inner_text() == "You've used today's checks"
    assert page.locator("#out p").first.inner_text().startswith("You can check more ")


@pytest.mark.parametrize("letters", [16, 32])
def test_it_fits_a_narrow_pane_and_large_letters(pane, letters):
    long = {**A_SCAM, "reasons": [{"title": "W" * 60, "detail": "hxxps://" + "x" * 90 + "[.]example"}]}
    page = pane({**OLDER, "subject": "Y" * 200}, long, viewport={"width": 320, "height": 570})
    page.evaluate("(size) => { document.documentElement.style.fontSize = size; }", f"{letters}px")
    for _ in range(2):
        wide = page.evaluate("[document.documentElement.scrollWidth, document.querySelector('#check').scrollWidth]")
        assert wide[0] <= 320 and wide[1] <= 320
        assert page.locator("#check").bounding_box()["height"] >= 44
        _tap(page)


@pytest.mark.parametrize("around, shown", [("https://outlook.live.com/mail/", True), ("https://outlook.cloud.microsoft/mail/", True),
                                           ("https://outlook.evil.example/", False)])
def test_only_outlook_can_show_the_pane(pane, site, around, shown):  # noqa: F811
    page = pane(EMAIL, A_SCAM)
    # Both under a name of their own: a browser keeps a website away from this computer's addresses.
    page.route("https://catphish.example/**", lambda route: route.fulfill(
        response=route.fetch(url=site[1] + route.request.url.removeprefix("https://catphish.example"))))
    page.route(around, lambda route: route.fulfill(
        content_type="text/html", body=f'<iframe src="https://catphish.example{PANE}"></iframe>'))
    page.troubles.clear()
    page.goto(around, wait_until="load")
    # A refused frame stays without a page, so asking it anything needs a time limit.
    with contextlib.nullcontext() if shown else pytest.raises(sync_api.TimeoutError):
        page.frames[1].locator("#check").wait_for(timeout=10_000 if shown else 2_000)
    assert any("frame-ancestors" in trouble for trouble in page.troubles) is not shown

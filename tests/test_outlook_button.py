"""The "Check this email" button in Outlook (outlook-addin/), run from its real
files against a stand-in for Microsoft's script (tests/outlook_addin/standin.js):
in Node for every request and every answer, in a browser for what a person sees."""

import contextlib
import json
import re
import shutil
import struct
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from email.utils import getaddresses
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app as app_module
from test_site_pages_browser import site, sync_api  # noqa: F401  (a fixture)
from threadline import db, scanner
from threadline.parser import parse_email

ROOT = Path(__file__).resolve().parents[1]
ADDIN = ROOT / "outlook-addin"
STANDIN = ROOT / "tests" / "outlook_addin" / "standin.js"
PANE = "/outlook/pane.html"
MANIFEST = ET.parse(ADDIN / "manifest.xml").getroot()
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "PROPFIND")
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")

EMAIL = {"from": {"displayName": "Parcel Desk", "emailAddress": "desk@parcels.example"}, "subject": "Your parcel",
         "text": "Pay the fee at https://parcels.example/pay today.",
         "headers": "Received: from a.example\r\nTo: sam@home.example\r\nReply-To: Desk\r\n <other@mail.example>\r\nDate: today\r\n"}
SCAM = {"outcome": {"key": "likely_scam", "label": "Likely scam", "tone": "bad", "advice": "Don't click or reply."},
        "findings": [{"severity": "info", "title": "Small thing", "detail": "Not a sign.", "weight": 0},
                     {"severity": "warn", "title": "Third", "detail": "Three.", "weight": 5},
                     {"severity": "bad", "title": "Odd sender", "detail": "It is desk@parcels.example at 10.0.0.1.", "weight": 40},
                     {"severity": "warn", "title": "Fourth", "detail": "Four.", "weight": 1},
                     {"severity": "bad", "title": "Fee", "detail": "See https://parcels.example/pay now.", "weight": 20}],
        "checks": [], "action_plan": {"next_steps": ["Don't pay.", "Call your bank."]}, "verification_step": "Ask them."}
FINE = {"outcome": {"key": "nothing_found", "label": "Nothing found", "tone": "ok",
                    "advice": "That's not a guarantee. Some checks were skipped, and they're listed below."},
        "findings": [{"severity": "ok", "title": "Files", "detail": "None."}],
        "checks": [{"name": "Wording", "status": "done", "detail": "No pressure found."},
                   {"name": "Links", "status": "skipped", "detail": "None."}],
        "action_plan": {"next_steps": ["Stop. Nothing real needs an answer this minute."]}, "verification_step": "Ask them another way."}
USED_UP = {"detail": {"message": "You've used today's guest scans. Sign in free to keep scanning.", "needs_auth": True,
                      "refresh_at": "2026-12-27T00:00:00+00:00"}}


def ok(body=SCAM):
    return {"status": 200, "body": body}


def run(taps=1, email=EMAIL, replies=None, **given):
    made = subprocess.run(["node", str(STANDIN)], capture_output=True, text=True, timeout=30, input=json.dumps(
        {"taps": taps, "email": email, "replies": [ok()] if replies is None else replies, **given}))
    assert made.returncode == 0, made.stderr
    return json.loads(made.stdout)


def words(made):
    return "\n".join(made["screens"][-1]["lines"])


# ---- before and at the tap -------------------------------------------------

@needs_node
def test_nothing_is_read_or_sent_before_the_tap():
    made = run(taps=0)
    assert made["calls"] == ["onReady"] and made["sent"] == [] and made["stored"] == []
    assert made["screens"] == [{"lines": [], "button": "Check this email", "off": False}]


@needs_node
def test_one_tap_sends_the_open_email_once_and_only_what_we_say():
    made = run()
    assert made["before"] == ["onReady"]
    [request] = made["sent"]
    body = json.loads(request.pop("body"))
    assert request == {"url": "/api/scan", "method": "POST", "credentials": "omit", "cache": "no-store", "redirect": "error",
                       "headers": {"Content-Type": "application/json", "Accept": "application/json", "X-CatPhish-Guest-AI": "2"}}
    assert body == {"kind": "email", "offline": False, "raw": (
        "From: Parcel Desk <desk@parcels.example>\nReply-To: Desk <other@mail.example>\nSubject: Your parcel\n\n"
        "Pay the fee at https://parcels.example/pay today.")}
    # Everything the pane touched in Outlook, each part of the email once.
    touched = [call for call in made["calls"] if call.startswith("context.mailbox.item.")]
    assert sorted(set(touched)) == [f"context.mailbox.item.{part}" for part in (
        "body", "body.getAsync", "from", "getAllInternetHeadersAsync", "itemType", "subject")]
    assert [call for call in made["calls"] if call.startswith("read as")] == ["read as html", "read as text"]
    assert made["stored"] == []


@needs_node
def test_more_taps_while_waiting_send_nothing_more():
    made = run(whileWaiting=3)
    assert len(made["sent"]) == 1
    assert made["screens"][1] == {"lines": ["h1: Checking this email", "p: This can take a minute."],
                                  "button": "Check this email", "off": True}
    assert len(run(taps=2, replies=[ok(), ok()])["sent"]) == 2, "a tap after the answer is a new check"


@needs_node
@pytest.mark.parametrize("email", [
    EMAIL, {**EMAIL, "phone": True}, {**EMAIL, "text": "word " * 900}, {**EMAIL, "from": None, "subject": ""},
    {**EMAIL, "subject": "Hi\r\nReply-To: made@up.example"}, {**EMAIL, "text": ""},
    {**EMAIL, "from": {"displayName": "desk@parcels.example", "emailAddress": "desk@parcels.example"}},
])
def test_the_request_is_the_one_the_extension_makes(email):
    source = (ROOT / "extension" / "background" / "service-worker.js").read_text(encoding="utf-8")
    code = "\n".join(re.search(rf"^function {name}\(.*?^}}", source, re.S | re.M).group()
                     for name in ("cleanText", "originalEmail", "buildScanRequest"))
    sender = email["from"] or {}
    name, address = sender.get("displayName", ""), sender.get("emailAddress", "")
    payload = {"sender": f"{name} <{address}>" if name != address else address, "subject": email["subject"], "links": [],
               "replyTo": "" if email.get("phone") else "Desk <other@mail.example>", "bodySnippet": email["text"]}
    theirs = subprocess.run(["node", "-e", code + f"\nconsole.log(JSON.stringify(buildScanRequest('SCAN_EMAIL', {json.dumps(payload)})))"],
                            capture_output=True, text=True, check=True, timeout=30).stdout
    [request] = run(email=email)["sent"]
    assert json.loads(request["body"]) == json.loads(theirs)


@needs_node
@pytest.mark.parametrize("last", ["\u99c5", "\U0001F682"])
def test_the_last_letter_is_never_cut_in_half(last):
    # An emoji is two halves in JavaScript, and half of one is no letter at all.
    start = "word " * 399 + "and "
    raw = json.loads(run(email={**EMAIL, "text": f"{start}{last} more"})["sent"][0]["body"])["raw"]
    assert len(start) == 1999 and raw.split("\n\n", 1)[1] == start + last


# How often "Session " stands in front, and what no longer fits after it.
TOO_LONG = [(100, "booklet" * 201), (100, "https://arts.example/" + "page" * 350), (249, "Wednesday"), (249, "https://arts.example/home")]


@needs_node
@pytest.mark.parametrize("count, word", TOO_LONG, ids=["word", "address", "weekday", "home"])
def test_a_word_or_address_that_does_not_fit_is_left_out_whole(count, word):
    raw = json.loads(run(email={**EMAIL, "text": "Session " * count + word + " end"})["sent"][0]["body"])["raw"]
    assert raw.split("\n\n", 1)[1] == ("Session " * count).strip()


# Addresses can hold any letter, and in some scripts a letter has its marks or its voicing next to it.
SCRIPTS = [("Session " * 247, "https://arts.example/\u4e88\u7d04\u30da\u30fc\u30b8\u6771\u4eac\u5927\u962a"),
           ("Session " * 248 + "Go ", "https://\u6771\u4eac\u9280\u884c\u78ba\u8a8d.example/verify"),
           ("Session " * 248, "arts.example/\u0e02\u0e48\u0e32\u0e27/\u0e27\u0e31\u0e19\u0e19\u0e35\u0e49"),
           ("Session " * 249 + "Go now ", "\u0e14\u0e35"), ("Session " * 249 + "Go now ", "\u304b\u3099"), ("\u3042" * 1998, "\U0001F44D\U0001F3FD\u200D\u2764"),
           ("\u3042" * 1999, "\u1112\u1161\u11ab"),
           # Words written without spaces between them, and an address in a script that runs the other way.
           ("Session " * 249 + "Go up ", "\u56fe\u4e66\u9986"), ("Session " * 249 + "Go ", "\u0e2b\u0e19\u0e31\u0e07\u0e2a\u0e37\u0e2d"),
           ("Day " * 497 + "aaaa ", "www.\u05e1\u05e4\u05e8\u05d9\u05dd.example/\u05e2\u05d1\u05e8\u05d9\u05ea")]
SCRIPT_NAMES = ["path", "host", "thai-path", "thai", "voiced", "emoji", "hangul", "chinese-word", "thai-word", "hebrew-address"]


@needs_node
@pytest.mark.parametrize("before, last", SCRIPTS, ids=SCRIPT_NAMES)
def test_in_any_script_an_address_or_a_letter_stays_whole(before, last):
    raw = json.loads(run(email={**EMAIL, "text": before + last})["sent"][0]["body"])["raw"]
    assert raw.split("\n\n", 1)[1] == before.strip()
    # With room to spare all of it is sent.
    raw = json.loads(run(email={**EMAIL, "text": before[80:] + last})["sent"][0]["body"])["raw"]
    assert raw.split("\n\n", 1)[1] == before[80:] + last


@needs_node
def test_one_endless_word_is_not_read_and_the_pane_says_so():
    made = run(email={**EMAIL, "text": "a" * 2001})
    assert "\n\n" not in json.loads(made["sent"][0]["body"])["raw"]
    assert "We couldn't read this email's words" in words(made) and "not its words, links or attached files" in words(made)


@needs_node
def test_a_name_cannot_pass_for_the_address():
    made = run(email={**EMAIL, "from": {"displayName": 'PayPal <service@paypal.com>"', "emailAddress": "x@evil.example"}})
    raw = json.loads(made["sent"][0]["body"])["raw"]
    assert raw.startswith("From: PayPal service@paypal.com <x@evil.example>\n")
    assert parse_email(raw).from_addr == "x@evil.example"


PADDED = "security@microsoft.com" + " " * 500 + "x"


@needs_node
@pytest.mark.parametrize("name", [PADDED, "W" * 512, "\U0001F682" * 600])
def test_a_long_name_never_pushes_the_address_out(name):
    made = run(email={**EMAIL, "from": {"displayName": name, "emailAddress": "x@evil.example"}})
    raw = json.loads(made["sent"][0]["body"])["raw"]
    line = raw.splitlines()[0]
    assert line.endswith(" <x@evil.example>") and len(line) <= len("From: ") + 512
    assert line[6:20].strip() == name[:14].strip() and parse_email(raw).from_addr == "x@evil.example"


@needs_node
@pytest.mark.parametrize("value, addresses", [
    (PADDED + " <x@evil.example>", ["x@evil.example"]),
    (f'"{PADDED}, <a@bank.example>" <x@evil.example>', ["x@evil.example"]),
    (f'"{PADDED}\\" <a@bank.example>" <x@evil.example>', ["x@evil.example"]),
    (f'"{PADDED} <x@evil.example>', ["x@evil.example"]),
    (f"Desk <a@bank.example>, {PADDED} <x@evil.example>, z@evil.example", ["a@bank.example", "x@evil.example", "z@evil.example"]),
    (", ".join(f"Desk {n} <desk{n}@evil.example>" for n in range(40)), [f"desk{n}@evil.example" for n in range(40)]),
    ("x" * 700 + "@evil.example", ["x" * 700 + "@evil.example"]),
    *((f"billing@bank.example, {'a' * 510} {end}", ["billing@bank.example", "x@evil.example"]) for end in (
        "<x@evil.example> <>", "<x@evil.example> <x>", "x@evil.example <>", "<> <x@evil.example>", "<x@evil.example> <> desk")),
    (f"{'a' * 510} <a@evil.example> <b@evil.example> <>", ["a@evil.example", "b@evil.example"]),
])
def test_a_long_reply_to_keeps_every_address(value, addresses):
    made = run(email={**EMAIL, "headers": f"Reply-To: {value}\r\nDate: today\r\n"})
    [line] = [line for line in json.loads(made["sent"][0]["body"])["raw"].splitlines() if line.startswith("Reply-To: ")]
    assert [address for _, address in getaddresses([line.removeprefix("Reply-To: ")])] == addresses


@needs_node
@pytest.mark.parametrize("value, addresses", [
    ("<x@evil.example> ({pad}, a@bank.example)", ["x@evil.example"]),
    ("x@evil.example (one (two, a@bank.example) {pad}, b@bank.example)", ["x@evil.example"]),
    (r"<x@evil.example> (\) {pad}, a@bank.example \( )", ["x@evil.example"]),
    ('<x@evil.example> (" {pad}, a@bank.example)', ["x@evil.example"]),
    ("({pad}, a@bank.example) Desk <x@evil.example>", ["x@evil.example"]),
    ("<x@evil.example> ({pad}, a@bank.example", ["x@evil.example"]),                # it never ends
    ("Desk ( {pad} <x@evil.example>", ["x@evil.example"]),
    ('"Desk (one" <x@evil.example>, {pad} "two)" <y@evil.example>', ["x@evil.example", "y@evil.example"]),    # no comment at all
    (r'"a\" (b" <x@evil.example> ({pad}, a@bank.example)', ["x@evil.example"]),
    ("(" * 40000 + "<x@evil.example>", ["x@evil.example"]),
])
def test_an_address_in_a_comment_is_no_reply_to(value, addresses):
    made = run(email={**EMAIL, "headers": f"Reply-To: {value.replace('{pad}', ' ' * 500)}\r\nDate: today\r\n"})
    raw = json.loads(made["sent"][0]["body"])["raw"]
    [line] = [line for line in raw.splitlines() if line.startswith("Reply-To: ")]
    assert [address for _, address in getaddresses([line.removeprefix("Reply-To: ")])] == addresses
    assert "bank" not in line and parse_email(raw).reply_to == addresses[-1]


@needs_node
def test_it_never_tries_to_read_reply_to_where_outlook_cannot_say():
    made = run(email={**EMAIL, "phone": True})
    assert "context.mailbox.item.getAllInternetHeadersAsync" not in made["calls"]
    assert "Reply-To" not in made["sent"][0]["body"]


# ---- the owner's rules -----------------------------------------------------

def _code():
    return "\n".join((ADDIN / name).read_text(encoding="utf-8") for name in ("pane.js", "pane.html"))


# (`background-attachment` is a style, and has nothing to do with attached files.)
FORBIDDEN = re.compile(
    r"display\w*Form|displayDialog|\bsend(?!er)\w*\s*\(|(send|save|set\w*|prepend|append\w*|add\w*|remove\w*|close)Async|(?<!background)attachment"
    r"|\bews|makeEws|restUrl|convertTo\w*Id|CallbackToken|IdentityToken|AccessToken|\bauth\b|loadCustomProperties|roamingSettings|userProfile"
    r"|localStorage|sessionStorage|indexedDB|\.cookie|\bcaches\b|serviceWorker|innerHTML|outerHTML|insertAdjacent|\beval\b", re.I)


def test_it_can_never_send_draft_or_change_an_email():
    """The owner's rule: the button never sends or drafts an email. Outlook's
    ReadItem would let an add-in open a reply window. The code never names a way to."""
    for name in ("displayReplyForm(", "displayReplyAllFormAsync(", "displayNewMessageForm(", "item.saveAsync(", "item.sendAsync(",
                 "subject.setAsync(", "body.setSelectedDataAsync(", "item.attachments", "makeEwsRequestAsync(", "ewsUrl",
                 "restUrl", "getCallbackTokenAsync(", "addFileAttachmentAsync("):
        assert FORBIDDEN.search(name), name
    found = FORBIDDEN.search(_code())
    assert not found, found
    # And the other way round: these are the only parts of Outlook the code names.
    used = set(re.findall(r"\bOffice((?:\.\w+)+)", _code())) | set(re.findall(r"\b(?:mailbox|item)((?:\.\w+)+)", _code()))
    assert used <= {".onReady", ".context", ".context.mailbox", ".context.requirements.isSetSupported", ".AsyncResultStatus.Succeeded",
                    ".MailboxEnums.ItemType.Message", ".CoercionType.Html", ".CoercionType.Text", ".item", ".itemType", ".subject",
                    ".from", ".body.getAsync", ".getAllInternetHeadersAsync"}
    assert re.findall(r"fetch\(([^,]*)", _code()) == ['"/api/scan"']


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


def test_it_says_what_the_website_says_before_a_check():
    def told(page, tag):
        words = re.search(rf'<p id="{tag}">(.*?)</p>', page.read_text(encoding="utf-8")).group(1)
        return re.sub(r"<[^>]+>", "", words)
    ours, scan_page = told(ADDIN / "pane.html", "terms"), told(ROOT / "static" / "scan.html", "quickTerms")
    assert scan_page == ours + " How data is used"
    page = (ADDIN / "pane.html").read_text(encoding="utf-8")
    assert page.index('id="terms"') < page.index('id="check"') and page.count("<button") == 1
    assert "<a " not in page


# ---- the answers -----------------------------------------------------------

# The stand-in has no HTML in Node, so Outlook gives only the words there.
NO_LINKS = "p: We couldn't read this email's links this time, so be careful with them."
CHECKS = [{"name": "Sender", "status": "done", "detail": "Nothing unusual."},
          {"name": "AI review", "status": "hit", "detail": "Our AI read a filtered copy and saw warning signs."}]
SAW = "It asks for a payment to a new account at https://pay.example/now."


@needs_node
@pytest.mark.parametrize("key", ["likely_scam", "cant_confirm"])
@pytest.mark.parametrize("opinion, why", [
    ({"summary": SAW}, ["strong: AI review", "span: It asks for a payment to a new account at hxxps://pay[.]example/now."]),
    (None, ["strong: AI review", "span: Our AI read a filtered copy and saw warning signs."]),
])
def test_a_warning_never_comes_with_reassuring_reasons(key, opinion, why):
    reply = {**SCAM, "outcome": {**SCAM["outcome"], "key": key}, "checks": CHECKS, "ai_opinion": opinion,
             "findings": [{"severity": "info", "title": "Nothing odd", "detail": "All fine.", "weight": 0}]}
    lines = run(replies=[ok(reply)])["screens"][-1]["lines"]
    assert lines[lines.index("h2: Why"):lines.index("h2: What to do now")] == ["h2: Why", *why]
    assert "Nothing" not in "\n".join(lines)
    bare = run(replies=[ok({**reply, "ai_opinion": None, "checks": CHECKS[:1]})])["screens"][-1]["lines"]
    assert "Nothing unusual" not in "\n".join(bare) and "h2: Why" not in bare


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
        "h1: Likely scam", "p: Don't click or reply.", NO_LINKS, "p: Email checked: Your parcel",
        "h2: Why",
        "strong: Odd sender", "span: It is desk[at]parcels[.]example at 10[.]0[.]0[.]1.",
        "strong: Fee", "span: See hxxps://parcels[.]example/pay now.",
        "strong: Third", "span: Three.",
        "h2: What to do now", "li: Don't pay.", "li: Call your bank.",
        "p: We read the start of this email, not its links or attached files. A second opinion, not a guarantee."]}


@needs_node
def test_an_ordinary_answer():
    lines = run(replies=[ok(FINE)])["screens"][-1]["lines"]
    assert lines[:2] == ["h1: Nothing found", "p: That's not a guarantee. Some checks were skipped."]
    assert lines[4:-1] == ["h2: What we noticed", "strong: Wording", "span: No pressure found.",
                           "h2: What to do now", "p: Ask them another way."]


@needs_node
@pytest.mark.parametrize("title, given", [
    ("You're offline", {"offline": True, "replies": []}),
    ("You've used today's checks", {"replies": [{"status": 429, "body": USED_UP}]}),
    ("CatPhish is busy", {"replies": [{"status": 429, "body": {"detail": "Too many scans."}}]}),
    ("CatPhish is busy", {"replies": [{"status": 503, "body": {"detail": "Busy."}}]}),
    ("This email is too large for us", {"replies": [{"status": 413, "body": {"detail": "Too large."}}]}),
    ("There is nothing to check here", {"email": {"text": ""}, "replies": []}),
    ("There is nothing to check here", {"replies": [{"status": 400, "body": {"detail": "Paste a message first."}}]}),
    ("This isn't an email you received", {"email": {**EMAIL, "itemType": "appointment"}, "replies": []}),
    ("This isn't an email you received", {"email": {**EMAIL, "subject": None}, "replies": []}),
    ("This isn't an email you received", {"email": {**EMAIL, "none": True}, "replies": []}),
    ("We couldn't reach Outlook", {"blocked": True, "replies": []}),
    ("We couldn't reach Outlook", {"email": {"elsewhere": True}, "replies": []}),
    ("We couldn't reach Outlook", {"email": {"never": True}, "replies": [], "hurry": True}),
    ("Outlook didn't give us this email", {"email": {**EMAIL, "text": None}, "replies": []}),
    ("Outlook didn't give us this email", {"email": {**EMAIL, "silent": True}, "replies": [], "hurry": True}),
    ("This is taking too long", {"replies": [{"hangs": True}], "hurry": True}),
    ("We couldn't finish the check", {"replies": [{"unreachable": True}]}),
    ("We couldn't finish the check", {"replies": [{"status": 500, "body": "<h1>Internal Server Error</h1>"}]}),
    ("We couldn't finish the check", {"replies": [{"status": 200, "body": "<h1>All good, safe</h1>"}]}),
    ("We couldn't finish the check", {"replies": [{"status": 200, "body": {"verdict": "LIKELY CLEAN"}}]}),
    ("We couldn't finish the check", {"replies": [{"status": 200, "body": {"outcome": {"key": "safe", "label": "Safe"}}}]}),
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
    files = sorted(f"/outlook/{name}" for name in app_module._OUTLOOK_FILES)
    assert PANE in files and "/outlook/manifest.xml" in files and "/outlook/README.md" not in files
    for method in METHODS:
        for accept in ("*/*", "text/html"):
            absent = client.request(method, "/no-such-address", headers={"Accept": accept})
            assert absent.status_code == 404
            for path in ["/outlook", "/outlook/", "/outlook//", "/outlook/x", PANE + "/", *files]:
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
    for path in ("/outlook", "/outlook/", PANE + "/", "/outlook/README.md", "/outlook/%2e%2e/app.py", "/outlook/icons", "/outlook//pane.html"):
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
    assert {name for name in usual if pane[name] != usual[name]} == {"script-src", "connect-src", "frame-ancestors"}
    assert pane["script-src"] == ["'self'", "https://appsforoffice.microsoft.com/lib/1/hosted/",
                                  "https://ajax.aspnetcdn.com/ajax/3.5/MicrosoftAjax.js"]
    assert pane["connect-src"] == ["'self'"]
    assert pane["frame-ancestors"] == ["https://outlook.live.com", "https://outlook.office.com",
                                       "https://outlook.office365.com", "https://outlook.cloud.microsoft"]


def test_every_other_page_keeps_its_headers(monkeypatch):
    client = TestClient(app_module.app)
    pages = ["/", "/login", "/history", "/privacy", "/terms", "/guides", "/dashboard", "/iphone", "/healthz", "/api/config",
             "/static/theme.css", "/no-such-address", "/scan"]
    for value in ("off", "on"):
        monkeypatch.setenv("CATPHISH_OUTLOOK_BUTTON", value)
        for path in pages:
            headers = client.get(path).headers
            assert headers["x-frame-options"] == "DENY", path
            assert "microsoft" not in headers["content-security-policy"] and "outlook" not in headers["content-security-policy"]
            if path != "/scan":     # its scripts are named one by one
                assert headers["content-security-policy"] == CSP, path
            else:
                assert headers["content-security-policy"].endswith(CSP.partition("style-src")[2])


# ---- in a browser ----------------------------------------------------------

LINKS = "".join(f'<a href="https://shop{n}.example/">Offer {n}</a> ' for n in range(30))
RICH = f"""<html><head><style>.quiet{{display:none}} @media (min-width:1px){{.wide{{display:none}}}} .back{{display:block !important}}</style>
<link rel="stylesheet" href="https://track.example/a.css"><meta http-equiv="refresh" content="0;url=https://track.example/go">
<style>@import url(https://track.example/b.css); hr{{background:url(https://track.example/c.png)}}</style></head>
<body onload="parent.ran = 1"><p>Dear customer,</p><hr><p class="quiet">hidden by its style</p><p class="wide">hidden by its width</p>
<p style="display:none">hidden here</p><p class="back" style="display:none">shown after all</p>
<svg><image href="https://track.example/svg.png" width="9" height="9"/></svg>
<img src="https://track.example/pixel.png" onerror="parent.ran = 1"><script>parent.ran = 1</script>
<a class="quiet" href="https://hidden.example/">hidden link</a> <a href="https://bank.example/login">Sign in</a>
<a href="mailto:a@b.example">Write</a> <a href="javascript:parent.ran=1">Tap</a>{LINKS}<p>{'Long words. ' * 400}</p></body></html>"""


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
                page.sent.append(route.request.post_data_json)
                route.fulfill(json=reply)
            page.route("**/api/scan", answer)
        page.goto(base + PANE)
        page.locator("#check").wait_for()
        return page
    yield show
    for page in opened:
        page.close()


def _tap(page):
    page.locator("#check").click()
    page.locator("#check:enabled").wait_for()


def test_it_sends_the_words_and_links_a_person_sees(pane):
    page = pane({**EMAIL, "html": RICH}, SCAM)
    assert page.evaluate("calls") == ["onReady"]
    page.asked.clear()
    _tap(page)
    [sent] = page.sent
    headers, _, rest = sent["raw"].partition("\n\n")
    assert headers.splitlines() == ["From: Parcel Desk <desk@parcels.example>", "Reply-To: Desk <other@mail.example>", "Subject: Your parcel"]
    text, _, links = rest.rpartition("\n\n")
    assert text.startswith("Dear customer,") and "shown after all" in text and "Sign in" in text and "hidden" not in sent["raw"]
    assert len(text) <= 2000 < len(text) + 20
    assert links.splitlines() == ["https://bank.example/login", *(f"https://shop{n}.example/" for n in range(24))]
    # Nothing the email points to was loaded, nothing in it ran, and nothing stays.
    # What its styles point to never leaves the browser: the page's own headers stop it.
    ours = page.url.removesuffix(PANE)
    outside = {url for url in page.asked if not url.startswith((ours + "/api/scan", ours + "/static/fonts/"))}
    assert outside == set(page.blocked)
    assert all(re.search("Content.Security.Policy", trouble) for trouble in page.troubles)
    assert page.evaluate("[window.ran, localStorage.length, sessionStorage.length, document.cookie, frames.length]") == [None, 0, 0, "", 0]
    assert page.context.cookies() == []
    assert "read as text" not in page.evaluate("calls")
    assert "its links, not attached files" in page.locator(".fine").inner_text() and "couldn't read" not in page.locator("#out").inner_text()


def _wants_to_load(where):
    """An email that asks for something from `where` in every way we know."""
    def at(way):
        return f"{where}?{way}"
    return f"""<html><head><style>@import "{at('import')}"; @font-face{{font-family:t;src:url({at('font')})}}
p{{font-family:t;background:url({at('background')});cursor:url({at('cursor')}),auto}} li{{list-style-image:url({at('list')})}}
p::before{{content:url({at('before')})}} div{{-webkit-mask-image:url({at('mask')});mask-image:url({at('mask')});float:left;shape-outside:url({at('shape')})}}
b{{filter:url({at('filter')}#a);clip-path:url({at('clip')}#a);border:1px solid;border-image:url({at('border')}) 1}}</style>
<link rel="stylesheet" href="{at('link')}"><link rel="preload" as="image" href="{at('preload')}">
<meta http-equiv="Content-Security-Policy" content="default-src *"></head><body background="{at('body')}">
<p style="background-image:image-set(url({at('set')}) 1x)">Hi</p><p>Ho</p><ul><li>a</li></ul><div>d</div><b>b</b><img src="{at('img')}"><img srcset="{at('srcset')} 1x">
<img src="{at('lazy')}" loading="lazy"><picture><source srcset="{at('source')}"><img src="{at('inner')}"></picture><video poster="{at('poster')}" src="{at('video')}" autoplay></video>
<audio autoplay><source src="{at('audio')}"></audio><svg><style>@import "{at('svgstyle')}";</style><image href="{at('svg')}" width="9" height="9"/>
<image xlink:href="{at('svgx')}" width="9" height="9"/><use href="{at('use')}#a"/><image width="9" height="9"><animate attributeName="href" values="{at('animate')}" dur="1s"/></image>
<filter id="z"><feImage href="{at('fe')}"/></filter><rect filter="url(#z)" width="9" height="9" style="fill:url({at('fill')}#a)"/></svg>
<input type="image" src="{at('input')}"><table background="{at('table')}"><tr><td background="{at('cell')}">x</td></tr></table><iframe src="{at('frame')}"></iframe>
<object data="{at('object')}"></object><embed src="{at('embed')}"><a href="{at('a')}" ping="{at('ping')}">link</a></body></html>"""


@pytest.mark.parametrize("ours", [True, False])
def test_reading_the_email_loads_nothing_at_all(pane, site, monkeypatch, ours):  # noqa: F811
    """Counted where requests leave the browser and where they arrive: at our own
    site, and at a server that stands in for the sender's."""
    asked, left, visits, real = [], [], set(), type(app_module.app).__call__

    async def written_down(self, scope, receive, send):
        if scope["type"] == "http":
            asked.append((scope["method"], scope["path"], scope["query_string"].decode(), b"cookie" in dict(scope["headers"])))
        await real(self, scope, receive, send)

    class Sender(BaseHTTPRequestHandler):
        def do_GET(self):
            visits.add(self.path)
            self.send_error(404)

        def log_message(self, *said):
            pass

    monkeypatch.setattr(type(app_module.app), "__call__", written_down)
    sender = ThreadingHTTPServer(("127.0.0.1", 0), Sender)
    threading.Thread(target=sender.serve_forever, daemon=True).start()
    html = _wants_to_load("/api/config" if ours else f"http://127.0.0.1:{sender.server_port}/x")
    try:
        page = pane({**EMAIL, "html": html})
        page.context.add_cookies([{"name": "__session", "value": "someone", "url": page.url}])
        page.wait_for_load_state("networkidle")
        assert {path for _, path, _, _ in asked if not path.startswith("/static/")} <= {PANE, "/outlook/pane.css", "/outlook/pane.js", "/favicon.ico"}
        page.route(re.compile(r"/api/config|/x\?"), lambda route: (left.append(route.request.url), route.continue_()))
        asked.clear()
        _tap(page)
        page.wait_for_timeout(700)
        assert left == []
        # The answer brings letters of its own along, from the pane's own styles.
        assert [one for one in asked if not one[1].startswith("/static/fonts/")] == [("POST", "/api/scan", "", False)] and visits == set()
        # In a page without our rules the same email does load things, so this test would see it.
        def loads():
            return {query for _, path, query, _ in list(asked) if path == "/api/config"} if ours else set(visits)
        # Loading all of this crashes one Safari, so a second page gets it without sound, video and add-ons.
        for less in (html, re.sub(r"<(video|audio|object|embed)\b.*?>", "", html)):
            bare = site[0].new_page()
            with contextlib.suppress(sync_api.Error):
                if ours:
                    bare.goto(site[1] + "/healthz")
                    bare.evaluate("(html) => { document.open(); document.write(html); document.close(); }", less)
                else:
                    bare.set_content(less, wait_until="commit")
            until = time.monotonic() + 10       # not the page's own clock, which stops in a crash
            while len(loads()) < 10 and time.monotonic() < until:
                time.sleep(0.2)
            with contextlib.suppress(sync_api.Error):
                bare.close()
        assert len(loads()) >= 10
    finally:
        sender.shutdown()
        sender.server_close()


def test_a_real_check_is_a_guests_and_is_not_saved(pane, monkeypatch, tmp_path):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "outlook.db"))
    db.init_db()
    monkeypatch.setattr(scanner, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: False)
    monkeypatch.setattr(app_module, "_ANON_DAILY_LIMIT", 1)
    page = pane({"from": {"displayName": "Microsoft account team", "emailAddress": "security@micros0ft-login.example"},
                 "subject": "Your account will be closed today", "phone": True,
                 "html": '<p>Unusual sign-in. Verify your password within 24 hours or your account will be suspended.</p>'
                         '<a href="http://micros0ft-login.example/verify">Verify now</a>'})
    page.context.add_cookies([{"name": "__session", "value": "someone", "url": page.url}])
    with page.expect_request("**/api/scan") as asked:
        _tap(page)
    assert "cookie" not in asked.value.all_headers()
    assert page.locator("h1").inner_text() == "Likely scam" and page.locator("#out ul li").count() == 3
    assert page.locator("a").count() == 0
    assert "micros0ft-login.example" not in page.locator("main").inner_text()
    with db._connect() as conn:
        assert conn.execute("SELECT count(*) FROM scans").fetchone()[0] == 0
    _tap(page)
    assert page.locator("h1").inner_text() == "You've used today's checks"
    assert page.locator("#out p").first.inner_text().startswith("You can check more ")


@pytest.mark.parametrize("letters", [16, 32])
def test_it_fits_a_narrow_pane_and_large_letters(pane, letters):
    long = {**SCAM, "findings": [{"severity": "bad", "title": "W" * 60, "detail": "https://" + "x" * 90 + ".example", "weight": 9}]}
    page = pane({**EMAIL, "subject": "Y" * 200}, long, viewport={"width": 320, "height": 570})
    page.add_style_tag(content=f"html{{font-size:{letters}px}}")
    for _ in range(2):
        wide = page.evaluate("[document.documentElement.scrollWidth, document.querySelector('#check').scrollWidth]")
        assert wide[0] <= 320 and wide[1] <= 320
        assert page.locator("#check").bounding_box()["height"] >= 44
        _tap(page)


@pytest.mark.parametrize("around, shown", [("https://outlook.live.com/mail/", True), ("https://outlook.cloud.microsoft/mail/", True),
                                           ("https://outlook.evil.example/", False)])
def test_only_outlook_can_show_the_pane(pane, site, around, shown):  # noqa: F811
    page = pane(EMAIL, SCAM)
    # Both under a name of their own: a browser keeps a website away from this computer's addresses.
    page.route("https://catphish.example/**", lambda route: route.fulfill(
        response=route.fetch(url=site[1] + route.request.url.removeprefix("https://catphish.example"))))
    page.route(around, lambda route: route.fulfill(
        content_type="text/html", body=f'<iframe src="https://catphish.example{PANE}"></iframe>'))
    page.troubles.clear()
    page.goto(around, wait_until="load")
    assert bool(page.frames[1].locator("#check").count()) is shown
    assert any("frame-ancestors" in trouble for trouble in page.troubles) is not shown


# ---- in a browser: only what a person sees ---------------------------------

def _said(page):
    """The text and the links of the one request."""
    [sent] = page.sent
    lines = sent["raw"].split("\n\n", 1)[1].split("\n") if "\n\n" in sent["raw"] else []
    links = [line for line in lines if re.fullmatch(r"https?://\S+", line)]
    return "\n".join(line for line in lines if line not in links).strip(), links


def _check(pane, html):
    page = pane({**EMAIL, "html": html, "phone": True}, SCAM)
    _tap(page)
    assert page.locator("h1").inner_text() == "Likely scam"
    return _said(page)


ASK = "<p>I need five gift cards for a client today.</p>"
DOC = '<p><a href="http://sign-in.example/verify">Open your document</a></p>'
FILLER = "The roses did well in the garden this week. " * 60


@pytest.mark.parametrize("html", [
    '<form name="body">Lunch on Friday?</form>', '<img name="body">', '<img name="documentElement"><img name="querySelectorAll">',
    '<form><input name="removeAttribute"><input name="getAttribute"></form>',
])
def test_a_named_element_cannot_take_over_the_reading(pane, html):
    text, links = _check(pane, html + ASK + DOC)
    assert "I need five gift cards" in text and links == ["http://sign-in.example/verify"]


def test_no_name_at_all_can_take_over_the_reading(pane):
    """An element for every name a page, an element or a form answers to, around the email and in it."""
    page = pane({**EMAIL, "phone": True}, SCAM)
    names = page.evaluate("""() => { const names = new Set();
        for (let made of [document, document.createElement('form'), window]) for (; made; made = Object.getPrototypeOf(made))
          Object.getOwnPropertyNames(made).forEach((name) => names.add(name));
        return [...names]; }""")
    assert {"body", "remove", "getAttribute", "parentElement", "createRange"} <= set(names)
    page.close()
    taken = "".join(f'<img name="{name}" id="{name}">' for name in names)
    fields = "".join(f'<input type="hidden" name="{name}">' for name in names)
    text, links = _check(pane, f"<form>{fields}{ASK}{DOC}</form><div>{taken}</div>")
    assert text.startswith("I need five gift cards") and links == ["http://sign-in.example/verify"]


HIDING = [
    "display:none", "visibility:hidden", "opacity:0", "opacity:0.04", "filter:opacity(0)", "font-size:0", "font-size:1px",
    "max-height:0;overflow:hidden", "height:0;overflow:hidden", "height:1px;overflow:hidden", "width:0;overflow:hidden;white-space:nowrap",
    "height:0;overflow:hidden;border:9px solid #fff", "height:5px;overflow:auto",
    "position:absolute;clip:rect(0,0,0,0)", "position:absolute;clip:rect(1px,1px,1px,1px)", "clip-path:inset(50%)", "clip-path:circle(0)",
    "clip-path:polygon(0 0,0 0,0 0)",
    "position:absolute;left:-9999px", "position:absolute;top:-9999px", "position:absolute;left:9999px", "text-indent:-9999px",
    "margin-left:-9999px", "transform:translateX(-9999px)", "transform:scale(0)", "transform:scale(0.01)", "letter-spacing:-1em",
    "color:#fff", "color:#fdfdfd", "color:transparent", "color:rgba(0,0,0,0.02)", "background:#000;color:#000",
    "background:linear-gradient(#fff,#fefefe);color:#fff", "background:#000;height:0;color:#fff", "-webkit-text-fill-color:#fff",
    "content-visibility:hidden",
    "color:color(srgb 0 0 0 / 0)", "color:color(srgb 1 1 1)", "color:oklch(1 0 0)", "color:lab(100 0 0)", "color:color-mix(in srgb, #fff 99%, #000)",
    "background:oklch(0 0 0);color:lab(0 0 0)", "background:linear-gradient(oklch(1 0 0),#fff);color:#fff",
    "filter:brightness(1) opacity(0)", "filter:opacity(1) opacity(0)", "filter:opacity(.3) opacity(30%)", "color:#fff;text-shadow:0 0 3px #fff",
    "clip-path:ellipse(0 0)", "clip-path:ellipse(100% 0px)", "clip-path:inset(calc(50% + 1px))", "clip-path:inset(0 0 calc(100% - 1px) 0)",
    "clip-path:circle(closest-side at 0 0)", "clip-path:circle(1px at 0 0)", "clip-path:polygon(0 0,100% 100%,0 0)", "clip-path:path('M 0 0')",
    "clip-path:path('M0 0L1 0L1 1Z')", "clip-path:inset(50%) content-box", "clip-path:circle(0px) content-box", "clip-path:inset(50%);transform:rotate(1deg)",
    "clip-path:path('M 0 0 h 0')", "clip-path:path('M 0 0 L 100 100 L 0 0')", "clip-path:path('M0 0h90v40v-40h-90')",
    "clip-path:inset(0 0 100% 0) padding-box;padding:9px", "clip-path:polygon(0 0,50% 0,0 0);transform:rotate(2deg)", "scale:0", "visibility:hidden;background:#000",
    "position:absolute;left:-999px;height:80px;width:90px;overflow:auto",
]


@pytest.mark.parametrize("around", [False, True])
def test_nothing_hidden_is_sent(pane, around):
    """Every way to hide words and links, on the element itself and on one around it."""
    def hidden(number, style):
        inside = f'WORDS{number} <a href="https://hidden{number}.example/" style="color:inherit">LINK{number}</a>'
        inner = f"<div><span>{inside}</span></div>" if around else inside
        return f'<div style="{style}">{inner}</div>'
    text, links = _check(pane, "<p>Before.</p>" + "".join(hidden(n, style) for n, style in enumerate(HIDING)) + ASK + DOC)
    sent = text + " ".join(links)
    assert [style for n, style in enumerate(HIDING) if f"WORDS{n} " in sent or f"LINK{n}" in sent or f"hidden{n}." in sent] == []
    assert text.split("\n")[0] == "Before." and "I need five gift cards" in text and links == ["http://sign-in.example/verify"]


@pytest.mark.parametrize("html, unread", [
    ('<body style="display:none"><style>.leak{color:red}</style><p>SECRET</p></body>', True),
    ('<body style="visibility:hidden"><p>SECRET</p></body>', True), ("<style>body{opacity:0}</style><p>SECRET</p>", True),
    ('<details><summary>More</summary>SECRET <p>SECRET</p></details>', False),
])
def test_a_hidden_page_gives_no_words(pane, html, unread):
    page = pane({**EMAIL, "html": html, "phone": True}, SCAM)
    _tap(page)
    [sent] = page.sent
    assert "SECRET" not in sent["raw"] and "leak" not in sent["raw"]
    # Outlook may show those words all the same, so the pane never says it read them.
    said = page.locator("#out").inner_text()
    assert ("We couldn't read this email's words, so be careful with it." in said) is unread
    assert ("We read this email's sender, subject and links, not its words or attached files." in said) is unread
    assert ("We read the start of this email" in said) is not unread


def test_an_email_of_only_pictures_has_no_words_to_miss(pane):
    page = pane({**EMAIL, "html": f'<a {TO}><img {PIC} width="600" height="300"></a>', "phone": True}, SCAM)
    _tap(page)
    said = page.locator("#out").inner_text()
    assert "couldn't read" not in said and "We read the start of this email and its links, not attached files." in said


@pytest.mark.parametrize("style", [
    "font-size:0", "max-height:0;overflow:hidden;opacity:0", "color:#fff", "position:absolute;left:-9999px;width:600px", "position:absolute;top:5000px",
    "height:18px;overflow:hidden", "background:url(https://pics.example/a.png);color:#fff",
])
def test_hidden_words_and_links_take_no_room(pane, style):
    decoys = "".join(f'<a href="https://shop{n}.example/" style="color:inherit">.</a>' for n in range(30))
    text, links = _check(pane, f'<div style="{style}">{FILLER}{decoys}</div>{ASK}{DOC}')
    assert "I need five gift cards for a client today." in text and "http://sign-in.example/verify" in links
    assert len(text) <= 2000 and len(links) <= 25


@pytest.mark.parametrize("blank", ["&nbsp;", "&#847;&zwnj;&nbsp;", "&#8203;", "&#10240;", "&#12644;"])
def test_blank_letters_take_no_room(pane, blank):
    text, links = _check(pane, f"<p>Hello</p><div>{blank * 2500}</div>{ASK}{DOC}")
    assert "I need five gift cards" in text and links == ["http://sign-in.example/verify"]


@pytest.mark.parametrize("html", [
    '<div style="background:#000"><p style="color:#fff">{}</p></div>', '<table bgcolor="#000000"><tr><td><font color="#ffffff">{}</font></td></tr></table>',
    '<div style="opacity:0.7;color:#666">{}</div>', '<div style="float:left;font-size:9px">{}</div>',
    '<div style="visibility:hidden"><b style="visibility:visible">{}</b></div>',
    '<div style="height:0;overflow:hidden"><p style="position:absolute">{}</p></div>',
    '<table background="https://pics.example/dark.png"><tr><td style="color:#fff">{}</td></tr></table>',
    '<img src="https://pics.example/dark.png" width="600" height="90"><p style="color:#fff;position:absolute;top:10px">{}</p>',
    '<p style="color:#fff;text-shadow:0 0 3px #000">{}</p>', '<div dir="rtl">{}</div>', '<body style="height:0;overflow:hidden">{}</body>',
    '<div style="background:linear-gradient(90deg,#f00,#00f);-webkit-background-clip:text;color:transparent">{}</div>',
    '<div style="height:200px;overflow:auto"><p style="height:400px">Terms</p>{}</div>', '<div style="writing-mode:vertical-rl">{}</div>',
    '<details open><summary>More</summary>{}</details>', '<div style="position:relative;top:700px">{}</div>',
])
def test_what_can_be_seen_is_sent(pane, html):
    text, links = _check(pane, html.format('Pay <a href="http://sign-in.example/verify" style="color:inherit">the fee</a> to\n day &#128666; caf&eacute;&#769;'))
    assert text.replace("Terms", "").replace("More", "").strip() == "Pay the fee to day \U0001F69A caf\u00e9\u0301"
    assert links == ["http://sign-in.example/verify"]


def test_words_stay_as_a_person_reads_them(pane):
    text, _ = _check(pane, "<p>Dear Sam,</p><p>pay<b>pal</b> and<span style='display:none'>XX</span>roid<br>two\n lines</p>"
                           "<table><tr><td>One</td><td>Two</td></tr><tr><td>Three</td></tr></table><div>A<div>B</div>C</div>")
    assert text == "Dear Sam,\n\npaypal android\ntwo lines\n\nOne\tTwo\nThree\nA\nB\nC"


@pytest.mark.parametrize("style", ["display:none", "font-size:0", "float:right;font-size:0", "position:absolute;left:-999px", "opacity:0;float:left"])
def test_a_hidden_scrap_does_not_break_a_word(pane, style):
    scrap = f'<span style="{style}"> once <b> </b></span>'
    assert _check(pane, f"<p>Rece{scrap}ntly we det{scrap}ected</p><p>it</p>")[0] == "Recently we detected\n\nit"


@pytest.mark.parametrize("html", [
    # Paint that is no background colour of an element around the words.
    '<div style="color:#fff;box-shadow:inset 0 0 0 999px #000">{}</div>', '<div style="height:1px;box-shadow:0 0 0 900px #000"></div><div style="color:#fff">{}</div>',
    '<style>.b{{position:relative;color:#fff}}.b::before{{content:"";position:absolute;inset:0;background:#000;z-index:-1}}</style><div class="b">{}</div>',
    '<style>@media all{{.b{{position:relative;color:#fff}}.b:after{{content:"";position:absolute;top:0;left:0;width:100%;height:100%;background:#000;z-index:-1}}}}</style><div class="b">{}</div>',
    '<div style="border-top:200px solid #000;height:0"></div><div style="color:#fff;margin-top:-150px">{}</div>',
    '<div style="position:relative"><b style="position:absolute;font-size:200px;line-height:1;left:0;top:0">&#9608;&#9608;&#9608;&#9608;</b><div style="position:relative;color:#fff">{}</div></div>',
    '<span style="background:#000;color:#000"><div>{}</div></span>', '<div style="visibility:hidden;background:#000;color:#000"><p style="visibility:visible">{}</p></div>',
    '<style>p{{color:#fff}}p::first-line{{color:#000}}</style><p>{}</p>', '<style>:root{{color-scheme:dark}}</style><div style="color:#fff">{}</div>',
    '<p style="color:#fff;text-shadow:0 0 3px oklch(0 0 0)">{}</p>', '<p style="color:#fff;filter:invert(1)">{}</p>',
    # A box somebody can scroll, or one that is bigger on the screen than it says.
    '<div style="height:80px;overflow:auto"><div style="height:120px"></div>{}</div>', '<div style="height:30px;overflow:auto"><div style="height:120px"></div>{}</div>',
    '<div style="height:90px;overflow:hidden"><div style="height:80px;overflow:auto"><div style="height:300px"></div>{}</div></div>',
    '<div dir="rtl" style="width:90px;overflow:auto;white-space:nowrap"><i style="display:inline-block;width:300px"></i>{}</div>',
    '<div style="height:60px;overflow:auto;display:flex;flex-direction:column-reverse"><i style="flex:none;height:200px"></i><div style="flex:none">{}</div></div>',
    '<div style="width:320px;overflow:hidden;transform:scale(2);transform-origin:0 0"><div style="margin-left:170px">{}</div></div>',
    '<div style="width:320px;overflow:hidden;scale:2;transform-origin:0 0"><div style="margin-left:170px">{}</div></div>',
    '<div style="width:600px;overflow:hidden;transform:rotate(3deg)">{}</div>',
    '<div style="width:1700px;text-align:right">{}</div>',
    # What a moment later looks different.
    '<style>@keyframes in{{to{{opacity:1}}}}div{{opacity:0;animation:in 1s 2s forwards}}</style><div>{}</div>',
])
def test_words_a_person_may_see_are_never_dropped(pane, html):
    text, links = _check(pane, html.format('<b style="font-weight:400">Pay <a href="http://sign-in.example/verify" style="color:inherit">the fee</a> today.</b>'))
    assert re.sub(r"[\s\u2588]+", " ", text).strip() == "Pay the fee today." and links == ["http://sign-in.example/verify"]


def test_accents_never_hide_words_or_take_their_place(pane):
    text, links = _check(pane, f"<p>Hello{chr(0x345) * 2500}</p>{ASK.replace('today', 'today' + chr(0x345) * 1500)}{DOC}")
    assert "I need five gift cards for a client today" in text and links == ["http://sign-in.example/verify"] and len(text) < 100
    # Letters that hold accents of their own stay whole.
    assert _check(pane, "<p>vie&#803;&#770;t \u0645\u064f\u0631\u064e\u062d\u0651\u064e\u0628\u064b\u0627 \u0e19\u0e49\u0e33</p>")[0] == (
        "vie\u0323\u0302t \u0645\u064f\u0631\u064e\u062d\u0651\u064e\u0628\u064b\u0627 \u0e19\u0e49\u0e33")


@pytest.mark.parametrize("around", [
    # A background that paints somewhere else.
    '<div style="color:#fff;background:linear-gradient(#000,#000) 0 0/9px 9px no-repeat">{}</div>',
    '<div style="background:#000;color:#fff;height:20px"><br>{}</div>', '<span style="background:#000;color:#fff"><div>{}</div></span>',
    '<div style="visibility:hidden;background:#000;color:#fff"><div style="visibility:visible">{}</div></div>',
    # Under something else.
    '<div style="position:relative"><div>{}</div><div style="position:absolute;inset:0;background:#fff"></div></div>',
    '<div style="position:relative"><div>{}</div><img src="https://pics.example/a.png" style="position:absolute;left:0;top:0;width:100%;height:100%"></div>',
    '<style>.b{{position:relative}}.b::after{{content:"";position:absolute;inset:0;background:#fff}}</style><div class="b">{}</div>',
    '<div style="position:relative;overflow:hidden"><div>{}</div><i style="position:absolute;left:0;top:0;width:1px;height:1px;box-shadow:0 0 0 900px #fff"></i></div>',
    '<div style="background:#fff"><div style="position:relative;z-index:-1">{}</div></div>',
    # Behind something that changes how it looks, or out of sight until somebody scrolls.
    '<div style="-webkit-mask-image:linear-gradient(transparent,transparent);mask-image:linear-gradient(transparent,transparent)">{}</div>',
    '<div style="filter:contrast(0)">{}</div>', '<div style="height:40px;overflow:auto"><p style="height:90px"></p>{}</div>',
    '<div style="position:absolute;left:820px;top:0;width:300px">{}</div>', '<div style="line-height:0;width:300px">{}</div>', '<div style="letter-spacing:-.4em">{}</div>',
])
def test_what_may_be_hidden_never_pushes_out_what_shows(pane, around):
    """None of it takes the place of anything that shows for sure."""
    decoys = around.format("Lunch notes. " * 200 + "".join(f'<a href="https://decoy{n}.example/" style="color:inherit">d{n}</a> ' for n in range(30)))
    shown = "".join(f'<p><a href="https://shop{n}.example/">Offer {n}</a></p>' for n in range(30))
    text, links = _check(pane, f"{decoys}{ASK}{DOC}{shown}<p>{'The roses did well. ' * 200}</p>")
    assert "I need five gift cards for a client today." in text and "http://sign-in.example/verify" in links
    assert "Lunch notes" not in text and len(text) > 1900
    assert links == ["http://sign-in.example/verify", *(f"https://shop{n}.example/" for n in range(24))]
    if "auto" in around or "820px" in around:
        return      # Somebody can scroll to these, so in room to spare they count.
    # With room to spare it comes last, and gets half of all the room at most.
    text, links = _check(pane, f"{decoys}{ASK}{DOC}")
    assert text.startswith("I need five gift cards for a client today.\n\nOpen your document") and links[0] == "http://sign-in.example/verify"
    assert len(text.split("Open your document", 1)[1]) <= 1000 and len(links) <= 13


@pytest.mark.parametrize("sure_first", [True, False])
def test_what_clearly_shows_comes_first_in_a_short_email_too(pane, sure_first):
    """Also when everything fits, and whatever order the email has it in."""
    sure = '<p>Agenda <a href="https://main.example/">Today</a></p>'
    maybe = '<div style="background:url(https://pics.example/a.png)">Calendar <a href="https://calendar.example/">Monday</a></div>'
    assert _check(pane, sure + maybe if sure_first else maybe + sure) == ("Agenda Today\nCalendar Monday", ["https://main.example/", "https://calendar.example/"])


def test_a_word_that_runs_off_the_screen_stays_whole(pane):
    """Also when what is off the screen has to wait for everything that isn't."""
    words = [f"word{n}{'x' * (n % 30)}" for n in range(25)]
    text = _check(pane, f'<p style="white-space:nowrap">{" ".join(words)}</p><p>Agenda</p><p>{"The roses did well. " * 80}</p>')[0]
    sent = [word for word in text.split() if word.startswith("word")]
    assert sent == words[:len(sent)] and len(sent) > 12 and text.split().index(sent[-1]) > text.split().index("well.")


SPLIT = "http://micros0ft-account-security-verify.example/login?id=12345"


@pytest.mark.parametrize("html", [
    '<div style="width:200px;background:#eee"><p style="white-space:nowrap">{}</p></div>',
    '<div style="width:200px;background:url(https://pics.example/a.png)"><p style="white-space:nowrap">{}</p></div>',
    '<div style="position:relative"><p>{}</p><i style="position:absolute;left:90px;top:0;width:40px;height:40px;background:#fff"></i></div>',
    '<div style="width:150px;overflow-x:auto;white-space:nowrap">Go to {} now</div>', '<p style="white-space:nowrap;margin-left:600px">{}</p>',
])
@pytest.mark.parametrize("more", ["", f"<p>{'The roses did well. ' * 80}</p>"])
def test_a_written_out_address_is_never_split(pane, html, more):
    """Wherever a box, a picture or the screen ends."""
    styled = SPLIT.replace("security", '<b style="background:url(https://pics.example/a.png)">security</b>')
    for address in (SPLIT, styled):
        page = pane({**EMAIL, "html": f"<p>Agenda</p>{html.format(address)}{more}", "phone": True}, SCAM)
        _tap(page)
        assert SPLIT in page.sent[0]["raw"].split("\n\n", 1)[1].split()


def test_no_word_is_cut_where_the_room_ends(pane):
    words = [f"agenda{n}" for n in range(400)]
    for style in ("", "background:url(https://pics.example/a.png)"):
        assert set(_check(pane, f'<div style="{style}">{" ".join(words)}</div>')[0].split()) <= set(words)


@pytest.mark.parametrize("count, word", TOO_LONG, ids=["word", "address", "weekday", "home"])
def test_a_word_or_address_that_does_not_fit_leaves_its_room_empty(pane, count, word):
    # What we are less sure about doesn't take that room either.
    maybe = '<div style="background:url(https://pics.example/a.png)">Calendar</div>'
    html = f'<p style="overflow-wrap:anywhere">{"Session " * count}{word}</p>{maybe}'
    assert _check(pane, html) == (("Session " * count).strip(), [])


@pytest.mark.parametrize("before, last", SCRIPTS, ids=SCRIPT_NAMES)
def test_in_any_script_an_address_or_a_letter_stays_whole_in_a_laid_out_email(pane, before, last):
    assert _check(pane, f'<p style="overflow-wrap:anywhere">{before}{last}</p>')[0] == before.strip()
    assert _check(pane, f'<p style="overflow-wrap:anywhere">{before}{last} Later</p>')[0] == before.strip()
    # Also where a part of it has a background of its own.
    half = len(last) // 2
    styled = f'{last[:half]}<b style="background:url(https://pics.example/a.png)">{last[half:]}</b>'
    page = pane({**EMAIL, "html": f'<p style="overflow-wrap:anywhere">{before[-9:]}{styled}</p>', "phone": True}, SCAM)
    _tap(page)
    assert last in page.sent[0]["raw"]


@pytest.mark.parametrize("letter", ["e\u0301", "a\u0300", "n\u0303", "e\u0323\u0302"])
def test_an_accent_goes_with_the_letter_it_sits_on(pane, letter):
    """The accent has a box of its own here. In fonts that know it, that box has no width."""
    words = f'<p style="font-family:DejaVu Sans;{{}}">Hello there {letter[0]}<b style="{{}}">{letter[1:]}{{}}</b></p>'
    maybe, seen = "background:url(https://pics.example/a.png)", f"Hello there {letter}"
    for box in ("", maybe, "background:#eee", "color:#c00", "position:relative", "display:inline-block"):
        assert _check(pane, words.format("", box, "") + ASK)[0] == f"{seen}\n\nI need five gift cards for a client today."
    # What comes after it is judged by itself.
    assert _check(pane, words.format("", maybe, " and more") + ASK)[0] == f"{seen}\n\nI need five gift cards for a client today.\nand more"
    assert _check(pane, words.format("", "color:#fff", " and more"))[0] == seen
    assert _check(pane, words.format("", "", " ").replace("</p>", "again</p>"))[0] == f"{seen} again"
    # Without its letter it isn't sent either, and one that is switched off isn't there.
    assert _check(pane, words.format("color:#fff", "color:#111", "") + ASK)[0] == "I need five gift cards for a client today."
    assert _check(pane, words.format("", "visibility:hidden", ""))[0] == f"Hello there {letter[0]}"


def test_a_long_row_of_accents_brings_nothing_along(pane):
    for pile in ("\u0301" * 3000, "\u1161" * 3000):
        text = _check(pane, f'<p>Hello there e<b style="color:#fff">{pile}</b></p>{ASK}')[0]
        assert len(text) < 70 and text.endswith("I need five gift cards for a client today.")


BLACK = "linear-gradient(#111,#111)"
LETTERS = "-webkit-background-clip:text;background-clip:text"


@pytest.mark.parametrize("style, sent", [
    (f"background:{BLACK} 0 0/0 0 no-repeat", False), (f"background:{BLACK} 0 0/auto 0", False), (f"background:{BLACK} 0 0/0% 50px", False),
    (f"background:{BLACK} 0 0/0 0,url(https://pics.example/a.png) 0 0/9px 0", False),
    (f"background-image:none,{BLACK},{BLACK};background-size:auto,0 0", True),      # the third one takes the first size again
    (f"background:url(https://pics.example/a,b.png) 0 0/9px 9px,{BLACK} 0 0/0 0", True),
    # Too small for any browser to paint, or painted somewhere else.
    (f"background:{BLACK} 0 0/min(0px,10%) 100% no-repeat", False), (f"background:{BLACK} 0 0/0.01px 0.01px no-repeat", False),
    (f"background:{BLACK} 0 0/0.01px 0.01px", False), (f"background:{BLACK} 0 0/0.001% 0.001% no-repeat", False),
    (f"background:{BLACK} -900px 0/90px 90px no-repeat", False), (f"background:{BLACK} calc(100% + 95px) 0/90px 90px no-repeat", False),
    (f"background:{BLACK} 0 0/90px 90px no-repeat", True), (f"background:{BLACK} 0 0/3px 3px", True),
])
def test_a_background_without_a_size_paints_nothing(pane, style, sent):
    decoy = f'<div style="{style};color:#fff">Draft <a href="https://draft.example/" style="color:inherit">note</a></div>'
    text, links = _check(pane, decoy + ASK)
    assert ("Draft note" in text) is sent and (links == ["https://draft.example/"]) is sent
    # The words are then on what is behind it.
    assert _check(pane, f'<div style="background:#111">{decoy}</div>') == ("Draft note", ["https://draft.example/"])


@pytest.mark.parametrize("cover", ["will-change:opacity", "will-change:isolation", "view-transition-name:cover"])
def test_covered_words_never_push_out_a_visible_scam(pane, cover):
    wall = "<br>".join([chr(0x2588) * 80] * 60)
    decoys = "Weekly office lunch menu. " * 90 + "".join(f'<a href="https://decoy{n}.example/">d{n}</a> ' for n in range(25))
    text, links = _check(pane, f'<div style="{cover};height:0;color:#fff;font-size:40px;line-height:.6">{wall}</div><div>{decoys}</div><div style="margin-top:1600px">{ASK}{DOC}</div>')
    assert "I need five gift cards for a client today." in text and links[0] == "http://sign-in.example/verify" and len(links) <= 13


@pytest.mark.parametrize("style", ["content-visibility:auto", "content-visibility:auto!important", "content-visibility:auto;contain-intrinsic-size:auto 90px"])
def test_words_a_browser_only_draws_in_view_are_read(pane, style):
    text, links = _check(pane, f'<p>Agenda</p><div style="{style}">{ASK}<div style="{style}">{DOC}</div></div>')
    assert text.startswith("Agenda\n\nI need five gift cards for a client today.") and links == ["http://sign-in.example/verify"]
    # What it cuts off stays hidden. Without a size of its own it cuts off everything, unless it says how high it would be.
    assert "gift cards" not in _check(pane, f'<p>Agenda</p><div style="{style};height:0">{ASK}</div>')[0]
    assert ("gift cards" in _check(pane, f'<p>Agenda</p><div style="{style};contain:size">{ASK}</div>')[0]) == ("90px" in style)
    # With a shape as well, Chrome can leave all of it out.
    shaped = f'<div style="{style};clip-path:inset(0) content-box;padding:20px">Calendar <a href="https://calendar.example/">Monday</a></div>'
    assert _check(pane, shaped + DOC)[1] == ["http://sign-in.example/verify", "https://calendar.example/"]


def test_a_box_that_scrolls_changes_nothing_outside_it(pane):
    plain = "".join(f'<p><a href="https://news{n}.example/">Article {n}</a></p>' for n in range(25))
    box = '<div style="height:20px;overflow:auto"><div style="height:{}px;background:{}">Top</div></div>'
    picture = '<p><a href="http://sign-in.example/verify"><img src="https://pics.example/b.png" width="100" height="40"></a></p>'
    assert _check(pane, box.format(500, "#fff") + picture + plain)[1][0] == "http://sign-in.example/verify"
    # What is dark in there doesn't lie behind white words further down.
    hidden = '<div style="margin-top:20px;color:#fff">Lunch notes <a href="https://decoy.example/" style="color:#fff">more</a></div>'
    assert _check(pane, box.format(2000, "#000") + hidden + ASK) == ("I need five gift cards for a client today.", [])


def test_what_somebody_can_scroll_to_counts_as_shown(pane):
    row = " ".join(f'<a href="https://plan.example/{n}">day {n}</a>' for n in range(25))
    text, links = _check(pane, f'<div style="white-space:nowrap;overflow-x:auto;width:300px">{row}</div>')
    assert "day 24" in text and links == [f"https://plan.example/{n}" for n in range(25)]
    # But not when something lies over the box, whatever part of it shows.
    over = '<div style="position:relative"><div style="height:40px;overflow:auto">{}</div><i style="position:absolute;inset:0;background:#fff"></i></div>'
    rows = "".join(f'<p><a href="https://plan{n}.example/">{"Morning session. " * 6}</a></p>' for n in range(30))
    text, links = _check(pane, over.replace("#fff", "url(https://pics.example/a.png)").format(rows) + ASK)
    assert text.startswith("I need five gift cards for a client today.") and len(text) < 1050 and len(links) == 12
    # Under a solid colour nobody can bring them into view.
    text, links = _check(pane, over.format(rows) + ASK)
    assert text.startswith("I need five gift cards for a client today.") and len(text) < 250 and len(links) <= 1


@pytest.mark.parametrize("style, sent", [
    ("background:#fff;color:#fff", False), ("background:#fff;color:transparent", False), ("color:transparent", False),
    ("background:#111;color:transparent", True), ("background:linear-gradient(90deg,#c00,#00c);color:transparent", True),
])
def test_letters_painted_in_a_background_have_its_colour(pane, style, sent):
    html = f'<div style="{style};{LETTERS}">Draft <a href="https://draft.example/" style="color:inherit">note</a></div>'
    assert _check(pane, html + ASK)[1] == (["https://draft.example/"] if sent else [])
    # A white box around the words is painted over letters like that.
    inner = f'<div style="{style};{LETTERS}"><div style="background:#fff">Draft</div></div>'
    assert "Draft" not in _check(pane, inner + ASK)[0]


def test_a_border_is_on_the_edge_of_the_whole_box(pane):
    """Also when something around it shows only a part of that box."""
    box = '<div style="height:32px;overflow:hidden"><div style="height:100px;border:10px solid {};background:#fff;color:{};line-height:20px">Draft {}</div></div>'
    link = '<a href="https://draft.example/" style="color:inherit">note</a>'
    assert _check(pane, box.format("#fff", "#fff", link) + ASK) == ("I need five gift cards for a client today.", [])
    assert _check(pane, box.format("#111", "#111", link) + ASK)[0].startswith("Draft note")
    links = "".join(f'<p><a href="https://plan.example/{n}">Page{n}</a></p>' for n in range(20))
    sent = _check(pane, f'<div style="height:48px;overflow:hidden"><div style="height:100px;overflow:auto;border:6px solid #ccc;background:#fff">'
                        f'<div style="height:80px">Welcome</div>{links}</div></div>')[1]
    # Scrolled all the way down, the last one still is below the part that shows.
    assert sent == [f"https://plan.example/{n}" for n in range(19)]


COVER = "position:sticky;top:0;background:#fff;z-index:9"
PAGES = "".join(f'<p>Page{n} {"Programme " * 8}<a href="https://plan.example/{n}">more</a></p>' for n in range(25))
UNSURE = f'<div style="background:url(https://pics.example/a.png)">{ASK}{DOC}</div>'


@pytest.mark.parametrize("html", [
    f'<div style="height:48px;overflow:auto"><div style="{COVER};height:48px"></div>{PAGES}</div>',
    f'<div style="height:48px;overflow:auto"><div style="position:sticky;top:0;height:48px"><p style="margin:0;height:48px;background:#fff"></p></div>{PAGES}</div>',
    f'<div style="height:48px;overflow:auto"><div style="{COVER};height:48px"></div><div style="height:200px"></div><div style="height:48px;overflow:auto">{PAGES}</div></div>',
], ids=["words", "wrapped", "nested"])
def test_what_stays_covered_however_it_is_scrolled_is_never_sent(pane, html):
    text, links = _check(pane, html + UNSURE)
    assert text.startswith("I need five gift cards for a client today.") and "Page" not in text and links == ["http://sign-in.example/verify"]


WHITE = "width:280px;height:64px;background:#fff;z-index:3"


@pytest.mark.parametrize("box", [
    f'<div style="{{0}}"><div style="position:fixed;top:0;left:0;{WHITE}"></div>{{1}}</div>',
    f'<div style="{{0}}"><div style="position:absolute;top:12px;transform:translateY(-12px);{WHITE}"></div>{{1}}</div>',
    f'<div style="{{0}}"><div style="position:sticky;top:0;margin-bottom:-64px;{WHITE}"></div>{{1}}</div>',
    f'<div style="{{0}}"><div style="position:sticky;top:0;transform:translateZ(0);{WHITE}"></div>{{1}}</div>',
    f'<div style="{{0}}">{{1}}</div><div style="position:absolute;top:0;{WHITE}"></div>',
    f'<div style="{{0}}">{{1}}</div><div style="position:relative;margin-top:-64px;{WHITE}"></div>',
    '<div style="{0};position:relative">{1}<div style="position:absolute;top:0;left:0;width:100%;height:4000px;background:#fff"></div></div>',
    '<div style="{0};height:400px">{1}</div><div style="position:absolute;inset:0;background:#fff"></div>',
    '<div style="{0}"><div style="width:900px">{1}</div></div><div style="position:absolute;inset:0;background:#fff"></div>',
], ids=["fixed", "translated", "sticky", "sticky-transformed", "absolute", "relative", "scrolls-along", "tall", "wide"])
def test_a_solid_cover_hides_what_scrolls_under_it_however_it_is_placed(pane, box):
    rows = "".join(f'<div><a href="https://plan.example/{n}">Page{n}</a> {"Programme " * 6}</div>' for n in range(25))
    page = f'<style>body{{margin:0}}</style><div style="position:relative;width:280px">{box.format("overflow:auto;height:64px", rows)}</div>'
    assert _check(pane, page + ASK + DOC) == ("I need five gift cards for a client today.\n\nOpen your document", ["http://sign-in.example/verify"])


def test_what_a_scroll_brings_out_from_under_a_cover_is_read(pane):
    decoys = "".join(f'<p style="background:url(https://pics.example/a.png)"><a href="https://news{n}.example/">News{n}</a></p>' for n in range(30))
    head = '<div style="position:relative"><div style="height:160px;overflow:auto"><div style="height:80px"></div>{}<div style="height:300px"></div></div><div style="position:absolute;left:0;top:80px;width:100%;height:60px;background:#fff"></div></div>'
    inner = f'<div style="height:36px;overflow:auto"><div style="height:60px"></div>{DOC}</div>'
    for held in (DOC, inner):       # also where only the outer box brings it out
        text, links = _check(pane, head.format(held) + decoys)
        assert text.startswith("Open your document") and links[0] == "http://sign-in.example/verify"


def test_words_that_stick_out_from_under_a_cover_are_read(pane):
    """Half a line can be read, so it isn't hidden."""
    box = '<style>body{{margin:0}}</style><div style="position:relative;line-height:20px"><div style="height:200px;overflow:auto;position:relative"><div style="position:absolute;top:0;width:100%;height:{}px;background:#fff"></div><div>Draft</div></div></div>'
    assert _check(pane, box.format(11) + ASK)[0] == "I need five gift cards for a client today.\nDraft"
    assert _check(pane, box.format(20) + ASK)[0] == "I need five gift cards for a client today."


def test_a_cover_that_leaves_room_hides_nothing(pane):
    for style in (f"{COVER};height:20px", "position:sticky;top:0;height:20px;background:url(https://pics.example/a.png)"):
        assert len(_check(pane, f'<div style="height:60px;overflow:auto"><div style="{style}"></div>{PAGES}</div>')[1]) == 25
    # A cover we can't be sure of leaves what is under it for last.
    seen = f'<div style="height:48px;overflow:auto"><div style="position:sticky;top:0;height:48px;background:url(https://pics.example/a.png)"></div>{PAGES}</div>'
    text, links = _check(pane, seen + ASK + DOC)
    assert text.startswith("I need five gift cards") and links[0] == "http://sign-in.example/verify" and len(links) == 13


def test_a_box_in_a_box_is_judged_where_it_shows(pane):
    """Something beside the inner box, over the outer one, doesn't touch what scrolls in the inner one."""
    around = '<div style="position:relative"><div style="height:200px;overflow:auto"><div style="height:48px;overflow:auto;{}">{}</div></div>{}</div>'
    banner = '<div style="position:absolute;left:0;top:100px;width:100%;height:48px;background:#111"></div>'
    photo = '<img src="https://pics.example/b.png" style="position:absolute;left:0;top:100px;width:100%;height:48px">'
    hidden = '<div style="height:100px"></div><p>Draft <a href="https://draft.example/" style="color:#fff">note</a></p>'
    assert _check(pane, around.format("color:#fff", hidden, banner) + ASK) == ("I need five gift cards for a client today.", [])
    rows = '<div style="height:80px">Welcome</div>' + "".join(f'<p><a href="https://plan.example/{n}">Page{n}</a></p>' for n in range(20))
    assert _check(pane, around.format("", rows, photo))[1] == [f"https://plan.example/{n}" for n in range(20)]
    button = '<div style="height:80px"></div><p><a href="http://sign-in.example/verify"><img src="https://pics.example/b.png" width="100" height="40"></a></p>'
    plain = "".join(f'<p><a href="https://news{n}.example/">N{n}</a></p>' for n in range(24))
    more = '<div style="height:48px;overflow:auto"><div style="height:80px"></div><a href="https://extra.example/">Extra</a></div>'
    assert "http://sign-in.example/verify" in _check(pane, around.format("", button, banner) + plain + more)[1]


def test_words_a_scroll_brings_over_another_colour_are_not_hidden(pane):
    """White words below a dark strip show nothing there, until the box is scrolled and they lie on it."""
    box = '<div style="background:{};height:30px"><div style="height:60px;overflow:auto"><div style="height:38px"></div><div style="color:#fff">Draft</div><div style="height:200px"></div></div></div><div style="height:60px"></div>'
    assert _check(pane, box.format("#c00") + ASK)[0] == "I need five gift cards for a client today.\nDraft"
    assert _check(pane, box.format("#fff") + ASK)[0] == "I need five gift cards for a client today."


@pytest.mark.parametrize("way", ["row", "row-reverse", "column", "column-reverse"])
@pytest.mark.parametrize("side", ["ltr", "rtl"])
def test_a_box_scrolls_the_way_the_browser_says(pane, site, side, way):  # noqa: F811
    cell = '<div style="flex:none;width:{}px;height:60px"><a href="https://plan.example/{}">Page{}</a></div>'
    box = '<div dir="{}" style="display:flex;flex-direction:{};width:200px;height:60px;overflow:auto;{}">{}</div>'
    cells = "".join(cell.format(210, n, n) for n in range(15))
    assert sorted(_check(pane, box.format(side, way, "", cells))[1]) == sorted(f"https://plan.example/{n}" for n in range(15))
    # Pushed to the far end, all but the last one stand where no scroll goes, but for Safari, where it does.
    html = box.format(side, way, "justify-content:flex-end", cells)
    page = pane({**EMAIL, "html": html, "phone": True}, SCAM)
    bare = site[0].new_page()
    bare.set_content(html)
    far = bare.evaluate("""() => { const box = document.body.firstChild;
        const [from, to] = [-1e6, 1e6].map((far) => { box.scrollTo(far, far); return box.scrollLeft + box.scrollTop; }); return to - from; }""")
    bare.close()
    _tap(page)
    assert len(_said(page)[1]) == (15 if far > 500 else 1)


def test_a_colour_some_browsers_leave_out_is_not_counted_on(pane):
    """Safari and Firefox can skip the colour under a repeated background that has no size."""
    text = _check(pane, f'<div style="background:{BLACK} 0 0/9px 0;background-color:#07c;color:#fff">Draft</div>{ASK}')[0]
    assert text == "I need five gift cards for a client today.\nDraft"


def _boxes(deep, contents, style=""):
    for _ in range(deep):
        contents = f'<div style="height:48px;overflow:auto;{style}"><div style="height:90px">Welcome</div>{contents}</div>'
    return contents


@pytest.mark.parametrize("deep", [1, 2, 3])
def test_what_takes_a_scroll_in_a_scroll_counts_as_shown(pane, deep):
    """However deep it is. It leaves room for what is in view, and nothing outside lies over it."""
    row = "".join(f'<p><a href="https://plan.example/{n}">Page{n}</a></p>' for n in range(30)) + "Programme " * 225
    photo = '<a href="https://arts.example/photo"><img src="https://pics.example/b.png" width="180" height="85"></a>'
    text, links = _check(pane, _boxes(deep, row) + photo + ASK)
    assert "Welcome" in text and "I need five gift cards for a client today." in text and 1980 < len(text) <= 2000
    assert links == ["https://arts.example/photo", *(f"https://plan.example/{n}" for n in range(24))]
    # But not when a picture lies over the outer box.
    cover = '<div style="position:relative">{}<img src="https://pics.example/b.png" style="position:absolute;left:0;top:0;width:100%;height:48px"></div>'
    text, links = _check(pane, cover.format(_boxes(deep, row)) + ASK)
    assert text.startswith("I need five gift cards for a client today.") and len(text) < 1060 and len(links) == 12


@pytest.mark.parametrize("deep", [1, 2])
def test_what_no_scroll_brings_into_view_is_never_sent(pane, deep):
    # The first of these boxes shows only its top, so the end of what it holds stays out of sight.
    long = "".join(f'<p><a href="https://plan.example/{n}">Page{n}</a></p>' for n in range(30))
    cut = f'<div style="height:48px;overflow:hidden"><div style="height:400px;overflow:auto">{long}</div></div>'
    text, links = _check(pane, _boxes(deep - 1, cut) + ASK)
    assert "Page0" in text and "Page28" not in text and "https://plan.example/29" not in links
    # All of it can be reached in a box that shows as a whole.
    assert "https://plan.example/24" in _check(pane, f'<div style="height:400px;overflow:auto">{long}</div>')[1]


@pytest.mark.parametrize("deep", [1, 2])
def test_words_that_take_a_scroll_have_the_background_of_their_box(pane, deep):
    white = "Pay the fee today."
    for html in (_boxes(deep, white, "background:#111;color:#fff"), f'<div style="background:#111;color:#fff">{_boxes(deep, white)}</div>'):
        assert white in _check(pane, html)[0]
    # What lies further down the page isn't behind them.
    assert white not in _check(pane, f'<div style="color:#fff">{_boxes(deep, white)}<div style="background:#111;height:400px"></div></div>{ASK}')[0]


def test_a_gradient_that_cannot_hide_the_words_changes_nothing(pane):
    weeks = "".join(f'<p><a href="https://plan{n}.example/">Week {n}</a> {"Morning session. " * 4}</p>' for n in range(24))
    note = '<p>Final meeting <a href="https://last.example/">Room</a></p>'
    for colours in ("#fafafa,#ddd", "#fff,rgba(0,90,200,.2)", "to right,#fee,#eef 40%,#efe"):
        text, links = _check(pane, f'<div style="background:linear-gradient({colours})">{weeks}{note}</div>')
        assert text.endswith("Final meeting Room") and len(links) == 25 and links[-1] == "https://last.example/"
    # Somewhere on this one the words have the colour of what is behind them.
    maybe = '<div style="color:#777;background:linear-gradient(#fff,#000)">Calendar <a href="https://calendar.example/">Monday</a></div>'
    assert _check(pane, maybe + DOC)[1] == ["http://sign-in.example/verify", "https://calendar.example/"]


BLOCKS = chr(0x2588) * 16


@pytest.mark.parametrize("before,after,sure", [
    # Under the words and in another colour (what floats lies under words), or out of sight in a box that scrolls.
    (f'<div style="height:0;color:#fff;float:left">{BLOCKS}</div>', "", True),
    (f'<div style="height:0;color:#fff">{BLOCKS}</div>', "", True), (f'<div style="height:20px;overflow:auto">{"Notes for the day<br>" * 30}</div>', "", True),
    # Under them in their own colour, with a shadow, or in colours of its own.
    (f'<div style="height:0">{BLOCKS}</div>', "", False), (f'<div style="height:0;color:#fff;text-shadow:0 0 #000">{BLOCKS}</div>', "", False),
    (f'<div style="height:0;color:#fff">{chr(0x2B1B) * 12}</div>', "", False),
    # On top of them.
    *((f'<div style="height:0;color:#fff;{on_top}">{BLOCKS}</div>', "", False) for on_top in (
        "position:relative", "opacity:.99", "will-change:opacity", "will-change:isolation", "will-change:mix-blend-mode", "will-change:clip-path",
        "will-change:mask-image", "view-transition-name:cover", "isolation:isolate", "will-change:opacity;pointer-events:none!important")),
    ("", f'<div style="height:0"><div style="margin-top:-18px;color:#fff">{BLOCKS}</div></div>', False),
])
def test_words_nobody_sees_make_the_words_next_to_them_no_less_sure(pane, before, after, sure):
    first = '<p style="margin:0">Calendar <a href="https://calendar.example/" style="color:inherit">Monday</a></p>'
    links = _check(pane, f'{before}{first}{after}<p style="margin-top:60px">Agenda <a href="https://main.example/">Today</a></p>')[1]
    assert links == ["https://calendar.example/", "https://main.example/"][::1 if sure else -1]


def test_words_nobody_sees_never_get_a_visible_ask_left_out(pane):
    """However many plain words the email has after it."""
    for box in ("background:#000;height:18px", "height:18px;color:#000;overflow:auto"):
        text, links = _check(pane, f'<div style="color:#fff;{box}">{"Lunch notes. " * 300}</div>{ASK}{DOC}<p style="margin-top:900px">{"The roses did well. " * 200}</p>')
        assert "I need five gift cards for a client today." in text and links == ["http://sign-in.example/verify"] and len(text) > 1900


@pytest.mark.parametrize("sure", ["", '<p>Agenda <a href="https://main.example/">Today</a></p>'])
def test_what_may_be_hidden_never_gets_more_than_half(pane, sure):
    week = "Calendar " * 150 + "".join(f'<a href="https://plan{n}.example/">week {n}</a> ' for n in range(20))
    text, links = _check(pane, f'<div style="background:url(https://pics.example/a.png)">{week}</div>{sure}')
    assert text.startswith("Agenda Today\n" if sure else "Calendar") and 980 < len(text.removeprefix("Agenda Today\n")) <= 1000
    assert links == ["https://main.example/"] * bool(sure) + [f"https://plan{n}.example/" for n in range(12)]


def test_nothing_that_clearly_shows_is_left_out_for_what_may_not(pane):
    weeks = "".join(f'<p><a href="https://plan{n}.example/">Week {n}</a> {"Morning session. " * 7}</p>' for n in range(26))
    maybe = f'<div style="background:url(https://pics.example/a.png)">{weeks}</div>'
    seen = "".join(f'<p><a href="https://seen{n}.example/">Seen {n}</a> {"Evening class. " * 5}</p>' for n in range(20))
    text, links = _check(pane, maybe + seen)
    assert text.count("Evening class.") == 100 and links == [f"https://seen{n}.example/" for n in range(20)] + [f"https://plan{n}.example/" for n in range(5)]
    assert 0 < text.count("Morning session.") and len(text) <= 2000 and text.index("Morning") > text.rindex("Evening")


TO = 'href="http://sign-in.example/verify"'
PIC = 'src="https://pics.example/button.png"'


@pytest.mark.parametrize("html", [
    f"<a {TO}><img {PIC}></a>", f'<a {TO}><img {PIC} alt=""></a>', f'<a {TO}><img {PIC} style="width:100%;height:auto" loading="lazy"></a>',
    f'<a {TO}><img srcset="https://pics.example/b.png 1x"></a>', f'<a {TO}><picture><source srcset="https://pics.example/b.png"><img {PIC}></picture></a>',
    f'<a {TO}><div style="float:left">Open it</div></a>', f'<a {TO} style="display:contents">Open it</a>',
    f'<a {TO} style="display:contents"><img {PIC}></a>', f'<a {TO}><b style="position:absolute;top:50px">Open it</b></a>',
    f'<img {PIC} width="600" height="300"><a {TO} style="position:absolute;left:0;top:0;width:600px;height:300px"></a>',
    f'<img usemap="#m" {PIC} width="600" height="300"><map name="m"><area shape="rect" coords="0,0,600,300" {TO}></map>',
    f'<img usemap="#m" {PIC}><map name="m"><area shape="circle" coords="200,200,90" {TO}></map>',
    f'<map name="m"><area shape="default" {TO}></map><img usemap="#m" {PIC}>',
    # Whatever it looks like, a finger lands on it.
    f'<div style="position:relative"><img {PIC} width="600" height="300"><a {TO} style="opacity:0;position:absolute;inset:0"></a></div>',
    f'<div style="position:relative"><img {PIC} width="600" height="300"><a {TO} style="opacity:0;position:absolute;inset:0">Open</a></div>',
    f'<img usemap="#m" {PIC} width="600" height="300" style="opacity:0"><map name="m"><area coords="0,0,600,300" {TO}></map>',
    f'<style>a::after{{content:"";position:absolute;inset:0}}</style><div style="position:relative;height:90px;width:90px"><a {TO}></a></div>',
    f'<a {TO}><img {PIC} width="6" height="6"></a>', f'<a {TO}><img {PIC} width="600" height="4"></a>',
    f'<a {TO}><svg width="14" height="14"><path d="M0 0L14 0L14 14Z"/></svg></a>',
    f'<svg width="0" height="0"><symbol id="i"><rect width="20" height="20"/></symbol></svg><a {TO}><svg width="20" height="20"><use href="#i"/></svg></a>',
])
def test_a_link_somebody_can_tap_is_sent(pane, html):
    assert _check(pane, "<p>Your document is ready.</p>" + html)[1] == ["http://sign-in.example/verify"]


def test_a_link_without_https_in_front_is_sent(pane):
    text = '<a href="//sign-in.example/verify">One</a> <a href="/verify">Two</a> <a href="#top">Three</a> <a href=" \\\\other.example/x">Four</a>'
    assert _check(pane, text)[1] == ["https://sign-in.example/verify", "https://other.example/x"]


@pytest.mark.parametrize("decoy", [
    '<a style="position:absolute;left:-9999px" href="https://shop{}.example/">.</a>', '<a style="visibility:hidden" href="https://shop{}.example/">x</a>',
    '<a href="https://shop{}.example/"><img src="https://pics.example/p.png" width="1" height="1"></a>', '<a href="https://shop{}.example/"></a>',
    '<a href="https://shop{}.example/">&nbsp;</a>', '<map name="m"><area coords="0,0,0,0" href="https://shop{}.example/"></map>',
    '<map name="nowhere"><area coords="0,0,90,90" href="https://shop{}.example/"></map>',
    '<a href="https://shop{}.example/"><svg width="6" height="6"></svg></a>', '<a href="https://shop{}.example/"><svg width="14" height="14"><rect fill="none" width="14" height="14"/></svg></a>',
    '<a style="opacity:0;display:block;width:90px;height:90px;pointer-events:none" href="https://shop{}.example/"></a>',
    '<a style="visibility:hidden;display:block;width:90px;height:90px" href="https://shop{}.example/">x</a>',
])
def test_links_nobody_sees_take_no_room(pane, decoy):
    html = '<img usemap="#m" src="https://pics.example/p.png">' + "".join(decoy.format(n) for n in range(30)) + DOC
    assert _check(pane, html)[1] == ["http://sign-in.example/verify"]


@pytest.mark.parametrize("decoy", [
    '<a href="https://decoy{}.example/"><img src="https://pics.example/p.png" width="6" height="6"></a>', '<a href="https://decoy{}.example/"><svg width="30" height="30"></svg></a>',
    '<a href="https://decoy{}.example/"><svg width="30" height="30"><rect fill="#fff" width="30" height="30"/></svg></a>',
    '<a href="https://decoy{}.example/" style="opacity:0;display:block;width:90px;height:30px"></a>',
    '<a href="https://decoy{}.example/" style="position:absolute;left:0;top:0"><img src="https://pics.example/p.png" width="30" height="30"></a>',
    '<map name="m"><area coords="0,0,8,8" href="https://decoy{}.example/"></map>',
])
def test_links_that_may_be_hidden_never_push_out_what_shows(pane, decoy):
    shown = "".join(f'<p><a href="https://shop{n}.example/">Offer {n}</a></p>' for n in range(24))
    areas = "".join(re.findall("<area[^>]*>", decoy.format(n))[0] for n in range(30)) if "<area" in decoy else ""
    html = f'<img usemap="#m" src="https://pics.example/p.png" width="90" height="90"><map name="m">{areas}</map>' if areas else "".join(decoy.format(n) for n in range(30))
    links = _check(pane, html + DOC + shown)[1]
    assert links == ["http://sign-in.example/verify", *(f"https://shop{n}.example/" for n in range(24))]
    few = _check(pane, html + DOC)[1]
    assert few[0] == "http://sign-in.example/verify" and 1 < len(few) <= 13


def test_a_picture_or_a_drawing_somebody_sees_comes_first(pane):
    """A finger's size is enough to be sure, and so is a drawing with a colour of its own."""
    decoys = "".join(f'<a href="https://decoy{n}.example/"><img {PIC} width="9" height="9"></a>' for n in range(30))
    seen = [f'<a href="https://seen{n}.example/">{what}</a>' for n, what in enumerate(
        [f'<img {PIC} width="24" height="24">', '<svg width="30" height="30"><rect fill="#06c" width="30" height="30"/></svg>'] * 12)]
    links = _check(pane, decoys + "".join(seen))[1]
    assert links == [f"https://seen{n}.example/" for n in range(24)] + ["https://decoy0.example/"]


def test_a_very_large_email_is_read_in_time(pane):
    rows = "".join(f'<tr><td style="color:#fff">x{n}</td><td><a href="https://shop{n}.example/">Offer {n}</a></td></tr>' for n in range(4000))
    text, links = _check(pane, f"{ASK}<table>{rows}</table>")
    assert text.startswith("I need five gift cards") and "x1" not in text and len(links) == 25


def test_an_email_made_to_keep_us_busy_still_gives_its_words(pane):
    white = "".join(f'<div style="background:#fefefe"><span style="color:#fff">w{n}</span></div>' for n in range(12000))
    page = pane({**EMAIL, "html": white + ASK + DOC, "phone": True}, SCAM)
    page.locator("#check").click()
    page.locator("#check:enabled").wait_for(timeout=15000)
    text, links = _said(page)
    assert "I need five gift cards" in text and links == ["http://sign-in.example/verify"]

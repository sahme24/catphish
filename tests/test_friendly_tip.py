"""The calm tip under a friendly text from a number the reader may not know
(threadline/friendly.py). It never changes the result."""

import os
import tempfile
import time
from itertools import count

os.environ.setdefault("THREADLINE_DB", os.path.join(tempfile.mkdtemp(), "test.db"))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import app as app_module  # noqa: E402
from threadline import db, friendly, outcome, senders  # noqa: E402
from threadline.sms import scan_sms  # noqa: E402

db.init_db()
_users = count()

# Texts from strangers that people showed on Reddit in November and December 2025.
FROM_STRANGERS = (
    "I'm planning to cook Filipino food tonight, when are you coming over?",
    "Hey, I am moving to Springfield. Are you still in the area?",
    "Hi Karen, this is Lucy. We met at the golf course recently and exchanged info. Don\u2019t you remember?",
    "I saw this number while cleaning up my contacts; I didnt make a note of it. Who is using this number?",
    "Can I run something by you?",
    "I have your number saved in my phone, but I don't remember how we met.",
    "hi, how are you, what are you doing.",
    "Hi. Are you free on a weekend shift",
)
# A picture is read with the phone's own words around the message.
SCREENSHOT = ("6:44 AM\n\nTexting with (561) 555-0142 (SMS/MMS)\n\nUnread\n\n"
              "Are you free to chat now, real quick?\n\n6:45 AM")
# These want something today, and the tip says "weeks later".
WANTS_IT_NOW = (
    "Are you on WhatsApp? It is easier to chat there.",
    "Hi, nice to meet you! Are you on Signal? I'm never here",
    "How are you? What are the six digits that just popped up on your phone?",
    "Comment vas-tu? Lis-moi les chiffres que tu viens de recevoir",
    "How are you? It's me, I changed my number",
    "Hi, how are you? This is my new number now",
)
NOT_A_CHAT = (
    "482913 is your Instagram code. Don't share it.",
    "Chase Fraud: We declined $48.20 with card ending 4821 at SHELL. Was this you? Reply YES or NO.",
    "Hi Dana, your appointment with Dr. Lee is tomorrow at 9. Can you make it? Reply C to confirm.",
    "Hello! Your order is ready. When can you pick it up?",
    "Hi Jubilee families! Just a reminder that all classes are closed this week for Thanksgiving.",
    "Walmart Business: your items arrived. Please bring them inside soon.",
    "Hi, it's Sam from your bank. Did you just call us?",
    "Hi, look at this when you can: https://example.com/photos",
    "Bonjour, votre colis est en route. Serez-vous \u00e0 la maison?",
    "The meeting moved to noon.",
)
# Offices, crews and sales desks that open like a friend would.
NOTICES = (
    "Hello, your test results are ready. Please call us to discuss them.",
    "Hi, this is Maria at Dr. Patel's office. Can you call us back?",
    "Good morning! Your water will be shut off Tuesday from 9 to 11 while we replace a main.",
    "Hi, we tried to reach you about your car warranty.",
    "Bonjour, nous avons re\u00e7u votre demande. Pouvez-vous passer lundi?",
    "Hey, how are you? It's your plumber. I'll be there between 1 and 3 tomorrow.",
    "Hi! How are you? This is the vet, Biscuit is due for shots.",
    "Hi, how are you? The daycare will be closed Monday.",
    "Comment \u00e7a va? C'est la garderie. L\u00e9a a un peu de fi\u00e8vre.",
    "Hi, how are you? I'm the TA for your chemistry section.",
    "Hi, how are you? Landlord here, the furnace guy comes Monday.",
    "Comment \u00e7a va? Le plombier passera demain matin.",
)
# Nothing friendly about these, even where no check finds anything yet.
NOT_FRIENDLY = (
    "Hello my name is Alonzo, you wasted our time and there is a fine. If you don't pay we will come to you.",
    "Hi, can you send me some money? I'll explain later.",
    "Hello dear, are you interested in investing with me?",
    "Hello, we have your daughter. Answer now.",
    "Hey, I have your photos. Do what I say or everyone will see them.",
    "Hi grandma, it's me. I'm in jail and I need you to wire it today. Please don't tell dad.",
    "Hi, can you help me with my rent this month?",
    "Hi, how are you? Don\u2019t tell mum we spoke.",
    "Hi! How are you? I'd hate for something to happen to your car.",
    "Hey, how are you? Could you chip in for my flight?",
    "Hi, how are you? dont call anyone, I will find u",
    "Salut! Comment \u00e7a va? Je sais o\u00f9 tu habites.",
    "Allo, comment vas-tu? Peux-tu me pr\u00eater 200 piasses?",
    "Comment allez-vous? Vous avez jusqu'\u00e0 demain pour rembourser, sinon nous passerons chez vous.",
    "Comment tu vas? Ferme ta gueule sur ce que tu as vu ou tu vas le regretter.",
    "How are you? You'll be sorry.",
    "Are you stupid? Nobody wants you around.",
    "Hi, how are you? Are you the one who scratched my truck? Meet me at the lot.",
)
EMAILS = (
    "Inbox\nSarah Lee 9:41 AM\nto me\nHi, how are you? Are you free tonight?",
    "Dear John,\nI hope you are well. Are you free on Friday?\nKind regards,\nSarah",
    "Hi Sam, are you free on Friday?\nThanks,\nDana",
)
LINKS = (
    "Hi, how are you? Look at bit.ly/x",
    "Hi, how are you? see 192.168.4.2/pics",
    "Hi, how are you? My page is example . com",
    "Hi, how are you? My page is lily dot com slash me",
    "Hi, how are you? My page is lily . club",
    "Hi, how are you? My page is lily(.)com",
)


def _tip(text, sender="", picture=False):
    return friendly.tip_for(scan_sms(text, sender, offline=True, from_picture=picture))


@pytest.mark.parametrize("text", FROM_STRANGERS)
def test_a_friendly_text_gets_the_tip(text):
    assert _tip(text) == friendly.TIP
    assert _tip(text, "+1 416 555 0142") == friendly.TIP


def test_a_screenshot_of_one_gets_it_too():
    assert _tip(SCREENSHOT, picture=True) == friendly.TIP


@pytest.mark.parametrize("text", ["Running late, can you save me a seat?", "Happy birthday!!", "I'm outside", "ok sounds good"])
def test_a_text_that_does_not_open_like_a_stranger_gets_none(text):
    assert _tip(text) is None


def test_a_line_read_for_an_i_counts_as_one():
    assert _tip("|'m Lucy. Isn't it warm today?", picture=True) == friendly.TIP


@pytest.mark.parametrize("text", WANTS_IT_NOW + NOT_A_CHAT + NOTICES + NOT_FRIENDLY + EMAILS + LINKS)
def test_other_texts_get_none(text):
    assert _tip(text) is None


@pytest.mark.parametrize("sender", ["72345", "BANK", "416-5550", "someone@example.com", "4165550142@vtext.com"])
def test_only_for_a_phone_number(sender):
    assert _tip(FROM_STRANGERS[0], sender) is None


def test_the_tip_says_nothing_about_this_sender():
    # A friend with a new number sends the same words, so it must read right for them too.
    assert friendly.TIP["title"].endswith("?")
    assert "some scams" in friendly.TIP["text"].lower()
    assert "\u2014" not in friendly.TIP["title"] + friendly.TIP["text"]


def test_a_long_gap_does_not_hide_the_ending():
    assert _tip("Hi, how are you?" + "\n" * 1100 + "I will find you.") is None


def test_only_a_text_message():
    case = scan_sms(FROM_STRANGERS[0], offline=True)
    assert friendly.tip_for(case) == friendly.TIP
    case.kind = "email"
    assert friendly.tip_for(case) is None


def test_a_company_that_is_only_named_gets_none():
    assert _tip("Hi, are you still using Netflix?") is None


def test_the_reading_is_quick_at_the_longest_length():
    # Right up to the limit, where every pattern still runs.
    case = scan_sms(FROM_STRANGERS[0], offline=True)
    for part in ("you ", "hi we ", "Mr. A ", "0 ", "| ", "your a ", "this is a ", "1.1.", "a . "):
        case.body_preview = (part * 500)[:friendly._LONGEST]
        start = time.perf_counter()
        friendly.tip_for(case)
        assert time.perf_counter() - start < 0.5, part


# ------------------------------------------------------------ in a result

@pytest.fixture
def scan(monkeypatch):
    """Scans a text as a signed-in person, with an AI review that gives `score`."""
    n = next(_users)
    user = db.upsert_google_user(f"tip{n}@example.com", "Tester", f"tip-sub-{n}")
    client = TestClient(app_module.app)
    client.cookies.set("__session", db.create_session(user["id"]))
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)

    def go(text, score=2, kind="sms", **more):
        monkeypatch.setattr(app_module.ai, "analyze_case", lambda case, **_: {
            "risk_score": score, "confidence": "HIGH", "summary": "stub", "actions": []})
        reply = client.post("/api/scan", json={"raw": text, "kind": kind, **more})
        assert reply.status_code == 200
        return reply.json()
    return go


def test_the_tip_rides_along_and_changes_nothing_else(scan, monkeypatch):
    with_tip = scan(FROM_STRANGERS[0])
    monkeypatch.setattr(friendly, "tip_for", lambda case: None)
    without = scan(FROM_STRANGERS[0])
    assert with_tip["outcome"].pop("tip") == friendly.TIP
    assert "tip" not in without["outcome"]
    for key in ("outcome", "score", "verdict", "verdict_label", "confidence", "findings", "action_plan"):
        assert with_tip[key] == without[key], key
    assert with_tip["outcome"]["label"] == "Nothing found"


@pytest.mark.parametrize("score", [30, 80])
def test_no_tip_next_to_a_warning(scan, score):
    case = scan(FROM_STRANGERS[1], score)
    assert case["outcome"]["key"] != "nothing_found"
    assert "tip" not in case["outcome"]


def test_no_tip_on_an_email(scan):
    email = "From: Dana <dana@example.com>\nSubject: hello\n\nHi, how are you? Are you free tonight?\n"
    assert "tip" not in scan(email, kind="email")["outcome"]


def test_the_tip_is_there_without_the_ai_review(scan):
    assert scan(FROM_STRANGERS[2], offline=True)["outcome"]["tip"] == friendly.TIP


@pytest.mark.parametrize("mark, shown", [("", True), ("trusted", False), ("blocked", False)])
def test_no_tip_for_a_sender_you_already_marked(monkeypatch, mark, shown):
    monkeypatch.setattr(app_module.senders, "apply", lambda view, result, case, run: result)
    case = scan_sms(FROM_STRANGERS[0], "+1 416 555 0142", offline=True)
    result = app_module._shown_result(case, outcome.Run(offline=True), senders.View("+14165550142", mark))
    assert result["outcome"]["key"] == "nothing_found"
    assert ("tip" in result["outcome"]) is shown

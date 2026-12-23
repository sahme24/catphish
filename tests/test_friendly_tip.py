"""The calm tip under a friendly text from a number the reader may not know
(threadline/friendly.py). It never changes the result."""

import os
import tempfile
from itertools import count

os.environ.setdefault("THREADLINE_DB", os.path.join(tempfile.mkdtemp(), "test.db"))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import app as app_module  # noqa: E402
from threadline import db, friendly  # noqa: E402
from threadline.sms import scan_sms  # noqa: E402

db.init_db()
_users = count()

# Texts from strangers that people showed on Reddit in November and December 2025.
FROM_STRANGERS = (
    "I'm planning to cook Filipino food tonight, when are you coming over?",
    "Hey, I am moving to Springfield. Are you still in the area?",
    "Hi Karen, this is Lucy. We met at the golf course recently and exchanged info. Don\u2019t you remember?",
    "I saw this number while cleaning up my contacts; I didnt make a note of it. Who is using this number?",
    "I heard a new Asian restaurant just opened. Lets find some time to try it!",
    "hi, how are you, what are you doing.",
    "Hi. Are you free on a weekend shift",
)
# A picture is read with the phone's own words around the message.
SCREENSHOT = ("6:44 AM\n\nTexting with (561) 555-0142 (SMS/MMS)\n\nUnread\n\n"
              "Are you free to chat now, real quick?\n\n6:45 AM")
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
# Nothing friendly about these, even where no check finds anything yet.
NOT_FRIENDLY = (
    "Hello my name is Alonzo, you wasted our time and there is a fine. If you don't pay we will come to you.",
    "Hi, can you send me some money? I'll explain later.",
    "Hello dear, are you interested in investing with me?",
)


def _tip(text, sender="", picture=False):
    return friendly.tip_for(scan_sms(text, sender, offline=True, from_picture=picture))


@pytest.mark.parametrize("text", FROM_STRANGERS)
def test_a_friendly_text_gets_the_tip(text):
    assert _tip(text) == friendly.TIP
    assert _tip(text, "+1 416 555 0142") == friendly.TIP


def test_a_screenshot_of_one_gets_it_too():
    assert _tip(SCREENSHOT, picture=True) == friendly.TIP


@pytest.mark.parametrize("text", NOT_A_CHAT + NOT_FRIENDLY)
def test_other_texts_get_none(text):
    assert _tip(text) is None


@pytest.mark.parametrize("sender", ["72345", "BANK", "someone@example.com"])
def test_only_for_a_phone_number(sender):
    assert _tip(FROM_STRANGERS[0], sender) is None


def test_the_tip_says_nothing_about_this_sender():
    # A friend with a new number sends the same words, so it must read right for them too.
    assert friendly.TIP["title"].endswith("?")
    assert "some scams" in friendly.TIP["text"].lower()
    assert "\u2014" not in friendly.TIP["title"] + friendly.TIP["text"]


def test_a_very_long_text_is_quick():
    for part in ("you ", "hi we ", "Mr. A ", "0 ", "| "):
        assert friendly.tip_for(scan_sms(part * 5000, offline=True)) is None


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

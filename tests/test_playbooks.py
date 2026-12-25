"""Verdict labels and the reviewed action plans (threadline/playbooks.py)."""

import os
import re
import tempfile
from itertools import count
from pathlib import Path

# A temp database unless another test module already chose one, set before
# the app is imported, so running this file alone never writes a real
# threadline.db.
os.environ.setdefault("THREADLINE_DB", os.path.join(tempfile.mkdtemp(), "test.db"))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import app as app_module  # noqa: E402
from threadline import ai, db, playbooks  # noqa: E402
from threadline.models import case_from_dict  # noqa: E402
from threadline.scanner import _verdict, scan  # noqa: E402
from threadline.sms import scan_sms  # noqa: E402

db.init_db()
_users = count()


def _signed_in_client() -> TestClient:
    n = next(_users)
    user = db.upsert_google_user(f"playbooks{n}@example.com", "Tester", f"pb-sub-{n}")
    c = TestClient(app_module.app)
    c.cookies.set("__session", db.create_session(user["id"]))
    return c


ROOT = Path(__file__).resolve().parent.parent
REQUIRED_TYPES = {"bank", "parcel", "tax", "invoice", "account", "job",
                  "family", "crypto"}


def _plan_text(plan: dict) -> str:
    parts = [plan["wants"], plan["verify"], *plan["next_steps"], *plan["dont"],
             *plan["if_clicked"]]
    parts += [c["who"] + " " + c["how"] for c in plan["contacts"]]
    return " ".join(parts)


# ---------------------------------------------------------------- playbooks

def test_required_scam_types_and_a_generic_fallback_exist():
    assert REQUIRED_TYPES <= set(playbooks.SCAM_TYPES)
    assert playbooks.GENERIC in playbooks.PLAYBOOKS
    assert playbooks.GENERIC not in playbooks.SCAM_TYPES


@pytest.mark.parametrize("key", list(playbooks.PLAYBOOKS))
def test_every_playbook_has_all_five_sections(key):
    plan = playbooks.action_plan(key, "MALICIOUS")
    assert plan["scam_type"] == key
    assert plan["scam_label"]
    assert isinstance(plan["wants"], str) and plan["wants"].strip()
    for section in ("next_steps", "dont", "if_clicked"):
        assert plan[section], f"{key} has no {section}"
        assert all(isinstance(s, str) and s.strip() for s in plan[section])
    assert plan["contacts"]
    for contact in plan["contacts"]:
        assert contact["who"].strip() and contact["how"].strip()
    for section in playbooks.SECTIONS:
        assert plan["headings"][section], f"{key} has no heading for {section}"
    assert plan["verify"].strip()


@pytest.mark.parametrize("key", list(playbooks.PLAYBOOKS))
def test_plans_are_short_plain_and_region_neutral(key):
    text = _plan_text(playbooks.action_plan(key, "SUSPICIOUS"))
    # Short sentences for a 6th-8th grade reading level.
    for sentence in re.split(r"(?<=[.!?])\s+", text):
        assert len(sentence.split()) <= 20, sentence
    # No phone numbers or one-country services: this is read in the UK and US.
    assert not re.search(r"\d{3,}", text), text
    for local in ("911", "999", "7726", "Action Fraud", "FTC", "HMRC", "IRS"):
        assert local not in text


@pytest.mark.parametrize("key", list(playbooks.PLAYBOOKS))
def test_if_clicked_never_share_codes_and_report(key):
    clicked = " ".join(playbooks.PLAYBOOKS[key]["if_clicked"]).lower()
    assert "never share a one-time code" in clicked
    if key not in ("account", "invoice"):
        assert "fraud reporting" in clicked or "fraud line" in clicked


def test_if_clicked_steps_are_concrete_per_type():
    clicked = {k: " ".join(v["if_clicked"]).lower()
               for k, v in playbooks.PLAYBOOKS.items()}
    assert "fraud line" in clicked["bank"] and "freeze" in clicked["bank"]
    assert "device you trust" in clicked["bank"] and "2fa" in clicked["bank"]
    assert "device you trust" in clicked["account"] and "2fa" in clicked["account"]
    assert "known number" in clicked["invoice"] and "finance" in clicked["invoice"]
    assert "can't be reversed" in clicked["crypto"]
    assert "recovery" in clicked["crypto"]
    assert "fraud reporting service" in clicked["parcel"]


# ------------------------------------------------------------------ labels

def test_label_mapping_covers_every_verdict_the_scanner_can_produce():
    produced = {_verdict(score)[0] for score in range(0, 101)}
    assert produced == set(playbooks.VERDICTS)
    for verdict in produced:
        assert playbooks.verdict_label(verdict) == playbooks.VERDICT_LABELS[verdict]
    assert playbooks.VERDICT_LABELS == {
        "MALICIOUS": "Likely scam",
        "SUSPICIOUS": "Be careful",
        "LIKELY CLEAN": "Nothing found",
    }


def test_no_label_ever_says_clean_or_safe():
    for label in [*playbooks.VERDICT_LABELS.values(), playbooks.UNKNOWN_LABEL]:
        assert "clean" not in label.lower() and "safe" not in label.lower()


def test_unknown_verdict_never_gets_the_reassuring_label():
    for odd in ("", None, "CLEAN?", "weird"):
        assert playbooks.verdict_label(odd) != playbooks.VERDICT_LABELS["LIKELY CLEAN"]


def test_client_label_copies_match_the_server():
    """The web pages and the extension carry the same three strings for rows
    that come without a server label. They must never drift."""
    files = ["static/shared.js", "extension/background/service-worker.js",
             "extension/content/mail.js", "extension/popup/popup.js"]
    for rel in files:
        text = (ROOT / rel).read_text(encoding="utf-8")
        for label in playbooks.VERDICT_LABELS.values():
            assert label in text, f"{rel} is missing {label!r}"
        assert "Likely clean" not in text and '"Clean"' not in text, rel


# ------------------------------------------------------- verification step

@pytest.mark.parametrize("key", list(playbooks.PLAYBOOKS))
def test_lowest_band_always_includes_a_verification_step(key):
    shown = playbooks.presentation("LIKELY CLEAN", key)
    assert shown["verdict_label"] == "Nothing found"
    step = shown["verification_step"]
    assert step.startswith("If in doubt")
    assert "Never use the" in step


def test_clean_scan_carries_label_step_and_plan():
    raw = (app_module.SAMPLES / "clean-notification.eml").read_bytes()
    data = scan(raw, offline=True).to_dict()
    assert data["verdict"] == "LIKELY CLEAN"            # stored value unchanged
    assert data["verdict_label"] == "Nothing found by our checks"     # no AI read it
    assert data["verification_step"]
    assert data["action_plan"]["verify"] == data["verification_step"]
    assert data["action_plan"]["headings"]["wants"].startswith("If this were a scam")


# ----------------------------------------------------------- classification

@pytest.mark.parametrize("text, expected", [
    ("Your debit card has been blocked after unusual transaction. Call our "
     "fraud team.", "bank"),
    ("Royal Mail: your parcel could not be delivered. Pay the redelivery fee "
     "to rebook.", "parcel"),
    ("HMRC: you are due a tax refund. Claim it now.", "tax"),
    ("Please note our bank details have changed. Pay the attached invoice to "
     "the new account.", "invoice"),
    ("Hi, we\u2019ve just changed banks. Please pay into this new account today.", "invoice"),
    ("Bonjour, nous avons changé de banque. Merci de payer la facture.", "invoice"),
    ("Security alert: verify your account or it will be suspended. Reset "
     "your password.", "account"),
    ("Job offer: work from home, part-time, earn 300 per day. Training fee "
     "required.", "job"),
    ("Hi mum, this is my new number, I broke my phone. Can you send money?", "family"),
    ("Invest in bitcoin today for guaranteed returns of 20% a week.", "crypto"),
    ("Your weekly team meeting notes are attached.", "generic"),
])
def test_classify_picks_the_matching_type(text, expected):
    assert playbooks.classify(text) == expected


def test_scanner_and_sms_set_a_scam_type():
    sms = scan_sms("Hi mum, it's my new number. I lost my phone, can you "
                   "send money?", offline=True)
    assert sms.scam_type == "family"
    assert sms.to_dict()["action_plan"]["scam_type"] == "family"


def test_ai_hint_picks_the_plan_but_never_writes_it():
    assert playbooks.resolve_type("hi mum new number", "crypto") == "crypto"
    assert playbooks.resolve_type("hi mum new number", "other") == "family"
    assert playbooks.resolve_type("hi mum new number", "made-up") == "family"
    # parse_opinion drops an unknown type instead of failing the AI result.
    opinion = ai.parse_opinion('{"risk_score": 50, "confidence": "HIGH", '
                               '"summary": "x", "actions": [], '
                               '"scam_type": "write your own steps"}')
    assert "scam_type" not in opinion
    opinion = ai.parse_opinion('{"risk_score": 50, "confidence": "HIGH", '
                               '"summary": "x", "actions": [], '
                               '"scam_type": "bank"}')
    assert opinion["scam_type"] == "bank"


def test_scam_type_survives_a_round_trip_through_the_browser():
    raw = (app_module.SAMPLES / "clean-notification.eml").read_bytes()
    data = scan(raw, offline=True).to_dict()
    # As after an AI review, which keeps what the checks alone said.
    data["scam_type"], data["rules_verdict"] = "crypto", data["verdict"]
    assert case_from_dict(data).to_dict()["action_plan"]["scam_type"] == "crypto"


# --------------------------------------------------------------------- API

def test_api_scan_returns_the_plan():
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    # Signed in, so the guest daily limit other tests spend can't get in the way.
    r = _signed_in_client().post("/api/scan", json={"raw": raw, "offline": True})
    assert r.status_code == 200, r.text
    case = r.json()
    assert case["verdict"] == "MALICIOUS"
    assert case["verdict_label"] == "Likely scam"
    assert case["verification_step"]
    plan = case["action_plan"]
    assert plan["scam_type"] in playbooks.PLAYBOOKS
    for section in ("wants", "next_steps", "dont", "if_clicked", "contacts"):
        assert plan[section]


def test_api_ai_scam_type_selects_the_plan(monkeypatch):
    c = _signed_in_client()
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "analyze_case", lambda case, **kw: {
        "risk_score": 60, "confidence": "HIGH", "summary": "stub",
        "actions": [], "scam_type": "invoice"})
    raw = (app_module.SAMPLES / "clean-notification.eml").read_text(encoding="utf-8")
    case = c.post("/api/scan", json={"raw": raw}).json()
    assert case["verdict"] == "MALICIOUS"
    assert case["scam_type"] == "invoice"
    assert case["action_plan"]["scam_type"] == "invoice"
    assert case["action_plan"]["if_clicked"] == playbooks.PLAYBOOKS["invoice"]["if_clicked"]

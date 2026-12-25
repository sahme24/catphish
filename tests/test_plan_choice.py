"""Which action plan a message gets when no AI has read it. All messages are invented."""

import time
from pathlib import Path

import pytest

import app
from threadline import playbooks
from threadline.models import WARN, Finding, case_from_dict
from threadline.scanner import scan
from threadline.sms import scan_sms

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("text, plan", [
    ("Your order of $412.90 at Fern Electronics went through. If you didn't make this purchase, call 613 555 0142.", "bank"),
    ("Lakeside Bank: your online banking is locked. Restore it at https://lakeside.example", "bank"),
    ("Votre carte de crédit a été utilisée pour un achat de 412 $. Si ce n'est pas vous, appelez le 613 555 0142", "bank"),
    ("Desjardins : votre accès est suspendu. Validez vos informations : https://acces.example", "bank"),
    ("Purolator: we missed you today. Choose another time and pay $1.80: https://puro.example", "parcel"),
    ("Votre colis est en attente, des frais de douane sont dus : https://colis.example", "parcel"),
    ("You have an unpaid toll from Dec 3. Pay $5.20 today to avoid a late fee https://toll.example", "tax"),
    ("Ohio DMV final notice: you still have an outstanding traffic ticket. Pay within 24 hours.", "tax"),
    ("There is a warrant for your arrest. Call 613 555 0142 now.", "tax"),
    ("Vous avez une amende de stationnement impayée de 35 $. Payez avant ce soir https://amende.example", "tax"),
    ("Fern Coins: your withdrawal code is 118204. If you did not request this, call 613 555 0142", "account"),
    ("Your cloud storage is full and your photos will be deleted. Upgrade: https://cloud.example", "account"),
    ("Netflix : votre abonnement sera annulé, mettez à jour votre paiement https://nx.example", "account"),
    ("Hi, I'm Tina, a recruiter. Your resume was recommended for a remote role, 60 minutes a day.", "job"),
    ("Votre CV a été retenu. Poste en télétravail, 200 $ par jour. Répondez OUI", "job"),
    ("Hey dad, my phone is broken, this is a friend's. Can you pay a bill for me?", "family"),
    ("Coucou maman, mon téléphone est cassé, voici mon nouveau numéro", "family"),
    ("Please note our bank details have changed. Pay invoice 118 for $4,500 to the new account. Questions? "
     "If you didn't expect this, call 613 555 0142", "invoice"),
    ("The token airdrop is open. Connect your wallet to claim: https://drop.example", "crypto"),
    ("Gagnez 15 % par jour avec le trading, rejoignez notre groupe WhatsApp", "crypto"),
])
def test_the_plan_is_about_the_story_told(text, plan):
    assert scan_sms(text, offline=True).to_dict()["action_plan"]["scam_type"] == plan


@pytest.mark.parametrize("text", [
    "I recorded you through your webcam. Pay $900 in bitcoin or your contacts get the video.",
    "You won the lottery! Call 613 555 0142 and pay the tax to collect your prize.",
    "Hi, it's Dana from the golf club. Is this still your number?",
    "Your appointment is on Tuesday at 10. Reply C to confirm or STOP to cancel.",
    "Your order 5518 has shipped. Total $48.20. Questions? Call 613 555 0142",
    "Mom, can you bring my new phone charger to soccer?",
    "Can you deposit the check for the school supplies today?",
    "Food bank alert: we are limited to 2 bags per family this week.",
    "Blood bank notice: your donation appointment is confirmed.",
    "Votre carte de bibliothèque est limitée à 10 livres.",
    "Hydro: the outage on your street is fixed. Call 613 555 0142 if you still have no power.",
])
def test_no_story_we_have_a_plan_for_gets_the_general_one(text):
    assert scan_sms(text, offline=True).plan_type() == playbooks.GENERIC


def test_an_email_gets_the_plan_too():
    raw = (b"From: Billing <pay@fern.example>\r\nTo: you@home.example\r\nSubject: Your renewal\r\n\r\n"
           b"Your plan was renewed and $399.99 was charged.\r\nIf you did not authorize this, call 613 555 0142.\r\n")
    assert scan(raw, offline=True).to_dict()["action_plan"]["scam_type"] == "bank"


def test_a_finding_names_the_story_when_the_words_do_not():
    found = [Finding(WARN, "Unpaid toll or ticket", "", weight=20)]
    assert playbooks.classify("Settle this today, please.", found) == "tax"
    assert playbooks.classify("Settle this today, please.") == playbooks.GENERIC


def test_every_finding_with_a_plan_exists():
    source = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "threadline").glob("*.py")
                     if p.name != "playbooks.py")
    for title, plan in playbooks._BY_FINDING.items():
        assert f'"{title}"' in source, title
        assert plan in playbooks.PLAYBOOKS


def test_the_ai_pick_is_kept():
    case = scan_sms("Your cloud storage is full and your photos will be deleted.", offline=True)
    assert case.plan_type() == "account"
    case.scam_type = case.ai_plan = "bank"
    assert case.plan_type() == "bank"
    assert case_from_dict(case.to_dict()).plan_type() == "bank"


@pytest.mark.parametrize("text", [
    "I filmed you through your webcam. Send $900 in bitcoin to my wallet or your contacts get the video.",
    "You won the lottery! Your bank transaction of $900,000 is on hold. Call 613 555 0142 and pay the tax.",
])
def test_an_ai_review_that_names_no_plan_changes_none(text):
    case = scan_sms(text, offline=True)
    before = case.plan_type()
    app._apply_ai_scam_type(case, {"scam_type": "other"})
    case.rules_verdict = case.verdict           # an AI has read it, or a visit to its link changed the result
    assert case.plan_type() == case_from_dict(case.to_dict()).plan_type() == before == playbooks.GENERIC


def test_a_plan_the_ai_names_goes_first():
    case = scan_sms("Your cloud storage is full and your photos will be deleted.", offline=True)
    app._apply_ai_scam_type(case, {"scam_type": "invoice"})
    assert case.plan_type() == case_from_dict(case.to_dict()).plan_type() == "invoice"


@pytest.mark.parametrize(("text", "plan"), [
    ("Your b\u200ban\u200bk transact\u200bion of $900 is pending. Your bank account was used. Verify now.", "bank"),
    ("DHL: your p\u0430rcel is on hold. P\u0430y the custоms fee to get your p\u0430ckage delivery.", "parcel"),
])
def test_disguised_letters_keep_the_plan(text, plan):
    assert scan_sms(text, offline=True).plan_type() == plan


def test_a_story_in_the_middle_of_a_long_email():
    around = "Thank you for being with us this year. We wrote down a few things about our work. " * 25
    raw = (f"From: Post <post@fern.example>\r\nTo: you@home.example\r\nSubject: A note\r\n\r\n{around}\r\nYour parcel is on hold at the "
           f"depot. Pay the customs fee so your package can be delivered.\r\n{around}\r\n")
    assert scan(raw.encode(), offline=True).plan_type() == "parcel"


def test_a_picture_of_a_message_gets_the_same_plan():
    text = ("9:41\n+1 613 555 0142\nText Message\nToday 9:12\nYour bank transaction of $80 for bitcoin was charged. "
            "If you did not make this, call 613 555 0143")
    case = scan_sms(text, offline=True, from_picture=True)
    case.scam_type = "crypto"       # what the words alone said first, with no AI review
    assert case.plan_type() == "bank"


def test_a_better_plan_changes_nothing_else():
    """Trusted senders are judged by resolved_scam_type(), so it must not move with the plan."""
    case = scan_sms("Purolator: we missed you today. Choose another day.", offline=True)
    assert case.plan_type() == "parcel"
    assert case.resolved_scam_type() == case.scam_type == playbooks.GENERIC


@pytest.mark.parametrize("part", ["your account ", "bank ", "warrant ", "a-", "1$ ", "check ", "phone my "])
def test_a_very_long_message_is_read_quickly(part):
    text = (part * 40_000)[:40_000]
    start = time.perf_counter()
    playbooks.classify(text)
    for _, patterns in playbooks._STORY_RX:
        for rx in patterns:
            rx.search(text)
    assert time.perf_counter() - start < 3

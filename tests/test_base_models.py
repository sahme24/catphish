"""The base models: fuzzy signatures, SpamAssassin and the Bayes word model.

Each must show up in the list of checks, and the capped ones must never flag a
message by themselves.
"""

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from threadline import base_models, bayes, outcome, signatures, spamassassin
from threadline.models import WARN, Finding
from threadline.scanner import SUSPICIOUS_AT, scan
from threadline.sms import scan_sms

ROOT = Path(__file__).resolve().parent.parent

SCAM = ("Your parcel could not be delivered because the delivery fee was not paid. "
        "Please pay the small fee today to schedule a new delivery of your parcel.")
ORDINARY = "Hi Sam, are we still on for lunch on Friday? I can book the table near the office."

WHOLE = (b"Received: from mx.example.net (mx.example.net [192.0.2.7])\r\n"
         b"\tby mail.example.org; Tue, 15 Dec 2026 10:00:00 +0000\r\n"
         b"Message-ID: <abc@example.net>\r\nDate: Tue, 15 Dec 2026 10:00:00 +0000\r\n"
         b"From: Shop <news@example.net>\r\nTo: you@example.org\r\nSubject: Your order\r\n"
         b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n"
         b"--b1\r\nContent-Type: text/plain\r\n\r\nThanks for your order, it ships today.\r\n"
         b"--b1\r\nContent-Type: application/pdf; name=\"invoice.pdf\"\r\n"
         b"Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n"
         b"Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQKU0VDUkVUIElOVk9JQ0U=\r\n--b1--\r\n")
SHORT = "From: Shop <news@example.net>\nSubject: Your order\n\nThanks for your order, it ships today."

REPORT = """7.4/5.0
Spam detection software, running on the system "x", has
identified this incoming email as possible spam.

Content preview:  9.9 FAKE_RULE this line is the message's own words
   1.0 ALSO_FAKE more of the message

Content analysis details:   (7.4 points, 5.0 required)

 pts rule name              description
---- ---------------------- --------------------------------------------------
 2.5 FREEMAIL_FORGED_REPLYTO Freemail in Reply-To, but not From
 4.9 UNDISC_MONEY           Undisclosed recipients + money/fraud signs
-0.0 NO_RELAYS              Informational: message was not relayed via SMTP

"""


def names(case):
    return {c["name"]: c for c in outcome.check_list(case)}


def not_run(row):
    """Listed, but neither done, nor a hit, nor failed."""
    return row["status"] not in (outcome.DONE, outcome.HIT, outcome.FAILED)


# ------------------------------------------------------------------ signatures

@pytest.fixture
def known(monkeypatch, tmp_path):
    """A small fingerprint file with one known scam and one ordinary message."""
    data = signatures.build([SCAM], [ORDINARY], version="test")
    path = tmp_path / "known.json"
    path.write_text(json.dumps(data))
    monkeypatch.setattr(signatures, "DATA", path)
    signatures._known.cache_clear()
    yield
    signatures._known.cache_clear()


def test_a_close_copy_of_a_known_scam_is_a_warning(known):
    copy = SCAM.replace("today", "now") + " https://pay-fee.example/x"
    case = scan_sms(copy, "", offline=True)
    hit = [f for f in case.findings if f.category == "signature"]
    assert hit and hit[0].severity == WARN and hit[0].weight == signatures.WEIGHT
    assert names(case)["Known scam messages"]["status"] == outcome.HIT


def test_ordinary_and_short_messages_are_not_copies(known):
    case = scan_sms(ORDINARY, "", offline=True)
    assert not [f for f in case.findings if f.category == "signature"]
    assert names(case)["Known scam messages"]["status"] == outcome.DONE
    short = names(scan_sms("ok see you soon", "", offline=True))["Known scam messages"]
    assert not_run(short) and "Too short" in short["detail"]


def test_closer_to_an_ordinary_message_is_not_a_copy(monkeypatch, tmp_path):
    data = signatures.build([SCAM], [SCAM], version="test")
    path = tmp_path / "known.json"
    path.write_text(json.dumps(data))
    monkeypatch.setattr(signatures, "DATA", path)
    signatures._known.cache_clear()
    try:
        assert signatures.match(SCAM)["copy"] is False
    finally:
        signatures._known.cache_clear()


def test_the_shipped_fingerprints_load_and_hold_no_text():
    data = json.loads(signatures.DATA.read_text(encoding="utf-8"))
    assert signatures.known_count() > 5_000
    assert set(data) == {"version", "scam", "ordinary"}
    for part in (data["scam"], data["ordinary"]):
        assert set(part) == {"count", "sizes", "runs"}
        assert all(c.isalnum() or c in "+/=" for c in part["sizes"] + part["runs"])
    for line in (ROOT / "tests" / "gate" / "ordinary_texts.txt").read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            found = signatures.match(line)
            assert not (found and found["copy"]), line


@pytest.mark.parametrize("text", [
    # What these companies really send. People report such texts as scams too, so a
    # collection of reported messages holds them.
    "Microsoft: Someone else might have accessed name@example.com. Recover at aka.ms/alcs",
    "Your WhatsApp code: 123-456. You can also tap on this link to verify your phone. "
    "Don't share this code with others",
    "PayPal: 123456 is your security code. Don't share your code.",
    "123456 is your Amazon OTP. Do not share it with anyone.",
    "Your Uber code is 1234. Never share this code. Reply STOP ALL to unsubscribe.",
])
def test_a_genuine_company_notice_is_not_a_copy_of_a_scam(text):
    case = scan_sms(text, "", offline=True)
    assert not [f for f in case.findings if f.category == "signature"]
    assert case.score < SUSPICIOUS_AT


def test_missing_fingerprints_are_listed_as_not_set_up(monkeypatch, tmp_path):
    monkeypatch.setattr(signatures, "DATA", tmp_path / "missing.json")
    signatures._known.cache_clear()
    try:
        row = names(scan_sms(SCAM, "", offline=True))["Known scam messages"]
        assert not_run(row) and "Not set up" in row["detail"]
    finally:
        signatures._known.cache_clear()


# ------------------------------------------------------------------ SpamAssassin

def test_the_report_table_is_read_and_the_preview_is_not():
    found = spamassassin._parse(REPORT)
    assert found["score"] == 7.4
    assert [h["rule"] for h in found["hits"]] == [
        "FREEMAIL_FORGED_REPLYTO", "UNDISC_MONEY", "NO_RELAYS"]


def test_only_a_delivered_email_counts_as_whole():
    assert spamassassin.whole_email(WHOLE)
    assert not spamassassin.whole_email(SHORT.encode())
    assert spamassassin.whole_email(b"Forwarded by me, have a look:\n\n" + WHOLE)


def test_attachments_are_emptied_for_spamassassin():
    copy = spamassassin.for_spamassassin(WHOLE)
    assert b"JVBERi0xLjQ" not in copy
    assert b"invoice.pdf" in copy and b"it ships today" in copy


def test_not_installed_means_not_set_up(monkeypatch):
    monkeypatch.setattr(spamassassin, "available", lambda: False)
    assert spamassassin.check(WHOLE) is None
    row = names(scan(WHOLE, offline=True))["Spam filter (SpamAssassin)"]
    assert not_run(row) and "Not set up" in row["detail"]
    assert "Spam filter (SpamAssassin)" not in names(scan_sms(SCAM, "", offline=True))


@pytest.fixture
def spamc(monkeypatch):
    calls = []

    def run(args, input, capture_output, timeout):
        calls.append(input)
        return subprocess.CompletedProcess(args, 0, REPORT.encode(), b"")

    monkeypatch.setattr(spamassassin, "available", lambda: True)
    monkeypatch.setattr(spamassassin.subprocess, "run", run)
    return calls


def test_spam_on_a_whole_email_counts_in_full(spamc):
    case = scan(WHOLE, offline=True)
    hit = [f for f in case.findings if f.category == "spam_filter"]
    assert hit and hit[0].weight == base_models.SPAM_WEIGHT
    assert "Undisclosed recipients" in hit[0].detail and "FAKE_RULE" not in hit[0].detail
    assert names(case)["Spam filter (SpamAssassin)"]["status"] == outcome.HIT
    assert b"JVBERi0xLjQ" not in spamc[0]


def test_just_over_its_own_line_is_shown_but_adds_nothing(monkeypatch):
    def run(args, input, capture_output, timeout):
        return subprocess.CompletedProcess(args, 0, REPORT.replace("7.4/5.0", "5.6/5.0").encode(), b"")

    monkeypatch.setattr(spamassassin, "available", lambda: True)
    monkeypatch.setattr(spamassassin.subprocess, "run", run)
    case = scan(WHOLE, offline=True)
    assert [f.weight for f in case.findings if f.category == "spam_filter"] == [0]
    row = names(case)["Spam filter (SpamAssassin)"]
    assert row["status"] == outcome.DONE and "just over" in row["detail"]


def test_part_of_an_email_never_goes_to_spamassassin(spamc):
    case = scan(SHORT, offline=True)
    assert not spamc and not [f for f in case.findings if f.category == "spam_filter"]
    row = names(case)["Spam filter (SpamAssassin)"]
    assert not_run(row) and "whole email" in row["detail"]


def test_no_answer_is_skipped_not_failed(monkeypatch):
    def run(*args, **kwargs):
        raise subprocess.TimeoutExpired("spamc", 5)

    monkeypatch.setattr(spamassassin, "available", lambda: True)
    monkeypatch.setattr(spamassassin.subprocess, "run", run)
    row = names(scan(WHOLE, offline=True))["Spam filter (SpamAssassin)"]
    assert not_run(row) and "didn't answer" in row["detail"]


# ------------------------------------------------------------------ Bayes

def _model(path: Path, words: list[str], weight: float, bias: float = -1.0) -> Path:
    key = bytes(range(32))
    table = {hashlib.blake2b(w.encode(), key=key, digest_size=12).hexdigest(): weight
             for w in words}
    path.write_text(json.dumps({"version": 1, "key": key.hex(), "templates": [],
                                "examples": [], "weights": {"bayes": [bias, table],
                                                            "logistic": [9.0, table]}}))
    return path


@pytest.fixture
def scammy(monkeypatch, tmp_path):
    words = ["parcel", "delivered", "fee", "pay", "delivery", "lunch", "friday", "table"]
    monkeypatch.setenv(bayes.SETTING, str(_model(tmp_path / "bayes.json", words, 3.0)))


def test_bayes_never_flags_a_message_alone(scammy):
    case = scan_sms(ORDINARY, "", offline=True)
    model = [f for f in case.findings if f.category == "model"]
    assert model and model[0].weight == 0 and case.score < SUSPICIOUS_AT
    assert names(case)["Word model (Bayes)"]["status"] == outcome.DONE


def test_bayes_adds_its_capped_weight_to_a_warning(scammy):
    prior = [Finding(WARN, "Suspicious link", "x", weight=SUSPICIOUS_AT, category="url")]
    found = base_models.findings("sms", SCAM, prior)
    model = [f for f in found if f.category == "model"]
    assert model and model[0].weight == base_models.CAPPED_TOTAL == bayes.WEIGHT


def test_bayes_needs_the_rules_to_reach_the_warning_line(scammy):
    prior = [Finding(WARN, "Plain http link", "x", weight=SUSPICIOUS_AT - 5, category="url")]
    found = base_models.findings("sms", SCAM, prior)
    assert [f.weight for f in found if f.category == "model"] == [0]


def test_only_the_bayes_part_of_the_file_is_used(monkeypatch, tmp_path):
    path = _model(tmp_path / "bayes.json", ["parcel"], -9.0)
    monkeypatch.setenv(bayes.SETTING, str(path))
    assert bayes.score(bayes.load(), "", SCAM) < 0.01     # logistic's +9 bias is ignored


def test_bayes_rows_say_what_happened(monkeypatch, tmp_path):
    monkeypatch.delenv(bayes.SETTING, raising=False)
    assert names(scan_sms(SCAM, "", offline=True))["Word model (Bayes)"]["detail"] == \
        "Not set up on this server."
    broken = tmp_path / "broken.json"
    broken.write_text("{not json")
    monkeypatch.setenv(bayes.SETTING, str(broken))
    row = names(scan_sms(SCAM, "", offline=True))["Word model (Bayes)"]
    assert not_run(row) and "couldn't be read" in row["detail"]


def test_new_activity_survives_a_round_trip():
    items = [outcome.activity(k, 1, 1) for k in (
        outcome.SIGNATURES, outcome.SPAMASSASSIN, outcome.SPAMASSASSIN_PART, outcome.BAYES)]
    assert outcome.clean_activity(items) == items


def test_no_base_model_ever_marks_a_check_failed(monkeypatch):
    def run(*args, **kwargs):
        raise OSError("gone")

    monkeypatch.setattr(spamassassin, "available", lambda: True)
    monkeypatch.setattr(spamassassin.subprocess, "run", run)
    statuses = {c["name"]: c["status"] for c in outcome.check_list(scan(WHOLE, offline=True))}
    for name in ("Known scam messages", "Spam filter (SpamAssassin)", "Word model (Bayes)"):
        assert statuses[name] != outcome.FAILED

"""Trusted and blocked senders. Trust never hides a serious warning, counts
only for an email proven to come from that exact address, and neither list
reaches anybody else's results. Every name and address here is invented."""

import asyncio
import json
import random
import socket
import sqlite3
import threading
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

import app as app_module
from threadline import ai, db, open_link, outcome, sandbox, scanner, senders
from threadline.models import Finding
from threadline.parser import parse_email

from quick_db import no_disk_wait

SHOP = "news@maple-books.example"
# Only minor signs, and enough of them for "Be careful".
SALE = ("This is your final notice. Act now, immediately, before it expires within 24 hours!!!!! "
        "HURRY WINTER SALE ENDS TODAY EVERYTHING MUST GO\nSee http://maple-books.example/sale")
QUIET = "Hello, the reading list for January is ready."
SPAM = "Hi, the garden club meets on Tuesday at the usual place."


def gmail(body=SALE, sender=f"Maple Books <{SHOP}>", signed="maple-books.example", dmarc="pass",
          above="", below="", subject="Last chance", results=None):
    """An email's source as Gmail shows it. `below` is what the sender could
    write: everything from under Gmail's own lines."""
    results = results if results is not None else (
        "Authentication-Results: mx.google.com;\n"
        f"       dkim=pass header.i=@{signed} header.s=s1 header.b=abc;\n"
        f"       spf=pass (google.com: domain of bounce@{signed} designates 203.0.113.5 as "
        f"permitted sender) smtp.mailfrom=bounce@{signed};\n"
        f"       dmarc={dmarc} (p=REJECT sp=REJECT dis=NONE) header.from={signed}\n")
    return (f"{above}Delivered-To: sam@example.com\n"
            "Received: by 2002:a05:6402:1234:b0:5c1 with SMTP id x1csp1; Mon, 21 Dec 2026 08:00:00 -0800\n"
            f"Received: from mail.{signed} (mail.{signed}. [203.0.113.5]) by mx.google.com with ESMTPS "
            "id a1 for <sam@example.com>; Mon, 21 Dec 2026 08:00:00 -0800\n"
            f"{results}{below}From: {sender}\nTo: sam@example.com\nSubject: {subject}\n"
            "Date: Mon, 21 Dec 2026 08:00:00 -0800\nMIME-Version: 1.0\n"
            f"Content-Type: text/plain; charset=utf-8\n\n{body}\n")


GOOD = ("Authentication-Results: mx.google.com; dkim=pass header.i=@maple-books.example; "
        "spf=pass smtp.mailfrom=bounce@maple-books.example; "
        "dmarc=pass (p=REJECT) header.from=maple-books.example\n")


def checked(raw, taken=True):
    return senders.check(parse_email(raw), taken)


# ---- the address -----------------------------------------------------------

@pytest.mark.parametrize("raw,clean", [
    ("News@Maple-Books.example", SHOP),
    ('"Maple Books" <NEWS@maple-books.EXAMPLE>', SHOP),
    ("Your Bank <help@bank.example> ", "help@bank.example"),
    ("info@bücher.example", "info@xn--bcher-kva.example"),
    ("info@xn--bcher-kva.example", "info@xn--bcher-kva.example"),
    # A Cyrillic letter that looks like an "a" is another address, and shows it.
    ("news@m\u0430ple-books.example", "news@xn--mple-books-pbk.example"),
])
def test_an_address_is_kept_in_one_form(raw, clean):
    if "\u0430" in raw:
        assert senders.clean(raw).startswith("news@xn--") and senders.clean(raw) != SHOP
    else:
        assert senders.clean(raw) == clean


@pytest.mark.parametrize("raw", [
    "", "   ", None, 5, ["a@b.example"], "maple-books.example", "@maple-books.example", "*@maple-books.example",
    "a@b.example, c@d.example", "news@maple\u200b-books.example", "news\u202e@maple-books.example",
    "news@localhost", "a@b.example\nBcc: c@d.example", "a@" + "b" * 600 + ".example", "news@[203.0.113.5]"])
def test_anything_but_one_full_address_is_refused(raw):
    assert senders.clean(raw) == ""


def test_text_senders():
    for written in ("+1 (555) 010-0199", "555-010-0199", "15550100199", "0015550100199"):
        assert senders.clean(written, "sms") == "+15550100199"
    assert senders.clean("72 72 72", "sms") == "727272"
    assert senders.clean("  My  BANK ", "sms") == senders.clean("mybank".replace("myb", "my b"), "sms")
    assert senders.clean("Someone@Example.com", "sms") == "someone@example.com"
    assert senders.clean("!!!", "sms") == "" and senders.clean("x" * 65, "sms") == ""


def test_only_an_email_in_plain_letters_can_be_trusted():
    assert senders.can_trust(SHOP) and senders.can_trust("info@xn--bcher-kva.example")
    assert not senders.can_trust("+15550100199") and not senders.can_trust("mybank")
    assert not senders.can_trust("n\u0435ws@maple-books.example") and not senders.can_trust("")


# ---- is it really from them ------------------------------------------------

def test_the_receiving_services_own_results_prove_it():
    assert checked(gmail()) == senders.PROVEN
    outlook = ("Received: from A.namprd10.prod.outlook.com (2603::1) by B.namprd10.prod.outlook.com with HTTPS;\n"
               "Received: from C.eurprd05.prod.outlook.com (2603::2) by A.namprd10.prod.outlook.com with SMTP;\n"
               "Authentication-Results: spf=pass (sender IP is 203.0.113.5) "
               "smtp.mailfrom=maple-books.example; dkim=pass (signature was verified) "
               "header.d=maple-books.example;dmarc=pass action=none "
               "header.from=maple-books.example;compauth=pass reason=100\n"
               f"From: Maple Books <{SHOP}>\nTo: sam@example.com\nSubject: Hi\n\nHello\n")
    assert checked(outlook) == senders.PROVEN
    assert checked(outlook.replace(";compauth=pass reason=100", "")) == ""


EXTENSION = "chrome-extension://odannfdijmddamkgnfgodpklipcpimoo"


def crlf(raw):
    return raw.replace("\r\n", "\n").replace("\n", "\r\n")


def test_a_pasted_email_can_fail_the_check_and_never_pass_it():
    assert checked(gmail(), taken=False) == ""
    assert checked(gmail(dmarc="fail"), taken=False) == senders.FAILED
    assert senders.fetched(EXTENSION, crlf(gmail()))
    assert senders.fetched("moz-extension://1b2c", crlf(gmail()))
    for origin, raw in ((EXTENSION, gmail()), ("https://catphishai.com", crlf(gmail())), ("", crlf(gmail())),
                        (None, crlf(gmail())), ("https://a.example/chrome-extension://x", crlf(gmail())),
                        # Bare line ends in the headers, mail's own further down.
                        (EXTENSION, gmail() + "\r\nmore\r\n"), (EXTENSION, "")):
        assert not senders.fetched(origin, raw)


@pytest.mark.parametrize("raw", [
    f"From: {SHOP}\nSubject: Hi\n\n{SALE}",                       # no results at all
    SALE,                                                       # only the words
    f"{GOOD}From: {SHOP}\nSubject: Hi\n\n{SALE}",                # results, but no mail service
    # A small mail host that writes no results, with the sender's own below it.
    "Received: from bad.example by mx.smallhost.example with ESMTP id 1; Mon, 21 Dec 2026 08:00:00 +0000\n"
    f"Received: from a.example by mx.google.com with ESMTPS id 2; Mon, 21 Dec 2026 07:00:00 +0000\n{GOOD}"
    f"From: {SHOP}\nSubject: Hi\n\n{SALE}",
    gmail(results="", below=f"Received: from a by relay.bad.example with SMTP; x\n{GOOD}"),
    gmail(results=GOOD.replace("mx.google.com", "mx.bad.example")),
    gmail(results=GOOD.replace("dmarc=pass (p=REJECT) header.from=maple-books.example",
                               'x="dmarc=pass header.from=maple-books.example"')),
    gmail(results=GOOD.replace("dmarc=pass (p=REJECT) header.from=maple-books.example",
                               "smtp.helo=(dmarc=pass header.from=maple-books.example)")),
    gmail(results=GOOD.replace("dmarc=pass (p=REJECT)", "dmarc=none")),
    # Where errors go is the sender's choice, and the mailbox writes that address down.
    gmail(results="Authentication-Results: mx.google.com; dkim=pass header.i=@evil.example; spf=pass (google.com: domain of "
                  '"x); dmarc=pass header.from=maple-books.example; (y"@evil.example designates 203.0.113.5 as permitted '
                  "sender) smtp.mailfrom=bounce@evil.example\n"),
    gmail(above="Look at this one I got, is it real?\n\n"),
    gmail(above="X-Gmail-Fetch-Info: a@pop.example 1 pop.example 995 a\n"),
])
def test_what_a_sender_could_have_written_proves_nothing(raw):
    assert checked(raw) != senders.PROVEN


def test_results_for_another_address_are_a_failure():
    # Signed properly, by somebody else.
    assert checked(gmail(signed="mailer.example")) == senders.FAILED
    assert checked(gmail(signed="maple-books.example.evil.example")) == senders.FAILED
    assert checked(gmail(dmarc="fail")) == senders.FAILED
    # The sender's own "pass" under Gmail's "fail".
    assert checked(gmail(dmarc="fail", below=GOOD)) == senders.FAILED
    # Two From lines, in either order.
    assert checked(gmail(below="From: x@evil.example\n")) == senders.FAILED
    assert checked(gmail(sender=f"x@evil.example\nFrom: {SHOP}")) == senders.FAILED
    # Two addresses in one From line.
    assert checked(gmail(sender=f"{SHOP}, x@evil.example")) != senders.PROVEN


def test_an_address_in_the_display_name_is_not_the_sender():
    raw = gmail(sender=f'"{SHOP}" <x@evil.example>', signed="evil.example")
    email = parse_email(raw)
    assert senders.clean(email.from_addr) == "x@evil.example"


# ---- what counts as minor --------------------------------------------------

AI_FINE = outcome.Run(ai=outcome.AI_DONE)


def case_of(raw, **changes):
    return replace(scanner.scan(raw, offline=True), **changes)


def shown_for(case, run, mark, check):
    view = senders.View(SHOP, mark, check)
    return senders.apply(view, outcome.present(case, run), case, run)


def test_minor_signs_alone_are_quieted_for_a_proven_sender():
    case = case_of(gmail())
    assert outcome.present(case, AI_FINE)["outcome"]["key"] == "cant_confirm"
    shown = shown_for(case, AI_FINE, "trusted", senders.PROVEN)
    assert shown["outcome"]["key"] == "nothing_found" and shown["score"] < 20
    assert "Small signs alone didn't count" in shown["sender_list"]["note"]
    # The scan's own findings are all still there.
    assert {"Urgency and pressure language", "Shouting case"} <= {f.title for f in case.findings}
    for check in ("", senders.FAILED):
        assert shown_for(case, AI_FINE, "trusted", check)["outcome"]["key"] == "cant_confirm"


SERIOUS = [
    Finding("bad", "Anything bad", "x", 3, "content"),
    Finding("warn", "A new check nobody listed", "x", 1, "content"),
    Finding("info", "A weighted note", "x", 1, "content"),
    Finding("info", "New bank details", "x", 0, "content"),
    Finding("info", "A new note nobody listed", "x", 0, "content"),
    Finding("warn", "Urgency and pressure language", "x", 5, "auth"),   # not about wording
    Finding("bad", "Urgency and pressure language", "x", 5, "content"),
    Finding("warn", "Suspicious link: maple-books.example", "x: hidden address.", 5, "url"),
]


@pytest.mark.parametrize("sign", SERIOUS, ids=lambda f: f"{f.severity} {f.title}")
def test_one_serious_sign_keeps_the_warning(sign):
    case = case_of(gmail())
    case.findings.append(sign)
    shown = shown_for(case, AI_FINE, "trusted", senders.PROVEN)
    assert shown["outcome"]["key"] == "cant_confirm"
    assert "still show every serious warning" in shown["sender_list"]["note"]


@pytest.mark.parametrize("extra", [
    "Please note our bank details have changed. Send the invoice payment to the new account.",
    "Sign in here: https://maple-b00ks-login.example/verify-password",
    "Press Windows key + R, then paste this and press Enter: powershell -w hidden -enc SQBFAFgA",
    "Buy four gift cards, scratch them and send me the codes. Keep this between us.",
    "Can you pay the attached invoice today by wire transfer?",
    "What's your password for the shared drive?",
    "Your parcel is held. Pay the customs fee at https://parcel-pay.example/fee",
    "The meeting notes are nice. " * 80 + "Then send me the money for the tickets.",
])
def test_serious_words_and_links_keep_the_warning(extra):
    case = case_of(gmail(body=f"{SALE}\n{extra}"))
    own = outcome.present(case, AI_FINE)["outcome"]["key"]
    assert own != "nothing_found"
    check = checked(gmail(body=f"{SALE}\n{extra}"))
    assert check in (senders.PROVEN, senders.ASKS)
    shown = shown_for(case, AI_FINE, "trusted", check)
    assert shown["outcome"]["key"] == own
    assert "passed their mail service's sign-in checks" in shown["sender_list"]["note"] or own == "likely_scam"


def _page(**changes):
    return {**sandbox._blank_result(), "url": "http://maple-books.example/sale", "status": 200,
            "final_url": "http://maple-books.example/sale", "text_length": 50, **changes}


@pytest.mark.parametrize("run", [
    replace(AI_FINE, ai_flagged=True),
    replace(AI_FINE, ai=outcome.AI_FAILED),
    replace(AI_FINE, sandbox=[_page(has_password_field=True)]),
    replace(AI_FINE, sandbox=[_page(threat_level="suspicious")]),
    replace(AI_FINE, sandbox=[_page(run_command="maybe")]),
    replace(AI_FINE, sandbox=[_page(bot_blocked=True)]),
], ids=["AI says scam", "AI failed", "asks for a password", "odd page", "command", "page hid"])
def test_the_ai_and_opened_links_keep_the_warning(run):
    assert shown_for(case_of(gmail()), run, "trusted", senders.PROVEN)["outcome"]["key"] == "cant_confirm"
    # and the same run without that sign is quieted
    fine = replace(AI_FINE, sandbox=[_page(threat_level="none")])
    assert shown_for(case_of(gmail()), fine, "trusted", senders.PROVEN)["outcome"]["key"] == "nothing_found"


@pytest.mark.parametrize("what,count,answered", [
    (outcome.SPAMASSASSIN, 1, 0), (outcome.SPAMASSASSIN_PART, 0, 0), (outcome.BAYES, 0, 0),
    (outcome.VIRUSTOTAL, 2, 1), (outcome.URLHAUS, 1, 0), (outcome.ABUSEIPDB, 1, 0), (outcome.RDAP, 2, 0),
    (outcome.REDIRECTS, 3, 2), (outcome.IMAGES, 1, 0)])
def test_a_check_that_gave_no_answer_keeps_the_warning(what, count, answered):
    case = case_of(gmail())
    answers = [item for item in case.activity if item["what"] != what]
    done = [*answers, outcome.activity(what, max(count, 1), max(count, 1))] \
        if what != outcome.SPAMASSASSIN_PART else answers
    case.activity = [*answers, outcome.activity(what, count, answered)]
    assert careful(shown_for(case, AI_FINE, "trusted", senders.PROVEN))
    case.activity = done
    assert not careful(shown_for(case, AI_FINE, "trusted", senders.PROVEN))


def test_too_few_words_to_compare_is_an_answer():
    case = case_of(gmail())
    case.activity = [outcome.activity(what, 1, 0) for what in (outcome.SIGNATURES, outcome.BAYES)]
    assert not careful(shown_for(case, AI_FINE, "trusted", senders.PROVEN))


def test_an_attachment_keeps_the_warning():
    for kind in ("application/pdf", "text/html", "", "image/png"):
        case = case_of(gmail(), attachments=[{"filename": "a", "content_type": kind, "size": 9}])
        assert careful(shown_for(case, AI_FINE, "trusted", senders.PROVEN)), kind


def test_trust_never_lowers_likely_scam_or_a_rules_scam():
    for verdict, rules in (("MALICIOUS", ""), ("SUSPICIOUS", "MALICIOUS")):
        case = case_of(gmail(), verdict=verdict, rules_verdict=rules,
                       score=80 if verdict == "MALICIOUS" else 30)
        own = outcome.present(case, AI_FINE)["outcome"]["key"]
        assert shown_for(case, AI_FINE, "trusted", senders.PROVEN)["outcome"]["key"] == own


def test_every_combination_only_ever_lowers_minor_signs():
    rank = {"nothing_found": 0, "cant_confirm": 1, "likely_scam": 2}
    for mark in ("", "trusted", "blocked"):
        for check in ("", senders.PROVEN, senders.ASKS, senders.FAILED):
            for key in rank:
                for minor in (True, False):
                    got = senders.result_for(mark, check, key, minor)
                    if rank[got] < rank[key]:
                        assert (mark, check, key, minor) == ("trusted", "proven", "cant_confirm", True)
                    if mark == "blocked" or mark == "trusted" and check == senders.FAILED:
                        assert rank[got] == max(1, rank[key])


def test_minor_list_is_short_and_has_a_reason_for_each():
    assert set(senders.MINOR) == {"Urgency and pressure language", "Excessive punctuation",
                                  "Shouting case"}
    assert all(len(reason) > 20 for reason in senders.MINOR.values())


# ---- the site --------------------------------------------------------------

@pytest.fixture
def site(monkeypatch, tmp_path, request):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "senders.db"))
    no_disk_wait(monkeypatch, request)
    db.init_db()
    monkeypatch.setattr(scanner, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module, "_sender_changes", {})
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "testserver")
    monkeypatch.setattr(app_module.app.state.work_budget, "per_caller", 100)
    answer(monkeypatch, 5)
    return monkeypatch


def answer(monkeypatch, score, seen=None):
    def analyze(case, **kw):
        if seen is not None:
            seen.append(case)
        return {"risk_score": score, "confidence": "HIGH", "summary": "Reviewed.", "actions": []}
    monkeypatch.setattr(app_module.ai, "analyze_case", analyze)


def person(name="sam"):
    client = TestClient(app_module.app, base_url="https://testserver")
    user = db.upsert_google_user(f"{name}@example.org", "Test", name)
    client.cookies.set(app_module._COOKIE, db.create_session(user["id"]))
    client.uid = user["id"]
    return client


def mark(client, to, sender=SHOP, kind="email", **kw):
    return client.post("/api/senders", json={"sender": sender, "kind": kind, "list": to}, **kw)


def scan(client, raw=None, **body):
    r = client.post("/api/scan", json={"raw": raw or gmail(), **body})
    assert r.status_code == 200, r.text
    return r.json()


def fetch(client, raw=None):
    """The same email, taken from the mailbox by the extension."""
    r = client.post("/api/scan", json={"raw": crlf(raw or gmail())}, headers={"Origin": EXTENSION})
    assert r.status_code == 200, r.text
    return r.json()


def last(client):
    return client.get("/api/history").json()["scans"][0]


def same_as_history(client, result):
    row = last(client)
    assert (row["outcome"], row["score"], row["verdict_label"]) == \
        (result["outcome"]["key"], result["score"], result["verdict_label"])
    return row


def careful(result):
    return result["outcome"]["key"] == "cant_confirm"


def test_nobody_on_a_list_changes_nothing(site):
    result = scan(person())
    assert careful(result)
    assert result["sender_list"] == {"sender": SHOP, "list": "", "note": "", "can_trust": True}
    assert "Your senders" not in [c["name"] for c in result["checks"]]
    guest = scan(TestClient(app_module.app))
    assert "sender_list" not in guest


def test_a_trusted_and_proven_sender(site):
    sam = person()
    assert mark(sam, "trusted").json() == {"sender": SHOP, "list": "trusted", "was": ""}
    result = fetch(sam)
    assert result["outcome"]["key"] == "nothing_found"
    assert result["checks"][0]["name"] == "Your senders"
    assert result["verdict_label"] in result["report_markdown"]
    same_as_history(sam, result)
    # What the scan found stays as it was, on the page and in the counts.
    assert result["rules_verdict"] == "SUSPICIOUS"
    with db._connect() as conn:
        assert conn.execute("SELECT outcome FROM scans").fetchone()[0] == "cant_confirm"


def test_a_trusted_sender_we_cannot_prove(site):
    sam = person()
    mark(sam, "trusted")
    # Every header is there, and it was pasted.
    pasted = scan(sam)
    assert careful(pasted) and "can't prove this came from them" in pasted["sender_list"]["note"]
    same_as_history(sam, pasted)
    result = scan(sam, f"From: {SHOP}\nSubject: Last chance\n\n{SALE}")
    assert careful(result)
    assert "can't prove this came from them" in result["sender_list"]["note"]
    quiet = scan(sam, f"From: {SHOP}\nSubject: Reading\n\n{QUIET}")
    assert quiet["outcome"]["key"] == "nothing_found"
    same_as_history(sam, quiet)


def test_a_spoofed_trusted_sender_gets_a_strong_warning(site):
    sam, other = person(), person("other")
    mark(sam, "trusted")
    raw = gmail(QUIET, dmarc="fail", subject="Reading list").replace("p=REJECT", "p=NONE")
    assert scan(other, raw)["outcome"]["key"] == "nothing_found"
    result = scan(sam, raw)
    assert careful(result)
    assert result["outcome"]["advice"].startswith(
        "This says it's from someone you trust, but it isn't proven to be them.")
    assert result["checks"][0]["status"] == outcome.HIT
    same_as_history(sam, result)


def test_a_blocked_sender(site):
    sam = person()
    mark(sam, "blocked")
    for raw in (gmail(QUIET, subject="Reading list"), f"From: {SHOP}\nSubject: Hi\n\n{QUIET}"):
        result = scan(sam, raw)
        assert careful(result)
        assert result["outcome"]["advice"].startswith("This says it's from a sender you blocked.")
        same_as_history(sam, result)
    # The scan's own reasons still show.
    assert "Urgency and pressure language" in str(scan(sam)["checks"])


def test_a_higher_result_stays_higher(site):
    sam = person()
    answer(site, 96)
    raw = gmail(SALE + "\nBuy gift cards and send me the codes.")
    own = scan(person("other"), raw)
    for to in ("blocked", "trusted"):
        mark(sam, to)
        result = scan(sam, raw)
        assert result["outcome"]["key"] == own["outcome"]["key"] == "likely_scam"
        assert result["score"] == own["score"]
        assert result["sender_list"]["can_trust"] is False
        same_as_history(sam, result)


def test_blocking_a_text_sender(site):
    sam = person()
    text = {"kind": "sms", "sender": "(555) 010-0199"}
    assert scan(sam, SPAM, **text)["sender_list"]["can_trust"] is False
    assert mark(sam, "trusted", "+1 555 010 0199", "sms").status_code == 400
    assert mark(sam, "blocked", "+1 555 010 0199", "sms").json()["sender"] == "+15550100199"
    result = scan(sam, SPAM, **text)
    assert careful(result)
    same_as_history(sam, result)
    assert scan(sam, SPAM, kind="sms", sender="555 010 0100")["outcome"]["key"] == "nothing_found"


def test_exact_addresses_only(site):
    sam = person()
    mark(sam, "blocked", "hello@maple-books.example")
    mark(sam, "trusted", "other@maple-books.example")
    assert scan(sam)["sender_list"]["list"] == ""
    assert mark(sam, "blocked", "maple-books.example").status_code == 400
    assert mark(sam, "blocked", "@maple-books.example").status_code == 400


def test_one_account_never_changes_anything_for_another(site):
    sam, other = person(), person("other")
    before = scan(other)
    mark(sam, "trusted")
    seen = []
    answer(site, 5, seen)
    empty = db.public_stats()
    plain = fetch(person("third"))
    one = db.public_stats()
    mine = fetch(sam)
    two = db.public_stats()
    assert mine["outcome"]["key"] == "nothing_found"
    after = fetch(other)
    assert after["outcome"] == before["outcome"] == plain["outcome"]
    assert other.get("/api/senders").json()["senders"] == []
    # The same case is read by the AI with and without a list.
    briefs = [ai.case_brief(case) for case in seen]
    assert len(briefs) == 3 and briefs[0] == briefs[1] == briefs[2]
    assert "trust" not in json.dumps(briefs[1]).lower()
    # Someone else's "remove" doesn't touch this list.
    assert mark(other, "").json()["was"] == ""
    assert db.sender_mark(sam.uid, SHOP) == "trusted"
    # The site's counts grow the same with a list as without one.
    for name in ("scans", "threats", "indicators"):
        assert two[name] - one[name] == one[name] - empty[name], name


def test_the_reported_by_others_check_ignores_lists(site):
    sam = person()
    scan(sam)
    before = db.prior_sightings(SHOP, "maple-books.example")
    for to in ("blocked", "trusted"):
        mark(sam, to)
        assert db.prior_sightings(SHOP, "maple-books.example") == before
        scan(sam)       # takes the place of the scan before it
        after = db.prior_sightings(SHOP, "maple-books.example")
        assert (after["sender_bad"], after["domain_bad"]) == (before["sender_bad"], before["domain_bad"])


# ---- every way to scan -----------------------------------------------------

def _stream(client, raw):
    r = client.post("/api/scan", json={"raw": raw}, headers={"accept": "application/x-ndjson"})
    events = [json.loads(line) for line in r.text.splitlines() if line.strip()] \
        if "ndjson" in r.headers["content-type"] else [{"type": "complete", "case": r.json()}]
    return _case(events)


def _live(client, raw):
    with client.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": raw, "kind": "email"})
        events = []
        while not events or events[-1]["type"] not in ("scan_complete", "error"):
            events.append(ws.receive_json())
    return _case(events)


def _case(events):
    end = events[-1]
    return end.get("case") or end.get("data") or end


@pytest.mark.parametrize("raw,to,key", [
    (gmail(), "trusted", "cant_confirm"),       # pasted, so never proven
    (gmail(QUIET, dmarc="fail"), "trusted", "cant_confirm"),
    (gmail(QUIET), "blocked", "cant_confirm"),
    (gmail(SALE + "\nOur bank details have changed. Pay the invoice to the new account."),
     "trusted", "cant_confirm"),
])
def test_every_way_to_scan_agrees(site, raw, to, key):
    results = []
    for n, way in enumerate((scan, _stream, _live)):
        client = person(f"way{n}")
        mark(client, to)
        result = way(client, raw)
        assert result["outcome"]["key"] == key, way.__name__
        same_as_history(client, result)
        results.append((result["outcome"], result["score"], result["checks"], result["sender_list"]))
    assert results[0] == results[1] == results[2]


def _from_the_extension(sam, raw, **headers):
    token = db.create_session(sam.uid, "extension")
    extension = TestClient(app_module.app, base_url="https://testserver")
    r = extension.post("/api/scan", json={"raw": raw}, headers={
        "Authorization": f"Bearer {token}", "Origin": EXTENSION, **headers})
    assert r.status_code == 200, r.text
    return _case([json.loads(line) for line in r.text.splitlines() if line.strip()]) if headers else r.json()


def test_the_extensions_session_uses_the_same_list(site):
    sam = person()
    mark(sam, "blocked")
    result = _from_the_extension(sam, crlf(gmail(QUIET)))
    assert careful(result) and result["checks"][0]["detail"] == "This says it's from a sender you blocked."
    same_as_history(sam, result)


def test_only_what_the_extension_took_from_the_mailbox_is_quieted(site):
    sam = person()
    mark(sam, "trusted")
    for headers in ({}, {"accept": "application/x-ndjson"}):
        for raw, key in ((crlf(gmail()), "nothing_found"), (gmail(), "cant_confirm")):
            result = _from_the_extension(sam, raw, **headers)
            assert result["outcome"]["key"] == key


@pytest.mark.parametrize("later,to,key", [
    # The page sends the scan back for this, so it can't be quieted here.
    (5, "trusted", "cant_confirm"), (30, "trusted", "cant_confirm"),
    (5, "blocked", "cant_confirm"), (96, "trusted", "likely_scam"), (96, "blocked", "likely_scam")])
def test_a_later_ai_review_follows_the_list(site, later, to, key):
    sam = person()
    mark(sam, to)
    site.setattr(app_module.ai, "analyze_case", lambda case, **kw: None)
    raw = gmail() if to == "trusted" else gmail(QUIET)
    if later == 96:
        raw = gmail(SALE + "\nBuy gift cards and send me the codes.")
    result = fetch(sam, raw)
    assert result["outcome"]["key"] != "nothing_found"      # no review, or blocked
    answer(site, later)
    # The page can't say who the sender is, or that it was proven.
    sent = {**result, "sender_list": {"sender": "x@example.com", "list": "trusted"},
            "headers": {**result["headers"], "from_addr": "x@example.com"}}
    without = {k: v for k, v in sent.items() if k != "case_ticket"}
    assert sam.post("/api/explain", json={"case": without}).status_code == 403
    for case in (result["case_ticket"], sent, app_module._case_ticket(sam.uid, sent)):
        r = sam.post("/api/explain", json={"case": case})
        assert r.status_code == 200, r.text
        reviewed = r.json()
        assert reviewed["outcome"]["key"] == key
        same_as_history(sam, reviewed)


@pytest.mark.parametrize("score,first", [(96, "likely_scam"), (30, "cant_confirm")])
@pytest.mark.parametrize("to", ["", "trusted", "blocked"])
@pytest.mark.parametrize("raw", [gmail(), gmail(QUIET)])
def test_what_a_check_a_moment_ago_found_stands(site, raw, to, score, first):
    sam = person()
    mark(sam, to)
    answer(site, score)
    assert fetch(sam, raw)["outcome"]["key"] == first
    answer(site, 5)
    for again in (fetch(sam, raw), scan(sam, raw)):
        assert again["outcome"]["key"] == first
        same_as_history(sam, again)
    if to == "trusted":
        assert "every serious warning" in fetch(sam, raw)["sender_list"]["note"]


def test_a_minor_sign_a_moment_ago_is_no_reason_to_keep_a_warning(site):
    alex = person("alex")
    assert careful(fetch(alex))
    mark(alex, "trusted")
    assert fetch(alex)["outcome"]["key"] == "nothing_found"


def test_the_reason_is_shown_when_an_earlier_check_found_more(site):
    sam = person()
    answer(site, 96)
    assert "Earlier check" not in str(fetch(sam, gmail(QUIET))["checks"])
    answer(site, 5)
    again = fetch(sam, gmail(QUIET))
    assert again["checks"][0]["name"] == "Earlier check" and again["checks"][0]["status"] == "hit"
    assert again["action_plan"] and "LIKELY SCAM" in again["report_markdown"].upper()


def look(site, client, result, score=5, steps=(), opens=(), signed=True, fails=None, meanwhile=None):
    """A deeper investigation of a result: (what the person gets, the last event).
    `meanwhile` is what happens elsewhere before the AI has its answer."""
    async def investigate(case, open_page, on_step=None, api_key=None):
        for url in opens:
            await open_page(url)
        if meanwhile:
            await asyncio.to_thread(meanwhile)
        if fails:
            raise fails
        return {"opinion": {"risk_score": score, "confidence": "HIGH", "summary": "Read.",
                            "actions": []}, "steps": list(steps)}
    site.setattr(app_module.agent, "investigate", investigate)
    site.setattr(app_module.agent, "is_configured", lambda: True)
    site.setattr(app_module, "_DEEP_DAILY_LIMIT", 999)
    site.setattr(app_module, "_SERVER_DEEP_LIMIT", 999)
    sent = []

    async def send(kind, **kw):
        sent.append((kind, kw))
        return True
    case = json.loads(json.dumps(result)) if signed else \
        app_module._signed_case(result["case_ticket"], client.uid)
    asyncio.run(app_module._investigate(case, {
        "id": client.uid, "email": "sam@example.org", "name": "Test"}, None, signed, send))
    return sent[-1][1].get("data"), sent[-1]


def test_an_investigation_follows_the_list(site):
    sam = person()
    mark(sam, "trusted")
    result = fetch(sam)
    fine, broken = {"tool": "read_email", "text": "Read it."}, {"tool": "read_email", "text": "Couldn't.", "failed": True}
    # The extension's case carries our own signature. The website's doesn't.
    for score, signed, steps, key in ((5, True, [fine], "nothing_found"), (5, True, [fine, broken], "cant_confirm"),
                                      (30, True, [fine], "cant_confirm"), (5, False, [fine], "cant_confirm")):
        done, _ = look(site, sam, result, score, steps, signed=signed)
        assert done["outcome"]["key"] == key
        same_as_history(sam, done)


PERSONAL = "https://maple-books.example/confirm?token=abc123"


@pytest.fixture
def links(site):
    page = {}

    class Session:
        async def __aenter__(self):
            return object()

        async def __aexit__(self, *exc):
            return False

    async def visit(url, consented=False, **kw):
        if not consented and "token" in url:
            return sandbox.skipped_result(url, "maple-books.example")
        return {**_page(), "url": url, "final_url": url, **page}

    site.setattr(app_module.sandbox, "is_available", lambda: True)
    site.setattr(app_module.sandbox, "browser_session", Session)
    site.setattr(app_module.sandbox, "detonate_bounded", visit)
    site.setattr(app_module, "_OPEN_CLAIMS", open_link.Claims())
    return page


def _open(client, result):
    r = client.post("/api/open-link", json={"ticket": result["open_links"]["ticket"], "link": 0})
    assert r.status_code == 200, r.text
    return r.json()["case"]


RANK = {"nothing_found": 0, "cant_confirm": 1, "likely_scam": 2}


@pytest.mark.parametrize("body", [QUIET, SALE.replace("http:", "https:") + "\nHURRY HURRY ACT NOW!!!!!"])
@pytest.mark.parametrize("before,after", [
    ("", "trusted"), ("trusted", "trusted"), ("trusted", ""), ("blocked", "blocked"),
    ("blocked", "trusted"), ("blocked", ""), ("", "blocked"), ("trusted", "blocked")])
@pytest.mark.parametrize("dmarc", ["pass", "fail"])
def test_a_link_opened_later_only_adds(links, body, before, after, dmarc):
    sam = person()
    mark(sam, before)
    result = fetch(sam, gmail(f"{body}\nYour order: {PERSONAL}", dmarc=dmarc))
    mark(sam, after)
    links.update(has_password_field=False)
    opened = _open(sam, result)
    assert RANK[opened["outcome"]["key"]] >= RANK[result["outcome"]["key"]] or \
        (before, after) == ("trusted", "")
    if "blocked" in (before, after):
        assert careful(opened)
    assert opened["sender_list"]["list"] == after
    same_as_history(sam, opened)


def test_a_bad_page_opened_later_beats_trust(links):
    sam = person()
    mark(sam, "trusted")
    result = scan(sam, gmail(f"{QUIET}\nYour order: {PERSONAL}"))
    assert result["outcome"]["key"] == "nothing_found"
    links.update(threat_level="malicious", run_command="likely", threat_signals=["x"])
    opened = _open(sam, result)
    assert opened["outcome"]["key"] == "likely_scam"
    same_as_history(sam, opened)


TRAP = {"threat_level": "malicious", "threat_signals": ["asks for a password"], "landed_on": "trap.example"}
LINK = "https://maple-books.example/list"


@pytest.mark.parametrize("to", ["", "trusted"])
@pytest.mark.parametrize("raw", [gmail(QUIET), gmail()])
def test_a_dangerous_page_counts_whatever_the_ai_makes_of_it(site, links, raw, to):
    sam = person()
    mark(sam, to)
    result = fetch(sam, raw)
    links.update(TRAP)
    done, _ = look(site, sam, result, opens=[LINK, LINK])
    assert careful(done) or done["outcome"]["key"] == "likely_scam"
    assert [f["title"] for f in done["findings"]].count("Landing page is a credential trap: trap.example") == 1
    same_as_history(sam, done)
    # Looking again at the same page doesn't add up.
    again, _ = look(site, sam, {**result, **done}, opens=[LINK])
    assert again["score"] == done["score"]


@pytest.mark.parametrize("fails", [ValueError("no answer"), asyncio.TimeoutError(), RuntimeError("?")])
def test_a_dangerous_page_counts_when_the_investigation_breaks_off(site, links, fails):
    sam = person()
    mark(sam, "trusted")
    result = fetch(sam)
    _, (kind, said) = look(site, sam, result, opens=[LINK], fails=fails)
    assert kind == "error" and "still stands" in said["message"] and last(sam)["outcome"] == "nothing_found"
    links.update(TRAP)
    done, (kind, _) = look(site, sam, result, opens=[LINK], fails=fails, signed=False)
    assert kind == "investigation_complete" and done["outcome"]["key"] != "nothing_found"
    assert "stopped before the AI could answer" in done["summary"]
    assert {c["name"]: c["status"] for c in done["checks"]}["AI review"] == "failed"
    same_as_history(sam, done)
    # What the page had before can't undo it, and what it has now can go on.
    r = sam.post("/api/explain", json={"case": result["case_ticket"]})
    assert r.status_code == 409 and last(sam)["outcome"] == done["outcome"]["key"]
    after = sam.post("/api/explain", json={"case": done["case_ticket"]}).json()
    assert after["outcome"]["key"] != "nothing_found"
    same_as_history(sam, after)


@pytest.mark.parametrize("gone", [asyncio.CancelledError(), app_module.WebSocketDisconnect(1001)])
def test_history_knows_a_dangerous_page_even_if_the_person_has_left(site, links, gone):
    sam = person()
    result = fetch(sam, gmail(QUIET))
    links.update(TRAP)
    try:
        look(site, sam, result, opens=[LINK], fails=gone)
    except asyncio.CancelledError:
        pass
    assert last(sam)["outcome"] != "nothing_found"


def test_an_investigation_only_touches_the_scan_it_belongs_to(site, links):
    sam, alex = person(), person("alex")
    theirs, other = fetch(alex, gmail(QUIET)), fetch(sam, gmail(SPAM))
    result = fetch(sam, gmail(QUIET))
    links.update(TRAP)
    for row in (theirs["history_row"], other["history_row"], "1", None, 2 ** 70, -1, True):
        case = {"case_ticket": app_module._case_ticket(sam.uid, {**result, "history_row": row})}
        done, _ = look(site, sam, case, opens=[LINK], signed=False)
        assert done["outcome"]["key"] != "nothing_found"
        assert {r["outcome"] for c in (sam, alex) for r in c.get("/api/history").json()["scans"]} == {"nothing_found"}


def test_a_page_that_wants_something_keeps_the_warning(site, links):
    sam = person()
    mark(sam, "trusted")
    result = fetch(sam)
    assert look(site, sam, result, opens=[LINK])[0]["outcome"]["key"] == "nothing_found"
    links.update(has_password_field=True)
    assert careful(look(site, sam, result, opens=[LINK])[0])


def test_a_redirect_that_was_never_finished_is_a_failed_step(monkeypatch):
    trace = {"hops": [], "redirects": 0, "final_url": LINK, "cross_domain": False, "error": ""}
    for stopped, failed in (("landed", False), ("timeout", True), ("error", True), ("blocked", True),
                            ("unfinished", True), ("not_web", True)):
        monkeypatch.setattr(app_module.agent.redirects, "trace_url", lambda url: {**trace, "stopped": stopped})
        _, step, _ = asyncio.run(app_module.agent.run_tool(
            "trace_redirects", {"url": LINK}, ["maple-books.example"], None))
        assert step["failed"] is failed, stopped


@pytest.mark.parametrize("to", ["", "trusted"])
@pytest.mark.parametrize("body", [QUIET, SALE])
def test_a_page_with_an_older_scan_learns_what_a_newer_one_found(site, links, body, to):
    raw = gmail(f"{body}\nYour order: {PERSONAL}")
    for step in range(3):
        sam = person(f"sam{step}")
        mark(sam, to)
        old = fetch(sam, raw)
        answer(site, 96)
        assert fetch(sam, raw)["outcome"]["key"] == "likely_scam"
        answer(site, 5)
        assert [r["outcome"]["key"] for r in (
            [sam.post("/api/explain", json={"case": old["case_ticket"]}).json()] if step == 0 else
            [look(site, sam, old)[0]] if step == 1 else [_open(sam, old)])] == ["likely_scam"]
        assert last(sam)["outcome"] == "likely_scam"


@pytest.mark.parametrize("when", ["before", "after"])
@pytest.mark.parametrize("raw", [gmail(), gmail(QUIET)])
def test_two_checks_at_once_agree(site, raw, when):
    """Another check of the same message is saved while this one is finishing."""
    sam = person()
    mark(sam, "trusted")
    save, busy = db.record_scan, []
    # An account waits for its own last check. The database has to agree without that too.
    site.setattr(app_module.app.state.work_budget, "_admit", lambda who, size: None)
    site.setattr(app_module.app.state.work_budget, "_take", lambda who: None)

    def other():
        if not busy:
            busy.append(1)
            answer(site, 96)
            assert fetch(sam, raw)["outcome"]["key"] == "likely_scam"

    def record(*args, **kw):
        if when == "before":
            other()
        row = save(*args, **kw)
        if when == "after":
            other()
        return row
    site.setattr(db, "record_scan", record)
    result = fetch(sam, raw)
    assert busy and result["outcome"]["key"] == "likely_scam"
    same_as_history(sam, result)


def test_the_same_message_pasted_and_fetched_is_one_case(site):
    sam = person()
    answer(site, 96)
    first = scan(sam, gmail())
    answer(site, 5)
    mark(sam, "trusted")
    again = fetch(sam, gmail() + "\n")
    assert again["case_id"] == first["case_id"] and again["outcome"]["key"] == "likely_scam"


@pytest.mark.parametrize("bad", ["\ud800", "A" * 41, "", "a b", "x\n", "../bad id!"])
def test_a_case_number_nobody_gave_out_is_refused(site, bad):
    sam = person()
    result = fetch(sam)
    before = db.user_scans(sam.uid)
    del result["case_ticket"]
    r = sam.post("/api/explain", content=json.dumps({"case": {**result, "case_id": bad}}),
                 headers={"Content-Type": "application/json"})
    assert r.status_code == 403 and db.user_scans(sam.uid) == before


@pytest.mark.parametrize("seed", range(4))
def test_the_page_never_says_less_than_history(site, links, seed):
    """Any order of checks, later steps and list changes, for one message."""
    rng, sam = random.Random(seed), person()
    raw = gmail(f"{rng.choice([QUIET, SALE])}\nYour order: {PERSONAL}")
    shown = []
    for _ in range(30):
        mark(sam, rng.choice(["", "trusted", "trusted", "blocked"]))
        answer(site, rng.choice([5, 5, 5, 30, 96] if len(shown) > 8 else [5]))
        links.clear()
        links.update(rng.choice([{}, {}, {}, TRAP]) if len(shown) > 8 else {})
        old = rng.choice(shown) if shown else None
        what = rng.choice(["fetch", "scan", "retry", "look", "open"]) if old else "fetch"
        if what in ("fetch", "scan"):
            result = {"fetch": fetch, "scan": scan}[what](sam, raw)
            shown.append(result)
        elif what == "look":
            result = look(site, sam, old, rng.choice([5, 30]), opens=rng.choice([[], [LINK]]))[0]
        else:
            r = sam.post("/api/explain", json={"case": old["case_ticket"]}) if what == "retry" else \
                sam.post("/api/open-link", json={"ticket": old["open_links"]["ticket"], "link": 0})
            result = r.json().get("case", r.json()) if r.status_code == 200 else None
        if result:
            assert RANK[result["outcome"]["key"]] >= RANK[last(sam)["outcome"]], what


def test_quick_rescans_keep_page_and_history_together(site):
    """The same message again, with the list changing in between. History keeps
    the more serious scan, and says what the lists make of it now."""
    rng = random.Random(3)
    sam = person()
    raws = [gmail(), gmail(QUIET), gmail(dmarc="fail")]
    for _ in range(25):
        raw, to = rng.choice(raws), rng.choice(["", "trusted", "blocked"])
        mark(sam, to)
        result, row = rng.choice((scan, fetch))(sam, raw), last(sam)
        assert row["outcome"] == result["outcome"]["key"]
        assert (row["score"] >= 45, row["score"] >= 20) == \
            (row["outcome"] == "likely_scam", row["outcome"] != "nothing_found")
    clean = person("clean")
    mark(clean, "trusted")
    for _ in range(3):
        same_as_history(clean, fetch(clean))
    assert last(clean)["outcome"] == "nothing_found"


def test_a_second_review_never_takes_back_what_a_first_one_found(site):
    """Two tabs with one scan that no AI had read yet, and a deeper look."""
    site.setattr(app_module.ai, "analyze_case", lambda case, **kw: None)
    for step in ("retry", "look", "again"):
        sam = person(step)
        site.setattr(app_module.ai, "analyze_case", lambda case, **kw: None)
        unread = fetch(sam, gmail(QUIET))
        answer(site, 60)
        first = sam.post("/api/explain", json={"case": unread["case_ticket"]}).json()
        assert first["outcome"]["key"] == "likely_scam"
        answer(site, 5)
        if step == "look":
            later = look(site, sam, unread)[0]
        else:
            # "again" is a page that has had its review and asks once more.
            sent = {**unread, **first, "ai_opinion": {"summary": first["summary"]}} if step == "again" else unread
            later = sam.post("/api/explain", json={"case": sent["case_ticket"]}).json()
        assert later["outcome"]["key"] == "likely_scam" and later["checks"][0]["name"] == "Earlier check"
        same_as_history(sam, later)


@pytest.mark.parametrize("step", ["retry", "look"])
def test_a_page_with_an_older_score_never_takes_back_a_newer_one(site, step):
    """Two tabs, both at "Be careful". A closer look in one finds more, though
    not enough for another result, and the other tab still has the old score."""
    sam = person()
    site.setattr(app_module.ai, "analyze_case", lambda case, **kw: None)
    result = fetch(sam)
    assert careful(result) and result["score"] < 40
    db.raise_scan_result(sam.uid, result["history_row"], "SUSPICIOUS", "MEDIUM", 43, "cant_confirm", 0)
    answer(site, 5)
    later = look(site, sam, result)[0] if step == "look" else sam.post("/api/explain", json={"case": result["case_ticket"]}).json()
    assert careful(later) and later["score"] == 43
    same_as_history(sam, later)


@pytest.mark.parametrize("before, newer", [(39, 43), (43, 55)])
def test_an_opened_link_never_covers_up_what_a_newer_look_found(site, links, before, newer):
    """The older tab opens a link that counts against the message. That raises
    the saved result itself, and must not pass for having seen the newer one."""
    sam = person()
    answer(site, before)
    old = fetch(sam, gmail(f"{QUIET}\n{LINK}"))
    assert old["score"] == before
    links.update(threat_level="suspicious", landed_on="maple-books.example")
    assert look(site, sam, old, score=newer)[0]["score"] == newer
    done, _ = look(site, sam, old, score=5, opens=[LINK, LINK])
    assert done["score"] >= newer and last(sam)["score"] >= newer
    assert done["outcome"]["key"] == ("likely_scam" if newer > 44 else "cant_confirm")
    same_as_history(sam, done)


def test_a_look_that_opened_a_link_can_still_lower_what_only_the_ai_said(site, links):
    sam = person()
    answer(site, 43)
    result = fetch(sam, gmail(f"{QUIET}\n{LINK}"))
    links.update(threat_level="suspicious", landed_on="maple-books.example")
    done, _ = look(site, sam, result, score=5, opens=[LINK])
    assert careful(done) and done["score"] < 43
    same_as_history(sam, done)


def test_a_closer_look_keeps_what_another_one_found_meanwhile(site):
    sam = person()
    result = fetch(sam, gmail(QUIET))
    done, _ = look(site, sam, result, meanwhile=lambda: db.raise_scan_result(
        sam.uid, result["history_row"], "MALICIOUS", "HIGH", 65, "likely_scam", 1))
    assert done["outcome"]["key"] == "likely_scam"
    same_as_history(sam, done)


def test_a_sender_blocked_in_the_meantime_stays_blocked(site):
    """This review read the list before the block that another one saved."""
    sam = person()
    result = fetch(sam, gmail(QUIET))
    row, case_id = result["history_row"], result["case_id"]
    for list_mark in ("blocked", ""):
        view = senders.View(SHOP, list_mark, key="nothing_found", score=5)
        db.update_scan_result(sam.uid, row, case_id, "LIKELY CLEAN", "HIGH", 5, "nothing_found", view=view,
                              seen=("nothing_found", 19))
        assert careful({"outcome": {"key": last(sam)["outcome"]}}), list_mark
    db.raise_scan_result(sam.uid, row, "LIKELY CLEAN", "HIGH", 5, "nothing_found", 1, view, case_id)
    assert last(sam)["outcome"] == "cant_confirm"


@pytest.mark.parametrize("score,first,then", [
    (60, "likely_scam", "cant_confirm"), (30, "cant_confirm", "nothing_found")])
def test_a_deeper_look_can_still_lower_what_only_the_ai_said(site, score, first, then):
    sam = person()
    answer(site, score)
    result = fetch(sam, gmail(QUIET))
    assert result["outcome"]["key"] == first
    done, _ = look(site, sam, result)
    assert done["outcome"]["key"] == then
    same_as_history(sam, done)


@pytest.mark.parametrize("body,before,after", [
    (QUIET, "blocked", ""), (QUIET, "blocked", "trusted"), (QUIET, "", "blocked"), (SALE, "", "trusted")])
def test_a_list_changed_after_the_scan_only_adds(site, body, before, after):
    sam = person()
    for step in ("retry", "look"):
        mark(sam, before)
        site.setattr(app_module.ai, "analyze_case", lambda case, **kw: None)
        result = fetch(sam, gmail(body + "\n" + step))
        mark(sam, after)
        answer(site, 5)
        later = look(site, sam, result)[0] if step == "look" else \
            sam.post("/api/explain", json={"case": result["case_ticket"]}).json()
        assert careful(later), step
        assert later["sender_list"]["list"] == after
        same_as_history(sam, later)


def test_history_loses_the_grey_label_with_the_page(site):
    sam = person()
    site.setattr(app_module.ai, "analyze_case", lambda case, **kw: None)
    assert fetch(sam, gmail(QUIET))["verdict_label"] == "Nothing found by our checks"
    answer(site, 5)
    again = fetch(sam, gmail(QUIET))
    assert again["verdict_label"] == "Nothing found"
    same_as_history(sam, again)


def test_a_text_and_an_email_with_the_same_words_are_two_cases(site):
    sam = person()
    answer(site, 96)
    text = scan(sam, QUIET, kind="sms")
    answer(site, 5)
    email = scan(sam, "\n" + QUIET)
    assert text["case_id"] == email["case_id"]      # no sender and one more line end
    assert [(s["kind"], s["outcome"]) for s in sam.get("/api/history").json()["scans"]] == \
        [("email", "nothing_found"), ("sms", "likely_scam")]


@pytest.fixture
def clock(site):
    start = datetime.now(timezone.utc)

    class Clock(datetime):
        minutes = 0

        @classmethod
        def now(cls, tz=None):
            return start + timedelta(minutes=cls.minutes)
    site.setattr(db, "datetime", Clock)
    return Clock


@pytest.mark.parametrize("checks", [
    # Minutes, what the AI says, and the result. Half an hour after the check
    # that found a warning it is over, however often somebody looks again.
    [(0, 60, "likely_scam"), (25, 5, "likely_scam"), (50, 5, "nothing_found")],
    [(0, 5, "nothing_found"), (25, 60, "likely_scam"), (50, 5, "likely_scam"), (56, 5, "nothing_found")]])
def test_a_warning_counts_for_half_an_hour(site, clock, checks):
    sam = person()
    for minutes, score, key in checks:
        clock.minutes = minutes
        answer(site, score)
        result = fetch(sam, gmail(QUIET))
        assert result["outcome"]["key"] == key, minutes
        same_as_history(sam, result)
    assert len(sam.get("/api/history").json()["scans"]) == 2


def test_an_old_page_reaches_the_newest_line_after_many_checks(site):
    sam = person()
    first = fetch(sam, gmail(QUIET))
    case = {**first, "outcome": {"key": "nothing_found"}}
    for _ in range(60):
        newest = db.record_scan(sam.uid, case)
    db.raise_scan_result(sam.uid, first["history_row"], "MALICIOUS", "HIGH", 65, "likely_scam", 1)
    assert last(sam)["outcome"] == "likely_scam"
    assert db.standing(sam.uid, first["history_row"], first["case_id"]) == \
        db.standing(sam.uid, newest, first["case_id"]) == ("likely_scam", 65)


def test_an_investigation_never_makes_other_people_wait_for_the_database(site, links):
    links.update(TRAP)
    sam, where = person(), []
    result = fetch(sam, gmail(f"{QUIET}\nYour order: {PERSONAL}"))
    for name in ("raise_scan_result", "update_scan_result", "standing"):
        def kept(*args, _real=getattr(db, name), **kw):
            where.append(threading.current_thread())
            return _real(*args, **kw)
        site.setattr(db, name, kept)
    assert careful(look(site, sam, result, opens=[LINK])[0])
    assert len(where) == 3 and threading.main_thread() not in where


# ---- the list --------------------------------------------------------------

def test_a_sender_is_on_one_list_at_a_time(site):
    sam = person()
    assert mark(sam, "blocked").json()["was"] == ""
    assert mark(sam, "trusted", f"Maple <{SHOP.upper()}>").json() == \
        {"sender": SHOP, "list": "trusted", "was": "blocked"}
    listed = sam.get("/api/senders").json()
    assert [(s["sender"], s["list"]) for s in listed["senders"]] == [(SHOP, "trusted")]
    assert mark(sam, "blocked").json()["was"] == "trusted"
    assert mark(sam, "").json()["was"] == "blocked"
    assert sam.get("/api/senders").json() == {"senders": [], "limit": 200}


def test_two_hundred_of_each(site):
    sam = person()
    for to in senders.LISTS:
        for n in range(200):
            assert db.mark_sender(sam.uid, f"{to}{n}@example.com", to) == (True, "")
        full = mark(sam, to)
        assert full.status_code == 409 and "200" in full.json()["detail"]
    # Moving into a full list doesn't fit either, and leaves it where it was.
    assert mark(sam, "blocked", "trusted0@example.com").status_code == 409
    assert db.sender_mark(sam.uid, "trusted0@example.com") == "trusted"
    assert mark(sam, "trusted", "trusted0@example.com").status_code == 200    # already there
    mark(sam, "", "trusted0@example.com")
    assert mark(sam, "trusted").status_code == 200
    assert mark(person("other"), "trusted").status_code == 200


def test_changes_are_protected(site):
    sam = person()
    guest = TestClient(app_module.app, base_url="https://testserver")
    assert mark(guest, "blocked").status_code == 401
    assert guest.get("/api/senders").status_code == 401
    for headers in ({"Origin": "https://evil.example"}, {"Sec-Fetch-Site": "cross-site"}):
        assert mark(sam, "blocked", headers=headers).status_code == 403, headers
    body = json.dumps({"sender": SHOP, "list": "blocked"})
    for kind in ("text/plain", "application/x-www-form-urlencoded"):
        assert sam.post("/api/senders", content=body, headers={"Content-Type": kind}).status_code == 415
    as_json = {"Content-Type": "application/json"}
    assert sam.post("/api/senders", content=body + " " * 5000, headers=as_json).status_code == 413
    for bad in ("", "[]", "{", "null", '{"sender":"a@b.example"}', '{"sender":"a@b.example","list":"all"}',
                '{"sender":["a@b.example"],"list":"blocked"}', '{"sender":"a","list":["blocked"]}'):
        assert sam.post("/api/senders", content=bad, headers=as_json).status_code == 400, bad
    assert sam.get("/api/senders").json()["senders"] == []
    # The extension's own session is only for its own pages.
    token = db.create_session(sam.uid, "extension")
    r = TestClient(app_module.app, base_url="https://testserver").post(
        "/api/senders", json={"sender": SHOP, "list": "trusted"}, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401


def test_too_many_changes_wait(site):
    sam = person()
    codes = [mark(sam, "blocked").status_code for _ in range(61)]
    assert codes == [200] * 60 + [429]
    assert mark(person("other"), "blocked").status_code == 200


def test_deleting_the_account_deletes_the_list(site):
    sam, other = person(), person("other")
    mark(sam, "trusted")
    mark(other, "blocked")
    with db._connect() as conn:
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (sam.uid,))
        conn.execute("DELETE FROM users WHERE id = ?", (sam.uid,))
    with db._connect() as conn:
        assert [r["user_id"] for r in conn.execute("SELECT user_id FROM sender_lists")] == [other.uid]


def test_an_older_database_gets_the_new_columns(site, tmp_path):
    sam = person()
    scan(sam)
    before = last(sam)
    with sqlite3.connect(str(tmp_path / "senders.db")) as conn:
        for column in ("list_mark", "sender_check", "minor_only", "floor_minor"):
            conn.execute(f"ALTER TABLE scans DROP COLUMN {column}")
        conn.execute("DROP TABLE sender_lists")
    db.init_db()
    db.init_db()
    assert last(sam) == before
    mark(sam, "trusted")
    assert last(sam) == before      # an old scan stays as it was


# ---- the pages in a real browser -------------------------------------------

def test_the_buttons_and_the_list_in_a_browser(site):
    sync_api = pytest.importorskip("playwright.sync_api")
    uvicorn = pytest.importorskip("uvicorn")
    site.setattr(app_module, "_CANONICAL_HOST", "")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app_module.app, host="127.0.0.1", port=port,
                                           log_level="warning", lifespan="off"))
    threading.Thread(target=server.run, daemon=True).start()
    deadline = time.monotonic() + 15
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    url = f"http://127.0.0.1:{port}"
    user = db.upsert_google_user("sam@example.org", "Sam", "sam")["id"]
    try:
        with sync_api.sync_playwright() as playwright:
            try:
                browser = playwright.chromium.launch()
            except sync_api.Error:
                pytest.skip("Chromium isn't installed here")
            context = browser.new_context(viewport={"width": 375, "height": 800})
            context.add_cookies([{"name": app_module._COOKIE, "value": db.create_session(user),
                                  "url": url}])
            context.route("**/*", lambda r: r.continue_() if r.request.url.startswith(url) else r.abort())
            page, wrong = context.new_page(), []
            page.on("pageerror", lambda e: wrong.append(str(e)))
            page.goto(url + "/scan")
            page.fill("#rawInput", gmail())
            page.click("#analyze")
            page.wait_for_selector("#senderPanel:not(.hidden)")
            # With the keyboard: the answer gets the focus, and Undo is next.
            page.focus("#senderTrust")
            page.keyboard.press("Enter")
            page.wait_for_selector("#senderSaid:has-text('You trust this sender now.')")
            assert db.sender_mark(user, SHOP) == "trusted"
            page.keyboard.press("Tab")
            page.keyboard.press("Enter")
            page.wait_for_selector("#senderSaid:has-text('Undone.')")
            assert db.sender_mark(user, SHOP) == ""
            page.click("#senderBlock")
            page.wait_for_selector("#senderUndo:not(.hidden)")
            # A text sender's name is shown as words, never as part of the page.
            assert db.mark_sender(user, "<img src=x onerror=alert(1)>", "blocked")[0]
            page.goto(url + "/history#senders")
            page.wait_for_selector("#sendersList button")
            assert page.locator("#sendersList b").all_inner_texts()[0].startswith("<img")
            assert page.locator("#sendersList img").count() == 0
            page.get_by_role("button", name=f"Remove {SHOP} from your blocked senders").click()
            page.wait_for_selector(f"#sendersSaid:has-text('Removed {SHOP}')")
            assert db.sender_mark(user, SHOP) == ""
            page.click("#sendersUndo")
            page.wait_for_selector("#sendersSaid:has-text('is back on your list')")
            assert db.sender_mark(user, SHOP) == "blocked"
            assert page.evaluate("document.documentElement.scrollWidth") <= 375
            assert wrong == []
            browser.close()
    finally:
        server.should_exit = True

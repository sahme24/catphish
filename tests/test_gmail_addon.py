"""The two addresses behind the "Check this email" button in Gmail. Tokens are
signed with a key made here, so nothing touches the network."""

import asyncio
import json
import logging
import threading
import time
from pathlib import Path
from unittest.mock import Mock

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

import app as app_module
from threadline import ai, db, gmail_addon, outcome, scanner

OURS = "1234567890-ours.apps.googleusercontent.com"
CHECK, ANSWER = "/api/gmail/check", "/api/gmail/answer"
SCAM = (app_module.SAMPLES / "phish-0ffice365.eml").read_bytes()
HONEST = (app_module.SAMPLES / "clean-notification.eml").read_bytes()


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


GOOGLE, SOMEBODY = _key(), _key()


def _keys():
    """Google's published keys, as Google publishes them: no issuer beside them."""
    data = jwt.algorithms.RSAAlgorithm.to_jwk(GOOGLE.public_key(), as_dict=True)
    return gmail_addon.google_keys(fetch=Mock(return_value={
        "keys": [{**data, "kid": "k1", "use": "sig", "alg": "RS256"}]}))


def token(person="1001", key=GOOGLE, kid="k1", alg="RS256", **changes):
    now = int(time.time())
    claims = {"iss": "https://accounts.google.com", "azp": OURS, "aud": OURS, "sub": person,
              "iat": now - 10, "exp": now + 3600, **changes}
    return jwt.encode({k: v for k, v in claims.items() if v is not None}, key, algorithm=alg,
                      headers={"kid": kid})


@pytest.fixture
def gmail(monkeypatch, tmp_path):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "gmail.db"))
    monkeypatch.setenv("CATPHISH_GMAIL_CLIENT_ID", OURS)
    db.init_db()
    monkeypatch.setattr(scanner, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: False)
    monkeypatch.setattr(app_module, "_GMAIL_KEYS", _keys())
    monkeypatch.setattr(app_module, "_GMAIL_WAITING", gmail_addon.Waiting())
    with TestClient(app_module.app) as client:      # one loop, so work can go on between requests
        yield client


def check(client, raw=SCAM, signed=None, **headers):
    return client.post(CHECK, content=raw, headers={
        "Authorization": f"Bearer {signed or token()}", "Content-Type": "message/rfc822",
        "X-CatPhish-Guest-AI": "gmail-v1", **headers})


def collect(client, ticket, signed=None):
    return client.post(ANSWER, content=ticket,
                       headers={"Authorization": f"Bearer {signed or token()}"})


# ---- who may ask -----------------------------------------------------------

def test_the_button_is_off_until_it_is_turned_on(gmail, monkeypatch):
    for value in (None, "", "  "):
        if value is None:
            monkeypatch.delenv("CATPHISH_GMAIL_CLIENT_ID")
        else:
            monkeypatch.setenv("CATPHISH_GMAIL_CLIENT_ID", value)
        assert check(gmail).status_code == 404
        assert check(gmail, signed=token(aud="", azp=None)).status_code == 404
        assert collect(gmail, "x").status_code == 404


def test_while_it_is_off_nobody_can_tell_that_it_exists(gmail, monkeypatch):
    monkeypatch.delenv("CATPHISH_GMAIL_CLIENT_ID")
    monkeypatch.setattr(app_module.app.state.work_budget, "per_caller", 0)      # this network has used up its minute
    absent = gmail.post("/api/gmail/no-such-address", content=SCAM)
    for method in ("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"):
        for path in (CHECK, ANSWER, CHECK + "/", ANSWER + "/", CHECK + "//", "/api/gmail/"):
            answer = gmail.request(method, path, content=SCAM, follow_redirects=False)
            assert (answer.status_code, answer.text or absent.text) == (404, absent.text), (method, path)


@pytest.mark.parametrize("signed", [
    pytest.param(lambda: "not-a-token", id="not a token"),
    pytest.param(lambda: token(key=SOMEBODY), id="signed by somebody else"),
    pytest.param(lambda: token(kid="k2"), id="a key Google doesn't have"),
    pytest.param(lambda: token(exp=int(time.time()) - 600), id="expired"),
    pytest.param(lambda: token(exp=None), id="never expires"),
    pytest.param(lambda: token(iat=int(time.time()) + 600), id="from the future"),
    pytest.param(lambda: token(aud="someone-elses.apps.googleusercontent.com"), id="another add-on"),
    pytest.param(lambda: token(aud=[OURS, "someone-elses"]), id="shared with another add-on"),
    pytest.param(lambda: token(azp="someone-elses"), id="asked for by another add-on"),
    pytest.param(lambda: token(iss="https://accounts.google.com.evil.example"), id="another issuer"),
    pytest.param(lambda: token(person=None), id="no account"),
    pytest.param(lambda: token(person=""), id="empty account"),
    pytest.param(lambda: token(key="a-shared-secret-that-is-long-enough", alg="HS256"), id="another kind of key"),
    pytest.param(lambda: jwt.encode({"aud": OURS, "sub": "1"}, None, algorithm="none"), id="unsigned"),
])
def test_a_token_that_is_not_ours_gets_nothing(gmail, monkeypatch, signed, caplog):
    scan = Mock()
    monkeypatch.setattr(app_module, "scan", scan)
    bad = signed()
    with caplog.at_level(logging.INFO):
        assert check(gmail, signed=bad).status_code == 401
        assert collect(gmail, "x", signed=bad).status_code == 401
    assert bad not in caplog.text
    scan.assert_not_called()
    with db._connect() as conn:
        assert conn.execute("SELECT count(*) FROM anon_uses").fetchone()[0] == 0


def test_no_token_at_all(gmail):
    assert gmail.post(CHECK, content=SCAM).status_code == 401
    assert gmail.post(ANSWER, content="x").status_code == 401
    # A signed-in website visitor isn't the button either.
    assert gmail.post(CHECK, content=SCAM, cookies={"__session": "anything"}).status_code == 401


def test_only_the_two_addresses_answer_and_only_a_post(gmail):
    assert gmail.get(CHECK).status_code == 404
    assert gmail.post(CHECK + "/", content=SCAM, follow_redirects=False).status_code == 404


# ---- the answers -----------------------------------------------------------

def test_a_scam_email(gmail):
    reply = check(gmail)
    assert reply.status_code == 200
    assert reply.headers["cache-control"] == "no-store"
    assert "set-cookie" not in reply.headers
    got = reply.json()
    assert got["status"] == "done"
    answer = got["answer"]
    assert (answer["label"], answer["tone"]) == ("Likely scam", "bad")
    assert answer["advice"] == "Don't click or reply. Open the company's site yourself to check."
    assert len(answer["reasons"]) == 3 and answer["warned"]
    assert answer["reasons"][0]["title"] == "Sender authentication failed"
    assert 1 <= len(answer["next"]) <= 4
    assert {"Sender", "Wording", "Links", "AI review"} <= {c["name"] for c in answer["checks"]}


def test_an_honest_email_is_never_called_safe(gmail):
    answer = check(gmail, HONEST).json()["answer"]
    assert answer["label"] == "Nothing found by our checks"
    assert not answer["warned"]
    assert answer["reasons"][0] == {"title": "Sender",
                                    "detail": "The mail records confirm the sender's domain."}
    assert "guarantee" in answer["advice"]
    assert " safe" not in json.dumps(answer).lower()


def test_the_same_scan_as_the_website(gmail):
    site = gmail.post("/api/scan", json={"raw": SCAM.decode()}).json()
    answer = check(gmail).json()["answer"]
    assert answer["label"] == site["outcome"]["label"]
    assert [c["status"] for c in answer["checks"]] == [c["status"] for c in site["checks"]]


NAMES_ONLY = (b"Received: from mail.example\r\nFrom: Dana <dana@larkfield.example>\r\nSubject: Plans\r\nMIME-Version: 1.0\r\n"
              b'Content-Type: multipart/mixed; boundary="b"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nHere are the plans for the hall.\r\n'
              b"--b\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=plans.pdf\r\n\r\n\r\n--b--\r\n")


def test_no_check_claims_a_file_that_never_arrived(gmail, monkeypatch):
    """A very large email goes as its words and the names of its files."""
    def checks(**headers):
        return {c["name"]: c for c in check(gmail, NAMES_ONLY, **headers).json()["answer"]["checks"]}
    assert checks()["Attachments"]["status"] == "done"
    monkeypatch.setattr(app_module, "_GMAIL_WAITING", gmail_addon.Waiting())
    assert checks(**{"X-CatPhish-Part": "words"})["Attachments"] == {
        "name": "Attachments", "status": "skipped", "detail": "We only saw the names of the files, not what's in them."}


@pytest.mark.parametrize("count", ["", " and put it just over its own spam line. That alone isn't enough for us, so it added nothing."])
def test_nothing_says_it_read_the_whole_email_when_it_did_not(count):
    """The words of outcome.py, so a change there shows up here."""
    source = Path(outcome.__file__).read_text(encoding="utf-8")
    assert source.count("SpamAssassin read the whole email") == 2
    told = count or ", headers included, and didn't call it spam."
    said = gmail_addon._of_the_words({"name": "Spam filter (SpamAssassin)", "status": "done", "detail": "SpamAssassin read the whole email" + told})
    assert said["detail"].startswith("SpamAssassin read only the words of this email and ") and said["status"] == "done"


def test_a_warning_about_a_file_stays_a_warning():
    hit = {"name": "Attachments", "status": "hit", "detail": "Double-extension attachment."}
    small = {"name": "Attachments", "status": "done", "detail": "Not enough for a warning, but worth knowing: HTML attachment."}
    assert gmail_addon._of_the_words(hit) == hit and gmail_addon._of_the_words(small) == small


def test_nothing_in_an_answer_can_be_tapped_or_turn_the_text_around():
    result = {"outcome": {"key": "cant_confirm", "label": "Be careful", "tone": "warn",
                          "advice": "Look out."},
              "verification_step": "", "checks": [{"name": "Lists", "status": "done",
                                                   "detail": "Phishing.Database has nothing."}],
              "findings": [{"severity": "bad", "weight": 9, "title": "Link to pay.evil.example\u202e",
                            "detail": "See https://evil.example/a or HTTP://EVIL.EXAMPLE or boss@evil.example\n"
                                      + "x" * 900}],
              "action_plan": {"next_steps": ["Stop."], "dont": [], "if_clicked": [], "contacts": [],
                              "headings": {"dont": "a", "if_clicked": "b", "contacts": "c"}}}
    answer = gmail_addon.answer(result)
    text = json.dumps(answer, ensure_ascii=False)
    assert "evil.example" not in text.lower() and "http:" not in text.lower() and "https:" not in text
    assert "\u202e" not in text and "\\n" not in text
    assert len(answer["reasons"][0]["detail"]) <= 220
    assert "Phishing.Database" in text


def test_our_note_takes_no_room_from_what_the_ai_said():
    """When our note goes before the AI's words, the card still shows as much of them."""
    def shown(summary):
        return gmail_addon.answer({
            "outcome": {"key": "likely_scam", "label": "Likely scam", "tone": "bad", "advice": "Stop."},
            "verification_step": "", "checks": [], "findings": [], "ai_opinion": {"summary": summary},
            "action_plan": {"next_steps": ["Stop."], "dont": [], "if_clicked": [], "contacts": [],
                            "headings": {"dont": "a", "if_clicked": "b", "contacts": "c"}}})["ai"]
    long = " ".join(f"Sign {n} that the bank account has changed." for n in range(40))
    alone = shown(long)
    assert 1100 < len(alone) <= 1200 and alone.endswith("changed.")
    assert shown(f"{ai.NOTE} {long}") == f"{ai.NOTE} {alone}"
    whole = ("This looks like a routine invoice. The bank details have changed. Use the number in your agreement "
             "to check with your usual contact. Do not send money to the new account.")
    assert shown(f"{ai.NOTE} {whole}") == f"{ai.NOTE} {whole}" and shown(whole) == whole


@pytest.mark.parametrize("written, shown", [
    ("Fix-PayPal.Com", "Fix-PayPal[.]Com"), ("evil.cOm", "evil[.]cOm"), ("www.Evil.Com/a", "www[.]Evil[.]Com/a"),
    ("SECURE-PAY.Net", "SECURE-PAY[.]Net"), ("evil.\u0440\u0444", "evil[.]\u0440\u0444"), ("evil\u3002com", "evil[.]com"),
    ("evil\uff0ecom", "evil[.]com"), ("evil\uff61com", "evil[.]com"), ("\uff45\uff56\uff49\uff4c.com", "evil[.]com"),
    ("192.168.10.20/login", "192[.]168[.]10[.]20/login"), ("a@evil.Com", "a[at]evil[.]Com"),
    ("Call 1-800-555-0199 now", "Call [number] now"), ("+1 (888) 555 0123", "[number]"), ("(613)555-0142.", "[number]."),
    ('"PayPal Support,1-833-555-0199"', '"PayPal Support,[number]"'), ("Billing Tel.833-555-0199", "Billing Tel.[number]"),
    ("Refund-call.1-833-555-0199.exe", "Refund-call.[number][.]exe"), ("Call_833.555.0199.pdf", "Call_[number][.]pdf"),
    ("Support -1-800-555-0199", "Support -[number]"), ("$1-833-555-0199", "$[number]"), ("+1/833/555/0199", "[number]"),
    ("1\u00b7833\u00b7555\u00b70199", "[number]"), ("1_833_555_0199", "[number]"), ("1\u2212833\u2212555\u22120199", "[number]"),
    ("1 ... 833 ... 555 ... 0199", "[number]"), ("1\u200b833\u200b5550199", "[number]"), ("Help8335550199now", "Help[number]now"),
    ("2012-13-45 0199", "[number]"), ("\uff11\uff18\uff13\uff135550199", "[number]"),
    # Written like an address on the internet, a time or a sum, but each part is too big for one.
    ("Support 1.833.555.01.99", "Support [number]"), ("833.555.01.99.pdf", "[number][.]pdf"), ("212.255.01.99", "[number]"),
    ("1:83:35:55:01:99", "[number]"), ("1,833,555,0199", "[number]"), ("18/33/5550199", "[number]"),
    # These stay as they are.
    ("Seen 2026-12-24 at 10:30, 4 times in 12 days", "Seen 2026-12-24 at 10:30, 4 times in 12 days"),
    ("The file has 1,234,567 bytes", "The file has 1,234,567 bytes"), ("A prize of $1,250,000.00, or 2%", "A prize of $1,250,000.00, or 2%"),
    ("From 203.0.113.10, seen 2026-12-24", "From 203[.]0[.]113[.]10, seen 2026-12-24"),
    ("Phishing.Database", "Phishing.Database"), ("e.g. $3.50 at 5.30 p.m.", "e.g. $3.50 at 5.30 p.m."),
    ("Seen 2026-12-24 and 12 of 3400 lists", "Seen 2026-12-24 and 12 of 3400 lists"), ("Order 1234567", "Order [number]"),
    ("hxxp://192.168.10[.]20/verify: links to a number", "hxxp://192[.]168[.]10[.]20/verify: links to a number"),
    ("Dated 12/24/2026", "Dated 12/24/2026"), ("A loan of 1,250,000 USD", "A loan of 1,250,000 USD"),
    ("Made 2026-12-24T10:30:00Z", "Made 2026-12-24T10:30:00Z"),
])
def test_words_from_outside_cannot_become_a_link_or_a_call(written, shown):
    assert gmail_addon._line(written) == shown


@pytest.mark.parametrize("text", ["1" + ",000" * 100_000, "1.2" * 100_000, "[.]1" * 100_000, "1/2/" * 100_000, "1:2" * 100_000, "$1,000" * 60_000, "9 " * 150_000])
def test_a_very_long_number_takes_no_time(text):
    start = time.perf_counter()
    assert len(gmail_addon._line(text)) <= 600
    assert time.perf_counter() - start < 1


def test_the_numbers_we_give_ourselves_stay(gmail):
    assert gmail_addon._line("Call 1-888-495-8501.", ours=True) == "Call 1-888-495-8501."
    plan = json.dumps(check(gmail).json()["answer"]["plan"] + check(gmail).json()["answer"]["next"])
    assert "[number]" not in plan


# ---- limits and what is kept -----------------------------------------------

def test_limits_count_for_the_google_account_and_not_the_network(gmail):
    limit = app_module._ANON_DAILY_LIMIT
    for n in range(limit):
        assert check(gmail, SCAM + b"%d" % n).status_code == 200
    refused = check(gmail, SCAM + b"one more")
    assert refused.status_code == 429
    assert refused.json()["detail"]["needs_auth"] is True
    # Somebody else, from the same Google server.
    assert check(gmail, signed=token("2002")).status_code == 200
    # And a visitor on the website from that network has all of theirs.
    assert gmail.get("/api/config").json()["anon_scans_left"] == limit


def test_the_same_email_again_is_the_same_answer_and_counts_once(gmail):
    first = check(gmail).json()
    for _ in range(app_module._ANON_DAILY_LIMIT + 1):
        assert check(gmail).json() == first
    assert collect(gmail, first["ticket"]).json() == first
    with db._connect() as conn:
        assert conn.execute("SELECT count(*) FROM anon_uses").fetchone()[0] == 1


def test_nothing_about_the_email_or_the_person_is_saved(gmail, tmp_path, caplog):
    raw = SCAM.replace(b"\n\n", b"\n\nzebra-quilt-lantern ", 1)
    with caplog.at_level(logging.DEBUG):
        assert check(gmail, raw, token("918273645546372819")).status_code == 200
    saved = b"".join(p.read_bytes() for p in tmp_path.glob("gmail.db*"))
    for word in (b"zebra-quilt-lantern", b"0ffice365", b"918273645546372819"):
        assert word not in saved
        assert word.decode() not in caplog.text
    with db._connect() as conn:
        assert conn.execute("SELECT count(*) FROM scans").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM users").fetchone()[0] == 0
        rows = conn.execute("SELECT * FROM anon_uses").fetchall()
    assert len(rows) == 1 and set(rows[0].keys()) == {"id", "ip_hash", "created_at"}


def test_an_answer_belongs_to_the_account_that_asked(gmail):
    ticket = check(gmail).json()["ticket"]
    assert collect(gmail, ticket, token("2002")).status_code == 410
    assert collect(gmail, ticket).status_code == 200
    for wrong in ("", "x", ticket[:-1], ticket + "0", "x" * 5000):
        assert collect(gmail, wrong).status_code == 410


def test_answers_are_dropped_after_a_while_and_never_pile_up():
    now = [0.0]
    waiting = gmail_addon.Waiting(seconds=10, most=2, clock=lambda: now[0])
    for n in range(3):
        waiting.put(f"t{n}", "me", Mock(name=str(n)))
    assert waiting.get("t0", "me") is None and waiting.get("t2", "me")
    assert waiting.get("t2", "you") is None and waiting.get(None, "me") is None
    now[0] = 11
    assert waiting.get("t2", "me") is None
    assert waiting.ticket("a", b"x") != waiting.ticket("b", b"x")
    assert waiting.ticket("a", b"x") != gmail_addon.Waiting().ticket("a", b"x")


def test_an_answer_leaves_memory_by_itself(gmail, monkeypatch):
    waiting = gmail_addon.Waiting(seconds=0.2)
    monkeypatch.setattr(app_module, "_GMAIL_WAITING", waiting)
    monkeypatch.setattr(gmail_addon, "_LATER_S", 0.05)
    assert check(gmail).status_code == 200 and len(waiting._jobs) == 1
    until = time.monotonic() + 10
    while waiting._jobs and time.monotonic() < until:       # nobody asks for anything
        time.sleep(0.05)
    assert not waiting._jobs


def test_the_ai_and_the_links_need_the_words_on_the_card(gmail, monkeypatch):
    seen = []
    real = app_module._admit_scan
    monkeypatch.setattr(app_module, "_admit_scan",
                        lambda *a, **kw: seen.append(real(*a, **kw)) or seen[-1])
    check(gmail, SCAM + b"1")
    check(gmail, SCAM + b"2", **{"X-CatPhish-Guest-AI": "2"})
    assert [a.full for a in seen] == [True, False]
    # Saying so without a token from Google opens nothing on the website.
    gmail.post("/api/scan", json={"raw": "From: a@b.example\n\nHi"},
               headers={"X-CatPhish-Guest-AI": "gmail-v1"})
    assert seen[-1].full is False


# ---- odd emails ------------------------------------------------------------

def test_too_big_and_empty(gmail, monkeypatch):
    scan = Mock()
    monkeypatch.setattr(app_module, "scan", scan)
    assert check(gmail, b"x" * (app_module._MAX_RAW_CHARS + 1)).status_code == 413
    assert check(gmail, b"y" * (7 * 1024 * 1024)).status_code == 413
    assert check(gmail, b" \r\n ").status_code == 400
    scan.assert_not_called()


@pytest.mark.parametrize("raw", [
    b"From: a@b.example\r\nSubject: hi\r\n\r\n",                                  # no text
    b"Subject: hi\r\n\r\nhello",                                                  # no sender
    b"\xff\xfe\x00 not an email \x80",
    b"From: me@home.example\r\nTo: you@home.example\r\nSubject: s\r\n\r\nSee you at 5.",  # own, never arrived
    b"From: a@b.example\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n"
    b"Content-Type: application/pdf; name=\"bill.pdf\"\r\nContent-Disposition: attachment; "
    b"filename=\"bill.pdf\"\r\n\r\n\r\n--x--\r\n",                                # an emptied file
])
def test_odd_emails_still_get_an_answer(gmail, raw):
    reply = check(gmail, raw)
    assert reply.status_code == 200, reply.text
    assert reply.json()["answer"]["label"]


# ---- slow and failing checks -----------------------------------------------

def test_a_slow_check_gives_a_ticket_and_then_the_answer(gmail, monkeypatch):
    go = threading.Event()
    real = app_module.scan
    monkeypatch.setattr(app_module, "scan", lambda *a, **kw: go.wait(20) and real(*a, **kw))
    monkeypatch.setattr(app_module, "_GMAIL_ANSWER_WAIT_S", 0.2)
    first = check(gmail)
    assert first.status_code == 200
    assert set(first.json()) == {"status", "ticket"} and first.json()["status"] == "working"
    ticket = first.json()["ticket"]
    assert collect(gmail, ticket).json()["status"] == "working"
    go.set()
    monkeypatch.setattr(app_module, "_GMAIL_ANSWER_WAIT_S", 20)
    done = collect(gmail, ticket).json()
    assert done["status"] == "done" and done["answer"]["label"] == "Likely scam"


def test_a_check_that_fails_says_so_and_can_be_tried_again(gmail, monkeypatch, caplog):
    real = app_module.scan
    monkeypatch.setattr(app_module, "scan", Mock(side_effect=ValueError("secret words of the email")))
    assert check(gmail).status_code == 503
    assert "secret words" not in caplog.text
    monkeypatch.setattr(app_module, "scan", real)
    assert check(gmail).json()["answer"]["label"] == "Likely scam"
    with db._connect() as conn:     # the failed one was given back
        assert conn.execute("SELECT count(*) FROM anon_uses").fetchone()[0] == 1


def test_a_running_check_keeps_its_place(gmail, monkeypatch):
    """However long it runs, the server knows it is busy."""
    go = threading.Event()
    monkeypatch.setattr(app_module, "scan", lambda *a, **kw: go.wait(20) and None)
    monkeypatch.setattr(app_module, "_GMAIL_ANSWER_WAIT_S", 0.1)
    check(gmail)
    budget = app_module.app.state.work_budget
    assert len(budget._active) == 1
    go.set()
    for _ in range(100):
        if not budget._active:
            break
        time.sleep(0.05)
    assert not budget._active


def test_a_running_check_keeps_its_place_until_its_very_end(gmail, monkeypatch):
    """Also between the parts of it that run in a thread of their own."""
    go = threading.Event()

    async def slow(*_):
        while not go.is_set():
            await asyncio.sleep(0.01)

    monkeypatch.setattr(app_module, "_button_scan", slow)
    monkeypatch.setattr(app_module, "_GMAIL_ANSWER_WAIT_S", 0.1)
    assert check(gmail).json()["status"] == "working"
    budget = app_module.app.state.work_budget
    assert len(budget._active) == 1
    go.set()
    until = time.monotonic() + 10
    while budget._active and time.monotonic() < until:
        time.sleep(0.02)
    assert not budget._active


def test_a_slow_answer_from_google_holds_up_nobody_else(gmail, monkeypatch):
    """Many taps wait for Google's keys, and a visitor's scan goes on."""
    go = threading.Event()
    monkeypatch.setattr(app_module, "_gmail_person", lambda connection: go.wait(20) and "")
    taps = [threading.Thread(target=check, args=(gmail,), daemon=True) for _ in range(40)]
    for tap in taps:
        tap.start()
    time.sleep(0.5)
    began = time.monotonic()
    try:
        assert gmail.post("/api/scan", json={"raw": "From: a@b.example\n\nHi"}).status_code == 200
        assert time.monotonic() - began < 5
    finally:
        go.set()
        for tap in taps:
            tap.join(20)


def test_googles_keys_are_asked_for_twice_before_giving_up():
    good = {"keys": [{**jwt.algorithms.RSAAlgorithm.to_jwk(GOOGLE.public_key(), as_dict=True), "kid": "k1", "use": "sig"}]}
    fetch = Mock(side_effect=[OSError("slow"), good])
    assert gmail_addon.account(token(), client_id=OURS, keys=gmail_addon.google_keys(fetch=fetch)) == "1001"
    down = Mock(side_effect=OSError("down"))
    with pytest.raises(gmail_addon.SignInError):
        gmail_addon.account(token(), client_id=OURS, keys=gmail_addon.google_keys(fetch=down))
    assert (fetch.call_count, down.call_count) == (2, 2)


def test_a_ticket_that_never_arrives_is_not_waited_for(gmail, monkeypatch):
    async def never(request, limit):
        await asyncio.sleep(60)

    monkeypatch.setattr(app_module, "_GMAIL_TICKET_WAIT_S", 0.1)
    monkeypatch.setattr(app_module, "_small_body", never)
    began = time.monotonic()
    assert collect(gmail, "x").status_code == 408
    assert time.monotonic() - began < 10


def test_a_ticket_is_read_only_so_far(gmail, monkeypatch):
    """A body far longer than any ticket is refused without being kept."""
    asked = []
    real = app_module._small_body

    async def seen(request, limit):
        asked.append(limit)
        return await real(request, limit)

    monkeypatch.setattr(app_module, "_small_body", seen)
    assert collect(gmail, "x" * 3_000_000).status_code == 410
    assert asked == [200]


def test_a_busy_server_says_so_well_within_the_time_gmail_gives(gmail, monkeypatch):
    monkeypatch.setattr(app_module.admission, "_GMAIL_WAIT_SECONDS", 0.2)
    budget = app_module.app.state.work_budget
    budget._active.update({"a", "b"})
    began = time.monotonic()
    reply = check(gmail)
    assert reply.status_code == 429 and "needs_auth" not in reply.json()["detail"]
    assert time.monotonic() - began < 5
    # Every wait of ours together leaves Google's 30 seconds some room.
    monkeypatch.undo()
    assert app_module.admission._GMAIL_WAIT_SECONDS + app_module._GMAIL_ANSWER_WAIT_S <= 20


def test_a_long_reason_stops_at_the_end_of_a_sentence():
    assert gmail_addon._line("One thing. Two things. " + "x" * 300, 220) == "One thing. Two things."
    assert gmail_addon._line("y" * 300, 220) == "y" * 217 + "..."

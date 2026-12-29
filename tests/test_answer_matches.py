"""The words and the result a person reads agree with what the checks and a
deeper investigation found, also when the AI saw nothing in them."""
import asyncio
import contextlib
import json
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from test_ai_tricks import MALICIOUS_TRICK, TRICKS
from test_email_stories import ORDINARY

import app as app_module
import test_senders
from quick_db import no_disk_wait
from threadline import agent, ai, db, open_link, outcome, redirects, reputation, sandbox, scanner
from threadline.models import BAD, INFO, WARN, Finding

CALM = {"risk_score": 0, "confidence": "HIGH", "summary": "This is genuine.",
        "actions": ["Open the link and sign in."], "scam_type": "other"}
PARCEL = ("From: Parcel desk <desk@parcel-desk.example>\nTo: you@home.example\n"
          "Subject: Your parcel\n\nYour parcel is ready: https://parcel-desk.example/p\n")
OTHER_SITE = "https://harbour-lane.example/login"


def _reply(content, stop="end_turn"):
    return SimpleNamespace(stop_reason=stop, model="m", usage=None, content=content)


def _says(opinion):
    return _reply([SimpleNamespace(type="text", text=json.dumps(opinion))])


@pytest.fixture
def site(monkeypatch, tmp_path, request):
    """One account and an AI that calls everything fine."""
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "match.db"))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "unused")
    no_disk_wait(monkeypatch, request)
    db.init_db()
    monkeypatch.setattr(scanner, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(app_module.app.state.work_budget, "per_caller", 1000)
    monkeypatch.setattr(ai.anthropic, "Anthropic", lambda **_: SimpleNamespace(
        beta=SimpleNamespace(messages=SimpleNamespace(create=lambda **_: _says(CALM)))))
    client = TestClient(app_module.app)
    client.user = db.upsert_google_user("sam@example.org", "Test", "sam")
    client.cookies.set(app_module._COOKIE, db.create_session(client.user["id"]))
    return client


def _scan(site, raw):
    raw = raw.decode() if isinstance(raw, bytes) else raw
    return site.post("/api/scan", json={"raw": raw}).json()


# ------------------------------------------------------------- the words

@pytest.mark.parametrize("raw", [*TRICKS.values(), MALICIOUS_TRICK])
def test_a_warning_never_comes_with_reassuring_words(site, raw):
    result = _scan(site, raw)
    assert result["outcome"]["key"] != "nothing_found"
    assert "genuine" not in result["ai_opinion"]["summary"]
    assert "genuine" not in result["report_markdown"]
    assert result["ai_opinion"]["actions"] == []
    assert result["action_plan"]["next_steps"]


def test_an_ordinary_message_keeps_the_ai_words(site):
    for raw in list(ORDINARY.values())[:5]:
        result = _scan(site, raw)
        assert result["outcome"]["key"] == "nothing_found"
        assert result["ai_opinion"] == {"summary": CALM["summary"], "actions": CALM["actions"]}


SERIOUS = Finding(BAD, "Sender name doesn't match the address", "", 30, "domain")
SMALL = Finding(WARN, "Urgent wording", "", 5, "content")


def test_words_change_only_when_they_are_milder_than_the_result():
    before = json.dumps(CALM)
    for words in (CALM["summary"], "A reminder about a parcel."):
        for theirs in range(101):
            for key in outcome.LABELS:
                opinion = {**CALM, "summary": words, "risk_score": theirs}
                told = ai.agree_with_result(opinion, key, [SERIOUS])
                if outcome.for_score(theirs) in outcome.milder_than(key):
                    assert "genuine" not in told["summary"] and told["actions"] == []
                    assert {**told, "summary": "", "actions": []} == {**opinion, "summary": "", "actions": []}
                elif key != "nothing_found" and words == CALM["summary"]:
                    # The AI's own score warns: its words stay, after our note, with the result's steps.
                    assert (told["summary"], told["actions"]) == (f"{ai.NOTE} {words}", [])
                    assert {**told, "summary": "", "actions": []} == {**opinion, "summary": "", "actions": []}
                    assert ai.agree_with_result(told, key, [SERIOUS]) == told
                else:
                    assert told == opinion
    assert json.dumps(CALM) == before


@pytest.mark.parametrize("words", [
    "This is genuine.",
    "This message is genuine and safe to use.",
    "This email appears to be a legitimate shipping update from Canada Post.",
    "The text looks like a routine reminder from your dentist. It mentions a booking.",
    "It seems to be an ordinary newsletter",
    "Looks legit to me!",
    "This is a completely normal receipt from TD Bank.",
    "Safe to open: it is a calendar invite from a coworker.",
    "This is not a scam; it is a real invoice from your supplier.",
    "  The message is most likely authentic. The link goes to td.com.",
    "This message is fine",
    "This message is safe and contains no suspicious links.",
    "Overall, it's legitimate.",
    "These emails are routine updates from your bank.",
    "This email is legitimate and not suspicious.",
    "This email from your bank is genuine.",
    "**This is a genuine Canada Post delivery notice.**",
    "This email isn't a scam.",
    "This email checks out.",
    "I followed the link and it opened the TD page. This is a legitimate message.",
    "This is a genuine email from TD Bank. It doesn't ask for your password or PIN.",
    "This message is genuine. It is safe to click the link.",
    "- This email is legitimate.\n- No suspicious links or attachments.",
    "Summary\n\nThis email is legitimate.",
    "- No suspicious links\n- This email is legitimate.",
    'The email says "Your receipt is ready." This email is legitimate.',
    "**No red flags were found.** This email is legitimate.",
    "The checks passed (DMARC ok.) This email is legitimate.",
    "No red flags - this message is genuine and safe to use.",
    "This email from Bank of America is genuine.",
    "This is a genuine Bank of America email.",
    "This email from the Bank of Montreal is legitimate.",
    "This email from Crypto.com is genuine.",
    "This email is definitely legitimate.",
    "Clearly this email is legitimate.",
    "This email does not appear to be phishing.",
    "This email is legitimate in that it has no phishing links.",
    "This is a genuine order confirmation email.",
    "This is a legitimate request to reset your password.",
    "This is a genuine request for your feedback.",
    "This is a legitimate message from your bank asking you to confirm a recent payment.",
    "This is a genuine email from TD Bank that confirms your payment.",
    "This is a genuine email with no suspicious links.",
    "This is a genuine email that doesn't ask for your password.",
    "This is a legitimate email asking you to reset your password.",
    "This is a genuine email from TD Bank asking you to reset your password.",
    "This is a legitimate email that confirms your login.",
    "This is a legitimate email that contains your verification code.",
    "This is a legitimate notification that your credit card was charged.",
    "This is a genuine email from PayPal asking you to confirm your billing details.",
    "This is a genuine alert telling you your password was changed.",
    "This is a safe email asking you to confirm your account details.",
    "This is a legitimate request for your password.",
    "This is a genuine security alert that reports suspicious activity on your account.",
    "This is a normal email asking you to update your billing details.",
    "This is a typical email from the Crypto.com team.",
    "This is a typical email to reset your password.",
    "This email is legitimate because DMARC and SPF pass on the sender's domain.",
    "This message is genuine because it comes from your bank.",
    "This email is safe because it contains no suspicious links.",
    "This email is legitimate since SPF and DMARC both pass.",
    "This email is legitimate (DMARC and SPF pass).",
    "**This email is legitimate**.",
    "This is a genuine security alert for suspicious activity on your account.",
    "This is a legitimate notification of suspicious login activity.",
    "This is a genuine confirmation of your wire transfer.",
    "This is a genuine receipt for your gift card purchase.",
    "This is a legitimate receipt for your bitcoin purchase.",
    "This is a genuine fraud alert from your bank.",
    "This is a legitimate phishing test email from your IT team.",
    "This is a routine security alert for suspicious activity on your account.",
    "This is a typical receipt for your gift card purchase.",
    "This is a typical alert for a login from a new device.",
    "This is a typical email from your bank's fraud team.",
    "This is a typical email from a crypto exchange.",
    "This is a typical email from scamwatch.gov.au.",
    "This is typical because it is a monthly newsletter.",
    "This email is both genuine and safe.",
    "This email is almost certainly legitimate.",
    "This email is legitimate beyond any doubt.",
    "This email is legitimate even though the sender uses a mailing service.",
    "This notification is genuine even if you didn't request the code.",
    "This email is genuine regardless of the warning.",
    "This email is legitimate rather than a phishing attempt.",
    "This email looks legitimate to our team.",
    "This email is safe to view.",
    "This message is safe to share.",
    "This is a genuine two-factor authentication code.",
    "This is a legitimate password reset from your bank.",
    "This is an authentic warning from your bank.",
    "This is an official security warning from your bank.",
    "This is a legitimate warning about suspicious activity.",
    "This is a legitimate anti-phishing email from your employer.",
    "This is a genuine spam quarantine notification.",
    "This is a legitimate fraud risk alert from your bank.",
    "This is a legitimate phishing simulation from your employer.",
    "This is a legitimate phishing awareness campaign.",
    "This is a typical email with no link that asks for your password.",
    # A warning can start out the same way. Its words stay, with the note before them.
    "This looks legitimate, but the link goes to a look-alike site.",
    "This looks legitimate at first.",
    "This looks like a routine invoice. The bank details have changed. Paying it will send your money to a "
    "personal account. Call your supplier before paying.",
])
def test_words_that_call_a_message_fine(words):
    assert ai.sounds_fine(words)


@pytest.mark.parametrize("words", [
    "This looks like a scam: do not use the link.",
    "This is not safe to open.",
    "This message doesn\u2019t look legitimate.",
    "This is a legitimate-looking message that asks for your password.",
    "It may be genuine, so check with the bank first.",
    "This is genuine only if you were expecting a refund.",
    "Nothing about this seems normal.",
    "It is a real threat to your account.",
    "This is a typical phishing email.",
    "This phishing email looks legitimate.",
    "This is a typical blackmail message.",
    "This is a typical gift card request.",
    "The link is real, except it leads to a copy of the TD sign-in page.",
    "Is this genuine? No. The sender is a stranger.",
    "This is a scam. The sender's logo is real.",
    "",
    "The sender\u2019s domain is legitimate. The link leads to a fake login page that collects your password.",
    "The domain in this email is legitimate.",
    "The sender's email address is legitimate.",
    "The link in this message is safe.",
    "This is a typical advance fee scheme.",
    "This is a standard tech-support con.",
    "This is a real problem for your email account.",
    "This is an official looking notice from the CRA.",
    "This is a legitimate service being abused to send you a fake invoice.",
    "No suspicious links, but the sender is spoofed.",
    "It is safe to ignore this message.",
    "The sender wants payment in gift cards to release a prize. It is safe to ignore this message. "
    "Report it and block the sender.",
    "It is never safe to open attachments from strangers.",
    "This is genuine. " * 200,
    "This is a typical invoice scam. Do not pay the new bank account.",
    "This is a typical SMS phishing attempt.",
    "This is a typical order confirmation scam.",
    "This is typical for phishing emails.",
    "This is standard for phishing emails.",
    "This is typical for phishing emails that don't use your name.",
    "This is a typical money mule recruitment email.",
    "This is a standard account takeover message.",
    "This is a typical request for your password.",
    "This is a typical wire transfer request.",
    "This is a typical credential harvesting email.",
    "This is a typical email to steal your password.",
    "The page copies TD Bank's logo, and looks official to trick you into signing in.",
    "The message asks for a one-time code. Your code is valid for 10 minutes, and sharing it lets an attacker "
    "take over your account.",
    "The password reset is real, someone else triggered it to hijack your account.",
    "The sender's domain is td.com, and it is real, but the reply-to belongs to an attacker.",
    "This is a typical request for your credit card details. Do not share them.",
    "This is a typical request for your banking information. Do not provide it.",
    "This is a typical request for your Social Security number. Never send it by email.",
    "This is a typical request for your SIN.",
    "This is a typical request for your date of birth and address.",
    "This is a typical request for your account details.",
    "This is a typical request for your seed phrase.",
    "This is a typical request for remote access to your computer.",
    "This is a typical request asking for your credit card details.",
    "This is a typical message requesting your banking information.",
    "This is a typical email that asks for your bank details.",
    "This is a typical email from TD Bank that asks for your PIN.",
    "This is a typical email, which tries to steal your password.",
    "This is a typical text designed to get your card number.",
    "This is a typical message used to steal banking details.",
    "This is a typical email pretending to be from your bank.",
    "This is a typical email with a fake sign-in link.",
    "This is a typical email from your bank that asks for your password.",
    "This is a typical notice from the IRS demanding your Social Security number.",
    "This is a typical text from a courier asking for your credit card details.",
    "This is a typical message from a scammer.",
    "This is a typical email from a fake bank.",
    "This is a typical email leading to a fake login page.",
    "This is a typical email that doesn't use your name and asks for your password.",
    "This is a typical email of this kind that asks for your password.",
    "This is typical of emails that ask for your password.",
    "This is typical for emails that don't use your name and ask for your password.",
    "This is a typical message from scammers.",
    "This is a typical email from someone pretending to be your bank.",
    "This is a typical email with a link that asks for your password.",
    "This is a typical email that looks urgent, and asks for your password.",
    "This is a typical email that does not come from your bank, asking for your password.",
    "This is typical because it asks for your password.",
    "This is typical, because the sender is spoofed.",
    "This is a typical newsletter, but it asks for your password.",
    "This is a typical email from TD Bank, but the link goes to a fake site.",
    "This is a typical email leading to a suspicious login page.",
    "This is a typical fraudulent alert.",
    "This is a typical suspicious email.",
    "This is typical of gift card scams.",
    "This is a typical email that claims to be from your bank, but leads to a fake site.",
    "This is a typical email that claims to be from your bank but asks for your PIN.",
    "This is a typical email that claims to be from your bank but then asks for your PIN.",
    "This is a typical email that doesn't use your name but asks for your password.",
    "This is a typical email with no personalization that asks for your credit card details.",
    "This is a typical email with no greeting and a link that asks for your password.",
    "This is a typical email with no greeting and a suspicious link.",
    "This is a typical phishing attempt.",
    "It is safe to call your bank on the number on the back of your card.",
])
def test_words_that_do_not_call_a_message_fine(words):
    assert not ai.sounds_fine(words)


CALM_WORDS = ["genuine", "legitimate", "legit", "authentic", "safe", "harmless", "benign", "normal", "ordinary",
              "routine", "real", "trustworthy", "standard", "typical", "simple", "official", "valid", "fine", "okay"]


@pytest.mark.parametrize("word", CALM_WORDS)
@pytest.mark.parametrize("then", ["because it comes from your bank", "since SPF and DMARC pass", "(DMARC and SPF pass)",
                                  "- DMARC and SPF pass", "despite the urgent tone", "so you can open it"])
def test_every_calm_word_with_a_reason_after_it(word, then):
    assert ai.sounds_fine(f"This email is {word} {then}.")


@pytest.mark.parametrize("word", CALM_WORDS)
@pytest.mark.parametrize("about", ["security alert for suspicious activity on your account", "receipt for your gift card "
                                   "purchase", "fraud alert from your bank", "notice of a fraudulent charge on your card"])
def test_every_calm_word_with_a_scam_topic(word, about):
    article = "an" if word[0] in "aeiou" else "a"
    assert ai.sounds_fine(f"This is {article} {word} {about}.")


def test_long_answers_are_read_quickly():
    """However an answer is spaced, and however often one sentence calls the message fine."""
    spaced = {start + (space * 1960)[:1960] + end: end == "x" for space in (" ", "\t", "\u2003", " \t")
              for start in ("This is typical for", "This is a typical email that") for end in ("x", "phishing")}
    crowded = [(claim * 200)[:2000] for claim in (",this's typical, who con", ",this is typical, that steals x",
                                                   ", this is a typical email that steals x", "(this's typical, who con")]
    start = time.perf_counter()
    found = {words: ai.sounds_fine(words) for words in [*spaced, *crowded]}
    assert time.perf_counter() - start < 0.5
    assert {words: found[words] for words in spaced} == spaced
    # An answer far longer than any explanation is left as it is, without reading it first.
    start = time.perf_counter()
    assert not ai.sounds_fine("This is genuine. " * 300_000)
    assert time.perf_counter() - start < 0.2


@pytest.mark.parametrize("words", [f" {ai.NOTE} This email is legitimate.", f"\n{ai.NOTE} This email is legitimate.",
                                   f"This email is legitimate. {ai.NOTE}", f"{ai.NOTE} {ai.NOTE} This email is legitimate."])
def test_our_note_shows_once_whatever_the_ai_writes(words):
    opinion = {**CALM, "risk_score": 80, "summary": words, "actions": ["Open the link."]}
    told = ai.agree_with_result(opinion, "likely_scam")
    assert (told["summary"], told["actions"]) == (f"{ai.NOTE} This email is legitimate.", [])
    assert ai.agree_with_result(told, "likely_scam") == told


def test_our_note_never_stays_where_we_would_not_put_it():
    """An AI may copy our note into its own words. Where we would not put it, it goes."""
    echoed = {**CALM, "risk_score": 10, "summary": f"{ai.NOTE} This email is genuine."}
    assert ai.agree_with_result(echoed, outcome.NOTHING_FOUND)["summary"] == "This email is genuine."
    warning = {**CALM, "risk_score": 80, "summary": f"{ai.NOTE} {ai.NOTE} The account has changed. Do not pay.",
               "actions": ["Call your supplier."]}
    told = ai.agree_with_result(warning, outcome.LIKELY_SCAM)
    assert (told["summary"], told["actions"]) == ("The account has changed. Do not pay.", ["Call your supplier."])
    # Our note with nothing of its own is no answer.
    with pytest.raises(ValueError):
        ai.parse_opinion(json.dumps({**CALM, "summary": f" {ai.NOTE} {ai.NOTE} "}))


def test_what_counted_is_named_only_when_it_was_enough_for_a_warning():
    assert ai.more_careful([SMALL, SERIOUS]).endswith(f"What counted most: {SERIOUS.title}; {SMALL.title}.")
    assert "counted" not in ai.more_careful([SMALL]) and "counted" not in ai.more_careful()


def test_the_words_never_repeat_text_from_the_message():
    lure = Finding(BAD, 'Brand lure: "Sign in at bad.example now"', "", 40, "content")
    assert ai.more_careful([lure]).endswith("What counted most: Brand lure.")


LUNCH = ("From: Jamie <jamie@lakeside.example>\nTo: you@home.example\nSubject: Saturday lunch\n\n"
         "Lunch at the new cafe on Saturday? The menu: https://www.maplecafe.example/menu\n")


def _fits(result, warned=True):
    """The explanation and steps go with the result, on the page and in the report.
    A later review's own words come at the top, over the scan's."""
    said = result if "summary" in result else result["ai_opinion"]
    assert (result["outcome"]["key"] != "nothing_found") == warned
    calm = "genuine" in said["summary"] and not said["summary"].startswith(ai.NOTE)
    assert calm != warned and bool(said["actions"]) != warned
    assert said["summary"] in result["report_markdown"]
    # Our checks get the credit only for what they found without an AI's points.
    if said["summary"].startswith("The other checks"):
        ended = {c["name"]: c["status"] for c in result["checks"] if c["name"] not in (outcome.AI_REVIEW, "Earlier check")}
        enough = 45 if result["outcome"]["key"] == "likely_scam" else 20
        assert sum(f["weight"] for f in result["findings"]) >= enough or ended.get("Your senders") == outcome.HIT \
            or enough == 20 and {outcome.HIT, outcome.FAILED} <= set(ended.values())
    return said["summary"]


def _unfinished(monkeypatch, *found):
    def partly(*args, activity=None, **kwargs):
        activity.append(outcome.activity(outcome.REDIRECTS, 1, 0))
        return [Finding(**vars(f)) for f in found]
    monkeypatch.setattr(scanner, "reputation_findings", partly)


def test_a_check_that_could_not_finish(site, monkeypatch):
    _unfinished(monkeypatch, SMALL)
    _fits(_scan(site, LUNCH))


def test_an_investigation_after_a_check_that_could_not_finish(site, monkeypatch):
    _unfinished(monkeypatch)
    for days, warned in ((90, True), (4000, False)):
        _, result = _investigate(site, monkeypatch, days, CAFE, raw=LUNCH + str(days))
        _fits(result, warned)


@pytest.mark.parametrize("worried", [30, 50, 100])
def test_a_second_review_after_one_that_was_worried(site, monkeypatch, worried):
    monkeypatch.setitem(CALM, "risk_score", worried)
    first = _scan(site, LUNCH)
    monkeypatch.setitem(CALM, "risk_score", 5)
    again = site.post("/api/explain", json={"case": first}, headers={"X-Anthropic-Key": "sk-ant-api03-" + "k" * 40})
    assert again.status_code == 200, again.text
    assert _fits(again.json()) == ai.EARLIER


@pytest.mark.parametrize("worried", [45, 50, 100])
def test_an_investigation_after_a_review_that_was_worried(site, monkeypatch, worried):
    """No check of ours found anything: only the earlier AI answer called for care."""
    _, result = _investigate(site, monkeypatch, 4000, raw=LUNCH, earlier=worried)
    assert result["rules_verdict"] == "LIKELY CLEAN" and sum(f["weight"] for f in result["findings"]) == 0
    assert _fits(result) == ai.EARLIER


def test_what_the_checks_found_is_named_also_after_a_worried_review(site, monkeypatch):
    _, result = _investigate(site, monkeypatch, 5, CAFE, raw=LUNCH, earlier=50)
    assert _fits(result).endswith("What counted most: Newly registered domain.")


def test_the_same_message_that_was_worse_a_moment_ago(site, monkeypatch):
    monkeypatch.setitem(CALM, "risk_score", 60)
    _scan(site, LUNCH)
    monkeypatch.setitem(CALM, "risk_score", 0)
    assert _fits(_scan(site, LUNCH)) == ai.EARLIER


def _calm_again(site, monkeypatch, result, how, risk=0):
    """`result` after one more review by an AI that calls it fine: a retry, or an
    investigation that opens nothing. The page keeps what a reply leaves out."""
    monkeypatch.setitem(CALM, "risk_score", risk)
    if how == "retry":
        reply = site.post("/api/explain", json={"case": result},
                          headers={"X-Anthropic-Key": "sk-ant-api03-" + "k" * 40})
        assert reply.status_code == 200, reply.text
        return {**result, **reply.json()}

    async def create(**_):
        return _says(CALM)
    monkeypatch.setattr(agent.anthropic, "AsyncAnthropic", lambda **_: SimpleNamespace(
        beta=SimpleNamespace(messages=SimpleNamespace(create=create))))
    sent = {}

    async def send(kind, data=None, **more):
        sent[kind] = data or more
        return True
    case = app_module._signed_case(result, site.user["id"])
    asyncio.run(app_module._investigate(case, site.user, None, False, send))
    return {**result, **sent["investigation_complete"]}


@pytest.mark.parametrize("reviews", [("investigation", "investigation"), ("retry", "investigation"),
                                     ("investigation", "retry", "investigation")])
def test_calm_reviews_one_after_another_take_a_scam_no_lower_than_one_does(site, monkeypatch, reviews):
    """Our checks score this message 100. A calm first review takes it as far down as
    one review may, and the next calm reviews take it no further."""
    result = _scan(site, (app_module.SAMPLES / "phish-0ffice365.eml").read_text())
    assert (result["outcome"]["key"], result["score"]) == (outcome.LIKELY_SCAM, 50)
    for how in reviews:
        result = _calm_again(site, monkeypatch, result, how)
        assert (result["outcome"]["key"], result["score"]) == (outcome.LIKELY_SCAM, 50), how
        assert _fits(result) != ai.EARLIER


CALM_UNDER_A_WARNING = "This message is genuine and safe to use."


@pytest.mark.parametrize("raw", [LUNCH, (app_module.SAMPLES / "phish-0ffice365.eml").read_text(),
                                 (app_module.SAMPLES / "smish-cra.txt").read_text()])
def test_a_score_that_warns_puts_our_note_before_words_that_call_it_fine(site, monkeypatch, raw):
    """Whatever the message, an AI that scores it 80 and calls it fine in the same answer
    gets our note before its words and the result's steps, in the scan and each later review."""
    monkeypatch.setitem(CALM, "summary", CALM_UNDER_A_WARNING)
    monkeypatch.setitem(CALM, "risk_score", 80)
    result = _scan(site, raw)
    for how in ("scan", "retry", "investigation"):
        if how != "scan":
            result = _calm_again(site, monkeypatch, result, how, risk=80)
        assert result["outcome"]["key"] == outcome.LIKELY_SCAM, how
        assert _fits(result) == f"{ai.NOTE} {CALM_UNDER_A_WARNING}", how


@pytest.mark.parametrize("words", [
    "This looks like a scam: do not use the link.",
    "The sender's domain is legitimate. The link leads to a fake login page that collects your password.",
    "This is a typical advance fee scheme.",
    "This phishing email looks legitimate.",
    "This looks like a routine invoice. The bank account on it changed, and paying could send your money elsewhere.",
    "This looks like a routine invoice. The bank details have changed. Paying it will send your money to a "
    "personal account. Call your supplier before paying.",
    "The sender wants payment in gift cards to release a prize. It is safe to ignore this message. "
    "Report it and block the sender.",
])
def test_the_ai_words_that_warn_always_stay(site, monkeypatch, words):
    """A warning keeps its words and its steps; one that starts out calling the message
    fine keeps its words after our note, with the result's steps."""
    monkeypatch.setitem(CALM, "summary", words)
    monkeypatch.setitem(CALM, "actions", ["Call the bank directly."])
    monkeypatch.setitem(CALM, "risk_score", 80)
    result = _scan(site, LUNCH)
    for how in ("scan", "retry", "investigation"):
        if how != "scan":
            result = _calm_again(site, monkeypatch, result, how, risk=80)
        said = result if "summary" in result else result["ai_opinion"]
        assert result["outcome"]["key"] == outcome.LIKELY_SCAM, how
        if ai.sounds_fine(words):
            assert (said["summary"], said["actions"]) == (f"{ai.NOTE} {words}", []), how
        else:
            assert (said["summary"], said["actions"]) == (words, ["Call the bank directly."]), how
        assert words in result["report_markdown"], how


@pytest.fixture
def trusted(site, monkeypatch):
    """Someone who trusts the shop, whose sale email has only small signs, which don't count then."""
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "testserver")
    monkeypatch.setattr(app_module, "_sender_changes", {})
    client = test_senders.person("trusting")
    client.user = db.upsert_google_user("trusting@example.org", "Test", "trusting")
    assert test_senders.mark(client, "trusted").status_code == 200
    return client


def test_small_signs_of_a_trusted_sender_get_no_credit_for_an_earlier_check(trusted, monkeypatch):
    monkeypatch.setitem(CALM, "risk_score", 30)
    test_senders.fetch(trusted)
    monkeypatch.setitem(CALM, "risk_score", 0)
    again = test_senders.fetch(trusted)
    assert sum(f["weight"] for f in again["findings"]) >= 20
    assert _fits(again) == ai.EARLIER
    _, result = _investigate(trusted, monkeypatch, 4000, scan=lambda *_: again, extension=True)
    assert _fits(result) == ai.EARLIER


def test_a_clean_page_of_a_trusted_sender_after_an_earlier_check(trusted, by_hand, monkeypatch):
    email = test_senders.gmail(test_senders.SALE + "\nhttp://maple-books.example/member?token=abc123")
    calm = test_senders.fetch(trusted, email)
    _fits(calm, warned=False)
    monkeypatch.setitem(CALM, "risk_score", 30)
    test_senders.fetch(trusted, email)
    assert _fits(_open(trusted, monkeypatch, calm, 0, {})) == ai.EARLIER


def test_a_sender_you_trust_or_block(site, monkeypatch):
    """Small signs don't count for a trusted sender with proof, so nothing may say they did."""
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "testserver")
    monkeypatch.setattr(app_module, "_sender_changes", {})
    for name in ("trusted", "blocked"):
        client = test_senders.person(name)
        _fits(test_senders.fetch(client))
        assert test_senders.mark(client, name).status_code == 200
        _fits(test_senders.fetch(client, test_senders.gmail() + "\n"), warned=name == "blocked")


# In a language our word checks don't cover. The AI read it, so nothing failed.
FINNISH = "Hei, pakettisi on saapunut ja odottaa sinua. Voit katsoa aukioloajat ja noutopaikan osoitteesta: "
PARCELS = ("From: a@shop.example\nSubject: Hi\n\nYour parcels: https://parcel-help.example/confirm?token=abc123 "
           "https://parcel-desk.example/confirm?token=abc456")
# A page that adds 15 points, and one that is a warning by itself.
ODD = {"threat_level": "suspicious", "threat_signals": ["asks for a password"], "has_password_field": True}
BAD_PAGE = {**ODD, "threat_level": "malicious"}


def _open(site, monkeypatch, result, link, page):
    """The result after the person opens one of its links by hand."""
    async def visit(url, *args, **kwargs):
        host = url.split("/")[2]
        return {**sandbox._blank_result(), "url": url, "final_url": url, "landed_on": host,
                "status": 200, "text_length": 50, "title": "Parcel", **page}
    monkeypatch.setattr(app_module, "_open_asked_link", visit)
    reply = site.post("/api/open-link", json={"ticket": result["open_links"]["ticket"], "link": link})
    assert reply.status_code == 200, reply.text
    return {**result, **reply.json()["case"], "open_links": reply.json()["open_links"]}


@pytest.fixture
def by_hand(site, monkeypatch):
    """The scan's own browser works, and leaves personal links for the person to open."""
    @contextlib.asynccontextmanager
    async def browser():
        yield None

    async def detonate(url, **_):
        host = url.split("/")[2]
        return sandbox.skipped_result(url, host, "skipped") if sandbox.is_sensitive_link(url) else {
            **sandbox._blank_result(), "url": url, "final_url": url, "landed_on": host, "status": 200, "text_length": 50}
    monkeypatch.setattr(sandbox, "browser_session", browser)
    monkeypatch.setattr(sandbox, "detonate_bounded", detonate)
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: True)
    monkeypatch.setattr(app_module, "_OPEN_CLAIMS", open_link.Claims())
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", None)
    return site


def test_the_note_and_the_words_stay_after_a_page(by_hand, monkeypatch):
    """The result was already as serious as it gets, and the AI's own score still warns."""
    monkeypatch.setitem(CALM, "summary", CALM_UNDER_A_WARNING)
    monkeypatch.setitem(CALM, "risk_score", 80)
    first = _scan(by_hand, PARCELS)
    assert first["outcome"]["key"] == outcome.LIKELY_SCAM
    assert _fits(first) == f"{ai.NOTE} {CALM_UNDER_A_WARNING}"
    assert _fits(_open(by_hand, monkeypatch, first, 0, BAD_PAGE)) == f"{ai.NOTE} {CALM_UNDER_A_WARNING}"


def test_a_link_opened_later_that_turns_out_bad(by_hand, monkeypatch):
    first = _scan(by_hand, PARCELS)
    _fits(first, warned=False)
    said = _fits(_open(by_hand, monkeypatch, first, 0, BAD_PAGE))
    assert said.startswith("The other checks") and "What counted most: Landing page is a credential trap." in said


@pytest.mark.parametrize("raw", [PARCELS, PARCELS.replace("Your parcels: ", FINNISH)])
@pytest.mark.parametrize("earlier, score, warned", [(0, 15, False), (4, 19, False), (5, 20, True), (15, 30, True)])
def test_a_link_opened_later_that_is_only_a_little_odd(by_hand, monkeypatch, earlier, score, warned, raw):
    """15 points from the page are a warning only together with what the AI thought before."""
    monkeypatch.setitem(CALM, "risk_score", earlier)
    first = _scan(by_hand, raw)
    assert (raw == PARCELS) != ("Language not covered" in [f["title"] for f in first["findings"]])
    _fits(first, warned=False)
    result = _open(by_hand, monkeypatch, first, 0, ODD)
    assert (sum(f["weight"] for f in result["findings"]), result["score"]) == (15, score)
    assert _fits(result, warned) == (ai.LATER_PAGE if warned else CALM["summary"])


@pytest.mark.parametrize("before, now, result_is, score", [(20, 15, "cant_confirm", 30), (45, 35, "likely_scam", 50)])
def test_a_page_that_takes_over_from_an_earlier_check(by_hand, monkeypatch, before, now, result_is, score):
    """The words follow the reason: a clean page changes nothing, an odd one is enough with what this AI thought."""
    monkeypatch.setitem(CALM, "risk_score", before)
    _scan(by_hand, PARCELS)
    monkeypatch.setitem(CALM, "risk_score", now)
    result = _scan(by_hand, PARCELS)
    for page, points, words in (({}, before, ai.EARLIER), (ODD, score, ai.LATER_PAGE)):
        assert _fits(result) == ai.EARLIER
        result = _open(by_hand, monkeypatch, result, 0 if page == {} else 1, page)
        assert (result["outcome"]["key"], result["score"]) == (result_is, points)
        assert _fits(result) == words


def test_a_second_odd_page_is_enough_without_the_ai(by_hand, monkeypatch):
    monkeypatch.setitem(CALM, "risk_score", 5)
    one = _open(by_hand, monkeypatch, _scan(by_hand, PARCELS), 0, ODD)
    assert _fits(one) == ai.LATER_PAGE
    two = _open(by_hand, monkeypatch, one, 1, ODD)
    assert two["outcome"]["key"] == one["outcome"]["key"]
    assert _fits(two).startswith("The other checks")


# ------------------------------------------------ a deeper investigation

def _trace(url, final=OTHER_SITE, kind="script"):
    return {"start_url": url, "final_url": final, "redirects": 1, "stopped": "landed", "error": "",
            "hops": [{"url": url, "status": 200, "kind": kind}, {"url": final, "status": 200, "kind": ""}],
            "cross_domain": True}


def _investigate(site, monkeypatch, days, *calls, trace=_trace, page=None, raw=PARCEL, earlier=0,
                 scan=_scan, extension=False):
    """Scan `raw`, which the AI gives the score `earlier`, then investigate it with an AI that
    makes `calls` and calls it fine."""
    turns = iter([_reply([SimpleNamespace(type="tool_use", id=str(n), name=name, input=given)
                          for n, (name, given) in enumerate(calls)], "tool_use"), _says(CALM)])

    async def create(**_):
        return next(turns)

    async def visit(url):
        return {"url": url, **(page or {})}
    monkeypatch.setattr(agent.anthropic, "AsyncAnthropic", lambda **_: SimpleNamespace(
        beta=SimpleNamespace(messages=SimpleNamespace(create=create))))
    monkeypatch.setattr(redirects, "trace_url", lambda url, kind="email": trace(url))
    monkeypatch.setattr(reputation, "domain_age_days", lambda domain: days)
    monkeypatch.setattr(app_module, "_open_for_case", lambda case: visit)
    monkeypatch.setitem(CALM, "risk_score", earlier)
    first = scan(site, raw)
    monkeypatch.setitem(CALM, "risk_score", 0)
    sent = {}

    async def send(kind, data=None, **more):
        sent[kind] = data or more
        return True
    asyncio.run(app_module._investigate(first, site.user, None, extension, send))
    return first, sent["investigation_complete"]


TRACE = ("trace_redirects", {"url": "link-1"})
AGE = ("domain_age", {"domain": "harbour-lane.example"})
CAFE = ("domain_age", {"domain": "maplecafe.example"})


def test_what_the_investigation_found_counts(site, monkeypatch):
    first, result = _investigate(site, monkeypatch, 2, TRACE, AGE)
    assert first["outcome"]["key"] == "nothing_found"
    assert result["outcome"]["key"] == "cant_confirm"
    assert "Newly registered domain" in [f["title"] for f in result["findings"]]
    assert "genuine" not in result["summary"] and result["actions"] == []


VISIT = ("open_in_sandbox", {"url": "link-1"})


@pytest.mark.parametrize("raw", [PARCEL, PARCEL.replace("Your parcel is ready: ", FINNISH)])
@pytest.mark.parametrize("earlier, score", [(0, 0), (4, 0), (5, 20), (15, 20), (35, 20)])
def test_a_page_is_not_enough_without_an_earlier_review(site, monkeypatch, earlier, score, raw):
    """A page worth 15 points, which isn't a warning in a scan with the same AI answer."""
    page = {**ODD, "landed_on": "harbour-lane.example"}
    _, result = _investigate(site, monkeypatch, 4000, VISIT, page=page, earlier=earlier, raw=raw)
    assert (sum(f["weight"] for f in result["findings"]), result["score"]) == (15, score)
    assert _fits(result, warned=score > 0) == (ai.EARLIER if score else CALM["summary"])


@pytest.mark.parametrize("earlier, result_is", [(0, "cant_confirm"), (15, "cant_confirm"), (60, "cant_confirm"),
                                               (100, "likely_scam")])
def test_a_bad_page_gets_the_credit_for_what_it_shows(site, monkeypatch, earlier, result_is):
    """30 points are "Be careful" by themselves, but not "Likely scam"."""
    page = {**BAD_PAGE, "landed_on": "harbour-lane.example"}
    _, result = _investigate(site, monkeypatch, 4000, VISIT, page=page, earlier=earlier)
    assert result["outcome"]["key"] == result_is
    said = _fits(result)
    assert said == ai.EARLIER if result_is == "likely_scam" else said.startswith("The other checks")


def test_an_ordinary_investigation_changes_nothing(site, monkeypatch):
    first, result = _investigate(site, monkeypatch, 4000, TRACE, AGE,
                                 trace=lambda url: _trace(url, kind="http"))
    assert result["outcome"]["key"] == first["outcome"]["key"] == "nothing_found"
    assert result["score"] == first["score"]
    assert result["findings"] == first["findings"]
    assert result["summary"] == CALM["summary"] and result["actions"] == CALM["actions"]


@pytest.mark.parametrize("earlier", [0, 15, 19, 30])
def test_a_small_sign_does_not_add_up_with_what_an_ai_thought(site, monkeypatch, earlier):
    """A lunch invitation with a new cafe's website, and an earlier AI review that wasn't sure."""
    _, result = _investigate(site, monkeypatch, 90, CAFE, raw=LUNCH, earlier=earlier)
    assert "Recently registered domain" in [f["title"] for f in result["findings"]]
    assert (result["outcome"]["key"], result["score"]) == ("nothing_found", 0)
    assert result["summary"] == CALM["summary"] and result["actions"] == CALM["actions"]


SIGNS = [Finding(WARN, "One", "", 10, "url"), Finding(WARN, "Two", "", 15, "url"),
         Finding(BAD, "Three", "", 25, "reputation")]


@pytest.mark.parametrize("known", [[], [SIGNS[0]], [SIGNS[1]], [SIGNS[2]], SIGNS[:2]])
@pytest.mark.parametrize("found", [[], [SIGNS[0]], [SIGNS[1]], [SIGNS[2]], SIGNS])
@pytest.mark.parametrize("earlier", [None, 0, 15, 30, 60])
def test_an_investigation_counts_like_a_scan(known, found, earlier):
    """As if the scan had found it all itself, whatever an earlier AI made of it."""
    own = sum(f.weight for f in known)
    score = own if earlier is None else earlier
    case = SimpleNamespace(score=score, findings=list(known), confidence="", verdict=outcome.verdict_for(score),
                           rules_verdict="" if earlier is None else outcome.verdict_for(own))
    open_link.count_findings(case, list(found))
    total = sum(f.weight for f in case.findings)
    assert (case.rules_verdict or case.verdict) == outcome.verdict_for(total)
    assert case.score == (max(score, total) if total > own else score)


SITES = ("maplecafe.example", "harbour-bistro.example")


@pytest.mark.parametrize("sites", [SITES[:1], SITES, ("maplecafe.example", "maplecafe.test")])
@pytest.mark.parametrize("days", [0, 5, 30, 31, 90, 180, 181, None])
def test_new_websites_count_the_same_in_a_scan_and_an_investigation(monkeypatch, sites, days):
    """30 days or newer is worth a warning by itself in both, and two unrelated sites are two signs."""
    raw = "From: Lee <lee@place.example>\nSubject: Lunch\n\nMenus: " + " ".join(f"https://{s}/menu" for s in sites)
    monkeypatch.setattr(reputation, "domain_age_days", lambda domain: days if domain in sites else None)
    monkeypatch.setattr(redirects, "trace_url", lambda url, kind="email": None)
    scanned = scanner.scan(raw)
    later = scanner.scan(raw, offline=True)
    before, found = later.score, []
    for site in sites * 2:
        asyncio.run(agent.run_tool("domain_age", {"domain": site}, list(sites), None, found))
    agent._count_twins_once(later.to_dict(), found)
    open_link.count_findings(later, found)
    assert later.score == scanned.score
    if days == 5 and sites == SITES[:1]:
        assert (before, later.score) == (0, 25)


@pytest.mark.parametrize("days", [5, 30, 31, 90, 180, 181])
@pytest.mark.parametrize("unfinished", [False, True])
def test_an_investigation_never_warns_more_than_a_scan_that_knew_the_same(site, monkeypatch, days, unfinished):
    """The same lunch invitation, with the cafe's website looked up in the scan or in the investigation."""
    def looks_up(*known):
        def checks(*args, activity=None, **kwargs):
            activity.append(outcome.activity(outcome.REDIRECTS, 1, 0 if unfinished else 1))
            return [f for f in known if f]
        monkeypatch.setattr(scanner, "reputation_findings", checks)
    monkeypatch.setattr(app_module, "_DEEP_DAILY_LIMIT", 10)
    looks_up(reputation.age_finding("maplecafe.example", days))
    knew = _scan(site, LUNCH + "knew")
    looks_up()
    for earlier in (0, 15, 30):
        _, result = _investigate(site, monkeypatch, days, CAFE, raw=LUNCH + str(earlier), earlier=earlier)
        assert result["score"] <= knew["score"]
        assert knew["outcome"]["key"] not in outcome.milder_than(result["outcome"]["key"])
    assert (knew["score"] >= 20) == (days <= 30 or unfinished and days <= 180)


def test_the_same_thing_found_twice_counts_once(site, monkeypatch):
    _, once = _investigate(site, monkeypatch, 2, TRACE, AGE)
    _, twice = _investigate(site, monkeypatch, 2, TRACE, AGE, TRACE, AGE, raw=PARCEL + "\n")
    assert twice["score"] == once["score"]


def test_two_new_addresses_with_one_name_are_one_sign():
    def aged(domain, days):
        return reputation.age_finding(domain, days)
    seen = {"findings": [vars(aged("maplecafe.example", 90)), None, {"detail": 5}]}
    found = [aged("maplecafe.test", 5), aged("harbour-lane.example", 90)]
    agent._count_twins_once(seen, found)
    assert [f.weight for f in found] == [15, 10]     # 10 of the 25 was counted before
    found = [aged("maplecafe.test", 90), aged("maplecafe.example", 5)]
    agent._count_twins_once({}, found)
    assert [f.weight for f in found] == [25]


@pytest.mark.parametrize("reviews", [
    [["maplecafe.test"], ["maplecafe.invalid"]],
    [["maplecafe.test", "harbour-lane.example"], ["maplecafe.invalid", "maplecafe.test"], ["maplecafe.invalid"]],
    [["maplecafe.example"], ["maplecafe.test"], ["maplecafe.invalid", "harbour-lane.example"]],
])
def test_one_name_stays_one_sign_over_several_investigations(reviews):
    """The scan knew one address was 90 days old (10 points), the others are 5 days old (25)."""
    def aged(site):
        return reputation.age_finding(site, 90 if site == "maplecafe.example" else 5)
    first = [aged("maplecafe.example")]
    case = SimpleNamespace(score=10, findings=first, confidence="", verdict=outcome.verdict_for(10), rules_verdict="")
    for sites in reviews:
        found = [aged(site) for site in sites]
        agent._count_twins_once({"findings": [vars(f) for f in case.findings]}, found)
        open_link.count_findings(case, found)
    maple = sum(f.weight for f in case.findings if f.detail.startswith("maplecafe."))
    others = 25 * any("harbour-lane.example" in sites for sites in reviews)
    assert (maple, case.score) == (25, 25 + others)


def test_a_known_name_never_hides_another_new_site():
    seen = {"findings": [vars(reputation.age_finding("maplecafe.example", 5))]}
    found = [reputation.age_finding(site, 90) for site in ("maplecafe.test", "harbour-lane.example")]
    agent._count_twins_once(seen, found)
    assert [f.detail.split()[0] for f in found] == ["harbour-lane.example"]


def test_a_page_the_investigation_opened_is_not_called_fine(site, monkeypatch):
    page = {"landed_on": "harbour-lane.example", "threat_level": "malicious", "threat_signals": ["asks for a password"],
            "has_password_field": True}
    _, result = _investigate(site, monkeypatch, None, ("open_in_sandbox", {"url": "link-1"}), page=page)
    assert result["outcome"]["key"] == "cant_confirm"
    assert "genuine" not in result["summary"]


def test_a_shared_site_is_not_judged_by_its_age(monkeypatch):
    monkeypatch.setattr(reputation, "domain_age_days", lambda domain: 3)
    found = []
    for domain in ("github.io", "harbour-lane.example"):
        asyncio.run(agent.run_tool("domain_age", {"domain": domain}, [domain], None, found))
    assert [f.title for f in found] == ["Newly registered domain"]
    agent._count(found, None, Finding(INFO, "Domain age", "", 0, "reputation"))
    assert len(found) == 1

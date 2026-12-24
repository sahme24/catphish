"""Text the cat: what it says and when, with a check that's written here and no
messaging company at all. All messages and numbers are invented."""

import asyncio
import functools
import re
from contextlib import asynccontextmanager
from pathlib import Path

import pytest

from app import _shown_result
from threadline import db, outcome, playbooks, text_cat, text_desk
from threadline.scanner import scan
from threadline.sms import scan_sms
from threadline.text_cat import Cat, Pace, Problem

PNG = b"\x89PNG\r\n\x1a\n"
FAST = Pace(gather=0.03, gather_most=0.2, looking=5, longest=5)
# For messages that belong together, also when the computer is busy.
PATIENT = Pace(gather=0.6, gather_most=5, looking=5, longest=5)
SCAM = "Your parcel is on hold. Pay $1.45 today: https://parcel-pay.example/x"


def result(kind="sms", words=SCAM, offline=True) -> dict:
    """What the website shows for these words."""
    case = (scan_sms if kind == "sms" else scan)(words, offline=offline)
    shown = _shown_result(case, outcome.Run(offline=offline))
    return {**case.to_dict(), **shown}


RESULT = result()


class Checks:
    """The website's check, as slow or as broken as a test needs."""

    def __init__(self):
        self.asked, self.slow, self.broken, self.full, self.read_as = [], 0, None, False, {}
        self.inside = self.most = 0

    @asynccontextmanager
    async def place(self, who, pictures):
        if self.full:
            raise Problem(text_cat.BUSY)
        self.inside += 1
        self.most = max(self.most, self.inside)
        try:
            yield lambda size: asyncio.sleep(0)
        finally:
            self.inside -= 1

    async def read(self, picture):
        return self.read_as.get(picture, "words in a picture")

    async def check(self, words, kind, from_picture):
        self.asked.append((words, kind, from_picture))
        await asyncio.sleep(self.slow)
        if self.broken:
            raise self.broken
        return RESULT


class Book:
    def __init__(self, standing="met", each=100):
        self.people, self.each, self.used, self.back = {"sam": standing}, each, 0, 0

    def standing(self, who):
        return self.people.get(who, "")

    def note(self, who, standing):
        self.people[who] = standing

    def room(self, who):
        return text_cat.DAY_FULL if self.used >= self.each else ""

    def take(self, who):
        self.used += 1
        return "", self.used

    def give_back(self, use):
        self.back += 1


class Phone:
    def __init__(self, **book):
        self.said, self.cards, self.dots = [], 0, 0
        self.checks, self.book = Checks(), Book(**book)
        self.cat = Cat(self.checks, self.book, FAST)

    async def say(self, words):
        self.said.append(words)

    async def card(self):
        self.cards += 1

    async def typing(self):
        self.dots += 1

    async def text(self, words="", *pictures, who="sam", wait=True):
        async def got(data):
            if isinstance(data, Exception):
                raise data
            return data
        await self.cat.hear(who, words, [functools.partial(got, p) for p in pictures], self)
        if wait:
            await self.settle()
        return self.said

    async def settle(self):
        while jobs := self.cat.busy():
            await asyncio.wait(jobs)


def play(scene, **book):
    """Run one conversation, and give back the phone."""
    phone = Phone(**book)
    asyncio.run(scene(phone))
    return phone


def says(*texts, **book):
    async def scene(phone):
        for words in texts:
            await phone.text(words)
    return play(scene, **book)


# ---- hello, help, stop -------------------------------------------------------

@pytest.mark.parametrize("words", ["Hi CatPhish", "START", "hi", "Bonjour", "hello there!"])
def test_the_first_hello(words):
    phone = says(words, standing="")
    assert phone.said == [text_cat.HELLO] and phone.cards == 1 and phone.checks.asked == []


def test_a_first_message_that_is_a_question_gets_both():
    async def scene(phone):
        await phone.text("", PNG)
    phone = play(scene, standing="")
    assert phone.said == [text_cat.HELLO, text_cat.answer(RESULT)] and phone.cards == 1


def test_hello_again_has_no_second_card_but_start_does():
    assert says("hi").cards == 0 and says("hi").said == [text_cat.HELLO]
    assert says("start").cards == 1


def test_two_first_messages_at_once_get_one_hello():
    async def scene(phone):
        phone.cat.pace = PATIENT
        await asyncio.gather(phone.text("", PNG, wait=False), phone.text("is this real?", wait=False))
        await phone.settle()
    phone = play(scene, standing="")
    assert phone.said == [text_cat.HELLO, text_cat.answer(RESULT)] and phone.cards == 1


@pytest.mark.parametrize("words", ["HELP", "aide", "help?", "Who are you?", "are you a real person?"])
def test_help_is_two_lines(words):
    assert says(words).said == [text_cat.HELP] and text_cat.HELP.count("\n") == 1


@pytest.mark.parametrize("stop", ["STOP", "stop.", "Unsubscribe", "ARRÊT", "arret", "quit", "END", "cancel"])
def test_stop_is_silence_until_start(stop):
    phone = says(stop, SCAM, "why", "help", "hi", "thanks", "stop")
    assert phone.said == [] and phone.dots == 0 and phone.checks.asked == [] and phone.book.people["sam"] == "stopped"
    phone = says(stop, SCAM, "START", SCAM)
    assert phone.said == [text_cat.HELLO, text_cat.answer(RESULT)]


def test_stop_lasts_when_the_server_starts_again():
    assert says("hi", SCAM, standing="stopped").said == []


def test_stop_counts_even_when_it_cannot_be_written_down():
    async def scene(phone):
        def broken(*_):
            raise OSError
        phone.book.note = broken
        await phone.text("stop")
        await phone.text(SCAM)
    assert play(scene).said == []


def test_stop_ends_a_check_that_is_running():
    async def scene(phone):
        phone.checks.slow = 0.6
        await phone.text(SCAM, wait=False)
        await asyncio.sleep(0.2)
        await phone.text("stop")
        await asyncio.sleep(0.6)
    assert play(scene).said == []


@pytest.mark.parametrize("words", ["thanks", "Thank you so much!", "merci beaucoup", "ok thanks", "👍", "🙏🏽", "Thx"])
def test_thanks_gets_a_kind_answer_and_no_check(words):
    phone = says(words)
    assert phone.said == [text_cat.WELCOME] and phone.checks.asked == []


# ---- one question ------------------------------------------------------------

def test_a_picture_and_then_is_this_real_is_one_question():
    async def scene(phone):
        phone.cat.pace = PATIENT
        await phone.text("", PNG, wait=False)
        await phone.text("Is this real?")
    phone = play(scene)
    assert phone.said == [text_cat.answer(RESULT)]
    assert phone.checks.asked == [("words in a picture", "sms", True)] and phone.book.used == 1


def test_a_question_and_then_the_picture_is_one_too():
    async def scene(phone):
        phone.cat.pace = PATIENT
        await phone.text("hey, can you check this for my mom", wait=False)
        await phone.text("", PNG)
    assert len(play(scene).said) == 1


def test_several_pictures_are_one_question():
    async def scene(phone):
        phone.cat.pace = PATIENT
        phone.checks.read_as = {PNG + b"1": "first half", PNG + b"2": "second half"}
        for n in b"12":
            await phone.text("", PNG + bytes([n]), wait=False)
        await phone.settle()
    phone = play(scene)
    assert phone.checks.asked == [("first half\nsecond half", "sms", True)] and len(phone.said) == 1


def test_more_pictures_than_it_can_take_are_named():
    async def scene(phone):
        await phone.text("", *[PNG] * 6)
    phone = play(scene)
    assert phone.said[0].endswith("I only looked at the first 4 pictures.")


def test_words_with_a_link_beside_a_picture_are_checked_too():
    async def scene(phone):
        await phone.text("it goes to https://parcel-pay.example/x", PNG)
    assert play(scene).checks.asked[0][0] == "words in a picture\nit goes to https://parcel-pay.example/x"


def test_a_picture_we_can_read_counts_beside_one_we_cannot():
    async def scene(phone):
        await phone.text("", b"%PDF-1.7", PNG)
    assert play(scene).said == [text_cat.answer(RESULT)]


def test_a_question_without_a_message():
    assert says("is this real?").said == [text_cat.SEND_IT]
    assert says("??").said == [text_cat.SEND_IT]
    assert says(SCAM, "is it safe?").said[1:] == [text_cat.ANSWERED]


@pytest.mark.parametrize("words, asks", [
    ("Is this real?", True), ("is that legit", True), ("scam?", True), ("what do you think of this", True),
    ("can you check this", True), ("got this today, is it fake?", True), ("est-ce que c'est une arnaque ?", True),
    ("c'est vrai ça?", True), ("Hi!\nIs this real?", True), ("Is this real?\nYour account is locked", False),
    ("Is this you in the video? vid.example/a", False),
    ("Is this still your number?", False), ("Your account is locked", False), ("Can you send me $50 for this", False),
    ("Hi grandma, I need help", False), (SCAM, False)])
def test_what_is_a_question_about_a_message(words, asks):
    assert text_cat.only_asks(words) is asks


def test_words_and_whole_emails_get_their_own_checks():
    phone = says(SCAM, "From: a@shop.example\nSubject: Your order\n\nThank you.")
    assert [(k, p) for _, k, p in phone.checks.asked] == [("sms", False), ("email", False)]


def test_one_word_is_too_short_but_a_link_is_not():
    assert says("banana").said == [text_cat.TOO_SHORT]
    assert len(says("https://parcel-pay.example/x").checks.asked) == 1


def test_a_second_question_waits_for_the_first():
    async def scene(phone):
        phone.checks.slow = 0.5
        await phone.text(SCAM, wait=False)
        await asyncio.sleep(0.2)
        await phone.text("Another weird message for you to read, friend")
    phone = play(scene)
    assert len(phone.said) == 2 and phone.checks.most == 1


# ---- the answer --------------------------------------------------------------

def test_why_gives_the_rest():
    phone = says(SCAM, "WHY")
    assert phone.said == [text_cat.answer(RESULT), text_cat.why(RESULT)]
    assert "What I found:" in phone.said[1] and "What NOT to do" in phone.said[1]


def test_why_while_it_still_looks():
    async def scene(phone):
        phone.checks.slow = 0.5
        await phone.text(SCAM, wait=False)
        await asyncio.sleep(0.2)
        await phone.text("why")
    assert play(scene).said == [text_cat.answer(RESULT), text_cat.why(RESULT)]


def test_why_is_forgotten():
    async def scene(phone):
        phone.cat.pace = Pace(gather=0.01, remember=0.05)
        await phone.text(SCAM)
        assert phone.cat._people["sam"].why
        await asyncio.sleep(0.15)
        assert phone.cat._people == {}
        await phone.text("why")
    assert play(scene).said[-1] == text_cat.NO_WHY


def test_why_is_only_for_the_person_who_asked():
    async def scene(phone):
        phone.book.people["kim"] = "met"
        await phone.text(SCAM)
        await phone.text("why", who="kim")
    assert play(scene).said[-1] == text_cat.NO_WHY


def _shown(key, tone, label=None, **more):
    return {**RESULT, "outcome": {"key": key, "label": label or outcome.LABELS[key], "advice": outcome.ADVICE[key],
                                  "tone": tone}, **more}


def test_the_outcome_is_in_the_websites_words():
    for key, tone, mark in ((outcome.LIKELY_SCAM, "bad", "🚩 "), (outcome.CANT_CONFIRM, "warn", "⚠️ "),
                            (outcome.NOTHING_FOUND, "ok", "")):
        said = text_cat.answer(_shown(key, tone))
        assert said.startswith(f"{mark}{outcome.LABELS[key]}.") and outcome.ADVICE[key] in said
        assert "safe" not in said.lower()


def test_an_answer_does_not_point_at_a_list_that_is_not_there():
    shown = _shown(outcome.NOTHING_FOUND, "ok")
    shown["outcome"]["advice"] += " Some checks were skipped, and they're listed below."
    assert "below" not in text_cat.answer(shown)


def test_an_answer_fits_one_look():
    for words in _MESSAGES:
        said = text_cat.answer(result(words=words))
        assert len(said) <= 620, said


# ---- never silent, never too late ----------------------------------------------

def test_a_slow_check_says_so_once_and_then_answers():
    async def scene(phone):
        phone.cat.pace = Pace(gather=0.01, looking=0.05, dots=0.03)
        phone.checks.slow = 0.3
        await phone.text(SCAM)
    phone = play(scene)
    assert phone.said == [text_cat.LOOKING, text_cat.answer(RESULT)] and phone.dots > 2


def test_the_answer_waits_for_the_line_that_is_on_its_way():
    async def scene(phone):
        phone.cat.pace = Pace(gather=0.01, looking=0.05)
        phone.checks.slow = 0.08

        async def say(words):
            await asyncio.sleep(0.2 if words == text_cat.LOOKING else 0)
            phone.said.append(words)
        phone.say = say
        await phone.text(SCAM)
    assert play(scene).said == [text_cat.LOOKING, text_cat.answer(RESULT)]


@pytest.mark.parametrize("trouble, said", [
    (dict(broken=ValueError("private words")), text_cat.TROUBLE), (dict(full=True), text_cat.BUSY),
    (dict(slow=9), text_cat.SLOW), (dict(read_as={PNG: ""}), text_cat.NO_WORDS), (dict(read_as={PNG: None}), text_cat.UNREADABLE)],
    ids=["broken", "busy", "slow", "no words", "unreadable"])
def test_each_failure_has_its_own_sentence(trouble, said, caplog):
    async def scene(phone):
        phone.cat.pace = Pace(gather=0.01, longest=0.2)
        vars(phone.checks).update(trouble)
        await phone.text("", PNG)
    phone = play(scene)
    assert phone.said == [said] and "private words" not in caplog.text
    assert phone.book.back == (1 if "broken" in trouble else 0)


def test_a_server_that_closes_says_so():
    async def scene(phone):
        phone.checks.slow = 9
        await phone.text(SCAM, wait=False)
        await asyncio.sleep(0.1)
        [job] = phone.cat.busy()
        job.cancel()
        await asyncio.wait({job})
    assert play(scene).said == [text_cat.RESTART]


def test_a_broken_database_is_not_silence():
    async def scene(phone):
        def broken(*_):
            raise OSError
        phone.book.standing = broken
        await phone.text(SCAM)
    assert play(scene).said == [text_cat.TROUBLE]


def test_a_phone_that_answers_by_itself_does_not_go_on_for_ever():
    phone = says(*["what is this about"] * 80)
    assert len(phone.said) == text_cat._MOST_AN_HOUR


# ---- secrets, and what already happened ------------------------------------------

@pytest.mark.parametrize("words", [
    "482913", "4829 13", "Hunter2!", "4111 1111 1111 1111", "my card is 4111111111111111 exp 04/29",
    "my password is bluebird", "My PIN is 4821", "the code is 482913", "mon mot de passe est lapin7", "password: tulip"])
def test_a_secret_gets_one_warning_and_is_never_repeated(words):
    phone = says(words)
    assert phone.said == [text_cat.SECRET] and phone.checks.asked == []


@pytest.mark.parametrize("words", [
    "Your verification code is 482913. Don't share it with anyone.", SCAM, "Hi mom this is my new number 613 555 0123",
    "Order 1234 5678 9012 3456 has shipped", "https://2fa.example/482913"])
def test_a_message_somebody_got_is_checked(words):
    assert not text_cat.is_secret(words) and len(says(words).checks.asked) == 1


@pytest.mark.parametrize("words", [
    "I already paid them", "i clicked the link", "I gave them my card number", "My mom sent them $500",
    "I think I got scammed", "I just entered my password", "j'ai payé", "J’ai cliqué sur le lien"])
def test_somebody_who_already_gave_something_gets_the_steps(words):
    phone = says(words)
    assert phone.checks.asked == [] and len(phone.said) == 1
    for step in playbooks.action_plan(playbooks.classify(words), "MALICIOUS")["if_clicked"]:
        assert step in phone.said[0]


def test_the_steps_fit_the_last_message():
    phone = says(SCAM, "I paid it already" if text_cat.gave_something("I paid it already") else "I already paid")
    assert phone.said[1] == text_cat.steps(RESULT["action_plan"]["scam_type"])


def test_the_steps_come_before_the_check_of_the_picture():
    async def scene(phone):
        await phone.text("I already paid this", PNG)
    phone = play(scene)
    assert phone.said[0].startswith("I'm sorry that happened.") and phone.said[1] == text_cat.answer(RESULT)


@pytest.mark.parametrize("words", ["Hi mom, I paid the wrong bill, can you send me $500?", SCAM,
                                   "Your order was paid", "I gave you my number: call me at pay.example/x"])
def test_other_peoples_words_are_not_your_story(words):
    assert not text_cat.gave_something(words)


# ---- the day's counts ------------------------------------------------------------

@pytest.fixture
def book(monkeypatch, tmp_path):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "db.sqlite"))
    db.init_db()
    return text_desk.Book()


def test_each_phone_and_everybody_together_have_a_limit(book, monkeypatch):
    monkeypatch.setenv("CATPHISH_TEXT_DAILY_LIMIT", "2")
    monkeypatch.setenv("CATPHISH_TEXT_DAILY_CAP", "3")
    assert [book.take("sam")[0] for _ in range(3)] == ["", "", text_cat.DAY_FULL]
    assert book.room("sam") == text_cat.DAY_FULL and book.room("kim") == ("")
    assert [book.take("kim")[0] for _ in range(2)] == ["", text_cat.ALL_FULL]
    assert book.room("lee") == text_cat.ALL_FULL


def test_the_usual_limits(book, monkeypatch):
    monkeypatch.setenv("CATPHISH_TEXT_DAILY_LIMIT", "ten")
    assert (book.each, book.everyone) == (10, 100)


def test_the_count_goes_when_a_guests_does(book):
    book.take("sam")
    with db._connect() as conn:
        conn.execute("UPDATE anon_uses SET created_at = '2020-01-01T00:00:00+00:00'")
    db.purge_stale()
    with db._connect() as conn:
        assert conn.execute("SELECT count(*) FROM anon_uses").fetchone()[0] == 0


def test_a_check_we_broke_is_given_back(book):
    _, use = book.take("sam")
    book.give_back(use)
    assert db.anon_usage("sam")[0] == 0


def test_a_full_day_is_said_before_the_picture_is_even_fetched():
    async def scene(phone):
        await phone.text("", AssertionError("fetched"))
    assert play(scene, each=0).said == [text_cat.DAY_FULL]


# ---- nothing in a text can be tapped -----------------------------------------------

# What phones turn into something to tap, written apart from the code it tests.
_TAPPABLE = re.compile(r"\w+:/|www\.|\S@\S|[\w-]{2,}\.[^\W\d_]{2,}|\d\.\d+\.\d+\.\d|(?<![\d$])\+?\(?\d(?:[ ().-]{0,2}\d){6,}", re.I)
_MESSAGES = [line for name in ("scam_texts.txt", "ordinary_texts.txt")
             for line in (Path(__file__).parent / "gate" / name).read_text().splitlines()
             if line and not line.startswith("#")]


def _untappable(said: str):
    assert not (found := _TAPPABLE.search(said)), (found.group(), said)
    assert not re.search("[\u2013\u2014]", said), said


def test_no_fixed_sentence_can_be_tapped():
    for said in text_cat.FIXED:
        _untappable(said)
    for kind in playbooks.PLAYBOOKS:
        _untappable(text_cat.steps(kind))


def test_every_sentence_is_on_the_list():
    named = {v for k, v in vars(text_cat).items() if k.isupper() and isinstance(v, str) and k[0] != "_"}
    assert named - {text_cat.UNTIL_THEN} == set(text_cat.FIXED)


@pytest.mark.parametrize("words", _MESSAGES)
def test_no_answer_can_be_tapped(words):
    shown = result(words=words)
    for said in (text_cat.answer(shown), text_cat.why(shown)):
        _untappable(said)
        assert not re.search(r"\b(?:is|it's|looks?|seems?|are) safe\b", said, re.I)


def test_no_answer_about_an_email_can_be_tapped():
    mail = ("From: Bluefinch Bank <alerts@bluefinch-mail.example>\nReply-To: help@other-mail.example\n"
            "To: sam@home.example\nSubject: Your account is locked\n\n"
            "Sign in at https://bluefinch-verify.example/id?u=sam or call +1 (613) 555-0123 within 24 hours.\n"
            "Or http://203.0.113.9/login and www.bluefinch-verify.example")
    shown = result("email", mail)
    for said in (text_cat.answer(shown), text_cat.why(shown)):
        _untappable(said)
        assert "sam" not in said.lower()


@pytest.mark.parametrize("words, gone", [
    ("Go to https://pay.example/x?id=9 now.", "Go to pay (dot) example now."),
    ("Go to www.pay.example.", "Go to www (dot) pay (dot) example."),
    ("hxxps://pay[.]example/x", "pay (dot) example"),
    ("pay.example:8080/x", "pay (dot) example"),
    ("https://good.example@bad.example/x", "bad (dot) example"),
    ("Write to sam.lee+x@pay.example today", "Write to [email address] today"),
    ("Call +1 (613) 555-0123 or 613.555.0123", "Call [phone number] or [phone number]"),
    ("tel:6135550123", "tel:[phone number]"),
    ("ｐａｙ．ｅｘａｍｐｌｅ", "pay (dot) example"),
    ("pay\u200b.example", None), ("xn--pay-abc.example", None), ("bücher.example/x", None),
    ("myapp://open/x", "[link]"), ("a\u202egnp.exe", None), ("пример.example", None),
    ("It costs $3.50, e.g. a toll", "It costs $3.50, e.g. a toll"), ("One \u2014 two", None)])
def test_plain_words_cannot_be_tapped(words, gone):
    said = text_cat.plain(words)
    _untappable(said)
    assert gone is None or said == gone
    assert not re.search("[\u200b-\u200f\u202a-\u202e]", said)


def test_what_our_ai_says_cannot_be_tapped_either():
    shown = {**RESULT, "ai_opinion": {"summary": "The link pay.example/x is fake. Call 613-555-0123."}}
    assert "What our AI said:\nThe link pay (dot) example is fake. Call [phone number]." in text_cat.why(shown)


def test_a_long_why_keeps_whole_reasons():
    many = [{"title": f"Reason {n}", "detail": "word " * 60, "severity": "bad", "weight": 50 - n} for n in range(20)]
    said = text_cat.why({**RESULT, "findings": many})
    assert "1. Reason 0." in said and "Reason 19" not in said and len(said) <= text_cat._LONGEST_WHY
    assert RESULT["action_plan"]["dont"][0][:20] in said


# ---- what is in a file -----------------------------------------------------------

@pytest.mark.parametrize("head, kind", [
    (PNG, "picture"), (b"\xff\xd8\xff\xe0", "picture"), (b"RIFF1234WEBP", "picture"), (b"GIF89a", "picture"),
    (b"\0\0\0\x18ftypheic", text_cat.PHOTO_TYPE), (b"\0\0\0\x18ftypavif", text_cat.PHOTO_TYPE),
    (b"\0\0\0\x18ftypqt  ", text_cat.VIDEO), (b"\0\0\0\x18ftypM4A ", text_cat.VOICE), (b"caff\0\1", text_cat.VOICE),
    (b"#!AMR\n", text_cat.VOICE), (b"BEGIN:VCARD\r\n", text_cat.CONTACT), (b"%PDF-1.7", text_cat.FILE), (b"", text_cat.FILE)])
def test_a_file_is_what_is_in_it(head, kind):
    assert text_cat.attachment_kind(head) == kind


# ---- French ----------------------------------------------------------------------

def test_french_words():
    assert says("AIDE").said == [text_cat.HELP] and says("Merci !").said == [text_cat.WELCOME]
    assert says("Pourquoi ?").said == [text_cat.NO_WHY] and says("Commencer").said == [text_cat.HELLO]


def test_a_french_scam_is_checked_like_the_website_does():
    words = "Votre colis est en attente. Payez 1,45 $ aujourd'hui : https://colis-livraison.example/x"
    [asked] = says(words).checks.asked
    assert asked[0] == words
    assert not text_cat.answer(result(words=words)).startswith(outcome.LABELS[outcome.NOTHING_FOUND])

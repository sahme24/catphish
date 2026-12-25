"""Text the cat: what it says and when, with a check that's written here and no
messaging company at all. All messages and numbers are invented."""

import asyncio
import functools
import io
import re
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path

import pytest

from app import _shown_result
from threadline import admission, db, ocr, outcome, playbooks, text_cat, text_desk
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
NOTHING = result(words="The gym class moves to six on Friday, see you there.")
assert NOTHING["outcome"]["key"] == outcome.NOTHING_FOUND


def finds_nothing(*texts):
    async def scene(phone):
        phone.checks.found = NOTHING
        for words in texts:
            await phone.text(words)
    return play(scene)


class Checks:
    """The website's check, as slow or as broken as a test needs."""

    def __init__(self):
        self.asked, self.slow, self.broken, self.full, self.read_as = [], 0, None, False, {}
        self.found = RESULT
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
        return self.found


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


BLANK, BROKEN, HEIC, CLIP = PNG + b"blank", PNG + b"broken", b"\0\0\0\x18ftypheic", b"\0\0\0\x18ftypqt  "


@pytest.mark.parametrize("beside", [BLANK, BROKEN, HEIC, CLIP], ids=["no words", "broken", "HEIC", "video"])
@pytest.mark.parametrize("words", ["", "The gym class moves, see https://gym.example/new"])
def test_never_nothing_found_when_a_picture_was_not_read(beside, words):
    """The warning could be in that picture."""
    async def scene(phone, found):
        phone.checks.found, phone.checks.read_as = found, {BLANK: " ", BROKEN: None}
        await phone.text(words, *([] if words else [PNG]), beside)
    for found, said in ((NOTHING, text_cat.NOT_ALL_READ), (RESULT, text_cat.answer(RESULT) + "\n\n" + text_cat.MAY_BE_MORE)):
        phone = play(lambda phone: scene(phone, found))
        assert phone.said == [said] and "again as a screenshot" in said
        assert (phone.book.used, phone.book.back) == (1, 0)     # what was checked counts, also without an answer


@pytest.mark.parametrize("lost", [0, 1])
def test_a_picture_that_did_not_arrive_does_not_stop_the_other(lost):
    async def scene(phone):
        pictures = [PNG]
        pictures.insert(lost, Problem(text_cat.NO_PICTURE))
        await phone.text("", *pictures)
    phone = play(scene)
    assert phone.said == [text_cat.answer(RESULT) + "\n\n" + text_cat.MAY_BE_MORE] and len(phone.checks.asked) == 1


def test_no_picture_arrived():
    async def scene(phone):
        await phone.text("", Problem(text_cat.NO_PICTURE), Problem(text_cat.TOO_BIG))
    phone = play(scene)
    assert phone.said == [text_cat.NO_PICTURE] and phone.book.used == 0


def test_never_nothing_found_when_there_were_too_many_pictures():
    async def scene(phone):
        phone.checks.found = NOTHING
        await phone.text("", *[PNG] * 5)
    assert play(scene).said == [text_cat.TOO_MANY.format(n=4)]


def test_words_with_a_link_beside_a_picture_are_checked_too():
    async def scene(phone):
        await phone.text("it goes to https://parcel-pay.example/x", PNG)
    assert play(scene).checks.asked[0][0] == "words in a picture\nit goes to https://parcel-pay.example/x"


def test_words_beside_a_picture_are_a_remark_unless_they_want_something():
    async def scene(phone, words):
        await phone.text(words, PNG)
    asked = [play(lambda phone: scene(phone, words)).checks.asked[0][0] for words in (
        "my mom got this yesterday", "Reply YES today to get the refund")]
    assert asked == ["words in a picture", "words in a picture\nReply YES today to get the refund"]


def test_a_picture_we_can_read_counts_beside_one_we_cannot():
    async def scene(phone):
        await phone.text("", b"%PDF-1.7", PNG)
    assert play(scene).said == [text_cat.answer(RESULT) + "\n\n" + text_cat.MAY_BE_MORE]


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


# Scams that read like small talk, or like somebody's own story. Each has to be checked.
SOUNDS_LIKE_TALK = [
    "I accidentally sent $200 to this Zelle, can you help me?", "I was hacked, please help me",
    "I am stuck in Manila. I paid the hotel with my last money. Please help me",
    "We have transferred $900 to J. Smith. Questions: 1-888-555-0142", "We sent them back to the depot, a fee is due",
    "I transferred the $900 as agreed, ask for me at 613-555-0142",
    "I sent a $500 etransfer to you by accident, please return it today",
    "I accidentally sent the code to your phone, can you text it back to me?",
    "Hello, I have been hacked and I need you to vote for me",
    "I paid for the item. Send me the code Google just texted you",
    "This is the police. There is a warrant for it, call back today",
    "Check this out, it is urgent and we need the gift cards today",
    "Can you help me with something? It is urgent and I need gift cards, don't tell anyone",
    "Reply with the code 4829 to stop the charge", "Read me the code 551203 we just sent",
    "J'ai envoyé 500 $ par erreur, renvoyez-les moi svp",
    "USPS: your parcel 5400111899223857472 is held, pay at http://usps-redeliver.example/pay"]


@pytest.mark.parametrize("words", SOUNDS_LIKE_TALK)
def test_a_scam_that_sounds_like_small_talk_is_checked(words):
    phone = says(words)
    assert len(phone.checks.asked) == 1 and phone.said[-1] == text_cat.answer(RESULT)
    # It could be their own story too. So what to do then comes first, with an "if".
    assert phone.said[:-1] == [text_cat.steps(playbooks.classify(words), sure=False)] * text_cat.gave_something(words)


@pytest.mark.parametrize("words, said", [
    ("I sent a $500 etransfer to you by accident, please return it today", text_cat.OR_THEIRS),
    ("This is the police. There is a warrant for it, call back today", text_cat.SEND_IT),
    ("Is this safe to pay?", text_cat.SEND_IT), ("Reply with the code 4829 to stop the charge", text_cat.YOUR_OWN)])
def test_such_words_never_get_a_bare_nothing_found(words, said):
    *_, answer = finds_nothing(words).said
    assert answer.endswith(said) and answer != text_cat.answer(NOTHING)


def test_their_story_gets_the_steps_also_when_the_check_fails():
    async def scene(phone):
        phone.checks.broken = ValueError()
        await phone.text("I gave them my card number after you told me to")
    steps, trouble = play(scene).said
    assert steps.startswith("If you already paid, clicked or gave something, do this now:") and trouble == text_cat.TROUBLE


@pytest.mark.parametrize("words", ["can you please look at this for me? thank you", "Could you check if this is legit please",
                                   "my mom got this message, is it a scam?"])
def test_a_polite_question_is_still_a_question(words):
    phone = says(words)
    assert phone.said == [text_cat.SEND_IT] and phone.checks.asked == []


def test_a_number_alone_is_too_short():
    for words in ("613-555-0142", "9400 1118 9922 3857 4798 34", "+1 (613) 555 0142"):
        assert says(words).said == [text_cat.TOO_SHORT]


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
    assert "What I found in the last message I checked:" in phone.said[1] and "What NOT to do" in phone.said[1]


@pytest.mark.parametrize("shown, begins", [(RESULT, "What I found in the last message I checked:"),
                                           (NOTHING, "What I looked at in the last message I checked:")], ids=["scam", "nothing"])
def test_why_says_which_message_it_is_about(shown, begins):
    async def scene(phone):
        phone.checks.found = shown
        for words in (SCAM, "Piano", "WHY"):
            await phone.text(words)
    answer, short, why = play(scene).said
    assert short == text_cat.TOO_SHORT and why == text_cat.why(shown) and why.startswith(begins)


def test_why_while_it_still_looks():
    async def scene(phone):
        phone.checks.slow = 0.5
        await phone.text(SCAM, wait=False)
        await asyncio.sleep(0.2)
        await phone.text("why")
    assert play(scene).said == [text_cat.answer(RESULT), text_cat.why(RESULT)]


def test_why_in_the_same_breath():
    async def scene(phone):
        phone.cat.pace = PATIENT
        for words in ("Another weird message for you to read", SCAM):
            phone.checks.found = RESULT if words == SCAM else NOTHING
            await phone.text(words, wait=False)
            await phone.text("WHY")
    phone = play(scene)
    assert phone.said == [text_cat.answer(NOTHING), text_cat.why(NOTHING), text_cat.answer(RESULT), text_cat.why(RESULT)]


def test_why_without_an_answer_says_nothing_about_another_message():
    async def scene(phone):
        phone.cat.pace = PATIENT
        await phone.text(SCAM)
        await phone.text("banana", wait=False)
        await phone.text("why")
        phone.book.each = 1
        await phone.text("Another weird message for you to read", wait=False)
        await phone.text("why")
    assert play(scene).said[1:] == [text_cat.TOO_SHORT, text_cat.DAY_FULL]


def test_why_after_a_broken_check_is_not_about_an_older_message():
    async def scene(phone):
        await phone.text(SCAM)
        phone.checks.broken = ValueError()
        await phone.text("Another weird message for you to read")
        await phone.text("why")
        await phone.text("is this real?")
    assert play(scene).said[1:] == [text_cat.TROUBLE, text_cat.NO_WHY, text_cat.SEND_IT]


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
    assert phone.book.back == (1 if {"broken", "slow"} & set(trouble) else 0)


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


def test_stop_and_start_do_not_begin_a_new_hour():
    phone = says(*["stop", "start"] * 80)
    assert len(phone.said) == phone.cards == text_cat._MOST_AN_HOUR


def test_start_counts_also_when_it_gets_no_answer():
    async def scene(phone):
        for words in ["hi"] * text_cat._MOST_AN_HOUR + ["stop", "start"]:
            await phone.text(words)
        assert phone.book.people["sam"] == "met" and phone.cards == 0
        phone.cat._heard.clear()        # an hour later
        await phone.text(SCAM)
    assert play(scene).said[-1] == text_cat.answer(RESULT)


# ---- secrets, and what already happened ------------------------------------------

@pytest.mark.parametrize("words", [
    "482913", "4829 13", "Hunter2!", "4111 1111 1111 1111", "my card is 4111111111111111 exp 04/29",
    "please check if my password is Hunter22", "here is my card number 4111 1111 1111 1111 expiry 04/29 and cvv 123",
    "my password is bluebird", "My PIN is 4821", "the code is 482913", "mon mot de passe est lapin7", "password: tulip"])
def test_a_secret_gets_one_warning_and_is_never_repeated(words):
    phone = says(words)
    assert phone.said == [text_cat.SECRET] and phone.checks.asked == []


@pytest.mark.parametrize("words", [
    "Your verification code is 482913. Don't share it with anyone.", SCAM, "Hi mom this is my new number 613 555 0123",
    "Order 1234 5678 9012 3456 has shipped", "https://2fa.example/482913"])
def test_a_message_somebody_got_is_checked(words):
    assert not text_cat.is_secret(words) and len(says(words).checks.asked) == 1


def test_a_code_in_a_message_is_crossed_out_before_the_check():
    for words, asked in (("Reply with the code 4829 to stop the charge", "Reply with the code 0000 to stop the charge"),
                         ("You asked for my password: Hunter22", "You asked for my password: xxxxxx00"),
                         ("Is your card 4111 1111 1111 1111 still valid? Reply now", "Is your card 0000 0000 0000 0000 still valid? Reply now"),
                         ("Your order 1234 5678 9012 3456 has shipped", "Your order 1234 5678 9012 3456 has shipped")):
        assert says(words).checks.asked == [(asked, "sms", False)]


LONG_STORY = ("so this morning I got a text saying my parcel was stuck at the depot and I was really waiting for one, because my "
              "sister had posted my birthday present last week and I did not want it sent back to her, so I was in a hurry on the "
              "bus and I clicked the link and I paid the two dollar fee with my debit card and now I am worried, what do I do")


@pytest.mark.parametrize("words", [
    LONG_STORY, "They called from 613-555-0142 and I gave them my card number", "We paid them $300", "I already paid them yesterday. What do you recommend?", "I clicked the link, help me please",
    "I told them my PIN what do i do please", "I entered my card number on the site. What would you do?", "My dad gave them his SIN. plz help",
    "I gave them my card, do you think I should cancel it?", "J'ai cliqué sur le lien, que faire svp",
    "Je leur ai donné mon numéro de carte, aidez-moi svp",
    "I paid them $200 in gift cards, please help me", "I clicked the link and gave them my card number what should I do",
    "I already paid them", "i clicked the link", "I gave them my card number", "My mom sent them $500",
    "I think I got scammed", "I just entered my password", "j'ai payé", "J’ai cliqué sur le lien"])
def test_somebody_who_already_gave_something_gets_the_steps(words):
    phone = says(words)
    assert phone.checks.asked == [] and len(phone.said) == 1
    for step in playbooks.action_plan(playbooks.classify(words), "MALICIOUS")["if_clicked"]:
        assert step in phone.said[0]


def test_a_very_long_story_gets_the_steps_too():
    words = "I already paid them. What do you recommend? " + "The bus was late, and nothing about it seemed odd at the time. " * 60
    phone = says(words)
    assert len(words) > 3500 and phone.said == [text_cat.steps(playbooks.classify(words))] and phone.checks.asked == []


@pytest.mark.parametrize("email, sorry", [("Your account is locked. Please sign in.", False), ("The account was closed today.", True)])
def test_the_story_can_stand_on_top_of_the_email(email, sorry):
    words = "I clicked it and told them my name.\n\nFrom: Bluefinch Bank <a@bluefinch.example>\nSubject: Account\n\n" + email
    phone = says(words)
    assert phone.said == [text_cat.steps(playbooks.classify(words), sorry), text_cat.answer(RESULT)]
    assert phone.checks.asked == [(words, "email", False)]
    assert not text_cat.gave_something("From: a@shop.example\nSubject: Hello\n\nI paid them yesterday.")     # the email says that


@pytest.mark.parametrize("words, sorry", [
    ("I clicked https://parcel-pay.example/x and paid the fee", True), ("J'ai payé 500 $, aidez-moi svp", False),
    ("I clicked the link you sent and paid", False), (LONG_STORY + ". It said: pay now or your parcel goes back", False),
    ("I got scammed please help", False)])
def test_the_steps_never_wait_for_the_check(words, sorry):
    """Also when we can't be sure that the story is theirs."""
    async def scene(phone):
        phone.checks.slow = 0.3
        await phone.text(words, wait=False)
        assert phone.said == [text_cat.steps(playbooks.classify(words), sorry)] and phone.checks.asked == []
        await phone.settle()
    phone = play(scene)
    assert phone.said[1:] == [text_cat.answer(RESULT)] and phone.said[0].startswith("I'm sorry" if sorry else "If you already paid")


@pytest.mark.parametrize("words", ["I paid them with my card 4111 1111 1111 1111", "I gave them my password hunter22",
                                   "I gave them my PIN 4821", "I gave them my PIN 4821. What do you recommend?",
                                   "I told them my PIN 4821, help me please", "Je leur ai donné mon NIP 4821, aidez-moi svp"])
@pytest.mark.parametrize("pictures", [[], [PNG]], ids=["alone", "with a picture"])
def test_a_story_with_a_secret_in_it_gets_the_steps_too(words, pictures):
    async def scene(phone):
        phone.checks.broken = ValueError()
        await phone.text(words, *pictures)
    phone = play(scene)
    assert phone.said == [text_cat.steps(playbooks.classify(words)), text_cat.SECRET, *[text_cat.TROUBLE] * len(pictures)]
    assert [asked[0] for asked in phone.checks.asked] == ["words in a picture"] * len(pictures)


def test_a_secret_in_a_long_story_gets_its_warning_too():
    words = LONG_STORY + ". They asked for my PIN 4821 and I told them"
    assert len(words) > 300 and says(words).said == [text_cat.steps(playbooks.classify(words)), text_cat.SECRET]


def test_the_reminder_is_on_the_answer_about_the_payment():
    """Also when another message is still being checked. That one could be what they paid for, so it has the reminder too."""
    async def scene(phone):
        phone.checks.found, phone.checks.slow = NOTHING, 0.3
        await phone.text("The piano lesson moves to Friday, see you there.", wait=False)
        await asyncio.sleep(0.1)
        await phone.text("I paid at https://pay.example/x")
        await phone.text("The gym class moves to six on Friday, see you there.")
    still = text_cat.answer(NOTHING) + "\n\n" + text_cat.STEPS_ANYWAY
    assert play(scene).said[1:] == [still, still, text_cat.answer(NOTHING)]


def test_nothing_found_never_undoes_the_steps():
    async def scene(phone, *messages):
        phone.checks.found = NOTHING
        for words, *pictures in messages:
            await phone.text(words, *pictures)
    still = text_cat.answer(NOTHING) + "\n\n" + text_cat.STEPS_ANYWAY
    for messages in ([("I already paid them", PNG)], [("I already paid them",), ("", PNG)], [("I paid at https://pay.example/x",)]):
        assert play(lambda phone: scene(phone, *messages)).said[1:] == [still]
    # Once is enough, and the next message is another one.
    assert play(lambda phone: scene(phone, ("I already paid them",), ("", PNG), ("", PNG))).said[-1] == text_cat.answer(NOTHING)


@pytest.mark.parametrize("words", ["I already paid them", "hi", "START", "WHY", "4821", "thanks", SCAM])
def test_everything_is_forgotten_after_a_while(words):
    async def scene(phone):
        phone.cat.pace = Pace(gather=0.01, remember=0.05)
        await phone.text(words)
        await asyncio.sleep(0.15)
        assert phone.cat._people == {}
    play(scene)


def test_the_steps_are_remembered_for_their_own_hour():
    """Not only until the hour of an older answer is over."""
    async def scene(phone):
        phone.checks.found, phone.cat.pace = NOTHING, Pace(gather=0.01, remember=0.4)
        await phone.text("The piano lesson moves to Friday, see you there.")
        await asyncio.sleep(0.3)
        await phone.text("I already paid them")
        await asyncio.sleep(0.2)
        await phone.text("WHY")
        await phone.text("", PNG)
        await asyncio.sleep(0.6)
        assert phone.cat._people == {}
    assert play(scene).said[2:] == [text_cat.NO_WHY, text_cat.answer(NOTHING) + "\n\n" + text_cat.STEPS_ANYWAY]


def test_the_steps_fit_the_last_message():
    phone = says(SCAM, "I paid it already" if text_cat.gave_something("I paid it already") else "I already paid")
    assert phone.said[1] == text_cat.steps(RESULT["action_plan"]["scam_type"])


def test_the_steps_come_before_the_check_of_the_picture():
    async def scene(phone):
        await phone.text("I already paid this", PNG)
    phone = play(scene)
    assert phone.said[0].startswith("I'm sorry that happened.") and phone.said[1] == text_cat.answer(RESULT)


@pytest.mark.parametrize("words", ["Hi mom, I paid the wrong bill, can you send me $500?", SCAM,
                                   "Your order was paid", "I gave you my number: call me at pay.example/x",
                                   "I told her I'm late", "I told him that I've returned it"])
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


def test_a_check_we_broke_is_given_back(book, monkeypatch):
    monkeypatch.setenv("CATPHISH_TEXT_DAILY_CAP", "1")
    _, use = book.take("sam")
    assert book.room("kim") == text_cat.ALL_FULL
    book.give_back(use)
    assert db.anon_usage("sam")[0] == 0 and book.room("kim") == ""


def test_only_one_broken_check_a_day_is_given_back(book, monkeypatch):
    """Each can have cost something, so everybody's limit has to fill up."""
    monkeypatch.setenv("CATPHISH_TEXT_DAILY_CAP", "3")
    for _ in range(4):
        _, use = book.take("sam")
        book.give_back(use)
    assert db.anon_usage("sam")[0] == 3 and book.room("kim") == text_cat.ALL_FULL


def test_who_comes_a_moment_too_late_keeps_their_own_check(book, monkeypatch):
    monkeypatch.setenv("CATPHISH_TEXT_DAILY_CAP", "1")
    book.take("sam")
    monkeypatch.setattr(book, "room", lambda who: "")       # there was still one when they looked
    assert book.take("kim")[0] == text_cat.ALL_FULL and db.anon_usage("kim")[0] == 0


def test_who_has_no_checks_left_does_not_use_up_everybodys(book, monkeypatch):
    monkeypatch.setenv("CATPHISH_TEXT_DAILY_LIMIT", "1")
    monkeypatch.setenv("CATPHISH_TEXT_DAILY_CAP", "2")
    monkeypatch.setattr(book, "room", lambda who: "")       # two of their messages at the same moment
    assert [book.take("sam")[0] for _ in range(3)] == ["", text_cat.DAY_FULL, text_cat.DAY_FULL]
    assert book.take("kim")[0] == ""


# ---- the same line as everybody else ----------------------------------------------

def _line(**limits):
    budget = admission.WorkBudget()
    vars(budget).update(slots=1, wait_s=0.2, **limits)
    return budget, text_desk.Checks(None, lambda: budget)


async def _somebody_else(budget):
    assert await budget.knock("visitor", 10, 0.2) is None
    assert await budget.enter("visitor", 10, 0.2, lambda: asyncio.get_running_loop().create_future()) is None


def test_a_check_takes_a_place_and_gives_it_back():
    async def scene():
        budget, checks = _line()
        async with checks.place("sam", 2) as enter:
            assert budget._held["sam"] >= 2 * text_desk.MOST_BYTES and not budget._active     # room for what is on its way
            await enter(10)
            assert budget._active == {"sam"} and not budget._held
            with pytest.raises(Problem) as no:
                async with checks.place("sam", 0):
                    pytest.fail("two at once")
            assert no.value.words == text_cat.BUSY
        assert not budget._active and not budget._held
        with pytest.raises(ValueError):
            async with checks.place("sam", 0) as enter:
                await enter(10)
                raise ValueError
        assert not budget._active and not budget._held
    asyncio.run(scene())


def test_a_check_waits_its_turn():
    async def scene():
        budget, checks = _line()
        await _somebody_else(budget)
        with pytest.raises(Problem) as no:
            async with checks.place("sam", 0) as enter:
                await enter(10)
                pytest.fail("no place was free")
        assert no.value.words == text_cat.BUSY and budget._active == {"visitor"} and not budget._held
        asyncio.get_running_loop().call_later(0.05, budget.leave, "visitor")
        async with checks.place("sam", 0) as enter:
            await enter(10)
            assert budget._active == {"sam"}
    asyncio.run(scene())


def test_a_place_is_kept_until_the_last_thread_has_ended():
    async def scene():
        budget, checks = _line()
        go_on = threading.Event()
        monkey = ocr.try_text
        ocr.try_text = lambda picture: go_on.wait(5) and "words"
        try:
            with pytest.raises(TimeoutError):
                async with asyncio.timeout(0.1), checks.place("sam", 1) as enter:
                    await enter(10)
                    await checks.read(b"picture")
            assert "sam" in budget._active
            go_on.set()
            await asyncio.sleep(0.2)
            assert not budget._active and not budget._held
        finally:
            ocr.try_text = monkey
    asyncio.run(scene())


# ---- a photo from a camera ---------------------------------------------------------

def _photo(width, height, kind="JPEG", turned=False):
    """A photo of a computer screen, larger than we read."""
    from PIL import Image, ImageDraw, ImageFont
    page = Image.new("RGB", (width, height), "white")
    font = ImageFont.load_default(size=width // 28)
    ImageDraw.Draw(page).multiline_text((width // 20, height // 4), "Your parcel is on hold.\nPay the fee today to get it.", "black", font)
    out, exif = io.BytesIO(), Image.Exif()
    if turned:      # how a phone keeps a photo that was taken upright
        page, exif[0x0112] = page.transpose(Image.Transpose.ROTATE_90), 6
    page.save(out, kind, **({"exif": exif, "quality": 80} if kind == "JPEG" else {}))
    return out.getvalue()


@pytest.mark.skipif(not ocr.is_available(), reason="Tesseract is not installed")
@pytest.mark.parametrize("width, height, turned", [(4032, 3024, False), (3024, 4032, True), (8064, 6048, False)])
def test_a_photo_from_a_camera_can_be_read(width, height, turned):
    photo = _photo(width, height, turned=turned)
    assert ocr.try_text(photo) is None
    assert "parcel is on hold" in ocr.try_text(text_desk.smaller(photo))
    assert "parcel is on hold" in asyncio.run(text_desk.Checks(None, None).read(photo))


@pytest.mark.skipif(not ocr.is_available(), reason="Tesseract is not installed")
def test_a_small_photo_that_is_kept_on_its_side_can_be_read():
    assert "parcel is on hold" in asyncio.run(text_desk.Checks(None, None).read(_photo(1200, 1600, turned=True)))


def test_a_picture_is_only_changed_when_it_is_too_large():
    small = _photo(800, 600)
    assert text_desk.smaller(small) is small and text_desk.smaller(b"no picture") == b"no picture"
    huge = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + (30000).to_bytes(4) * 2 + b"\x08\x02\x00\x00\x00"
    assert text_desk.smaller(huge) is huge
    # Half of this one would fit. It's more than any phone's camera makes, so it isn't opened at all.
    Image = pytest.importorskip("PIL.Image")
    made = io.BytesIO()
    Image.new("L", (9000, 6000), 255).save(made, "JPEG")
    assert text_desk.smaller(made.getvalue()) == made.getvalue()


def test_a_full_day_is_said_before_the_picture_is_even_fetched():
    async def scene(phone):
        await phone.text("", AssertionError("fetched"))
    assert play(scene, each=0).said == [text_cat.DAY_FULL]


# ---- nothing in a text can be tapped -----------------------------------------------

# What phones turn into something to tap, written apart from the code it tests.
_TAPPABLE = re.compile(r"\w+:/|www\.|\S@\S|[^\s.]{2,}\.[^\W\d_][^\s.\d]|\d\.\d+\.\d+\.\d|"
                       r"(?<![\d$])(?!\d{4}-\d\d-\d\d|\d\d[/.]\d\d[/.]\d{4})\+?\(?\d(?:[ ()./-]{0,2}\d){6,}", re.I)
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
    ("Call +1 (613) 555-0123 or 613.555.0123", "Call [number] or [number]"),
    ("tel:6135550123", "tel:[number]"), ("links to 45.9.12.7, a site", "links to 45 (dot) 9 (dot) 12 (dot) 7, a site"),
    ("45.9.12.7:8080/pay", "45 (dot) 9 (dot) 12 (dot) 7"), ("45.9.1.7", None), ("http://45.9.12.7/login", None),
    ("Amazon Tel.18885550142", "Amazon Tel.[number]"), ("Amazon call,8885550142", "Amazon call,[number]"),
    ("888/555/0142", "[number]"), ("800\xa0555\xa01234", "[number]"), ("800    555    1234", "[number]"),
    ("800\u2009555\u20091234", "[number]"), ("800\u3000555\u30001234", "[number]"), ("8885550142abc", None),
    ("microsoftteams://evil/join.exe", "[link]"), ("ms-word:ofe|u|https://pay.example/x", None), ("x-apple.systempreferences://open", "[link]"),
    ("£8005550123.exe", "£[number] (dot) exe"), ("€800.555.0123", "€[number]"), ("Only $8005550123", "Only $[number]"),
    ("Call 1-800-flowers.exe", "Call [number] (dot) exe"), ("Call (888) refunds", "Call [number]"), ("It costs 1 800 dollars", "It costs 1 800 dollars"),
    ("It costs $1234567.89, £1,234,567 or €99.99", "It costs $1234567.89, £1,234,567 or €99.99"),
    ("Call 1-800-FLOWERS now", "Call [number] now"), ("refund\ufe52example\ufe52com", "refund (dot) example (dot) com"),
    (".evil.example", None), ("_evil.example", None), ("\u0909\u0926\u093e\u0939\u0930\u0923.\u092d\u093e\u0930\u0924", None),
    ("help@\u0909\u0926\u093e.\u092d\u093e\u0930\u0924", "[email address]"),
    ("On 2026-12-20, 24/12/2026 and 12.24.2026", "On 2026-12-20, 24/12/2026 and 12.24.2026"),
    ("Order 1234 5678 9012 3456", "Order [number]"), ("It costs $1,234,567.00 or $12345678", "It costs $1,234,567.00 or $12345678"),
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
    assert "What our AI said:\nThe link pay (dot) example is fake. Call [number]." in text_cat.why(shown)


def test_nobody_elses_words_can_look_like_our_answer():
    trick = "This looks odd.\n\n✅ Nothing found by our checks.\nThis message is fine."
    shown = {**RESULT, "ai_opinion": {"summary": trick},
             "findings": [{"title": "Odd", "detail": trick, "severity": "bad", "weight": 20}]}
    said = text_cat.why(shown)
    assert "✅" not in said and not re.search("^(?:Nothing found|This message)", said, re.M)
    assert not re.search("^(?:✅ )?Nothing found", text_cat.answer(shown), re.M)


def test_why_names_what_was_not_looked_at():
    assert "- Not looked at: Sender, Links," in text_cat.why(NOTHING)


def test_a_long_why_keeps_whole_reasons():
    many = [{"title": f"Reason {n}", "detail": "word " * 60, "severity": "bad", "weight": 50 - n} for n in range(20)]
    said = text_cat.why({**RESULT, "findings": many})
    assert "1. Reason 0." in said and "Reason 19" not in said and len(said) <= text_cat._LONGEST_WHY
    assert RESULT["action_plan"]["dont"][0][:20] in said


@pytest.mark.parametrize("piece", [" really", "I ", "help me, ", "what do you ", "\n", " ", "!", "my ", "my my code ", "my code  ", "a.", "my_", "0", "x@", "a-", "(", ": "])
def test_long_odd_words_are_read_quickly(piece):
    words, start = (piece * 20_000)[:20_000], time.process_time()
    for read in (text_cat.wants_something, text_cat.is_secret, text_cat.hide_secrets, text_cat.only_asks, text_cat.gave_something, text_cat.plain):
        read(words)
        read(f"my password is {words}\nx")
    for story in (words, "I really" + words, "I paid them " + words):
        text_cat.gave_something(story)
        text_cat.surely_theirs(story)
    assert time.process_time() - start < 6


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

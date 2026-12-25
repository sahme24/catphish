"""Text the cat: random conversations, on a clock that never waits, and what has
to be true in every one of them. All messages are invented, and nothing is
really checked."""

import asyncio
import functools
import random
import re
import selectors
from contextlib import asynccontextmanager

import pytest

from threadline import outcome, playbooks, text_cat

PNG = b"\x89PNG\r\n\x1a\n"
NOTHING, SCAM = outcome.NOTHING_FOUND, outcome.LIKELY_SCAM
DAY = "It was a long day and nothing about it seemed odd to me at the time. "

# What a person sends, and how many pictures come with it. {n} makes each its own.
MESSAGES = {
    "scam": ("Your parcel m{n} is on hold. Pay $1.45 today: https://parcel-pay.example/m{n}", 0),
    "ordinary": ("The gym class m{n} moves to six on Friday, see you there.", 0),
    "paid": ("I paid them.", 0), "paid, long": ("I paid them. " + DAY * 30, 0),
    "paid at a link": ("I paid at https://pay-m{n}.example/x", 0),
    "clicked in an email": ("I clicked it and told them my name.\n\nFrom: Bank m{n} <a@bank.example>\nSubject: Closed\n\nIt is closed.", 0),
    "gave a PIN": ("I gave them my PIN 4821. What do you recommend?", 0), "gave a PIN, long": ("I gave them my PIN 4821. " + DAY * 4, 0),
    "a password": ("my password is Tiger4821", 0), "a card in a message": ("They want my card 4111 1111 1111 1111 at https://form-m{n}.example/x", 0),
    "question": ("is this real?", 0), "why": ("WHY", 0), "thanks": ("thanks", 0), "hello": ("hi", 0), "one word": ("Piano", 0),
    "picture": ("", 1), "pictures": ("", 3), "too many pictures": ("", 5), "picture and question": ("is this real?", 1),
    "STOP": ("STOP", 0), "START": ("START", 0)}
STORIES = {"paid", "paid, long", "paid at a link", "clicked in an email", "gave a PIN", "gave a PIN, long"}
SECRETS = {"gave a PIN", "gave a PIN, long", "a password"}


class Clock(selectors.DefaultSelector):
    """Where the event loop would wait, the time jumps to the next thing to do."""
    now = 1000.0

    def select(self, timeout=None):
        self.now += timeout or 0
        return super().select(0)


def shown(key: str, tag: int) -> dict:
    """What a check gives back, with a number to know it by."""
    signs = [{"title": "A sign", "detail": f"Check {tag}.", "severity": "bad", "weight": 50, "category": "text"}] * (key == SCAM)
    return {"outcome": {"key": key, "tone": "ok", "label": outcome.LABELS[key], "advice": f"{outcome.ADVICE[key]} Check {tag}."},
            "findings": signs, "checks": [{"name": "Words", "detail": f"Check {tag}.", "status": "ok"}],
            "action_plan": playbooks.action_plan("unknown", playbooks.MALICIOUS if signs else key)}


class Chat:
    """One conversation. The person writes at random moments, everything takes a
    random time, and some of it fails."""

    def __init__(self, seed: int):
        self.random, self.log, self.wrong = random.Random(seed), [], []
        self.standing_, self.taken, self.done, self.quiet, self.owed = self.random.choice(("met", "")), 0, 0, False, None

    # -- what the cat needs --
    def standing(self, who): return self.standing_
    def note(self, who, standing): self.standing_ = standing
    def room(self, who): return ""
    def give_back(self, use): self.taken -= 1
    async def card(self): pass
    async def typing(self): await self.wait(0, 0.2)

    def take(self, who):
        self.taken += 1
        return "", self.taken

    @asynccontextmanager
    async def place(self, who, pictures):
        if self.random.random() < 0.04:
            raise text_cat.Problem(text_cat.BUSY)
        yield lambda size: asyncio.sleep(0)

    async def read(self, picture):
        return self.random.choice(("Your parcel is on hold", "See you on Friday at the gym", "See you on Friday at the gym", "", None))

    async def check(self, words, kind, from_picture):
        tag = sum(what == "check" for what, *_ in self.log) + 1
        self.log.append(("check", tag, self.loop.time()))
        self.expect("4821" not in words and "4111" not in words, "a secret went into a check")
        await self.wait(0.1, 2, 9, 40, 200)
        if self.random.random() < 0.06:
            raise ValueError
        self.done += 1
        self.log.append(("checked", tag, words))
        return shown(SCAM if "parcel" in words else NOTHING, tag)

    async def say(self, words):
        await self.wait(0, 0.1, 0.4)
        self.expect(not self.quiet, "it spoke after STOP")
        self.log.append(("said", words, self.loop.time()))
        number = re.search(r"Check (\d+)\.", words)
        if words.startswith("What I "):
            last = [tag for what, tag, _ in self.log if what == "checked"][-1]
            self.expect(int(number[1]) == last, "WHY was about an older message")
        elif number and self.owed is not None and self.loop.time() - self.owed < 3500:     # it's forgotten after an hour
            began = next(when for what, tag, when in self.log if what == "check" and tag == int(number[1]))
            if words.startswith(outcome.LABELS[NOTHING]):
                self.expect(text_cat.STEPS_ANYWAY in words or began < self.owed, "nothing found, and no word about the steps")
            if began >= self.owed:
                self.owed = None
        elif words == text_cat.OR_THEIRS:
            self.owed = None

    # -- what the person does --
    async def wait(self, *seconds): await asyncio.sleep(self.random.choice(seconds))

    def expect(self, kept: bool, broken: str):
        if not kept:
            self.wrong.append(broken)

    async def picture(self, arrives: bool):
        await self.wait(0, 0.3, 3)
        if not arrives:
            raise text_cat.Problem(text_cat.NO_PICTURE)
        return PNG

    async def send(self, n: int):
        kind = self.random.choice(list(MESSAGES))
        words, pictures = MESSAGES[kind]
        self.log.append(("wrote", kind, self.loop.time()))
        if kind == "START":
            self.quiet = False
        elif kind in STORIES and not self.quiet and self.standing_ != "stopped":
            self.owed = self.loop.time()
        before, quiet = len(self.log), self.quiet
        await self.cat.hear("sam", words.format(n=n), [functools.partial(self.picture, self.random.random() > 0.1) for _ in range(pictures)], self)
        said = [words for what, words, _ in self.log[before:] if what == "said"]
        if kind == "STOP":
            self.quiet, self.owed = True, None
        elif not (quiet or self.quiet):
            self.expect(kind not in STORIES or any("o this now:" in words for words in said), f"no first steps: {kind}")
            self.expect(kind not in SECRETS or text_cat.SECRET in said, f"no word about the secret: {kind}")

    async def talk(self):
        self.cat = text_cat.Cat(self, self)
        for n in range(self.random.randint(2, 9)):      # each waits for the one before, like a person who reads
            await self.send(n)
            await self.wait(0, 0.5, 2, 4, 9, 30, 200, 4000)
        while jobs := self.cat.busy():
            await asyncio.wait(jobs)
        await asyncio.sleep(1)
        last = max(i for i, (what, *_) in enumerate(self.log) if what == "wrote")
        self.expect(self.quiet or any(what == "said" for what, *_ in self.log[last:]), "the last message got no answer")
        self.expect(self.taken == self.done, "not the finished checks were counted")
        await asyncio.sleep(3601)
        self.expect(not self.cat._people, "still remembered after an hour")

    def run(self) -> list[str]:
        clock = Clock()
        self.loop = asyncio.SelectorEventLoop(clock)
        self.loop.time = lambda: clock.now
        try:
            self.loop.run_until_complete(self.talk())
        finally:
            self.loop.close()
        return self.wrong


@pytest.mark.parametrize("part", range(4))
def test_every_promise_is_kept_in_every_conversation(part, monkeypatch):
    async def at_once(call, *args):
        await asyncio.sleep(0)
        return call(*args)
    monkeypatch.setattr(asyncio, "to_thread", at_once)
    for seed in range(part * 200, part * 200 + 200):
        chat = Chat(seed)
        assert not chat.run(), (seed, *chat.log)

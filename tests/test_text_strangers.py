"""The scripted first text of a stranger who wants to chat, and honest first texts that sound alike. All invented."""

import time

import pytest

from threadline.sms import scan_sms

TITLE = "Stranger who wants to chat"


def warned(text: str) -> bool:
    found = scan_sms(text, offline=True)
    return found.score >= 20 and any(f.title == TITLE for f in found.findings)


SCRIPTED = """
Hi, I was cleaning up my contacts and found your number. I can't remember who you are. Do we know each other?
I saw this number while tidying my phone book and there was no name on it. Who is using this number?
Hello, your number is in my address book but I don't remember how we met. I'm Nina, and you?
Hello, I noticed your number in my contact list but there is no note. Could you tell me who you are?
Good afternoon. I was checking my phone and saw your contact, may I know your name?
I'm sorry to disturb you, why is your number in my address book? Do we know each other?
Your number has been in my contacts for ages. May I know who you are? My name is Chloe
I was browsing through my contacts and yours looked unfamiliar. Have we met?
I have your number saved in my phone, but I don't remember how we met.
Hi, are we friends? I see you in my contact list but can't recall you. My name is Joanna
Hi, it's Vicky, do you still remember me?
Hello, are you Mr. Wong? I'm Anna, do you still remember me?
I am reorganizing my phone book and I forgot who you are, could you remind me?
Hi, I just saw your number, but I can't remember who you are. Could you tell me?
Good morning, I have your number but no name. Do we know each other?
I'm sorry, I checked and the number was wrong. You were so patient, maybe we could start a friendship? I'm Elsa
Sorry, I mistook you for my riding instructor. I'm Claire, may I ask where are you from?
Oh sorry, wrong person. Maybe it's fate that we met this way. Can we be friends?
Sorry, I got the wrong number. You seem like a nice person. I'm Emily, what about you?
Hi, I'm Tina. I got the wrong contact from my friend, but maybe we are meant to meet. Can we become friends?
Hi, I'm Vivian. A friend gave me your number and said you're a kind person. Can I get to know you?
Hello, my assistant sent me your contact by mistake. I'm Iris, where are you from?
Hello, I'm Lily, I just moved here from Singapore and want to make new friends. Where are you from?
""".strip().splitlines()

# They say where you know them from, how they got the number, or what they need. Or the mistake was yours.
HONEST = """
New phone, who's this?
Hi, I lost my phone and all my contacts. Who is this?
Who is this? I don't recognize the number
Sorry I don't have this number saved, who is this?
I see your number in my call history, who is this?
Hi, I found your number written on a sticky note, who is this?
Do I know you? Your number isn't in my contacts
Are you in my contacts? I just got this phone and don't recognize anybody
Who are you? You are in my contacts as Pete W
I went through my contacts and I don't know who this is, did we work together at the bakery?
Hey, I found your number in my contacts from the 2019 trip! It's Kate, how have you been?
I found this number on a napkin, who is it?
I got your number at the bake sale, who is making the pies?
We found your number in the lost wallet. Who are you and where can we drop it off?
Hi, I got this number when I switched carriers. Who are you looking for?
Do you have this number for Kim? I don't remember if she changed it
I saved your number but forgot who was selling the stroller, was it you?
Hello! I found you in the parent contact list, I'm Noah's dad. Can we set up a play date?
Hi, a colleague shared your number, I'm Zoe and I'd like to know what's your name for the badge?
Can we be friends on Snap? This is Zack from math
Hi Joe, going through my contacts to send holiday cards. Can you send me your address? Love, Pat
I found your contact in my phone, we did a group project in second year. How are you doing?
I don't remember who this is, sorry! Remind me?
Do you remember me? It's Nora from Lincoln Elementary, you taught me in grade 3!
Hey, do you remember me? It's Chris, we shared a cab from the airport in Lisbon
Hi Anna, do you still remember me? This is Miss Clarke, I had you in kindergarten
Hi Karen, this is Lucy. We met at the golf club last month and swapped numbers. Don't you remember me?
Hey it's Mel, did you forget about me? I'm waiting outside
Sorry, I think I have the wrong number, I was trying to reach my dentist
Hi there! Sorry, wrong number. I'm Beth, I was trying to text my sister. Nice to meet you anyway, have a good one
You texted the wrong number. I'm Kelly, but nice to meet you!
Wrong number, my name is Ruth and I don't know any David. Nice to meet you though!
Hi, I'm Raj. Priya gave me your number, she said you give guitar lessons. Do you have space on weekends?
Hello, my colleague gave me your number. I'm Peter from Hill Plumbing, nice to meet you. When can I come and look at the sink?
Hi! My friend Sarah gave me your number, I'm Tom. She thought we would get along, would you like to get coffee?
Hi, I just moved to Halifax and I'd like to get to know you all, see you at the book club
Hi! I'm Eva, I just moved in next door. Would love to be friends, our kids are the same age
Hi, I'm Nadia, your new roommate from the housing office list. Nice to meet you! Where are you from?
Hi, I'm Sam, we matched on Hinge. Nice to meet you! Where are you from?
Hey, this is Ben from the gym, nice to meet you today! Here's my number
Hey, it's Tom, long time no see! I'm in town this weekend, want to grab a beer?
Hi Dana, it's Lee. Are we still on for lunch on Friday?
Hi, how are you?
Bonjour, je viens de changer de num\u00e9ro, c'est qui?
""".strip().splitlines()


@pytest.mark.parametrize("text", SCRIPTED)
def test_a_stranger_who_follows_the_script_gets_a_warning(text):
    assert warned(text)


@pytest.mark.parametrize("text", HONEST)
def test_an_honest_first_text_gets_none(text):
    assert scan_sms(text, offline=True).score < 20


def test_the_clock_on_a_screenshot_is_no_plan_for_today():
    assert warned("Today 9:41 AM\nHello, I found your number while clearing my contacts. Who is this?")


def test_someone_who_got_such_a_text_and_asks_about_it_is_left_alone():
    assert not warned("Someone texted me: I found your number in my contacts, who are you? Is this a scam?")


def test_long_and_repeated_words_stay_quick():
    start = time.perf_counter()
    for piece in ("your number in my ", "wrong number sorry ", "do you remember ", "my friend gave ", "I'm Anna ", "let's be ", "in the a b "):
        scan_sms(piece * 200, offline=True)
        scan_sms(piece * 30, offline=True)
    assert time.perf_counter() - start < 8

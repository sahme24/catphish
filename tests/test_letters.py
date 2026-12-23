"""Scams that are only a letter, and the ordinary mail that sounds like them. Every message is invented."""

import pytest
from growth import growth
from test_email_scams import mail

from threadline.letters import letter_findings
from threadline.parser import parse_email
from threadline.scanner import SUSPICIOUS_AT, scan

UNPROVEN = {"Authentication-Results": ""}
# Name: (sender, body, the warning it must get)
SCAMS = {
    "gift cards from the boss": (
        "Priya Shah <ceo.desk41@gmail.com>", "Hi Sam, I need you to get some gift cards for our clients today. I'll reimburse you. Let me know how soon "
        "you can do it.", "gift cards"),
    "gift cards for a niece": (
        "Nina Cole <nina.cole88@outlook.com>", "Sorry to bother you. I need to get an Amazon gift card for my niece who is in the hospital with cancer. It's her "
        "birthday today and I promised, but I can't do this now because I'm traveling. Could you get it from any store around you? I'll pay you back.", "gift cards"),
    "gift cards from the priest": (
        "Father Mark <pastor.mark.office@gmail.com>", "Hello, I need a favor from you. I want to surprise some of the volunteers with iTunes gift cards. Keep it "
        "between us until they get it. I can't talk right now, I'm in a meeting. Can you buy them and email me the pictures of the back?", "gift cards"),
    "at your desk": (
        "Dana Reyes <dana.reyes.ceo@outlook.com>", "Are you at your desk? I need you to run a quick task for me. I'm going into a conference call, so just reply "
        "here.", "Vague favour"),
    "send me your number": (
        "Prof. Lee <prof.lee.dept@gmail.com>", "Hi, are you available? I have a request for you. I can't take calls at the moment. Send me your cell phone number so "
        "I can text you.", "Vague favour"),
    "wire before noon": (
        "Mark Boyd <mark.boyd@mail-corp.example>", "Are you in the office? I need you to process a wire transfer for a vendor before noon. I'm in a board meeting and "
        "can't talk.", "Vague favour"),
    "salary to a new bank": (
        "Alex Morgan <a.morgan@personal.example>", "Hello, I recently switched banks and I'd like my salary paid into my new account from this month. Can you tell me "
        "what details you need?", "salary"),
    "direct deposit": (
        "Alex Morgan <alex.m.morgan@yahoo.com>", "Good morning, please can you update my direct deposit details? My old account is closed. Will the change be "
        "effective for the next pay date?", "salary"),
    "video of you": (
        "Anonymous <kx92@some-host.example>", "Hello. I've got access to your operating system through a trojan you downloaded. I recorded a video of you. If you want "
        "me to delete it, transfer 1200 USD in bitcoin to the address below. Otherwise your friends, relatives and colleagues will see everything.", "Blackmail"),
    "hacked device": (
        "Your Account <you@home.example>", "Your device was hacked. We have full control of your camera and your messages. Pay $700 in BTC within 2 days or we will "
        "send the footage to everyone in your contact list.", "Blackmail"),
    "easy job": (
        "Career Desk <career.desk551@gmail.com>", "Hello, we are hiring remote product reviewers. You earn $200 to $500 daily for 40 minutes of simple tasks. No "
        "experience needed. Add our manager on Telegram @reviewpay to start.", "Easy job"),
    "job with a check first": (
        "HR Office <hr.office.northbay@gmail.com>", "Congratulations, you got the position of remote data entry clerk. We will mail you a check to buy the equipment "
        "and software for your home office from our vendor. Deposit it and send me a photo of the receipt.", "check first"),
    "campus assistant": (
        "Dr. Omar Lind <dr.omarlind@outlook.com>", "I am looking for a student for the position of personal assistant. It's 2 to 3 hours and pays $400 weekly. If "
        "you're interested, contact me with your alternate email address (not the school one) and phone number.", "other email address"),
    "investment tip": (
        "Clara West <clara.west.trade@gmail.com>", "I invested $500 in bitcoin with my account manager and made $6,200 in one week. Profits are guaranteed. Write to "
        "him on WhatsApp +1 415 555 0133 and tell him I sent you.", "Investment tip"),
    "cheap loan": (
        "Quick Funds <quickfunds.loans@gmail.com>", "Do you need a loan? We offer loans at 3% interest rate with no credit check. Reply with your full names, amount "
        "needed, duration, monthly income and phone number.", "Loan offer"),
    "pays too much": (
        "Peter Hall <peter.hall.buyer@gmail.com>", "I'm interested in your sofa. I'm out of town for work so I'll mail you a certified check. It will include the "
        "money for the movers. Once it clears, take your money and send the rest to the movers who will pick it up.", "Pays too much"),
    "rental nobody can show": (
        "Anna Berg <anna.berg.home@gmail.com>", "The apartment is still available. I've been transferred to Norway for work, so I can't show it in person. Once you "
        "pay the deposit and the first month I will send the keys and the lease by DHL.", "Rental"),
    "free piano": (
        "Linda Moss <linda.moss.home@gmail.com>", "I'm giving away my late husband's Yamaha baby grand piano to a loving home. It is with a moving company now, so "
        "you'd only pay for the delivery. Let me know if you or someone you know would like it.", "piano"),
    "robbed on a trip": (
        "Robert King <robert.king@home.example>", "I hope you get this in time. I'm on a trip to Manila and I was robbed at gunpoint last night, they took my wallet "
        "and phone. The embassy is helping but I need to pay the hotel bill before my flight. Can you lend me $1,800? I'll pay you back.", "stuck"),
    "repair plan": (
        "Order Desk <k.palmer2210@gmail.com>", "Invoice GS-88213. Geek Squad Total Protection, 1 year. Amount: $449.00. To cancel or ask for a refund call our "
        "helpdesk +1 (805) 372-1190.", "Renewal notice"),
    "antivirus renewed": (
        "Dana Reyes <dana.reyes@mail.example>", "Your Norton subscription renewed for $399.99. If you did not authorize this charge call +1 (888) 555-0134 to cancel "
        "and get a refund.", "number to call"),
}
FINE = {
    "gift card for an aunt": ("Nina Cole <nina.cole88@gmail.com>", "Can you pick up a gift card for Aunt Rosa's birthday? $50 is fine. I'll pay you back on Friday."),
    "gift cards at the desk": ("Lena Ortiz <lena@brightworks.example>", "Hi all, the holiday gift cards for the team are at the front desk. Pick yours up before Friday."),
    "raffle prizes": ("Hill Choir <hello@hillchoir.example>", "Would you like to help with our raffle? We need prizes such as gift cards or books for the volunteers. "
                      "Bring them on Sunday."),
    "help with a couch": ("Jo Park <jo.park@gmail.com>", "Hey! Are you free Saturday? I need a favour, can you help me move a couch? In meetings all day so text me."),
    "slides at three": ("Sam Hill <sam.hill@brightworks.example>", "Are you available at 3 pm today? I'd like to go over the slides before the board meeting."),
    "receipts": ("Omar Lind <omar.lind@brightworks.example>", "Please send your receipts today. We'll reimburse you for the client dinner with the next payroll. Any "
                 "questions, I'm in a meeting until 4."),
    "payroll portal": ("HR <hr@brightworks.example>", "Reminder: to change your direct deposit, sign in to the payroll portal and update your bank account before the 20th."),
    "payday": ("Payroll <payroll@brightworks.example>", "Your salary for December was paid today. Your pay slip is in the portal. Questions? Reply to this email."),
    "job with an interview": ("Maple Books <jobs@maplebooks.example>", "Thanks for applying for the part-time bookseller position. The pay is $19 per hour, about 15 hours a "
                              "week. Are you free for an interview on Tuesday at 2 pm?"),
    "student job": ("Career Office <careers@northbay-college.example>", "The library is hiring two student assistants for the winter term. Pay is $18 an hour. Apply on the "
                    "student portal by January 5."),
    "babysitting": ("Tara Nolan <tara.nolan@gmail.com>", "Hi, are you still looking for babysitting work? We pay $20 an hour and need someone every Tuesday. You can reach me on "
                    "WhatsApp at 613 555 0144."),
    "flat with a viewing": ("Ines Costa <ines.costa@gmail.com>", "The apartment is free from March 1. The deposit is one month's rent. I can show it on Saturday at 11, and you "
                            "get the keys when we sign the lease."),
    "sister shows the flat": ("Ines Costa <ines.costa@gmail.com>", "I'm out of town this week, so my sister Marta will show you the apartment on Friday and hand you the keys. The "
                              "deposit is due when you sign."),
    "piano lesson": ("Oak Street Music <hello@oakstreetmusic.example>", "Free trial lesson for piano this month. We moved to a new home on Oak Street. Delivery of rental "
                     "instruments is included."),
    "old piano": ("Greg Tan <greg.tan@gmail.com>", "We're giving away our old piano for free. You'd need to bring movers, it's on the second floor. Come and try it this weekend."),
    "sofa for cash": ("Peter Hall <peter.hall@gmail.com>", "I'll take the sofa for $200. Can I come by tomorrow at 6 with cash? My brother has a van."),
    "stolen wallet": ("Mia Chen <mia.chen@gmail.com>", "What a trip. Someone stole my wallet at the hotel in Rome, but the police found it. Flight home is tomorrow, dinner on "
                      "Sunday?"),
    "car loan": ("Northbay Credit Union <news@northbaycu.example>", "Your car loan rate is 5.9%. Your next payment of $312 is due on January 3. Sign in to see your loan."),
    "crypto news": ("Coin Weekly <news@coinweekly.example>", "Bitcoin made a 12% return this month. Three experts explain what traders expect. Join our Telegram channel for daily "
                    "news."),
    "cancelled a plan": ("Jo Park <jo.park@gmail.com>", "I called Geek Squad at 1-800-433-5778 and they gave me a refund of $199. You can cancel Norton the same way."),
}


def titles(sender, body, extra=UNPROVEN, html=False, subject="Hello"):
    return [(f.title, f.weight) for f in scan(mail(sender, subject, body, extra, html), offline=True).findings if f.weight]


@pytest.mark.parametrize("html", [False, True], ids=["text", "html"])
@pytest.mark.parametrize("name", SCAMS)
def test_a_letter_that_is_a_scam(name, html):
    sender, body, title = SCAMS[name]
    case = scan(mail(sender, "Hello", body, UNPROVEN, html), offline=True)
    assert any(title in f.title for f in case.findings if f.weight), titles(sender, body)
    assert case.score >= SUSPICIOUS_AT


@pytest.mark.parametrize("html", [False, True], ids=["text", "html"])
@pytest.mark.parametrize("name", FINE)
def test_an_ordinary_letter(name, html):
    sender, body = FINE[name]
    case = scan(mail(sender, "Hello", body, UNPROVEN, html), offline=True)
    assert case.score < SUSPICIOUS_AT, titles(sender, body)


@pytest.mark.parametrize("name", ["gift cards from the boss", "at your desk", "salary to a new bank"])
def test_a_colleague_may_ask_what_a_stranger_may_not(name):
    body = SCAMS[name][1]
    own, other = "Priya Shah <priya@home.example>", "Priya Shah <priya@elsewhere.example>"      # it is sent to sam@home.example
    assert titles(own, body, None) == []
    assert titles(own, body, {"Authentication-Results": "mx.home.example; spf=fail; dkim=none; dmarc=fail header.from=home.example"})
    assert titles(other, body, None)


def test_news_about_blackmail_is_not_blackmail():
    body = ('Residents report emails that say "I recorded you through your webcam" and ask for $900 in Bitcoin, or the video goes to all your contacts. This is a '
            "well-known phishing scam. Don't pay. Delete the email.")
    assert scan(mail("Northbay Police <news@northbay-police.example>", "Warning", body), offline=True).score <= SUSPICIOUS_AT


def test_a_newsletter_is_not_a_letter():
    body = SCAMS["easy job"][1]
    assert letter_findings(parse_email(mail("Jobs <news@jobs.example>", "Hello", body)))
    assert not letter_findings(parse_email(mail("Jobs <news@jobs.example>", "Hello", body + "\n\nUnsubscribe")))
    assert not letter_findings(parse_email(mail("Jobs <news@jobs.example>", "Hello", body + "\n\n" + "Another story about work. " * 120)))


HARD = ["i need you ", "can you get ", "gift card ", "my salary ", "new account ", "send the rest ", "$ 1", "1 usd ", "keys ", "check ", "i have ", "your ", "bitcoin ",
        "job ", "per day ", "are you ", "for me ", "loan ", "bc1", "x", "-", "a.b.c."]


@pytest.mark.parametrize("piece", HARD)
def test_long_letters_are_read_in_time(piece):
    def read(body):
        letter_findings(parse_email(mail("Lucky <a@oakbakery.example>", "Hello", body, UNPROVEN)))
    short = (piece * 1000)[:900]
    assert growth(read, short, (piece * 8000)[:7200]) < 4

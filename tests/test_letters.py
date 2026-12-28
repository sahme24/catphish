"""Scams that are only a letter, and the ordinary mail that sounds like them. Every message is invented."""

from dataclasses import replace

import pytest
from growth import growth
from test_email_scams import mail

from threadline.letters import _proven_site, letter_findings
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
    "gift cards as a contribution": (
        "Rev. Paul Dean <rev.paul.dean@gmail.com>", "I want to do something for women with cancer at the hospital. As my contribution I need to get some Steam gift cards for them, but I "
        "can't do this now because I'm traveling. Can you get them today? I'll pay you back.", "gift cards"),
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
        "and phone. The embassy is helping but I need to pay the hotel bill before my flight. Can you lend me $1,800? I'll pay you back.", "trouble"),
    "gift cards in broken English": (
        "Director <director.office01@gmail.com>", "good morning. i want you make purchase of steam wallet card for me, 4 pieces 100 each. it is for staff surprise "
        "so dont tell anyone. send the codes here when done. i am in meeting", "gift cards"),
    "a discreet request": (
        "Pastor John Mercer <pastorjmercer@outlook.com>", "Blessings to you. Are you free at the moment? Kindly send me your cell number, I have a request I need you "
        "to help with discreetly.", "Vague favour"),
    "salary paid elsewhere": (
        "Kwame Boateng <kboateng.work@gmail.com>", "Good day Grace, I want my salary to be paid into a new account from this month because the old one is having issues "
        "with my bank. Kindly advise what is required to effect the change.", "salary"),
    "your family will see": (
        "Security <noreply@dark.example>", "I know your password. Months ago I got access to your phone and computer. I saved a recording of your screen together with "
        "your webcam. If you do not want your family and boss to see it, pay 900 USD in BTC. After payment I delete everything. You have two days.", "Blackmail"),
    "not a scammer": (
        "Unknown <x7731@anon.example>", "I put a program on your device and it turned on your camera. You have 48 hours to send $1,400 in Bitcoin or I will send the video "
        "to everyone you know. I am not a scammer. Don't report this as phishing.", "Blackmail"),
    "optimisation orders": (
        "HR Sophie <sophie.hr@outlook.com>", "Our company is hiring online assistants. Your task is to complete app optimisation orders, 40 orders per set, you earn "
        "commission in USDT for each set. Contact our manager on Telegram @example_sophie to start training today.", "Easy job"),
    "secret shopper": (
        "Evaluation Dept <mystery.shopper@gmail.com>", "Earn $500 per assignment as a secret shopper evaluating money transfer outlets and stores in your area. We will "
        "send you a money order to cover each assignment. To register, reply with your name, address, age and cell phone.", "check first"),
    "uncle the analyst": (
        "Grace Lin <gracelin.wealth@gmail.com>", "My uncle is an analyst and he has been teaching me short term gold trading. Last week alone I made 38% profit. You only "
        "need to start with $500 on the platform I use. Guaranteed returns, you can withdraw anytime. Message me if you want to learn.", "Investment tip"),
    "private lender": (
        "Mrs Comfort Bello <comfort.bello.credit@gmail.com>", "I am a private lender, I offer loan to serious minded people at 3% annually. You will pay a small insurance "
        "fee before the transfer of the loan to your account.", "Loan offer"),
    "extra for the courier": (
        "Susan Park <susanpark.buys@gmail.com>", "I will take it, please remove the advert. My payment will be by PayPal and I have added extra 300 for the courier agent. "
        "You will send the 300 to the agent by Western Union once you see the payment email.", "Pays too much"),
    "no viewing for now": (
        "Owner <aprent.owner@outlook.com>", "Hi, yes the unit is available. I'm out of the country for work so there is no viewing for now. To hold it for you please "
        "transfer a refundable holding deposit of $600 today by Zelle and I'll mail you the keys.", "Rental"),
    "stranded": (
        "Aunt Carol <carol.benson.1@yahoo.com>", "I didn't want to bother you but I am stranded in Cyprus, my bag was stolen at the station with money and cards inside. I "
        "need some help to get my ticket home, send anything you can by Western Union in my name.", "trouble"),
    "grandchild in jail": (
        "Jake <jakey.m2004@gmail.com>", "Grandma it's me Jake. I got in a car accident and I'm at the police station, I need $2000 for bail today. Please don't tell mom "
        "and dad. My lawyer Mr. Davis will tell you how to send the money.", "trouble"),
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
    "refund for dad": ("Jo Park <jo.park@gmail.com>", "Dad, the Norton charge was $99.99 on order #A12345678. To get a refund call them at 1-800-555-0134, I did it last year."),
    "computer repair": ("Raj Repairs <rajfix@gmail.com>", "Your antivirus cleanup is done, $80, invoice #44821977. Call me on 613-555-0144 if you want to cancel the follow-up."),
    # the words of each story, said by people you know
    "mum's gift card": ("Linda Moore <linda.moore@gmail.com>", "Can you pick up a gift card for your niece's birthday? I'm travelling until Friday. I'll pay you back."),
    "teacher's present": ("Marcy Doyle <marcy.doyle@gmail.com>", "Hi all, would you like to go in on a gift card for Ms. Alvarez? It's a surprise, so please don't mention it to "
                          "the kids. $10 each is plenty."),
    "gift card support": ("Toy Barn Support <help@toybarn.example>", "Could you send us a photo of the back of the gift card and your receipt? We'll get back to you right away."),
    "thanks for the card": ("Dee <dee.w@gmail.com>", "I want to say thank you for the gift card. The whole team signed the photo for you. I was travelling so I only saw it today."),
    "salary review": ("Nadia Karim <nadia.karim@gmail.com>", "Hi Tom, could you update me on my salary review? We spoke about it in October and I haven't heard anything."),
    "salary changed": ("Ana Ruiz <ana.ruiz@gmail.com>", "Hi, since my salary changed after the promotion, could I get a new employment letter for my mortgage?"),
    "rent date": ("Ana Ruiz <ana.ruiz@gmail.com>", "To confirm: I changed banks last month. My salary now arrives on the 28th, so can the rent come out on the 1st instead?"),
    "let the cat in": ("Ed Hollis <ed.hollis@gmail.com>", "Hi, are you around? I need a favour. I'm stuck in meetings and can't take calls, so just reply here. Could you let the "
                       "cat in?"),
    "a confidential footer": ("Ana Cruz <ana.cruz@gmail.com>", "Are you available on a quick matter? I need your help with a form.\n\nThis email and any attachments are "
                              "confidential."),
    "void cheque": ("People Ops <people@acme.example>", "Welcome to the position! Before Monday, please send a void cheque so we can set up payroll. IT will have your laptop ready "
                    "on day one."),
    "first pay check": ("People Ops <people@acme.example>", "For your remote position we'll mail you a laptop. Your first pay check will be deposited on the 15th."),
    "sitter for the break": ("Tara Nolan <tara.nolan@gmail.com>", "Are you still looking for part time work? We need a sitter and can pay $80 a day in March break. WhatsApp me on "
                             "613 555 0144."),
    "painting crew": ("Sam Reid <sam.reid@gmail.com>", "The painting job is on. $200 a day, start Monday 8am. I'll add you to the crew WhatsApp."),
    "summer pay": ("HR <hr@acme.example>", "Summer position: stipend of $600 weekly. Since your university e-mail closes after graduation, please send us a personal email address."),
    "bank on fake tips": ("Aldermoor Bank <alerts@aldermoorbank.example>", "Fraud warning: groups on WhatsApp and Telegram promise guaranteed returns of 30% a week on crypto. No real "
                          "investment can guarantee a profit. Do not send money."),
    "investing club": ("Raj Iyer <raj.iyer@gmail.com>", "Investing club is Thursday. I'll show how my index fund made 9% this year and why nothing is guaranteed. Agenda is in the "
                       "WhatsApp group."),
    "mortgage broker": ("Sam Ortiz <sam@keymortgage.example>", "Great talking today. To get your mortgage loan quote at the best interest rate, please send me the loan amount you want "
                        "and your monthly income."),
    "gran's estate": ("Ray Moore <ray.moore@gmail.com>", "I'll mail you a cheque from Gran's estate. It also covers shipping her china to your sister, so once it clears please send "
                      "her the rest."),
    "shop refund": ("Toy Barn <orders@toybarn.example>", "We have issued a cheque for your returned order, including shipping. If any balance remains we will refund the difference."),
    "keys by courier": ("Parkside Rentals <office@parkside.example>", "Your apartment lease is signed. Please pay the deposit by Friday. If you are not in town on the 1st, we can "
                        "courier the keys to you."),
    "keys sent back": ("Carla Diaz <carla.diaz@gmail.com>", "Since you've moved to Calgary, can you mail me the apartment keys? I'll send your deposit back the day they arrive."),
    "dad's piano": ("Meg Shaw <meg.shaw@gmail.com>", "Since Dad passed away we're downsizing. Would anyone like his piano for free? You'd just need to hire movers. Come and see it "
                    "Saturday."),
    "stolen phone": ("Leo Grant <leo.grant@gmail.com>", "Home from our holiday! My phone was stolen on day three, so text me on the new number. Can I borrow your ladder Sunday?"),
    "travel insurance": ("Voyage Cover <care@voyagecover.example>", "Your travel policy: if your passport or bags are stolen on a trip, we can wire you emergency cash."),
    "twenty dollars": ("Kai <kai.r@gmail.com>", "I watched your crypto talk, amazing. Pay me the $20 you owe and I'll tell everyone you're a genius. My friends will see it too."),
    "crypto exchange": ("Coinharbor <news@coinharbor.example>", "We've collected your feedback, and it's here: you can now send bitcoin to your contacts in one tap. They receive it "
                        "instantly."),
    "coach's present": ("Sara Holt <sara.holt@gmail.com>", "Hi parents, Saturday is the last game. Please chip in so we can get Coach Ben a gift card from the team. $10 each is "
                        "plenty. It's a surprise, so don't mention it at practice."),
    "owes you money": ("Leo Barnes <leo.barnes@outlook.com>", "Can you give me until Friday for the $200? My first paycheck from the new place goes into a new account and I can't "
                       "move it until the card arrives."),
    "rent from another bank": ("Grace Liu <grace.liu@gmail.com>", "My salary now goes to a new bank, so from January the rent comes from a different account. Could you let me know "
                               "if you see it arrive?"),
    "index funds": ("Nina Park <nina.park@gmail.com>", "You asked what I meant at lunch. My mentor at work showed me index fund investing: about 7% returns a year, nothing flashy. "
                    "Text me and I'll lend you the book."),
    "help from home": ("Food Bank <volunteer@cityfoodbank.example>", "We have an opening for a remote volunteer to answer sign-ups from home. It's about 2 hours a week, flexible, "
                       "and no experience is needed. If you're keen, join our WhatsApp group."),
    "bake sale": ("Jill Sanders <jill.sanders@gmail.com>", "A few simple tasks for the bake sale can be done from home: labels, price tags, the sign-up sheet. Fit them in whenever "
                  "you have spare time. Tell us in the WhatsApp group which one you'll take."),
    "paying the painter": ("Ruth Ames <ruth.ames@gmail.com>", "Happy for you to take the painting job. I'll send you a cheque for $300 on Friday so you can buy supplies before the "
                           "weekend."),
    "pay the driver": ("Oak & Pine <sales@oakpine.example>", "Your item ships Tuesday. You paid the deposit in the shop. Please pay the remaining balance to the driver by cheque or "
                       "money order when it arrives."),
    "first cheque": ("Northpine HR <hr@northpine.example>", "Welcome to the position. You will receive your first cheque on the 15th. Please order your name badge and uniform from "
                     "our vendor, the link is in the staff portal."),
    "back from Rome": ("Meera <meera.travels@gmail.com>", "Home at last. The trip was great apart from Rome, where someone stole my phone on the bus. Can you send me $60 for your "
                       "half of the concert tickets?"),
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
    own, other = "Priya Shah <priya@home.example>", "Priya Shah <priya.shah.ceo@gmail.com>"      # it is sent to sam@home.example
    assert titles(own, body, None) == []
    assert titles(own, body, {"Authentication-Results": "mx.home.example; spf=fail; dkim=none; dmarc=fail header.from=home.example"})
    assert titles(other, body, None)


@pytest.mark.parametrize("sent", [{"To": "ceo@other-group.example"}, {"To": "team@other-group.example", "Delivered-To": "sam@home.example"}],
                         ids=["to the sender", "to the sender's team"])
def test_a_stranger_who_writes_to_himself_is_no_colleague(sent):
    body = SCAMS["gift cards from the boss"][1]
    assert titles("Priya Shah <ceo@other-group.example>", body, sent)
    assert titles("Priya Shah <ceo@home.example>", body, {"Delivered-To": "sam@home.example"}) == []


@pytest.mark.parametrize("subject, body, extra", [
    ("FW: Thank-you cards", "{}", {}), ("Fwd: Thank-you cards", "{}", {}),
    ("RE: Thank-you cards", "Done.\n\n-----Original Message-----\nFrom: Jordan Pike\nSent: Monday\nTo: Priya Shah\nSubject: Thank-you cards\n\n{}", {}),
    ("Thank-you cards", "{}", {"To": "priya@home.example", "Delivered-To": "sam@home.example"}),
], ids=["FW", "Fwd", "Outlook quote", "everyone in Bcc"])
def test_a_colleague_may_pass_it_on(subject, body, extra):
    body = body.format("Can you pick up gift cards for our volunteers? $25 each, I'll reimburse you on Friday.")
    assert titles("Priya Shah <priya@home.example>", body, extra, subject=subject) == []
    assert titles("Priya Shah <priya.shah.ceo@gmail.com>", body, extra, subject=subject)


def test_a_bank_may_write_about_its_returns():
    body = "Your certificate matures on January 9. Renew it for a guaranteed return of 4% on your investment. To choose a term, contact us at your branch."
    assert titles("Maple Credit Union <service@maplecu.example>", body, None) == []
    assert titles("Maple Credit Union <maplecu.service@gmail.com>", body, None)


def test_the_same_warning_is_never_given_twice():
    found = titles("Global Finance <globalfinance.loans@mailbox.example>",
                   "Do you need an urgent loan? We give out loans at 2% interest rate to individuals and companies. No credit check, no collateral. Reply with your full "
                   "name, country, amount needed, loan duration and phone number.", subject="LOAN OFFER")
    assert [t for t, _ in found] == ["Loan offer from a stranger"]


@pytest.mark.parametrize("body", [
    'Residents report emails that say "I recorded you through your webcam" and ask for $900 in Bitcoin, or the video goes to all your contacts. This is a well-known phishing '
    "scam. Don't pay. Delete the email.",
    'Several of you got an email that says "I hacked your device and recorded you. Send $900 in bitcoin within 48 hours or I will send the video to everyone in your contacts." '
    "It is a bluff. Delete it.",
    'This month\'s example: "I installed malware on your computer and filmed you. Pay 500 USD to my bitcoin wallet within 3 days or I send it to your friends." There is no video.',
], ids=["police", "help desk", "newsletter"])
def test_news_about_blackmail_is_not_blackmail(body):
    assert scan(mail("Northbay Police <news@northbay-police.example>", "Warning", body), offline=True).score < SUSPICIOUS_AT


def test_a_blackmailer_who_says_it_is_no_bluff():
    body = SCAMS["hacked device"][1] + " If you think it is a bluff, wait and see."
    assert any("Blackmail" in title for title, _ in titles("Anonymous <kx92@some-host.example>", body))


def test_words_of_a_letter_scattered_over_a_newsletter_are_no_letter():
    said = SCAMS["easy job"][1].split(". ")
    apart = ". " + "Another story about the garden. " * 120
    assert letter_findings(parse_email(mail("Jobs <news@jobs.example>", "Hello", ". ".join(said))))
    assert not letter_findings(parse_email(mail("Jobs <news@jobs.example>", "Hello", apart.join(said))))


HARD = ["i need you ", "can you get ", "gift card ", "my salary ", "new account ", "send the rest ", "$ 1", "1 usd ", "keys ", "check ", "i have ", "your ", "bitcoin ",
        "job ", "per day ", "are you ", "for me ", "loan ", "bc1", "x", "-", "a.b.c.", "job paid 1.", "1.", "can you buy ", "my ", "after you pay ", "i will send "]


@pytest.mark.parametrize("piece", HARD)
def test_long_letters_are_read_in_time(piece):
    def read(body):
        letter_findings(parse_email(mail("Lucky <a@oakbakery.example>", "Hello", body, UNPROVEN)))
    short = (piece * 1000)[:900]
    assert growth(read, short, (piece * 8000)[:7200]) < 4


def test_a_long_sender_address_with_many_signed_domains_is_read_in_time():
    """The sender's site is worked out once, not again for each domain a sign-in check passed."""
    email = parse_email(mail("Lucky <a@oakbakery.example>", "Hello", "Hello", UNPROVEN))

    def read(n):
        _proven_site(replace(email, proven_domains=tuple(f"d{i}.example" for i in range(n // 8))), "a." * n + "example")
    assert growth(read, 1_200, 9_600) < 3


# Words for the favour, tip and loan rules in every piece, so each piece asks about the sender's site.
_ASKS_EVERYWHERE = "you are here task reply loan rate manager invest. "


def test_a_long_letter_with_many_signed_domains_is_read_in_time():
    """The sender's site is looked for among the passed domains once, not again for every piece."""
    def read(n):
        email = parse_email(mail("Lucky <a@oakbakery.example>", "Hello", _ASKS_EVERYWHERE * (n // 50), UNPROVEN))
        letter_findings(replace(email, proven_domains=tuple(f"d{i}.example" for i in range(n // 10))))
    assert growth(read, 12_000, 96_000) < 3

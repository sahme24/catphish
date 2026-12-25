"""Scams told in a text with no link to judge. All messages here are invented."""

import time

import pytest

from threadline.sms import scan_sms
from threadline.stories import TEXT_SITES, names_itself, text_story_findings

from growth import growth

SCAMS = {
    "Threat to cut you off": [
        "Dear customer your bank account has been blocked, please contact customer care 613 555 0142 now",
        "Your Netbanking will be suspended today. Please update your PAN card, click here link",
        "Dear user your electricity power will be disconnected tonight at 9:30. Call our officer 613 555 0142",
        "Dear customer your ac2count will be BLo0cked today, call 613 555 0142 immediately",
    ],
    "Family member with a new number": [
        "Hi mum, I dropped my phone in the sink. This is my new number, message me on WhatsApp",
        "Hey dad my phone is broken so I'm using this number, can you pay a bill for me?",
    ],
    "Job offer with easy daily pay": [
        "We are hiring for part-time online jobs, you can earn $300 per day. Add WhatsApp to start",
    ],
    "Large sum of money from a stranger": [
        "I have 7.5 million dollars to transfer to you for charity work, reply by email",
    ],
    "Tax refund to claim": [
        "HMRC: you have a pending tax rebate of 276.74. Please follow the link to claim it",
    ],
    "Points about to expire": [
        "Dear customer your credit card points worth 9870 expire today. Redeem in cash by click here",
    ],
    "Parcel with a wrong address": [
        "Your package cannot be delivered because the address is incomplete. Please update your address promptly",
    ],
    "Asks for a code sent to you": [
        "Hey, I sent you a 6 digit code by mistake, could you text it to me please?",
    ],
    "Asks for your personal details": [
        "To release the parcel of gold send your full name, age, occupation and phone number",
        "Your grant is approved. Reply with your bank account details so we can release the funds",
    ],
    "Someone stuck who needs money": [
        "It's me, I took the wrong card and I'm stranded at the station. Send 200 to this account 4471920 "
        "sort code 00-11-22 and I'll pay you back",
    ],
    "Boss or agency asking for gift cards or a favour": [
        "Are you free? I need gift cards for our clients today, scratch them and send me the codes",
    ],
    "Asks you to reply so its link works": [
        "Reply Y, then close this message and open it again to activate the link",
    ],
    "Unpaid toll or ticket": [
        "Your car has an unpaid toll of $6.10. Pay today to avoid a late fee",
    ],
    "Lure to an expensive number": [
        "Someone has a secret crush on you! Call 0900 555 0142 to hear who, 150p per min",
    ],
    "Business deal from a stranger": [
        "I have a business proposal for you. Write to me at oak@fernmail.example for more",
    ],
    "Dating or escort offer": [
        "Friendship club, meet new people tonight. Call 613 555 0142",
    ],
    "Prize you didn't enter for": [
        "Your number was picked in our spring draw! Call 613 555 0142 to collect your car",
    ],
    "Job offer from a stranger": [
        "Warehouse job, salary 4500 a month, no experience. WhatsApp 613 555 0142",
    ],
    "Easy money offer": [
        "Guaranteed profits from crypto trading, join our Telegram group now",
    ],
}

# These only count next to a link that isn't on a site we know.
WITH_A_LINK = {
    '"Wasn\'t you?" with an unknown link': "You added a new payee. If this was NOT you, visit",
    "Refund with an unknown link": "You are eligible to receive a refund, see",
    "Easy loan from a stranger": "Need a loan? Bad credit is fine, apply at",
    "Government message with an unknown link": "The ministry has an important update about your benefit, read it at",
    "Health notice with an unknown link": "You were in contact with someone who has covid. Order your kit at",
    "Stranger with an unknown link": "You have 1 new voicemail, listen at",
    "Payment to sort out with an unknown link": "Your last direct debit was unsuccessful, sort it out at",
    "Account problem with an unknown link": "We saw an unusual sign-in to your wallet. Look at it at",
    "Parcel with an unknown link": "The courier tried to drop off your parcel. Rebook at",
    "Money on offer with an unknown link": "We are sorry about the outage. Here's a $40 goodwill credit, get it at",
    "Well-known company, unknown link": "Netflix: see what is new for you, visit",
}

ORDINARY = [
    "TD Alert: Your card ending 4412 was locked because of a suspicious purchase. To unlock it, open the TD app "
    "or call the number on the back of your card.",
    "RBC: Did you make a purchase of $84.12 at SHELL? Reply YES or NO.",
    "Hydro One: Planned outage. Your power will be off on Thursday from 9 AM to 1 PM. No action needed.",
    "Condo notice: water will be shut off Tuesday 9 AM to noon for repairs. Contact the office with questions.",
    "Your library card has expired. Visit any branch with ID to renew it.",
    "Costco: Your membership expires this month. Renew at any warehouse or in the Costco app.",
    "Hi mom, I got a new phone, same number. Talk tonight!",
    "Mom my phone died, using Sara's phone. Pick me up at 5?",
    "Pizza Pizza is hiring part-time staff at Rideau. $17.60 an hour. Apply in store.",
    "Hi Sam, your resume was reviewed and we'd like to set up an interview. Are you free Thursday?",
    "Your tax return is ready to sign. Please come by the office before Friday.",
    "HDFC Bank: Your KYC was updated successfully. No action needed.",
]


@pytest.mark.parametrize("title, text", [(t, x) for t, texts in SCAMS.items() for x in texts])
def test_a_told_scam_is_a_warning(title, text):
    assert [f.title for f in text_story_findings(text, [])] == [title]
    assert scan_sms(text, offline=True).verdict != "LIKELY CLEAN"


@pytest.mark.parametrize("text", ORDINARY)
def test_ordinary_texts_are_not(text):
    assert text_story_findings(text, []) == []
    assert scan_sms(text, offline=True).verdict == "LIKELY CLEAN"


@pytest.mark.parametrize("text, title", [
    ("You added a new payee. If this was NOT you, visit us", '"Wasn\'t you?" with an unknown link'),
    ("You are eligible to receive a refund, see", "Refund with an unknown link"),
])
def test_some_only_count_next_to_an_unknown_link(text, title):
    assert [f.title for f in text_story_findings(text, ["k7m2.info"])] == [title]
    assert text_story_findings(text, []) == []
    assert text_story_findings(text, ["canada.ca"]) == []


@pytest.mark.parametrize("title, text", WITH_A_LINK.items())
def test_the_same_words_need_an_unknown_link_to_count(title, text):
    assert [f.title for f in text_story_findings(text, ["k7m2.info"])] == [title]
    assert scan_sms(f"{text} https://k7m2.info/a1", offline=True).verdict != "LIKELY CLEAN"
    assert text_story_findings(text, ["canada.ca"]) == []
    # The same words with no link, and nothing that says there was one.
    assert text_story_findings(text.rsplit(" ", 1)[0] + " it.", []) == []


@pytest.mark.parametrize("text", [
    "You added a new payee. If this was NOT you, visit",
    "Your refund is waiting. Click the link below to claim it",
    "The courier tried to drop off your parcel. Rebook here:",
])
def test_a_link_left_out_of_the_copy_still_counts(text):
    assert len(text_story_findings(text, [])) == 1


@pytest.mark.parametrize("host", ["www.icicibank.com", "service.gov.sg", "vodafone.co.uk", "my.dbs.com.sg"])
def test_a_real_site_we_know_gives_no_warning(host):
    for text in WITH_A_LINK.values():
        assert text_story_findings(text, [host], TEXT_SITES) == []


@pytest.mark.parametrize("name, host", [
    ("ANZ", "anz.com"), ("RBC", "rbcroyalbank.com"), ("An Post", "anpost.ie"),
    ("Verizon", "verizonwireless.com"), ("Microsoft", "aka.ms"), ("Amazon", "amzn.to"), ("Monzo", "monzo.com"),
    ("Royal Mail", "royalmail.com"), ("Telstra", "telstra.com.au"), ("Interac", "interac.ca"), ("Evri", "evri.com"),
])
def test_a_company_linking_its_own_site_is_fine(name, host):
    assert scan_sms(f"{name}: see what is new for you, visit https://{host}/new", offline=True).verdict == "LIKELY CLEAN"


def test_a_real_bank_telling_you_about_a_new_payee_is_fine():
    text = ("You have added Fern Rentals as a payee. Not done by you? Call 613 555 0142 "
            "or visit https://www.icicibank.com/help")
    assert scan_sms(text, offline=True).verdict == "LIKELY CLEAN"


@pytest.mark.parametrize("text, title", [
    ("Remote work, earn $300 a day from home. Join https://chat.whatsapp.com/AbC123", "Job offer with easy daily pay"),
    ("Hi mum, I dropped my phone, this is my new number. Pay this for me https://cash.app/fern77",
     "Family member with a new number"),
    ("Guaranteed profits from crypto trading, watch https://youtu.be/abc123", "Easy money offer"),
])
def test_a_scam_that_links_to_a_real_chat_video_or_payment_site_is_still_a_warning(text, title):
    case = scan_sms(text, offline=True)
    assert title in [f.title for f in case.findings] and case.verdict != "LIKELY CLEAN"


def test_one_warning_alone_is_not_likely_scam():
    for texts in SCAMS.values():
        for text in texts:
            findings = text_story_findings(text, [])
            assert len(findings) == 1 and findings[0].weight < 45


def test_a_link_adds_no_second_warning():
    for text in [t for texts in SCAMS.values() for t in texts] + list(WITH_A_LINK.values()):
        findings = text_story_findings(text, ["k7m2.info"])
        assert len(findings) == 1 and findings[0].weight < 45


def test_every_warning_says_what_to_watch_for():
    for text in [t for texts in SCAMS.values() for t in texts] + list(WITH_A_LINK.values()):
        assert len(text_story_findings(text, ["k7m2.info"])[0].detail) > 40


@pytest.mark.parametrize("text", ["your account is " * 4000, "mum new " * 6000, "1,000," * 9000,
                                  "charity work " * 4000, "a.b.c." * 9000])
def test_long_text_stays_fast(text):
    start = time.perf_counter()
    text_story_findings(text, ["k7m2.info"])
    assert time.perf_counter() - start < 1


@pytest.mark.parametrize("text", ["name age " * 5000,
                                  "you have won prize " * 3000, "send me code " * 4000, "toll unpaid " * 4000,
                                  "verify card " * 4000, "a b " * 9000, "1 " * 9000, "parcel " * 6000])
def test_long_text_of_a_newer_story_stays_fast(text):
    start = time.perf_counter()
    text_story_findings(text, ["k7m2.info"])
    assert time.perf_counter() - start < 1


def test_time_grows_with_the_length_of_a_text_full_of_sums():
    assert growth(lambda text: text_story_findings(text, []), "1" + ",111" * 62, "1" + ",111" * 496) < 3


# Each repeats the start of a story that never gets its end.
@pytest.mark.parametrize("part", ["you have won ", "job salary ", "send me the ", "name, age, ", "gift card ",
                                  "parcel ", "your account ", "invest ", "+1 (", "payee ", "irs tax ", "toll "])
def test_time_grows_with_the_length_of_a_text_that_repeats_itself(part):
    assert growth(lambda text: text_story_findings(text, ["k7m2.info"]),
                  part * (240 // len(part)), part * (1920 // len(part))) < 5


@pytest.mark.parametrize("text, found", [
    ("You are next of kin to 12,500,000 dollars", True),
    ("A sum of 1,234,567,890,123 is left for charity work", True),
    ("You are next of kin to 12,500 dollars", False),
])
def test_a_large_sum_is_still_read(text, found):
    assert any(f.title == "Large sum of money from a stranger" for f in text_story_findings(text, [])) is found


@pytest.mark.parametrize("text, host, own", [
    ("Oak Valley Water: your bill is late. oakvalleywater.ca", "oakvalleywater.ca", True),
    ("Larkfield Public Library: a hold is ready", "www.larkfieldlibrary.ca", True),
    ("Heron & Finch - your order shipped", "heron-and-finch.com", True),
    ("Oak Valley Water: your bill is late", "oakvalleywater.top", False),
    ("Oak Valley Water: your bill is late", "oakvalleywater-billing.com", False),
    ("Oak Valley Water: your bill is late", "pay.oak.valley.water.oakvalleywater.ca", False),
    ("Your bill from Oak Valley Water is late", "oakvalleywater.ca", False),
    ("UniUni: your parcel is held", "uniuni.net", False),
    ("Parcel Centre: your parcel is held", "parcelcentre.com", False),
    ("Metro Toll Services: you owe a toll", "metrotollservices.com", False),
    ("City of Toronto: unpaid parking fine, pay now", "cityoftoronto.org", False),
    ("Netflix Billing: your payment failed", "netflixbilling.com", False),
    ("Oak Valley Water: your bill is late", "oakvalleywater.github.io", False),
])
def test_a_sender_and_its_own_site(text, host, own):
    assert names_itself(text, host) is own


@pytest.mark.parametrize("text", [
    "Maple Rewards: congratulations, you won a $500 gift card! Claim it at maplerewards.ca",
    "Oak Energy: your power will be disconnected in 30 minutes. Pay now: oakenergy.com",
    "Sunrise Bank: your card is blocked. Verify your card now at sunrisebank.com",
    "UniUni: your parcel is held, pay a $1.99 redelivery fee: uniuni.net",
    "Con Edison: your bill is past due. Pay $112.08 today or your power is cut off: coned-billpay.com",
    "Thames Water: your payment didn't go through. Update your card at thameswater.info",
    "City of Toronto: unpaid parking fine, pay now to avoid a penalty: cityoftoronto.org",
])
def test_a_scam_with_a_matching_site_is_still_a_warning(text):
    assert scan_sms(text, offline=True).score >= 20


@pytest.mark.parametrize("text, title", [
    ("Hi, are you busy? I need you to buy some gift cards for the staff today, I'll pay you back",
     "Boss or agency asking for gift cards or a favour"),
    ("Your number won! Send your child's name, age, sex and address to claim the prize", "Asks for your personal details"),
    ("Your application was approved, salary $300 daily. Message our manager on WhatsApp 613 555 0142",
     "Job offer with easy daily pay"),
    ("After your application, HR approved your resume. Salary $900 weekly, write to us on Telegram", "Job offer from a stranger"),
])
def test_an_ordinary_word_does_not_excuse_the_ask(text, title):
    assert [f.title for f in text_story_findings(text, [])] == [title]


def test_a_real_link_does_not_excuse_a_number_you_are_hurried_to_call():
    text = ("Your card was used for $812 at Harbour Electronics. If not you please urgently call fraud prevention on "
            "613 555 0142. https://www.rbcroyalbank.com")
    assert [f.title for f in text_story_findings(text, ["www.rbcroyalbank.com"])] == \
        ["Hurries you to call a number about a payment"]
    assert not text_story_findings(text.replace("613 555 0142", "the number on your card"), ["www.rbcroyalbank.com"],
                                   ("rbcroyalbank.com",))


# Real alerts say these too, so a scammer adds one to look real. On its own it proves nothing.
ADDED_LINES = ["Reply STOP to opt out.", "Reply HELP for help.", "Reply YES or NO.", "No action needed if paid.",
               "Or visit any branch.", "Visit our front desk.", "As requested.", "At your request.",
               "You can also use our app.", "In store too.", "Your code is 448213.", "10% off today.",
               "Use promo code SAVE.", "Out for delivery.", "See your e-statement.", "Successfully purchased.",
               "The number on the back of your card works too."]


@pytest.mark.parametrize("line", ADDED_LINES)
def test_an_added_line_does_not_hide_a_scam(line):
    for scam in ("Your card has been blocked. Call customer care on 613 555 0142 to unlock it.",
                 "Your account is suspended. Verify now at https://k7m2.info/a9",
                 "Your car has an unpaid toll. Pay at once to avoid a late fee.",
                 "Your parcel is stuck at customs, pay the $2.10 duty at https://k7m2.info/a9",
                 "You were selected for a packing job from home, salary $900 a week. WhatsApp 613 555 0142.",
                 "Your number was picked in our lucky draw, you won a phone! Text your address to 613 555 0142.",
                 "Loan approved with bad credit, no documents: https://k7m2.info/a9",
                 "You have 1 new voicemail from an unknown caller: https://k7m2.info/a9"):
        assert scan_sms(f"{scam} {line}", offline=True).score >= 20, scam


@pytest.mark.parametrize("text", [
    "TD: unusual activity on your account, verify your identity at 613 555 0142. More at td.com",
    "Oakridge Library parking: your unpaid parking fine is overdue, pay at https://k7m2.info/a9",
    "Thank you for your application. You are shortlisted, salary $900 a day. Start at https://k7m2.info/a9",
    "Oak Falls Seniors: hot singles near you want to meet up, https://k7m2.info/a9",
    "Maple Ridge Partners: your account is suspended. Send your PIN to 613 555 0142 to restore it.",
    "Your account was locked after too many attempts. Text your password to 613 555 0142 to unlock it.",
    "Your card was blocked after 3 wrong PIN tries. Call 613 555 0142 now to unlock it.",
    "Your card was blocked after 3 wrong PIN tries. Call 613 555 0142 and confirm your card number.",
    "Your power is cut off in 45 minutes for a missed payment. Call 613 555 0142",
    "Your account is suspended for a missed payment. Call 613 555 0142 and pay now",
    "Your online banking is locked, visit your local branch or restore it by visiting the safe link http:// 12",
    "Your account is suspended, sign in online or in store",
    "Your power will be disconnected tonight. Contact the office immediately",
    "Your power will be disconnected tonight. Contact the office urgently",
    "Norton Antivirus Plus: your payment of $399 went through. To cancel, call 613 555 0142",
    "Northgate Staffing: part time work, $240 a day. WhatsApp 613 555 0142 to join",
    "Northgate Staffing: part time online work, earn $300 a day. Reply YES to apply.",
    "Northgate Staffing: easy work, earn $300 a day. Apply in store or message us on Telegram.",
    "Northgate Staffing: easy work, earn $300 a day. Apply in person: https://k7m2.info/a9",
    "Maple Trust: a purchase of $900 was made at Best Buy. If this wasn't you, call 613 555 0142.",
    "Maple Trust: your account is suspended. Call 613 555 0142 to verify.",
    "Maple Benefits: reply with your full name, age and address to keep your coverage.",
    "Maple Hotels: a charge of $899 for your stay. To cancel your booking, call 613 555 0142 today.",
    "Your card is blocked after travel. Call 613 555 0142.",
    "Your card is blocked. Call 613 555 0142 or visit any branch to unlock it.",
    "Your card is blocked. Reply with your PIN to unlock it, or visit any branch.",
    "Your power will be disconnected. Call 555-0142 now to pay. Bring ID.",
    "Your card is locked for your safety. A courier will pick it up today, please have your PIN ready. No need to visit a branch.",
    "Your tax refund was mailed. Claim the rest of the refund in our office",
    "Your tax refund was mailed. Visit us or text 613 555 0142",
    "Riverside Seniors: lonely singles want to meet up, https://k7m2.info/a9",
    "RBC: your card was blocked. Call 613 555 0142 immediately. www.rbc.com",
    "RBC: your card was blocked. Call 613 555 0142 within 10 minutes. www.rbc.com",
    "RBC: your card was blocked. Call 613 555 0142 and confirm your card number. www.rbc.com",
    "Your parking fine is overdue. Pay at our office to avoid a penalty, or write to pay@k7m2.info",
    "Your parking fine is overdue. Pay at our office to avoid a penalty, or reply with your address.",
    "Your parking fine is overdue. Pay at our office or paypal.me/a9 to avoid a penalty.",
])
def test_a_reason_or_a_name_does_not_excuse_what_it_asks(text):
    assert scan_sms(text, offline=True).score >= 20


@pytest.mark.parametrize("text", ["Oak: " * 5000, "o a k " * 5000, "the the the the the the the the: " * 900,
                                  "if not you urgently call " * 2000, "[" * 9000])
def test_reading_the_sender_stays_fast(text):
    start = time.perf_counter()
    names_itself(text, "thethethethethethethethe.com")
    text_story_findings(text, ["k7m2.info"])
    assert time.perf_counter() - start < 1


@pytest.mark.parametrize("ask", [
    "Call 613 555 0142 immediately.", "Urgently call 613 555 0142.", "Call 613 555 0142 ASAP.", "Kindly call 613 555 0142.",
    "Call 613 555 0142 right away.", "Call 613 555 0142 today.", "Contact us now, 613 555 0142.", "Call our officer, 613 555 0142.",
    "Finish your KYC, call 613 555 0142.", "Call us on WhatsApp, 613 555 0142.", "Call 613 555 0142 within 30 minutes.",
    "Call 613 555 0142 and pay with a gift card.", "Call 613 555 0142 and pay now.", "Call 613 555 0142 and give your password.",
    "Call 613 555 0142 and update your details.", "Send your code to 613 555 0142.",
])
def test_a_known_reason_does_not_excuse_haste_or_a_secret(ask):
    assert scan_sms(f"Your card was blocked after 3 wrong PIN tries. {ask}", offline=True).score >= 20


def test_a_known_reason_does_not_excuse_an_unknown_link():
    text = "Your card was blocked after 3 wrong PIN tries. Click here to unlock it: https://k7m2.info/a9"
    assert [f.title for f in text_story_findings(text, ["k7m2.info"])] == ["Threat to cut you off"]

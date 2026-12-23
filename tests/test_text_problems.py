"""Scam texts about a problem you have to fix, next to the honest texts they
copy. All messages here are invented."""

import time

import pytest

from threadline.sms import scan_sms
from threadline.text_problems import problem_findings

from growth import growth

CUT, WHO, CHARGE = "Threat to cut you off", "Security alert with a number to call", "Charge you didn't make"
POWER, PARCEL, TOLL = "Threat to cut your power", "Parcel that needs something from you", "Toll to pay in a hurry"
CASE, NUMBER, BENEFIT = "Police or court threat", "Your ID number or licence is at risk", "Benefit or tax money on hold"
PHONE, ALERT = "Your phone or photos are at risk", "Alert sent in an odd way"
TICKET = "Ticket or court notice by text"
PIN, HIDDEN = "Asks for your PIN or password", "Words spelled to get past filters"

SCAMS = {
    CUT: [
        "Dear customer, your debit card has been (suspended) because you did not update your details",
        "Dear client, the bank card you use was blocked for security reasons, phone us about a new card",
        "Lakeside: this account was marked a high risk. Kindly verify your identity again",
        "Confirm your personal details tonight or else the bank must block the card",
        "Complete the security check by noon, otherwise we lock this account",
        "To keep your wallet from closing, complete a face verification by tonight",
        "Reminder: your Apple ID expires tonight. Stop that by confirming who you are",
        "Nobody has verified this number since spring. Verify it this week to avoid a cancelled account",
        "We saw odd sign-ins. Secure the account tonight to avoid a suspension",
        "Netflix: we could not use your payment method. Confirm your details tonight and avoid a suspended plan",
        "Your crypto wallet was suspended on Monday. Owners must now pass a verification under the new rules",
        "Dear customer, your SIM documents are pending and your service will be blocked. Call customer care immediately 613 555 0142",
        "Call 613 555 0142 now! #Card-Locked Alert 5512",
        "The movie plan has stopped. Renew your bill tonight to keep watching",
    ],
    WHO: [
        "PayPal: your account was logged in from a new device in Halifax. If not you, call 613 555 0142 now",
        "Coinbase: 441902 is the code for a withdrawal of 0.4 BTC. Not you? Ring our team on 613 555 0142",
        "Your Google verification settings were changed. If this wasn't you, contact support at 613 555 0142",
    ],
    # A code with a number to call. The words come in many orders.
    "codes": [
        "Your Kraken login code: 118204. Never share this code. If you have not asked for it, call (888) 555-0142. Ref KR118",
        "(GEMINI) 551209 is the OTP for your withdrawal. Was not you? Please ring +1 (888) 555-0142",
        "Microsoft security code 7741. If this wasn't you, contact us at 1-888-555-XXXX",
        "Binance: 118204 is the verification code for your new wallet address. Didn't request? Call (888) 555-0142",
        "New sign-in to your iCloud from Ohio. If you did not do this call 888 555 0142",
    ],
    CHARGE: [
        "(Did you attempt $93.12 @ Corner Mart #61? Call us:) 613 555 0142 to approve/decline",
        "New transaction of $85.40 at Dollar Barn. Call 613 555 0142 to approve or decline",
        "A purchase of $2,140 went on your Visa. If that is not correct, call immediately: 613 555 0142",
        "Fraud alert: did you attempt a $612.40 e-Transfer to J. Cole? If not, call 613 555 0142 immediately",
        "We think a $1,275.60 transaction was not made by you. Kindly phone the team at 613 555 0142",
        "Pending debit of $840.00, Corner Mart. TAP [link] to DENY",
        "Hello, this is about a $900 laptop on your Amazon account. To cancel it, press 1 for an agent",
        "Your Amazon order for a laptop, $1,299.00, was charged. If you did not authorize it call 613 555 0142",
        "PayPal: you paid $489.99 to Geek Squad. To cancel or dispute call 613 555 0142",
    ],
    "stores": [
        "A charge of $88.12 was made via Apple Pay at the App Store. Not done by you? Contact support at +1 888 555-0142",
        "You were charged $412.75 through PayPal for a phone. If you did not do this, contact customer care now 888 555 0142",
        "Your PayPal was charged $318.20 for virus software. If this is a mistake, call support 888-555-0142",
        "Google Play: $64.99 was debited for a game pass. If this wasn't you call support 888-555-0142",
    ],
    POWER: [
        "Notice: the electricity at your home gets cut at 9 pm since the November bill is not updated. "
        "Contact our electricity officer, 613 555 0142",
        "Hydro notice: your power will be disconnected within 30 minutes for an unpaid balance. Call 613 555 0142 to pay",
        "Power company: power will be shut off within 1 hour for an overdue balance. Pay by calling 613 555 0142",
    ],
    PARCEL: [
        "USPS: our driver has your order but the label has a missing house number. Check, please",
        "Canada Post: nobody was home, so the parcel went back to our post office. Text Y to reschedule",
        "This package is paused because of a wrong address on the label. Reply OK to "
        "reactivate the delivery",
        "Your parcel has an unpaid shipping fee of $2.99. Pay it before Friday, or back it goes to the sender",
        "Canada Post: your package is held because of $2.95 unpaid customs duty. Pay within 24 hours or it will be returned",
        "USPS: your package is at our warehouse, the zip code is invalid. Reply Y to update your address",
        "One parcel is awaiting delivery. Please confirm the payment of $2.99 before Friday",
        "Your package is on hold because of an address issue, please update your shipping address",
        "Your shipment is waiting: the house number is an invalid address. Correct the address online by tonight",
    ],
    TOLL: [
        "Toll road: we were unable to collect $6.95 for your drive on Monday. Pay by hand to avoid more fines",
        "407 ETR: final notice, your outstanding toll of $6.70 must be paid immediately. Reply Y to get the payment link",
        "Final toll notice for your vehicle. Please settle it immediately or a penalty applies",
    ],
    TICKET: [
        "COUNTY COURT OF OAK, STATE OF OHIO. Case No: 26-TR-118 Judge: Ann Reed. NOTICE OF INFRACTION HEARING, toll violation. "
        "Under Vehicle Code 118 you must appear in person or pay the penalty before the hearing date",
        "Last reminder from the City of Oakville about your unpaid parking invoice. A $25 daily late fee starts if you don't pay today",
        "Your licence will be suspended on Friday over an unpaid traffic ticket. This is a final notice, pay now",
        "Notice of violation: your vehicle passed a toll without payment. Pay within 12 hours or it goes to the DMV and hurts your "
        "credit score",
    ],
    CASE: [
        "Fraud unit: a complaint was filed against you on Monday. Phone Captain Reed today, 613 555 0142",
        "This is Officer Dale from the CRA. Call 613 555 0142 today or a warrant will be issued for your arrest",
        "You missed jury duty and there is a warrant for your arrest. Call Sergeant Moss at 613 555 0142 to pay the bond",
    ],
    NUMBER: [
        "Your social insurance number has been suspended because of illegal activity. Call 613 555 0142",
        "Your SSN is blocked due to fraud. Press 1 to speak to an agent",
        "Ministry of Transportation final notice: pay your outstanding ticket today or your driver's licence and vehicle "
        "registration will be suspended under Section 46",
    ],
    BENEFIT: [
        "Service Canada: your benefit payment is on hold. Confirm your banking information to release it",
        "Your e-Transfer is on hold. Verify your identity to accept $250.00",
        "Ohio Department of Revenue: your refund was approved. Please submit your payment details by Friday or it is cancelled",
        "Franchise Tax Board: we need your correct bank information to send your state refund",
        "Trillium Benefit: your payment of $238 failed. Update your bank information",
        "Your EBT card benefits will be closed unless you confirm your profile information",
        "Tax office: your refund of $612 is stuck, the bank details are wrong. Submit the new form tonight",
    ],
    PHONE: [
        "Warning! Your phone is infected with 4 viruses. Take action to remove them now",
        "Your cloud storage is full. Your photos and videos will be deleted today, upgrade now to keep them",
    ],
    ALERT: [
        "FRM:Lakeside Credit Union SUBJ:Card locked MSG:Call 613 555 0142",
        "FRM:Bank-Alert-388 SUBJ:CALL 613 555 0142 NOW MSG:Account.Locked!",
    ],
    PIN: [
        "Lakeside Bank: your access card has been locked. Reply with your PIN to unlock it",
    ],
    HIDDEN: [
        "Lakeside: the card was b1o.cked and the acc0unt is next, reply by noon",
        "Notice: this year's FED3RAL tax file is B4NNED, we can sort it out",
    ],
}

# These only count next to a link nobody vouches for.
WITH_A_LINK = {
    "Your identity is no longer verified with us, do it again at": CUT,
    "Your lost iPhone 15 has been located. See where it is at": PHONE,
    "Your account needs face verification to stay open. Start at": CUT,
    "The old firmware on your wallet has a bug and you risk losing your assets. Update at": CUT,
    "Visa 4412 locked. Authenticate to restore it at": CUT,
    "OAK PARKING INFRACTION NOTICE. Code P7, no parking zone. Make your payment on time and your licence stays valid": TICKET,
    "ServiceOntario: please update your information to keep your record current at": NUMBER,
    "Wells Fargo alert 1379. Please look at": "Well-known company, unknown link",
    "Binance: withdrawal code 2993. To cancel, visit": WHO,
    "OHIP: your health card must be renewed to avoid losing your coverage. Update it at": NUMBER,
    "You must appear before the court on Monday. View the case documents at": CASE,
    "Our driver saw no safe place at your door, so the parcel is at the transit warehouse. Choose a new time at":
        PARCEL,
}

ORDINARY = [
    # Banks, cards and accounts
    "TD: we blocked a purchase on your card ending 4412. If it was you, reply YES. If not, reply NO.",
    "Lakeside Credit Union: your debit card was blocked for security reasons. Please call us at 613 555 0142 or visit a branch.",
    "Scotiabank: your new debit card is on its way. Your old card will be deactivated once you use the new one.",
    "Lakeside Credit Union: your card ending 2210 was used for $93.12 at Corner Mart. Don't recognize it? Call 613 555 0142.",
    "CARD PURCHASE $90.46 at Oak Grocery, card ending 1120. Don't recognize this? Call us on 613 555 0142.",
    "Lakeside: use passcode 482913 to sign in. Not expecting a code? You can ring us, 613 555 0142",
    "Lakeside: we saved your new mobile number. If that wasn't you, call us or drop into your branch.",
    "We've received your request to change the signatories on your account. If you did not ask for this, call us on 613 555 0142",
    "Oak Fitness: your membership is on hold until March like you asked. See you then!",
    "Oak Fitness: your card was declined, so your membership is on hold. Please stop by the front desk or call 613 555 0142.",
    "IT help desk: your work account is locked after 5 tries. Call 613 555 0142 to unlock it.",
    "Oak Library: your account will expire on Jan 4. Bring proof of address to the desk to renew it.",
    "Your patient portal account has been locked. Please call the clinic at 613 555 0142 and we'll reset it.",
    "Please confirm your account number with payroll by Friday, otherwise we will send a cheque.",
    "My Apple ID got locked again, can you help me tonight?",
    "Hi Sam, I verified your account so you can log in to the volunteer schedule now",
    "Lakeside Credit Union: your account is locked. You must verify your ID at a branch to open it again.",
    "Lakeside Credit Union: your account was locked after 5 tries. Please call us at 613 555 0142 to verify your identity.",
    "Oak Fitness: your payment didn't go through. Please update your card at the front desk to avoid suspension.",
    "RBC alert: you spent $41.20 at Oak Grocery on your card ending 4412.",
    "Oak Daycare: your account is on hold because the forms were not updated. Please send them by Friday.",
    "Lakeside Bank: never reply with your PIN. We will not ask for it.",
    "Netflix logged me out, did you change the password? Not you? Call me 613 555 0142",
    # Purchases
    "Harbour Pizza: order 118 for $54.20 is confirmed. To cancel, call 613 555 0142 in the next 10 minutes.",
    "Harbour Repairs: your Apple screen order is ready, $219.00. Questions? Call 613 555 0142",
    "You paid $84.00 with Apple Pay at Oak Cafe. Need a refund? Call us at 613 555 0142",
    "Oak Yoga: we got your $45 PayPal payment, thank you! Call 613 555 0142 if you have questions.",
    "The quote is $850 for the fence. Call 613 555 0142 to approve or change it. Mike, Oak Fencing",
    "Hi, it's Mike from Oak Auto. The brakes come to $612. Please call 613 555 0142 to approve the work",
    "Mike needs you to approve or decline the $450 quote for the roof by Friday, call him at 613 555 0142",
    # Power, water, heat
    "Planned outage: your power will be off tonight from 11 PM to 3 AM while we replace a pole. Questions? Call 613 555 0142",
    "Lakeside Hydro: your bill of $212.40 is overdue. To avoid disconnection pay by Jan 20 or call 613 555 0142 to set up a plan.",
    "Building notice: electricity will be cut tonight for one hour for repairs. Sorry for the trouble!",
    "Reminder: your hydro bill was not paid last month. Can you send me your half tonight?",
    # Parcels
    "Purolator: we tried to deliver your parcel. Pick it up at 100 Oak St, bring ID.",
    "Canada Post: your item is ready for pickup at the post office. $18.40 in duty is owing.",
    "DHL: $14.20 in duty is due on your parcel. Pay the driver at the door or it will be returned to the sender.",
    "Harbour Flowers: we couldn't deliver, the address is missing a unit number. What's your buzzer code?",
    "Hi, it's Dana from Harbour Flowers. The address you gave us is missing a house number, can you call me at 613 555 0142?",
    "Your couch arrives Thursday between 9 and 12. Reply Y to confirm or N to reschedule. Oak Furniture",
    "Your mug has shipped! Shipping was $2.99, and it should be there before Friday.",
    "Letter delivery on your street is suspended today because of the ice. We will try again tomorrow. Canada Post",
    "Hi Mia, your custom mug is ready to ship. Please confirm your address when you can. Harbour Mugs",
    "Oak Gym: 20 dollars is owed for the locker. Please pay before Friday",
    "Can you pay me back the 45 dollars before the weekend? Thanks!",
    "Oak Furniture: your couch is awaiting delivery. Confirm payment of $300 to the driver on Thursday.",
    "Harbour Toys: your address is missing the unit number. Please update your address in your order before 5 PM.",
    # Roads
    "Oak Rentals: there was a $6.95 toll during your rental. We'll charge it to the card on file, nothing to do.",
    "The toll road is faster but it's $8, take the 417 if you can. Pay cash if you go that way",
    "Your toll account balance is low. Add funds before your next trip.",
    "Your toll bill of $24.10 is due Jan 8.",
    # Cities, courts, tolls and parking
    "City of Oakville: parking ticket 118 is unpaid. Pay by Jan 9 to avoid a $15 late fee, or ask for a review at city hall.",
    "City of Oakville: your parking ticket is overdue. Unpaid tickets can stop you from renewing your plate. Call 613 555 0142",
    "Oakville Parking: your permit ends Jan 31. Renew it before then so you don't get a ticket.",
    "ParkOak: your parking session ends in 10 minutes. Add time in the app.",
    "Your car was towed from Elm St. There is a $35 daily storage fee. Call the yard at 613 555 0142",
    "Oak County Court: reminder, hearing on Jan 9 at 9 AM, courtroom 3B, Judge Reed, case no. 26-118. Reply STOP to opt out.",
    "Oak County Court: your traffic ticket is due Jan 9. If you can't pay, call the clerk at 613 555 0142 about a payment plan.",
    "Oak County Court: your payment for case no. 26-118 was received. Nothing more is due. Thank you.",
    "Oak County Court: you missed your payment of $85. Please call the clerk at 613 555 0142 or your licence may be suspended.",
    "Oak County Court: your traffic hearing before Judge Reed moved to Jan 16. You must appear in person.",
    "Oak Bridge Toll: your statement for $6.95 is ready. It is due on Jan 20.",
    "Oak Bridge Toll: two trips could not be matched to your tag. Please check your plate number with us, 613 555 0142",
    "Oak Bridge Toll: your card on file expired. Tolls will be billed by mail until you add a new one.",
    "Oakville Police: roads are icy tonight, please avoid driving. Traffic tickets can now be paid online.",
    "School parking notice: cars left in the bus lane today will get a ticket. Please move them.",
    "Your lawyer: the judge dropped the parking violation, so there's no fine to pay and your licence is fine.",
    "Oak Driving School: pay the $85 balance by Friday to keep your licence test date.",
    "Your software license will be suspended if the invoice isn't paid today. Oak IT, 613 555 0142",
    # A real refund, and somebody who files for you
    "Ohio Department of Taxation: your refund was approved. Allow 10 days for the deposit.",
    "Oak Tax: the CRA approved your refund! Please drop off your direct deposit details at our office.",
    # Codes and stores
    "Your Coinbase code is 118204. Don't share it. We will never call you.",
    "Lakeside Bank: your withdrawal code is 118204. If this wasn't you, call us at 613 555 0142",
    "You paid $45.00 through PayPal to Oak Yoga. If you need to change your class, call 613 555 0142",
    "Oak Cafe: you were charged $8.50 via Apple Pay. Not right? Call us at 613 555 0142",
    "Oak Crypto Club: the login code for tonight's talk is 4410. If you did not get in, call 613 555 0142",
    "Gift card received? If not, contact the store's support desk at 613 555 0142. You paid $20 with PayPal.",
    "Oak Games: your Google Play gift card is ready for pickup. Call 613 555 0142 if you did not order one.",
    # Police, courts, licences
    "Court reminder: you are due in court on Jan 9 at 9:30, 161 Elgin St. Missing it may lead to a warrant.",
    "Jury reminder: please report on Monday at 8:30 AM to the Ottawa courthouse. Bring this summons.",
    "This is Constable Lee about the bike theft you reported. Your case number is 118. Call me at 613 555 0142",
    "Lee Law: the case against you was dropped! Call me at 613 555 0142 when you're free",
    "Your driver's licence expires on Jan 14. Renew it at any ServiceOntario to keep driving.",
    "Mom, my licence got suspended because of that unpaid ticket. Can you drive me tomorrow?",
    "Hi Sam, I need your social insurance number for your T4. Please drop by the office with it.",
    "Oak Camp: Mia's registration will be cancelled if the balance isn't paid before Friday. Please pay at the office.",
    # Tax and benefits
    "Hey, my work benefits got suspended, can you check yours and confirm your card still works?",
    "Your SNAP benefits end on Jan 31. Return the renewal form or call your worker at 613 555 0142 to keep them.",
    "Hi Sam, the CRA sent back your return because one slip is missing. Can you drop it off at the office? Oak Tax",
    "Your EI claim is on hold until we get your record of employment. Your employer has to send it.",
    "Oak Payroll: your direct deposit is on hold until Friday because of the bank holiday.",
    # Health
    "Oak Clinic: the health card we have for you has expired. Please bring your new one to your visit on Tuesday.",
    "Oak Pharmacy: your health card needs to be renewed before we can bill it. Renew it at any ServiceOntario.",
    # Phones and photos
    "My phone storage is full so I deleted the videos, can you send them again?",
    "My icloud is full and it says my photos will be deleted, what do I do?",
    "I think my phone is infected with something, it keeps opening ads. Can you look at it?",
    "Found your lost phone! It's at the front desk of the gym",
    # Alerts that arrive through email
    "FRM:Oak School SUBJ:Snow day MSG:Classes are cancelled today. Call 613 555 0142 with questions",
    "FRM:alerts@lakesidecu.example SUBJ:Low balance MSG:Your account is under $50",
    "Meeting at 10 a.m, then lunch w/Sam. Pre-order is locked in, re-check the list",
]

# Small companies link to their own sites, which nobody has told us about.
ORDINARY_WITH_A_LINK = [
    "Oak Clinic: please update your health card before your visit on Tuesday",
    "Your booking code is 482913. To cancel, visit",
    "Harbour Cameras: a firmware update for your camera fixes a bug. Get it at",
    "Oak Bikes: bike 12 is locked and your trip has ended. Receipt",
    "ServiceOntario on Bank St has moved, here's the map",
    "City of Oakville: parking ticket 118 is due Jan 9. Pay it here:",
    "Oak County Court: your hearing is on Jan 9. Directions and parking:",
    "Pay for today's parking at the arena here",
    "Lost phone found on Route 7, see our lost and found page",
    "Your gym pass is ready, see",
    "Thanks for your order! We left it with your neighbour because there was no safe place. Photo",
    "Your account is ready. Log in here to see your class photos",
    "Here are the court documents you asked for, Sam. Lee Law",
]

_GROUPS = {"codes": WHO, "stores": CHARGE}
_EVERY = [(_GROUPS.get(title, title), text) for title, texts in SCAMS.items() for text in texts]


@pytest.mark.parametrize("title, text", _EVERY)
def test_a_problem_you_have_to_fix_is_a_warning(title, text):
    assert [f.title for f in problem_findings(text, False, [])] == [title]
    assert scan_sms(text, offline=True).score >= 20


@pytest.mark.parametrize("text", ORDINARY)
def test_the_honest_version_is_not(text):
    assert problem_findings(text, False, []) == []


@pytest.mark.parametrize("text, title", WITH_A_LINK.items())
def test_some_only_count_next_to_an_unknown_link(text, title):
    assert [f.title for f in problem_findings(text, True, ["k7m2.info"])] == [title]
    assert problem_findings(text.rsplit(".", 1)[0], False, []) == []


@pytest.mark.parametrize("text", ORDINARY_WITH_A_LINK)
def test_a_small_company_with_its_own_site_is_fine(text):
    assert problem_findings(f"{text} https://oak-and-elm.example", True, ["oak-and-elm.example"]) == []


@pytest.mark.parametrize("ending", ["please log in to", "follow https:// to reverse it", "visit lakeside-cancel . com",
                                    "please click [link]"])
def test_a_link_that_was_cut_off_or_pulled_apart_still_counts(ending):
    text = "Lakeside: a payment was attempted from a new device. If this was not you,"
    assert [f.title for f in problem_findings(f"{text} {ending}", False, [])] == ["\"Wasn't you?\" with an unknown link"]
    assert problem_findings(f"{text} please call us or change your password.", False, []) == []


def test_one_warning_alone_is_not_likely_scam():
    for _, text in _EVERY:
        found = problem_findings(text, True, ["k7m2.info"])
        assert len(found) == 1 and found[0].weight < 45 and len(found[0].detail) > 40


def test_a_company_app_or_the_number_on_your_card_is_the_honest_way():
    text = "Your debit card has been suspended because you did not update your details."
    assert problem_findings(f"Dear customer, {text}", False, [])
    assert not problem_findings(f"Dear customer, {text} Open the Lakeside app to fix it.", False, [])
    assert not problem_findings(f"Dear customer, {text} Call the number on the back of your card.", False, [])


# Each repeats the start of a story that never gets its end.
_PARTS = ["your account ", "your card is ", "parcel $1 ", "dear a b ", "firmware ", "td ", "card blocked ", "$1 call ", "parcel address ", "toll pay ", "parking fine ", "court judge ", "your coinbase ", "refund department of ", "power bill ", "b.l.0.c.k ",
          "a case against you ", "S I M ", "1,", "if not you ", "amazon $5 charged ", "photos storage ", "FRM: MSG: ",
          "warrant ", "licence suspended ", "refund incorrect ", "a.b,c-", "verify "]


@pytest.mark.parametrize("part", _PARTS)
def test_long_text_stays_fast(part):
    text = (part * (2000 // len(part) + 1))[:2000]
    assert min(_timed(text) for _ in range(5)) < 0.05


def _timed(text):
    start = time.thread_time()  # only its own work, so a busy machine doesn't change it
    problem_findings(text, True, ["k7m2.info"])
    return time.thread_time() - start


@pytest.mark.parametrize("part", _PARTS)
def test_time_grows_with_the_length_of_a_text(part):
    assert growth(lambda text: problem_findings(text, True, ["k7m2.info"]),
                  part * (240 // len(part)), part * (1920 // len(part))) < 5

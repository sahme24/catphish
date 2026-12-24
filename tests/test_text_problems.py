"""Scam texts about a problem you have to fix, next to the honest texts they
copy. All messages here are invented."""

import time

import pytest

from threadline.sms import scan_sms
from threadline.text_problems import problem_findings

from growth import growth

CUT, POWER, PARCEL = "Threat to cut you off", "Threat to cut your power", "Parcel that needs something from you"
BIG, TOLL, TICKET = "Big company with a number to call", "Toll to pay in a hurry", "Ticket or court notice by text"
POLICE, BENEFIT = "Police or court threat", "Benefit or tax money on hold"
ALERT, HIDDEN = "Alert sent in an odd way", "Words spelled to get past filters"
CARDS, CODE = "Wants to be paid in gift cards", "Asks for a code sent to you"

SCAMS = {
    CUT: [
        "Dear customer, your debit card has been (suspended). Contact 613 555 0142 within the hour",
        "Dear customer, your SIM documents are pending and your service will be blocked. Call customer care immediately 613 555 0142",
        "Dear sir, we have blocked your ATM card for security reasons, phone 613 555 0142 about a new card",
        "Dear member, your online banking is locked. Helpline 613 555 0142",
    ],
    BIG: [
        "PayPal: your account was logged in from a new device in Halifax. If not you, call 613 555 0142 now",
        "Coinbase: 441902 is the code for a withdrawal of 0.4 BTC. Not you? Ring our team on 613 555 0142",
        "Your Google verification settings were changed. If this wasn't you, contact support at 613 555 0142",
        "Your Kraken login code: 118204. Never share this code. If you have not asked for it, call (888) 555-0142. Ref KR118",
        "(GEMINI) 551209 is the OTP for your withdrawal. Was not you? Please ring +1 (888) 555-0142",
        "Microsoft security code 7741. If this wasn't you, contact us at 1-888-555-XXXX",
        "New sign-in to your iCloud from Ohio. If you did not do this call 888 555 0142",
        "A charge of $88.12 was made via Apple Pay at the App Store. Not done by you? Contact support at +1 888 555-0142",
        "Your PayPal was charged $318.20 for virus software. If this is a mistake, call support 888-555-0142",
        "Google Play: $64.99 was debited for a game pass. If this wasn't you call support 888-555-0142",
        "PayPal: you paid $489.99 to Geek Squad. To cancel or dispute call 613 555 0142",
    ],
    POWER: [
        "Your electricity will be cut tonight at 9:30 pm because the November bill was not updated. Contact our officer 613 555 0142",
        "Hydro notice: your power will be disconnected within 30 minutes for an unpaid balance. Call 613 555 0142 to pay",
        "Your power will be shut off at 9 pm tonight. Call 613 555 0142 to stop it.",
    ],
    PARCEL: [
        "USPS: your package is at our warehouse, the zip code is invalid. Reply Y to update your address",
        "Your package is on hold because of an address issue, please update your shipping address",
        "Canada Post: your parcel sits in our warehouse because of a missing house number. Check, please",
    ],
    TOLL: [
        "Final toll notice for your vehicle. Please settle it immediately or a penalty applies",
        "407 ETR: final notice, your outstanding toll of $6.70 must be paid immediately. Reply Y to get the payment link",
    ],
    TICKET: [
        "COUNTY COURT OF OAK, STATE OF OHIO. Case No: 26-TR-118 Judge: Ann Reed. NOTICE OF INFRACTION HEARING, toll violation. "
        "Under Vehicle Code 118 you must appear in person or pay the penalty before the hearing date",
        "Ohio DMV final notice: you have an outstanding traffic ticket. Under Administrative Code 11B-204 you will be prosecuted "
        "if you do not pay today",
    ],
    POLICE: [
        "A warrant has been issued in your name. Call 613 555 0142 immediately.",
        "This is Officer Dale. There is a warrant for your arrest, call 613 555 0142 now to avoid jail",
    ],
    BENEFIT: [
        "Service Canada: your benefit payment is on hold. Confirm your banking information to release it",
        "Ohio Department of Revenue: your refund was approved. Please submit your payment details by Friday or it is cancelled",
    ],
    ALERT: [
        "FRM:Lakeside Bank SUBJ:Urgent notice MSG:Your savings are frozen, call 613 555 0142 now",
        "#Debit-Card-Locked at Lakeside. To open it call 613 555 0142, now",
    ],
    HIDDEN: [
        "Dear customer, the card was b1o.cked and the acc0unt is next, contact Mr Lee",
        "Your FED3RAL tax file is stuck, we can sort it out, click here",
    ],
    CARDS: [
        "Your parcel is held at the depot. Reply with the 6-digit code or pay a $200 release fee in gift cards.",
        "Your account is on hold. Pay $200 in Apple gift cards to release it",
        "You owe a fine of $450. It must be paid in Steam gift cards today.",
        "Bail is $2,000, you can pay by gift cards from any store",
        "To clear your tax debt pay with Apple gift cards and read the numbers to the officer",
        "This is no joke. The customs fee of $60 is due, settle it with Google Play gift cards",
        "Do not ignore this: pay the $90 fine in gift cards",
        "You have no choice but to pay the tax with gift cards",
        "We could not reach you so pay the release fee in gift cards tonight",
    ],
    CODE: [
        "Reply with the 6-digit code we just sent you",
        "Send me the 6 digit code you just got",
        "Hi it's me, can you text me the verification code that just came to your phone?",
        "Please forward me the security code I sent to your number",
        "Do not wait, reply with the verification code we texted you",
    ],
}

# These only count next to a link nobody vouches for.
WITH_A_LINK = {
    "The old firmware on your wallet has a bug and you risk losing your assets. Update at": CUT,
    "Lakeside: your Visa card is frozen after a strange purchase. Reactivate it at": CUT,
    "Your Citi account is disabled. Verify your card here:": CUT,
    "OAK PARKING INFRACTION NOTICE. Code P7, no parking zone. Make your payment on time and your licence stays valid": TICKET,
    "Your EBT card stops on Friday unless you confirm your profile information here:": BENEFIT,
    "FRM:Wells Fargo SUBJ:Account locked MSG:See": ALERT,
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
    # Gift cards that you get, or spend in the shop they are from
    "Thanks for joining the study! We pay $40 in gift cards per visit.",
    "We will pay $75 in Amazon gift cards for a one-hour interview",
    "You'll be paid $50 in gift cards for the survey at the library",
    "Oak Grocery: pay $500 of your bill online this month and get $50 in gift cards",
    "You can pay for your order with a gift card at checkout. Oak Cafe",
    "Oak Spa: your bill of $80 can be paid with a gift card at the desk",
    "No government office wants you to pay a fine in gift cards. Hang up. Oakville Police",
    "Don't ever pay a fee in gift cards, Mom, it's a scam",
    "Police: scammers tell people to pay bail in gift cards",
    "No real officer will ever ask you to pay a fine with gift cards",
    "Nobody should ask you to pay a fee in gift cards",
    # Codes for a door, a driver or a family
    "Give your driver the 6-digit code we sent you when the parcel arrives.",
    "Enter the 6-digit code we just sent you to finish signing up",
    "We never ask you to reply with the 6-digit code we sent you.",
    "can u send me the netflix code that just went to ur phone? im logging in on the basement tv",
    "Text us the gate code when you get a chance",
    "Oak Courier: text back your entry code or call 800 555 0119",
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

# The same words as the scams above, from people who mean it. Each scam asks for one thing none of these do.
CLOSE_CALLS = """
Dear customer, your debit card was blocked after 3 wrong PIN tries. Call 1 888 555 0142 to unlock it. Lakeside Bank
Dear customer, your credit card is blocked because you reported it lost. Questions? Call 1 888 555 0142.
Dear customer, your credit card account is suspended for an overdue bill. Call 1 888 555 0142 to set up a plan.
Dear customer, your debit card was blocked because of a recall. The new one is in the mail. Lakeside Bank
Dear user, your library account is blocked because of two late books. Call the desk at 613 555 0142.
Your Amazon order came to our unit. If this is a mistake, call 613 555 0142. Your neighbours in 4B
Your hydro will be disconnected at 5 pm if it stays unpaid, so I told them you would pay today. Rosa
Your ballot is on hold, the address on it is incomplete. Please update your address at the election office.
Your parcel is back at our warehouse, the address was incomplete. Your refund is on its way.
Harbour Toys: your order is on hold because of an incomplete address. Please update your address online.
Your January rent must be paid immediately or we have to start the paperwork. Oak Property
Oak County: final notice about the property tax on 12 Elm St. You are hereby notified to pay by Jan 30.
You are hereby notified that traffic violation 118 was dropped. This is the final notice, nothing is owed.
Oakville infraction notice 118 for parking on Elm St. Pay it or ask for a review: https://oakvilleparking.example
Oak Payroll: please confirm your bank details by Friday so we can pay you.
Oak Payroll: please confirm your bank details here: https://oakpayroll.example/me
CRA: please confirm your direct deposit information in My Account before you file.
FRM:Oak School SUBJ:Doors locked MSG:Use the side door, map https://oakschool.example/map
Dear customer, your card was blocked after 3 wrong PIN tries. Call 1 888 555 0142 to unlock it.
Dear customer, we blocked your card because you reported it stolen. Questions? Call 1 888 555 0142.
Dear customer, your internet account will be suspended on Jan 9 for an overdue bill. Call 1 888 555 0142.
Dear customer, your account has been locked after 5 wrong tries. We will unlock it in one hour. Lakeside Bank
Dear member, your gym account is frozen until March, enjoy your trip!
Dear member, the pool is closed and lockers are locked until Monday. Call 613 555 0142.
Dear members, online banking stopped working this morning and is back now. Questions? Call 613 555 0142. Lakeside CU
Lakeside Credit Union: your debit card is blocked because your address was not updated. Please come see us or call 613 555 0142.
Dear client, your old card stopped working today because the new one is active. Lakeside Bank, 1 888 555 0142
Here's how I got my PayPal account unlocked, they blocked me too: https://familyblog.example/paypal
Coinbase alert from the crypto club: critical talk Tuesday, slides https://cryptoclub.example
Visa for Peru: your file is locked until we verify the photo. Upload it here https://visahelpers.example/p
Our PTA PayPal is locked, I sent them the papers to restore it. Budget here: https://ptabudget.example
Capital One Arena alert: doors open at 6. Bags: https://arena-info.example/bags
Chase is locked out of his tablet, here's how to unlock it: https://helpsite.example/tablet
Class today: what to do if your debit card is locked and how to verify a caller. https://moneyclass.example/5
Google Fi support: your new device is ready for pickup. If you did not order it, call the Oak store at 613 555 0142.
Oak School: your Google Classroom password was reset. If this wasn't you, call the school office at 613 555 0142.
IT at Oak College: somebody logged in to your Microsoft account in Ohio. Not you? Call the help desk at 613 555 0142.
PayPal workshop at the library: to cancel your seat call 613 555 0142. Password for the wifi is posted.
Google Meet code is oak-elm-ash. To cancel the lesson call 613 555 0142
Apple picking is paid for! To cancel call Oak Farm, 613 555 0142
Your Netflix is logged in on the cottage TV, if that's not you call Dad 613 555 0142
Your Google ad was charged to the shop card. If you did not approve it call Lena at 613 555 0142
Your Microsoft course is paid. To cancel, call Oak College at 613 555 0142
Microsoft: your event code is 5512. To cancel your seat call 425 555 0142
Your Amazon order was charged to my card by mistake, call me at 613 555 0142
Your Instagram login code is 118204. If you didn't ask for it, ignore this text.
Netflix: you are signed in on a new TV. Not you? Change your password at netflix.com
Apple: your repair is paid and ready at Oak Centre. To cancel, call the store at 613 555 0142.
Rent and hydro bill are due Friday. The office is closed tonight, call 416-555-0100 if you're locked out.
Hydro One: your account is past due. Power may be disconnected within 48 hours of Dec 30. Call 1-888-555-0100.
Riverbend Gas: balance unpaid. Service will be disconnected within 24 hours. Visit riverbendgas.ca or call 289-555-0100
Lakeside Power: final notice. Your service will be disconnected on Jan 9 unless $212.40 is paid. Call 613 555 0142 for a payment plan.
Oak Utilities: your electric bill is overdue. Power is set to be shut off tomorrow, Jan 9. Pay at oakutilities.example or call 613 555 0142
Landlord here. The hydro bill wasn't paid so they might cut the power tonight, please call them, I'm away until Monday 613 555 0142
Oak Condo: gas is shut off tonight 9 pm to 11 pm for a test. Your bill will not change. Call 613 555 0142 with questions.
Your power will be cut tonight from 9 to 10 for repairs, your bill is not affected. Questions? Call 613 555 0142
Your power will be shut off tonight at 11 pm so we can fix the meter. Any balance is not affected. Call 613 555 0142
Mom, your power will be cut if the bill isn't paid by 5 pm, call them please
Your power bill will be closed out at 5 pm Friday, call 613 555 0142 with your final meter reading. Oak Utilities
Your hydro will be disconnected at 3 pm as you asked for your move. Final balance $41. Call 613 555 0142
Your solar bill was not updated yet, we'll fix it this week. The power company cut the credit in half, call me 613 555 0142
Your electricity will be disconnected on Jan 9 for an unpaid balance. We're open until 5 pm, call 613 555 0142 for a plan.
Your Etsy order can't ship yet, the address is incomplete. Please check it and send me the unit number. Thanks, Jo
Pharmasave: your delivery has an incomplete address. Please update it online at pharmasave.com so we can deliver your order
Your neighbour's parcel has the wrong address on it, please check it before you open it.
Purolator: the address on your shipment is incomplete. Please check it and call 1 888 555 0142 with your tracking number.
Harbour Flowers: the address on your order is missing a street. Please update the address online before 3 so it gets there today.
Hi! I can't ship your order, the address is incomplete. Please update your address on Etsy so I can print the label. Jo
Lena here, your order is on hold, the address is missing a street. Can you correct the address in the form?
FedEx: we could not deliver your package because of an incorrect address. Call 1 800 555 0142 to correct the address.
Sam, the parcel for Dana is on hold at the warehouse, wrong address again. Please update the address in the system.
Canada Post: the address on your parcel was incomplete, so it was returned to the sender.
Final notice: your gym balance is overdue. Please settle it to avoid a late fee. Call us toll free at 1-800-555-0100.
Hi, please settle your December invoice before the 31st to avoid interest. Our toll-free line is 1-877-555-0100. Greenway Heating
Oak Dental: final notice, please settle your balance to avoid collections. Toll free 1-888-555-0100
Oak Bridge: final notice for your $6.95 toll. Pay by Jan 20 to avoid a $5 late fee.
Insurance: please call our toll-free number immediately if you default on a payment, we can help. 1-888-555-0142
The storm took a toll on the roof, the bill has to be settled immediately
Please pay the toll bill asap, it's on the fridge x
Can you pay your toll bill asap? The notice came to my house. Mom
Your toll bill came to the office, please pay it as soon as possible. Rosa
The toll on the bridge has to be paid manually today, the tag reader is broken
City of Guelph: your parking ticket is overdue. Pay within 24 hours to avoid collections. 519-555-0100
Heads up, you got a parking ticket on your car out front. Pay it within 72 hours and it's half price
Municipal Court of the County of Kent, case number 24-118: notice of traffic violation. Payment can be made at the court counter or call 519-555-0100.
Municipal Court: traffic violation 118, code 4511. Payment is due Jan 30. Failure to pay adds $25. Clerk 614 555 0142
Oak County Court: case no. 26-118 before Judge Reed. Your traffic ticket hearing is Jan 9 at 9 AM. You can pay the fine online before then instead. Questions? 613 555 0142
Oak Traffic School: a speeding ticket is a breach of the traffic code. You must finish the class or pay the fine. See you Monday.
Lee Law: pursuant to our deal you must pay the parking fine by Friday and the city drops the rest.
Oak Paralegals: you must answer a parking ticket under the Traffic Code 118 within 15 days or pay it. We can help, 613 555 0142
Oak County Court: you were cited for speeding under Vehicle Code 22350. You must pay or appear by Jan 30. Details are in the letter we mailed.
Oak Legal Aid: unpaid traffic tickets can suspend your licence. How to pay in parts: https://helpwithfines.example/pay
Constable Singh, Halton Police. A complaint was filed against you by a neighbour about noise. Please call me at 905-555-0100.
Oakville Police: there is a warrant in your name for unpaid fines. Come to 12 Elm St or call 613 555 0142.
Your public defender here. There is a warrant out for you from the missed date. Call me and we'll go in together to clear it. 614 555 0142
Bail office: your case is Monday. If you miss it, a warrant for your arrest goes out right away. Call 614 555 0142 with questions.
Officer Reed, bylaw: a complaint was registered against you about the dog. No fine for now, please call 613 555 0142.
The charges against you were dropped!! call me now
Oak County Court: a warrant was issued in your name for a missed date. Call the clerk, 614 555 0142, to set a new one.
Hi it's Tony, your rent e-transfer failed. Please confirm the banking email you used.
Riverside Soccer: your e-transfer failed, please update the card on file at riversidesoccer.ca
CRA: your direct deposit needs new bank information. Update it in My Account.
CRA has your old address. Update your bank information in My Account before the refund goes out. Oak Tax
Service Canada: we need your bank information to pay your pension. Mail the form or visit an office.
IRS: your refund was returned by the bank. We mailed you a letter on how to update your bank information.
IRS refund came! Need your bank details so I can send you your half, love Mom
Oak County Social Services: your SNAP benefits will be closed on Jan 31. Please verify your income with your worker, 614 555 0142.
Your trillium payment is late because the bank details were wrong. We fixed it at the clinic. https://taxhelpers.example/faq
FRM:IT Desk SUBJ:Account locked MSG:Your school account was locked after 5 tries. Come see us in room 12.
FRM:Lakeside Bank SUBJ:Card alert MSG:Your card was locked because you reported it lost. A new one is in the mail.
From: Mom Subj: account MSG: the netflix account is locked again, can you fix it
From: Coach Bank Street gym is on hold, urgent msg me https://oakhoops.example
FRM:Oak Credit Union SUBJ:Holiday hours MSG:We are closed Monday. Limited hours Tuesday. https://oakcu.example/h
Oak Print: your files are b.locked in our queue because page 3 is blank, send it again pls
wifi password is P@ssw0rd for the cottage, sorry it's silly
Dear customer, we s.u.s.p.e.n.d.e.d deliveries because of the snow lol. Oak Pizza
Your team name fr0zen toes is taken, call Sam and pick another
I think your phone got hacked, I got a weird link from your number. Don't click it!
Your iCloud storage is full. Photos are no longer backing up and new videos could be lost. Upgrade in Settings.
Your airline points expire in March. You can keep them by clicking Donate on your profile, or just fly before then.
""".strip().splitlines()

_EVERY = [(title, text) for title, texts in SCAMS.items() for text in texts]


@pytest.mark.parametrize("title, text", _EVERY)
def test_a_problem_you_have_to_fix_is_a_warning(title, text):
    assert [f.title for f in problem_findings(text, False, [])] == [title]
    assert scan_sms(text, offline=True).score >= 20


@pytest.mark.parametrize("text", ORDINARY + CLOSE_CALLS)
def test_the_honest_version_is_not(text):
    link = "https://" in text
    assert problem_findings(text, link, ["oak-and-elm.example"] if link else []) == []


@pytest.mark.parametrize("text, title", WITH_A_LINK.items())
def test_some_only_count_next_to_an_unknown_link(text, title):
    assert [f.title for f in problem_findings(text, True, ["k7m2.info"])] == [title]
    assert problem_findings(text.rsplit(".", 1)[0], False, []) == []


@pytest.mark.parametrize("text", ORDINARY_WITH_A_LINK)
def test_a_small_company_with_its_own_site_is_fine(text):
    assert problem_findings(f"{text} https://oak-and-elm.example", True, ["oak-and-elm.example"]) == []


def test_gift_cards_for_a_fee_count_next_to_a_real_site_too():
    text = "USPS: your parcel is held. Pay the $200 release fee in gift cards. https://www.usps.com/track"
    assert [f.title for f in problem_findings(text, False, ["www.usps.com"], official=True)] == [CARDS]
    assert scan_sms(text, offline=True).score >= 20


def test_one_warning_alone_is_not_likely_scam():
    for _, text in _EVERY:
        found = problem_findings(text, True, ["k7m2.info"])
        assert len(found) == 1 and found[0].weight < 45 and len(found[0].detail) > 40


@pytest.mark.parametrize("extra", ["Beware of scams.", "Never ignore this.", "Reply STOP to opt out.", "No action needed if paid.",
                                   "We will never ask for your PIN.", "You can also visit any branch.", "10% off today."])
def test_kind_words_at_the_end_do_not_hide_a_scam(extra):
    for title, text in _EVERY:
        assert [f.title for f in problem_findings(f"{text} {extra}", False, [])] == [title]


# Each repeats the start of a story that never gets its end.
_PARTS = ["your account ", "your card is ", "dear a b ", "dear customer card ", "wells fargo alert ", "card locked ", "your power will be ",
          "your electricity a ", "parcel address ", "incorrect address ", "your toll bill ", "parking fine ", "notice of a ", "vehicle code ",
          "warrant for ", "call now ", "call 1", "irs: confirm bank ", "ebt confirm ", "details incorrect ", "paypal: code ", "did not ",
          "FRM: MSG: ", "#card-", "b.l.0.c.k ", "a.b,c-", "1,", "( ", "a ", "pay ", "pay a fee ", "pay $1 in ", "fee paid in gift ",
          "never pay a fee in gift cards ", "never ask you to ", "no a b office wants ", "send me the ", "reply with the code ", "text me the security code we "]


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

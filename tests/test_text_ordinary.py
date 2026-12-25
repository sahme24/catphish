"""Ordinary texts that sit close to the scam stories: shops, clinics, banks,
schools, couriers, employers, friends and family. None may get a warning. All
messages here are invented."""

import pytest

from threadline.sms import scan_sms

ORDINARY = """
Oak Gym: your class at 6 PM was cancelled. Book another at https://oakgym.ca/book
Your lesson payment is due Friday. Pay here: https://maplemusicschool.ca/pay
Lakeside Dental: Your balance is $64.20. Pay online at https://lakesidedental.ca/pay
Thanks for your payment of $64.20. Receipt: https://lakesidedental.ca/r/551
Hi Sam, please confirm your email for the newsletter: https://birchandco.com/confirm
Your interview with Harbour Cafe is confirmed for Tuesday at 2 PM. Directions: https://harbourcafe.ca/find-us
Harbour Cafe is hiring servers, $18 an hour plus tips. Apply: https://harbourcafe.ca/jobs
Your prescription could not be filled because your insurance details are out of date. Call us at 613 555 0142.
Your booking at Pine Lodge is confirmed. Free cancellation until June 10: https://pinelodge.ca/b/22
Congratulations on your new home! Here's your closing checklist: https://capitalrealty.ca/list
Congrats on 5 years at the gym! Pick up a free t-shirt at the desk.
Your photos are ready to view: https://jonesphotography.ca/gallery/smith
Your video call with Dr. Osei starts in 10 minutes. Join: https://doxy.me/drosei
Take our 2 minute survey about your stay: https://pinelodge.ca/survey
You're invited! Lea's birthday, June 14. RSVP: https://partyinvite.example/lea
Your parcel from Fern & Pine will arrive tomorrow. Manage delivery: https://fernandpine.com/d/8812
Your parcel was delivered to your front door. Photo: https://fernandpine.com/d/8812
Fern & Pine: your return was received. Your refund of $42.10 will show in 5 days.
Fern & Pine: we've refunded $42.10 to your card. Details: https://fernandpine.com/r/12
Your subscription box has shipped. Track: https://paperlantern.com/t/1
Your trial ends tomorrow. Keep your plan or cancel at https://paperlantern.com/account
School fees for the ski trip are due June 5: https://schoolcashonline.com
Your child's bus is running 20 minutes late. Updates: https://ottawaschoolbus.ca
Town hall on the new bike lanes, Tuesday 7 PM. Details: https://glebereport.ca/lanes
Vote for our bakery in the best of Ottawa awards! https://bestofottawa.example/vote
Your policy documents are ready: https://sentinelinsurance.ca/docs
Your car insurance renews on July 1. Review your policy at https://sentinelinsurance.ca/renew
Your mortgage application is approved! Call me at 613 555 0142 to go over the next steps. Lena
Hi, it's Lena from Capital Tax. We need two more slips to finish your return. Can you drop them off?
Your lease renewal is ready. Please sign by June 20: https://rentmaple.ca/sign/4
Building notice: fire alarm test on Wednesday at 10 AM.
Your storage unit payment is overdue. Please call the office at 613 555 0142.
Your water heater rental bill is $38.20. Questions? Call 613 555 0142.
Hi, this is Jo from Red Cross. Can we count on you to volunteer Saturday?
Our charity run raised $12,400 thanks to you! Photos: https://runforkids.ca/2026
You have a new message from your teacher in ClassDojo.
Sam shared a photo album with you: https://photos.app.goo.gl/xyz
Is your house number 14 or 41? I'm the courier and the label is smudged.
Hi, I'm outside with your groceries. The gate code doesn't work, can you send me the code?
My number is changing on Friday, I'll text you from the new one.
Can you send your name and age for the kids' tournament list?
Please bring your passport and two photos to the appointment.
You're eligible for a free eye exam this year. Call 613 555 0142 to book.
Your membership expires on June 30. Renew at https://oakgym.ca/renew
Your account at Oak Street Books was created. Shop: https://oakstreetbooks.com
Your password for Oak Street Books was changed. Not you? Call 613 555 0142.
You were outbid on the oak table! Bid again: https://capitalauctions.ca/lot/71
You won lot 71, the oak table, for $120. Pay and pick up by Friday: https://capitalauctions.ca/lot/71
Trading cards night at the store this Friday, join us!
Join our investing club on Tuesday at the library, 7 PM. All levels welcome.
Your stock order to buy 10 shares of SHOP was filled at $98.20.
I'm stuck in traffic, start without me.
I lost my card, can you send me $40 by e-transfer? I'll explain tonight.
Can you do me a quick favour and buy milk on the way home?
Boss says we need you Saturday, are you available?
RBC Alert: A new payee, Maple Property Mgmt, was added to your account. If this wasn't you, call the number on the back of your card.
Scotiabank: You signed in from a new device on June 3. Not you? Open the Scotia app to lock your account.
CIBC: We declined a $212.40 purchase at BOLT TIRES. If you made it, reply YES and try again.
Your credit card statement is ready. Minimum payment $35.00 is due July 14.
TD: Your new card is on its way. Activate it in the TD app when it arrives.
EQ Bank: Your transfer of $300.00 to Jordan was completed.
Chase: We noticed unusual activity on your card ending 8841. Please call the number on the back of your card.
Your debit card has been blocked as you requested. A new one will arrive in 5 to 7 business days.
Your account will be unavailable on Sunday from 1 AM to 4 AM while we do maintenance.
Barclays: You've set up a new Direct Debit to OAK GYM. No action needed if you recognise it.
HSBC: Your payment to C Doyle for £45.00 is complete.
Dear customer, your account number ending 4471 was credited with Rs 12,000 on 04 June. SBI
Dear Customer, your card ending 2210 will be blocked on your request within 2 hours. HDFC Bank
UPS: Your package is delayed by weather. New delivery date: Wed June 12. Track at ups.com
Purolator: A signature is needed for your parcel. We will try again tomorrow between 9 and 12.
Intelcom: Your package is 3 stops away. Track: https://intelcom.ca/en/track/ABC
DHL: Duties of $14.20 are due on your shipment. Pay at https://www.dhl.com/ca/pay before delivery.
Hi, it's Marco with your delivery. I'm outside but the buzzer doesn't work. Can you come down?
Hi this is your Uber Eats driver, I can't find your building. What's the entrance?
Left your parcel with the neighbour at 14B because no one was home.
Your order from Fern & Pine has shipped! Track it here: https://fernandpine.com/track/8812
Out for delivery today: your order from Oak Street Books. https://oakstreetbooks.com/o/551
Your furniture delivery is booked for Friday, 8 AM to 12 PM. Reply C to confirm.
Your order is ready for pickup at our Rideau store until 9 PM. Bring your order number.
Your Google verification code is 339201.
Use 551802 to sign in to your account. We'll never ask you for this code.
Your Wealthsimple code is 771204. If you didn't request this, change your password in the app.
WhatsApp code: 482-911. Don't share this code with others.
Your one-time passcode for Service Canada is 660421. It expires in 10 minutes.
Your appointment with Dr. Osei is Mon June 9 at 9:15 AM. Reply C to confirm or call 613 555 0142.
Reminder: blood test tomorrow at 8 AM. Please don't eat or drink after midnight.
Lakeside Dental: please fill in your new patient form before your visit: https://lakesidedental.ca/forms
Vet reminder: Biscuit is due for a vaccine. Call us at 613 555 0142 to book.
Hey it's Dana, I lost my old phone, this is my new number. Are we still on for Sunday?
Hi it's Ravi from the hockey team, I got a new number so save this one.
Mom I'm using Lea's phone, mine is charging. Dinner at 6?
Dad, my phone screen cracked again lol. Can we go to the repair shop on Saturday?
Hey, can you send me the wifi code for the cottage?
Can you send me the door code? I'm at the front.
I sent you the photos from the wedding, check your email!
Can you lend me $20 until Friday? I'll pay you back.
I left my wallet at home, can you grab lunch and I'll e-transfer you?
Send me your address and I'll mail the invitation.
What's your account number? I'll transfer the rent tonight.
Can you pick up a gift card for Aunt Rosa's birthday? $50 is fine.
I'm in a meeting, can't talk. Text me if it's urgent.
Are you available Saturday? I have a shift open from 10 to 6.
Is the bike still available? I can pick it up tonight for the asking price.
Hi, I'm interested in the couch you posted. Would you take $80?
Long time no see! Are you coming to the reunion?
Sorry, wrong number!
Hi Alex, this is Priya, a recruiter at Northgate Staffing. I saw your resume and have a warehouse role at $24 an hour. Is this a good time to call?
Congratulations Sam, you got the job! Please come in Monday at 9 to sign the paperwork.
Your timesheet was approved. Pay day is Friday.
Congratulations to our raffle winner, ticket 4471! Pick up your prize at the school office.
You won the auction for the lamp! I'll be home after 6 if you want to pick it up.
We won! 4-2, best game of the season.
You've earned a free coffee! Show this text at the counter by June 30.
You have 4,200 points. Redeem them in the PC Optimum app.
20% off everything this weekend at Birch & Co. Shop: https://birchandco.com/sale Reply STOP to opt out.
Red Maple Food Bank: Thank you for your gift of $40. Your tax receipt is in the mail.
Red Cross: To help families after the floods, donate at https://www.redcross.ca/donate
The Humane Society's bake sale is Saturday from 10 to 2. Hope to see you there!
Rogers: We're sorry about yesterday's outage. A credit of $5.00 will appear on your next bill. You don't need to do anything.
Bell: Your payment of $88.10 was received. Thank you.
Fido: Your payment was declined. Please update your card in the Fido app.
Hydro Ottawa: Your bill of $112.40 is ready. Due June 22.
Hydro One: Your power was cut off by a fallen tree. We expect it back by 7 PM.
Toronto Water: Water on your street will be shut off on June 11 from 9 to 3 for repairs.
407 ETR: Your invoice is ready. Sign in at 407etr.com to view it.
City of Ottawa: Your parking permit expires on June 30. Renew at ottawa.ca/parking
CRA: You have new mail in My Account. Sign in at canada.ca/my-cra-account
Elections Canada: Your polling station is Lisgar Collegiate, open 9 to 9 on Monday.
My tax refund finally came! Dinner's on me.
Your tax return is done. Your refund should be about $640. Come by to sign. Lena at Capital Tax
Budget reminder from your credit union: your term deposit matures June 15. Visit a branch to renew it.
Your car loan payment of $310.22 comes out on the 15th.
Your loan application was received. An advisor from the Bank St branch will call you this week.
Library: your book on beginner investing is ready for pickup.
Did you see the news about Bitcoin? Wild. My brother won't stop talking about it.
Your gym access was paused because your membership ended. Come by the front desk to restart it.
Your subscription to Paper Lantern renews tomorrow for $6. Manage it at https://paperlantern.com/account
Your table is ready! Please come to the host stand in the next 10 minutes.
Please join the Zoom call here: https://zoom.us/j/5550142
Here's the menu for Friday: https://thegreenfork.ca/menu Let me know what you want.
Here are the photos from the trip: https://photos.app.goo.gl/abc123
Check out this video, it's so funny https://youtu.be/abc123
Soccer signup is open. Reply with your name, phone number and email if you want a spot.
School: picture day is Thursday. Order forms: https://smileyschoolphotos.com/order
Condo board: the garage will be locked for cleaning on Tuesday. Move your car before 8 AM.
Your car is ready. The total is $412.60. We close at 6.
Hi, it's the plumber. I can come at 3 instead of 1, is that OK?
You have 2 new voicemails. Dial *98 to listen.
You left something in your cart at Fern & Pine: https://fernandpine.com/cart
Your electricity bill was paid on June 3. Thank you.
Your SIM card has been shipped and will arrive on Thursday. Put it in your phone and restart it.
How was your visit to Lakeside Dental? Tell us here: https://lakesidedental.ca/review
Your reservation at Pine Lodge is confirmed. To cancel it, visit https://pinelodge.ca/b/22
Your order is confirmed. You can cancel it here until 5 PM: https://fernandpine.com/o/88
Your appointment request was received. To change or cancel, click https://lakesidedental.ca/a/4
Sam sent you a voice message in WhatsApp. Open the app to listen.
Is this the photo you wanted? https://jonesphotography.ca/p/5
Your item has a bid of $40 on Capital Auctions: https://capitalauctions.ca/lot/12
Your prepaid service will stop on June 9. Top up $25 to keep your number: https://prairiemobile.ca/topup
Your home internet installation is booked for Monday. Need to change it? https://prairiemobile.ca/visit
We noticed you haven't finished your application to Lakeside College. Continue: https://lakesidecollege.ca/apply
You've been accepted to Lakeside College! Reply to your offer by June 30: https://lakesidecollege.ca/offer
Your childcare payment for June was received. Thanks! Sunny Days Daycare
Your ticket for Saturday's show: https://glebetheatre.ca/t/8812 Doors open at 7.
Sale ends tonight! Get a free tote with any $50 order: https://birchandco.com
Your warranty claim was approved. Drop off the kettle at any store.
Your insurance claim 5512 was approved. $310 will be deposited in 3 days. Sentinel Insurance
The government announced a new dental plan. My mom is eligible!
I got covid again, can't come tomorrow. Do you have any tests left?
Can you check if the package on the porch is mine?
The team bus leaves in 10 minutes, please hurry!
Please return the signed form as soon as you can: https://glebeschool.ca/forms
Urgent: we need two more volunteers for tonight's shelter shift. Call me!
Final reminder: book club is tonight at 7, bring the snacks.
Please reply within 24 hours if you want to keep your spot on the waitlist.
T-Mobile: Your order has shipped. Track it at https://www.t-mobile.com/orders
Join the book club chat: https://chat.whatsapp.com/AbC123
Here's my share of dinner, my link is https://venmo.com/u/fern77
The slides from today's class are here: https://docs.google.com/presentation/d/abc
Your ad on Kijiji got a reply. Read it: https://www.kijiji.ca/m-msg
Your interview on Monday is on Zoom: https://zoom.us/j/5550142 Good luck!
The door code for the cottage is 4471, can you send it to Lea too?
Secret Santa: you drew number 14. Budget is $25, party is Friday!
Coach here. For the roster I need each player's name, birthday and jersey size, bring them to practice.
Picking up Costco gift cards for the teachers, want to chip in $10?
Following our interview on Tuesday, please book a second chat: https://calendly.com/harbour-cafe/second-chat
Alberta Health Services: your test result is ready. Sign in at albertahealthservices.ca
Is the bike still available? I can pick it up tonight and pay cash. https://www.kijiji.ca/v-bikes/5512
CRA: your tax refund of $212.40 was deposited to your account on March 3.
UniUni: your parcel arrives today between 2 and 5. Track it at uniuni.com
Calgary Public Library: two holds are ready for pickup. calgarylibrary.ca
Oak Valley Water: your December bill of $61.20 is overdue. Pay at oakvalleywater.ca
Heron & Finch: your payment didn't go through, please update your card at heronandfinch.com
Lakeside Credit Union: a payee was added to your account. If this wasn't you, call the number on your card. lakesidecreditunion.ca
The Birch Theatre - your refund of $48 for Friday's show is on its way. birchtheatre.org
City of Kamloops: your utility bill is ready to view. kamloops.ca
Pine Street Clinic: your visit is moved to Monday. If this wasn't you, call immediately on 613 555 0142 so we can keep it.
Staff gift cards are at the front desk. Pick yours up before Friday!
Thanks team! Employees can collect a holiday gift card from Lena in room 4.
Lakeside School: please send your child's name, age and phone number for the ski trip.
Swim club sign-up: reply with each player's name, age and emergency phone number.
Following our interview on Tuesday, we'd like to offer you the position at $24 an hour. Reply by Friday!
Indeed: Harbour Cafe viewed your application. https://www.indeed.com/myjobs
Con Edison: you still owe $84.12 for November. Pay by Jan 5 to avoid a late fee: https://www.coned.com/pay
Thames Water: your payment didn't go through. Update your card at thameswater.co.uk/account
Canadian Red Cross: your donation of $50 failed. Try another card at redcross.ca/donate
State Farm: your policy is cancelled on Jan 9 unless we get your payment. Pay at https://www.statefarm.com
""".strip().splitlines()


@pytest.mark.parametrize("text", ORDINARY)
def test_ordinary_text_gets_no_warning(text):
    case = scan_sms(text, offline=True)
    assert case.verdict == "LIKELY CLEAN"
    assert not [f.title for f in case.findings if f.weight >= 20]


# Honest texts that older checks used to warn about, by what they have in common.
CLOSE_CALLS = """
Oak League sign-ups are open! https://oakleague.org/join
Pick-ups moved to the back door today, here's the map: https://oakschool.ca/map
Apple Tree Daycare: the winter schedule is up. https://appletreedaycare.ca/winter
Apple picking starts Saturday at Oak Farm! Hours: https://oakfarm.ca/apples
It's time to renew your Apple Health coverage. Visit wahealthplanfinder.org by Friday.
Oak Eyecare: your Apple Pay receipt for $40 is here: https://oakeyecare.ca/r/1
Harbour Repairs: your UPS battery backup is fixed. See the notes: https://harbourrepairs.ca/n/4
Harbour Books: we ship with Canada Post this week, expect small delays. https://harbourbooks.ca/news
TD Garden: doors open at 6 for tonight's game. Parking info: https://tdgarden.com
Our Amazon rainforest talk is on Thursday. Sign up: https://oakmuseum.ca/talks
Tickets are $10, pay by Interac at the door. Details: https://glebetheatre.ca/t
Lakeside CU: we blocked card 4412 after $64.10 at OAK GAS. Was it you? Text back, reply Y2 for yes or N2 for no. Help: 613 555 0142
Oak School District: your parent account is locked. Please call the school office at 613 555 0142 to reset it.
Lakeside Power: your service will be disconnected on Jan 20 for an unpaid balance of $184.20. Call 613 555 0142 to make a payment plan.
Oak Cable: your service will be disconnected Jan 9 because the bill is unpaid. Call 613 555 0142 to set up a plan.
Maple Wireless: your line will be suspended on Jan 5. Pay $45 by then or call 1 888 555 0142 for more time.
Oak Clinic: your portal access was disabled after 3 wrong passwords. Call reception at 613 555 0142.
Oak Library: your card is blocked because you owe $12. Call the desk at 613 555 0142.
Fulton Municipal Court: you have a hearing on Jan 20 at 9 AM. If you miss it, a warrant may be issued. Call 404 555 0142 to ask for a new date.
Oak County Court: jury duty starts on Jan 12. If you don't come, the judge may issue a warrant. Questions? 613 555 0142
Ottawa Police: thank you for your fraud report. Your file number is 118. Call 613 555 0142 to add to it.
Service Canada: your appointment is on Jan 9 at 10. Call 1 800 555 0142 to change it. Beware of fraud, we never ask for payment.
Washington Connection: apply for Medicaid before Jan 31. Visit washingtonconnection.org
Health plan reminder: renew your Medicaid coverage before Jan 31 at coveredca.com
MNsure: your health plan needs an update from you by Jan 15. Sign in at mnsure.org
University of Ottawa: there is a hold on your account. See uozone.uottawa.ca
UBC: your student account has an unpaid balance. Log in at ssc.adm.ubc.ca to review your account.
Oak State University: a hold was placed on your account. Details at my.oakstate.edu
Airbnb: we couldn't charge your card for the March trip. Add another card at airbnb.ca before Tuesday.
Indeed: 4 new jobs match "line cook" near Ottawa. See them at indeed.com
ZipRecruiter: a new job matches your resume. https://www.ziprecruiter.com/jobs/551
Scene+: you came third in the popcorn contest you entered, and your prize is 500 points. Look at sceneplus.ca
Oak Contest: thank you for entering our draw. We'll call the winner on Friday from 613 555 0142.
Oak Lottery Pool: we won $40 on Saturday, your share is $4. Call Lena at 613 555 0142.
Your lottery subscription renews on Friday, one ticket for £12. Change your card at postcodelottery.co.uk
City of Kamloops: your property tax refund of $120 is ready. Claim it by filling in the form at kamloops.ca
Capital Tax: the CRA owes you a refund of $310! Submit your signature so we can file. Lena
Capital Tax: your tax refund estimate is $640. Follow the link in our email to approve the return.
Birch & Co: your bonus points are worth $5 until Friday. Redeem here: https://birchandco.com/points
Hey, it's Mom. New number, the old phone fell in the pool. Save this one!
Oak Farm: we're hiring for apple picking, about $180 a day. Apply at the farm store or call 613 555 0142.
Our school raised $1,250,000 for the new library. Donate at the front office!
The charity work at the shelter won a $2 million grant. So proud of the team.
I left my card at home and I'm at the gas station, can you send me $30? Same account as always
Could you get a gift card for Rosa? The staff all chipped in, the money is in the envelope.
Reply YES to open your pickup locker, then follow the message on the screen.
Oak Bridge: you have an unpaid toll of $4.50. Pay by Jan 20 to avoid a $5 late fee.
City of Kingston: your parking ticket is overdue. Pay it at City Hall or online to avoid extra fees.
Oak University Parking: your ticket is outstanding. Please pay before exams to avoid a hold on your grades.
Speed dating at the community hall this Friday! Tickets: https://oakhall.ca/speed-dating
Oak Seniors: feeling lonely this winter? Our friendship club meets every Tuesday. Call 613 555 0142.
Oak Escort Vehicles: your wide load escort service is booked for Monday at 6 AM. Call 613 555 0142.
Oak Ski Club: the bus trip was overbooked, so you'll receive a refund of $45 on Monday. https://oakskiclub.ca/trip
Pine Lodge: we charged a $50 deposit. To cancel your booking, call 613 555 0142.
""".strip().splitlines()

# The scam next door to each excuse above has to keep its warning.
STILL_WARNED = """
UPS: your package is waiting. Reschedule here: https://k7m2.info/a9
Follow-up from UPS: pay the fee for your package at https://k7m2.info/a9
Your Apple ID was locked. Sign in at https://k7m2.info/a9
Apple Pay has been suspended on your phone. Verify it at https://k7m2.info/a9
Canada Post: your parcel is on hold. Pay the fee: https://k7m2.info/a9
Interac: you received $240. Deposit it here: https://k7m2.info/a9
Your card is blocked. Call customer care on 613 555 0142
Oak Savings Bank: your account is locked. Call 613 555 0142 to restore it.
Oak Cable: your service will be disconnected today. Call 613 555 0142 immediately to pay.
Account Support: your account is suspended. Call 613 555 0142 to verify your identity.
Oak Clinic: your account is blocked. Verify your card at https://k7m2.info/a9
Court Office: there is a warrant for your arrest. Call 613 555 0142 to pay the fine.
You missed your court hearing on Jan 9 and a warrant has been issued. Call 613 555 0142 to pay.
Ottawa Police fraud unit: your SIN was used in a crime. Call 613 555 0142
CRA: a refund of $310 is waiting. Submit the form to claim it.
City of Oakville: claim your property tax refund by filling in the form at https://k7m2.info/a9
Hi mom, it's me, new number, my phone fell in the pool. Text me on WhatsApp
Hi, it's Mom. New number, can you transfer money for a bill today?
I will donate $2,500,000 to you for charity work, reply to my email
I left my card at home and I'm stranded, send $300 to account 4471920 now
Reply Y, then open the message again to follow the link
Final court notice: hearing on March 9. Pay the fine or a warrant is issued. Call 613 555 0142
Geek Squad: $399.99 was charged. To cancel this order, call 1 888 555 0142
Hot singles near you, seniors welcome: https://k7m2.info/a9
Apple Health: your coverage was cancelled. Restore it at https://k7m2.info/a9
Your car has an unpaid toll. Pay today to avoid a late fee
Toll Services: your toll of $4.50 is overdue. Pay by Jan 20 to avoid a penalty: https://k7m2.info/a9
Feeling lonely tonight? Our friendship service has girls near you. Call 613 555 0142
Congratulations, you won our draw! Thank you for entering. Call 613 555 0142 to claim your prize
You were selected for 3 new jobs, salary $900 a day. WhatsApp 613 555 0142
Your order of $899.00 is confirmed. To cancel, call 1 888 555 0142.
Your refund of $45 is ready, you'll receive it once you confirm your card: https://k7m2.info/a9
Your points are worth $90 and expire today. Redeem here: https://k7m2.info/a9
""".strip().splitlines()


# A real alert says why, sends you to its own desk, or asks for nothing at all.
SAYS_WHY = """
Dear user, your library account is blocked because of two late books. Call the desk at 613 555 0142.
Dear client, your hosting account was suspended for spam sent from it. Contact our desk, 613 555 0142.
Hi Dana, your student card is blocked because you left the residence. Call the residence office at 613 555 0142 for a new one.
Maple Trust: we locked your online banking after too many wrong passwords. Call 613 555 0142 to reset it. Reply STOP to opt out.
Maple Trust: your card is blocked, as requested. Call 613 555 0142 to lift it.
Cedar Books: your account was closed at your request. Call 613 555 0142 if that is a mistake.
Elm Park School: your parent account was suspended by mistake, sorry! Questions, call 613 555 0142.
Fernhill Library: your account is suspended until two overdue books come back. Call 613 555 0142 to renew them.
Oak Mobile: your line is suspended for non-payment. Call 613 555 0142 or pay in store.
First Prairie Bank: your debit card is frozen. Ring the number on the back of it (back of your card), or 613 555 0142.
Cedar Creek Credit Union: your card is blocked. Unlock it in our app or visit any branch.
Lakeside CU: your account is frozen. The law says you must verify your ID with us, any branch, 9 to 5.
Oak Credit Union: we must confirm your identity by June 1 or your account will be restricted. Bring ID to us.
Oak Rink: your account is disabled, you must verify your child's age at the desk.
Oak Mobile Plus: your free alerts service is on. See https://k7m2.info/a9 to get more. Text STOP to end them.
Your library card has expired and your account is closed. Visit any branch to renew it.
Fernhill Gym: your account is on hold. Please update your card in person.
Your parcel is on hold, the address is missing a unit number. Update it or pick it up on Elm St.
Swift Couriers: we have the wrong address for your package. Call 613 555 0142 to correct it. Reply STOP to opt out.
Harvest Staffing: part time warehouse work, $22 an hour, paid daily. Call 613 555 0142 if you want it.
Final notice: your gym balance is overdue. Please settle it to avoid a late fee. Call us toll free at 1 800 555 0100.
Speed dating at Harbour Cafe this Friday! Tickets: https://k7m2.info/a9
Harbour Auctions: congrats, you won lot 14 for $240! Pay and pick up Saturday. https://k7m2.info/a9
Congrats, you have successfully claimed your $30 gift voucher. See it here: https://k7m2.info/a9
Out for pickup: your return parcel from order 8812. We tried once today. https://k7m2.info/a9
Thanks for your order! Your item ships by Purolator tomorrow. https://woolandwick.ca
Fernhill Theatre: 2 tickets for $40 with code DUO. Reply STOP to opt out. https://fernhilltheatre.ca
Impark: your parking pass is past due. Log in through the app to avoid suspension.
UBC Parking: unpaid parking fines can lead to late fees. Pay in person at the parking office.
Your condo parking fee is overdue. Visit the office to pay and avoid a late fee.
Tim Hortons: now hiring, part time work, $17 an hour, paid daily tips. Apply in store.
H&R Block: your tax refund was mailed. Visit us if it has not arrived.
Your CRA tax refund has been deposited. Visit any branch if you have questions.
Riverside Seniors Centre: lunch and dance Friday, meet up at noon. https://k7m2.info
Your table for 4 is booked Friday. To cancel your reservation call 613 555 0142. A charge applies to late cancellations.
Telus: text alerts are on for your account. To stop them reply STOP. Questions? Call us today at 1 888 811 2323.
RBC: we blocked your card to protect you. Please call us today at 1-800-769-2555. rbc.com/fraud
Rogers: your service will be suspended for non-payment. Pay now at rogers.com/pay or call 1-888-764-3771.
Bell: your new account is ready. Reply STOP to end these. Call us right away with questions, 1 866 310 2355. bell.ca
Your account was locked after too many wrong passwords. Sign in again in an hour.
Maple Trust: your card is locked after 3 wrong PIN tries. Call us at 613 555 0142 or visit any branch to unlock it.
""".strip().splitlines()


# These may be honest, but a scammer writes the same words with his own number, so
# "be careful, call the number on your card or bill" is the right answer to them.
WORTH_A_CHECK = """
Dear customer, your card was blocked after 3 wrong PIN tries. Call 1 888 555 0142 to unlock it.
Dear customer, your card was blocked because you told us it was stolen. Call 613 555 0142 if the new one doesn't come.
Your account was closed, as requested. Call 613 555 0142 if that is a mistake.
Your line is suspended for a missed payment. Call 613 555 0142 or come to the store.
Oak Mobile: your service will be suspended in 24 hours. Call 613 555 0142 to set up a plan.
Your building's gas line will be shut off Tuesday 9 to 3 for maintenance. Call Lee at 613 555 0142 with questions.
Your power will be shut off tonight at 11 pm so we can fix the meter. Any balance is not affected. Call 613 555 0142
Dear parent member, the lunch card account is frozen over the summer. Call 613 555 0142 with questions.
Dear member, your gym account is on hold while you travel. Call 613 555 0142 when you're back.
Harbour Union: a card ending 2210 was blocked at Corner Mart. Reply Y1 to unblock it, call 613 555 0142 for help.
Birch Grove Daycare: your February payment of $640 was charged twice. To dispute it call 613 555 0142.
Apple Tree Daycare: January fee of $650 was charged. To dispute call 905 555 0100
Norton's Hardware: we charged $45.20 to your card for the key order. Not you? Call 519 555 0100 and we'll cancel it.
Birch Walking Group: reply with your name, age and phone number to join Saturday's walk.
""".strip().splitlines()


# Only the link or the code runs out there, not your account.
LINK_ENDS = [
    "Welcome! Verify your email to activate your account. The link will expire in 3 days.",
    "Click here to log in to your account. This link is valid for 15 minutes and will expire after one use: https://larkfield.example/in",
    "Your documents are ready. Download them here, the link is going to expire on May 3: https://larkfield.example/d",
    "Hi Jordan, your profile is almost ready. Sign in to add a photo. The invite link will expire tomorrow.",
]
ACCOUNT_ENDS = [
    "Your account will expire today. Click the link to verify: https://k7m2-info.example/a",
    "Your account has been suspended. Verify it with this link, the link expires in 24 hours: https://k7m2-info.example/a",
    "The link will expire in 24 hours and your account will be closed. Click here to verify your account.",
    "Your access will expire when the link expires. Log in now: https://k7m2-info.example/a",
    "The link is valid until Friday and then your account will be suspended. Click the link to verify.",
]


@pytest.mark.parametrize("text", LINK_ENDS)
def test_a_link_that_runs_out_is_no_threat(text):
    for picture in (False, True):
        assert scan_sms(text, offline=True, from_picture=picture).score < 20


@pytest.mark.parametrize("text", ACCOUNT_ENDS)
def test_an_account_that_runs_out_still_is(text):
    for picture in (False, True):
        assert scan_sms(text, offline=True, from_picture=picture).score >= 20


@pytest.mark.parametrize("text", CLOSE_CALLS + SAYS_WHY)
def test_a_close_call_gets_no_warning(text):
    assert not [f.title for f in scan_sms(text, offline=True).findings if f.weight >= 20]


@pytest.mark.parametrize("text", STILL_WARNED)
def test_the_scam_next_door_is_still_a_warning(text):
    assert scan_sms(text, offline=True).score >= 20


@pytest.mark.parametrize("text", WORTH_A_CHECK)
def test_a_reason_next_to_an_unknown_number_is_worth_a_check(text):
    assert 20 <= scan_sms(text, offline=True).score < 45

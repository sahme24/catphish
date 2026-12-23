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

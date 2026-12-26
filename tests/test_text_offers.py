"""Scam texts that offer something, and strangers who want something. All messages here are invented."""

import time

import pytest

from threadline.sms import scan_sms
from threadline.stories import as_told
from threadline.text_offers import offer_findings

from growth import growth

LINK = "https://k7m2.info/a9"

SCAMS = {
    "Money waiting for you": [
        "Fern Pay: $1,250.00 was credited to your wallet. Sign up today to withdraw your balance",
        "Fern Pay: you received payment of $640.00. Click and download to receive",
        "Your account has $9,000 on hold, press the button below and register to withdraw it",
        "The Fern refund team has requested money from you, please approve",
        # Money that is there, if a tax or fee is paid first.
        "Fern Trade: your profit of $3,400 can be withdrawn today. A $250 tax payment releases the funds. Call 647-555-0123",
        "Your Oak Coin balance of $12,800 can be cashed out now. Pay the $400 withdrawal fee to release it, then call your adviser",
    ],
    "Refund you have to confirm": [
        "Refund verification request: check your card on our page before Friday",
        "Oak Hydro: open this page to accept your refund " + LINK,
        "Fern Streaming is refunding all members $40. Remaining time to claim: 12 hours",
    ],
    "Sorry for the trouble, here is money": [
        "Fern Shoes: a pricing error was found on your June order. Reply YES and get your money by e-Transfer today",
        "Riverbend Mobile sends you money due to an error on the May bill: " + LINK,
        "Sorry about the outage! Here is a $75 free gift, just finish one survey",
    ],
    "Prize you didn't enter for": [
        "You were chosen to win 2 hockey tickets! Claim your prize, then register your details on the official page",
        "Great news! Your cell number was picked for an award of $25,000 by Fern Mobile",
        "Fern Lotto: a new SUV is yours! Pay the delivery fee to claim your prize",
        "Your phone has 900 unredeemed points. Call now, your identifier code is 7731",
    ],
    "Job offer from a stranger": [
        "Hello, I'm Olivia of the hiring team at Walmart. Several recruiting platforms suggested you. The remote role is easy: refresh product listings for sellers, about 90 minutes daily. Text INFO to 613 555 0142",
        "Hi, Marcus here, I'm with ZipRecruiter. There is a job for you, would you like more details?",
        "Good day, I'm Ava from the recruitment team at Randstad. We looked at your background and offer a part-time online job, very light and task-based. Shall I tell you more?",
        "Looking for a very easy work-from-home job? Give us 20 minutes a day and earn up to USD 900 per hour",
        "Do you want simple work from home? Only 30 minutes a day, you must be 23 or older. Message me",
        "This is Nora, HR at Target. We have a flexible remote job. Would you like to know more?",
        "Hi, HR from Fern Global. Simple online work updating product data, paid the same day",
        "Easy online job for students, 1 to 2 hours a day, ask our manager",
        "Simple work from home, $300 a day, ask our manager",
        "Several agencies shared your resume. The work is remote, $3,000 a week, no skills needed",
        "Your background fits our online team. We boost the visibility of sellers. A job for anyone",
        "Your application to our company was passed, the wage is $480, start tomorrow",
    ],
    "Paid to put a sticker on your car": [
        "Wrap your car with our ads and make $350 weekly",
        "Do you drive to work? Put an energy drink sticker on your car and earn $450 every week",
        "Get paid $500 weekly to wrap your car with Fern Cola. Text me to apply.",
        "Fern Cola will pay you $400 weekly to carry our decal on your truck",
    ],
    "Someone in trouble who needs money": [
        "Grandma it's me. I've been in a car accident and I'm in jail. I need $3,000 bail, please don't tell mom and dad.",
        "Hi Grandpa, I got arrested last night. My lawyer says bail is $4,500. Can you send it today?",
        "This is attorney Mark Fern. Your grandson has been arrested after a crash. Bail is $8,000, tell nobody",
        "Nana its Leo, im in jail. please e-transfer 2,000 dollars to my lawyer, ill pay you back",
        "Your daughter is at the police station. Pay $1,200 in gift cards and she can go home",
        # Somebody who speaks for them.
        "This is Officer Birch. I'm calling about your grandson. He is in custody after a crash and you need to post a cash bond today",
        "I represent your granddaughter. After the accident she is in custody. Pay the $1,800 bond at 416-555-0199 and keep this between us",
    ],
    "Business deal from a stranger": [
        "I'm a widow with no children and wish to give my funds to you for orphans. For details, contact me",
        "I am a foreign investor and need your advice about buying land in Canada to invest. Send me an email",
    ],
    "Loan that threatens you or your family": [
        "Fern Cash: your loan is 2 days late. Pay in one hour or we message your friends and your boss",
        "Your payday loan is unpaid. We will call your family tonight",
        "Unpaid loan: a police case is being opened in your name",
    ],
    "Asks for a code sent to you": [
        "Before we meet, send me the code I texted so I know you're not a scammer",
        "Hi, this was my old number and the site still texts it. Can you send me the code?",
        "You were chosen in our mug giveaway! To claim, send the six digits you got by text",
        "Fern Bank fraud team: reply with the code to stop the transfer",
    ],
    "Says it is your boss": [
        "Are you available? I'm in a meeting and can't talk. I need you to get some gift cards for me.",
        "I'm in a meeting, can't take calls. Send me your cell number, I need a task done urgently. - CEO",
        "At a conference, calls not allowed. I need to get a small errand completed right away, are you free?",
    ],
    "Family member with a new number": [
        "Hi mom, this is my new number",
        "Hey dad, my phone fell in the lake and is dead. Text me here, this is my work phone",
        "Hi Mum! I have a temporary number now",
        "Moom my fone is dead, it fell in the lake! Text my new number 613 555 0142",
        "Hi dad, the screen on my phone cracked. Save this number and send me a hello",
        "Mom it's me, my phone is lost and this is my new number",
        "Mom my old phone fell, it's dead. I have a new number now",
        "Dad it's urgent, this is my new number",
        "Mum my phone screen cracked, it's broken. Text me here",
        "Hi mum, this is my new number. Thanks",
        # A name doesn't excuse asking for money.
        "Hi Mom, this is Emma, my phone broke so this is my new number. Can you send $900 today?",
        "dad its leo, i have a new number. need money for rent",
    ],
    "Stranger who keeps chatting": [
        "Oh no, wrong number, sorry to bother you! Thank you for being polite. By the way, where are you from?",
        "Sorry wrong number! You seem nice though. Where are you from?",
    ],
}

ORDINARY = [
    # Money, refunds and grants.
    "Your account was credited with $12.40 for the lost mug. Look for it on the January bill.",
    "Oak Bank: a deposit of $1,250.00 was credited to your account ending 4471 on Dec 3.",
    "We received your payment of $480, thank you! Your receipt: https://fernplumbing.example/r/12",
    "Your refund of $45.10 was issued to your Visa and takes 3 to 5 business days.",
    "Because you paid twice, a refund of $218 comes off the January bill.",
    "Your refund is being checked by our team. We'll text you when it is sent.",
    "Hi Sam, your arts grant application was approved! The board will call you on Monday.",
    "The community relief fund is open until Friday. To apply, visit the town office.",
    "The town got a $2,000 grant for the playground, come celebrate on Saturday.",
    "Sam has requested $25 from you for pizza. Open the app to pay or decline.",
    "Riverbend Internet: sorry for the outage on Tuesday. We took $5 off the January bill.",
    "Sorry about the mix-up with your order! We refunded $12 to your card. Fern Bakery https://fernbakery.example",
    "We're sorry about the delay with your order. Here is $10 off your next one: https://fernbakery.example/thanks",
    "There was a price error on your invoice, the new total is $80. See https://fernplumbing.example/i/4",
    # Prizes, points and surveys.
    "You have 1,200 points with Fern Cafe. Use them for a free coffee on your next visit.",
    "You won the silent auction basket! It's $140, please pay at the desk before you leave.",
    "Congratulations, you got a spot in the spring marathon! Pay your registration fee of $120 by Friday.",
    "Golf day on Saturday: registration fee $50, prizes for the first 3 teams.",
    "You finished 3rd in your age group! Results: https://riverbendrun.example/results",
    "Fern Cafe: your free birthday muffin is waiting, show this text at the counter.",
    "Thanks for visiting Fern Dental. Tell us how we did in a short survey: https://ferndental.example/s",
    "Take our 2 minute survey for a chance to win a $50 gift card: https://fernbooks.example/survey",
    "Your claim number is 48213. Call us at 613 555 0142 to book the car repair.",
    "I got a $20 gift card from work, want to go to the movies?",
    "Today is your lucky day, I made lasagna!",
    # Work.
    "Hi Jo, Dana from Fern Staffing. I have a part-time warehouse role in Mississauga at $22 an hour. Reply YES if "
    "you want details.",
    "Hi Priya, Sam from Oak Recruiting. We have a remote data analyst contract at $45 an hour. Do you have time for a "
    "quick call?",
    "Reminder: you work Saturday 9 to 5 at the Rideau store. Reply YES to confirm.",
    "We liked your resume a lot and want to offer you the job at $21 an hour. Call me when you can. Dana, Fern Cafe",
    "Fern Cafe is hiring part-time staff, $18 an hour. Drop off your resume at the counter.",
    "Can you do three tasks today? Dishes, laundry and the dog.",
    "Like and share our post for a chance to win a cake!",
    "Your car decal is ready to pick up, the total is $85.",
    "Fern Office Supplies: your invoice of $719 is due on Friday. Thanks for your business.",
    "Can you deposit the check for the school supplies today?",
    "Can we use your photo from the picnic on our website? Everyone looks so happy.",
    "Your profile pictures are ready! The photo session was $150, you can pay by e-transfer.",
    "Mom, the bakery has a part-time job for you if you still want one, call 613 555 0142",
    # Deals and loans.
    "The transaction for the house closed today. Email me if you need the papers. Dana, Oak Realty",
    "I need your help on Saturday to move a couch, text me back?",
    "Could you partner with me on the science project? Email me tonight.",
    "This is Oak Law about your late father's estate. Please call our office at 613 555 0142.",
    "Your loan payment of $250 is due on June 3. Log in to your account to pay.",
    "Oak Credit Union: your car loan was approved. Please come in to sign the papers.",
    "Can you remind Dad to pay back the loan from Uncle Joe?",
    "Talk to your family before you take a loan. Free money workshop on Tuesday at the library.",
    "Oak Credit Union: need a loan? Rates from 6.9%, call 613 555 0142 to book a visit.",
    "Police Credit Union: your loan statement is ready.",
    # Investing.
    "New GIC: minimum deposit $1,000, 4.5% guaranteed for one year. Visit your branch.",
    "Bitcoin fell again today, I'm glad I sold mine.",
    "Your Coinbase withdrawal code is 884213. Never share it with anyone.",
    "Your trade is done: bought 0.02 BTC. We never ask for a password.",
    # Codes and favours.
    "482913 is the code for your Fern Cafe login. Keep it to yourself.",
    "The landlord will text you the door code, can you send it to me?",
    "When you get the gate code from Airbnb, forward it to me please",
    "Please grab a $50 gift card for Ms. Birch's class. I'll e-transfer you tonight",
    "Can you grab me a Steam card for Leo's birthday? I'll pay you back",
    "Vote for my daughter in the baby photo contest! https://riverbendtimes.example/vote",
    "Don't forget to vote for me at the student council on Friday!",
    # Family.
    "Mom my phone died, this is Sarah's phone. Can you pick me up at 5?",
    "Hi mom, my phone screen is cracked, can we go to the shop on Saturday?",
    "Dad was in a small accident, he's fine. Can you find the insurance card?",
    "Grandma is in the hospital, visiting hours are until 8. Parking costs $15.",
    "Hi grandma, I need money for the school trip, it's $40. Can you help?",
    "My lawyer friend is in town, dinner on Friday?",
    "I took the wrong card, can you pay for lunch and I'll pay you back?",
    "Oops, I sent you $50 by accident, that was for Sam! Can you send it back?",
    "I sent you the wrong file by mistake, please send me back the first one",
    # Meeting people.
    "Want to meet for dinner tonight? This is the place: https://fernbistro.example",
    "Did you see my invite? Let me know if you can come! https://partiful.com/e/fern77",
    "Did you get the invite to the wedding? Please let us know by Friday.",
    "Hi, how are you?",
    "Is this Anna?",
    "Sorry, wrong number. Have a nice day!",
    "Oh sorry, wrong number! Thanks for being so kind about it.",
    "It was nice to meet you at the conference. Where are you from again?",
    # Homes and sales.
    "2 bedroom apartment for rent in Kanata, $1,900 a month. Credit check needed. Call 613 555 0142",
    "Your credit check came back fine, the apartment is yours! Dana from Oak Rentals",
    "I'll take the couch! What's your email so I can send the e-transfer? I can pick it up at 5",
    "A courier will pick up the parcel tomorrow between 9 and 12. Please leave it at the front desk.",
    "FedEx: a driver will pick up your return today. No payment needed.",
    "Your Zelle payment of $300 to Sam is pending. You can see it in your banking app.",
    # Real recruiters: one job at one place, your application, or a time to talk.
    "Hi Priya, I'm Sam from the recruitment team at Shopify. We have a remote senior developer role. Would you like to know "
    "more?",
    "Hi Jo, I came across your resume on Indeed. Fern Mobile needs a remote support agent, $21 an hour, flexible schedule "
    "and paid training. Can we talk on Tuesday at 2?",
    "Hello Leo, Dana from Robert Half. We looked at your background for the accounting clerk role at Oak Foods in Ottawa. "
    "Are you still looking?",
    "Hi, this is Dana from Fern Cafe. We got your application from Indeed. Would you like to come in for an interview?",
    "Amazon: thanks for applying to the Brampton warehouse. Your shift choices are open in your candidate account.",
    "Hi Sam, Mia from Randstad. A client in Mississauga needs forklift drivers from Monday, $24 an hour, 8 hour shifts. "
    "Reply YES if you want in.",
    "Kelly Services: your remote interview for the billing clerk position is on Thursday at 10. Reply C to confirm.",
    "Hi Ana, I found your profile on LinkedIn. My client is hiring a part-time bookkeeper in Kanata, two days a week. "
    "Is that something for you?",
    "Fern Nursing agency: night shift open on Friday, $380 per shift. You must be 18 or older and have your certificate.",
    "Hi Omar, Lucy from Oak Tutors. You asked about online teaching. It's part-time, $30 an hour, and I can call you today.",
    "Walmart: we reviewed your application for cashier. Please pick an interview time in the link we emailed you.",
    "Hi Jess, your former boss Dana gave me your number. We need a flexible part-time baker, would you like to know more?",
    "Film extras wanted on Saturday in Hamilton, $180 a day, must be 21 or older. Reply with a photo.",
    # Children who sign their name, and other honest new numbers.
    "Hi mom, it's Leo, this is my new number",
    "Hi Dad, new phone number for me from today. Love, Anna",
    "Mom, my new phone is here, same number!",
    "Mom, what's the new number for the dentist?",
    "Hi mom, did grandma get a new number? She isn't picking up",
    "Hey mom my battery is at 2%, this is Sarah's phone, text me here",
    "The rent will be late, my banking app is locked on the new phone. I'll pay on Monday. Sam",
    "Hello grandma, the kids lost a tooth! Text me here and I'll send a photo",
    "Dad I broke the lamp. Text me here so mom doesn't see it haha",
    "I have to pay the hydro bill today but can't find the payment slip. My new phone has no photo of it",
    "I need to pay the plumber now and can't do a bank transfer from my old phone. Is cash okay?",
    "Fern Gym: train 30 minutes a day, online classes are open to members 25 and over. Easy work, big results!",
    # Lenders and bosses.
    "Can't talk, meeting. Can you do an errand on the way home and get milk?",
    "Hi Amy, Dana from Oak Credit Union about the loan you applied for on Monday. Can I call you now?",
    "Oak Bank: as a member you can borrow up to $10,000. See the offer in the app.",
    "Oak Motors: up to $2,000 off, financing from $99/mo. Offer ends today!",
    "I'm in a meeting and can't talk, can you do me a favour and pick up Leo at 4?",
    "In a meeting, no calls please. Can you finish the task on the Birch file by 3? Dana",
    "You won 2 tickets in the Fern FM contest! Claim your prize at the front desk with your ID.",
    "Your refund was approved. Reply with the email you want for the e-Transfer. Fern Shoes",
    # The closest honest twins.
    "Our bank says no to the loan, can we talk tonight?",
    "The bank will call your employer to check the loan application, that's normal. Oak Mortgages",
    "As your loan broker, I will contact your references this week. Dana",
    "Pay the $25 credit report fee to get your loan papers at the desk",
    "Interlibrary loan is here. We will notify your friends of the reading club too",
    "Student loan news: will you tell your family you paid it off?!",
    "I'm out of the country, please mail the key back to me. The deposit comes when I land",
    "The CEO visits on Monday. Let me know if you got this text and can set up the room. Sam",
    "I need your help with the Fern fund drive on Saturday, email me at jo@fernschool.example",
    "Lawn help wanted on Birch Road, $120 a day, no experience needed. Ask for Sam at the hall.",
    "Hi Priya, I saw your LinkedIn page. We have a remote design role at Fern Global, can we talk this week?",
    "The secret shopper gave our store 9 out of 10, great work everyone!",
    "The wrap for your truck is done, you can pick it up at 4.",
    "Our client Mr. Birch passed away last week. The service is on Saturday.",
    "I'm overseas until May, my sister has the keys and can show you the flat before you pay a deposit.",
    "My cousin is a nurse in Ukraine, please keep her in your thoughts.",
    "Officers will visit your office on Tuesday for the fire drill.",
    "I'm interested in your dresser. Can my husband come tonight and pay cash?",
    "We owe you $40 for the tickets, send me your e-transfer email.",
    "Your GIC of $5,000 can be withdrawn early. A $50 fee applies, ask us at the branch.",
    "I'm representing your son. He is in custody and the bail hearing is tomorrow at 9. Call me at 613-555-0100.",
    "Your $200 cash back can be converted to points in the Oak app. No fee.",
    "Oak Bank: a payment of $640 was sent to your account by Fern Global payroll.",
    "Fern Cafe: $5 was credited to your wallet for your birthday. Enjoy!",
    "Download our app to see your deposit slips. Oak Credit Union",
    "You are the beneficiary on Mom's policy, the agent needs a copy of your ID by mail.",
    "The hardship fund is approved for next year, says the council. Meeting on Monday.",
    "Fern Shoes: your return arrived. We sent you a refund, it takes 5 days.",
    "Fern Shoes: to get your refund, bring the receipt to any store.",
    "Sorry for the inconvenience, the pool is closed today because of a power outage.",
    "We're sorry about the billing error. It has been fixed and your balance is $0.",
    "You won! The hockey pool is yours this year, Sam owes you $50.",
    "Congrats on winning employee of the month! Your $100 bonus will be on your next pay.",
    "Congratulations on your new car! Your first service is free. Oak Motors",
    "You were selected for the $2,000 Fern scholarship! The money goes to your school account in May.",
    "You came second in the bake-off! Pick up your ribbon at the hall.",
    "Riverbend Library: finish our survey and we give a book to a school.",
    "University of Oak study: you'll get a $20 gift card after the second survey. Dana, research team",
    "Are you looking for a job? The grocery store needs part-time people, ask for Sam.",
    "Your application for the remote support role moved to the next step. Can you talk on Tuesday at 2? Dana, Fern Global",
    "Flexible hours this week? I need someone to work Friday night, reply if you can. Sam",
    "HR approved your vacation. Your next pay is on the 15th.",
    "Please rate your visit to Fern Dental, it takes one minute.",
    "Follow our page for videos of the puppies!",
    "Homework for Friday: finish 3 tasks from the sheet and watch the video.",
    "The sticker on your car expired, please renew your parking permit at the office.",
    "Your new laptop and work equipment ship on Friday, nothing to pay. Welcome to Fern Global!",
    "I love your new profile picture!",
    "Can I use your photos from the wedding for our album? They're so good.",
    "Can you send me an email with the details of the project? I need your help with the budget.",
    "I need your advice, is the blue or the red couch better?",
    "Our late client Mr. Birch left you a letter. Oak Law, 613 555 0142",
    "Oak Credit Union: your loan is 5 days late. Please call us at 613 555 0142 to set up a payment.",
    "Oak Bank: your student loan payment of $210 will be taken on Friday.",
    "Did you tell your family about the loan yet?",
    "Birch Lending: pay your loan of $300 in the app to avoid a late fee.",
    "Your mortgage is approved! Send the deposit to your lawyer by June 3 to get the keys.",
    "If the button doesn't work, copy the link into your browser to download your tickets.",
    "I bought 0.1 BTC last year, my password manager is the only place I keep the key.",
    "Your wifi is Fern Guest, password: oak9912",
    "Kraken: your withdrawal of 0.2 BTC is complete.",
    "My investment club meets on Tuesday. Bring snacks!",
    "You can't invest without risk, so start small. Book a call with your adviser at Oak Bank.",
    "The code for the alarm is in the text I sent you, tell me the code if you find it",
    "We just sent you a code by text. Our staff will never ask you to share it.",
    "Please don't send me the code, enter it on the site yourself.",
    "can u text me the disney code, it went to your phone",
    "Thanks for the Apple gift card! Can you send me a photo of the receipt?",
    "Mom can you buy me a Roblox card? I did all my chores",
    "Let me know when you get this text, the wifi here is bad. Sam",
    "Hi mom, my phone is dead so call Sarah if you need me",
    "Dad, my new phone case came and the screen is not cracked anymore!",
    "Mom, I was in a small car accident, I'm okay. Can you call the insurance right now?",
    "Your friend was so funny tonight! I need $12 for the pizza",
    "I accidentally sent you $20, keep it for lunch next week",
    "Sorry, I sent the $45 for the tickets to the wrong email. Sending it again now!",
    "Do you want to meet at the cafe? Let me know",
    "Did you see my invite for Saturday? Let me know if the kids can come.",
    "Sorry, wrong number, I was trying to reach my dentist. Sorry to bother you!",
    "Oh wrong person, sorry! Nice to meet you haha",
    "House for rent on Birch Road, 3 bed, $2,400. Send me a message for a visit.",
    "I'll take the bike! My brother will pick it up and bring the cash at 6",
    "Is the couch still available? I can pay you by e-transfer and pick it up tonight",
    "Your business account at Oak Bank was upgraded. No fees for the first year.",
    # As close to the scams as real people get. Money, prizes and refunds:
    "St. Mark's benefit supper on Friday, $20 a plate. RSVP to office@stmarks.example",
    "Member benefit: save $30 when you renew by Jan 31. Questions? info@fernclub.example",
    "Hey you're owed $20 from dinner last night, reply with your email and I'll send it",
    "You've received a payment of $40.00 from Sam. Get details in the app.",
    "Payment approved! Your deposit for the hall is in. Reply to this text with any questions, Carla",
    "Your hardship grant was approved! Please call Mrs. Lee in the student aid office to pick a payment date",
    "Your account was credited with $12 for the late bus. Sign up to receive route alerts at oaktransit.example",
    "$640 credited to your account. Register now for paperless statements. Oak Credit Union",
    "Your prize committee has requested money for the trophies, $120, can the board vote tonight?",
    "You won the 50/50 draw! $1,240 is yours. Come to the arena office to claim it before Sunday. Oak Minor Hockey",
    "You won the auction for the 2009 truck, $4,200. We need the transfer fee and tax before we release it. Oak Auctions",
    "You were selected for the $500 sports grant. Register your details online at the town hall page by Friday",
    "Your phone number was selected for the $20 loyalty discount, show it at the till. Fern Foods",
    "Camp Oak: the March session is cancelled. Refunds are ready, reply YES to get yours by e-transfer.",
    "We must verify your receipt before the refund of $45. Please bring it to the store. Fern Shoes",
    "The district requires you to submit a refund request for the $60 trip by Friday. Oak School",
    "Sorry about the outage yesterday. Show this text for a free item with your coffee. Take our survey at beanbar.example",
    "Sorry for the billing error. We sent you a payment of $30 back today, receipt: https://fernyoga.example/r/3",
    "Fern Yoga sent you money due to a price error in May. It is on your card already.",
    # Work, deals and loans.
    "Follow us on Instagram and get $5 off every Tuesday! Tony's Barbershop",
    "Chores list is on the fridge. You get $5 for each task you finish. Dad",
    "We can make your truck wrap for $900 plus tax. Want us to book you in January? Sunny Signs",
    "Your van decal is ready! You'll pay $240 at pickup. Lakeshore Graphics",
    "I'll pay you $50 to put the decal on my truck, you have steadier hands",
    "Put our sticker on your car and get $5 a week off your parking. Oak Property",
    "Hi, it's Maya from Sweet Pea Daycare. We saw you on Indeed, we have a part time opening. Do you want to come by Tuesday?",
    "We're hiring a team for the holiday market! Part-time work, weekends. Reply if you're interested. Jen, Bluebird Cafe",
    "Hi Sam, I saw your profile on LinkedIn. I have a part-time bookkeeping role with flexible hours. Are you available for "
    "a call this week?",
    "Hi Omar, the online tutoring job is an easy one, 60 minutes a day. Can you do an interview on Tuesday?",
    "You applied for the online tutoring job. It is easy work, 60 minutes a day. Dana, Oak Tutors",
    "Hi Omar, the online tutoring is an easy job, 60 minutes a day at $30 an hour. Dana, Oak Tutors",
    "You've been selected to join our company! The salary is $52,000 a year, papers by email. Welcome! Dana, Fern Global",
    "Our online store needs an assistant to update product photos. $160 a day, two days a week. Raj, Fern Prints",
    "The camp has an online training, 90 minutes a day, before the job starts. Counsellors get $140 a day. Oak Camp",
    "Hi Priya, we reviewed your background check for the remote support role. Would you like to know more about the team?",
    "We have a remote part-time position in accounting at Fern Global. Would you like to know more? Dana, HR",
    "Hi, I'm Mia from LinkedIn. You have a job alert set for Ottawa. Turn alerts off in the app.",
    "We need your help! Our food bank is $2,000 short this Christmas. Email give@stmarks.example or drop cans at the church.",
    "I have a transaction for you to sign, please email me before 5. Dana, Oak Realty",
    "Our late client Mr. Birch left funds to you. Please contact Oak Law at 613-555-0142",
    "I'll transfer the funds to you for the charity run shirts tonight. Dana",
    "Your car loan payment is due. Come in or call us and bring your family to our open house!",
    "Your loan is in place! We will call your family rep Dana with the closing date. Oak Mortgages",
    "We will call your family doctor about the late results. Oak Clinic",
    "Learn Spanish online in 20 minutes a day! Want to hear more? Oak Library",
    "Swim lessons open on Monday, register now!",
    # Codes, bosses, wrong numbers.
    "Mom, the pharmacy is sending a code to your phone, can you send me the code so I can pick up your pills?",
    "You won the bet haha! Now send me the code for the gate so I can bring the pizza",
    "In a meeting, can't talk. Can you do me a quick errand and pick up Leo at 4?",
    "In a meeting, can't talk. I need a quick errand done urgently: Leo forgot his lunch",
    "In a meeting, can't talk. I need a small task done. Urgent: Leo forgot his lunch",
    "In a meeting, can't talk. Can you grab gift cards for the teachers on your way home? $20 each x",
    "Stuck in a conference all day, no calls. One small task for you when you get home: take the chicken out to thaw x",
    "Can you get gift cards for me on your way home? It's for the teachers",
    "Sorry to bother you, I think I had the wrong number. Nice talking to you anyway!",
    "Wrong number, sorry! Thank you for being so kind. Nice to meet you haha",
    "You wrote the wrong number on the form. Where are you from originally? The visa needs the city. Oak Travel",
    # News about trouble, with nobody asking you for money.
    "Uncle Rob got arrested at the game last night, bail is $500 and nobody is paying lol",
    "The mayor's son is in custody, bail was set at $50,000. Did you see the news?",
    "Grandma I was in a small car accident, I'm fine! The repair is $900, my insurance covers it",
    "I'm in jail! Just rolled doubles, need $50 to get out. Come play Monopoly with us",
    "Your son is in the school play tonight, tickets need to be paid, $5 each. Oak School",
    "I was at the police station to report my bike, they need the receipt. It was $600",
    "Hi, this is Fern Law. Your son is a witness in the case. The $40 witness fee is ready for pickup",
    "I got arrested by that ending! I need the next book, it's $20 at Fern Books",
    # Children say who they are, or what they are doing today.
    "hi mom its emma, got a new number! see u sunday",
    "hi mom its emma, i have a new number!",
    "Hi Grandma, Sam here! I have a new number, I got my own phone",
    "Hi mom, this is my new number. love ellie",
    "Mum this is my new number, love you! Ellie x",
    "Hello Grandma, it's your favourite grandson Leo and I have a new number now!",
    "Grandma, I got a new number. The old one stops soon. Your Mia",
    "Mom my phone is dead, text me here on Leo's phone",
    "Hi mom this is my new number, i'll be home at 6 for dinner",
    "Hi mom this is my new number, i'll be home by dinner",
    "hey dad this is my new number, tell mom too. practice is till 6",
    "hey dad this is my new number, see you later",
    "hi mum got a new number same old me ha. dinner sunday still on?",
    "dad my phone is dead, text me here. pick me up after class",
    "Dad, I got a new number for the plumber: 905-555-0111. Call him before noon.",
    "Mum my screen is cracked, message my new one tomorrow. Love, Priya",
    "Dad, I have a new number plate for the car! Come look",
    "Mom do you have my new number? Sam says he can't reach me",
]


def told(text):
    hosts = [text.split("https://")[1].split("/")[0]] if "https://" in text else []
    return offer_findings(*as_told(text, hosts), hosts)


@pytest.mark.parametrize("title, text", [(t, x) for t, texts in SCAMS.items() for x in texts])
def test_an_offer_from_a_scammer_is_a_warning(title, text):
    found = told(text)
    assert [f.title for f in found] == [title]
    assert 20 <= found[0].weight <= 25 and len(found[0].detail) > 40


@pytest.mark.parametrize("text", [x for texts in SCAMS.values() for x in texts])
def test_the_whole_check_warns_too_but_never_says_likely_scam_for_the_words_alone(text):
    score = scan_sms(text, offline=True).score
    assert score >= 20
    assert "https://" in text or score < 45


@pytest.mark.parametrize("text", ORDINARY)
def test_the_honest_version_is_not(text):
    assert told(text) == []


@pytest.mark.parametrize("text", [
    "you are the winner " * 200, "loan pay " * 300, "$1 " * 900, "1,000," * 500, "a.b.c." * 500, "a b " * 700,
    "send me the code " * 200, "wrong number nice " * 200, "i need your help fund " * 150, "earn $5 task like " * 150,
    "mom my phone screen " * 150, "this is my new number " * 100, "refund verify $5 " * 150, "resume salary remote " * 150, "sorry error " * 200,
    "buy steam card favour " * 150, "sent $5 accident " * 150, "will contact your " * 150, "your number won " * 150,
])
def test_the_longest_text_stays_fast(text):
    text = text[:2000]
    took = []
    for _ in range(3):
        start = time.thread_time()
        offer_findings(text, True, ["k7m2.info"])
        took.append(time.thread_time() - start)
    assert min(took) < 0.15     # About 0.03 on a laptop; this leaves room for a busy machine.


# Each repeats the start of a story that never gets its end.
@pytest.mark.parametrize("part", ["your account ", "you have won ", "refund of ", "loan ", "i need your ", "remote job ",
                                  "send me ", "code ", "mom ", "sent you $5 ", "wrong number ", "courier ", "earn $",
                                  "1,", "invest ", "we will "])
def test_time_grows_with_the_length_of_a_text(part):
    assert growth(lambda text: offer_findings(text, True, ["k7m2.info"]),
                  part * (240 // len(part)), part * (1920 // len(part))) < 6

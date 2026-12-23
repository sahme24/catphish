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
        "Fern Pay has news: $480 can be transferred as soon as you enter your details",
        "Maple Pay: $640 was sent to your account. Check now: " + LINK,
        "Our prairie flood relief fund has $4,000 for you. It was approved on Monday, write to the officer at "
        "grants@fernmail.example",
        "The board decided to release $85,000 in unclaimed funds to you, please contact Mr. Birch",
        "Tax Refund Office has requested $250 from you. The money leaves your account when you approve",
        "Interac: a transfer of $310.55 is ready to be deposited",
    ],
    "Refund you have to confirm": [
        "Ohio Tax Office: we approved your refund. Provide your correct bank details by Friday or it is forfeited",
        "Oak Hydro owes you a refund of $94.20. Please request your refund today.",
        "You are required to validate your bank card before the refund of $77 goes out",
        "Riverbend Parking sent you a rebate. Reply 1 to see the details",
        "Fern Streaming is refunding all members, you have 12 hours of time left to claim",
    ],
    "Sorry for the trouble, here is money": [
        "Riverbend Mobile: Tuesday's outage was our fault. We are compensating every customer with $50: " + LINK,
        "Fern Shoes: a pricing error was found on your June order. Reply YES and get your money by e-Transfer today",
        "Sorry about the network disruption! Fill in one survey and a free gift is yours",
    ],
    "Prize you didn't enter for": [
        "You were chosen to win 2 free hockey tickets! Claim your prize, then register your details at oaktickets (dot) com",
        "Great news! Your cell number was picked for a prize worth $25,000 by Fern Mobile",
        "You placed second in our summer giveaway! Claim your prize here: " + LINK,
        "Oak Motors has awarded you a new truck. For your claim, write to oak@fernmail.example",
        "You are the winner of 45,000 dollars and we will send it to your bank account tomorrow",
        "An unclaimed prize is on file for you. Call and give the winner number 7731",
    ],
    "Prize with a fee to pay first": [
        "Fern Lotto: you won a new SUV! We only need the delivery fee of $650 before we ship it",
        "You are our lucky winner of $80,000. You must pay a small tax before the money is sent",
    ],
    "Free gift for a survey": [
        "Costco members who fill in this survey get a complimentary item, today only",
        "Two questions, one free gift! Our spring survey ends tonight " + LINK,
        "Guess what, I got a free $200 gift card from Walmart! Get yours before they run out",
    ],
    "Job offer from a stranger": [
        "Hello, I'm Olivia of the hiring team at Walmart. Several recruiting platforms suggested you. The remote role is easy: refresh product listings for sellers, about 90 minutes daily. Text INFO to 613 555 0142",
        "Hi, Marcus here, I'm with ZipRecruiter. There is an opening, would you like more details?",
        "Good day, I'm Ava from the recruitment team at Randstad. We looked at your background and offer a part-time online job, very light and task-based. Shall I tell you more?",
       "Looking for a very easy work-from-home job? Give us 20 minutes a day and earn up to USD 900 per hour",
        "Do you want simple work from home? Only 30 minutes a day, you must be 23 or older. Message me",
        "This is Nora, HR at Target. We have a flexible remote job. Would you like to know more?",
        "A recruiting agency gave me your name and I got your number from Indeed. Do you have time to hear about a remote job?",
        "Hi, this is Emma, a recruiter with Indeed. We have a flexible remote role for you, 60 to 90 minutes a day. "
        "Text me back and I'll explain",
        "Busy professor needs a personal assistant for errands, pay is $550 for a few hours. Reply if you want it",
        "HR at Fern Global approved your profile. The wage is $480, start tomorrow",
        "There is a part-time job for you at our online shop. Message Dana on Telegram",
        "Hello! LinkedIn showed us your page. The work is online, no experience needed. Can I send you more?",
    ],
    "Easy tasks for money": [
        "Follow a few YouTube channels from your couch and earn $5 to $30 for each follow",
        "Your next task is open: deposit $140 and withdraw $300 in ten minutes",
        "Hotels need reviews! Rate hotels in your free time and get paid $25 for every one",
    ],
    "Paid to put a sticker on your car": [
        "Wrap your car with our ads and make $350 weekly",
        "Do you drive to work? Put an energy drink sticker on your car and earn $450 every week",
        "Fern Cola will pay you $400 weekly to carry our decal on your truck",
    ],
    "Job that asks you to pay first": [
        "Secret shoppers wanted in Ottawa. Earn $450 per store, we mail the cheque first",
        "You're hired! Your work equipment comes from our partner. Send a payment of $690 there today and text me a screenshot",
        "We mail you a cheque for your home office. Deposit it, then forward the money to the vendor",
    ],
    "Wants to pay for your photos": [
        "Hello, I found your page and I'm an artist. Can I paint one of your photos? I will pay you $800",
        "I saw your Instagram! I'd like to draw a portrait of you for a client, you'd be paid well. "
        "I can pay you by cheque",
    ],
    "Business deal from a stranger": [
        "I work at a bank. A client passed away with $9.5M and no heirs, be my partner and answer by email",
        "Good day, I seek your assistance to move funds out of my country. Email me at oak@fernmail.example",
        "I'm a widow with no children and wish to give my funds to you for orphans. For details, contact me",
        "I am a foreign investor and need your advice about buying land in Canada to invest. Send me an email",
        "Our deceased customer left unclaimed money and shares your last name. Please answer soon",
    ],
    "Loan that threatens you or your family": [
        "About your payday loan: officers are on the way to your workplace",
        "Fern Cash: your loan is 2 days late. Pay in one hour or we message your friends and your boss",
        "Last call about your payday loan. Without payment today we will contact your references",
        "Kindly tell Dana Fern to repay the loan or we start legal action",
        "Because the loan was not paid, you could be arrested this afternoon",
    ],
    "Loan with a fee to pay first": [
        "Personal loan ready! Send $250 by e-Transfer to activate it",
        "To unlock the loan, deposit 8% first so we can verify you",
        "Your $10,000 loan is approved. Pay the insurance fee today to receive the money",
    ],
    "Easy loan from a stranger": [
        "Private lender: a loan for everybody, blacklisted clients welcome",
        "Guaranteed approval on every loan. Text 613 555 0142",
    ],
    "Loan you may not have asked for": [
        "Hi Leo, Dana from Birch Funding. I saw your loan request and you're pre-approved for 40,000! Got 5 minutes?",
        "Birch Funding: we'll get you up to $35,000 at 390/mo. This rate expires tonight, call us",
    ],
    "Asks you to copy a link by hand": [
        "To pay on time, please copy the link into your browser, then download the Fern Cash app: k7m2 dot info",
    ],
    "Someone else's crypto account": [
        "Hi Leo, the 4.2 BTC is in the new wallet now. User: leo77 Password: oak9912",
        "Here is your crypto account, it has a balance of 90,000 USDT. Password is fern2291x",
    ],
    "Crypto alert with a number to call": [
        "Your Kraken security code is 610172. If you did not ask for it, please call 1-888-555-0142",
        "Coinbase: your withdrawal code is 884213. Not you? Call us at 1-888-555-0142",
        "Kraken: new device signed in from Berlin. If this wasn't you, call support at 1-888-555-0142",
    ],
    "Easy money offer": [
        "My crypto coach trades for you, start with $500",
        "Low minimum deposit and quick payouts, ask me how my trading works",
        "Invest with my uncle's robot, profit with zero risk",
        "Invest $200 today and receive $2,000 in 3 hours",
    ],
    "Asks for a code sent to you": [
        "Before we meet, send me the code I texted so I know you're not a scammer",
        "I'm locked out and my old number is yours now. They will text a code, please tell me the code",
        "Your name was chosen in our mug giveaway! To claim, give us the code from the text message",
        "Is the bike still for sale? I'm sending you a code to verify you're real, send me the number",
        "Please vote for me in the ambassador contest! A code will come by text, send me the code after",
        "Fern Bank fraud team: reply with the code to stop the transfer",
    ],
    "Stranger asking for gift card codes": [
        "Sorry to bother you, I'm a bit stuck. Could you buy a Steam card and send me a photo of it?",
        "I need two Apple gift cards for a client, it's urgent. Text the codes and I'll pay you tomorrow",
    ],
    "Says it is your boss": [
        "Jo, I'm stuck in a meeting and need an errand done quickly. Reply with your cell number. Dana",
        "I'm at a conference all day and can't take calls. There is a task I need you to finish for me quickly, are you free?",
        "Hi Jo, let me know when you get this text. Dana Birch, CEO, Fern Global",
    ],
    "Family member with a new number": [
        "Hi mom, this is my new number",
        "Hey dad, my phone fell in the lake and is dead. Text me here, this is my work phone",
        "Hi Mum! I have a temporary number now",
        "Moom my fone is dead, it fell in the lake! Text my new number 613 555 0142",
        "Hi dad, the screen on my phone cracked. Save this number and send me a hello",
    ],
    "Someone stuck who needs money": [
        "I need to pay my rent today, but without my old phone I can't get into my banking app",
        "Grandpa, it's me. There was a car accident and I'm at the police station. I need $3,000 for bail",
        "Your grandson was arrested tonight. Send $5,000 to his lawyer right now",
        "I took the wrong card on my trip, could you send 400 to acc 4471920 for me?",
    ],
    "Money sent to you by mistake": [
        "I accidentally zelled you 200, please send it back to my husband at 613 555 0142",
        "Hi sir, I sent $300 to the wrong person and it was you. Please return the money",
        "You don't know me. I accidentally transferred $450 to your bank, can you send it back?",
    ],
    "Invitation with an unknown link": [
        "It's Jenny from the gym, I'd like to meet on Friday. Let me know: " + LINK,
        "Did you get my invite? Come on, let me know: " + LINK,
        "Single woman, 41, looking for a kind man " + LINK,
    ],
    "Stranger who keeps chatting": [
        "Oh no, wrong number, sorry to bother you! Thank you for being polite. By the way, where are you from?",
        "My assistant gave me the wrong number, haha. You seem kind, maybe we can be friends?",
    ],
    "Stranger who wants to get to know you": [
        "Hello dear, I'm a surgeon in Yemen for one more month. I'd like to get to know you",
    ],
    "Home you can't see first": [
        "The condo is $950 with everything included. I'm overseas, so pay the deposit and I will mail you the keys",
    ],
    "Home for rent with an unknown link": [
        "Lovely 2 bed house, pets ok and no credit check: " + LINK,
    ],
    "Buyer who sends a courier": [
        "I'm interested in your dresser. You'll get a certified cheque and my mover comes on Friday",
        "I'll take the couch. I'm away for work, so my courier brings you the cash in an envelope",
        "Is it still available? My shipping agent will pick it up after I pay you with PayPal",
    ],
    "Payment stuck until you upgrade": [
        "Zelle: the buyer's $300 is on hold. Upgrade to a business account, then refund the extra $200",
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


@pytest.mark.parametrize("title, text", [(t, x) for t, texts in SCAMS.items() for x in texts if LINK in x])
def test_some_offers_only_count_next_to_an_unknown_link(title, text):
    words = text.replace(LINK, "").rstrip(" :") + "."
    if title != "Prize you didn't enter for":       # There the words are enough.
        assert offer_findings(words, False, []) == []


@pytest.mark.parametrize("host", ["partiful.com", "www.evite.com", "facebook.com"])
def test_an_invitation_on_a_real_party_site_is_fine(host):
    assert offer_findings(f"Did you see my invite? Let me know: https://{host}/e/12", True, [host]) == []


def test_marks_put_inside_words_do_not_hide_an_offer():
    assert told("Your l0an is overdue. We will c.ontact your fam'ily and your employer")


@pytest.mark.parametrize("text", [
    "you are the winner " * 200, "loan pay " * 300, "$1 " * 900, "1,000," * 500, "a.b.c." * 500, "a b " * 700,
    "send me the code " * 200, "wrong number nice " * 200, "i need your help fund " * 150, "earn $5 task like " * 150,
    "mom my phone screen " * 150, "refund verify $5 " * 150, "resume salary remote " * 150, "sorry error " * 200,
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

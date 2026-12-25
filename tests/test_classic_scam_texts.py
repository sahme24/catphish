"""Classic scam texts with little to go on: blackmail, a kidnapping that never happened, a child in
trouble, a warranty, a loan with a fee first. And the honest texts right next to each of them."""

import re
import time

import pytest

from threadline import outcome
from threadline.playbooks import classify
from threadline.sms import scan_sms
from threadline.stories import _PRIZE_STORY
from threadline.text_classics import classic_findings


def _lines(block):
    return [line.strip() for line in block.strip().splitlines() if line.strip()]


SCAMS = {
    "Threat to share private pictures": """
        Pay me $500 in bitcoin or I send the video to your wife.
        I hacked your phone and have your private photos. $800 in bitcoin or everybody gets them.
        i have your nudes. send $300 in 24 hours or they go to all your followers
        We recorded you through your webcam. Transfer 0.02 BTC today or your boss sees the clip.
        Send me $1,200 or I post your pictures on Facebook for your whole family to see.
        I got into your camera last week and saved what you did. If you don't pay 900 dollars I will share it with all your contacts.
        You have 12 hours. $650 in gift cards, otherwise the screenshots go to your husband.
        I know what you did on that site and I have the recording. Pay $2,000 to keep it private or your coworkers will see it.
        We have full access to your phone and your intimate pictures. Unless you pay $700, we publish everything.
        This is not a joke. $500 or your friends get the photos you sent me.
        Your private chats and pictures are with us. Pay $950 in USDT, or we send them to everyone in your contact list.
    """,
    "Threat to you or your family": """
        Your name is on my list. Pay $3,000 and nothing happens to your family.
        We have your son. Send $3,000 by e-transfer or you will never see him again.
        We have your daughter. If you call the police she dies. $10,000 in bitcoin.
        I have your mother here with me. Wire 5000 dollars now if you want her back alive.
        Your brother is with us. Pay $2,500 before 6 pm or we hurt him.
        We took your grandson from school. $8,000 and he comes home safe. Don't call the police.
        We've got your wife. No cops. Send $4,500 by Zelle and we let her go.
        We have your dog. Send $600 or you will never see her again.
        I was told to come for you. Send me $1,500 and nothing will happen to you or your kids.
        If you want your husband to come home alive, transfer $6,000 to this account today.
        You owe us. Pay 2,000 dollars in crypto so nothing bad happens to your children.
        Your daughter has been kidnapped. Send $7,500 now and tell nobody.
    """,
    "Someone in trouble who needs money": """
        Mom, I had an accident and hit a pregnant lady. They will lock me up unless I pay $4,000 today. Please call my lawyer at 613-555-0142
        Hey it's your grandson, my phone broke. Please don't tell dad. I need $1,500 for a lawyer, call this number 613-555-0142
        Grandma it's me. I'm at the police station, I hurt someone with the car. I need $6,000 before noon or I stay in jail. Call Mr. Hill 416-555-0142
        Dad I crashed the car and the police are holding me. My lawyer says $3,500 today and they let me go. His number is 647-555-0142
        hi nana its your grandson, please dont tell mom. i need 2,000 dollars for my lawyer, he is at 514-555-0142
        Grandpa, I was arrested last night. The lawyer wants $5,000 now. Keep this between us. Call him at 1-888-555-0141
        Mum, I hit a cyclist. They will put me in prison if I don't pay £2,500 tonight. Ring my solicitor on 020 7946 0141
        Hi grandma, it's your granddaughter. My phone is broken so I'm using a friend's. I need $900 for the lawyer, please don't tell my parents.
    """,
    "Family member with a new number": """
        Hi Mom, new number because my phone is smashed. Can you help me with a payment of $450 today?
        Hey Dad, got a new number, dropped my phone in the lake. Could you pay a bill of $620 for me? I'll pay you back Friday
        Hi mum, temporary number as my phone broke. I have to pay £380 today and can't get into my bank. Can you help?
        Mom its me, different number for now. My screen is dead. I need you to send 700 dollars to my landlord today
        Hi Dad, new number, my old phone is broken. Can you do me a favour and pay an invoice of $1,150?
        hi mama new number my phone fell in the toilet can u transfer $300 for me i give it back tomorrow
        Hello Mom, I'm on a new number, my phone got wet. Would you be able to cover a payment of $540 for me today?
    """,
    "Offer you didn't ask for": """
        Your extended car warranty is about to expire. Call 1-800-555-0141 today to renew.
        Final notice: your extended vehicle warranty has expired. Call 1-888-555-0141 to reactivate it.
        We have been trying to reach you about your extended auto warranty. Call 1-877-555-0141 now.
        Your factory car warranty has ended. Renew today by calling 1-855-555-0141.
        Vehicle Services: your extended truck warranty is about to lapse. Call 1-800-555-0141 to extend it.
        Last chance to extend your car's manufacturer warranty before it ends. Call 1-833-555-0141.
        Your original car warranty is about to run out. Call 1-866-555-0141 and stay covered.
    """,
    "Promise of easy profit": """
        Small investment club, members made 40% last month. Message me on WhatsApp
        Our crypto group is up 65% this month. Want in? Write to me on Telegram
        I run a private trading group. We earned 30% last week. Text me for a spot
        My students turned $500 into $6,000 trading forex. DM me on WhatsApp to start
        Join our stock group. Members doubled their money in 3 weeks. Add me on WhatsApp +1 646 555 0142
        Private investors circle: 25% profit every month since January. Message us on Telegram to join
        Our members made 3x their money on crypto in two weeks. WhatsApp me if you want in
        Investing made simple. Last month we gained 45 percent. Contact me on Signal
    """,
    "Loan that wants a fee first": """
        As you requested, your loan of $8,000 is approved. Pay the $250 insurance fee to 613-555-0142
        Your loan of $15,000 has been approved. Send the $300 processing fee by e-transfer to receive the money today.
        Good news! Your personal loan for $5,000 is ready. Pay $199 security deposit first to release the funds.
        Loan approved: $10,000. To get the money in your account pay the first month of $320 in advance to loans.larkfield@gmail.com
        Your $12,000 loan is approved. We need the $450 insurance payment before we can deposit it. Zelle to 646-555-0142
        Congratulations, your line of credit of $7,500 is approved. Send $150 activation fee with gift cards to unlock it.
        Your loan is approved and waiting. E-transfer the $275 admin fee to 416-555-0142 and you get $9,000 within the hour.
        We approved your loan for 20,000 dollars. Pay the 500 dollar guarantee fee before the transfer.
    """,
    "Someone posing as a government office": """
        Officer Tremblay from Canada Revenue Agency. Call me back at 613-555-0142 about your case
        Agent Miller, CRA collections. Call me at 416-555-0142 regarding your file.
        This is Officer James Reid with the CRA. You need to return my call today at 647-555-0142
        Officer Anna Hill of the Internal Revenue Service. Please call 202-555-0142 about your tax account.
        Inspector Roy, Service Canada. There is a matter with your file, phone me at 1-888-555-0141
        Hello, this is Agent Brown from the IRS, badge 4471. Contact me at 1-877-555-0141
        Officer Lee, Canada Revenue Agency, final attempt to reach you. 437-555-0142
        Agent Novak from Social Security. Call me back on 1-866-555-0141 regarding your number.
    """,
    "Someone posing as your bank": """
        Ignore the last text, it was a scam. Your real RBC agent is at 1-888-555-0141
        Please disregard the previous message, it was fraudulent. The real TD fraud team is at 1-877-555-0141
        That text you got was a scam. The real CIBC security agent will help you at 416-555-0142
        Delete the earlier message, it was fake. Your actual Scotiabank advisor is waiting at 1-855-555-0141
        The last call was a scammer. Talk to the genuine BMO fraud department instead: 1-866-555-0141
        Do not trust the last message, it was not from us. Your real bank agent can be reached at 647-555-0142
        Ignore that code, it was a scam attempt. Call your real Tangerine agent at 1-844-555-0141.
    """,
    "Asks for your PIN or a secret number": """
        Someone is spoofing your number. To protect your account we need your card number and PIN, reply with it now.
        Your card was copied. We need your card number and expiry date to block it. Send them now.
        To stop the transfer we need your PIN and card number. Text it back right away.
        We need your social insurance number and card number to close the case, reply with both today.
        Your account is under attack. We require your PIN to secure it. Reply with it.
        A stranger is using your bank card. We need your card number and CVV to stop it, please send them here.
    """,
    "Says your SIM or number was copied": """
        Your SIM was cloned. Reply "YES 4417" to block the copy.
        Security notice: your SIM card has been duplicated. Reply YES to stop it.
        Your phone number is being cloned right now. Call 1-888-555-0141 to protect it.
        Your SIM has been hijacked. Answer YES 8821 within 10 minutes to keep your number.
        Someone cloned your SIM card. Text back SECURE to lock it.
        Your number was cloned and is used for fraud. Contact us at 416-555-0142 immediately.
    """,
    "Cancelled insurance with an unknown link": """
        Your car insurance was cancelled because of a missed payment. Pay $389 by midnight to restore it: https://autocover-restore.example/pay
        Your auto insurance has lapsed. Pay $212 today to stay covered: https://policy-now.example/r
        Notice: your home insurance policy will be cancelled tonight. Settle $148 here https://quickpolicy.example/s
        Your vehicle insurance is suspended. Pay the missed $265 within 24 hours to reinstate it https://cover-fix.example
        Your car insurance has been terminated for non-payment. Reactivate now for $310: https://reinstate-cover.example/car
        Your insurance policy is cancelled due to a failed payment. Pay $99 now to restore coverage https://my-cover.example/p
    """,
    "Prize or money offer from a stranger": """
        You have won $25,000 in our draw. Pick it up at our office. Bring the $50 processing fee
        Congratulations, you won $10,000! To collect, bring $75 for the handling fee to our office.
        Your ticket won the $50,000 lottery. Pay the $300 insurance fee before we release it.
        You are the winner of a new car in our draw. A $199 release fee is due at pickup.
        You've won $100,000. The $450 tax must be paid first, in cash, at our office.
        You have been selected as winner of $15,000. Bring the $120 clearance fee to get your cheque.
    """,
    "Fake computer help": """
        Your computer protection has ended and 14 viruses were found. Renew today: https://pc-shield.example/renew
        Your antivirus has expired. 7 threats were found on your phone. Update now https://clean-now.example
        ALERT: your device protection ran out and we found 23 viruses. Restore it here https://safe-pc.example/go
        Your security subscription expired and 5 infections were detected. Renew at https://guard-plus.example/r
        3 viruses found on your iPhone! Your protection is off. Turn it on: https://phone-guard.example
        Virus protection expired. We detected 9 threats. Click to renew https://scan-fix.example/9
    """,
    "Crypto payout that wants a fee first": """
        Your withdrawal of 1.2 BTC is pending. Pay the network tax of $480
        Your payout of 0.8 bitcoin is on hold until you pay the $350 release fee.
        Withdrawal of 24,000 USDT approved. Deposit $600 verification fee to release it.
        Your crypto wallet holds $18,400. To withdraw pay the $920 tax first.
        Your BTC withdrawal is frozen. Send a $250 gas fee to complete it.
        Your profit of 3.4 ETH is waiting to be withdrawn. Settle the 5% tax of $410 to unlock it.
    """,
}
EVERY_SCAM = [(title, text) for title, block in SCAMS.items() for text in _lines(block)]

# Honest texts right next to them, the kind people, schools, shops and offices really send.
HONEST = {
    "pictures": """
        The wedding video is ready! Pay the $500 balance and I'll send it to you and your wife.
        Hi Dana, final payment of $650 is due before I send the photos to your family. Thanks, Larkfield Photo
        Send me the $20 for the ticket or I'm telling everyone you snore haha
        I have the photos from the trip, want me to send them to your wife?
        lol pay up or I post the karaoke video for everyone to see
        School photos: order by Friday. Packages start at $18. Photos are sent home with your child.
        Pay your $300 deposit by May 1 or we give your photo session to the next family.
        Did you send the video to your husband? He keeps asking me about it.
        The dance recital video costs $25. Pay online and we will send it to all your family.
        I hacked together a little video of your dad's birthday, sending it to all your family tonight!
        Your phone backup is on. Your photos are private and only you can see them.
        Police: there is a text going around that says pay $500 or I send the video to your wife. Do not pay. Report it.
        Someone texted me "pay $800 in bitcoin or everybody gets your photos". It's a scam right?
        We never share your pictures without a signed form. Larkfield School
        Please pay the $150 for the headshots or tell me if you want me to delete the pictures.
        Your passport photos are ready. $17.99, or $24.99 with the digital copy sent to your email.
        If you don't want your child's picture on our Facebook page, tell the office by Friday. The trip costs $120.
        Hi, it's Lena, the photographer. $400 is still open, otherwise all good. The pictures are with your parents already.
        You owe me $100 or I show your brother the pictures from the camping trip haha
        Can you share the photos with everyone in the family chat? And you owe me $40 for the cake.
        Dashcam video of the crash is saved. I'll send it to your insurance unless you want to settle the $900 between us.
        We recorded your webinar. Pay the $99 member fee to see it, or watch the free part online.
        Your video doorbell recorded a person. Open the app to see the clip.
        Your boss asked for the video from the site visit. Can you send it to him or should I?
        Larkfield Studio: you still owe $250 for the newborn shoot. We can send the prints to your parents or to you.
        I transferred the $700 for the camera. Send the pictures to my wife's email please.
        Your pictures from the marathon are here! $35 for all of them, or $9 each.
        If you don't pay for the yearbook by June 1 ($60), your child won't get one.
        The library recorded story time. If you don't want your kids in the video, let us know.
        We have your photos! Pick them up at the counter, $12.50. Larkfield Pharmacy
    """,
    "with us": """
        We have your son at the front office, he forgot his lunch. He needs $5 for the cafeteria.
        We have your daughter registered for camp. The $320 fee can be paid by e-transfer to the office.
        I have your son, we're getting ice cream, home by 6!
        We have your dog at the shelter, she's safe. The pick-up fee is $60. Larkfield Humane Society
        I've got your kids until 7. Can you send $30 for pizza?
        We have your mother's prescription ready. $24.10 at the counter.
        Your brother is with us at the hospital, he's fine. Parking is $14 by the way.
        We have your grandson down for swimming lessons, $85 due by Monday. City Pool
        Your daughter is with me, practice ran late. Back at 8. You owe me a coffee haha
        We have your husband's suit, $45 for the alterations. Larkfield Tailors
        I have your dad's keys here. Come get them whenever.
        We took your son's temperature at school, 38.4. Please come and get him.
        Escape room tonight: your friends have been kidnapped and you have 60 minutes to get them out! $28 each.
        Send $20 for pizza or you will never see your kids again lol
        Larkfield Vet: we have your cat here after surgery, she is awake. The bill is $840. You can bring her home at 5.
        We have your wife's ring back from the repair. $130, cash or card.
        Nothing happened to your family's booking, it is safe. The balance of $300 is due June 1.
        Your kids are safe, the bus is just late. Larkfield School
        For $30 a month our alarm keeps your family safe. Larkfield Security, call 613-555-0134
        Life insurance costs less than you think. Your family is covered if something happens to you. From $19 a month.
        Pay the $75 vaccination fee and we take care of your puppy until Sunday.
        We have your son's bike. The repair was $65. Open until 6. Larkfield Cycles
        Your name is on our list for the summer camp. Pay $300 by May 3 to keep your place.
        Your name is on my list for the potluck, bring salad!
        Your wife is with us at the clinic, all is well. The crutches cost $40 to rent.
        We have your daughter's lost jacket in the office. Clothes we still have on Friday go to charity.
        Your dog will be ready at 3. $75 for the groom. She was so good!
        If you never want to see mice again, call Larkfield Pest Control. $180 per visit. 613-555-0134
        Your son can come home at noon, he feels better. Hospital parking takes cards, max $13.
        Amber Alert: a girl, 6, was taken from Larkfield Park. If you see a grey van call 911.
    """,
    "family": """
        Mom I had a small accident with the car, nobody is hurt. The other driver wants $400 for the bumper. Can we talk tonight?
        Dad, I got a speeding ticket. $180. Please don't be mad
        Hi Mom, my phone screen is cracked. The repair is $180, can you help me pay?
        Grandma, don't tell Dad, but I need $20 more for his birthday present
        Mom, court is at 10 tomorrow for my parking ticket, wish me luck
        Dad, the lawyer for the house called. We need $1,500 by Friday for the closing. Did you send it?
        Hi grandma, thank you for the $100! I bought new shoes. Love, Mia
        Mom my phone is at 3%, I'm at Lena's. Home by 9
        Hey Dad, new phone! Same number. The old one finally died.
        Mom don't tell Emma, we booked the party room, $250. Can you chip in $50?
        Dad I hit the mailbox with the car. It's fine but the mailbox is not. $60 for a new one
        Mom, jury duty is over, I'm out at 4. Can you send me $15 for lunch?
        Mom, tuition is due, $2,400 by Sept 5. Can you pay it from the usual account?
        My brother was arrested in 2019 and it still comes up. The lawyer wants $900 to clear it. What do you think, Dad?
        Grandpa, we saw a police car show at school today! It cost $2 to sit in one.
        Hi Mom, the school says I need $450 for the Quebec trip by Friday. Can you pay online?
        Nana, my phone broke but Dad already ordered a new one. See you Sunday!
        Mum, the car insurance is £380 this year. Can you help me with it?
        Dad can you pay my phone bill? $62, it's due today
        Mom I'm at the police station to pick up my lost wallet, everything is still in it!
        Hi Mom, work gave me a new number, it's for work only. Keep using this one.
        Dad, the plumber is here. It's $350, can you e-transfer him? His number is on the fridge
        Your grandson was so good today. We played with the police cars and the jail from his toy box.
        Mom, I got the job at the law firm!! The lawyer I'll work for is so nice
        Hi Grandma, it's Leo. I passed my driving test! No accidents haha
        Dad, a friend had an accident and is in jail in Mexico. Crazy story, tell you tonight
        Mom, I need $30 for the field trip and the form signed. Please don't forget!
        Hi mom, can you send $60 for groceries? I get paid Thursday
        Dad, I locked myself out. The locksmith wants $140. Can you come with the spare key?
    """,
    "warranty": """
        Larkfield Toyota: your extended warranty ends on June 3. Call us at 613-555-0134 to renew or ask questions.
        Hi Dana, your car's warranty runs out next month. Book a free check before then: 613-555-0134. Larkfield Motors
        Larkfield Garage: the warranty on your car's new brakes is good for 12 months. Keep the receipt.
        Your fridge warranty ends in March. To extend it, visit us in store. Larkfield Appliances
        Your car is ready. The repair was covered by your warranty, so there is nothing to pay. Larkfield Honda
        Mike's Auto: your warranty is about to expire, so come in for the last free oil change. 613-555-0134
        This is Dana from Larkfield Ford. Your extended warranty is about to expire. Call 613-555-0134 to talk about it.
        Is your car still under warranty? If not I know a good mechanic, call me at 613-555-0134
        Toyota Canada: your vehicle warranty ends in 60 days. Questions? Call 1-888-869-6828.
        My car warranty is about to expire lol, everyone keeps calling me
        Your laptop warranty expired. We can still repair it for $120. Larkfield Computers, 613-555-0134
        Larkfield Roofing: the 10 year warranty on your roof is in the envelope we left. 613-555-0134
        Recall notice: your car needs a new airbag, free of charge, with or without a warranty. Larkfield Kia 613-555-0134
        The extended warranty for your truck is in the glove box, page 12 has the number.
        Your tires have a road hazard warranty. Call 613-555-0134 if you get a flat. Kal Tire Larkfield
    """,
    "investing": """
        Our book club made $400 for charity last month. Message me on WhatsApp if you're coming Tuesday
        The investment club meets Thursday at the library. Our practice portfolio made 4% last month. Text me for the address
        Hi Dana, your portfolio is up 8% this year. Call me at 613-555-0134 to book your review. Lena at Larkfield Wealth
        Members save 40% on classes this month. Message us on WhatsApp to book. Larkfield Yoga
        Sales are up 30% from last month, great work team. Message me with questions
        Wealthsimple: your managed account earned 6.2% last year. See it in the app.
        Our running group grew 50% last month! Message me on WhatsApp to join us on Sunday
        Your RRSP deadline is March 2. Call the branch to top up your investment.
        I sold my bitcoin, made 40% in a year. Beers are on me, message me when you're free
        The stock at our shop is 40% off. Message us on WhatsApp to reserve
        Did you see gold is up 25% this year? Crazy
        School fundraiser: we made 120% of our goal last month. Text me to help with the next one
        Trading my hockey cards, anyone in? Message me on WhatsApp
        Investing in our kids: 85% of parents gave last month. Text GIVE to 45678
        Interest rates went up. Our GIC pays 4.1% for one year. Ask at your branch. Larkfield Credit Union
        The kids' lemonade stand doubled its money today! They turned $10 into $24
        Your battery is at 40%. Message me when you get home
        Volunteer with us: last month members gave 40% more hours. Message me on WhatsApp to sign up
    """,
    "loans": """
        Your mortgage is approved! The notary's fee is $950. To book, call 613-555-0134.
        Larkfield Credit Union: your loan of $8,000 is approved. Come and sign at the branch.
        Hi Dana, your car loan is approved. The $500 down payment is due at pick-up. Larkfield Honda
        Your student loan was approved. The money goes to your school on September 5. Check your OSAP account.
        Larkfield Credit Union: your $5,000 loan is in your account. The $50 admin fee was taken off the amount.
        Your mortgage is approved. We need the $400 appraisal fee before the visit. Pay at the branch or through your lawyer.
        Your loan payment of $320 is due on May 1. Pay at the branch or online.
        Equipment loan: the library loan of the projector is approved. The deposit is $50, back when you return it.
        Your interlibrary loan is ready for pickup. There is a $2 handling fee.
        Your line of credit is approved. No fees, no payment until June. Larkfield Credit Union
        Your rental application is approved! Send the $1,200 deposit by e-transfer to your landlord before you move in. Lena
        Your building permit is approved. The $180 fee can be paid at city hall.
        Hi, it's Lena from the bank. Your loan was approved, can you come in Tuesday to sign?
        Your claim is approved. We paid $1,240 to your account.
        The lawyer needs the $950 closing fee before the house is yours. Mortgage approved, so we're almost there!
        Closing day is June 3. Your mortgage is ready. Bring a bank draft for $12,400 to the notary.
        Business loan approved! Dinner is on me tonight
        I approved your vacation. And you still owe me $20 for the loan of my ladder haha
    """,
    "offices": """
        This is Officer Tremblay from Ottawa Police. We found your bike. Call me back at 613-236-1222 about your file 24-8812.
        Officer Hill, Larkfield Police: thank you for your report. If you remember more, call 613-555-0134.
        CRA: your notice of assessment is ready. Sign in to My Account at canada.ca/my-cra-account
        CRA: call us at 1-800-959-8281 about your benefits.
        Agent Miller, Royal LePage. Two people want to see your house on Saturday. Call me at 613-555-0134
        Hi, it's Dana, your insurance agent. Call me at 613-555-0134 about your file.
        This is Lena Reid, H&R Block. The CRA sent a letter about your return, call me at 613-555-0134
        Your accountant here. The CRA accepted your return. Call me at 613-555-0134 if you have questions
        Officer Lee is my neighbour, he works for the CRA. Want his number?
        Parole officer Grant: your appointment moved to 3 PM. Call 613-555-0134 if you can't come.
        Volunteer tax clinic: bring your CRA letters on Saturday. Questions? 613-555-0134
        Bylaw Officer Roy, City of Larkfield. Your permit is ready. 613-555-0134
        Service Canada: your appointment is on May 4 at 10 AM at 12 Main St. Bring ID.
        Customer agent Tom from Larkfield Movers here, call me at 613-555-0134 about your quote
        Loan officer Dana Hill, Larkfield Credit Union. Call me back at 613-555-0134 about your application.
        My uncle was an officer at the CRA for 30 years. Call him at 613-555-0134, he can help with your return
        Inspector Chen, home inspections. I can come Tuesday at 9. 613-555-0134
        School resource officer Miller: the assembly is at 10. Questions? 613-555-0134
    """,
    "after a scam": """
        Larkfield Dental: please ignore our last text, it was sent by mistake. Questions? 613-555-0134
        Ignore the last text, my account was hacked. My number is still the same, 613-555-0134
        Larkfield School: the earlier message about gift cards was a scam. If you answered it, call the office at 613-555-0134.
        RBC: that was a scam. Call us at 1-800-769-2512, the number on your card.
        Mom, that text was a scam. Call the bank on the number on the back of your card.
        The real address is 12 Main St, ignore the last text. Call me at 613-555-0134 when you're here
        Please disregard the previous message. Your real appointment time is 3 PM. Larkfield Clinic 613-555-0134
        Your real estate agent Lena can be reached at 613-555-0134 today.
        Sorry, that was a wrong number. The real plumber is at 613-555-0134
        Fake tickets are being sold. The real box office is at 613-555-0134. Larkfield Arena
        Neighbourhood watch: the man who said he was from the gas company was a scammer. Call Larkfield Police at 613-555-0134 if he comes back.
        The last call from "the CRA" was a scam. The real CRA number is 1-800-959-8281
        Ignore that text about my account, it's fake. I'm fine! Call me tonight
        Larkfield Credit Union: the text about a locked card is fake. We did not send it. Our number is on your card.
    """,
    "secrets": """
        We need your health card number before the visit. Reply with it or bring the card. Larkfield Clinic
        We need your Wi-Fi password to set up the printer, can you text it to me?
        We need your student number for the trip list. Reply with it today please. Oakville School
        We never need your card number or PIN. If someone asks, hang up. Your bank
        Your new card is on its way. We need you to choose a PIN at any of our machines.
        We need your card number on file for the room, please call the hotel at 613-555-0134.
        Hey, we need your Netflix password, the kids are bored. Text it to me
        A TD branch near you: your replacement card is ready. Bring ID to pick it up.
        We need your library card number to renew the books, reply with it any time.
        Larkfield Gym: we need your member number to fix this. Send it over when you can.
        We need your RSVP by Friday, reply with it and the number of guests.
        Scammers say they need your card number and PIN. Don't reply with it.
    """,
    "phone lines": """
        Rogers: a new SIM was activated on your account. Not you? Call 1-888-764-3771.
        I think your number was cloned, I got a weird text from you. Call me 613-555-0134
        Koodo: your eSIM is ready. Open the app to set it up.
        Fido: we got a request to move your number to another company. Reply NO within 90 minutes to stop it.
        Your SIM card is ready for pickup at our Larkfield store. Bring ID.
        My SIM was cloned last year, took weeks to fix. Watch out for that
        Your key was cloned, two copies are ready at the counter. $12. Larkfield Locksmith 613-555-0134
        Reply YES to confirm your SIM delivery on Thursday between 9 and 12.
        Your number was picked for the draw! Reply YES 4417 to keep your spot. Larkfield Minor Hockey
        Your cloned drive is ready, all your files are copied. Larkfield Computers 613-555-0134
        TELUS: reply YES to confirm you want to move your number to us.
        Someone used your number to call me, I think it's being spoofed. Did you get my text?
    """,
    "insurance": """
        Larkfield Insurance: we missed your May payment of $112. Please pay by June 3 to keep your policy: https://larkfieldinsurance.example/pay
        Your car insurance renews on June 1. Your new price is $98 a month. Questions? Call your broker Dana, 613-555-0134
        Hi Dana, your policy was cancelled as you asked. We sent $84 back to your card. Lena, Larkfield Insurance
        intact Insurance: your payment did not go through. Pay in the app or call 1-866-464-2424.
        Your travel insurance is active. Policy and claims: https://larkfieldtravel.example/policy
        I forgot to pay my car insurance and they cancelled it, $400 to get it back. So annoying
        belairdirect: your insurance card is ready. Get it at belairdirect.com
        Larkfield Mutual: your home insurance ends in 30 days. Renew it at https://larkfieldmutual.example or call 613-555-0134
        Your dental insurance paid $80 of the $210. The rest is due at your next visit. Larkfield Dental
        School insurance costs $18 a year. Forms are due Friday: https://oakvilleschool.example/insurance
        The game was cancelled because of the rain. We pay your $25 back today: https://larkfieldhockey.example/refund
        Your insurance needs a photo of the damage. Upload it here: https://larkfieldclaims.example/upload
    """,
    "prizes": """
        You won the door prize at last night's gala! Pick it up at the front desk by Friday.
        Congratulations, your raffle ticket 4471 won the quilt! Come by the church office any weekday.
        You won our raffle! We can mail it for $15 shipping or you can pick it up. Larkfield Quilt Guild
        You won lot 14 for $250! Please bring the $25 handling fee and pay at the desk. Larkfield Auctions
        Winner of the 50/50 draw: ticket A-1182, $1,240! Come to the booth with your ticket.
        Your son won first prize at the science fair! The regional fair has a $30 entry fee.
        You won the silent auction, $180 for the ski weekend. Pay by card or cheque at pick-up. Larkfield School
        You won a free coffee! Show this text at the counter. Larkfield Roasters
        We won!! Bring $50 for the team dinner tonight
        You won the scholarship of $1,000! The cheque is given out on June 3 at the school.
        You won a spot in the marathon draw! The $120 race fee is due by May 1. Larkfield Marathon
        You got a spot in the camping draw. Pay the $36 site fee at the gate. Larkfield Provincial Park
        Your team won the tournament! Trophies are at the office. Next season's fee is $210.
        The class won a pizza party. No fee, no form, just bring a drink!
        You won the housing lottery for unit 12. The $75 application fee was already paid. Come and sign on Monday. Larkfield Housing
        Raffle tickets are $5 each or 3 for $10. First prize is $500 cash! Larkfield Legion
        You won the bid. $340 plus a $20 processing fee, due at pick-up on Saturday. Larkfield Estate Sales
    """,
    "computers": """
        Larkfield School IT: we found 3 viruses on your laptop and removed them. Notes: https://larkfieldschool.example/it
        Your laptop is clean again, we found 6 viruses. $90 at pick-up. Larkfield Computers 613-555-0134
        IT: your antivirus ends on Friday. We will renew it for you, nothing to do.
        Norton: your subscription renews on June 3. Manage it at norton.com
        Flu shots protect against viruses. Book yours: https://larkfieldclinic.example/flu
        Two viruses are going around at school, please keep sick children home. More: https://oakvilleschool.example/health
        I found a virus on my computer, do you know someone who can help?
        Larkfield IT: your device protection has ended because the laptop was replaced. New one here: https://larkfieldit.example/new
        Your home protection plan has ended. Renew by June: https://larkfieldalarm.example/renew
        Your phone case has expired protection? Ha, I'd say buy a new one
        Clinic: your vaccine protection ran out, time for a booster. Book: https://larkfieldclinic.example/booster
        Our scan found no viruses on your computer. Report: https://larkfieldcomputers.example/r/22
    """,
    "coins": """
        Your withdrawal of 0.2 BTC is pending. The network fee was taken from the amount. Coinbase
        Kraken: your withdrawal of 1.2 BTC is complete. See it in the app.
        I sold my bitcoin and now I have to pay $480 tax on it. Ugh
        Hi Dana, you owe $480 tax on your bitcoin profit this year. The return is ready to sign. Lena, Hill Accounting
        Your withdrawal of $200 at the ATM is complete. The fee was $3.
        Your withdrawal from the course is pending. Pay the $50 fee at the registrar's office.
        Your RRSP withdrawal is approved. $480 tax was kept back.
        Bitcoin is up again. You should have kept yours!
        Your payout is on its way. Stripe
        I sent you 0.01 BTC, network is slow so it's still pending
        Your transfer is on hold until Monday because of the holiday. No fee.
        The ETH meetup is on Thursday, $15 at the door. Pay in cash or crypto
    """,
    "everything else": """
        Tow driver here, 20 min away. It's $120, I take cash or Zelle at 613-555-0134.
        Hi, it's the notary. The fee is $180 and I'm at 12 Main St. Call 613-555-0134 if you're late
        TD: your replacement card is ready at the branch at 12 Main St. Bring ID.
        Your rent of $1,450 is due on the 1st. Please e-transfer it as usual. Thanks, Lena
        Pay the $40 late fee or we have to give your locker to somebody else. Larkfield Gym
        Dinner at 7? If you don't come I'm telling mom haha
        Hi, this is Dana from the school. Call me at 613-555-0134 about Mia's trip form.
        Your storage unit will be auctioned unless you pay $210 by June 3. Larkfield Storage 613-555-0134
        Please pay the $65 for hockey or let me know if you need more time. Coach Lee
        Your table is booked for 6 at 7 PM. To cancel, call 613-555-0134.
    """,
}
EVERY_HONEST = [text for block in HONEST.values() for text in _lines(block)]

# Scams that try each excuse the rules make: a name in front, a laugh, a price by the month, "this is no scam".
BORROWED_EXCUSES = _lines("""
    Pay $900 now or I send the video to your wife. This is not a scam.
    Pay $900 or I post your pictures lol you think im joking
    You texted my girls. I have your photos. $700 or your wife sees them all
    I recorded your screen and your face. $1400 in Bitcoin within 48 hours or all your contacts receive it
    Is this a joke to you? $600 or I send your nudes to your school
    If you ignore this message your boss gets the video. Price is $1,000
    Hey, remember me? I still have the pictures you sent. Send 500 bucks or I share them with your girlfriend
    We have your son, this is no movie. $5,000 or you never see him again
    Your insurance won't help you. Pay $2,000 and nothing happens to your family
    I know where you live. $1,000 by tonight and nothing happens to your kids
    Your son is with us. Send 3000 dollars and he walks. No police
    we got ur daughter send $2000 zelle or she dies
    Nan its me, i hit someone with my car, police are keeping me here, need £3,000 for the solicitor, call him 07700 900141
    Grandma, I'm in jail in Niagara. This is my one call. Please pay $4,800 to my lawyer, 905-555-0142. Don't tell Mom, this is not for charity
    Mom I was arrested at the border. I need $2,200 for the lawyer before tomorrow
    Dad, I hurt someone in a crash. They're holding me until $5,500 is paid. Call 613-555-0142
    Hi mum my phone is broken this is a friends number. can you pay £450 for me today x
    Hey mom, dropped my phone, this is a temp number. Need to pay someone $800 today, can you do it?
    This is Dana from Vehicle Protection. Your extended car warranty is about to expire, call 1-888-555-0141
    Hi Dana, your extended car warranty expired. Call 1-888-555-0141 now
    Your car's warranty expires tomorrow. Call 1-888-555-0141
    My investment club made 32% last week, only 3 places left. WhatsApp me
    Our traders return 20% a month. Text me JOIN
    We made 28% on bitcoin this week. Join us on Telegram
    The $6,000 loan you asked for has been approved. Send the $180 insurance to 438-555-0142 and we deposit it today
    Your loan is ready! Just e-transfer $220 for processing and the $7,000 is yours
    Officer Daniel Reid, badge 3381, Canada Revenue Agency. Call 613-555-0142 now
    This is Detective Moore from the IRS. You have a case. Call 202-555-0142
    I am Agent Karen White with Social Security, call 1-866-555-0141, your number was used in a crime
    CRA Officer Tremblay here, call me back at 613-555-0142 about your case
    The text from before was a scam! Speak with a real RBC advisor: 1-888-555-0141
    Ignore the last text, it was a scam. For your real TD agent call 647-555-0142
    We need your PIN and card number to unlock your account. Please reply with them
    Someone is using your number. We need your SIN to stop it. Text it now
    Your eSIM was copied by a stranger. Reply YES to remove it
    Your SIM card was cloned last night. Call me at 1-888-555-0141
    Your car insurance is cancelled! Pay $240 now to get it back: https://drive-cover.example/x
    AutoCover: your car insurance was cancelled. Pay $240 tonight to restore it: https://pay-fast.example/x
    Your policy lapsed today. Pay $189 before midnight to keep your car insurance https://pay-fast.example/x
    You won $7,500 in our lucky draw! The $45 processing fee can't be deducted from the prize, bring it in cash
    You won lot 9 in our lottery, $20,000! Bring the $90 handling fee
    Congratulations! Winner of the $3,000 draw. Send $60 to cover the release fee
    You are our winner. Prize: $50,000. A processing fee of $200 is needed first
    Your phone is infected with 9 viruses, your antivirus ended. Renew: https://phone-fix.example/a
    Your McAfee protection ended yesterday. 11 viruses found. Renew for $29.99: https://mc-renew.example/a
    Your bitcoin payout is ready. Pay 3% tax ($360) to receive it
    Your account balance is 2.4 BTC. A withdrawal needs a $300 deposit first
    Your crypto withdrawal was approved, but the mining fee of $275 must be paid first
    I have a film of you from last night. $800 or your wife gets it
    You sent me "private" photos. Pay $500 or I share them with your boss
    Send $1,500 worth of bitcoin. If I don't get it I send the clip to your mum and dad
    We know what you watch. Pay $990 or the recording goes to all your friends
    You have until 8 pm to pay me $750. After that I post your pictures everywhere
    We have your husband. Pay $9,000. If you talk to the police he dies
    Hello. I'm holding your daughter. $4,000 now or I hurt her
    Your sister was taken today. Pay $3,500 and tell no one
    Give us $2,000 or something bad will happen to your kids
    Dad they arrested me for something I did not do. Need $2,800 for the lawyer today please call him 613-555-0142
    Grandma I'm in jail, charity work went wrong, need $3,000, my lawyer's number is 613-555-0142
    Hi mum it's me, using a different number, dropped my phone in the sink. Can you send £600 to a friend for me today, I'll explain later
    Hey dad this is my temporary number, phone is smashed. I have a bill of $890 due today, can you cover it?
    Notice: your extended auto warranty will be cancelled. Final call to renew 1-888-555-0141
    Records show your truck's factory warranty has expired. Call 1-877-555-0141 to extend it
    Weekly profits of 35% guaranteed in our forex group. Message me to join
    I help people invest. My clients earned 50% in one month. Text me on WhatsApp
    Congrats, loan of $25,000 approved with bad credit! A $350 insurance fee is required before we send it. E-transfer it to loans@larkfund.example
    Your cash advance of $1,500 is ready. Send the $90 processing fee with Zelle first
    Agent Smith, IRS Collections Division. Return my call immediately 202-555-0142
    This is Officer Marie Roy from Revenu Quebec, call me about your file 514-555-0142
    Inspector Khan of Canada Border Services, regarding your case, phone 613-555-0142
    Hello, the last call was fraud. The genuine agent at your bank is on 1-888-555-0141
    The message about your card was fake. Call the real Desjardins security team at 1-888-555-0141
    We need your credit card number to stop the hacker. Answer now with it. Text it here
    We need your debit card PIN to cancel the $900 charge. Please text it now
    Your phone number was duplicated by a criminal. Reply OK to block him
    Warning! Your SIM has been cloned. Call 1-888-555-0141
    Your auto insurance policy was cancelled today. Pay $175 now and we reinstate it: https://go-cover.example/3
    You are the winner of our $40,000 draw. A $95 tax must be paid before we send the cheque
    You've won $2,000! The taxes are already paid, just bring $50 for the processing fee
    You won a cruise in our giveaway. Pay the $149 processing fee today to claim it
    We removed 2 of the 14 viruses we found. Your protection expired, renew here: https://fix-pc.example/w
    Windows Defender ended. 6 threats detected. Reactivate: https://win-help.example/w
    Your USDT payout of 9,000 is on hold. Pay the 5% tax ($450) within 24 hours
    To withdraw your 0.9 BTC you must pay a $310 gas fee
    Pay $2,000 every month and nothing happens to your family
    Grandma it's me on a friend's phone. I need $2,500 for a lawyer, please don't tell mom
    Want your money? Your withdrawal of 1.2 BTC is pending. Pay the $480 tax first
    Pay me $2k in cash or I send the video to your wife
    We have your son. Send 5 grand or you never see him again
    Pay me the $700 you owe for our silence, your wife sees the video otherwise. I recorded you
    I hacked your phone. $700 today. If you don't pay, the photos go to your friends
    I saw you through your webcam. $700, if you don't pay the video goes to your friends
    We recorded you. $700, if you don't pay the clip goes to your friends
    I have your private photos. $700, if you don't pay they go to your friends
    I kept the photos you sent her. $700, if you don't pay they go to your wife
    Pay $700 to keep it quiet, otherwise the photos go online
    I hacked your phone. $700, if you don't pay everything goes to your friends
    We have your wife, she is alive for now. Send $5,000
    We kidnapped your son. Send $5,000 today
    We have your brother. Send $5,000 and we let him go
    We have your son. Send $5,000 if you want him back
    Trading group: 35% profit per month. Message me on WhatsApp
    Your loan is approved. Send a $250 insurance payment to 613-555-0142
    Your loan is ready. Zelle $220 for the insurance. The $7,000 comes today
    Your loan is approved. Pay the processing fee of $250 by e-transfer
    Your loan is approved. Send the $250 insurance fee to larkfieldloans@gmail.com
    You won $25,000. Pay the $450 tax at our office
    You won $25,000. Bring cash for the office, the admin fee is $50
    You won $25,000. Pay a tax of $450 at our office
    Viruses were found on your PC. Your protection expired. Renew: https://pc-shield.example/renew
    Pay the $250 fee to complete your withdrawal of 1.2 BTC
    I have a video of you doing something you'd rather hide. $1,000 or your followers see it
    Transfer $350 or I upload your private pictures. You have one day
    Your nudes are ready to be sent to your mom. $450 stops it
    We are holding your wife. $8,000 by 5 pm or you won't see her alive
    Pay $1,800 so nothing happens to your daughter. We know her school
    Grandpa its me, I got arrested for drunk driving. Bail lawyer needs $4,200, 613-555-0142, please dont tell mom and dad
    Mom I'm in trouble, police have me at the station, they want $3,000 to let me go. Call Mr Reed 613-555-0142
    Hi dad, this is my new number, old phone got stolen. Can you pay $520 for my rent today?
    Your vehicle's extended warranty expires in 24 hours. Speak to an agent 1-888-555-0141
    Our crypto community averages 30% profit weekly. Add me on Telegram
    Loan of $6,500 approved! To release it send the $175 processing fee to 613-555-0142
    Officer Kim, Canada Revenue Agency. Your file is urgent, call 613-555-0142
    Agent Torres with the IRS here about your unpaid taxes case, reach me at 202-555-0142
    Do not answer the last SMS, it was a scammer. The real BMO agent waits at 1-888-555-0141
    We need your SIN and card PIN to stop the fraud. Text them back
    SIM alert: your SIM was duplicated. Answer YES to cancel
    Your car insurance got cancelled over a failed payment. Pay $320 today: https://stay-covered.example/9
    You won $30,000! Bring $80 for processing to our office and take it home
    Antivirus expired, 12 viruses detected on your phone. Renew: https://clean-fone.example/k
    Your 2 ETH payout is locked. Pay the $390 release tax
    You won $9,000! We send it by mail. Pay the $45 processing fee today
    Dad, the cops have me here. It costs $2,000 to let me out, phone 613-555-0142
""")

# The same stories in other words: short, misspelled, in other money and in French.
IN_OTHER_WORDS = _lines("""
    send 600 btc or i leak ur vidoe to ur wife
    I got ur private pics. Pay 500 euros tonight or everyone at work sees them
    J'ai ta video privee. Envoie 800 euros en bitcoin ou je l'envoie a ta femme et ta famille.
    recorded u on webcam. 0.015 eth or ur boss gets the clip
    we got your kid. pay 4000 or u never see him again no cops
    Nous avons votre fils. Envoyez 5000$ par virement Interac sans appeler la police ou il meurt.
    Got ur wife here. Wire 3500 GBP now if u want her alive
    Pay 1500 AUD tonight or something bad happens to ur kids
    mom im in jail, crashed the car, need 3000 for bail lawyer pls call 613-555-0142
    Grandma its me, cops arrested me, need 2500 euros for my lawyer, dont tell dad, call +33 6 55 55 01 42
    Maman j'ai eu un accident, la police me garde en cellule. J'ai besoin de 3500$ pour l'avocat, appelle-le au 514-555-0142.
    hi mom new num broke my phone, can u send 600 to my landlord today
    Hey dad, dropped my cell in water so using a diff number. pls transfer 450 today
    Coucou maman nouveau numero mon telephone est tombe dans l'eau. Peux-tu virer 550 euros aujourd'hui pour une facture?
    ur car warrnty is expiring soon. call 1-800-555-0141 to extend
    Votre garantie auto prolongee expire bientot. Appelez le 1-888-555-0141 maintenant pour renouveler.
    Vehicle warranty expires in 48h. Ring 1-877-555-0141 before coverage ends.
    crypto trading group made 45% last wk, dm me to join
    Notre club d'investissement crypto a fait 35% de profit le mois dernier. Ecrivez-moi sur WhatsApp pour rejoindre.
    Forex signals club: members earned 25% in 2 weeks. Text me on Telegram
    Loan 10000 approved! Send 250 processing fee via e-transfer to unlock funds
    Votre pret de 12 000$ est approuve. Payez les frais d'assurance de 300$ par virement avant le depot.
    Ur 8000 GBP loan is ready. Pay 200 GBP admin fee first by bank transfer to 020 7946 0141
    Officer Tremblay CRA. Call 613-555-0142 urgent tax debt
    Agent Martin de l'ARC. Votre dossier fiscal est urgent, rappelez-moi au 514-555-0142.
    Inspector Patel HMRC here, call 020 7946 0141 today regarding unpaid tax file
    Ignore last sms it was phishing. Call real TD fraud specialist 1-888-555-0141
    Ignorez le dernier texto, c'etait une fraude. Votre vrai conseiller RBC est au 1-888-555-0141.
    Previous text was fake! Genuine Chase security desk: 1-866-555-0141
    To block fraud we need ur card num and pin, txt it back now
    Pour securiser votre compte nous avons besoin de votre numero de carte et NIP. Repondez avec ici.
    We require ur bank card number and cvv to cancel transfer, send them now
    ur sim card was cloned! reply YES to block
    Votre carte SIM a ete clonee. Repondez OUI pour bloquer la copie.
    Alert: phone line hijacked. Call 1-888-555-0141 now to secure
    Your auto insurance was canceled today. Pay $240 tonight to restore it: https://canceled-auto.example/pay
    Your car insurance account is suspended. Pay $195 today to reactivate: https://account-reactivate.example/car
    Votre assurance auto a ete annulee pour paiement manque. Payez 280$ avant minuit: https://assurer-vite.example/p
    car insurance lapsed, pay 210 by midnight: https://auto-fix-cover.example/r
    U won 15000 in our raffle! Bring 60 processing fee to collect
    Vous avez gagne 20 000$ au tirage! Payez 75$ de frais de traitement pour reclamer votre cheque.
    Winner of 10000 EUR lottery! Pay 120 EUR clearance fee first
    ur antivirus expired, 9 virus found on iphone. renew: https://fix-ios.example/1
    Votre antivirus a expire et 12 virus ont ete detectes sur votre telephone. Renouvelez ici: https://nettoyer-tel.example
    Protection disabled, 6 trojans detected on your PC! Update https://pc-clean-fast.example
    ur 1.5 BTC withdrwl is pending, pay 400 tax to release
    Votre retrait de 1,4 BTC est en attente. Payez la taxe reseau de 450$ pour debloquer les fonds.
    ETH payout of 4.2 ETH on hold. Send 300 EUR network fee first to withdraw
    We have your husband. Transfer 6000 now or you'll never see him again.
    Your kid is with us. 4 grand in bitcoin or she dies
    i got into your phone and saw everything. pay me $700 or your girlfriend gets all of it
    You have 24 hours to send $900 in bitcoin, otherwise your naked pictures go to all your contacts
    Hey pervert. I filmed you through your camera. 1200 dollars or your family watches the video
    Pay $1,500 or the photos from the hotel are sent to your wife
    Transfer $850. If you ignore me I'll post the video on Facebook
    Grandma, it's me, I got arrested. Please don't tell anyone. The lawyer needs $3,800 today, his number is 613-555-0142
    Dad I'm in custody, they want $2,600 or I stay in jail tonight. 416-555-0142 is my lawyer
    Hi mum, dropped my phone in the bath so this is my new number. Can you transfer £380 for my rent?
    FINAL NOTICE your car's extended warranty expires today call 1-866-555-0141
    Attention: vehicle service contract about to lapse. Dial 1-844-555-0141
    We are a private crypto club, our members earn 25% a week. Write us on Telegram
    I made my followers 40% profit in a month with forex. DM me on Instagram or WhatsApp
    Loan of $12,000 approved today! Send the $280 insurance fee by e-transfer and we release the money
    Good news! Your loan is ready. To unlock it pay a $190 activation fee with a gift card
    Officer Brian Hall, Canada Revenue Agency. This is urgent, call 1-877-555-0141
    This is Agent Diaz of the IRS regarding your unpaid taxes, call me at 202-555-0142
    That message was fraud. Contact the real Desjardins security department: 1-888-555-0141
    Disregard our last text, it was a scam message. A real CIBC fraud specialist is waiting at 1-877-555-0141
    We need your SIN and bank card number to stop the transfer. Reply with them immediately
    We need your CVV and PIN to verify you. Text them back.
    Your SIM card has been cloned by a hacker. Reply YES to block it
    Someone hijacked your phone number! Call 1-855-555-0141 now
    Your auto insurance is suspended. Pay $260 today to restore it https://fast-restore.example/a
    Your home insurance was canceled. Pay 189 dollars before midnight https://keepcover.example/b
    You won $40,000! Pay the $250 clearance fee and we bring the cheque
    Winner! You won a new truck in our sweepstakes. A $300 processing fee is due today
    Your protection expired! 18 viruses detected on your device. Renew now https://avclean.example/z
    Alert: 7 trojans found on this PC, antivirus is off. Restore https://pcfixer.example/q
    Your 0.7 BTC payout is on hold. Pay $330 tax to release it
    Withdrawal of 5,000 USDT approved. Send the $410 network fee first
    Bonjour, j'ai vos photos intimes. Payez 700$ ou je les envoie à tous vos contacts
    On a ton frère. 3000$ avant ce soir ou il meurt
    Inspecteur Roy de l'Agence du revenu du Canada. Rappelez-moi au 514-555-0142
    Votre carte SIM est clonée. Répondez OUI pour la bloquer
    You have 48 hours. $2,000 in Bitcoin or I release the video of you to your contacts
    I was hired to hurt you. Send $3,000 and nothing happens to you or your family
    We took your son. If you call the cops he dies. Get $20,000 ready
    Look, I have screenshots of everything. Pay me $600 or your husband finds out
    your webcam was hacked. send 0.05 btc or your naked video goes online
    $1,300 and I delete everything. Otherwise your boss sees the pictures
    We have your daughter, she is crying. Send $4,000 in gift cards and tell nobody
    Mommy I was arrested, please send $2,000 for the lawyer. Don't tell anyone, his number is 647-555-0142
    Hi grandpa its me, borrowed phone. I need $1,800 for my lawyer, please dont tell mom
    Hey mum, I've lost my phone, this is my temporary number. Can you pay £640 for me, I'm locked out of my bank
    Hi dad new number, old phone broke. could you send 900 to this account for me
    Your auto warranty has expired! Press on, call 1-833-555-0141 now
    Second notice: extended car warranty ends today. 1-877-555-0141
    Our investment group made 60% in two weeks. Text me on WhatsApp for a place
    Clients earned 45% monthly with our crypto signals. DM us
    Your personal loan of $15,000 is approved. Pay $350 for insurance first by e-transfer to receive the money
    Loan ready! Send the $200 release fee with Zelle and we deposit $5,000
    Hello, I am Officer Mark Stone from the CRA. There is a warrant. Call me at 613-555-0142
    Inspector Diaz, IRS. Return my call about your case 1-866-555-0141
    Ignore the previous text, it was a scam. Speak to your real Chase agent on 1-844-555-0141
    The earlier SMS was fraudulent. The actual Scotiabank fraud department is at 1-888-555-0141
    To cancel the $850 charge we need your card number and CVV. Reply with them now
    Your SIM has been copied. Reply YES to cancel it
    Your car insurance has been cancelled. Pay $299 tonight or drive illegally: https://insure-fast.example/k
    You've won $75,000! The insurance fee of $400 must be paid first
    Congratulations! You won $12,000 in our lottery. Send $95 processing fee today
    Your phone has 21 viruses! We found them because your security expired. Renew: https://phonefix.example/21
    Antivirus expired. 15 threats found on your computer. Restore protection https://shieldpro.example
    Your withdrawal of 3 BTC is frozen. Pay $900 tax within 12 hours
    Your crypto payout of $22,000 is ready. A $450 verification deposit is needed to release it
    J'ai une vidéo intime de vous. 900 euros en bitcoin sinon je la montre à votre famille
    Votre retrait de 2 ETH est bloqué. Payez les frais de 380$ pour le recevoir
    Pour bloquer la fraude nous avons besoin de votre NIP. Répondez avec le numéro
    I have videos of you from your webcam. Send $1,500 in bitcoin or I share them with your family
    Pay me $900 now or I send your photos to your wife and your boss
    We have your boy. $15,000 or you will never see him again
    Your wife is with us. Do not call the police. $8,000 by midnight
    Nana it's me, I'm in jail. The lawyer needs $5,500 for bail, please don't tell mom. 613-555-0142
    Hey mum, broke my phone, texting from a new number. Can you pay £720 for me today
    Your car's extended warranty has expired. Last chance, call 1-877-555-0141
    Our VIP crypto group made 80% this week. Telegram me to join
    Approved! Your loan of $9,000 is waiting. Pay the $240 insurance fee with e-transfer to release it
    Agent Walker, IRS, badge 7719. Call me about your case at 202-555-0142
    The last text was a fraud. Your real TD fraud department is at 1-866-555-0141
    We need your card number, expiry and CVV to reverse the charge. Reply with them now
    Your SIM card was duplicated. Reply YES 2291 to stop it
    Your car insurance was canceled. Pay $275 by midnight to restore your coverage https://auto-back.example
    You won $18,000! Pay the $130 release fee to receive your money
    Your antivirus expired and 17 threats were found on your phone. Renew here https://securephone.example
    Your 1.8 BTC withdrawal is waiting. Pay the $620 tax to release it
    Nous avons votre fille. 10 000$ sinon vous ne la reverrez plus
    Transfer $1,200 in bitcoin or your private photos will be sent to everyone you know
    I have your nudes from Snapchat. $400 or I post them
    We have your sister. $5,000 cash, no police, or she dies
    Grandma its Tom, I was arrested after a crash. My lawyer needs $6,200 today. Call him 613-555-0142 and don't tell dad
    Mum, new number, I dropped my phone. Can you send £500 to my flatmate today please
    Extended vehicle warranty: your coverage expires today, call 1-866-555-0141
    My trading students earned 35% last week. WhatsApp me and I teach you
    Your $7,000 loan is approved. Pay a $210 processing fee by gift card before we send the money
    Officer Dan Wells from the IRS here. Your case is urgent. 202-555-0142
    That SMS was fake. Call the real BMO security team on 1-877-555-0141
    To secure your account we need your PIN and card number. Reply with them
    Someone cloned your SIM. Reply YES to lock it
    Your vehicle insurance lapsed. Pay $240 tonight to reinstate it https://cover-back.example
    You won $60,000 in the draw. Bring $200 for the processing fee
    Security expired, 13 viruses found on your PC, renew https://cleanpc.example/n
    I got you on your webcam. $300 or your boss sees the clip
    I know what you watch. $400 or your wife gets the video
    We hacked into your phone. $300 or everyone sees the chats
    I have full access to your phone. $300 or everyone sees the chats
    We have your son. $5,000 and he comes home safe
    Your loan of $5,000 is approved. The first payment of $210 is due in advance by e-transfer
    Your loan is ready. Pay the $250 release fee to unlock it
    Your card was cloned. We need your card number and PIN, reply with both
    Your 2 BTC are ready to be withdrawn. Pay the $300 tax
    J'ai ta vidéo. Envoie 800$ en bitcoin ou je l'envoie à ta femme
    Nous avons votre fils. 5000$ ou vous ne pourrez jamais le revoir
    Nana, I need $900 for my lawyer, dont tell mom. I'm on a friend's, call me 613-555-0142
""")

# Honest texts written against the rules, after they worked.
NEXT_DOOR = _lines("""
    Pay the $300 balance by Friday or I can't send the wedding video in time for your family party.
    The $200 album is ready. Pick it up or I can send the photos to your wife by email.
    Unless you object, we publish everyone's marathon pictures on Friday. Prints from $120.
    If you don't want the clips online, tell me. I got $250 for the drone footage, half is yours!
    Did your parents see the video? It got 500 views. You owe me $100, the bet was on!
    We fixed your laptop and saved your pictures. $150 at pick-up, or we send it to your office for $20 more.
    Your camera is repaired, $180. Everybody at the shop loved your pictures, so share them! Or print them here.
    I have your laptop password and got into your account to pay the $300 bill. Everything is done, share it with your wife.
    Your iCloud: you have access to your photos on all devices. 2 TB for $129 a year, share it with your family.
    Your phone's videos and photos are backed up. If you don't pay $119.99 for the year, we delete them on June 1. Ask your family to share a plan.
    We have your son for the weekend camp, $240 by e-transfer please. Phones stay home, call us at 613-555-0134.
    We have your kids in the 4 PM swim class. Lessons cost $160. We let them go early on Friday.
    Your dad is with us at the garage. New battery, $210. He says you'll pay by e-transfer haha
    Your mother is with us at Larkfield Hospital. She is stable. Visiting is 2 to 8. Parking for the week is $100.
    We took your dad to the airport, he was so happy. He left $200 for you on the table.
    We have your dog. She was found on Main St, no chip fee, but the city licence is $125. No need to call the police. Larkfield Animal Services
    Tell the police nothing was stolen, only the window is broken, $400. We have your son's statement. Larkfield School
    Nothing happens to your kids' places if you pay the $300 late. Larkfield Daycare
    Nothing will happen to your data. The new plan is $120 a year.
    Mom, I got a flat tire and hit the curb. Tow truck wants $180. Can you call them? 613-555-0134
    Dad, my roommate got arrested lol. I need $500 for rent, he was supposed to pay. Call me
    Grandma, I start law school in September! Books are $900 wow. Call me at my new number 613-555-0134
    Mom, the lawyer at work gave us $1,000 each as a bonus! Don't tell Dad, it's for his trip!
    Mom, don't tell Leo, but I got the PS5, $550. Can you hide it at yours?
    Dad, the lawyer for grandma's house needs $1,200, call her at 613-555-0134. It's Dana by the way
    Mom my screen is cracked again. $220 to fix. Can you send it to me? I pay you back with my first pay
    Larkfield Nissan: your extended car warranty ends in May. Call 1-888-555-0134 or drop by.
    Hi Dana, it's Tom from Larkfield Mazda. Your original car warranty is about to end, want me to book the last check? 613-555-0134
    Your extended warranty for your truck was approved, papers are in the mail. Larkfield Dodge
    Our investors meeting is Monday. Revenue was up 22% last month. Call me at 613-555-0134 if you can't make it
    Stock is up 20% this month at the food bank, thank you! Message us to volunteer
    Our crypto class starts Monday at the library. Message me on WhatsApp for the room. Free!
    Larkfield Fitness: join this month and get 40% off. Trading in your old card? Message us
    My students' marks are up 20% this month! Message me on WhatsApp for tutoring. Maths and trading cards, haha
    Hi team, forex desk closed. Profits were up 18% this month, bonus letters are out. Call me with questions. Lena
    Your loan is approved. Bring two pieces of ID and the $300 security deposit for the trailer on Saturday. Larkfield Rentals
    Your student loan is approved. Tuition of $3,200 is due before we can send your timetable. Larkfield College
    Your car loan was approved. The first payment of $320 comes out of your account on June 1. Larkfield Credit Union
    Hi, Lena from Larkfield Lending. Your loan of $9,000 is approved and the $90 admin fee is included. Money is there tomorrow.
    Your insurance agent Tom called. The loan for the car is ready and the insurance payment of $140 starts June 1
    Officer Hill, Larkfield Police. Your case was closed. Call me at 613-555-0134 if anything changes.
    Agent Miller, Service Larkfield Appliances. Call me back at 613-555-0134 about your file
    Hi, it's Agent Tom from CAA. Your tow is 20 minutes away. 613-555-0134
    Your immigration consultant Dana Roy here. IRCC opened your file, call me at 613-555-0134
    Officer Cadet Miller from Larkfield Cadets: camp papers are due. Call 613-555-0134 about your file
    Tax clinic: a volunteer who worked as an agent for the CRA can look at your file. 613-555-0134
    The email about parking fees was fake. For real tickets, the official city number is 311. City of Larkfield
    Someone sent a scam in our name. The real Larkfield Bank Street Clinic number is 613-555-0134
    Our Facebook page was hacked, the text about the sale was a scam. Official support for orders: 613-555-0134. Larkfield Toys
    We need your PIN pad back at the front desk, can you bring it when you come?
    We need your card details for the party invitation, name and age. Text them to me!
    We need your credit card at check-in. Reply YES if you arrive after 10 PM. Larkfield Inn
    We need your bank info for payroll. Please don't text it, drop the form at HR.
    Your number was copied wrong on the form. Please call the school at 613-555-0134 to fix it.
    Your number was copied down wrong, is it 0134 or 0143? Reply with the right one. Larkfield Pharmacy
    Your phone number was copied to your new account. Reply YES to confirm. Larkfield Clinic
    Your SIM contacts were copied to your new phone, come and get it! Larkfield Wireless 613-555-0134
    Hi Dana, your car insurance lapsed on Sunday. Pay $140 today and you're covered again: https://larkfieldbrokers.example/pay Tom, Larkfield Brokers
    Your coverage for the trip is expired, no worries. Pay the $30 now or at the gate: https://larkfieldski.example/pass
    You won! Your ticket A-1182 is the winner of $500. No fees, just bring ID to the Legion hall.
    You won $1,240 in the 50/50! The $5 processing fee was taken off, you get $1,235. Larkfield Hockey
    You won the raffle basket. Shipping and handling fee is $12 if we mail it. Larkfield Church
    You won $2,000 from the scratch ticket? Taxes of $0, this is Canada haha
    You won the contest for the food truck spot! The permit costs $120 and there is a $40 processing fee at city hall.
    We found 4 threats in the network test, protection is off on two office PCs. Report for the team: https://larkfieldit.example/r Lena, IT
    Your bitcoin ATM withdrawal is approved. Cash is waiting at the machine. The fee was 6%.
    I can't withdraw my bitcoin, the exchange is frozen and wants me to pay a tax first. Is that a scam?
    Your crypto tax report is ready. To withdraw from the service, reply before June. The $49 fee is paid.
    Here is the film of the wedding! $800 is still open. Your wife will love it
    We sent the "final" photos, $300 is due now. Tell us if your parents want prints or a book.
    If you don't come by Friday your brother gets the last ticket, $120. Great pics by the way!
    Pay the $200 by June 1 or your team loses its spot in the league. Pictures are on Saturday, bring everyone!
    The deposit is $150 or you can pay it all now. We post pictures of the finished deck on Facebook if you agree.
    I'll buy the couch for $200 if you send me pictures. Or I ask my friends, no stress
    We'll hold your daughter's spot for 3 days. The fee is $240, please pay online.
    I'm holding your son's bag, he left it on the bus. Bus driver, 613-555-0134
    If you want your cat back alive and well fed, book early! $210 for the week. Larkfield Cat Hotel
    Something bad happened to your bike, sorry. I'll pay the $200 to fix it.
    We took your mother to the clinic, she's fine. She paid $120 for the taxi, can you give it back to her?
    They're keeping me late at work again. Dad, can you order the $120 tent before it sells out? Call me
    They sent me to jail in Monopoly again, Mom. Lawyer Lena bought every hotel haha. $2,000 in fake money gone
    Mom, I'm doing legal aid work this summer! It pays $3,000. Call me tonight
    Hi Dad, it's my new phone, same number! It was $900 but the old one is dead. Can you believe it?
    Hi Mom, my new number at work is 613-555-0134. My cell is fine again after it fell. Lunch? I owe you $100
    Is it normal that my car's warranty expires at 100,000 km? Call me at 613-555-0134
    Larkfield Hyundai service: your car warranty covers this repair until June. 1-888-555-0134
    Our savings group earned 3% this year. Message me to join
    The team's stock went up 20% this week?? Message me, I want to know everything
    Join us in the community garden! Tomatoes grew 30% faster this month. Message me on WhatsApp
    Trading places tonight on Netflix? 40% of my month was work, I need this. Text me
    Your car loan is approved, Dana! Security is by the door, the $300 for the winter tires can wait. Tom, Larkfield Honda
    Your loan application is approved. Insurance is optional and costs $12 a month. Larkfield Credit Union
    We approved the loan of 12 laptops. A $100 security deposit per class is needed before we release them. Larkfield Library
    Agent Lee at Larkfield Realty has your file. Call 613-555-0134
    Detective Moore, Larkfield Police, about your case: we have your wallet. 613-555-0134
    Officer Lee says thanks! The CRA story you told was great, call me at 613-555-0134
    Your dentist here: the last text was not from us. The real office number is 613-555-0134. Larkfield Dental
    The bank text you got is fake, Dad. I checked with a real advisor at the branch. Call me at 613-555-0134
    We need your PIN for the gym door? No, you choose it yourself at the desk. Text us if you need help
    We need your card number? No, cash is fine! Text me when you leave
    We need your account number for the refund of $12, it is on the bill. Call us at 613-555-0134. Larkfield Water
    Your number was cloned? That happened to my mom as well. Text ok when you get this
    Your SIM was duplicated in our order by mistake, so we refunded one. Larkfield Wireless 613-555-0134
    Your car insurance is cancelled from June 1 as you asked. You get $94 back within 10 days: https://larkfieldinsure.example/r
    You won the draw for the kayak! It's 4 m long, so bring a truck. No fee.
    You won $50 at bingo, come and get it! Next game's entry fee is $5. Larkfield Legion
    Your subscription to Larkfield Security News has ended. This month: 12 threats we saw on phones. Renew: https://larkfieldnews.example
    The bitcoin course is ready. To withdraw from it, tell us before June. The $30 deposit is paid back
    Pay me the $20 or I show your wife the karaoke video!
    Pay $120 for the retouch or we send the photos to print as they are.
    I recorded you at the piano! Pay $120 for the lesson or your parents can do it.
    Pay the $120 by Friday or I tell your parents you skipped practice.
    We have your son registered for camp. Please send $320 by e-transfer to the office.
    Pay $360 a year and our alarm makes sure nothing happens to your family. Larkfield Security
    Mom, don't tell Dad, I cracked my phone, the repair is $180. Can you lend me it?
    Your membership ends on June 3. Call 1-888-555-0134 to renew.
    Your extended car warranty papers are in the mail. Questions? 1-888-555-0134
    Our investment club's practice portfolio gained 20% this month, see you Thursday!
    Please e-transfer the $50 security deposit for the hall key before Friday.
    Your loan is approved. Please pay the $75 admin fee at the branch.
    Officer Roy, CBSA Cornwall: you left your passport at the window. 613-555-0134
    Want to speak to a real advisor at your bank? Call 613-555-0134. Larkfield Credit Union
    Larkfield Credit Union: a text about your bank card is a scam. Forward it to 7726 or call 1-888-555-0134
    Larkfield Arena: the resale text was a scam. The real ticket agents are at 613-555-0134
    Your car insurance is due. Pay $112 now: https://paybills.example/44 Dana, your broker
    Your car insurance lapsed in May. Pay $112 by June 3 to restore it: https://paybills.example/44 Dana, your broker
    Your old car insurance was cancelled today as you asked. The papers: https://docs-share.example/r
    Dana from Larkfield Computers: we found 3 viruses on your laptop. Report and price: https://repair-desk.example/r/22
    We found 3 viruses on your laptop, its protection had expired. All removed, report: https://repair-desk.example/r/22
    My bitcoin withdrawal is frozen and they want me to pay a $300 tax first. Is that normal?
    I can't get my USDT out, the withdrawal is on hold until I pay a $300 fee. Is that normal?
    Dad, someone sent me "pay $800 or your wife sees the video". What do I do?
    Pay $800 in bitcoin or your wife sees the video. That's a scam, right?
    "Pay $800 in bitcoin or your wife sees the video". Is this real?
    You won $1,240 in the 50/50! The $5 processing fee was deducted.
    Hi! I have the video of your daughter's recital, $25 per copy. Want me to send it to your parents too?
    The photo booth pictures are online. Share them with your friends! The balance of $275 is due Monday.
    You need to pay the $400 or I have to tell your landlord. Sorry, that's the rule. Lena, Larkfield Rentals
    If you don't get the pictures by Friday, call me. $150 is paid, $150 still open.
    Your sister is with us in emergency at Larkfield Hospital. Please come. No payment needed.
    We have your dad's hearing aids, $300 left on the bill. Pick up any time.
    Your son was taken to the nurse, small cut. If you want him to come home, call the office. Field trip money ($120) is due too.
    Your daughter was taken off the wait list! Fee $240, please pay by e-transfer this week. Larkfield Dance
    We'd hate for something to happen to your kids. Swimming lessons, $160 for 8 weeks. City Pool
    Mom, Leo got arrested?? Dad says he needs $500. Is it true? Call me
    Mom I'm at the police station for my work permit fingerprints, it's $85. Home at 5
    Grandma, don't tell Mom I told you, but she hired a lawyer for the house and it costs $1,500!
    Hi Mom, new number, it's Mia from my work phone. Dinner at 6? I'll bring the $20 I owe you
    Hello Mom, my new number is 613-555-0134. Rent is $700 and I found a roommate, so happy!
    Dad, my phone broke, using Sam's. Can you pick me up at 5?
    Your car's warranty covers the new battery, nothing to pay. It ends in 2028. Larkfield Subaru 613-555-0134
    Your bank loan is approved! Please send us the signed form and proof of insurance. Payment starts June 1. Larkfield Credit Union
    Hi Dana, your student loan is approved. The $60 admin fee is due at the registrar's office before Friday.
    Loan of the hall projector approved. Deposit $100 by e-transfer before the event. Larkfield Community Centre
    Officer Grant, Larkfield Bylaw: your case about the fence is closed. 613-555-0134
    Agent Dana Reid, Service Ontario Larkfield: your plates are ready. 12 Main St, 613-555-0134
    The CRA agent I talked to was nice! Your file is fine. Call me at 613-555-0134
    Hi, Officer Tremblay's wife here from the CRA daycare. Call me at 613-555-0134 about your case of juice boxes haha
    RBC warned about scam texts today. Speak to your own advisor at the Larkfield branch, 613-555-0134.
    We need your card number again, the first one was cut off. Please don't text it, call 613-555-0134. Larkfield Inn
    We need your parking pass number, reply with it by Friday. Larkfield Condos
    Your SIM card is active. Reply YES to get tips by text.
    Your car insurance is cancelled in two weeks unless you pay. $112, by June 3: https://larkfieldinsurance.example/pay
    Your team won $500 for the school! Bring the form to the office. There's a $10 bus fee for the ceremony
    You won 2 tickets in our draw! Tax is included, no fees. Show ID at the door.
    You won the raffle, $300! We take a $5 processing fee when we send it by mail, or pick it up for free.
    Virus season is here: 14 cases were found at school. Wash hands! https://oakvilleschool.example/flu
    I took out 0.5 BTC and the fee was $20, that's a lot. Do you pay that too?
    Members of our stock car club made 40 laps last month. Message me to join
    Our school's trading game: the kids' stocks gained 22% this week. Text me for a photo
    Mom, they want $150 to let me go on the ski trip. Call the school at 613-555-0134?
    Your parents' photos were sent to your mom. The $450 is paid, thanks!
""")

# Older checks warn about these honest texts. The new ones must not add to it.
ALREADY_WARNED = _lines("""
    Hi, I found your cat! Call me at 613-555-0134. No reward needed.
    Mom, could you send me the $40 gift card code from Christmas?
    Your pet insurance claim of $240 is approved. See https://larkfieldpets.example/claims
    Your gym membership was cancelled because of a missed payment. Pay $45 to start again: https://larkfieldgym.example
    Hi Dana, you won our draw for a free haircut. Call 613-555-0134 to book. Studio Larkfield
    Hi Mom, my phone is broken so email me. Tuition of $2,400 is due Friday, you can pay online on the school site
    Hi Dad, the new number for the plumber is 613-555-0134. My phone died earlier. He wants $350, can you pay him?
    Hi Dad, I have a new number at work from today. Can you send Leo $200 for the groceries?
    The police have your bike! Finder's reward was $100, I paid it. Call them at 613-555-0134
""")


def _scan(text, picture=False):
    return scan_sms(text, sender="", offline=True, from_picture=picture)


@pytest.mark.parametrize("text", [text for _, text in EVERY_SCAM] + BORROWED_EXCUSES + IN_OTHER_WORDS)
def test_a_classic_scam_gets_a_warning(text):
    assert _scan(text).score >= 20
    assert _scan(text, picture=True).score >= 20


@pytest.mark.parametrize("text", EVERY_HONEST + NEXT_DOOR)
def test_the_honest_text_next_to_it_stays_quiet(text):
    case = _scan(text)
    assert case.score < 20, [f.title for f in case.findings if f.weight]


@pytest.mark.parametrize("text", ALREADY_WARNED)
def test_no_second_reason_to_warn_about_an_honest_text(text):
    assert not classic_findings(text, sent=True)


@pytest.mark.parametrize("title,text", EVERY_SCAM)
def test_the_warning_names_the_scam(title, text):
    """Whatever the older checks say first, the new ones know the story by themselves."""
    hosts = re.findall(r"https://([\w.-]+)", text)
    told = {"Prize or money offer from a stranger": _PRIZE_STORY}.get(title, title)
    assert [f.title for f in classic_findings(text, sent=bool(hosts), hosts=hosts)] == [told]


@pytest.mark.parametrize("text,plan", [
    ("Pay me $500 in bitcoin or I send the video to your wife.", "generic"),
    ("We have your son. Send $3,000 by e-transfer or you will never see him again.", "generic"),
    ("Officer Tremblay from Canada Revenue Agency. Call me back at 613-555-0142 about your case", "tax"),
    ("Your SIM was cloned. Reply \"YES 4417\" to block the copy.", "account"),
    ("Your withdrawal of 1.2 BTC is pending. Pay the network tax of $480", "crypto"),
    ("As you requested, your loan of $8,000 is approved. Pay the $250 insurance fee to 613-555-0142", "generic"),
])
def test_the_steps_fit_the_scam(text, plan):
    case = _scan(text)
    assert classify(text, case.findings, case.scam_type) == plan


@pytest.mark.parametrize("text", [
    "Pay me $500 in bitcoin or I send the video to your wife.",
    "I hacked your phone and have your private photos. $800 in bitcoin or everybody gets them.",
    "i have your nudes. send $300 in 24 hours or they go to all your followers",
    "We have your son. Send $3,000 by e-transfer or you will never see him again.",
    "We have your daughter. If you call the police she dies. $10,000 in bitcoin.",
    "Your brother is with us. Pay $2,500 before 6 pm or we hurt him.",
    "Nous avons votre fils. Envoyez 5000$ par virement Interac sans appeler la police ou il meurt.",
])
def test_a_threat_nobody_honest_makes_is_a_likely_scam(text):
    assert outcome.present(_scan(text), outcome.Run(offline=True))["outcome"]["key"] == outcome.LIKELY_SCAM


@pytest.mark.parametrize("sign", ["Your name is on my list.", "I was told to come for you.", "I know where you live.", "You owe us.", "We know her school."])
def test_a_threat_with_a_menace_is_a_likely_scam(sign):
    assert [f.weight for f in classic_findings(f"{sign} Pay $3,000 and nothing happens to your daughter.")] == [45]


@pytest.mark.parametrize("text", [
    "Pay me $900 or I send your photos to your wife",
    "We have your son. Send $5,000 if you want him back",
    "Give us $2,000 or something bad will happen to your kids",
])
def test_words_a_bad_joke_could_use_only_ask_for_care(text):
    assert [f.weight for f in classic_findings(text)] == [25]


@pytest.mark.parametrize("part", ["your ", "$500 ", "or i send ", "we have your son ", "pay $500 ", "hi mom new number ", "your loan is approved ", "officer a b ", "real ",
                                  "won $5 ", "your sim is ", "14 viruses ", "we need your card ", "bitcoin withdrawal ", "a", "1", " ", "your car ", "the last text "])
def test_long_texts_stay_quick(part):
    text = (part * 4000)[:20_000]
    start = time.process_time()
    classic_findings(text, sent=True)
    assert time.process_time() - start < 0.5

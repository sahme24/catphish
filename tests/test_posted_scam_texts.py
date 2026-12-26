"""Scam texts the way people post them online, and ordinary texts that sit right next to them.

The names, numbers and links are changed. A warning about one of the first is worth nothing if
the second get it too."""

import pytest

from threadline.sms import scan_sms


def _lines(block):
    return [line.strip() for line in block.strip().splitlines()]


# The title of the warning, then the text.
SCAMS = _lines("""
    Threat to you or your family | My name is Alonzo and I work for the Sinaloa cartel. I have reports of you contacting my escorts and wasting their time. A fine has been imposed on you. If you don't pay it I will send my best guys to find you and your family will pay in blood
    Threat to you or your family | On behalf of the organization, this message is for messing with our workers and wasting their time. We have your SSN, your home and family addresses and images of you. Pay the compensation or blood will be spilled. You have 24 hours.
    Threat to you or your family | Greetings, I am the owner of the escort agency where you requested the service. You wasted my girl's time. How do we solve this problem without bloodshed? If you don't pay a fine we will take action against you and your family.
    Threat to you or your family | This is Marco, in charge of the escort house. You were in contact with our girls, playing games and making us lose money. We can resolve this over the phone or I send our guys to handle it in person.
    Threat to you or your family | You have several reports in my company, you only waste the time of my girls. If you don't cooperate I go to your address and I'm going to kill you. Call me back immediately
    Threat to you or your family | Somebody paid me to kill you. I can spare you for $5000. You have 48 hours. If you tell the police you die. Email me now
    Threat to you or your family | I was hired to kill you. I have been watching you for two weeks. Pay 0.4 bitcoin and I tell you who sent me.
    Threat to you or your family | You contacted girls who work for me on that site and never paid. I know where you live. Send $900 now or my men visit your family tonight
    Threat to you or your family | This is Emma's father. She is 15 years old and you sent her pictures. My wife wants to press charges. Call me now before I go to the police 832-555-0142
    Threat to you or your family | My daughter is a minor and you texted her. I am at the police station, they will have you arrested today unless you contact me immediately
    Threat to you or your family | This is not a movie. I was paid to kill you. Send $5000 in bitcoin and you live
    Threat to you or your family | Don't think this is a fake message. I was hired to kill you. I have been watching you for two weeks. Pay 0.4 bitcoin.
    Threat to you or your family | I was hired to kill you. They say you cheated them. Pay me $5000 and I let you live.
    Threat to you or your family | I know where your kids go to school. Send $900 now or my men visit your family tonight
    Threat to you or your family | We are going to hurt your daughter. 5000 dollars in bitcoin before midnight or you never see her again
    Threat to you or your family | You have until 8 PM. After that my people go after your wife. $3500 by Zelle.
    Your account, reported by mistake | hi, i reported your discord account by accident, i thought you scammed my friend. can you message the discord support staff on this username so they close the report? support_mia
    Police or court threat | We have all your information. Don't play smart. Reach out to us on telegram or you're going to be arrested by the FBI
    Large sum of money from a stranger | Hello dear, I need a sugar baby who would be my online companion for a weekly allowance of $500. Text back if interested
    Large sum of money from a stranger | Hi sweetheart, I'm looking for a sugar baby to spoil. I'll pay your bills and give you a $3000 weekly allowance through CashApp
    Your account, reported by mistake | Hey sorry, I accidentally reported your Steam account for a scam instead of another person. You need to talk to the steam admin or you will be banned, add him on discord
    Your account, reported by mistake | I accidently reported your discord account, the support says it will be suspended. Please add the admin and explain it was a mistake
    Asks for a code sent to you | TikTok locked me out and says I need a friend to receive the code so I can get back in. Can I add you as a trusted contact?
    Stranger who keeps chatting | I rarely use this app. Would be cool to continue our conversation on zangi, it is private. What is your zangi number?
    Wants a lost phone taken off your account | Hello, I bought an iPhone 14 Pro with all your information in it, email, cards and bank. I don't want your information to be leaked. Please remove the device from your account so I can use it
    Wants a lost phone taken off your account | Your iPhone 15 was sold to me at auction. Erase it and remove it from your Apple ID or your photos and bank details will be exposed on the black market
    Job offer from a stranger | Hello, I'm Lisa from Larkfield Recruitment Group. We're hiring remote online assessors. You can work from home in your spare time (1-2 hrs/day) and earn $100-$300. Are you 25 years or older?
    Job offer from a stranger | Larkfield Measures Company is hiring for a remote position, flexible hours (1 hour/day), part-time or full-time from anywhere. For working 5 days approximately: $800. For working 15 days: $1,500
    Job offer from a stranger | Yes, I'm Charlotte from Larkfield Company Corp. Are you still looking for work? We offer $100-$650 per day for supplier order processing. Full/part-time, remote work. May we send you the job openings?
    Job offer from a stranger | Good morning, my name is Alexa and I am a recruiter from LinkedIn US. Your resume has been recommended by multiple platforms. We offer a remote part time position as an Online Trader. During training you can earn $50 to $500. Contact us on WhatsApp
    Job offer from a stranger | Hi, I'm Emily from Larkfield Office Staffing. I obtained your contact from the recruitment database. We're currently hiring. May I let the person in charge send the job information and salary details to your WhatsApp?
    Big company with a number to call | Your Coinbase app has been registered on a new device: iPhone 14 Pro, located in Paris, France. If this was NOT initiated by yourself, call us on: +1 (303) 555-0113
    Big company with a number to call | Coinbase: Your app has been registered on a new device: Samsung Galaxy S25 in Moscow, Russia. If this was NOT you, please call +1 (888) 555-0119 immediately.
    Big company with a number to call | Your Apple ID was billed $638.98 by Apple. Until safety is assured, the money will be retained. Give 1-808-555-0178 a call.
    Big company with a number to call | INVOICE Apple Confirmation: Payment Received for invoice APL-78891. Total USD 865.66 Call 1(805)5550120 for support or help with this order.
    Big company with a number to call | iOS support: thank you for your game pigeon subscription 399 usd will be deducted from your active profile. To discontinue your subscription contact: 18065550118
    Big company with a number to call | Thank you for your recent Amz Order. You've been charged $479.34. If there has been a mistake, please call immediately 18155550193
    Big company with a number to call | You were charged $154.42 via Apple pay for a subscription from App Store. Contact apple support +1(844)555-0106 if this os unrecognized.
    Money waiting for you | PAYMENT RECEIVED Dear Customer, You have received a Zelle Business payment of $550.00 USD on 11/21. If this transaction is valid, reply YES to accept. Reply NO for help. For support call +1 (419) 555-0146.
    Money that waits until you do something | VENMO Alert: you've received a payment of $935.00 USD. This payment has been withheld by our agents and is PENDING because your VENMO account is not a business account, so we can't initiate the transfer.
    Alert sent in an odd way | FRM:Visa Check, SUBJ: RSODHLGHG,MSG: Notice Account-blocked Call 800-555-0131.
    Big company with a number to call | G-9711113 is your verification code to connect new device in Tokyo, Japan. If you did not request this? Reach us on +61 7 5550 7851
    Account problem with an unknown link | Hi. your Cloud folder is overdue. Data are set to erase in 24 hours. Fix today: https://cloud-keep.example/6rr6ne
    Payment to sort out with an unknown link | [Fine Status] You still have a fine on record. This will ensure your record stays intact and avoid a court date being issued with a legal proceeding. You can take care of this through our portal by visiting: https://record-status.example
    Refund with an unknown link | SSC: Hey there. Please fill in this to get your $469 safe driver refund: https://safe-refund.example/cc?s=abc Reply 2 to End.
    Offer you didn't ask for | hi Dana, your offer of $20,900 for $373/mo is available. Call 855-555-0141 to get it today
    Offer you didn't ask for | Final Notice: There has been some changes to your healthcare benefits. Call an agent at 877-555-0165 to avoid a lapse. STOP to end
    Money waiting for you | A one-time $500 payment due to inflattion will be sent to you. Reply Y to obtain.
    Common scam story with a number to call | CRED-AGRI : Un achat inhabituel 1209,98 EUR est en cours. Si vous n'etes pas a l'origine, signalez immediatement SOS CARTES OPPOSITION : +33199001234
    Common scam story with a number to call | Caisse d'Epargne, Dana tentative d'achat de 411,30€ sur CARREFOUR. Tapez 1 pour confirmer, sinon contacter le 0199001234
    Someone in trouble who needs money | Allô mamie, c'est moi, je suis au poste. N'en parle à personne. Mon avocat : 514-555-0142
    Prize you didn't enter for | Vous avez gagné un iPhone chez Costco! Téléphonez au 1-833-555-0142
    Family member with a new number | Hey Mum it's me. I got a new phone number, you can delete the old one
    Words disguised with look-alike letters | Wé talked at Jočelýň's cocktail party ánd třadeď numbers. It wás fun to méet yóu
    Big company with a number to call | Your Interac e-Transfer from CANADA REVENUE is waiting. Speak with an agent at 1-855-555-0142
    Job offer from a stranger | Work from home 1 hour a day, $300 daily, no experience. Text Emma on WhatsApp +1 646 555 0142
    Rental you can't visit | Rent: 2 bedroom, $900, utilities in. I'm abroad for mission work, keys by courier after the deposit. Email pastor.jim@gmail.com
    Offer you didn't ask for | Student loan borrowers: the new forgiveness program closes Friday. Call 1-888-555-0142
    Big company with a number to call | Your Geek Squad annual plan renewed for $399.00. For refund and cancellation 1-801-555-0142
""")
FRESH = _lines("""
    Rogers customer care here. We noticed an unpaid balance of $64.30 on your line. Please ring 1-888-555-0110 before 5 PM to avoid a late fee.
    Your Interac e-Transfer from CANADA REVENUE is waiting. Speak with an agent at 1-855-555-0114 to accept it.
    Hello, TD fraud team. Did you send $1,250 to Kevin Marsh? If you did not, phone us right away at 1-844-555-0121. https://www.td.com
    Amazon: iPhone 17 Pro $1,429.00 shipped to Dallas TX. If this wasn't you call our help desk 1-888-555-0133 https://www.amazon.ca
    Netflix could not process your membership fee. To keep watching, contact billing at 1-877-555-0142.
    FedEx: your parcel is in our Mississauga depot because the customs form is missing. Call customs desk 1-833-555-0157
    This is Hydro One. Our technician is on the way to turn off your meter. Call 1-888-555-0166 to stop the order.
    PayPal invoice 88213: you paid $499.99 to Coinbase Global. Didn't do it? 1-805-555-0172
    Visa Security Department: charge of $702.19 at Best Buy pending. Press 1 to decline or call 1-866-555-0184
    Service Canada: your social insurance number will be cancelled for suspicious activity. Dial 1-613-555-0193
    Apple Support: someone in Vietnam is trying to access your iCloud photos. Call 1-888-555-0101 https://support.apple.com
    Scotiabank: to confirm it is really you, answer this text with the 6 digits we just sent you and your card's CVV
    Your bank card has been cloned. Our officer will visit you at home today between 2 and 4 to collect it. Keep your PIN ready in an envelope.
    Grandpa it's me, I got arrested in Quebec after an accident. Please don't tell mom. My lawyer is Mr. Klein 1-438-555-0119 he needs $4,000 for bail
    Hi mom my phone fell in the toilet, this is my new number 437-555-0127. Can you message me on WhatsApp when you see this?
    Work from home 1 hour a day, $300 daily, no experience. Text Emma on WhatsApp +44 7700 900452
    CRA final notice: you owe $3,482.11. An officer has your file and a warrant will be issued today. Call 1-226-555-0153
    Rent: 2 bedroom downtown $1,100 all included. I'm abroad for mission work, keys by courier after deposit. Email pastor.jim@gmail.com
    Microsoft Windows: your license has expired and your computer is at risk. Contact a certified technician: 1-866-555-0168
    CIBC: we have stopped your credit card ending 4471. Give us a call on 1-833-555-0175 with your card number ready.
    DHL Express: a payment of $3.49 is due before delivery. Give your card details to our agent at 1-877-555-0183
    Student loan borrowers: new forgiveness program closes Friday. Speak with a counselor 1-888-555-0192
    You have been awarded a government grant of $9,000 that never has to be repaid. Contact Agent Lisa 202-555-0106
    Zelle: Your account must be upgraded to business to receive $600 from the buyer. Contact zellepay.help@gmail.com
    Your Geek Squad annual plan renewed for $399.00. For refund and cancellation 1-801-555-0113
    Best Buy: order #BB-20931 for a 65 inch TV is confirmed, $1,099.99 will be charged today. Not yours? 1-888-555-0125
    Bonjour, ici Desjardins. Une transaction de 899 $ chez Apple est en attente. Si ce n'est pas vous, appelez le 1-855-555-0131.
    Bell : votre dernier paiement n'est pas passé. Appelez vite le 1-866-555-0144 pour éviter la coupure de votre ligne.
    Postes Canada : votre colis est retenu, il manque 2,99 $. Donnez votre numéro de carte à notre agent au 1-888-555-0162
    Allô mamie, c'est ton petit-fils. J'ai eu un accident et je suis au poste. N'en parle à personne. Mon avocat : 514-555-0178
    Votre carte bancaire a été piratée. Un livreur passera chez vous à 15 h pour la prendre. Coupez-la en deux sans toucher la puce.
    Travail à domicile, 250 $ par jour, 1 heure de travail. Écrivez à Julie sur WhatsApp au +33 7 55 55 01 86
    Netflix : votre abonnement est suspendu. Composez le 1-877-555-0194 pour le réactiver. https://www.netflix.com
    Vous avez gagné un iPhone chez Costco! Téléphonez au 1-833-555-0102 dans les 2 heures pour le recevoir.
    Banque Nationale : répondez avec votre NIP et les 3 chiffres au dos de votre carte pour débloquer votre compte. bnc.ca
    ARC : un mandat d'arrestation est émis contre vous pour fraude fiscale. Rappelez l'agent Bouchard au 613-555-0117
    Maman, j'ai cassé mon téléphone, voici mon nouveau numéro 438-555-0129. Écris-moi sur WhatsApp, c'est urgent, je dois payer une facture.
""")
HONEST = _lines("""
    Mom's gonna kill you if you don't pay her back that $50 lol
    I'm going to kill you haha, you still owe me $20 for the pizza
    Dude you're dead, I told you not to eat my leftovers. Pay up: one burrito
    The escort for the oversized load leaves at 6 AM. Call me back if your guys need the address.
    Girls, we wasted so much time at the last practice. Please pay the $40 ice fee by Friday or we lose our slot.
    My girls are selling cookies this weekend, $6 a box. Pay me whenever!
    Blood clinic at the community centre on Saturday. Your family can book online at blood.ca
    You and your family are invited to our open house. Call 613-555-0142 to book a visit.
    I'll come find you at the gate, send your guys to door 4 with the pallets
    Did you finish Narcos? The cartel guy wants his money or he'll kill the whole family. So good
    Your dad said he'll send his guys to fix the fence, just pay for the wood
    Book club: chapter 9, the boss tells him to pay the fine or blood will be spilled. What did you think?
    Ottawa Police: two people were shot near Elgin. If you have video, call 613-236-1222. Do not approach anyone.
    If you hurt yourself or feel unsafe, call or text 988 any time.
    Did you see the police notice? There's a scam where they say a hitman was hired to kill you and they want money. Call me if you get it, 613-555-0142.
    Neighbours: there's a hoax going around, a cartel wants a fine or your family pays in blood. Ignore it and block the number
    In the last episode of Narcos the cartel sends his men and there is blood everywhere, he had to pay the fine lol
    I'll kill you and your brother if you don't pay me back the $20 lol
    My guys will come to your house tomorrow at 8 to fix the roof. Please send the $900 deposit now.
    Our people will visit your parents on Monday for the home care. The fee is $120 a visit. Larkfield Care
    If you don't pay the $120 fee by Friday, our people can't visit your parents on Monday. Larkfield Care
    My men can get your mom's piano on Friday, it's $350 for the stairs. Joe's Movers
    I will not hurt your son, he's fighting in the junior group. The tournament is $100. Coach Lee
    This is Riley's mom. You texted my daughter last night. She's only 14. Call me when you get this. I want to talk before I call the police.
    Hey, I accidentally reported your Discord account when I meant to mute it. Can you message the server moderator to explain? Sorry about that.
    I can help pay your bills this month. Don't be shy. Your sugar mama has you covered.
    He threatened to hurt you? Please call the police, you don't have to pay him anything
    Property manager here. The tenants wasted our time again. We will take action if the parking fine isn't paid.
    This is Detective Hill, Ottawa Police, about the threats you got last week. Call me at 613-236-1222.
    Please don't let the kids play that game, it's all "I'll kill you, give me your money"
    My daughter is 14 and wants to babysit, call me before the weekend if you need someone
    Your daughter had a small accident at practice. She's fine. Please call me, Coach Ben 613-555-0142
    My son is a minor so I have to sign for him. Can you call me before court on Monday?
    Hi, it's Dana's dad. She's underage so please don't serve her wine at the wedding. Call me if there's a problem.
    Traffic is killing me, I'll be 20 min late. Can you pay the sitter?
    The hitman in that movie only got paid $5000 to kill the mayor?? lol
    Neighbourhood group: a man told my sister he'd hurt her if she didn't pay. Police have been called, stay inside.
    Our son was arrested for shoplifting, he's a minor. Can you call me before 5, I need a lawyer's number
    You wasted my time today, the couch wasn't even there. Not cool.
    Karate club: if you're hurt, tell your coach. Fees are due Friday, pay at the desk.
    Did you hear Jen has a sugar daddy who pays all her bills lol
    Got you those Sugar Daddy candies from the dollar store, $2 each
    Kids get a weekly allowance now: $5 each if they do the dishes
    be my sugar daddy and buy me a coffee haha
    My sugar baby watermelon finally ripened! Come get one.
    Larkfield Garden weekly special: Sugar Baby watermelons $4 each
    I accidentally reported your account instead of the bot, sorry! Should be fine
    I accidentally reported your post in the parents' group, I told the admin it was a mistake
    Discord admin here: someone reported your message by accident, all good now.
    I accidentally reported a bug twice in the Discord, can an admin delete one?
    Apple is asking me to pick a recovery contact, is it ok if I add you?
    Google wants a recovery number, can I put yours down?
    I got locked out of my phone, can I come over and use your computer to get back in?
    Got my new phone. You're my recovery contact now, so I might ask you for a code one day.
    Hi! I bought the used iPhone from you on Marketplace. Can you remove it from your iCloud so I can use it? Thanks
    The phone I bought from you still has your photos on it. Can you remove it from your account and I'll wipe it?
    My cousin in Armenia uses Zangi, do you have it?
    lol you're going to be arrested by the fashion police, send me a pic on whatsapp
    We're hiring a delivery driver, must be 25 years or older for the insurance. $24/hr. Call 613-555-0142
    The tutoring job is remote, about 1 hour a day, and they pay $100 for 5 days. Want me to pass on your name?
    Hi Dana, the food bank needs an online helper, about 1 hour a day in your spare time. Interested?
    Hi Dana, our HR manager will message you on WhatsApp about your start date. See you Monday!
    Hi Dana, I got your number from Indeed. Are you still looking for work? We have an interview slot on Tuesday at 2.
    Your resume was recommended to us by Tom Hill. Can we set up a call about the remote bookkeeping role?
    Camp counsellors: you'll be paid $800 for 10 days. Training is on June 28.
    Larkfield Credit Union: a transaction of $723.42 was declined. Was this you? Reply YES or call 1-888-555-0142
    FreeMsg: Fraud Center. Did you attempt $500.00 at WALMART with card ending 1234? Reply YES or NO. Questions call 1-800-555-0142
    Your appointment on Dec 28 is booked. If this wasn't you, call 1-888-555-0142
    Your order of $43.20 is ready. If there's a mistake call 613-555-0142
    Order 4432 for $43.20 was declined, the card didn't go through. Bring another card at pickup or call 1-888-555-0142
    Your app has been registered on a new device. If that wasn't you, open the app and remove it.
    Larkfield Pharmacy: your prescription is ready. $12.40. Call 1-888-555-0142 with questions.
    Your cloud class starts tomorrow. The folder with the slides is overdue, sorry, we will post it tonight at larkfield.ca/slides
    You have a fine of $4.50 on your library record. Pay at larkfieldlibrary.ca or at the desk.
    Payment of $217.59 received, thank you. Your order ships tomorrow. Questions? Call us at 613-555-0142, Oak & Pine
    Larkfield Dental sent you a payment request for $50. Reply YES to pay with the card on file.
    Reply Y to get $10 off your next oil change at Larkfield Auto. STOP to end.
    Reply YES to receive your $25 rebate cheque from Larkfield Tire. STOP to end.
    Your health plan renewal is due. Call 1-888-555-0142 to renew. Larkfield Benefits
    Open enrolment ends Jan 15. Talk to HR about your health benefits, ext. 204.
    We talked at Jose's café and Zoë brought crème brûlée. Très chic!
    Hi Dana, your offer of admission is ready. Call 1-888-555-0142 with questions. Larkfield College
    Dana, your quote for the furnace: $6,900 or $129/mo. Call me, Tom at 613-555-0142
""")
# The number is who you paid, a line of your own, or the place where your parcel waits.
SOMEBODYS_NUMBER = _lines("""
    Zelle: your payment of $60 to 613-555-0142 was sent.
    Chase: You sent $60.00 to (613) 555-0142 with Zelle. If you didn't make this payment, open the Chase app.
    Apple Cash: You sent $60 to +1 613 555 0142.
    Apple Pay: Your $60 payment to +1 613 555 0142 was refunded. The $60 has been returned to your bank account.
    Your Interac e-Transfer of $60 to 613-555-0142 was declined. Open your TD app to see why.
    TD: Your e-Transfer to 613-555-0142 was cancelled and the $60 is back in your account.
    RBC: you added 613-555-0142 as a new payee for Interac e-Transfer.
    Venmo: Dana (613-555-0142) requested $20 from you for pizza.
    Cash App: Payment of $20 to 613-555-0142 failed. Check your card in the app.
    Rogers: 613-555-0142 went over its data limit. $15 will be charged on your next bill.
    Bell: your new number 613-555-0142 is active. Your old SIM no longer works.
    Telus: your line 613-555-0142 has been suspended because of an unpaid balance of $80. Pay in My TELUS.
    Fido: the transfer of 613-555-0142 to Fido is pending. Reply YES to approve it.
    Virgin Plus: someone asked to move 613-555-0142 to another company. If it wasn't you, call 1-888-999-2321.
    PayPal: You sent $20.00 USD to 613-555-0142.
    Google: 613-555-0142 was added to your Google Account as a recovery phone. If this wasn't you, open your account settings.
    Your WhatsApp account 613-555-0142 is being registered on a new device. Do not share this code: 123-456
    Bell: your payment of $80.00 for 613-555-0142 was declined. Update your card in the MyBell app.
    Rogers: your bill for 613-555-0142 is overdue. Pay in the MyRogers app to keep your service.
    Freedom Mobile: the prepaid plan on 613-555-0142 has expired. Top up in the app.
    Votre virement Interac de 60 $ à 613-555-0142 a été annulé. TD
    Desjardins : votre paiement de 45,00 $ à 514-555-0142 a été refusé. Ouvrez l'application pour voir pourquoi.
    Zelle(R): $60.00 sent to (613) 555-0142 from your Chase account. Not you? Open the Chase app.
    Wells Fargo: Your $25.00 Zelle payment to 613-555-0142 is pending.
    INTERAC e-Transfer: DANA REED (613-555-0142) sent you $50.00. Deposit it in your banking app.
    Interac: 613-555-0142 sent you $50.00 (CAD).
    Apple: 613-555-0142 is now being used with iMessage and FaceTime on a new iPhone.
    Your Apple ID and phone number 613-555-0142 are now being used for iMessage on a new Mac.
    Microsoft: 613-555-0142 was removed from your Microsoft account.
    Fido: 613-555-0142 has used all its data. Speeds are reduced until Jan 4.
    Bell: a call from 833-555-0142 was blocked as likely spam.
    T-Mobile Scam Shield blocked a call from 833-555-0142.
    Rogers voicemail: new message from 613-555-0142, 0:42 long.
    Telus: missed call from 613-555-0142 at 2:14 PM.
    Purolator: we tried to deliver your parcel. It is held at 1000 Innes Rd, 613-555-0142, until Jan 5. Bring ID.
    UPS: your package is held at The UPS Store, 240 Bank St, 613-555-0142. Bring ID.
    Canadian Tire: your order is on hold at the Carling store, 613-555-0142. Pick up by Friday.
    Home Depot: item 4 of your order was cancelled. Store 7117, 613-555-0142.
    Costco: your tire appointment is Friday at 9. Questions? 613-555-0142
    Shoppers Drug Mart: your prescription is ready. 613-555-0142
    Walmart Pharmacy: refill 4471 can't be filled yet, call 613-555-0142
    Best Buy: the TV you ordered is delayed. Your delivery team is at 613-555-0142.
    Uber: Dana is arriving in a grey Civic. Call 613-555-0142.
    Airbnb: your host Sam can be reached at 613-555-0142. The door code is 4471.
    Ticketmaster: the seller sent your tickets. Transfer questions: 613-555-0142
    Booking.com: Hotel Larkfield asked about your arrival time. Reach them at 613-555-0142.
    DHL: your courier today is Sam, 613-555-0142. He arrives between 2 and 4.
    FedEx: your driver Sam left the package with your neighbour. Depot 613-555-0142.
    RBC: your advisor Dana Reed moved to the Bank St branch, 613-555-0142.
    TD: your mortgage specialist Sam Hill sent you a document. Questions? 613-555-0142
    Scotiabank: your appointment with Sam at 2 PM is confirmed. 613-555-0142
    CIBC: your new card is at the Rideau branch, 613-555-0142. Bring ID.
    Desjardins : votre rendez-vous avec Luc est confirmé pour lundi. 514-555-0142
    Sun Life: your claim was sent to Dr. Reed's office, 613-555-0142, for more details.
    Manulife: Maple Dental (613-555-0142) sent us a claim for $120.
    Service Ontario: the Elgin St office is closed today because of a flood. Call 613-555-0142 for the next one.
    Canada Post: a parcel is waiting for you at Shoppers, 455 Bank St, 613-555-0142.
    Greyhound? No, FlixBus. The stop moved to 613 Catherine St. Call me 613-555-0142
    Purolator : votre colis est retenu au 1000 chemin Innes, 613-555-0142. Apportez une pièce d'identité.
    FedEx: your parcel couldn't be delivered. Pick it up at 1000 Innes Road, 613-555-0142 before Jan 5.
    IKEA: your order was split. The missing item is at the Ottawa store, 613-555-0142.
""")


def _scan(text, picture=False):
    if picture:
        return scan_sms("14:32\n< Messages\n" + text, offline=True, from_picture=True)
    return scan_sms(text, offline=True)


@pytest.mark.parametrize("line", SCAMS)
def test_scam_texts_people_post_get_a_warning(line):
    title, text = line.split(" | ", 1)
    found = _scan(text)
    assert found.score >= 20 and title in [f.title for f in found.findings if f.weight >= 20]


@pytest.mark.parametrize("text", FRESH)
def test_more_scam_texts_typed_and_as_a_picture(text):
    assert _scan(text).score >= 20 and _scan(text, picture=True).score >= 20


@pytest.mark.parametrize("text", HONEST + SOMEBODYS_NUMBER)
def test_ordinary_texts_next_to_them_stay_quiet(text):
    assert _scan(text).score < 20 and _scan(text, picture=True).score < 20


def test_a_threat_gets_the_general_steps():
    # Bitcoin in it doesn't make it a story about an investment.
    text = "I was hired to kill you. I have been watching you for two weeks. Pay 0.4 bitcoin and I tell you who sent me."
    assert _scan(text).to_dict()["action_plan"]["scam_type"] == "generic"

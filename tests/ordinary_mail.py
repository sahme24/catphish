"""Invented modern emails that sit right next to a scam story and must stay unflagged.

Each is (sender, subject, body, extra headers). Unless it says otherwise the sign-in
checks passed for the sender's own domain, as they do for a real company. Real domains
appear only where a rule has to know a company's own address."""

LIST = {"List-Id": "<garden.lists.example>", "List-Post": "<mailto:garden@lists.example>", "To": "garden@lists.example",
        "Return-Path": "<garden-bounces@lists.example>",
        # The list sends it on, so the mailbox sees the list pass and the writer fail.
        "Authentication-Results": "mx.home.example; spf=pass smtp.mailfrom=lists.example; dkim=pass header.d=lists.example; dmarc=none"}

# Many small senders have no DMARC record, so nothing vouches for the address in "From".
NO_DMARC = {"Authentication-Results": "mx.home.example; spf=pass smtp.mailfrom=bounce.mailer.example; dmarc=none"}

MAIL = {
    # Exchanges, wallets and crypto writers
    "exchange sign-in": ("Coinbase <no-reply@info.coinbase.com>", "New sign-in to your account",
                         "We noticed a new sign-in to your Coinbase account from Toronto. If this was you, no action is needed. "
                         "https://www.coinbase.com/settings"),
    "exchange payout": ("Kraken <noreply@kraken.com>", "Withdrawal confirmed",
                        "Your withdrawal of 0.25 BTC has been confirmed. View it in your Kraken account: https://www.kraken.com/u/history"),
    "exchange tax": ("Binance <do-not-reply@mailersp.binance.com>", "Your 2026 gain/loss statement",
                     "Your Binance tax statement is ready to download. https://www.binance.com/en/my/tax"),
    "wallet maker news": ("Ledger <news@ledger.com>", "Ledger Live 3.1 is here",
                          "Introducing a new version of the Ledger Live desktop app. Download it only from https://www.ledger.com/ledger-live"),
    "small exchange": ("Northcoin <hello@mail.northcoin.example>", "Claim your staking rewards",
                       "Your Northcoin staking rewards of 12 USDC are ready. Claim them in the Northcoin app. https://northcoin.example/rewards"),
    "crypto newsletter": ("The Daily Block <news@thedailyblock.example>", "Bitcoin slips, ETH rallies",
                          "The Daily Block. Bitcoin fell 3% while Solana tokens rose. Analysts expect more airdrops. Read on: "
                          "https://thedailyblock.example/today and https://news.example/etf"),
    "bank on crypto": ("Harbour Bank <advice@harbourbank.example>", "Thinking about bitcoin?",
                       "Harbour Bank explains how bitcoin investing works and what can go wrong. https://harbourbank.example/learn"),
    "friend about crypto": ("Priya Nair <priya.nair@gmail.com>", "that coin thing",
                            "Hey, I sold my bitcoin last week, finally. Coffee Saturday? The cafe is https://beanhouse.example"),
    "friend sends crypto article": ("Priya Nair <priya.nair@gmail.com>", "article",
                                    "Remember we talked about Bitcoin? This explains it well: https://news.example/bitcoin-explained"),
    # Shops, gifts and giveaways
    "store birthday gift": ("Starbucks Rewards <starbucks@e.starbucks.com>", "Your birthday reward is waiting",
                            "Claim your free birthday drink with Starbucks Rewards. https://www.starbucks.com/rewards"),
    "store loyalty": ("Canadian Tire <triangle@e.triangle.com>", "Your bonus reward is here",
                      "You've been selected for 10x Canadian Tire Money this weekend. Activate: https://www.triangle.com/offers"),
    "hardware shop": ("Lowe's <lowes@e.lowes.com>", "Get a free tool with your purchase",
                      "Get a free gift when you buy a Kobalt tool set at Lowe's. https://www.lowes.com/pd/1"),
    "store survey": ("Walmart <survey@email.walmart.com>", "How did we do?",
                     "Take our survey and get a chance to win a $100 gift card. https://survey.walmart.com/a"),
    "small shop giveaway": ("Fern & Clay <hello@fernandclay.example>", "Win a hand-made vase",
                            "Fern & Clay is giving away three vases. Enter to win your gift by Friday: https://fernandclay.example/win"),
    "coupon site": ("Dealhound <deals@dealhound.example>", "Free gift at Target this week",
                    "Dealhound found a free gift at Target when you spend $40. See the deal: https://dealhound.example/target"),
    "furniture sale": ("Oak House <sale@oakhouse.example>", "Up to 40% off sofas",
                       "Oak House winter sale. Save on sofas and claim free delivery. https://oakhouse.example/sale"),
    "shop through a mailing service": ("Moss Tea <hello@mosstea.example>", "New blends", "Moss Tea has two new blends. https://mosstea.example",
                                       {"Return-Path": "<bounce-77@mail.sendservice.example>"}),
    "shop with gmail replies": ("Rosa's Bakery <orders@rosasbakery.example>", "Your cake is ready",
                                "Your order no. 1182 is ready at Rosa's Bakery. Total $42.00. https://rosasbakery.example",
                                {"Reply-To": "rosasbakery@gmail.com"}),
    "friend's gift list": ("Tom Reid <tom.reid@outlook.com>", "gift for mum", "Shall we get mum the gift basket from Costco? https://www.costco.ca/basket"),
    "friend about a free gift": ("Ellie Park <ellie@willowlane.example>", "Costco's free gift this weekend",
                                 "Did you see the free gift with purchase at Costco? I thought you might like it. See you Sunday."),
    "friend passes on a tip": ("Ellie Park <ellie@willowlane.example>", "Fwd: Costco free gift this weekend",
                               "FYI, Kelly sent me this.\n\nForwarded message\nFrom: Kelly Holt <kelly@holthome.example>\nDate: Monday\n"
                               "Subject: Costco free gift this weekend\n\nDid you see the free gift at Costco?"),
    "exchange checks who owns a wallet": ("Pine Exchange <news@pineexchange.example>", "Account changes",
                                          "Pine Exchange is required to verify your wallet. Learn about the new rule from our partner: "
                                          "https://compliancepartner.example/guide"),
    "exchange with a webinar": ("Pine Exchange <news@pineexchange.example>", "Account changes",
                                "Pine Exchange is required to verify your wallet. Learn about the new rule from our partner: https://compliancepartner.example/guide\n\n"
                                "Registration for our optional webinar closes after 5 pm on Tuesday."),
    "exchange that won't close anything": ("Pine Exchange <news@pineexchange.example>", "Account changes",
                                           "Pine Exchange is required to verify your wallet. Your wallet will not be suspended while we review your documents. "
                                           "Learn about the new rule from our partner: https://compliancepartner.example/guide"),
    "exchange that ends a service": ("Pine Exchange <news@pineexchange.example>", "Account changes",
                                     "Pine Exchange holds your assets in a custodial wallet. Your wallet will be closed when our custody service ends in June. "
                                     "Read our administrator's timetable: https://compliancepartner.example/guide"),
    "exchange passes on an invite": ("Pine Exchange <news@pineexchange.example>", "Fwd: Conference registration",
                                     "Pine Exchange is required to verify your wallet. Please see our help page at https://pineexchange.example/help. Your wallet will be "
                                     "suspended only if our checks are incomplete in June. Forwarding the public conference invite below.\n\n"
                                     "From: Finn Hall <finn@fintechforum.example>\nDate: Monday\nSubject: Conference registration\n\n"
                                     "Pine Exchange will attend our annual conference. Register at https://fintechforum.example/conference."),
    # Casinos, hotels, games
    "casino resort": ("Pinewood Casino Resort <offers@pinewoodresort.example>", "Your room offer",
                      "Pinewood Casino Resort: two nights and $50 in slot play on us. https://pinewoodresort.example/offer"),
    "casino group": ("Silverline Rewards <news@silverline-email.example>", "Your tier benefits",
                     "Silverline Rewards members get a $25 bonus on blackjack this week at the casino. https://silverline.example/tier"),
    "licensed betting site": ("PlayNorth <promos@playnorth.example>", "50 free spins this weekend",
                              "PlayNorth Casino: deposit $20 and get 50 free spins. 19+. https://playnorth.example/spins"),
    "hotel points": ("Marriott Bonvoy <marriott@email-marriott.com>", "Your points summary",
                     "You have 24,310 points. Redeem them for a free night. https://www.marriott.com/loyalty",
                     {"Authentication-Results": "mx.home.example; spf=pass smtp.mailfrom=marriott.com; dkim=pass header.d=marriott.com; "
                                                "dmarc=pass header.from=email-marriott.com"}),
    "casino night at school": ("Lakeview School Council <council@lakeviewschool.example>", "Casino night fundraiser",
                               "Lakeview School is hosting a casino night with blackjack and roulette tables. Tickets: https://lakeviewschool.example/casino"),
    "friend's poker night": ("Marco Silva <marco.silva@gmail.com>", "poker friday", "Poker at mine Friday, $20 buy in. Blackjack too if people want. Bring chips."),
    # Banks, bills, money
    "bank wire": ("RBC Royal Bank <alerts@rbc.com>", "Wire transfer received",
                  "A wire transfer of $12,500.00 was deposited to your account ending 4431. Sign in to RBC Online Banking for details. https://www.rbc.com"),
    "bank fraud tips": ("Harbour Bank <security@harbourbank.example>", "How to spot a fake payment email",
                        "Scammers may say you won a prize or an inheritance of $5,000,000. Harbour Bank never asks for your password. https://harbourbank.example/safety"),
    "mortgage broker": ("Dana Wells <dana@wellsmortgages.example>", "Your renewal options",
                        "Hi Sam, your mortgage renews in March. I can get 4.1% interest rate on a three year term. Call me at (555) 010-3321. Dana, Wells Mortgages"),
    "loan company": ("Maple Lending <hello@maplelending.example>", "Your loan application",
                     "Maple Lending received your loan application. Loans from 8.9% interest. For more information visit https://maplelending.example"),
    "estate lawyer": ("Helen Okafor <helen@okaforlaw.example>", "Estate of R. Bell",
                      "Dear Mr. Bell, I act for the estate of your late father. You are a beneficiary and your share is $84,200.00. "
                      "Please call my office at (555) 010-2210 to arrange a meeting. Helen Okafor, Okafor Law"),
    "accountant invoice": ("Lee Accounting <billing@leeaccounting.example>", "Invoice 2207",
                           "Invoice no. 2207 from Lee Accounting for $350.00 is attached. Questions? Call (555) 010-9000."),
    "contractor bill": ("Joe Park <joeparkplumbing@gmail.com>", "Invoice for Tuesday",
                        "Hi, invoice number 118 for the kitchen tap, total $180. E-transfer is fine. Joe, (555) 010-7788"),
    "paypal receipt": ("service@paypal.com <service@paypal.com>", "Receipt for your payment to Moss Tea",
                       "You sent a payment of $24.00 USD to Moss Tea. Transaction ID: 8XK2231. https://www.paypal.com/activity"),
    "seller took paypal": ("Vinyl Attic <orders@vinylattic.example>", "Order #4471 confirmed",
                           "Thanks for your order at Vinyl Attic. Order number 4471, total $31.00, paid with PayPal. Call us at (555) 010-6644. https://vinylattic.example/o"),
    "norton itself": ("Norton <norton@secure.norton.com>", "Your subscription renews soon",
                      "Your Norton 360 renewal is on March 3 for $119.99. Order number NX22881. Manage it: https://my.norton.com"),
    "tax software": ("TurboTax <turbotax@intuit.com>", "Your tax documents are ready", "Your tax statement for 2025 is ready. https://turbotax.intuit.com"),
    "investment club": ("Bayview Investors <club@bayviewinvestors.example>", "Next meeting",
                        "Bayview Investors meets Thursday. The fund moved 2 million into bonds. For more information reply to this email."),
    "business deal from a client": ("Ana Torres <ana@torresdesign.example>", "Proposal",
                                    "Hi Sam, attached is our business proposal for the spring campaign, $14,000 in total. If you're interested, call me. Ana, Torres Design"),
    # Charities and appeals
    "charity appeal": ("River Hospice <giving@riverhospice.example>", "Help families this winter",
                       "Dear friend, last year River Hospice cared for 900 people with cancer. Your donation of $50 pays for a night of care. https://riverhospice.example/give"),
    "charity thank you": ("Paws Shelter <hello@pawsshelter.example>", "You raised $1.2 million",
                          "Dear friend, together donors gave $1.2 million to Paws Shelter. For more information see https://pawsshelter.example/report"),
    "fundraiser for a friend": ("Nadia Khan <nadia.khan@gmail.com>", "Leila's treatment",
                                "Hi all, Leila was diagnosed with cancer in May. We are raising $20,000 for her treatment, anything helps: https://www.gofundme.com/f/leila"),
    # Health
    "clinic newsletter": ("Lakeside Clinic <news@lakesideclinic.example>", "Managing nerve pain",
                          "Lakeside Clinic: our physiotherapist shares a simple routine for nerve pain. Talk to your doctor first. https://lakesideclinic.example/nerve"),
    "recipe blog": ("Weeknight Table <hi@weeknighttable.example>", "The secret ingredient",
                    "Weeknight Table: the secret ingredient in this 20 minute soup, only 300 calories and low fat. https://weeknighttable.example/soup"),
    "pharmacy refill": ("Shoppers Drug Mart <pharmacy@shoppersdrugmart.ca>", "Your prescription is ready", "Your prescription is ready for pickup. https://www.shoppersdrugmart.ca"),
    "gym": ("Iron Room Gym <hi@ironroom.example>", "Lose weight this January", "Iron Room: small group classes to lose weight and build strength, first week free. https://ironroom.example/join"),
    # People
    "friend's new photos": ("Elena Petrova <elena.petrova@gmail.com>", "pictures from Sunday",
                            "Hi! I'm sending my photos from the lake. Want to talk this weekend? https://photos.google.com/share/abc"),
    "dating site": ("Kindred <hello@kindred.example>", "You have a new match", "Someone on Kindred wants to meet you. See their photos: https://kindred.example/match"),
    "recruiter": ("Maya Lin <maya.lin@brightstaff.example>", "Data analyst role",
                  "Hi Sam, I found your profile and have an opportunity at a bank in Toronto, $80,000 a year. Are you interested? Maya, Brightstaff. https://brightstaff.example/jobs/12"),
    "recruiter from gmail": ("Omar Haddad <omar.haddad.hr@gmail.com>", "Quick question",
                             "Hi Sam, I work with a small design studio looking for a part time bookkeeper. If you are interested, reply and I can send more details."),
    "neighbour sells a car": ("Greg Hall <greghall@yahoo.ca>", "still want the car?", "The Civic is $6,500 firm. Call me at 555 010 4412 if you are interested."),
    "real reply": ("Ben Cole <ben@colewood.example>", "Re: table", "Sure, $900 works. I will transfer the money tomorrow.\n\nOn Mon, Dec 1, 2026 at 9:14 AM Sam wrote:\n> Is the table still for sale?",
                   {"In-Reply-To": "<a1@home.example>"}),
    "family about an inheritance": ("Ruth Bell <ruth.bell@gmail.com>", "Dad's house",
                                    "Hi love, the lawyer says the house sold for $612,000 and the money goes into the estate account. Call me when you are free. Mum"),
    # Forwards
    "forwarded store receipt": ("Tom Reid <tom.reid@gmail.com>", "Fwd: Your Amazon order", "Is this yours?\n\n---------- Forwarded message ---------\n"
                                "From: Amazon.ca <auto-confirm@amazon.ca>\nDate: Mon, Dec 7, 2026 at 8:02 AM\nSubject: Your Amazon order\nTo: <tom.reid@gmail.com>\n\n"
                                "Thanks for your order. Order total: $31.20. https://www.amazon.ca/orders"),
    "forwarded wallet news": ("Priya Nair <priya.nair@gmail.com>", "Fwd: Ledger update", "fyi\n\n---------- Forwarded message ---------\nFrom: Ledger <news@ledger.com>\n"
                              "Date: Mon, Dec 7, 2026\nSubject: Ledger update\nTo: Priya\n\nUpdate your Ledger device in Ledger Live. https://www.ledger.com/start"),
    "outlook forward in French": ("Luc Roy <luc.roy@hotmail.com>", "TR: Soirée casino", "De : Club Nautique <info@clubnautique.example>\nEnvoyé : lundi 7 décembre 2026 10:02\n"
                                  "À : Luc Roy\nObjet : Soirée casino\n\nLe Club Nautique organise une soirée casino, roulette et blackjack. https://clubnautique.example/soiree"),
    "work forward": ("Ana Torres <ana@torresdesign.example>", "FW: Budget", "See below.\n\nFrom: Ben Cole <ben@colewood.example>\nSent: Monday, December 7, 2026 9:00 AM\n"
                     "To: Ana Torres\nSubject: Budget\n\nHi Ana, the budget is $45,000, please confirm by Friday. Ben, Cole Wood"),
    # Groups and lists
    "group message": ("Jo Hart <jo@hart-home.example>", "[garden] seed swap", "Anyone have tomato seeds? List at http://swap.example/list",
                      {**LIST, "Reply-To": "garden@lists.example"}),
    "group reply about casinos": ("Jo Hart <jo.hart@gmail.com>", "Re: [garden] off topic", "That casino bonus advert was spam, ignore it. http://swap.example/a",
                                  {**LIST, "Reply-To": "garden@lists.example", "In-Reply-To": "<b2@lists.example>"}),
    "newsletter": ("Morning Ledger Post <news@morningpost.example>", "Five things today",
                   "Morning Post. Elon Musk's company reported profits, and energy prices fell. https://morningpost.example/five\nUnsubscribe: https://morningpost.example/u"),
    "newsletter about Musk": ("Volt Weekly <hello@voltweekly.example>", "Musk's new battery plant and your electricity bill",
                              "Volt Weekly looks at the new plant. https://voltweekly.example/plant and https://news.example/plant"),
    "author newsletter": ("Lena Frost <lena@lenafrost.example>", "A lonely woman and a sea captain", "My new novel is about a lonely woman looking for a man lost at sea. Order it: https://books.example/frost"),
    # Services and notices
    "password reset": ("Taskly <no-reply@taskly.example>", "Reset your password", "You asked to reset your Taskly password. The link works for one hour. https://taskly.example/reset?x=1"),
    "microsoft terms": ("Microsoft <microsoft@email.microsoft.com>", "Updates to our terms of use", "We're updating the Microsoft Services Agreement. Review your account terms: https://www.microsoft.com/servicesagreement"),
    "small app on a mail service": ("Plantly <no-reply@plantly-app.firebaseapp.com>", "Verify your email for Plantly",
                                    "Follow this link to verify your email address. https://plantly-app.firebaseapp.com/verify\nIf you didn't ask to verify this address, you can ignore this email. Your Plantly team"),
    "helpdesk ticket": ("Moss Tea Support <support@mosstea.zendesk.com>", "[Request received] Late parcel",
                        "Your request (4412) has been received and is being reviewed by Moss Tea support. https://mosstea.zendesk.com/requests/4412"),
    "web host": ("Pebble Hosting <support@pebblehosting.example>", "Your new hosting account",
                 "Pebble Hosting: your cPanel login, SMTP settings and webmail address are in the client area. https://pebblehosting.example/client"),
    "agency subcontractor": ("Kim Osei <kim@osei.example>", "new site", "The cPanel and SMTP are set up, webmail works, and the leads form sends mail now. RDP is next. https://staging.example"),
    "cloud storage": ("Boxly <hi@boxly.example>", "Your storage is full", "Your Boxly cloud storage is full. Upgrade your plan today. https://boxly.example/plans"),
    "school notice": ("Lakeview Public School <office@lakeviewschool.example>", "Early dismissal Friday", "Lakeview Public School closes at 1 pm Friday. Please confirm pickup: https://lakeviewschool.example/pickup"),
    "city notice": ("City of Millbrook <notices@millbrook.example>", "Water main work", "City of Millbrook: water will be off on Elm Street on Tuesday from 9 to 3. https://millbrook.example/water"),
    "event platform": ("Hill Choir via Ticketry <noreply@order.ticketry.example>", "Your tickets", "Your Ticketry order no. 77120 for Hill Choir is confirmed. Total $30.00. https://www.ticketry.example/o/77120",
                       {"Reply-To": "tickets@hillchoir.example"}),
    "window company": ("Clearview Windows <quotes@clearviewwindows.example>", "Your quote", "Clearview Windows: 20% off when you order four or more windows by March 31. https://clearviewwindows.example/quote",
                       {"Reply-To": "sales@clearviewwindows.example"}),
    "insurer": ("Liberty Mutual <libertymutual@email.libertymutual.com>", "Your renewal documents", "Your auto policy documents are ready at Liberty Mutual. https://www.libertymutual.com/account"),
    "photo studio": ("Bright Lens <hi@brightlens.example>", "Your photos are ready", "Bright Lens: your gallery is ready to view and expires in 30 days. https://brightlens.example/g/22"),
    # Real people whose address says nothing about them
    "plumber who takes PayPal": ("Joe Park <joeparkplumbing@gmail.com>", "Invoice 119", "Invoice number 119 for the sink, total $210. PayPal is fine: https://paypal.me/joepark. Joe, (555) 010-7788"),
    "code release": ("Ines Duarte <ines@duarte.example>", "libseal 2.1", "Announcing a new release of the libseal cryptography library. Download version 2.1: https://code.example/libseal"),
    "friend asks about investing": ("Priya Nair <priya.nair@gmail.com>", "bitcoin?", "Do you think we should invest in bitcoin? My brother did. https://news.example/btc"),
    "colleague's health link": ("Kim Osei <kim@northcorp.example>", "for your knee", "This stretching routine helped my joints a lot, it's a natural way to start: https://video.example/knee"),
    "writes from work, answers at home": ("Jane Doe <jdoe@northcorp.example>", "Book club", "Vote for the next book here: https://docs.google.com/forms/d/1",
                                          {"Reply-To": "jane.doe@gmail.com", "Authentication-Results": "mx.home.example; spf=pass smtp.mailfrom=northcorp.example; dmarc=none"}),
    "colleague on account setup": ("Kim Osei <kim@northcorp.example>", "Teams", "You need to verify your Microsoft account before Teams works: https://account.microsoft.com/security"),
    "friend on Musk": ("Omar Haddad <omar.haddad@gmail.com>", "Elon Musk power plant", "Did you see this? https://news.example/plant"),
    "storage unit": ("Greg Hall <greghall@yahoo.ca>", "storage", "The storage unit plan expired. I'll renew the plan today. https://units.example"),
    "uncle's joke": ("Ray Bell <ray@bellfarm.example>", "FW: ha", "Doctors hate this one trick! Not really. See you at the casino on Saturday, bring $20. https://video.example/joke"),
    "volunteer treasurer": ("Ruth Adeyemi <ruth@adeyemi.example>", "Transfer of the club funds", "Hi Sam, I will transfer the club funds, $4,150.00, to the new treasurer on Friday. Please contact me if you see a problem."),
    "exchange student": ("Mei Tanaka <t1183204@stu.north-university.example>", "survey for my thesis", "I'm doing a survey about sleep for my thesis, it takes 5 minutes: https://forms.gle/abc"),
    "work friend on a raffle": ("Kim Osei <kim@northcorp.example>", "raffle", "I won a Starbucks gift card in the office raffle! Lunch is on me. https://menu.example"),
    "daughter abroad": ("Aisha Bell <aisha@bellfarm.example>", "hi dad", "I'm single again, ha. Looking for a friend to visit Lisbon with. I'll send photos soon! https://photos.google.com/share/x"),
    "landlord": ("Victor Ngo <victor@ngoproperties.example>", "Deposit", "Hi Sam, your deposit of $1,900.00 was received. The lease is attached. Contact me with any questions."),
    "real estate lawyer": ("Helen Okafor <helen@okafor-partners.example>", "Closing on Elm Street", "Dear Sir, further to my client's instructions, the balance of $612,400.00 will be released to your lawyer on closing. Please contact me for more details."),

    # Small senders without DMARC, who never spell out their web address
    "parish newsletter": ("St Mary Parish Oakdale <office@smpo.example>", "This Sunday",
                          "Mass is at 9 and 11. The bake sale starts after. Unsubscribe any time. https://eepurl.example/a1", NO_DMARC),
    "club treasurer": ("Marta Lind <marta.lind@okf.example>", "Budget sheet", "Hi all, here is the sheet for Tuesday. "
                       "https://docs.google.com/spreadsheets/d/1abc", NO_DMARC),
    "surveyor sends photos": ("Ben Okoro <bokoro@tcs-survey.example>", "Site photos", "Photos from this morning: "
                              "https://we.tl/t-abc123. Call me if you need more.", NO_DMARC),
    "colleague's article": ("Lena Fuchs <l.fuchs@mvk.example>", "worth a read", "This is what I meant at lunch: "
                            "https://longreads.example/office-plants", NO_DMARC),
    "theatre newsletter": ("Riverside Theatre <news@rivtheatre.example>", "New season", "Our new season opens in May. Tickets from $20. "
                           "Unsubscribe: https://news.rivtheatre.example/u", NO_DMARC),
    "dentist reminder": ("Smile Dental <reminders@smiledental.example>", "Your cleaning is due", "Healthy teeth and gums need a check every "
                         "six months. Book online: https://book.dentalapp.example/s", NO_DMARC),
    "tradesman's quote": ("Dave Roofing <dave@droofs.example>", "Your quote", "Hi, the quote is here: https://quotes.jobber.example/q/19. "
                          "Good for 30 days.", NO_DMARC),
    "alumni news": ("Westbrook College Alumni <alumni@wbc.example>", "Reunion weekend", "Join us in June for the reunion. View in browser: "
                    "https://e2.mailer.example/v/9. Unsubscribe there too.", NO_DMARC),
    # Parcels
    "shop's dispatch note": ("Fernhill Books <orders@fernhillbooks.example>", "Your parcel is on its way", "Your parcel left our shop. "
                             "Track it: https://track.courier.example/19"),
    "courier missed you": ("ParcelLine <notify@parcelline.example>", "We missed you: delivery attempted", "We could not deliver your parcel. "
                           "ParcelLine will try again tomorrow. https://parcelline.example/t/19"),
    "seller about a delay": ("Kim Ortiz <kim.ortiz@gmail.com>", "your package is delayed", "Hi, sorry, the package is stuck at the post office. "
                             "I will message you when it moves."),
    "shop asks to collect": ("Hartmann Schuhe <service@hartmann-schuhe.example>", "Ihr Paket wartet auf Sie", "Ihr Paket wartet in der Filiale "
                             "Hartmann Schuhe auf Abholung. https://hartmann-schuhe.example/abholen"),
    "marketplace parcel": ("Loftmarkt <hello@mail.loftmarkt.example>", "Votre colis est en attente", "Votre colis Loftmarkt est en attente au point "
                           "relais. https://loftmarkt.example/colis"),
    # Passwords
    "work password": ("IT Service Desk <servicedesk@harlowgroup.example>", "Your password expires in 5 days",
                      "Your Harlow Group email password expires in 5 days. Change it on the staff portal: https://portal.harlowgroup.example"),
    "university password": ("IT Help <ithelp@nwu.example>", "Password expiry", "Your email password will expire on Friday. Change it at "
                            "https://password.nwu.example before then."),
    "colleague on passwords": ("Omar Haddad <omar@brightline.example>", "outlook", "My Outlook password expired again. Do you know who to call?"),
    # Health
    "hospital leaflet": ("Oakdale Hospital <info@oakdalehospital.example>", "Living with tinnitus", "Oakdale Hospital runs a free talk on "
                         "tinnitus and hearing loss. Researchers explain what helps. https://oakdalehospital.example/talks"),
    "health magazine": ("Better Days Magazine <editor@betterdaysmag.example>", "A simple recipe for sore joints?",
                        "Most people have heard the ginger trick for joint pain. Better Days asked two surgeons if it works. "
                        "https://betterdaysmag.example/ginger"),
    "mum's remedy": ("Gloria Reyes <gloria.reyes@gmail.com>", "your knees", "Try grandma's ginger tea before bed for your knees, it's natural. "
                     "Recipe: https://teatime.example/ginger"),
    "physio follow-up": ("Anna Wolf <anna@wolfphysio.example>", "Your back pain exercises", "Do the hidden core exercise daily, not worse than "
                         "a 4 out of 10 for pain. Video: https://video.example/19"),
    "optician": ("ClearView Opticians <hello@clearviewopticians.example>", "Your glasses are ready", "Your new glasses are ready to pick up. "
                 "https://clearviewopticians.example/collect"),
    "weight loss clinic": ("Dr. Hanna Berg Clinic <clinic@hannaberg.example>", "Your weight loss plan", "Your plan is ready. Lose weight slowly, "
                           "for good. https://hannaberg.example/plan"),
    # Money and work
    "client's proposal": ("Ines Carvalho <ines@carvalhodesign.example>", "Business proposal for the cafe",
                          "Hi Sam, attached is my proposal. Contact me for more details, happy to talk it through."),
    "head of finance": ("Peter Lang <peter.lang@langbros.example>", "Supplier payment", "My name is Peter Lang, head of finance at Lang Bros. "
                        "We will transfer your payment of $12,400 on Friday. Reply to me if the invoice changed."),
    "chamber of commerce": ("Oakdale Chamber of Commerce <events@oakdalechamber.example>", "Investment opportunity evening",
                            "Attention: directors. Meet local investors at the Oakdale Chamber. More information: https://oakdalechamber.example"),
    "court restitution office": ("Victim Services <victimservices@county.example>", "Your restitution hearing", "The county court set the "
                                 "restitution hearing for 12 May. Contact us at 555-0100 if you cannot come. https://county.example/court"),
    "pre-approved by own bank": ("Harbour Bank <offers@harbourbank.example>", "You're pre-approved for a car loan",
                                 "You are pre-approved for a Harbour Bank car loan. https://harbourbank.example/loans"),
    "lottery corporation": ("Lakeside Lottery <news@lakesidelottery.example>", "The jackpot is $12 million", "This Friday's Lakeside Lottery jackpot is "
                            "$12 million. Play responsibly. https://lakesidelottery.example"),
    "friend's lottery pool": ("Tom Birch <tom.birch@gmail.com>", "lottery pool", "Jackpot is 60 million, are you in for $5? "
                              "Numbers: https://numbers.example"),
    # Shops named by somebody else
    "neighbour on dyson": ("Ruth Klein <ruth.klein@gmail.com>", "vacuum", "Best Buy has the Dyson for 40% off, I got a gift card with mine. "
                           "https://deals.example/dyson"),
    "deal site": ("Bargain Badger <deals@bargainbadger.example>", "Dyson, DeWalt and Stanley deals", "Bargain Badger's picks: up to 80% off Dyson, "
                  "get a free gift with DeWalt. https://bargainbadger.example/today"),
    "employer survey": ("People Team <people@harlowgroup.example>", "Win a Starbucks gift card", "Fill in the Harlow Group staff survey for a "
                        "chance to win a $20 Starbucks gift card. https://survey.example/harlow"),
    "makita dealer": ("Oakdale Tools <sales@oakdaletools.example>", "Claim your free gift with Makita", "Buy a Makita drill at Oakdale Tools and claim "
                      "a free gift. https://oakdaletools.example/makita"),
    # Real apps, crypto, people
    "small app verifies": ("Recipe Box <noreply@recipe-box-3b87d.firebaseapp.com>", "Verify your email for Recipe Box",
                           "Hello, follow this link to verify your email address. https://recipe-box-3b87d.firebaseapp.com/__/auth/action?mode=verifyEmail "
                           "Thanks, Your Recipe Box team"),
    "wallet app release": ("Bluepeak Wallet <news@bluepeakwallet.example>", "Bluepeak Wallet 4 for Windows", "Download the new Bluepeak bitcoin wallet for "
                           "Windows. https://bluepeakwallet.example/download"),
    "crypto meetup": ("Toronto Bitcoin Meetup <hello@tobitcoin.example>", "Join us Thursday", "You're invited: wallets for beginners. "
                      "https://meet.example/19"),
    "developer on web3": ("Sofia Marin <sofia@marinlabs.example>", "contract migration", "The token contract migration is done, tests pass on "
                          "ethereum. PR is up. https://code.example/pr/19"),
    "pen pal": ("Yuki Mori <yuki.mori@gmail.com>", "hello from Osaka", "Hi Sam, I am looking for a friend to practise English with, the school gave me your "
                "address. Where are you from? https://school.example/penpals"),
    "old friend writes": ("Nadia Petrova <nadia.petrova@gmail.com>", "long time!", "My email changed, write me at nadia@newplace.example. I can send you my "
                          "pictures from the trip!"),
    "surname that looks random": ("K. Schwartzkopf <kschwartzkopf@mvk.example>", "Newsletter draft", "Draft of the newsletter: https://docs.google.com/document/d/1",
                                  NO_DMARC),
    "router alert": ("Home Router <admin@router.example>", "New device joined", "A new device joined your network. Open http://192.168.1.1 to see it."),
    "server monitoring": ("Uptime Watch <alerts@uptimewatch.example>", "Down: 203.0.113.9", "Uptime Watch: your server http://203.0.113.9 did not answer."),
    # Passed on by somebody
    "forward without an address": ("Ruth Klein <ruth.klein@gmail.com>", "Fw: Your Costco reward is waiting",
                                   "Look what I got!\n\nFrom: Costco Wholesale\nSent: Friday, May 8, 2026 9:10 AM\nTo: Ruth Klein\n"
                                   "Subject: Your Costco reward is waiting\n\nYour annual 2% reward is waiting. https://click.mailer.example/19"),
    "forwarded newsletter": ("Ruth Klein <ruth.klein@gmail.com>", "Fwd: Spring recipes",
                             "---------- Forwarded message ---------\nFrom: Green Fork <hello@greenfork.example>\nDate: Fri, May 8, 2026\n"
                             "Subject: Spring recipes\nTo: <ruth.klein@gmail.com>\n\nGreen Fork's best pea soup. Unsubscribe: https://eepurl.example/2"),
    "forwarded parcel notice": ("Ruth Klein <ruth.klein@gmail.com>", "Fwd: Delivery attempted",
                                "---------- Forwarded message ---------\nFrom: ParcelLine <notify@parcelline.example>\nDate: Fri, May 8, 2026\n"
                                "Subject: Delivery attempted\nTo: <ruth.klein@gmail.com>\n\nWe could not deliver your parcel. https://parcelline.example/t/19"),
}

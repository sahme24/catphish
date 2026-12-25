"""Honest texts from vets, camps, clinics, photographers, repair shops, friends, advisors and IT desks, which
sound like the oldest scams. None of them may get a warning from the checks for classic scam texts."""

import re

import pytest

from threadline.sms import scan_sms
from threadline.text_classics import classic_findings


def _lines(block):
    return [line.strip() for line in block.strip().splitlines() if line.strip()]


EVERYDAY = {
    "from a review": """
        Your factory car warranty expires next month. Book your final free inspection at Ottawa Honda by calling 1-800-555-0134.
        Friendly reminder that your vehicle warranty ends July 1. Reach the Honda service desk at 1-888-555-0134 if you want to renew.
        Your extended car warranty is ending soon. Please call Downtown Kia at 613-555-0134 to review your options.
        Maple Leaf Toyota: Your 3-year car warranty ends next month. Book a complimentary checkup at 613-555-0199.
        Hi Alex, reminder from West End Ford that your truck's service contract expires May 31. Call Sarah at 416-555-0188 to renew.
        Bonjour, la garantie de votre voiture expire le mois prochain. Appelez Garage Tremblay au 514-555-0144 pour votre inspection.
        Ford Canada: Your factory powertrain warranty ends in 30 days. Visit your local dealer or call 1-800-565-3673 for details.
        Mom, I'm in trouble, call me when you can.
        Hey Dad, can you send me $50 for gas and groceries? I'll pay you back Friday.
        Mom, I finally hired a lawyer for the divorce, it's a $1,500 retainer. Please don't tell Dad yet. Call me at my new number 613-555-0134.
        Hi Dad, I'm using my new phone. Don't tell Mom yet because it's a surprise, I'm talking to a lawyer about buying that $450,000 condo.
        Mom, I'm at the clinic and need $120 for the prescription, can you e-transfer me? Call me at 613-555-0177.
        Dad, I got a flat tire on Highway 417 and my phone is almost dead. Tow is $180, can you send it to me?
        Salut Maman, j'ai un nouveau numero parce que mon ancien cellulaire est casse. On se voit dimanche?
        Coucou Papa, peux-tu m'envoyer 50$ par virement Interac pour mes livres d'ecole? Merci!
        Mom, I was arrested at the climate protest downtown, I'm already out and totally fine. Legal aid gave me a $150 fine notice, call me at 613-555-0182.
        Pay up $100 or I'll post that photo of you asleep on the couch to Facebook :)
        Haha I recorded you snoring on the bus, send $100 or I post it on Instagram!
        Pay $300 or I post the pic of you passed out in the backyard to Facebook haha
        Pay up or I post the pic of you asleep on the sofa lol
        Hi Sam, your wedding video archive expires Friday. Pay $150 to keep it online or we will delete your wedding video. Your family can still get copies until then.
        Hey! Remember to pay $150 for the surprise video for your mom's 60th, and keep it secret! Otherwise we can't send it to everyone in the family on Saturday.
        Hi, we have your phone ready and saved your photos. Unless you pay the $250 repair invoice online by Friday, we have to send it back to storage. Tell your wife we close at 6.
        We recorded your school play! Pay $100 for the USB or the whole family can watch online once we share the link.
        Hey, pay me $25 or I'm sending the video of you singing karaoke to your sister haha
        Studio Lumiere: vos photos de mariage sont pretes! Payez le solde de 450$ pour les partager avec votre famille.
        Morning Market Newsletter: Nvidia stock was up 18% this month! Join our investor community for weekly stock market analysis and earnings recaps.
        Monthly Investing Digest: Bitcoin gained 22% over the past 30 days. Join 50,000 readers in our newsletter community, or message us with topic ideas.
        Carleton Investment Club: our tech stock watchlist was up 16% this month. Join our club meeting Thursday at 6pm in room 204!
        Motley Fool Canada: Shopify shares rose 19% this week after earnings. Read the full analyst breakdown in your inbox.
        RBC Direct Investing Weekly Brief: S&P 500 rose 2.4% this week. Review your portfolio anytime in online banking.
        Infolettre Bourse: l'action a gagne 20% ce mois-ci. Rejoignez notre communaute d'investisseurs pour l'analyse hebdomadaire.
        Hi Mark, your car loan of $24,000 is approved! We require a $250 admin fee to finalize the paperwork at the dealership. Call Sarah at Ottawa Motors 613-555-0134.
        Good news, your home loan is approved! Please pay the $450 administrative fee before closing. Call our law office at 613-555-0134 to schedule signing.
        Your secured line of credit of $5,000 is approved. You need to deposit $500 security deposit at our branch. Questions? Call 613-555-0134.
        TD Canada Trust: Your mortgage pre-approval of $420,000 is ready. Review your documents in EasyWeb or contact your specialist.
        Hi Sam, this is Me Tremblay, notary. Your closing is Friday; please bring a certified cheque for $1,150 to cover legal fees and registration.
        Smith & Partners Law: Your real estate closing fee of $980 is due at signing on Thursday. Call our office at 613-555-0155 with any questions.
        Desjardins: Votre pret auto de 18 000$ est approuve. Passez en succursale pour signer les documents.
        Bonjour, ici Me Gagnon notaire. Les frais de notaire de 1 200$ sont payables lors de la signature mardi. Appelez-moi au 514-555-0166.
        Newton: Your withdrawal of 0.5 ETH is pending. To withdraw quickly during peak hours, you can pay a $12 gas fee in settings.
        Coinbase: Your 0.05 BTC withdrawal is pending. Estimated network fee to complete your withdrawal: $3.50. You do not need to pay any extra fee.
        Hey, my ETH withdrawal is finally approved! Just a heads up, we still have to pay $600 in capital gains taxes next April.
        Shakepay: Your withdrawal of 0.15 BTC has been confirmed on the blockchain. View transaction details in the app.
        Kraken Receipt: You bought 0.25 ETH for $810.00 CAD (fee $2.10). Thank you for trading with Kraken.
        Wealthsimple Crypto: Your transfer of 500 USDC is complete. No action is required.
        Hi Sam, I spoke with Officer Patel from the CRA about your tax file. Call me at 613-555-0134 so I can update you.
        Update: Officer Chen from IRCC requested one more document for your file. Call me at 416-555-0134 when you have a minute.
        Hey Mom, that RBC text you got was a scam. Talk to the real fraud team at our local credit union branch, 613-555-0134.
        IT Alert: the Microsoft email going around is phishing. Call our official help desk at 1-888-555-0134 if you clicked it.
        CRA: You have a new message in My Account. Sign in at canada.ca to view it. Do not reply to this message.
        RBC Fraud Alert: Did you spend $142.50 at Best Buy? Reply YES if it was you, or NO if you do not recognize it.
        TD Fraud Team: We placed a temporary hold on your Visa ending in 4412. Call the number on the back of your card to verify.
        Revenu Quebec: Un nouveau document est disponible dans Mon dossier pour les citoyens sur revenuquebec.ca.
        Banque Nationale Fraude: Avez-vous effectue un achat de 89,00$ chez Amazon? Repondez OUI ou NON.
        Rogers: A SIM card change was requested on your account. If you did not request this, call 1-888-764-3771 immediately.
        Bell Mobility: We received a request to transfer your phone number to another carrier. Reply YES within 90 minutes to approve or NO to decline.
        TELUS: A port-out request was submitted for your mobile number. Reply YES to authorize this transfer or call 1-866-558-2273.
        Fido: Someone requested to transfer your number to another provider. Reply YES within 90 mins to approve or ignore to cancel.
        T-Mobile: A SIM swap was completed on your line. If you didn't make this change, contact T-Mobile Support at 1-800-937-8997.
        Verizon Msg: A Number Transfer PIN was generated for your account. Didn't request this? Call 1-800-922-0204 right away.
        Telus Security: We think someone hijacked your phone number. Reply YES to lock your line or call 1-866-558-2273.
        Your number was duplicated in our clinic directory. Reply OK if you want us to remove the second listing.
        Your number was copied by mistake in the soccer roster. Reply OK if you want me to fix it.
        Your phone number has been duplicated on our newsletter list. Reply 1 to keep receiving updates.
        Videotron: Une demande de transfert de votre numero a ete recue. Repondez OUI dans les 90 minutes pour confirmer.
        CAA Insurance: Your auto insurance policy was cancelled due to a missed payment. Pay $185 today to reinstate it: https://my-caa-billing.example/pay
        HUB Insurance: Your car insurance lapsed today. Pay $210 now to restore coverage: https://hub-pay.example/renew
        Intact Insurance: Your home insurance policy renews on August 1 at $118/month. Review your documents at intact.ca.
        Belairdirect: Reminder that your car insurance payment of $145 is scheduled for May 15. No action needed.
        Desjardins Assurances: Votre police d'assurance auto se renouvelle le 1er juillet. Consultez vos documents dans l'appli.
        State Farm: Your auto insurance renewal notice is ready. Log in at statefarm.com to review your coverage.
        GEICO: Your auto policy payment of $132.40 is due in 5 days. Pay in the GEICO Mobile app to avoid a lapse.
        Work IT: Your laptop antivirus subscription expired yesterday and our scan detected 2 threats. Please renew your license on the staff portal: https://it-portal.company.example/renew
        Malwarebytes: Real-time protection is off on your Android phone. Last scan found 1 threat. Turn it on in your dashboard: https://my-mb-app.example/protect
        Our office scan found 0 threats on your PC, even though your Defender subscription expired. Renew here: https://larkfieldit.example
        Google Play Protect: App scan complete. No harmful apps found on your Android device.
        Norton 360: Your annual device security plan auto-renews in 14 days for $79.99. Manage settings at my.norton.com.
        Apple Security: Your Apple ID was used to sign in on a MacBook Air near Ottawa. If this was you, you can ignore this alert.
        You won $500 in our store anniversary giveaway! No purchase needed, just note there is a $10 handling fee if you want us to ship the gift basket.
        You won two concert tickets in our radio giveaway! Claim them at Ticketmaster (standard $12 processing fee applies at checkout).
        Congrats! You won a $250 voucher in our local coffee shop draw. Note that if you pay $15 handling fee we can courier it to your door.
        You won $1,000 in the school raffle! Bring $20 for the dinner tickets if you're coming to the banquet, and the $10 processing fee was waived.
        Ottawa Food Bank 50/50 Raffle: Congratulations! Ticket #8821 won $320. Pick up your cheque at our office on Bank St with photo ID.
        Bridgehead Coffee: You won a free bag of beans in our monthly customer draw! Show this text at the Glebe store by Sunday.
        Felicitations! Vous avez gagne un panier cadeau dans le tirage de l'ecole Sainte-Anne. Passez le chercher au secretariat.
        Larkfield Vet: we have your dog here after surgery, she is doing great. The bill is $450. Pay $450 when you come if you want her back before 6pm.
        Hi, we have your dog at the boarding kennel. Please transfer $220 for the week, let us know when you want him back.
        We took your son to the ER, he's fine, just a sprain. The ambulance bill is $250, no need to call the police since it was a bike fall. Can you send $250 to cover it?
        We have your daughter here at camp, she left her inhaler. Send $120 by e-transfer for the pharmacy if you want it back with her tonight.
        Hi, we're your family dentist! Your son's braces are $400. Pay $400 today if you want them back from the lab tomorrow.
        Hey, I'm outside your condo, I need your buzzer PIN to get in, please text me it!
        Hi, we need your gym card number to reactivate your pass, please reply with it.
        We need your credit card on file for the hotel reservation. Here is the form, please send it back once signed.
        Our clients' portfolios grew 18% over the past 12 months. Call us at 613-555-0142 to review your investments with our team.
        Congrats, you won the church raffle! The quilt is yours. Pay the $10 handling fee and we mail it.
    """,
    "vets, kennels and groomers": """
        Oakville Animal Hospital: we have your dog in recovery. The surgery was $1,850. Call us when you want to take her home.
        Hi, we have your cat until Sunday. Please pay the $310 boarding bill online if you want him back a day early.
        We've got your puppy for the weekend! $180 is due at pick-up. She misses you already.
        Emergency vet: we have your dog, he was hit by a car. Without surgery he will die. The deposit is $1,500, can you send it by e-transfer?
        We have your cat here. She is alive and well after the anesthetic. The balance is $620.
        Paws Grooming: we have your dog, all clean! Pay $95 at the desk and she can go home.
        Your cat won't eat, so we keep her one more night. That's $120. We won't let her go home hungry!
        We took your dog in for x-rays. It is $240. Nothing is broken, don't worry.
        Happy Tails: we're holding your dog past closing. The late fee is $25 or we keep her until morning, $60.
        Hi from the kennel. We have your two dogs, $400 for the week. If you don't pick them up by Friday we charge another night.
        We have your dog's x-ray. If you want him to live without pain, the surgery is $3,200. Call Dr. Lee at 613-555-0134.
        Animal control: we have your dog. Pay the $150 fine within 5 days or she goes up for adoption. City of Larkfield, 613-555-0134
        We have your cat, she got into the garage. No need to pay me the $100 reward. Tell nobody I cried haha
        The groomer has your dog. $85. If you want her back with a bow, it's $5 more!
        We'd never hurt him, the muzzle is only for the nail trim. We have your dog ready at 4, $70.
        Vet: the pills could kill her if she eats them all. We have your dog on fluids, the bill so far is $900.
        Pet sitter here. I have your dog and he is fine. Can you send the $200 for this week by e-transfer tonight?
    """,
    "camps and schools": """
        Camp Larkfield: we have your son in cabin 4. The $480 balance is due before Friday or we give his spot away.
        We have your daughter at the front office, she has a fever. Please come and get her. The $15 pizza money can wait.
        We took your son to the clinic for a bee sting. It cost $110, please send it to the camp office by e-transfer.
        We have your kids until 6. After that it is $1 a minute, so please don't be late!
        Oakville School: your daughter broke a window. The repair is $250. We did not call the police, don't worry.
        Your son was taken off the bus list. Pay the $300 bus fee by Monday if you want him back on it.
        School trip: we have your daughter on the list. $450 by May 1, or she loses her place. No refunds after that.
        We have your son's medal here. If he wants it back, he can come to the gym. Hoodies are $40.
        Daycare: please don't tell the kids about the surprise! We need $20 per family. If you can't, tell me.
        We're keeping your daughter for one more practice. The tournament is $150, pay online tonight.
        Your child's class picture is online. Pay $35 or you can share the free version with your family.
        We got your son into the 9 AM group! Lessons are $220, please transfer it by Thursday.
        Principal Hill here. Your son was in a fight. Nobody is hurt. Call me at 613-555-0134 before you talk to the police.
        Camp nurse: I have your daughter with me, she hurt her ankle. The taxi was $30. She'll be alive and kicking tomorrow!
        Our school play video is up. $20 per family, otherwise your friends can lend you their DVD.
        We have your kids safe at the school because of the storm. Do not call the police line, it is only for emergencies. Dinner is $10.
    """,
    "dentists and clinics": """
        Hi, it's your family dentist. The crown is $1,100. Pay half today and we order it.
        We're your son's orthodontist. A lost retainer is $250, let us know if you want it back by Friday.
        Larkfield Clinic: we have your mother here for her check-up. She's fine. The note costs $30.
        We have your wife in room 6, the doctor is with her now. Parking for the day is $18, take the back lot.
        Dr. Chen's office: we need your insurance card number and date of birth before Tuesday. Please reply with them.
        We need your health card and your card number for the $40 missed visit fee. Reply with it or call 613-555-0134.
        Your x-rays are private. Pay the $45 copy fee and we send the pictures to your new dentist.
        Pay the $120 by Friday or we send your file to your family doctor without the pictures.
        Hospital billing: we took your father by ambulance on May 2. The bill is $240. Questions? 613-555-0134
        Your husband is with us in the recovery room. He is awake. If you want him home tonight, someone has to drive him. The crutches are $35.
        We have your daughter booked for 3 PM. Late cancellations cost $100, or you can tell us today.
        The dentist has your son's mouth guard, $180. If you want him back on the ice this week, come by today.
        Eye clinic: the drops will hurt him a little. We have your son at 10. The visit is $125.
        We recorded your steps with the walking test. The full report is $150, otherwise your doctor gets the short one.
        Your blood test shows nothing bad. Nothing happens to your kids if they had the same soup. The visit was $90.
        Larkfield Physio: you owe $320. Pay online or tell your insurance to send it to us.
    """,
    "photographers and video archives": """
        Your wedding photos stay online until June 30. Pay $90 to keep them or we will delete the photos. Lena Photo
        Pay the $450 balance or I can't post your wedding pictures for the family.
        Your recital video is ready, $30. Everyone in the family gets a link once you pay.
        If you don't pay the $600 balance by Friday we can't share the gallery with your guests.
        Private gallery: your private photos are up for 30 days. $250 for the full set, or share the free ones with your friends.
        We filmed your son's goal! $25 for the clip, or the whole team gets it for $100.
        We have full access to your old tapes now. $300 for all 12 videos, or send us only the ones your family wants.
        Your baby pictures are done! Pay the $380 and I send them to you and your husband tonight.
        We got into your old phone and saved the pictures! $150. Should we send them to your sister or to you?
        You can pay $400 now or I upload the photos after the wedding, whatever is easier. The album goes to your mom.
        Pay $300 for all rights, or we post the pictures on our own Facebook page with our name on it. Your choice!
        Photo booth: everyone sees the pictures online for a week. After that we delete them, or you pay $100 for a year.
        Boudoir session: your private pictures are only for you. The balance is $350. We never post them anywhere.
        The drone video of your house is $500 or we show your agent the short one for free.
        I still have the video you sent me for the slideshow. $200 for the edit, and everybody will cry at the party!
        Your dad's old films are digital now. $420. If you don't want your brother to get a copy, tell me.
    """,
    "repair shops": """
        We have your phone at the shop. The screen is $220. If you don't get it by June 1 we recycle it.
        We got into your laptop, your pictures are safe. $140, or we send it back as it is.
        Your computer is fixed, we removed 3 viruses. $120. Your antivirus is off, turn it on when you get home.
        Repair done. $300. If you don't pay within 30 days we sell the camera and delete all your photos.
        We have access to your iCloud now, so your photos are saved. The bill is $160, card or cash.
        We have your truck on the lift. Pay $900 for the brakes or it isn't safe for your family.
        Fix the brakes for $450 or something bad could happen to your kids in the car. Larkfield Garage
        New smoke alarms are $200 for the house, so nothing happens to your family. Larkfield Electric
        Bike shop: we have your daughter's bike. $75. If she wants it back for Saturday, pay by Thursday.
        Your phone is ready! $180. Tell your husband we found his too, he gets it for free.
        We copied everything from your old laptop. $100 or bring your own drive. Your wife has the receipt.
        Your SIM card was copied to the new phone, reply OK when you have picked it up. Larkfield Wireless
        Larkfield Auto: your truck warranty ends soon. Call 1-800-555-0134 or come by for the last free check.
        Your car's factory warranty ends on March 3. Call 1-888-555-0134 to book the last inspection.
        Your extended vehicle warranty was renewed. Nothing to do. Questions? 1-877-555-0134
        The Subaru service team here. Your car warranty expires in 30 days, call 1-866-555-0134 for a free check.
        We checked your PC, 0 viruses found. Your protection expired in May, renew here: https://larkfieldpc.example/renew
    """,
    "friends joking": """
        Give me $500 or I post the video of you dancing at the wedding :)
        $1,000 or your mom sees the picture of your first tattoo haha
        lol I have the video. $300 or everyone gets it
        We have your brother, he's losing at poker. Send $200 or you never see him again haha
        Pay $1,000,000 or I tell your wife you cried at the dog movie
        Send $100 or I show your boyfriend your high school pictures 😂
        I kidnapped your cat for the weekend, she loves me more. Ransom is $500 or a pizza lol
        we have your kids and they want ice cream. send $100 or we let them have three scoops :)
        Buy me a $150 dinner or I leak your baby photos to the group chat hahaha
        Pay up. $400 or the karaoke clip goes to your boss 😜
        If you don't send me $250 for the hotel I'm posting your sunburn pictures on Instagram, just kidding
        I have your husband at the golf course. $300 and nobody gets hurt haha
        You lost the bet! $500 or I post the picture of you in the chicken costume.
        we recorded you singing in the car, $200 or it goes online xD
        I've got your girlfriend, we are at the mall. She says $300 or she comes home with a puppy lol
        Pay me the $350 for the trip or I tell your sister who broke her vase ;)
    """,
    "store contests and raffles": """
        You won the $200 gift card in our spring raffle! Shipping is $8, or pick it up at the store.
        You won a $1,000 shopping spree at Larkfield Mall! No fee. Bring $5 for parking.
        You won our bike in the store contest! We deliver it for a $20 handling fee, or come and get it.
        Congrats, you won $250 in the hockey 50/50! A $3 processing fee was taken off by the ticket app.
        You won the giveaway! Two tickets are waiting. The $6 processing fee goes on the arena's card reader.
        You won a TV in our raffle. Pay the $25 handling fee and we ship it to your door. Larkfield Legion
        You won $500 in groceries! Send $10 for the delivery fee or pick it up. Larkfield Foods
        Winner of our Facebook giveaway: you! The mug is free, the $7 handling fee is for the post.
        Radio Larkfield: you won two concert tickets! Taxes are paid. Bring ID and $15 if you want a shirt.
        You won the school raffle, a $300 bike! Pay the $10 we still need for the ticket, and it's yours.
        Your cake won $100 at the fair! Next year's entry has a $5 processing fee.
        You won $1,000 for your class! Transfer fee is on us. Send $20 for the pizza party if your child is coming.
        You won the draw for a hotel night. The $30 cleaning fee is paid at check-in. Larkfield Inn
        You're the winner of the $50 voucher. We take off the $2 processing fee when you use it online.
        Congrats! You won the quilt. Please send $12 for handling and we post it Monday. St. Mark's Church
    """,
    "advisors and newsletters": """
        Our balanced fund grew 16% last year. Message me if you'd like to go over your portfolio. Lena, Larkfield Wealth
        Market recap: tech stocks gained 21% this month. Join us Thursday for our free webinar.
        Hi Dana, your investments are up 19% since last month's low. Call me and we look at it together.
        Investor letter: gold gained 17% in three weeks. Our community of readers has questions, message us yours.
        The student investment club made 24% this month with play money! Join us in room 12.
        Our clients earned 15% over the last 12 months. To book a review, call 613-555-0134 or message us.
        Crypto daily: Ethereum is up 28% this week. Join our group of 20,000 readers.
        Our members' stock picks are up 22% this quarter. Read why in this month's letter.
        Hey, my Tesla shares are up 30% this month! Text me, dinner is on me. The group will be jealous
        Webinar for clients: why trading volumes grew 40% this month. Text us JOIN for the link. Larkfield Wealth
        Investing club at the library: the winner of our trading game made 45% this month. Message me to join next round.
        I'm so bad at investing. Bitcoin is up 25% this week and I sold. Text me your best joke
        Larkfield Credit Union: members earned 4.5% on their deposits this month. Ask us how, 613-555-0134
        Your fund returned 18% in the past year. Past returns don't promise anything. Call us with questions.
        Finance podcast: stocks jumped 20% last month, is it a bubble? Join the community on our website.
        Real estate group: prices went up 15% in a few months here. Message me if you want your house looked at.
    """,
    "IT departments and security apps": """
        IT Services: our weekly scan found 2 threats on your laptop. Your protection is off, please restart: https://help.larkfieldcollege.example
        Larkfield University IT: your Defender subscription ended. The scan detected 5 threats, all blocked. Reinstall: https://it.larkfielduni.example
        AVG: 1 threat found and moved to quarantine on your PC. Web protection is off. Turn it on here: https://avg-panel.example
        IT Alert: the text from "RBC" this morning is phishing. Talk to a real person on our support line, 613-555-0134.
        Help desk: the bank email is fake, please delete it. The real support number is 1-888-555-0134, ext. 2.
        Security team: an email with the CEO's name is a scam. Call the official help desk at 1-877-555-0134.
        IT: we need your card number, the one on the back of your staff badge. Reply with it please.
        IT: we need your employee PIN to reset the door lock, text it to us or come by.
        Office admin: your phone line was taken over by the new system. Reply YES if it works.
        Your number was duplicated in the phone list. Answer YES and I take one out. Dana, front desk
        IT: your computer has 6 threats in the log, they are old. The shield is off because we are testing: https://status.larkfieldit.example
        Your device passed the check: 0 infections found. Protection expires in May. Renew at work: https://larkfieldit.example
        Sophos Home: real-time protection is off on your Mac. 2 threats need your attention: https://sophos-home.example
        Payroll: we need your SIN and bank details for your first pay. Please bring them, or send them by the staff portal.
    """,
    "money, offices and lawyers": """
        Your car loan is approved! The $299 admin fee can be paid by e-transfer before you pick up the car. Larkfield Kia
        Mortgage approved! Please send the $350 processing fee to our office before closing. Hill Law, 613-555-0134
        Your line of credit is ready. The $75 activation fee is on your first statement. Larkfield Credit Union
        Your small business loan was approved. The $500 guarantee fee is due at signing, 12 Main St. Call 613-555-0134.
        Hi Dana, IRCC Officer Singh asked for your new address. Call me at 613-555-0134, it's about your file. Roy Immigration
        I got a call from Agent Miller at the CRA about our file. Can you call me at 613-555-0134?
        CRA Officer Lee approved your payment plan. Your accountant, 613-555-0134
        We met with Officer Hill from the CRA, your case is closed! Call me, 613-555-0134
        Dad, my lawyer says the condo closes Friday and we need $4,000 more. Don't tell Mia, it's a surprise. New phone, 613-555-0134
        Mom, don't tell Dad yet. I need $800 for the lawyer because my landlord kept the deposit. Call me at 613-555-0134
        Mom, I got detained at the airport for an hour because of the cheese lol. All good now. The fine was $400. Call me 613-555-0134
        Grandpa, I was in jail for a night in 1999 like in your story? No way. Books are $300, call me at 613-555-0134
        Dad, the lawyer wants $500 for the will. Please don't tell Mom before we talk. My other phone is on: 613-555-0134
        Your crypto withdrawal is ready. The network charges a $4 fee, you can change it in the app. Shakepay
        You need to pay capital gains tax when you withdraw your bitcoin, about $900 this year. Hill Accounting
        To withdraw from the crypto course, there is a $50 fee before June 1.
        Your ETH withdrawal is on hold for 24 hours because you changed your password. There is no fee to release it and you never have to deposit $200 or more.
        Credit union: a scammer said he was us by text. Your real advisor is Lena at the Main St branch, 613-555-0134.
        Dad, that call from the bank was a scam. I found the real number for the bank, it's 1-888-555-0134
        We need your credit card number to hold the room for June 3. Please reply with it or call 613-555-0134. Larkfield Inn
        CAA: your car insurance lapsed on May 1. Pay $140 today and you're covered: https://pay.caa-larkfield.example
        SGI: your truck insurance expired. Pay $320 now to restore it: https://sgi-renew.example
        Larkfield Mutual: your home insurance was cancelled because we didn't get your payment. Pay $210 today to restore it: https://billpay.example/lm
        Your car insurance was cancelled today. Pay the $118 now and I put it back. Tom at Hill Brokers https://hillbrokers.example/pay
        Hi Mom, new number, my phone died. I'm paying $300 for a used one. Talk tonight?
        Hi Dad, new number, dropped my phone. The school fee of $450 is paid already, thank you!
    """,
    "in French": """
        Clinique vétérinaire: nous avons votre chien ici. La facture est de 450$. Payez à la réception.
        Le camp a votre fils cette semaine. Envoyez 200$ par virement Interac pour l'équitation svp.
        Votre vidéo de mariage est prête. Payez le solde de 500$ et je l'envoie à votre famille.
        Paie-moi 100$ ou je montre la vidéo à ta femme haha
        Votre carte SIM est prête. Répondez OUI pour la livraison.
        Votre prêt auto est approuvé. Les frais de 300$ sont payables chez le concessionnaire.
        L'agent Tremblay de l'ARC a accepté votre dossier. Appelez-moi au 514-555-0134. Votre comptable
        Votre retrait de 0,5 BTC est en attente. Les frais de réseau de 4$ sont déjà payés.
        Nous avons besoin de votre numéro de carte d'assurance maladie avant le rendez-vous. Répondez ici.
        Votre assurance auto est annulée comme demandé. Vous recevez 80$.
        J'ai ta fille avec moi, on mange une crème glacée. Tu me dois 10$ haha
        Le texto de la banque était une fraude, maman. Va voir ton conseiller à la succursale.
        Nous avons votre fille à l'école, elle a de la fièvre. Pas besoin d'appeler la police pour son vélo, on l'a trouvé. 20$ pour la serrure.
        La vidéo du spectacle est en ligne! 25$ pour toute la famille, ou regardez l'extrait gratuit.
        Votre numéro a été copié dans la liste de l'équipe. Répondez OUI pour rester.
        Votre carte a été clonée? Ça m'est arrivé aussi. Appelle-moi ce soir.
    """,
    "all kinds": """
        Larkfield Cat Rescue: we have your cat Milo, someone brought him in. The $75 fee covers his shots. Come by before 5.
        We have your dog and she's still sleepy from the operation. $1,240 in total. No food until tonight.
        Hi, dog walker here. I have your puppy at my place because of the storm. $40 extra, hope that's ok?
        We've got your rabbit and your dog until Monday. If you want her back sooner, call us. $280 so far.
        The vet says he will die in pain if we wait. We have your dog on a drip, $2,000 now, the rest later.
        Kennel club: don't tell the police it was us who let the dogs out haha. Your dog is fine. $50 for the gate.
        We are holding your dog's spot until Friday. Pay the $100 deposit or it goes to the next family.
        Your dog is with us and he's a sweetheart. If you never see him again it's because I moved him into my house lol. $90 for today.
        Ferry Camp: we have your twins on the boat list. $600 by June 1. Without it they stay on the shore, sorry!
        We have your son at the rink. He forgot his skates, a rental is $12. Tell nobody, he's embarrassed.
        I took your daughter to the police museum, she loved it! $18 for the ticket.
        School office: your son was taken to the hospital by his teacher. Nothing bad. The ambulance is $385, the form is at the office.
        We have your kids until Sunday at the lake. No police, no homework, only fun! $500 for the week as agreed.
        Karate: if you want your son to come back next term, the fee is $420. He is good!
        Camp store: your daughter owes $200. Please pay it or we call you every day haha
        We can't let your son go on the trip without the form. It is $1,200, half now.
        Your braces will hurt a little the first week. The plan is $5,400, or $150 a month. Dr. Singh
        Our hygienist has your husband in the chair and he's alive, I promise! $130 today.
        Clinic: nothing bad will happen to your kids if they miss one dose. The travel shots are $600 for all of you.
        Without the crown your tooth dies. $1,300, or $900 if you do it this month.
        Your scan pictures are private. We only send them to your doctor if you sign. The CD costs $300.
        Hi, it's Mia the photographer. If you don't pay the last $800 I can't send the pictures to your parents. Sorry!
        Pay $500 today or I give your date to another couple. The photos from the first shoot are online already.
        We'd love to post your engagement pictures on Instagram! If not, tell us. The $350 is due Friday.
        Your old family films: $900 for 30 reels. After that everyone can watch them on TV.
        Tape to Digital: unless you pay $320 by June 1 we send the tapes back to you without copies.
        I'm missing $400 for the video. If you pay today your family gets it before Christmas.
        The pictures from the company party are up. $0! Everyone sees everything, so check them first.
        Sports photos: $300 for the team package, or everybody gets one picture for $20.
        We got your laptop back to life! $350. All your photos and messages are still there. Tell everyone about us!
        Your phone was wet, we saved the videos. $300 or you buy a new one. Your son can pick it up.
        If you don't collect the TV we put it online and sell it. The repair was $310. Your brother signed for it.
        We need your PIN to test the phone after the repair. Text it or write it on the bag.
        Your car isn't safe for your kids like this. New brakes are $700. Nothing will happen today, but don't wait.
        Your vehicle warranty expired last week, sorry, so the repair is $640. Call 1-855-555-0134 if you want us to start.
        Winter tires $900, or something bad will happen to your car on the hill lol
        Dude I still have the video of you falling off the stage. $300 or the internet gets it 😂
        $500 by Friday or I tell everyone who you had a crush on in grade 9 :D
        give me 1000 dollars or your wife finds out who ate the last cookie
        You owe me 400 bucks from Vegas. Pay or I tell your brother what you said about his car
        Send me $600 for the flights today please, or I book mine and you get your own. Everybody else paid.
        I'm taking your wife hostage until you two agree to come to dinner. Bring $20 and wine
        Rent is $900 each. If you don't pay by Monday I have to tell the landlord and he tells your parents.
        Mom I'm in jail (the escape room lol) send $25 for another try
        You won the bake-off! $150 for you. The stand fee was $25, we take it from the prize.
        Your number was drawn! You won $400. The cheque needs two days, there is no processing fee.
        Larkfield Books: you won our reading contest, a $75 card! Shipping $9 or come by.
        Grand prize! You won $2,500 toward a new roof. The permit and admin fee of $180 is included. Larkfield Roofing
        You won a car wash for a year. Pay only the tax of $15 at the counter.
        You won the Rotary draw, a $4,000 trip! Please pay the $90 airport tax to the travel agent, Lena at Larkfield Travel.
        Lucky you, you won $80 at the staff party raffle! Bring $10 for the collection for Sam.
        Trading update from Hill Capital: our members' accounts gained 4% this month. Message us with questions.
        We made 30% more this month than last month! Thanks to all our traders at the farmers market. Text me for a table
        Our stock pick of the week: up 26% in a month. Read it on the site, or write to us if you want to cancel.
        Students in my investing course made 25% last month on the demo account. Text me if you missed the class
        My dad made 60% on Nvidia in a month and thinks he's a trader now. Message me when he calls you too
        IT: your laptop has 7 infections, so we took it off the network. Its protection had expired. Info: https://desk.larkfieldco.example
        Norton 360: subscription expired. Your last scan found 3 threats. Renew in the app or here: https://nort-on.example
        City IT: 14 threats found on the kiosk PC, protection was off. Who can reinstall it? Notes: https://wiki.larkfieldcity.example
        The TD email is a fake, folks. Our actual security team never asks for a password. Questions: 613-555-0134. Raj, IT
        Bank of Larkfield: the message about your card was a scam. Your real advisor will call you. Our office: 613-555-0134
        Your loan is approved, Sam! Before we release the money we need the $300 appraisal. Pay it at the branch.
        Hi Sam, financing for the boat is approved. We need a $500 deposit by e-transfer to hold it. Tom, Larkfield Marina
        Kiwi loan of $300 is approved, haha, but first you pay back the $50. By e-transfer please, bro
        Agent Hill here, Service Canada called me about your visa file. Phone me at 613-555-0134. Hill Immigration
        Inspector Roy, City of Larkfield tax office: I come on Tuesday to measure the house. 613-555-0134
        Hi Mom, using a different phone, mine died. Could you bring the $200 from my drawer? I'm at Leo's
        Dad, my number is new since my phone fell in the river. Can you pay the $90 for hockey on the school site? Mia
        Dad I need $400 for the lawyer who does our lease. Don't tell Sam I'm moving yet! My phone is broken, use this one
        We need your card number for the parking permit, reply with it or fill in the form.
        Hi it's the hotel, we need your credit card and expiry date for the deposit. Please send them by the secure form.
        Your SIM was duplicated? Weird. Reply when you've been to the shop, ok?
        Your car insurance is cancelled as of today, we found you a better one! Pay $88 now: https://hillquotes.example/88 Raj at Hill
        Allstate: your auto insurance lapsed yesterday. Pay $133 today to restore it: https://allstate-pay.example
        Your payout from the crypto fund is ready. We kept back the tax of $300. Nothing to pay.
        The exchange says a withdrawal of my ETH needs a $90 fee. Is that right?
        Binance: your withdrawal of 300 USDT is pending. The fee is $1. Track it in the app.
        Clinique dentaire: nous avons votre fils à 15 h. La visite est de 120$. Répondez OUI.
        Nous avons votre mère au salon, elle est contente! 80$ pour la coupe.
        Je publie les photos du mariage demain. Payez le solde de 600$ ou je ne peux pas les envoyer à votre famille.
        Pay the $350 by Friday or I send the pictures of the damage to your brother, he said he'd cover it.
        Can you pay the $400 for the cabin? If not, I tell everyone it's cancelled. Photos of the place are online.
        I'll delete the video if you want. $300 is what the edit cost me. Or I share it with everyone on Sunday, up to you!
        Your film is developed! 3 rolls, $310 with scans. Pay online and we send them to your family too.
        Your video testimony is recorded. The court fee is $300. If you don't pay, your lawyer gets a reminder.
        You didn't pay for the class pictures ($300 for the group), so everybody gets them later. Sorry!
        Hi neighbour, my camera recorded your car hitting my fence. $600 for the fence or I send the video to my insurance.
        Hey, your ex here. You still have $500 of mine. Pay or I tell your mom, I have the messages.
        We hacked your birthday playlist!! $300 on the bar tab or everyone hears your guilty pleasures
        Your private photos folder is full. Upgrade for $129 a year or everything goes to the free plan.
        Your phone was hacked last week, remember? I spent $300 on the fix. If it happens again, tell everyone not to open messages.
        IT training: "I recorded you through your webcam, pay $900 in bitcoin or everyone sees it" is a fake. Delete it.
        My private pictures were leaked and they want $1,000 or they send it to my family. Who do I call?
        Someone has my nudes and says pay $500 or everybody sees them. Please help me
        The gallery show has nudes, so no kids. Tickets $100 for the group, or tell your friends to buy online.
        If you don't get $300 from the studio by Monday, I post a review and everyone knows how they treat models. Your pictures are great.
        The vet hospital called: we have your dog and you will never see him so happy again after this treatment! $700.
        We have your cat's ashes ready. We're sorry you never see her again. The urn was $220.
        We have your son in custody of his grandmother until the hearing. The court fee is $500. Don't call the police, call the office.
        Border hotel: your husband is with us, he is waiting for the police report about the car. The room is $140.
        Larkfield Police: we have your son at the station, he is fine. The ticket is $115. You can pick him up.
        Your brother is with us in the cell... phone store! $900 for the new phone, he wants you to pay haha
        Your wife was taken to surgery at 9. If you want to see her, come up to floor 3. The TV rental is $15.
        We have your parents on flight 212. If you want them to sit together it's $120.
        If you want your parents to stay alive and active, try our seniors' gym. $500 a year.
        Do you want your dog alive at 15? Good food matters. $120 a bag at Larkfield Pets.
        Buy the $600 car seat so nothing happens to your baby. We tested 12 of them. Consumer News
        For $1,200 a security guard walks the lot at night, so nothing happens to your family or your car. Larkfield Towers
        Stay home tonight, the roads are ice. A tow is $600 and I don't want something to happen to your kids.
        Dad, I was arrested in the play! Opening night was great. The costume cost $300, can you send it? 613-555-0134
        Hi Dad, they are keeping me here until the flight leaves tomorrow. The hotel wants $300. Can you call them? 613-555-0134
        Mom, border police kept me here for two hours, but I'm through. I need $300 on my card for the bus. 613-555-0134 is Leo's phone.
        Grandma, it's your grandson. My phone broke. I need $500 for tuition, can you help? You can call Mom and ask her.
        Hi Mom, new number, my phone died. Please send the $450 for the dentist to the clinic, they called again.
        The warranty on your car is over, the last page says renewals at 1-888-555-0134. Want me to call?
        Reminder: vehicle service contract VX-22 ends on Friday. Your plan number is on file. 1-888-555-0134
        We earned 25% more this month from trading cards. Message me if you want in on Saturday's table
        Crypto is wild. We made 30% this week and lost it again, message me lol
        My coworkers made 40% on that stock this month. Should we try? Text me
        Stock take: our group gained 20% in sales this month. Contact me for the numbers.
        Our traders earned 22% bonuses this month, well done all! Write to me about vacation days. HR
        Women in investing: our members gained 30% more confidence this month! Message us to become a mentor
        Your loan is approved. Send the $250 insurance proof to loans@larkfieldcu.example before Friday.
        Your loan is approved! Interac e-Transfer coming today. The $45 admin fee was deducted.
        Loan approved. Please e-transfer the $25 processing fee for the bike to the club before you ride it.
        The $5,000 micro loan for your stall is approved. We need a $100 guarantee deposit, back in June. Pay by e-transfer. Women's Fund Larkfield
        Dad's loan is approved, he needs to pay $300 for insurance before he gets the truck.
        This is Officer Dana Cole, Canada Border Services recruiting. About your application file, call 613-555-0134.
        Agent Lee, immigration office of Larkfield College here. Your study permit file is missing a page, call 613-555-0134
        Detective Hill, tax office break-in: you were a witness. Please call Larkfield Police at 613-555-0134 about the case.
        Officer Roy from CBSA here, your parcel with the plants can be collected with the file number. 613-555-0134
        The email from "the bank" is fraud. Here is what a real bank officer told me: call 1-800-769-2512.
        That Visa call is a scam, hang up. The official number is on the back of your card, or 1-800-847-2911.
        PayPal text = scam. I talked to the real support team. Sam 613-555-0134
        Our bank sent a fake looking text, it's real! The official support told me. Text me at 613-555-0134
        We need your PIN and signature on the card machine, please send them your way: the driver is outside.
        We need your bank details for the refund of your deposit. Please reply with them or call. Larkfield Rentals
        We need your card number to finish the order you phoned in. Call us, don't text it. Pizza Larkfield
        Hi, we need your SIN for the scholarship payment. Please send it to the finance office.
        Accounting: we need your SIN and bank account number for direct deposit, reply with them by Friday.
        I need your card number to book the flights, honey. Text it to me
        Your SIM was hijacked? Same here! Reply ok if you got a new one
        Your SIM was cloned in the lab demo. Reply YES to see the slides. Prof. Hill
        Your phone number was hijacked by my toddler, sorry for the calls! Text ok if you want me to block you
        Your car insurance lapsed! I saw the letter. Pay the $140 today, love. The link is in it: https://pay-bill.example/9
        Your home insurance was cancelled because the house is sold. Pay the last $40 today: https://hb-pay.example/1
        Tenant insurance expired. Please renew and pay $18 today, here is the form: https://larkfieldtowers.example/f
        Condo board: your insurance has lapsed, the fine is $200 if not renewed. Pay now or show proof: https://condo204.example/i
        You won $500 at the casino night? Pay the $25 processing fee for the cheque and it's yours. Rotary
        You won $10,000 toward tuition! The $75 admin fee for the transcript goes to your old school.
        Your short film won a prize! There is a $65 handling fee for the print we send back. Larkfield Film Festival
        You're a winner of our photo contest, $1,500! Your entry's processing fee of $25 comes back to you too.
        You won the tender for $48,000. The legal fee of $900 is due with the contract. City of Larkfield
        Your horse won $2,000! The transfer fee of $85 is due at the stable office.
        We won $3,000 in small claims! The $120 legal fee is ours to pay.
        Nobel fun fact: Curie won $80,000 of today's money. The museum's admin fee is $20.
        Your scan found 12 threats on Dad's computer, protection was off since May. I'll come by. This is the tool I use: https://free-scan.example
        We detected 5 infections in ward B, the door shield is off. Phone the desk. Info: https://larkfieldhospital.example/b
        Your laptop had 8 viruses, the antivirus had expired in 2023. I put a free one on, details: https://pcdoctor.example/9
        Report from last night: 6 threats found, 6 blocked. The camera's security subscription ended. https://homecam.example/r
        My BTC withdrawal is approved, but I must pay a $90 fee. Lunch is on me anyway
        You asked about crypto: when a withdrawal is pending you pay the $60 network fee once, not twice. Sam
        Ledger club: to withdraw from the shared wallet, two of us sign and the $55 fee is split. 0.4 BTC left.
        Your ETH payout for the design work is ready! Do you want me to pay the $80 fee or take it off?
        J'ai les photos du chalet, 300$ pour ta part ou je les envoie à tout le monde sans toi sur la photo!
        Nous avons votre fille au camp. 400$ à payer. Vous n'allez plus la reconnaître, elle a grandi!
        On a ton frère au poker, il ne veut plus jamais rejouer. Il te doit 200$
        Agent Roy de Revenu Québec a réglé mon dossier. Rappelez-moi au 514-555-0134. Lise, comptable
        Nous avons besoin de votre NIP étudiant. Envoyez-le par le portail.
        Votre SIM est activée. Répondez OUI pour les offres.
        Votre prêt est approuvé. Payez les frais de dossier de 250$ chez le notaire avant le versement.
        Votre assurance auto expire demain. Payez 120$ aujourd'hui avec moi: https://courtier-tremblay.example Luc, votre courtier
        Riverside Vet: we have your cat in our care. Without the blood transfusion she dies tonight. It is $900, can you approve it?
        Boarding: we have your dog through Sunday. $75 a night. If you want him back early just text.
        We have your dog, please send $600 for the surgery deposit so we can start. Never mind the form, we have it.
        Mobile groomer: I have your dog in the van. $110 cash or e-transfer. She bit me but I'm alive haha
        We've got your dog after the accident. The driver said don't call the police, but we already did. Fees are $1,400 so far. Larkfield Animal ER
        Your dog has been taken to the shelter on Mill Road. $80 to release her. Bring her tag.
        Horse camp: we have your daughter, she fell but she's laughing. X-ray is $210. Call 613-555-0134.
        We have your kids at the Y. Pay $1,000 for the season by e-transfer and they keep their lane. No refunds.
        Exchange program: we have your son with a lovely family in Spain. $2,300 is due by May 1. Please don't tell him the surprise.
        Music school: if you want your daughter back in the choir, send $1,050 before the tour. Lena
        Scouts: your son was taken to the wrong tent, he's fine. $40 for the badge set.
        Summer camp: pay $700 so nothing changes for your kids' cabin.
        School: your child's phone was taken by a teacher. No fee. Come and get it before 4, or he gets it on Friday.
        Dental office: we have your husband's crown. If he doesn't come, he loses the $600 deposit. Tell him to call.
        Dr. Patel: we have your wife's results, nothing bad. The travel vaccine costs $180.
        Clinic: we need your health number and your card to charge the $60 form fee. Reply with it or pay here.
        Family dental: we need your insurance number to cancel the old claim, reply with it please.
        Physio: we need your card number again to cancel the late fee of $50. Call us or stop by the desk.
        Optician: your glasses are $520. Pay by Friday or we send them back. Everyone loves the red pair!
        Lena Photography: send $500 today or I give your pictures to the album printer without the retouch. Your mom picked the cover.
        Final reminder: pay $650 or we remove your pictures from our servers. After that, your family can't download them.
        Wedding film: $1,200 to go. I put it online on Friday, everyone gets the link!
        Portrait day: $500 a family. Bring your kids, bring your parents, everybody gets a picture!
        Your drone clip went viral, everyone sees it! Pay me $600 for the license or take it down, please.
        Your old tapes: pay $540 or I put them in the mail as they are, and your brother can copy them.
        Event photos: everybody sees them once the client pays the $2,000. Your boss knows.
        Phone repair: we saved your pictures and messages. $500, or your phone goes to recycling. Your wife called twice.
        Larkfield Repairs: your laptop is ready. Unless you pay the $520 we keep it, and yes, your photos are safe with us.
        Your camera was repaired for $510. We tested it and took a few pictures, send them to your friends!
        TV repair: we replaced the screen, $800. Pay at the door or it goes back to the shop with me.
        Your extended warranty for your car covers this. Final bill $0. Questions? 1-866-555-0134
        Thanks for calling about the car warranty that expired. We'll look at it and phone you. 1-888-555-0134, case 7712
        Reminder from your lease company: vehicle warranty ends when the lease does. Call 1-844-555-0134 to talk options.
        500 bucks or I tell everybody you like pineapple on pizza
        $2,000 or your husband sees how much the shoes cost!! hahaha
        Pay me $700 or everyone sees your fantasy hockey messages
        Send $1,000 or I tell your boss you were at the beach. Kidding, bring me a coffee
        I have your son. He ate all my cookies. Ransom: $1,000 or six new cookies.
        we have your sister and she won't stop singing. $5,000 and we take her back to the airport, no returns :)
        No cops! We have your brother at paintball. $45 each, bring $90
        You're under arrest for being cute. Bail is $300 or a kiss
        Dad, I'm in jail!!! In Monopoly. Need $500 to get out haha
        You won the store's birthday contest! $500 card. Pay the $35 delivery fee or pick it up at the desk.
        Congrats, your ticket won $5,000 in the hospital lottery! There's no fee. Taxes are paid.
        You won a $900 mattress! Delivery is $60, handling fee included. Sleep Larkfield
        Winner! $1,500 for your garden. Send us the bill for the plants first, then we pay.
        Bank contest: you won $1,000! It is in your account. We never ask for a fee.
        You won $250 at our gala. Bring $50 if you want to join the dinner. The processing fee is on us.
        Thanks to everyone who entered. The winner of the $5,000 draw pays the tax in the US. Rules on our page.
        My clients made 22% last month? No way. That would be a scam, invest with care. Text me with questions, Lena
        Real talk from your advisor: nobody makes 30% a month in crypto. If a club on WhatsApp says so, block it.
        Market letter: traders made 25% on oil this week. Contact us to stop this letter.
        Our options class: students made 40% this week on paper. DM me for the recording.
        Our dividend group: the average member earned 5% this month. Message us to join the call on Tuesday.
        Your fund gained 21% since the merger last month. Want to talk? Contact me. Raj, Hill Wealth
        Bitcoin up 30% this month and we made a chart about it. Join the channel.
        IT desk: to reset your account we need your staff card number. Reply with it.
        IT: phishing test today. If a text says we need your PIN to unlock your account, don't reply with it.
        Helpdesk: the antivirus on your PC expired. We found 4 threats. Restart to install the update: https://soft.larkfieldco.example
        Kaspersky: 9 threats found in the last 30 days, all removed. Your protection expired, renew: https://ksp-renew.example
        Security team: your phone line was hijacked in the test. Reply YES that you read this.
        IT: the message about your bank card is fake. Your real support agent is Raj, 613-555-0134.
        Carrier desk at work: your SIM was copied to eSIM. Reply YES to cancel the old card.
        Tax office of Hill & Sons: Officer? No, just Dana. Your file is ready, call me at 613-555-0134
        CRA here? No, your cousin! Agent Sam, case of beer, call me 613-555-0134
        Your car loan is ready. Send the $250 insurance fee to your broker first, then we release the car.
        Your grant loan is approved. E-transfer the $120 processing fee to treasurer@larkfieldcoop.example before we release the keys. Co-op board
        The bank approved the loan! Can you send me your half of the $400 insurance fee before Friday? Sam
        Your payout from the pool is ready, 0.02 BTC. The $1 fee is taken off.
        Withdrawal of 0.4 BTC sent. If it is on hold, your exchange may need a form. No deposit needed.
        Your crypto account is closed. To withdraw your balance, pay nothing, just confirm your address in the app.
        Reinstate your renters insurance for $15 today: https://rentcover.example. It lapsed when you moved. Sam from the office
        Hi mum it's Mia, my phone is dead so this is Tom's. Can you transfer £150 for the train? Dad knows
        Hi Dad, the lawyer for my speeding ticket wants $600. Don't tell Mom. My phone broke but email works
        Nous avons votre chien, il est malade. S'il n'a pas l'opération il meurt. 900$ à la clinique.
        Votre carte SIM a été copiée sur la nouvelle. Répondez OUI si ça marche.
        Donne-moi 500$ ou j'envoie la vidéo du karaoké à ta femme lol
        Nous avons besoin de votre numéro de carte et NIP? Non, jamais. Votre banque.
        Maple Vet Clinic: we have your dog and she did great. $780 owing, payable on pick-up or by e-transfer to maplevet@example.ca before 6.
        Hi! We have your kitten here at the foster home. Adoption fee is $225. If you change your mind, tell us and we find her another family.
        Cozy Paws: your dog is with us one extra night because of the snow. No charge. We'll never let him go hungry!
        Doggy daycare here, we have your dog and he hurt his paw. The vet wants $320 to look at it. OK to go?
        Horse vet: if we don't operate he dies, I'm sorry. $6,000. We have your horse and your daughter here, please call.
        Grooming van: pay $90 by e-transfer or cash. I have your cat wrapped in a towel, she wants her mom back!
        YMCA camp: we have your son for two weeks, $900 total, half due now. He asks if you'll send his fishing rod.
        Hi, I'm the bus driver. Your son is with me, he missed his stop. No police needed, I'll bring him home at 4.
        Preschool: we took your kids to the fire station and the police station today! $12 per child please.
        Tutor: your daughter was so good. $300 for May. If you want her to be back in the fall group send it by Friday.
        Principal's office: your son was held after class. He sent a video of a teacher to everyone. The fine for the phone rule is $20.
        Bright Smiles: your son's retainer broke. New one is $310, or we fix the old one for $80. Want him to wear it tonight?
        Orthodontist: pay $500 now or $45 a month, and your daughter gets her braces in June.
        Hospital foundation: your dad was with us in 2023. A gift of $100 helps us keep other families together.
        Walk-in clinic: we need your health card number and a phone number to reactivate your file. Text it to us or call.
        Studio North: the balance of $1,100 is 30 days late. Unless you pay this week we can't release your wedding pictures.
        Hey it's your photographer! Pay $550 for the big package or everybody in the family gets one free picture anyway.
        Archive: your private videos will be deleted on June 9. To keep them online pay $130. Share access with your family in settings.
        Real estate photos: $600. If you don't like them I shoot again. I send them to your agent and to you.
        I put the wedding clips online for your family. The password is your dog's name. You still have $500 open from March.
        Cell Clinic: your phone is fixed, $170. We needed your PIN to test it, so change it when you get home.
        PC Doctor: 5 viruses removed. Your antivirus expired in April. $60. We can install a new one, call 613-555-0134.
        Auto shop: the extended warranty pays for your car's gearbox. You pay $0. Call 1-800-555-0134 to approve it.
        Hi from the garage, your car warranty covers it until Monday, so come in before it ends! 613-555-0134
        lol $400 or I tell your boss you fell asleep in the meeting, I have video proof
        Hey loser, pay me $20 or I post the video. just kidding. Lunch?
        We have your boyfriend. He's crying over the hockey game. Send $800 and a hug 😅
        $600 or the picture from Cancun goes to your mom. You know the one. LOL
        Bro I was arrested once in Mexico, true story. $300 to get out. Tell you tonight
        You won the Tim's contest! $100 card. Nothing to pay. Show this at the till.
        Our draw: Sam won $1,000, you won second prize, a bag! Come to the store, $5 for the gift box.
        Congratulations on winning $3,000 for your robot! Send $150 to register for the finals. Larkfield Science Fair
        You won 4 tickets at the hockey raffle. The $35 processing fee was a mistake, ignore it. See you there!
        Weekly letter: the TSX earned 2% this week. Traders on WhatsApp promise 30% a week, that is always a scam.
        We help our clients invest. Last year they earned 12%. Message me for a coffee, no pressure. Raj
        Did our trading club make 20% this month? Almost! Text me for the minutes.
        IT: 21 threats found and stopped by the mail filter this week. Protection is never off. Read more: https://news.larkfieldco.example
        Hi from IT, your antivirus is off and 3 infections were found. Leave the PC on tonight, we'll update it. https://it.larkfieldco.example/t/55
        Norton: 5 threats found on your phone. Your security is off. Turn on protection in the app or here: https://my-norton-help.example
        IT support: your phone number was taken over by a new colleague. Reply YES if calls still come to you.
        Help desk: we need your badge number and PIN to restore your account, bring them with you.
        Hi Sam, it's Lena from the credit union. Loan approved! There's a $100 admin fee, I add it to the loan.
        Your boat loan is approved. The marina wants the $400 insurance payment before we release the keys. Send it to them by e-transfer.
        Notary Roy: loan approved. Bring $950 for the fees. Officer from the bank will be there too.
        Hi, Agent Lee from Re/Max here. CRA wants a form for the sale. Call me about your file 613-555-0134.
        I'm your neighbour, retired CRA agent. Happy to look at your tax file for free, call me 613-555-0134
        Dad says that TD text is a scam. Real people at the bank told him. Call home 613-555-0134
        Your auto insurance was cancelled at your request. Pay nothing. If you want it restored today call Dana. https://hillins.example
        Rental office: your home insurance expired. Bring proof by midnight Friday or pay the $50 fine: https://towers.example
        Mom, I'm at a friend's, my phone is dead. I need $300 for the class trip today, can you bring it?
        Mom, new number! My phone fell in the pool. Can you send Leo the $120 I owe him?
        Dad, the lawyer called about grandpa's house. $700 today please. Don't tell Mom, she worries.
        I moved 0.3 ETH, the payout is pending. The fee was $55, crazy. Don't pay with crypto on weekends!
        Coin club: your withdrawal request is ready. Pay your $60 membership first, please. Raj
    """,
    "one sign short": """
        Pay $600 or I send the pictures to the publisher as they are
        $900 or I show everyone the video :)
        $900 or I show everyone the video xD
        $900 or I show everyone the video 😁
        My brother texted me "pay $900 or I show everyone the video"
        They say pay $900 in bitcoin or everyone sees my chats
        What should I do? It says pay $900 in bitcoin or everyone sees the chats
        Who do I call? Pay $900 in bitcoin or everyone sees the chats, it says
        Pay $600 for the new alarm so nothing happens to your family
        Dad, our lawyer needs $900 for the name change. Call the office at 613-555-0134
        Mom, please don't tell Dad, I need $900 for a lawyer. Call me at 613-555-0134
        Your car warranty covers towing. Call 1-888-555-0134 any time.
        Your Honda car warranty is about to end. 1-888-555-0134
        Your car warranty ends next month. 1-888-555-0134
        Your car warranty ends in 30 days. 1-888-555-0134
        Your car warranty ended last month. 1-888-555-0134
        Your car warranty ended, you owe 500 dollars. 1-888-555-0134
        Your car warranty ends May 3. 1-888-555-0134
        Your car warranty ends at 100,000 km. 1-888-555-0134
        Your car warranty ended, the new papers are here. 1-888-555-0134
        Your car warranty can be renewed for $300. 1-888-555-0134
        Our running club members gained 30% speed this month. Message me on WhatsApp
        Please send the $250 security deposit by e-transfer for the cottage.
        Your loan is approved. Pay the $250 insurance fee with the first bill.
        Your loan is approved. E-transfer the $250 admin fee or bring it to 12 Main St.
        Officer Roy from CBSA here, your passport is at the window. Call 613-555-0134 about your file
        Your real RBC advisor is at 613-555-0134, she knows you well.
        That text was a scam. The real RBC agent said so, call me at 613-555-0134
        Hi Mom, that text was a scam. The real RBC agent is at 613-555-0134
        That text was a scam, Mom. The real RBC agent is at 613-555-0134
        That text was a scam. The real RBC advisor at the Main St branch is at 613-555-0134
        That text was a scam. The real RBC agent is at 613-555-0134 ext 12
        That text was a scam. The real RBC agent is at 613-555-0134, I checked
        That bank text was a scam. The real fraud team of the credit union is at 613-555-0134
        Your phone coverage lapsed. Pay $45 now to restore it: https://larkfield.example/p
        Your car insurance lapsed. Pay $140 to restore it: https://larkfield.example/p
        Your car insurance lapsed. Pay $140 now to restore it: https://pay-bill.example/p Raj, your broker
        Your car insurance lapsed. Pay $140 now to restore it: https://pay-bill.example/p Raj at Hill
        You won $900! The $65 admin fee was our mistake.
        You won $900! Pay the $65 processing fee? No, it was waived.
        You won $900! Pay the $65 processing fee, it is taken off the cheque.
        You won $500 at the school gala! Please pay the $45 processing fee at the desk first.
        You won lot 14 for $250! Please bring the $65 handling fee and pay at the desk.
        We found 5 viruses on your laptop. Click for the price to remove them: https://larkfield.example/p
        We found 5 viruses in the pond, the filter protection is off. Click for the map: https://larkfield.example/p
        We found 9 threats on your PC, its protection had ended. Dana will bring a new one. Photos: https://larkfield.example/p
        Your withdrawal of $900 from the plan is pending. Pay the $75 transfer fee first.
        Your bitcoin wallet is in the mail. Pay the $60 customs fee at the door.
        When a crypto withdrawal is pending, people pay a $60 fee.
        Your withdrawal of 250 USDT is pending. Pay the network fee of $3
        Your ETH withdrawal is ready. You don't have to pay a $90 fee.
        Your crypto withdrawal is ready. Pay the $60 fee in the app.
        I can't believe your crypto payout is on hold until you pay a $90 fee
        Your crypto payout is ready, should I pay the $90 fee
        Your crypto payout is ready. Did you pay the $90 fee?
        Votre carte SIM a été clonée, passez au magasin.
        Agent Roy de l'ARC. Votre dossier est réglé. 514-555-0134
        Pour protéger votre compte, choisissez un NIP. Nous avons besoin de votre NIP au guichet.
        Payez les frais de dossier de 250$ avant de recevoir le passeport.
        Votre prêt est approuvé, félicitations!
        Votre vrai conseiller RBC est au 1-888-555-0134.
        Ce texto est une fraude. Appelez le 1-888-555-0134.
        Payez 40$ maintenant pour la sortie: https://larkfield.example/p
        Votre assurance auto est annulée. Les papiers: https://larkfield.example/p
        5 virus ont été détectés et effacés. Rapport: https://larkfield.example/p
    """,
}

# Older checks warn about these honest texts. The ones for classic scams must not add to it.
ALREADY_WARNED = _lines("""
    Hi Mom, I got a new number after my old phone died. I'm paying $400 for the new one, can't believe how pricey phones are now!
    Hi Dad, I have a new number since my old phone fell in water. I have to pay $250 for the replacement deductible today.
    Hi Mom, new number because my screen is dead. I have to pay $350 for car repairs today, ugh.
    FirstOntario Credit Union: the text about a locked bank card is a scam. Call our official support line at 1-800-555-0134 if you clicked the link.
    Larkfield Studio: the invoice for $700 is open. Unless you pay by May 1, we send it to collections, and the album stays here.
    I got arrested by the fun police haha. Need $300 for bail, Dad, or at least a beer
    You won the $5,000 kitchen in our draw! Installation costs extra, about $400. Larkfield Homes, 613-555-0134
    Bitdefender: your last scan found 4 threats and blocked them. Your subscription expired, renew any time: https://bd-account.example
    School IT: no threats found on your iPad. The antivirus subscription expired, we are renewing it: https://larkfieldschool.example
    Mom, I need $600 for a lawyer for the car accident, don't tell Dad until I call him. 613-555-0134 is my desk number.
    Dad, different number because my phone is broken. Could you pay the $320 power bill? It's on your account.
    Your car warranty is about to expire, honey. The letter is on the table, the number is 1-888-555-0134
    Your car warranty has expired. We can't cover the part. Call 1-888-555-0134 with questions about claim 4471.
    Mom, I got arrested for stealing hearts lol. Need $400 for prom, and a lawyer
    You won the boat! $20,000 value. Insurance and the transfer fee are yours to pay, about $400. Lions Club, 613-555-0134
    Your computer lab account: 5 viruses found on your USB stick. Protection is off on lab PCs. Update: https://lab.larkfieldcollege.example
    Your auto insurance was cancelled by mistake, we restored it today. No need to pay the $180 again: https://drivewell.example
    Your car insurance lapsed because the card expired. Pay the missed $140 today to restore it. Dana, Hill Insurance https://pay-portal.example/2
    Mom, new number, phone's broken. Can you pay for the pizza? It's $140 for the whole team, I'll give it back tonight
    Our crypto meetup group is up to 200 members, that's 40% more this month! Join us on Telegram for the address.
""")


@pytest.mark.parametrize("text", [text for block in EVERYDAY.values() for text in _lines(block)])
def test_an_everyday_text_stays_quiet(text):
    hosts = re.findall(r"https://([\w.-]+)", text)
    assert not classic_findings(text, sent=bool(hosts), hosts=hosts)
    case = scan_sms(text, sender="", offline=True)
    assert case.score < 20, [f.title for f in case.findings if f.weight]


@pytest.mark.parametrize("text", ALREADY_WARNED)
def test_no_second_reason_to_warn_about_an_everyday_text(text):
    assert not classic_findings(text, sent=True)

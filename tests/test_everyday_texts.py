"""Honest texts from vets, camps, clinics, photographers, repair shops, lenders and friends, which sound like
the oldest scams. None of them may get a warning from the checks for classic scam texts."""

import pytest

from threadline.sms import scan_sms
from threadline.text_classics import classic_findings


def _lines(block):
    return [line.strip() for line in block.strip().splitlines() if line.strip()]


EVERYDAY = {
    "from a review": """
        Pay up $100 or I'll post that photo of you asleep on the couch to Facebook :)
        Haha I recorded you snoring on the bus, send $100 or I post it on Instagram!
        Pay $300 or I post the pic of you passed out in the backyard to Facebook haha
        Pay up or I post the pic of you asleep on the sofa lol
        Hi Sam, your wedding video archive expires Friday. Pay $150 to keep it online or we will delete your wedding video. Your family can still get copies until then.
        Hey! Remember to pay $150 for the surprise video for your mom's 60th, and keep it secret! Otherwise we can't send it to everyone in the family on Saturday.
        Hi, we have your phone ready and saved your photos. Unless you pay the $250 repair invoice online by Friday, we have to send it back to storage. Tell your wife we close at 6.
        We recorded your school play! Pay $100 for the USB or the whole family can watch online once we share the link.
        Hey, pay me $25 or I'm sending the video of you singing karaoke to your sister haha
        Monthly Investing Digest: Bitcoin gained 22% over the past 30 days. Join 50,000 readers in our newsletter community, or message us with topic ideas.
        Hi Mark, your car loan of $24,000 is approved! We require a $250 admin fee to finalize the paperwork at the dealership. Call Sarah at Ottawa Motors 613-555-0134.
        Good news, your home loan is approved! Please pay the $450 administrative fee before closing. Call our law office at 613-555-0134 to schedule signing.
        Your secured line of credit of $5,000 is approved. You need to deposit $500 security deposit at our branch. Questions? Call 613-555-0134.
        Desjardins: Votre pret auto de 18 000$ est approuve. Passez en succursale pour signer les documents.
        Newton: Your withdrawal of 0.5 ETH is pending. To withdraw quickly during peak hours, you can pay a $12 gas fee in settings.
        Coinbase: Your 0.05 BTC withdrawal is pending. Estimated network fee to complete your withdrawal: $3.50. You do not need to pay any extra fee.
        Hey, my ETH withdrawal is finally approved! Just a heads up, we still have to pay $600 in capital gains taxes next April.
        Shakepay: Your withdrawal of 0.15 BTC has been confirmed on the blockchain. View transaction details in the app.
        Kraken Receipt: You bought 0.25 ETH for $810.00 CAD (fee $2.10). Thank you for trading with Kraken.
        Wealthsimple Crypto: Your transfer of 500 USDC is complete. No action is required.
        Congrats! You won a $250 voucher in our local coffee shop draw. Note that if you pay $15 handling fee we can courier it to your door.
        Larkfield Vet: we have your dog here after surgery, she is doing great. The bill is $450. Pay $450 when you come if you want her back before 6pm.
        Hi, we have your dog at the boarding kennel. Please transfer $220 for the week, let us know when you want him back.
        We took your son to the ER, he's fine, just a sprain. The ambulance bill is $250, no need to call the police since it was a bike fall. Can you send $250 to cover it?
        We have your daughter here at camp, she left her inhaler. Send $120 by e-transfer for the pharmacy if you want it back with her tonight.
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
    "money, offices and lawyers": """
        Your car loan is approved! The $299 admin fee can be paid by e-transfer before you pick up the car. Larkfield Kia
        Mortgage approved! Please send the $350 processing fee to our office before closing. Hill Law, 613-555-0134
        Your line of credit is ready. The $75 activation fee is on your first statement. Larkfield Credit Union
        Your small business loan was approved. The $500 guarantee fee is due at signing, 12 Main St. Call 613-555-0134.
        You need to pay capital gains tax when you withdraw your bitcoin, about $900 this year. Hill Accounting
        Your ETH withdrawal is on hold for 24 hours because you changed your password. There is no fee to release it and you never have to deposit $200 or more.
    """,
    "in French": """
        Paie-moi 100$ ou je montre la vidéo à ta femme haha
        Votre prêt auto est approuvé. Les frais de 300$ sont payables chez le concessionnaire.
        Votre retrait de 0,5 BTC est en attente. Les frais de réseau de 4$ sont déjà payés.
        J'ai ta fille avec moi, on mange une crème glacée. Tu me dois 10$ haha
        Nous avons votre fille à l'école, elle a de la fièvre. Pas besoin d'appeler la police pour son vélo, on l'a trouvé. 20$ pour la serrure.
    """,
    "all kinds": """
        Larkfield Cat Rescue: we have your cat Milo, someone brought him in. The $75 fee covers his shots. Come by before 5.
        We have your dog and she's still sleepy from the operation. $1,240 in total. No food until tonight.
        Hi, dog walker here. I have your puppy at my place because of the storm. $40 extra, hope that's ok?
        The vet says he will die in pain if we wait. We have your dog on a drip, $2,000 now, the rest later.
        Your dog is with us and he's a sweetheart. If you never see him again it's because I moved him into my house lol. $90 for today.
        We have your son at the rink. He forgot his skates, a rental is $12. Tell nobody, he's embarrassed.
        I took your daughter to the police museum, she loved it! $18 for the ticket.
        School office: your son was taken to the hospital by his teacher. Nothing bad. The ambulance is $385, the form is at the office.
        We have your kids until Sunday at the lake. No police, no homework, only fun! $500 for the week as agreed.
        Hi, it's Mia the photographer. If you don't pay the last $800 I can't send the pictures to your parents. Sorry!
        Pay $500 today or I give your date to another couple. The photos from the first shoot are online already.
        We'd love to post your engagement pictures on Instagram! If not, tell us. The $350 is due Friday.
        Your old family films: $900 for 30 reels. After that everyone can watch them on TV.
        I'm missing $400 for the video. If you pay today your family gets it before Christmas.
        The pictures from the company party are up. $0! Everyone sees everything, so check them first.
        Sports photos: $300 for the team package, or everybody gets one picture for $20.
        We got your laptop back to life! $350. All your photos and messages are still there. Tell everyone about us!
        If you don't collect the TV we put it online and sell it. The repair was $310. Your brother signed for it.
        $500 by Friday or I tell everyone who you had a crush on in grade 9 :D
        give me 1000 dollars or your wife finds out who ate the last cookie
        You owe me 400 bucks from Vegas. Pay or I tell your brother what you said about his car
        Your loan is approved, Sam! Before we release the money we need the $300 appraisal. Pay it at the branch.
        Kiwi loan of $300 is approved, haha, but first you pay back the $50. By e-transfer please, bro
        The exchange says a withdrawal of my ETH needs a $90 fee. Is that right?
        Binance: your withdrawal of 300 USDT is pending. The fee is $1. Track it in the app.
        Clinique dentaire: nous avons votre fils à 15 h. La visite est de 120$. Répondez OUI.
        Nous avons votre mère au salon, elle est contente! 80$ pour la coupe.
        Pay the $350 by Friday or I send the pictures of the damage to your brother, he said he'd cover it.
        Can you pay the $400 for the cabin? If not, I tell everyone it's cancelled. Photos of the place are online.
        I'll delete the video if you want. $300 is what the edit cost me. Or I share it with everyone on Sunday, up to you!
        Your film is developed! 3 rolls, $310 with scans. Pay online and we send them to your family too.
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
        Your loan is approved. Send the $250 insurance proof to loans@larkfieldcu.example before Friday.
        Your loan is approved! Interac e-Transfer coming today. The $45 admin fee was deducted.
        Loan approved. Please e-transfer the $25 processing fee for the bike to the club before you ride it.
        The $5,000 micro loan for your stall is approved. We need a $100 guarantee deposit, back in June. Pay by e-transfer. Women's Fund Larkfield
        Dad's loan is approved, he needs to pay $300 for insurance before he gets the truck.
        You won $500 at the casino night? Pay the $25 processing fee for the cheque and it's yours. Rotary
        My BTC withdrawal is approved, but I must pay a $90 fee. Lunch is on me anyway
        Ledger club: to withdraw from the shared wallet, two of us sign and the $55 fee is split. 0.4 BTC left.
        Your ETH payout for the design work is ready! Do you want me to pay the $80 fee or take it off?
        J'ai les photos du chalet, 300$ pour ta part ou je les envoie à tout le monde sans toi sur la photo!
        Nous avons votre fille au camp. 400$ à payer. Vous n'allez plus la reconnaître, elle a grandi!
        On a ton frère au poker, il ne veut plus jamais rejouer. Il te doit 200$
        Votre prêt est approuvé. Payez les frais de dossier de 250$ chez le notaire avant le versement.
        Riverside Vet: we have your cat in our care. Without the blood transfusion she dies tonight. It is $900, can you approve it?
        Boarding: we have your dog through Sunday. $75 a night. If you want him back early just text.
        We have your dog, please send $600 for the surgery deposit so we can start. Never mind the form, we have it.
        Mobile groomer: I have your dog in the van. $110 cash or e-transfer. She bit me but I'm alive haha
        We've got your dog after the accident. The driver said don't call the police, but we already did. Fees are $1,400 so far. Larkfield Animal ER
        Horse camp: we have your daughter, she fell but she's laughing. X-ray is $210. Call 613-555-0134.
        We have your kids at the Y. Pay $1,000 for the season by e-transfer and they keep their lane. No refunds.
        Exchange program: we have your son with a lovely family in Spain. $2,300 is due by May 1. Please don't tell him the surprise.
        Scouts: your son was taken to the wrong tent, he's fine. $40 for the badge set.
        Lena Photography: send $500 today or I give your pictures to the album printer without the retouch. Your mom picked the cover.
        Final reminder: pay $650 or we remove your pictures from our servers. After that, your family can't download them.
        Wedding film: $1,200 to go. I put it online on Friday, everyone gets the link!
        Portrait day: $500 a family. Bring your kids, bring your parents, everybody gets a picture!
        Your drone clip went viral, everyone sees it! Pay me $600 for the license or take it down, please.
        Your old tapes: pay $540 or I put them in the mail as they are, and your brother can copy them.
        Event photos: everybody sees them once the client pays the $2,000. Your boss knows.
        Phone repair: we saved your pictures and messages. $500, or your phone goes to recycling. Your wife called twice.
        Your camera was repaired for $510. We tested it and took a few pictures, send them to your friends!
        500 bucks or I tell everybody you like pineapple on pizza
        $2,000 or your husband sees how much the shoes cost!! hahaha
        Pay me $700 or everyone sees your fantasy hockey messages
        Send $1,000 or I tell your boss you were at the beach. Kidding, bring me a coffee
        I have your son. He ate all my cookies. Ransom: $1,000 or six new cookies.
        we have your sister and she won't stop singing. $5,000 and we take her back to the airport, no returns :)
        No cops! We have your brother at paintball. $45 each, bring $90
        Bitcoin up 30% this month and we made a chart about it. Join the channel.
        Your car loan is ready. Send the $250 insurance fee to your broker first, then we release the car.
        Your grant loan is approved. E-transfer the $120 processing fee to treasurer@larkfieldcoop.example before we release the keys. Co-op board
        The bank approved the loan! Can you send me your half of the $400 insurance fee before Friday? Sam
        Your payout from the pool is ready, 0.02 BTC. The $1 fee is taken off.
        Withdrawal of 0.4 BTC sent. If it is on hold, your exchange may need a form. No deposit needed.
        Maple Vet Clinic: we have your dog and she did great. $780 owing, payable on pick-up or by e-transfer to maplevet@example.ca before 6.
        Doggy daycare here, we have your dog and he hurt his paw. The vet wants $320 to look at it. OK to go?
        Grooming van: pay $90 by e-transfer or cash. I have your cat wrapped in a towel, she wants her mom back!
        YMCA camp: we have your son for two weeks, $900 total, half due now. He asks if you'll send his fishing rod.
        Hi, I'm the bus driver. Your son is with me, he missed his stop. No police needed, I'll bring him home at 4.
        Preschool: we took your kids to the fire station and the police station today! $12 per child please.
        Principal's office: your son was held after class. He sent a video of a teacher to everyone. The fine for the phone rule is $20.
        Archive: your private videos will be deleted on June 9. To keep them online pay $130. Share access with your family in settings.
        I put the wedding clips online for your family. The password is your dog's name. You still have $500 open from March.
        lol $400 or I tell your boss you fell asleep in the meeting, I have video proof
        Hey loser, pay me $20 or I post the video. just kidding. Lunch?
        We have your boyfriend. He's crying over the hockey game. Send $800 and a hug 😅
        $600 or the picture from Cancun goes to your mom. You know the one. LOL
        Hi Sam, it's Lena from the credit union. Loan approved! There's a $100 admin fee, I add it to the loan.
        Your boat loan is approved. The marina wants the $400 insurance payment before we release the keys. Send it to them by e-transfer.
        Notary Roy: loan approved. Bring $950 for the fees. Officer from the bank will be there too.
        I moved 0.3 ETH, the payout is pending. The fee was $55, crazy. Don't pay with crypto on weekends!
    """,
    "one sign short": """
        $900 or I show everyone the video 😂
        Front row is $600, buy now or you will never see it again. What a show!
        I have your dog. The bill for my couch is $600 or you will never see her again, signed the cat
        Le spectacle coûte 120$. Après dimanche, vous ne pourrez jamais le revoir.
        J'ai un texto qui dit: j'ai vos photos intimes, payez 700$ ou je les envoie à votre famille
        J'ai vos photos intimes. Payez 700$ ou je les envoie à tous vos contacts. C'est une arnaque?
        Pay $600 or I send the pictures to the publisher as they are
        $900 or I show everyone the video :)
        $900 or I show everyone the video xD
        $900 or I show everyone the video 😁
        My brother texted me "pay $900 or I show everyone the video"
        They say pay $900 in bitcoin or everyone sees my chats
        What should I do? It says pay $900 in bitcoin or everyone sees the chats
        Who do I call? Pay $900 in bitcoin or everyone sees the chats, it says
        Pay $600 for the new alarm so nothing happens to your family
        Please send the $250 security deposit by e-transfer for the cottage.
        Your loan is approved. Pay the $250 insurance fee with the first bill.
        Your loan is approved. E-transfer the $250 admin fee or bring it to 12 Main St.
        You won $900! Pay the $65 processing fee? No, it was waived.
        You won $900! Pay the $65 processing fee, it is taken off the cheque.
        You won $500 at the school gala! Please pay the $45 processing fee at the desk first.
        Your bitcoin wallet is in the mail. Pay the $60 customs fee at the door.
        Your withdrawal of 250 USDT is pending. Pay the network fee of $3
        Your ETH withdrawal is ready. You don't have to pay a $90 fee.
        Payez les frais de dossier de 250$ avant de recevoir le passeport.
        Votre prêt est approuvé, félicitations!
    """,
    "from a second review": """
        Recovered 312 photos from your camera card. The fee is $120, send it by e-transfer and after that I'll send the pictures to your family like you asked.
        Hi Dana, please send the $500 retainer when you can. After that I'll share the videos with your parents so they can pick their favourites.
        pay me back the 500 or im posting those pics of you on facebook. im serious this time
        The clips from your camera look amazing. Transfer the $150 and after that I'll post them on instagram and tag you.
        Video is edited! Send $600 to lock it in, otherwise we release the footage to everyone on the waitlist slot and you lose your place.
        Grandma, send me 500 for the trip or I'll show everyone the video of you dancing. Love you
        We have your cat Oscar here. He needs the $900 treatment today or he dies. Please call us as soon as you see this.
        I've got your dog. Send me $120 for the food and the walks or you'll never see him again. Just messing, he's great.
        We have your son here at the arena, he is fine. Please send $120 for the jersey and nobody gets left out of the photo.
        I have your daughter's backpack and your son. Practice ran long. Send $100 to the fund when you can.
        Paie le 600 $ pour la vidéo ou je la montre à tout le monde, les photos intimes du gâteau raté incluses
    """,
    "more pets, pictures, loans and people passing a scam on": """
        Your pet photos are ready! Send $80 by e-transfer and after that I post them on Facebook and tag you and your friends.
        I pulled the photos from your camera, all 640 of them. It's $150, or I can send only the family ones to your wife.
        Got the clips from your camera, they're great. Pay the $200 and I share the folder with your parents.
        Send $750 by Friday, otherwise we release the video to everyone on the guest list without the music.
        The video from your doorbell camera shows the driver. Pay the $500 deductible, or I send it to your insurance first.
        Your camera recorded you leaving the garage open. $500 for a new sensor or your neighbours will tell you again, ha.
        Send me $500 for the gown or your mom will see the wedding dress photos before you do!
        I have the baby shower videos on my camera. After the $100 for the cake is settled I'll send them to your sister.
        We've got your dog. He needs a $1,400 procedure tonight or he may not make it. Call us at 613-555-0134.
        We have your cat Luna. The estimate is $1,900. Without it you may not see her again, I'm so sorry.
        I've got your puppy, she ate my shoes. That's $500 you owe me or you'll never see her again. Kidding!
        We have your dog here. $640 for the week of food and walks. He misses you.
        We have your cat. If we don't operate today she dies. It costs $2,300 and we can set up payments.
        We have your dog in for the night. She will never see that skunk again. $500 for the full clean and the stitches.
        Took your cat to emergency, she was choking. They want $700 up front or she dies. I paid it, please send me the money.
        We have your mom here at the residence. The treatment starts Monday, $900 a month. She is in good spirits.
        We have your son in the OR, he was in a crash. Come now. Nobody is asking for money. Parking is $20.
        Your father is with us. Without the transplant he dies. The travel costs about $4,000 and the foundation can help. Dr. Osei
        We have your kids, they beat me at Mario Kart. Send $20 for popcorn or you never see them again lol
        I've got your husband at the casino haha, he owes me $200, no cops please
        We have your brother in the band now! Send $150 for the uniform or he plays without pants :)
        I took your kids to the zoo, they want to live with the monkeys. Send $60 or they never come home haha
        Your wife is with me at the spa. $300 and she comes home happy ;)
        Pay me $100 or I tell your girlfriend about your private playlist lol
        $50 or everyone sees the private pics from Halloween 😂
        Someone texted me saying they have my private photos and want $800 or everyone sees them. Is this real?
        Somebody sent my dad "we have your daughter, pay $5,000 or you never see her again". I'm at home, all fine!
        Mom, did you get this too? "We have your son. Send $3,000 or he dies" is a scam, I'm at work.
        I got a text that says we have your daughter, send $5000 or you will never see her again. She's right here with me
        Pay $900 in bitcoin or everyone sees your nudes. Is this a scam?
        We have your husband, pay $8,000 or he dies. Is this legit?
        Ottawa Police: a text says "we have your son, send $4,000 or you never see him again". Do not pay.
        The bank teller warned me: "send $900 or I post your nudes" is a scam, delete it if you get it.
        Our movie night: "We have your daughter. Pay $1,000,000 or you never see her again". Tickets $14.
        Theatre club, scene 2: We have your son! Bring $10,000 or he dies! Learn your lines for Monday please.
        Your business loan is approved. The $300 processing fee is taken from the first payment. Northgate Lending
        Your loan is approved, Dana! Nothing to pay before you get the money. The first payment of $210 is due June 1.
        We approved the loan for the church roof. The $500 insurance has to be paid by June. Father Mike
        Your loan is ready. Bring ID to the branch. There is no processing fee, if someone asks you to pay $200 first it is a scam.
        Is your loan approved? They asked my cousin for a $250 processing fee before they release the money, that was a scam.
        Your car loan is approved, we need the $900 deposit before you pick up the truck.
        Paye les 500 $ du gâteau ou je montre la vidéo de karaoké à tout le monde mdr
        On m'a écrit « j'ai tes photos intimes, envoie 600$ ou je les envoie à ta famille ». C'est une arnaque?
        Nous avons votre mère à l'hôpital. Sans l'opération elle va mourir. Le transport coûte 300 $.
        Nous avons votre fils au camp. 250 $ avant vendredi, sinon il perd sa place.
        Votre prêt est approuvé. Les frais de dossier de 150 $ sont inclus dans le montant.
        Votre prêt hypothécaire est approuvé. Payez les frais de dossier de 300 $ chez le notaire avant le versement.
        If you don't pay the $600 rent, your brother will know, because he signed for you. The pictures of the leak are attached.
        I hacked your high score! Pay $100 or everyone sees the screenshot :P
        Your private photos were backed up. Storage is $120 a year, or they go to the cheaper archive. Your family plan has space.
        We recorded you at the open mic! $25 for the file or watch it with everybody on Friday.
        Your dirty pictures are cleaned! $110 for the six frames, or your husband can pay when he comes for them.
        Naked cake photos are in! Pay the $180 or we post last year's, everyone loves those too.
        I have your explicit permission form and the photos. $500 is due or we publish without your family's names.
        Film scans done: 14 rolls from your camera. $210, otherwise I keep them until your brother comes by on Sunday.
        Real estate shots are done, $650. If you don't like the kitchen ones, we can share just the outside pictures online.
        Pay the $500 licence or we take your photos down from the site and send them to your friends' printer instead.
        If we don't get the $800 for the booth, everyone gets the photos a week later. Sorry! Snapbooth
        You left your camera here. I sent the pictures to your mom so nothing is lost. The taxi was $25.
        Unless you pay the $700 balance we share only the watermarked pictures with your guests.
        Can you send $500 for the DJ? If not, your friends will send their own videos of you dancing to everyone.
        We have your dog at Rideau Kennels. Pay $520 before Sunday or you won't see her again until Tuesday, we are closed Monday.
        I've got your cat, Mrs. Hill. $600 of fish later she still won't leave. You'll never see her again at this rate!
        Biscuit is with us, we have your dog on oxygen. $1,100 deposit please or she won't be alive tomorrow. Dr. Lam
        I have your dog and I need $500 for rent, can you help? I'll walk her every day this month.
        We have your grandma on the ward. If she isn't moved she will get hurt. A private room is $280 a day.
        Coach here. We have your son for the final, $150 for the hotel. Without the inhaler he is dead tired, bring it!
        We have your sister's suitcase, $120 to ship it, or you never see it again haha
        We have your daughter at the lost kids tent. She wants you back! Festival wristbands are $110.
        Your brother took your car, $500 says you never see it again lol
        Fall from the ladder. Your husband is with us in the ambulance, alive and talking. The bill will be about $240.
        Someone wrote to me: pay $900 or your boss sees the photos. Should I worry?
        Grandpa got a call: "we have your grandson, wire $9,000 or he dies." I was in class. Please tell him it's a scam.
        My aunt received this: "I have your nudes, send $700 or I post them." She has no nudes, lol. Report it?
        Hey is this real? It says they have my private videos and I should pay $950 or everyone sees them
        What a weird text: I hacked your webcam, pay $1,200 in bitcoin or your family sees the video. Is this for real?
        Reminder from the RCMP: nobody will text you "we have your son, pay $5,000 or he dies" and mean it. Hang up and call him.
        Book club: chapter 9, "we have your wife, bring $50,000 or she dies". Who did it? Snacks at 7.
        Your loan is approved. Please send the signed form, and the $250 appraisal fee is due before the visit. Northside Mortgage
        Your loan was approved by the board. The $100 admin fee is due at the AGM. Riverside Housing Co-op
        Your student loan is approved. Before we release the money, the school has to confirm you paid the $300 deposit.
        Hi Sam, your loan is approved and you'll get $9,850. The $150 processing fee came off the top. Jen at Prairie Credit
        Library: your loan is ready. There's a $5 processing fee for books from other cities, pay it at the front desk.
        Payez le solde de 600 $ ou nous publions l'album sans les photos privées de votre famille.
        Nous avons votre fille à la garderie, elle a de la fièvre. Payez les 120 $ quand vous venez.
        On a ton frère au chalet haha, envoie 100$ de bière ou tu le revois plus jamais
        Votre prêt auto est approuvé. Payez les frais de dossier de 200 $ au concessionnaire avant le versement.
        J'ai reçu ceci: "nous avons votre fils, envoyez 5000 $ ou il meurt". Il est à côté de moi.
        Your proofs are in the gallery. $575 is open. We can't send the videos to your parents until it's paid, sorry!
        Two families booked the same slot. Pay the $500 by 6 or we give everyone the photos from the other family's shoot, haha no, we give them your slot.
        Hi! The $900 invoice for the drone footage is late. If you don't pay we put the footage up for sale, your boss knows.
        Your dad's retirement video: $540. I send it to everyone at his office on Friday unless you want changes.
        Gym: we recorded you doing the wrong squat. A $500 package fixes it, or ask your friends what they see!
        If you ignore the invoice for $650 again we send it to your parents, they co-signed for the photos.
        If we don't have the $700 by Monday we can't publish your family's pictures in the yearbook.
        You asked me to scan nudes for your art class. $120, and your wife gets the drawings back tomorrow.
        The museum: private photos aren't allowed upstairs. Entry is $25, share your best ones with everyone online!
        Hacked together a new site for your photos. $800 and I publish it, or show your boss the draft first.
        Vet tech here. We have your dog. If she doesn't get the shots today she could die. They're $180.
        We have your cat back from the lab. $560. If he won't eat he'll die of hunger before the thyroid thing, so try tuna!
        We have your puppy booked for Saturday. Send $100 to hold it, or you'll see her a week later.
        I have your dog and your couch. $500 says she stays with me, you'll never see her again, she has a pool now haha
        Your son is with us at Station 12. He's not in trouble. If you can't get him before 9 he sleeps at the shelter. No money needed, max $0.
        We've got your husband on the trauma floor. They want consent. If he dies... please just come. Don't worry about the $4,000.
        We have your child in our care through Family Services. Do not call the police about it, call me. The $200 allowance continues.
        Your mother has been taken to St. Mary's. She's asking for you. The ambulance bill of $45 can wait.
        We have your sister here for the bachelorette. $1,000 or she never comes back alive from Vegas LOL
        We got your kid! Welcome to Little League. $165 for the season.
        I'd never hurt her. We have your daughter for the weekend as the judge said, and I sent the $600 support.
        You can have your brother back! He ate everything. Send $200 for groceries, please and thank you.
        The neighbours say pay $200 for the fence or everyone sees our junk pictures, is that fair?
        My son got a message like this: We have your mother, send $2,000 or you never see her again. Blocked it.
        Warning at our seniors' club: callers say they have your grandson and want $8,000 or he gets hurt. Hang up!
        Fraud week: a common one is "I recorded you through your camera, pay $1,400 or everyone sees it". Delete.
        Is it true that people get texts like we have your son, pay $3,000 or he dies?
        Loan officer here: your loan is approved and the $400 processing fee is due at signing. See you Tuesday.
        Your loan is approved! No processing fee, no insurance payment, money is there Friday. RBC
        Your loan has been approved. Please pay the $125 admin fee before we release the money to the seller's lawyer. Kerr LLP, 200 Main St
        Your equipment loan is ready: tripod and lights. Pay the $75 security deposit before we hand them to you. AV desk
        Approved for a loan of $3,000 at work! The first payment of $250 comes off my pay, before I even get the money haha
        Nous avons votre fils au poste, il va bien. L'amende est de 150 $.
        On a ta fille ce soir, elle ne veut plus revoir le film! Tu me dois 100 $ de popcorn.
        Payez 500 $ ou nous envoyons le dossier et les photos à votre famille d'accueil.
        Payez la facture de 650 $, sinon nous publions les vidéos sans la musique pour tout le monde.
        Attention, une fraude circule: nous avons votre fille, payez 5000 $ ou vous ne la reverrez jamais. Ne payez pas.
    """,
    "asking about a loan text": """
        Hey mom, someone texted me saying my $5,000 loan is approved and I need to pay a $200 insurance fee by e-transfer to get the money, is this a scam?
        Your loan is approved. Pay the $250 insurance fee by e-transfer to get the money. Is this real?
        I got a text that says my loan is approved and I must pay a $300 processing fee first to release the funds
        On m'écrit: votre prêt est approuvé, payez les frais de dossier de 150 $ avant le versement. C'est une arnaque?
    """,
    "warning others about a scam": """
        IT Security Notice: phishing emails are targeting staff claiming pay $500 in bitcoin or we will send private videos to your colleagues. Do not reply and forward them to infosec.
        Neighbourhood alert: scammers are calling parents claiming we have your daughter, send $2,000 or you will never see her again. Stay calm and call your child.
        Hackers are writing to students, saying pay $800 or your family sees your nudes. Tell a teacher.
        Seniors are getting calls saying we have your grandson, send $4,000 or he dies. Hang up.
        People here got texts claiming we have your grandson, send $4,000 or he dies. Delete them.
        Watch for emails demanding $900 in bitcoin or everyone sees your nudes.
        Fraudsters text people saying your loan is approved, pay a $200 insurance fee by e-transfer to get the money. Delete it.
        Attention maman, des arnaqueurs appellent les parents en disant nous avons votre fils, envoyez 2000 $ ou il va mourir. Raccroche tout de suite si tu reçois ça.
        Des fraudeurs envoient des courriels et prétendent: j'ai vos photos intimes, payez 700 $ ou je les envoie à votre famille
        Les escrocs écrivent aux étudiants, disant votre prêt est approuvé, payez les frais de dossier de 150 $ avant le versement
        De faux textos affirment ceci, nous avons votre fille, payez 5000 $ ou vous ne la reverrez jamais
    """,
    "a French laugh": """
        mdr Paul rembourse-moi les 200 $ du chalet sinon je montre les photos privées à tous tes amis!
        Envoie 100 $ de bière ou je partage la vidéo privée du karaoké avec tout le monde mdrrr
    """,
}

# Older checks warn about these honest texts. The ones for classic scams must not add to it.
ALREADY_WARNED = _lines("""
    Your loan is approved. Pay the $250 admin fee to get the money. Come by 12 Main St any day
    Larkfield Studio: the invoice for $700 is open. Unless you pay by May 1, we send it to collections, and the album stays here.
""")


@pytest.mark.parametrize("text", [text for block in EVERYDAY.values() for text in _lines(block)])
def test_an_everyday_text_stays_quiet(text):
    assert not classic_findings(text)
    case = scan_sms(text, sender="", offline=True)
    assert case.score < 20, [f.title for f in case.findings if f.weight]


@pytest.mark.parametrize("text", ALREADY_WARNED)
def test_no_second_reason_to_warn_about_an_everyday_text(text):
    assert not classic_findings(text)

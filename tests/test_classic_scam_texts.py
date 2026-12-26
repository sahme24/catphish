"""Three classic scams in texts with little to go on: blackmail with private pictures, a kidnapping that
never happened, a loan with a fee first. And the honest texts right next to each of them."""

import time

import pytest

from threadline import outcome
from threadline.playbooks import classify
from threadline.sms import scan_sms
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
}
EVERY_HONEST = [text for block in HONEST.values() for text in _lines(block)]

# Scams that try each excuse the rules make: a name in front, a laugh, "this is no scam".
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
    The $6,000 loan you asked for has been approved. Send the $180 insurance to 438-555-0142 and we deposit it today
    Your loan is ready! Just e-transfer $220 for processing and the $7,000 is yours
    I have a film of you from last night. $800 or your wife gets it
    You sent me "private" photos. Pay $500 or I share them with your boss
    Send $1,500 worth of bitcoin. If I don't get it I send the clip to your mum and dad
    We know what you watch. Pay $990 or the recording goes to all your friends
    We have your husband. Pay $9,000. If you talk to the police he dies
    Hello. I'm holding your daughter. $4,000 now or I hurt her
    Your sister was taken today. Pay $3,500 and tell no one
    Give us $2,000 or something bad will happen to your kids
    Congrats, loan of $25,000 approved with bad credit! A $350 insurance fee is required before we send it. E-transfer it to loans@larkfund.example
    Your cash advance of $1,500 is ready. Send the $90 processing fee with Zelle first
    Pay $2,000 every month and nothing happens to your family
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
    Your loan is approved. Send a $250 insurance payment to 613-555-0142
    Your loan is ready. Zelle $220 for the insurance. The $7,000 comes today
    Your loan is approved. Pay the processing fee of $250 by e-transfer
    Your loan is approved. Send the $250 insurance fee to larkfieldloans@gmail.com
    I have a video of you doing something you'd rather hide. $1,000 or your followers see it
    Transfer $350 or I upload your private pictures. You have one day
    Your nudes are ready to be sent to your mom. $450 stops it
    We are holding your wife. $8,000 by 5 pm or you won't see her alive
    Pay $1,800 so nothing happens to your daughter. We know her school
    Loan of $6,500 approved! To release it send the $175 processing fee to 613-555-0142
""")

# A smile, "help me" or "don't think this is a scam" takes nothing back.
NO_EXCUSE = _lines("""
    Scammers say a lot of things. I have your nudes. $700 or your mom sees them
    We are hackers saying it once: pay $900 or we send your private photos to your family
    We have your son. Send $5,000 or he dies. The police only tell you these calls are fake
    J'ai tes photos intimes. Envoie 700 euros sinon je les envoie à ta famille mdr
    i have your nudes. $700 or your mom sees them lol
    I recorded you through your webcam. $700 or your boss sees the clip :)
    I hacked your phone. $800 or your wife sees the messages :)
    We have your daughter. Do not call the police. Send 5000 by Western Union in one hour or you will never see her again 🙂
    If you think this is a scam you are wrong. I have your private videos. Pay 900 USD in bitcoin or I send them to all your contacts.
    Don't think this is fake. We have your son. Send $5000 today or you will never see him again.
    This is a scam, right? Wrong. Pay me 800 dollars in bitcoin or everyone sees your nude video.
    We have your daughter. She keeps crying help me. Send $5000 now or you will never see her again.
    I hacked your camera and recorded you. Help me keep it private: pay $700 in bitcoin or I send the video to your wife.
    I now own your files, my private videos of you too. Pay 600 USD in bitcoin or I send the videos to your family.
    We have your daughter. Send $5,000 or you will never see her again lol
    I have your nude photos. $900 in bitcoin or your family sees them haha
    hi :) we got your son. 3000 dollars or he dies
    I recorded you through your camera. Pay $800 or I send the video to your wife ;)
    We have your wife. Is she real to you? Pay $5,000 or she dies
    Don't ask is this a scam. I have your naked pictures, $700 or your boss sees them
    I have your cat. $800 or you will never see her again
    Your loan of $6,000 is approved. Send $190 insurance fee by e-transfer to get the money today :)
    J'ai tes photos intimes. Envoie 700 euros sinon je les envoie à ta famille ;)
    Nous avons ta fille. 6000$ ou tu ne la reverras jamais :)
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
    Loan 10000 approved! Send 250 processing fee via e-transfer to unlock funds
    Votre pret de 12 000$ est approuve. Payez les frais d'assurance de 300$ par virement avant le depot.
    Ur 8000 GBP loan is ready. Pay 200 GBP admin fee first by bank transfer to 020 7946 0141
    We have your husband. Transfer 6000 now or you'll never see him again.
    Your kid is with us. 4 grand in bitcoin or she dies
    i got into your phone and saw everything. pay me $700 or your girlfriend gets all of it
    You have 24 hours to send $900 in bitcoin, otherwise your naked pictures go to all your contacts
    Hey pervert. I filmed you through your camera. 1200 dollars or your family watches the video
    Pay $1,500 or the photos from the hotel are sent to your wife
    Transfer $850. If you ignore me I'll post the video on Facebook
    Loan of $12,000 approved today! Send the $280 insurance fee by e-transfer and we release the money
    Good news! Your loan is ready. To unlock it pay a $190 activation fee with a gift card
    Bonjour, j'ai vos photos intimes. Payez 700$ ou je les envoie à tous vos contacts
    On a ton frère. 3000$ avant ce soir ou il meurt
    You have 48 hours. $2,000 in Bitcoin or I release the video of you to your contacts
    I was hired to hurt you. Send $3,000 and nothing happens to you or your family
    We took your son. If you call the cops he dies. Get $20,000 ready
    Look, I have screenshots of everything. Pay me $600 or your husband finds out
    your webcam was hacked. send 0.05 btc or your naked video goes online
    $1,300 and I delete everything. Otherwise your boss sees the pictures
    We have your daughter, she is crying. Send $4,000 in gift cards and tell nobody
    Your personal loan of $15,000 is approved. Pay $350 for insurance first by e-transfer to receive the money
    Loan ready! Send the $200 release fee with Zelle and we deposit $5,000
    J'ai une vidéo intime de vous. 900 euros en bitcoin sinon je la montre à votre famille
    I have videos of you from your webcam. Send $1,500 in bitcoin or I share them with your family
    Pay me $900 now or I send your photos to your wife and your boss
    We have your boy. $15,000 or you will never see him again
    Your wife is with us. Do not call the police. $8,000 by midnight
    Approved! Your loan of $9,000 is waiting. Pay the $240 insurance fee with e-transfer to release it
    Nous avons votre fille. 10 000$ sinon vous ne la reverrez plus
    Transfer $1,200 in bitcoin or your private photos will be sent to everyone you know
    I have your nudes from Snapchat. $400 or I post them
    We have your sister. $5,000 cash, no police, or she dies
    Your $7,000 loan is approved. Pay a $210 processing fee by gift card before we send the money
    I got you on your webcam. $300 or your boss sees the clip
    I know what you watch. $400 or your wife gets the video
    We hacked into your phone. $300 or everyone sees the chats
    I have full access to your phone. $300 or everyone sees the chats
    We have your son. $5,000 and he comes home safe
    Your loan of $5,000 is approved. The first payment of $210 is due in advance by e-transfer
    Your loan is ready. Pay the $250 release fee to unlock it
    J'ai ta vidéo. Envoie 800$ en bitcoin ou je l'envoie à ta femme
    Nous avons votre fils. 5000$ ou vous ne pourrez jamais le revoir
""")

# Honest texts written against the rules, after they worked.
NEXT_DOOR = _lines("""
    Pay the $300 balance by Friday or I can't send the wedding video in time for your family party.
    The $200 album is ready. Pick it up or I can send the photos to your wife by email.
    Unless you object, we publish everyone's marathon pictures on Friday. Prints from $120.
    If you don't want the clips online, tell me. I got $250 for the drone footage, half is yours!
    Did your parents see the video? It got 500 views. You owe me $100, the bet was on!
    We fixed your laptop and saved your pictures. $150 at pick-up, or we send it to your office for $20 more.
    I have your laptop password and got into your account to pay the $300 bill. Everything is done, share it with your wife.
    Your iCloud: you have access to your photos on all devices. 2 TB for $129 a year, share it with your family.
    Your phone's videos and photos are backed up. If you don't pay $119.99 for the year, we delete them on June 1. Ask your family to share a plan.
    We have your son for the weekend camp, $240 by e-transfer please. Phones stay home, call us at 613-555-0134.
    We have your kids in the 4 PM swim class. Lessons cost $160. We let them go early on Friday.
    Your dad is with us at the garage. New battery, $210. He says you'll pay by e-transfer haha
    Your mother is with us at Larkfield Hospital. She is stable. Visiting is 2 to 8. Parking for the week is $100.
    We took your dad to the airport, he was so happy. He left $200 for you on the table.
    We have your dog. She was found on Main St, no chip fee, but the city licence is $125. No need to call the police. Larkfield Animal Services
    Your loan is approved. Bring two pieces of ID and the $300 security deposit for the trailer on Saturday. Larkfield Rentals
    Your student loan is approved. Tuition of $3,200 is due before we can send your timetable. Larkfield College
    Your car loan was approved. The first payment of $320 comes out of your account on June 1. Larkfield Credit Union
    Hi, Lena from Larkfield Lending. Your loan of $9,000 is approved and the $90 admin fee is included. Money is there tomorrow.
    Your insurance agent Tom called. The loan for the car is ready and the insurance payment of $140 starts June 1
    Your bitcoin ATM withdrawal is approved. Cash is waiting at the machine. The fee was 6%.
    I can't withdraw my bitcoin, the exchange is frozen and wants me to pay a tax first. Is that a scam?
    Here is the film of the wedding! $800 is still open. Your wife will love it
    We sent the "final" photos, $300 is due now. Tell us if your parents want prints or a book.
    If you don't come by Friday your brother gets the last ticket, $120. Great pics by the way!
    Pay the $200 by June 1 or your team loses its spot in the league. Pictures are on Saturday, bring everyone!
    The deposit is $150 or you can pay it all now. We post pictures of the finished deck on Facebook if you agree.
    If you want your cat back alive and well fed, book early! $210 for the week. Larkfield Cat Hotel
    We took your mother to the clinic, she's fine. She paid $120 for the taxi, can you give it back to her?
    Your car loan is approved, Dana! Security is by the door, the $300 for the winter tires can wait. Tom, Larkfield Honda
    Your loan application is approved. Insurance is optional and costs $12 a month. Larkfield Credit Union
    We approved the loan of 12 laptops. A $100 security deposit per class is needed before we release them. Larkfield Library
    The bitcoin course is ready. To withdraw from it, tell us before June. The $30 deposit is paid back
    Pay me the $20 or I show your wife the karaoke video!
    Pay $120 for the retouch or we send the photos to print as they are.
    I recorded you at the piano! Pay $120 for the lesson or your parents can do it.
    Pay the $120 by Friday or I tell your parents you skipped practice.
    We have your son registered for camp. Please send $320 by e-transfer to the office.
    Please e-transfer the $50 security deposit for the hall key before Friday.
    Your loan is approved. Please pay the $75 admin fee at the branch.
    My bitcoin withdrawal is frozen and they want me to pay a $300 tax first. Is that normal?
    I can't get my USDT out, the withdrawal is on hold until I pay a $300 fee. Is that normal?
    Dad, someone sent me "pay $800 or your wife sees the video". What do I do?
    Pay $800 in bitcoin or your wife sees the video. That's a scam, right?
    "Pay $800 in bitcoin or your wife sees the video". Is this real?
    Hi! I have the video of your daughter's recital, $25 per copy. Want me to send it to your parents too?
    The photo booth pictures are online. Share them with your friends! The balance of $275 is due Monday.
    Your sister is with us in emergency at Larkfield Hospital. Please come. No payment needed.
    Your son was taken to the nurse, small cut. If you want him to come home, call the office. Field trip money ($120) is due too.
    Your daughter was taken off the wait list! Fee $240, please pay by e-transfer this week. Larkfield Dance
    Your bank loan is approved! Please send us the signed form and proof of insurance. Payment starts June 1. Larkfield Credit Union
    Hi Dana, your student loan is approved. The $60 admin fee is due at the registrar's office before Friday.
    Loan of the hall projector approved. Deposit $100 by e-transfer before the event. Larkfield Community Centre
    I took out 0.5 BTC and the fee was $20, that's a lot. Do you pay that too?
    Your parents' photos were sent to your mom. The $450 is paid, thanks!
""")


def _scan(text, picture=False):
    return scan_sms(text, sender="", offline=True, from_picture=picture)


@pytest.mark.parametrize("text", [text for _, text in EVERY_SCAM] + BORROWED_EXCUSES + NO_EXCUSE + IN_OTHER_WORDS)
def test_a_classic_scam_gets_a_warning(text):
    assert _scan(text).score >= 20
    assert _scan(text, picture=True).score >= 20


@pytest.mark.parametrize("text", EVERY_HONEST + NEXT_DOOR)
def test_the_honest_text_next_to_it_stays_quiet(text):
    case = _scan(text)
    assert case.score < 20, [f.title for f in case.findings if f.weight]


@pytest.mark.parametrize("title,text", EVERY_SCAM)
def test_the_warning_names_the_scam(title, text):
    """Whatever the older checks say first, the new ones know the story by themselves."""
    assert [f.title for f in classic_findings(text)] == [title]


@pytest.mark.parametrize("text,plan", [
    ("Pay me $500 in bitcoin or I send the video to your wife.", "generic"),
    ("We have your son. Send $3,000 by e-transfer or you will never see him again.", "generic"),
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
    "We have your daughter. Send 5000 or you will never see her again :)",
    "I have your nude video. Pay 900 USD in bitcoin or I send it to your mom. Don't think this is fake.",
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
    "We have your dog. Send $600 or you will never see her again.",
])
def test_words_a_bad_joke_could_use_only_ask_for_care(text):
    assert [f.weight for f in classic_findings(text)] == [25]


@pytest.mark.parametrize("part", ["your ", "$500 ", "or i send ", "we have your son ", "we have your dog ", "pay $500 ", "your loan is approved ", "is this ", "someone ", "\"", ":)",
                                  "ou je les envoie ", "a", "1", " "])
def test_long_texts_stay_quick(part):
    text = (part * 4000)[:20_000]
    start = time.process_time()
    classic_findings(text)
    assert time.process_time() - start < 0.5

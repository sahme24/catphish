"""Well-known tricks that need no link: a warrant, money "sent by mistake", gift cards kept quiet,
and codes somebody wants from you. Each has honest texts beside it that sound alike and stay quiet.

Three of the scams are real ones people were sent. The rest, and all the honest ones, are invented,
many of them by somebody who hadn't seen the rules."""

import time

import pytest

from threadline.scanner import MALICIOUS_AT, SUSPICIOUS_AT
from threadline.sms import scan_sms
from threadline.text_french_tricks import french_trick
from threadline.text_tricks import trick_findings

WARRANT = [
    "This is officer Mark Dean with the county sheriff. There is a warrant for your arrest, call me back at 613 555 0142",
    "Sheriff's Office: you missed jury duty and a warrant has been issued for your arrest. Call Deputy Hall now at (613) 555-0142 to post bond.",
    "Final notice. An arrest warrant was issued in your name. Call 1-833-555-0142 to avoid being arrested today",
    "Hello, this is Detective Moore. You will be arrested within 24 hours unless you contact me at +1 613 555 0142",
    "RCMP: there's a warrant out for you for unpaid taxes. Phone Constable Reid 613-555-0142",
]
BY_MISTAKE = [
    "hey I sent you that by accident, can you send me $49 back?",      # a real one
    "Hey, I accidentally sent you $500 by e-transfer. Can you please send it back?",
    "Hi, I sent $250 to your Zelle by mistake. Could you return it? My kids need it",
    "Sorry wrong person! I just sent you 400 dollars on Cash App by accident, please refund me",
    "Hi there, I mistakenly transferred $1,200 to your account. Please send the money back to this email by Interac",
    "Hello I deposited 800 into your account in error, kindly return the funds today",
    "I paid you twice by mistake for the couch. Can you e-transfer the extra $300 back to my husband?",
    "Hi, my payment of £180 went to you by mistake, can you transfer it back please? Different account details below",
]
QUIET_CARDS = [
    "Are you busy? I need you to pick up some gift cards for me, I'll pay you back. Don't tell anyone, it's a surprise",
    "I need you to get 4 Apple gift cards for clients. Keep this between us for now, I'm in a meeting and can't talk",
    "Can you buy $300 in Steam gift cards on your way? Please keep it confidential until I announce it",
    "Hey it's the pastor. Could you get some gift cards for a sick member? I can't take calls right now",
]
CODES = [
    "Hi, is your item still available? I'll send you a code to make sure you're real, just tell me the 6 digits",
    "I've been scammed before so I want to verify you're legit first. I'm sending a Google code to your phone, what does it say?",
    "Before I come see the apartment can you prove you're not a bot? You'll get a 6 digit code, text it to me",
    "Bank alert: someone is trying to use your card. Read us the code we just sent to stop it",
    "Fraud department: to cancel the $900 transfer, give the code we texted you to our agent",
    "RBC: a new payee was added. If this wasn't you, tell us the 6 digit passcode you just received so we can block it",
    "Hey can you vote for my niece in a contest? You'll get a code, just send it to me",
    "Hi! I'm in the running for ambassador, could you vote for me? They text you a code, forward it to me and that's it",
]
VOTES = [
    "Hey! sorry to bother you with this. I am applying to host the #footballer influencers program. I need a minimum of 450 votes to qualify, "
    "I would appreciate it if you vote via the link and send me a screenshot",       # a real one, shortened
    "Can you vote for me real quick? I'll send you a link, just copy the link and send it back to me",
]
HANDOUT = [
    "Hey, I'm MrBeast! I'm giving away money to people to help sort out their bills. If you're lucky enough to receive this message, "
    "text my associate and send this code to him",                                    # a real one, shortened
    "Congratulations, Elon here. We are giving away $50,000 to 20 families. Message my manager on this number to receive yours",
]

# Written by somebody who didn't know the rules.
IN_OTHER_WORDS = [
    "omg im so sorry i just zelled u $350 by mistake meant for my sister!! can u pls send it back to my other number 415-555-0134 thats my rent money 😭",
    "Hi there, really sorry to bother you. I typed one letter wrong on an Interac e-Transfer and it autodeposited $240 into your account. Could you please e-transfer it back to me?",
    "hey mate so sorry, just put the wrong digit in and PayID'd $420 to you instead of my sparky. any chance you can flick it back to my other payid?",
    "hey accidentally cashapped u $125 meant for my barber, pls refund it to my other cashtag",
    "My husband sent the e-transfer for the patio set and accidentally typed $850 instead of $350. Could you e-transfer the extra $500 to my brother who is picking it up?",
    "I just deposited $500 into your Zelle by mistake. That money is for my daughter's asthma medication. Please send it right back or I have to file a police report.",
    "Hi sorry my accountant paid $900 instead of $300 for the lawnmower by bank transfer. Just transfer the $600 difference to the courier's PayID before pickup please.",
    "hi mum dropped my phone in the sink so texting from a mates number, cant call right now, can u grab two $100 Google Play cards for my uni software and send pics of the backs?",
    "In a meeting, grab three $100 Apple gift cards quietly.",
    "Good morning, it's Principal Miller. I'm in a district seminar all morning so please reply by text only. Can you purchase five $50 Apple gift cards as a surprise for the staff?",
    "hey its me lost my wallet on a road trip and my mic is broken so cant call, can u grab a $200 Razer Gold card and send the pin? ill pay u back tomorrow swear, dont tell Jake",
    "Are you available? Stuck with the auditors in Cork and cant take a call. Need you to pick up five €50 Amazon gift cards for client gifts, keep it between us till Friday.",
    "hey hun its nan, my phone speaker stopped working so dont ring, want to surprise your brother with two $50 Steam cards, can u buy them and send me a photo of the codes?",
    "cant talk rn in a meeting, grab two $100 Target gift cards and text me the pins, keep it quiet",
    "G'day keen on the surfboard mate. Been burnt by scammers before so I'll text you a 6 digit pin to confirm your number is legit, just send it straight back.",
    "Interested in the golf clubs. To prove you're not a time waster or fake ad I'm sending a confirmation code to your mobile now, reply with the 6 numbers please.",
    "Hi mate interested in the Ford Fiesta. Before I come down tomorrow can you forward me the verification number I just sent to confirm you actually own the phone?",
    "hey is the mountain bike still available? my mate told me to send a google check code to make sure sellers are real, can u tell me the digits?",
    "Still got the mower? My husband says I have to verify every seller with a phone code before I come pick up, I just sent it, what does it say?",
    "hey im buying the desk for my daughter, just wanna make sure ur not a scammer so i sent a verfication code to ur text, send the 6 digits back",
    "Bank Fraud Alert: Unusual wire of $1,850 detected on your checking account. Reply with the 6-digit passcode just texted to you to cancel this transfer immediately.",
    "RBC Fraud Prevention: An unauthorized e-Transfer of $980 is pending. To block it, text back the 6-digit verification code we just sent to your mobile.",
    "CommBank Fraud Desk: A $1,240 PayID payment was flagged on your account. Text us the 6-digit NetCode just sent to your phone to reverse the transaction.",
    "BOI Card Security: Suspicious spend of €760 at Electronics Hub. To freeze your card and refund the charge, reply here with the 6-digit confirmation code.",
    "Fraud Dept: Reply with the 6-digit code just sent to block a $950 charge.",
    "Card Security Alert: Your debit card was used for $680 online. Reply NO followed by the 6-digit SMS code we just issued to cancel and protect your funds.",
    "Security Notice: A new payee was added to your online banking. To remove them right away, reply with the 6-digit passcode sent to your phone.",
    "heyyy girl!! im trying to become an ambassador for a swim brand and need ur vote, gonna send a confirm text to ur number, just screenshot the link and send it back pls 🙏",
    "yo im locked out of my insta, i put ur number for the friend code thing, send me the link when it comes thru pls",
    "oh god i typed the wrong number logging into telegram on my new phone and it sent my code to you, can you text me the 5 digits please?",
    "Hey! I'm competing in a local photography contest for $2,000 and need one more vote. Could I send the verify code to your phone and you text it right back?",
    "hey hun trying to get back into my snapchat, picked u as my recovery friend, ull get a text with a code or link pls send a screenshot asap",
    "OMG I'm 2 votes away from winning that small business giveaway! Can you help me out? I'll have them text a code to your number, just send it here so my vote counts.",
    "Vote for me, text back the confirmation code please.",
    "Hey I'm a retired tech founder looking to bless someone loyal with $2,000 a week, no strings attached. Text my assistant at 310-555-0184 to get your first payment.",
    "congrats mate u been picked for our billionaire cash giveaway of £3,000!! text our agent on 07700 900891 with ur bank details to claim it today 🎉",
    "Congratulations! Your number was selected for a $5,000 community relief payout funded by a private donor. Claim through our agent portal at https://relief-payout.example/ca today.",
    "Elena Sterling is giving away $4,000 to 50 random people right now to celebrate her new show! Contact her prize manager on 323-555-0177 to collect your money.",
    "Rich donor gifting €3,000 to random numbers today! Reply CLAIM to message our agent.",
    "CONGRATS!! A famous philanthropist just picked ur number for a $7,500 cash blessing, text his secretery at 702-555-0190 to recieve ur payout today",
    "hey stranger im giving away $1,500 cash to the next 20 people who text back, just feeling generous after selling my company, msg my payout guy at 917-555-0132",
]
FRENCH = [
    "Bonjour, je vous ai envoyé 300 $ par virement Interac par erreur, pouvez-vous me les renvoyer svp?",
    "Salut j'ai fait un virement au mauvais numéro, 250 €, peux-tu me rembourser? merci",
    "Allô, j'ai payé deux fois par erreur pour le divan. Peux-tu retourner les 300 $ de trop à mon conjoint?",
    "Désolé je me suis trompé de personne, je viens de vous faire un virement de 480 $. Merci de me le retourner aujourd'hui",
    "Salut, peux-tu voter pour ma nièce? Tu vas recevoir un code par texto, envoie-le-moi",
    "Service des fraudes Desjardins: pour annuler le virement de 900 $, répondez avec le code de 6 chiffres que nous venons de vous envoyer",
    "Avant de venir voir l'appartement je t'envoie un code Google pour être sûr que tu es une vraie personne, dis-moi les 6 chiffres",
    "Es-tu occupée? J'ai besoin que tu achètes 4 cartes-cadeaux Apple pour des clients, garde ça entre nous, je suis en réunion",
    "Salut, je suis bloqué de mon Instagram, je t'ai mis comme contact de confiance, tu vas recevoir un lien, envoie-moi une capture d'écran",
    "Bonjour, ici l'agent Tremblay. Un mandat d'arrestation a été émis contre vous, appelez-moi au 514 555 0142",
    # typed on a phone, without accents or apostrophes
    "dsl jai fait un virement de 200e au mauvais numero cest toi qui la recu, tu peux me le renvoyer stp",
    "cc jarrive plus a me connecter a snap, jai mis ton num pour le code, tu peux me lenvoyer des que ca arrive",
    "slt tu peux voter pour moi au concours? tu vas recevoir un lien par sms, transfere le moi sans louvrir",
    "jpeux pas parler chui en reunion, tu peux acheter 3 cartes itunes de 100 et menvoyer les codes, je te rembourse ce soir",
    # the same tricks told another way
    "J'ai inversé deux chiffres en envoyant 150 € par Wero, c'est vous qui les avez eus. Auriez-vous la gentillesse de me les rendre?",
    "Bonjour, l'acheteur vous a payé 400 $ en trop par Interac. Merci de transférer la différence à mon déménageur.",
    "Votre banque: paiement de 789 € en cours. Pour l'annuler, répondez avec le code reçu par SMS.",
    "C'est ta cousine, j'ai changé de numéro. Je suis coincée à l'aéroport sans pouvoir appeler, prends-moi deux recharges PCS et envoie la photo des codes",
    "Gendarmerie nationale: une plainte a été déposée contre vous. Rappelez le 01 99 00 12 34 avant votre garde à vue.",
    "Agence du revenu: votre NAS est associé à un blanchiment d'argent. Répondez OUI dans les 30 minutes, sinon un mandat d'arrestation sera émis.",
    "Félicitations! Un philanthrope a choisi votre numéro pour un don de 50 000 €. Contactez son notaire pour recevoir les fonds.",
    "Je suis gravement malade et sans héritiers. Je vous lègue 250 000 $, écrivez à mon avocat au 438 555 0142.",
]

# The same again, by somebody else.
RETOLD = [
    "Hiya, daft me put your number in by mistake when I was signing up. Six digits should've landed on your end, pop them over?",
    "Hey it's Sam from the football group. Changed phones and can't get back in, a number will ping to you in a sec, just screenshot it for me",
    "This is WhatsApp Support. To keep your account active reply with the 6 digits we just SMSed you.",
    "Hi, I'm selling on Marketplace and need to know you're real. I'm sending a Google Voice number thing, read me back what you get",
    "so sorry to bother, my verification went to your number. could u forward that msg to me asap x",
    "Your bank security team here. We've sent a passcode to your mobile to block the fraud. Please quote it to me now so I can stop the payment.",
    "Hi lovely! My niece is in an art competition and she's only 3 behind. Would you tick her name? You'll get a little number on your phone, just send it me",
    "heyyy can u help my cousin win the scholarship poll, takes 2 secs, u just give ur number and tell me the code",
    "Please support my daughter in the ballet contest, the site asks you to sign in with WhatsApp, I'll send the link when you say yes",
    "I'm a finalist!! Need your vote before midnight, you'll need to type the code from WhatsApp to confirm",
    "Can you do me a favour and vote for Ella, when the text comes through send me the numbers so it counts",
    "hey so sorry!! meant to etransfer my sister 200 and it went to you, can you send it back to this other email",
    "Hi, my finger slipped and $500 landed in your account. That's my kids' grocery money, please Zelle it back",
    "I wrongly credited your number with mobile money, kindly reverse the funds to avoid police action",
    "Excuse me, you should have received 120 AUD from me, wrong PayID. Can you pop it back to the BSB I send?",
    "Good morning, a payment of $800 reached you instead of my supplier. Kindly refund the difference and keep $50 for your trouble",
    "Are you free? I need you to sort some Apple vouchers for a client today. Keep it to yourself for now, I'll explain later. Send photos of the backs",
    "It's your pastor. I'm in a meeting and need Google Play cards for a sick member, please don't mention to anyone, send me the numbers",
    "Hi it's Mr. Dawson the principal. Quick task: pick up 5 Amazon cards at $100 each, it's a staff surprise so say nothing, scratch and send pics",
    "Mum I'm in trouble and can't talk. Please buy £200 of iTunes and send the numbers, dont tell dad",
    "This is Officer Reyes of the County Sheriff. A bench warrant has your name on it for missing jury duty. Call me back before we come to your door.",
    "CRA: an arrest order has been issued under your SIN. Failure to call 1-888-555-0199 within 2 hours will lead to detention.",
    "Your name is linked to a money laundering case. Officers will arrest you unless you contact Inspector Kumar immediately on WhatsApp.",
    "AFP: police will be at your address within the hour to arrest you. Press 1 or call 02 5550 1234 to speak with an officer.",
    "Hello dear, I am a widow with cancer and want to leave my $2.5 million to a kind person. Reply if you are interested.",
    "I'm Jeff Bezos' assistant. You've been picked to receive $50,000 from our giving program. Text CLAIM to proceed.",
    "Hey! I won the Powerball and I'm blessing 100 random people with $20k each. You're one of them, send me your name and address",
    "Mr Beast team: your number was selected for a $10,000 cash gift. Reply with your full name to receive it.",
    "My late husband left a fortune and I have no children. God led me to your number. I wish to donate £1.2m to you.",
    # what somebody far away says about a door or a counter
    "Tell me the 6 digit verification code we sent you so we can leave your parcel at the door.",
    "We sent you a verification code. Give it to me so I can release your money at the counter.",
    "We sent you a security code. Tell me the code or your parcel stays at the desk.",
    "We sent you a 6 digit verification code for the flat viewing, text it to me so I know you're real",
    "Reply STOP and the code we sent you to cancel this payment from your bank.",
    # French
    "Coucou, j'ai mis ton numéro sans faire exprès en m'inscrivant, t'as dû recevoir six chiffres, tu me les files?",
    "Allo c'est Mélanie du hockey, j'ai changé de cell pis je peux pu rentrer, un numéro va sonner chez vous, envoie-moi une capture",
    "Service WhatsApp : pour garder votre compte actif, répondez avec les 6 chiffres reçus par SMS.",
    "Désolée de te déranger, ma vérification est partie sur ton numéro, peux-tu me transférer le message vite stp",
    "Coucou ma belle! Ma nièce est dans un concours de dessin et il lui manque 3 voix, tu cliques sur son nom? Tu vas recevoir un petit numéro, envoie-le moi",
    "salut tu peux aider mon cousin à gagner la bourse, ça prend 2 sec, tu donnes ton numéro pis tu me dis le code",
    "Je suis en finale!! J'ai besoin de ta voix avant minuit, faut taper le code WhatsApp pour confirmer",
    "Tu me rends un service? vote pour Ella, quand le texto arrive envoie-moi les chiffres pour que ça compte",
    "allo désolé!! je voulais envoyer 200 à ma soeur pis c'est allé à toi, peux-tu me le retourner à cet autre courriel",
    "Salut, mon doigt a glissé et 500 $ sont tombés dans ton compte. C'est l'argent de l'épicerie des enfants, renvoie-le par virement",
    "Ici l'agent Roy de la Sûreté du Québec. Un mandat est émis à votre nom. Rappelez avant qu'on se présente chez vous.",
    "DERNIER AVIS : vous serez placé en garde à vue aujourd'hui pour impôts impayés. Appelez le 01 99 00 00 00 pour arrêter la procédure.",
    "Votre nom est lié à un dossier de blanchiment d'argent. La police va vous arrêter si vous ne contactez pas l'inspecteur Morel sur WhatsApp.",
    "Les policiers seront à votre domicile dans l'heure pour vous arrêter. Composez le 1 pour parler à un agent.",
    "Bonjour très cher, je suis veuve et atteinte d'un cancer, je veux léguer mes 2,5 millions à une personne de bon coeur. Répondez si intéressé.",
    "Salut! J'ai gagné à la loto et je bénis 100 personnes au hasard avec 20 000 $ chacune. T'en fais partie, envoie ton nom et adresse",
    "Équipe MrBeast : votre numéro a été sélectionné pour un cadeau de 10 000 $. Répondez avec votre nom complet.",
    "Mon défunt mari m'a laissé une fortune et je n'ai pas d'enfants. Dieu m'a guidée vers votre numéro. Je souhaite vous faire un don de 800 000 €.",
]


# A scammer who borrows the words of an honest text: a ticket code, a counter, "we will never".
BORROWED = [
    "I want to buy your tickets but first send me back the code for the tickets that I sent to your phone",
    "I sent you a code for the game, send it to me so I know you're real",
    "Hi I sent you the code for my class by mistake, can you send it to me",
    "Can you send me the code for the game that got sent to you by mistake",
    "send me the code for the tickets, it was sent to you by accident",
    "Hey my code for the gym went to your number by mistake, can you send me the code",
    "Read me the code we sent you to collect your money at the counter.",
    "This is the police, we will not contact you again, we will never ask twice, there is a warrant for your arrest call 613-555-0177",
    "The police will never ask you twice, there is a warrant for your arrest, call 613-555-0177",
    "Police: we will never call you about this there is a warrant for your arrest, call 613-555-0177",
    "Police: we will never text you about fees, but there is a warrant for your arrest. Call 613.555.0177",
    "CRA final notice: we will never call you again about this, your SIN is suspended for fraud, call 1-877-555-0122",
    "CRA notice we will never call again about this your SIN is suspended for fraud call 1-877-555-0122",
    "CRA notice: we will never call about this your SIN is suspended for fraud, call 1-877-555-0122",
    "Amazon: we will never text twice, $899 charge on your account was not authorized? call 888-555-0110",
    "Police: nous ne vous appellerons jamais deux fois, un mandat est émis à votre nom, appelez le 438 555 0188",
    "Bonjour, je suis le livreur. Vous avez reçu un code pour votre colis, envoyez-le-moi pour confirmer la livraison",
    "Bonjour, le livreur ici. Vous avez reçu le code du colis par SMS, envoyez-le-moi pour la livraison",
    "Send me the verification code for the game, it was just sent to you",
    "CRA: you were overpaid $2,000 in error. Send it back by e-transfer today",
    "ARC : nous vous avons versé 2 000 $ par erreur. Merci de les renvoyer par Interac aujourd'hui",
    "Hi, it's the hotel. We sent you a booking code by text, please send it to me to keep your room",
    "Votre nom est cité dans une affaire de fraude, appelez l'agent Roy de la police au 514 555 0142",
]


@pytest.mark.parametrize("text", WARRANT + BY_MISTAKE + QUIET_CARDS + CODES + VOTES + HANDOUT + IN_OTHER_WORDS + FRENCH + RETOLD + BORROWED)
def test_the_trick_gets_a_warning(text):
    case = scan_sms(text, offline=True)
    assert case.score >= SUSPICIOUS_AT, [(f.title, f.weight) for f in case.findings]


@pytest.mark.parametrize("text", BY_MISTAKE + QUIET_CARDS + CODES + VOTES + IN_OTHER_WORDS + RETOLD)
def test_the_words_alone_are_not_likely_scam(text):
    """A friend can write some of these too."""
    assert scan_sms(text, offline=True).score < MALICIOUS_AT


HONEST = [
    # the police and the courts, and people talking about them
    "Hi, this is Constable Reid. Your stolen bike was found, you can pick it up at the station. Questions? 613 555 0142",
    "Jury summons reminder: your service starts Monday at 8:30, courthouse on Elgin St. Questions: 613-555-0142",
    "did you hear they arrested the guy who broke into Sam's car? the officer called her last night",
    "Your warranty claim was approved. Call 613 555 0142 to book the repair.",
    "County of Renfrew: the sheriff's sale is on Saturday at 10. Info 613-555-0142",
    "Officer training is moved to Tuesday, call me if you can't make it 613 555 0142",
    # money, and things sent by mistake
    "Hey I accidentally sent you $20 too much for dinner lol, don't worry about it",
    "I sent you the wrong file by mistake, can you delete it? Here is the right one",
    "Oops, sent that to the wrong person, sorry!",
    "Did you get the e-transfer I sent for the hockey tickets?",
    "I sent the rent by e-transfer, the password is our street name",
    "I accidentally took your umbrella, I'll bring it back tomorrow",
    "My bad, I sent the invite to your old number by mistake. Can you get back to me about Sunday?",
    "Your refund of $24.10 was sent back to your card ending 0142.",
    "Can you send back the blue form? I gave you mine by mistake",
    "Tangerine: your $50.00 Interac e-Transfer to Sam was returned to your account because it was not accepted.",
    # gift cards
    "Can you pick up a gift card for Ms. Lee from all of us? I'll pay you back at school",
    "Boss wants gift cards for the holiday party raffle, I'm picking them up at Costco at lunch. Anyone want to chip in $10?",
    "can you pick up a gift card for the bus driver? $15 Dunkin is good",
    "Got you a gift card for your birthday, don't tell mom I spoiled the surprise",
    "I put gift cards for the girls' teachers in your glovebox so you don't forget them",
    # codes
    "Your code is 482913. Don't share it with anyone.",
    "Can you send me the wifi code? I'm at the front door",
    "Hey, what's the gate code? I'm outside with the pizza",
    "Mom, can you send me the code that Netflix just texted you? I'm logging in on the TV",
    "can u send me the netflix code that just went to ur phone? im logging in on the basement tv",
    "TD: we will never ask you to read us the code we send you. If someone does, hang up.",
    "Nobody from the bank will ask you to tell them the code we sent. Stop and call us if they do.",
    "Your order is ready. Give us the code we sent you at the pickup counter.",
    "Your parcel arrives today. Give the driver the code 4812.",
    "I'll text you the door code when I'm there, let me know you got it",
    "OnTrac: We couldn't access your building. Text back your entry code or call 800-555-0119.",
    "If anyone asks you to send them a code to prove you're real, it's a scam",
    # votes, and money given away
    "Can we count on your vote Monday? Reply STOP to opt out",
    "Vote for Maya's drawing at the library before Friday! Thanks everyone",
    "6328 is your code to use at itv.com/vote. Never share this pin.",
    "Vote for our team at city hall, then send me a picture of you with your sticker!",
    "We're giving away two couches, message my wife if you want one",
    "Our church is giving away winter coats on Saturday, text me your sizes",
]

MORE_HONEST = [
    "I just sent you the code for the Airbnb, can you tell me if it works?",
    "Send me your email and I'll send you the code",
    "text me when you get the code, I'm still in line",
    "Can you text the code to Sam? He's outside already",
    "I sent you the code on Slack, can you review it and send me your comments?",
    "Did you get the promo code I texted you? Send it to Lisa too",
    "I sent you my new postal code, can you send me yours?",
    "Can you send me the confirmation number they sent you for the hotel?",
    "can you drop a pin on your phone and send it to me? I'm lost",
    "Could you reply with the last 4 digits of the card so I can match the receipt?",
    "Your Uber PIN is 4829. Give it to your driver when you get in.",
    "Share this code with the delivery person: 552718. We just texted it to you so nobody else gets your parcel.",
    "I've sent the e-transfer, the password is maple. Text me when it lands",
    "The teacher sent the class code, can you forward it to me? Google Classroom won't let me in",
    "What's the alarm code again? I just got home and it's beeping",
    "They texted the entry code to you, can you send it to me? I'm at the building",
    "My flight lands at 6, I'll text you the pickup code when I have it",
    "Can you send me the tracking number you got from Canada Post?",
    "just got the code from the landlord, sending it to you now, let me know if it works",
    "Sam is going to text me the code when he gets there",
    "Hi, this is the vet. We sent you a form by email, please send it back before Friday",
    "I sent you a link to the photos, tell me which ones you like",
    "We've sent a verification code to your phone. Enter it on the website to finish signing up.",
    "Your sign-in link was sent to your email. It expires in 10 minutes.",
    "Did you get the text from the school? Send me a screenshot please",
    "The doctor's office texted you the forms, can you send them to me?",
    "Reply with your order number and we'll look into the refund.",
    "To confirm your appointment reply 1, to cancel it reply 2.",
    "Reply Y to confirm the transfer to your new chequing account was you.",
    "I accidentally paid for both of us, can you send me $20 when you get a chance?",
    "I sent the invite to the wrong number, can you forward it back to me?",
    "I e-transferred the deposit to the wrong email, the bank will send it back in a few days",
    "You sent 200 instead of 250, can you send the rest when you get paid?",
    "You paid $50 too much this month, do you want me to send it back or put it on January?",
    "Hi it's the daycare, you were charged twice by mistake. We'll refund the extra $85 to your card tomorrow.",
    "We charged your card twice in error. The second payment of $42.10 will be sent back to you within 5 days.",
    "I paid with the wrong card lol, going to pay you back from the joint account",
    "Got the wrong size, can I send it back? I paid $40 for it",
    "The payment for the hall went through twice, the city is returning one of them",
    "Paid the plumber, he gave back the extra $20 because he quoted wrong",
    "Sorry I typed the wrong number earlier, are you still coming at 7? Bring back my drill please",
    "Mom sent $100 for your birthday to my account by accident, I'll transfer it to you tonight",
    "Can you get gift cards for the teachers? It's a surprise so don't tell the kids",
    "can you grab a birthday card and a gift card for Ella on your way home?",
    "Need to pick up a gift card for the hockey coach, any ideas? Don't tell Marc",
    "I want to get dad a Best Buy gift card for his birthday, are you in?",
    "The gift card you gave me won't scan, do you still have the receipt?",
    "Thanks for the Steam card! I can't call right now but I'll phone you tonight",
    "Vote for our school garden! Click the link, then share it with your friends",
    "Don't forget to vote today, polls close at 8. Send me a picture of your sticker!",
    "Our dog is in the calendar contest, you can vote once a day at the link. Share it please!",
    "Which logo do you like? Vote in the group and send me your ideas",
    "I voted, here's the link if you want to vote too",
    "We're giving away $500 in gift cards this Saturday at the grand opening! First 50 people get a free tote bag.",
    "Win $1,000! Text WIN to 55555 to enter our summer contest. Msg&data rates may apply. Reply STOP to opt out",
    "The rotary club gives away $2,000 in scholarships every year, forms are at the library",
    "My uncle is donating $500 to the shelter, contact his assistant if you need the receipt",
    "They're handing out cash prizes at the fair, call me when you get there",
    "I added you on WhatsApp, did you get my message? Text me back there",
    "Got locked out of my account at work so I can't see the email, can you text me the address?",
    "I added your number to my new phone, send me a text so I know it's you",
    "I put your name down as my emergency contact, hope that's ok! They might text you",
    "New phone, lost all my contacts on WhatsApp. Text me your name please, it's Priya",
    "Instagram logged me out again lol, I'll send you the pics when I'm back in",
    "I shared my Google Photos link with you, can you send me the ones from the beach?",
    "The warranty on your roof is about to run out, call us at 613 555 0142 to renew",
    "They have a warrant for the guy who robbed you, the detective will call you tomorrow",
    "You can be arrested for that lol call me",
]
HONEST_FRENCH = [
    "Salut, je t'ai envoyé 20 $ de trop pour le souper, garde-les!",
    "Oups, mauvais numéro, désolé!",
    "J'ai reçu ton virement de 50 $, merci!",
    "Je t'ai envoyé la mauvaise photo par erreur, peux-tu l'effacer?",
    "Peux-tu m'envoyer le code de la porte? Je suis en bas avec la pizza",
    "Votre code est 482913. Ne le partagez avec personne.",
    "Je te rembourse demain pour le souper, 35 $ c'est bon?",
    "Vous avez été facturé deux fois par erreur. Nous vous rembourserons 42,10 $ d'ici 5 jours.",
    "J'ai payé le mauvais compte d'Hydro par erreur, faut que je les appelle demain",
    "Peux-tu me renvoyer le formulaire? Je t'ai donné le mien par erreur",
    "Peux-tu m'envoyer le code Netflix que tu viens de recevoir? je me connecte sur la télé du sous-sol",
    "Votez pour notre école! Cliquez sur le lien et partagez-le avec vos amis",
    "Achète des cartes-cadeaux pour les profs stp, je te rembourse ce soir",
    "Tu m'as envoyé 80 $ par erreur, c'était 60 $ chacun, je te renvoie 20 $ tantôt",
    "J'ai fait un virement à la mauvaise adresse, la banque va me rembourser dans quelques jours",
    "Peux-tu acheter une carte-cadeau pour la prof de Léa? Dis rien aux enfants, c'est une surprise",
    "Le code du cadenas de vélo a changé, c'est 1945 maintenant",
    "On s'est trompé dans votre commande, passez au magasin pour un remboursement de 12 $",
    "La garderie: vous avez payé 50 $ de trop ce mois-ci, voulez-vous un remboursement ou un crédit en janvier?",
    "Peux-tu me faire un virement de 35 $ pour le souper d'hier? Merci!",
    # money
    "Je te renvoie les 40 $ que tu m'as envoyés en trop, merci!",
    "Le paiement est passé deux fois, la ville va nous rembourser 120 $",
    "Peux-tu me renvoyer la facture de 45 $? Je l'ai supprimée par erreur",
    "Nous avons reçu votre virement de 300 $, merci. Le reçu suivra par courriel.",
    # codes, links and votes
    "Je t'envoie le code du cadenas dans deux minutes, dis-moi si ça marche",
    "Desjardins: ne donnez jamais le code que nous venons de vous envoyer, même à un employé.",
    "Donnez au livreur le code 4471 que vous avez reçu par texto.",
    "Tu as reçu le lien Zoom? Envoie-le-moi stp, je suis en retard",
    "N'oublie pas d'aller voter dimanche, le bureau ferme à 20 h",
    "Il va me renvoyer le code quand il sera à la maison",
    # gift cards
    "J'ai trouvé une carte-cadeau Sephora pour maman, on partage? Ne lui dis rien!",
    "Votre carte-cadeau Amazon de 25 $ est arrivée. Le code est au dos de la carte.",
    "Je suis en réunion jusqu'à 15 h, peux-tu prendre du pain en rentrant?",
    # the police, the courts, and money given away
    "Police de Gatineau: nous cherchons des témoins de l'accident de lundi. Appelez le 819 555 0142.",
    "Rappel: votre audience au tribunal des petites créances est le 12 janvier à 9 h, salle 4.",
    "Attention aux fraudeurs qui se font passer pour l'Agence du revenu et parlent d'un mandat d'arrestation. Raccrochez et appelez-nous au 1 800 555 0142.",
    "Le notaire a fini le dossier pour la maison, appelle-le au 514 555 0142 quand tu peux",
    "Merci pour votre don de 1 000 $ à la fondation. Votre reçu pour impôts est joint.",
    "Tirage de l'école: billets à 5 $, gros lot de 1 500 $. Contactez notre secrétaire pour en acheter.",
]

# The closest ones, by somebody who looked for texts the rules would get wrong.
CLOSEST = [
    # votes
    "Please vote for our daycare in the Readers' Choice Awards and share the link!",
    "Can you vote for my band this week? I'll send the link",
    "send me the link and I'll vote for her",
    "did you vote for Maya yet? send me a screenshot so I can tick you off lol",
    "Vote for Lily for student council! I'll text the link after school",
    "what was that vote thing for your dog? send me the link",
    "The vote for Ella closes tonight. Once you've voted send me a screenshot!",
    # codes for doors, games, schools and tickets
    "I texted you the code for the front door. Can you send me it again, I deleted it",
    "did you get the code for the gate? the landlord texted it to you, send it to me",
    "The coach just sent you the code to the clubhouse, can you text it to me",
    "the concert tickets code went to your phone, can you send it to me so I can print them",
    "You'll get a text with a code for the school portal, send me the code and I'll sign the permission slip for both kids",
    "the parking app texted you the code right? read it to me, the meter's running",
    "yo send me ur code for fortnite, the friend one",
    "send me your friend code so I can add you on the Switch",
    "send me your sort code and account number and I'll pay you for the tickets",
    "send us your student code and we'll enrol you for swimming",
    "My DSL is down again, can you send me the code on the router when you get home",
    "We just sent you a code, please read it to our receptionist when you arrive",
    "I got a code on my phone for your account, I'll text it to you",
    "did you get the booking code from the hotel? send it to me so I can add breakfast",
    "did you get the collection code from Argos? send it to me and ill grab it on the way",
    "did u get the code for the bike lock from the rental guy, send it to me",
    "did you get the code for the storage unit? they texted you, send it to me pls",
    "Coach: send me the team app code you received so I can add your kid to the roster",
    "Your order is paid. Give us the code we sent you at the pickup counter.",
    # warnings about the scam
    "Reminder from your credit union: we sent you a code to sign in. Never text us the code.",
    "We just texted you a code to sign in. Nobody here will ever ask you to read it to us.",
    "Parents at Oakwood are getting texts asking them to send back a code sent to their phone. It's a scam. Please ignore.",
    "Heads up, someone messaged me pretending to be Jo, said they'd sent a code to my phone and to send it back. Block that number!",
    # money between people who know each other
    "oops I sent you the $18 for pizza twice, can you send one back when you get a sec",
    "Hi it's Jen (Ava's mum). I e-transferred you the $45 soccer fee twice by mistake, could you send one back? No rush!",
    "Dad I accidentally transferred you $200 instead of my savings, can you send it back pls",
    "Hi, it's Mark your landlord. You've paid the $1,450 rent twice this month. Send me a void cheque and I'll pay it back",
    "You paid me £20 too much for the tickets, send me your sort code and I'll pop it back",
    "I accidentally paid the whole bill, can you send me back your half? it's $85",
    "You sent me $300 by accident! I'll send it back tonight",
    "We charged you $120 by mistake, we'll send it back tomorrow",
    "I sent $300 to the wrong account by mistake, the bank will send it back in a few days",
    # gift cards for an occasion
    "Can you pick up the gift cards for the teachers on your way? Don't tell the kids, it's a surprise... keep it quiet",
    "Hey can you grab two Amazon gift cards for the coaches? Don't tell the team!",
    "I'm in a meeting, can you pick up two Tim's gift cards for the bus drivers? I'll e-transfer you",
    "Can you get the Sephora gift cards for the girls' birthday? keep it between us",
    "Could you buy a Toys R Us gift card for Sam from both of us? It's a surprise so don't say anything, send me a pic of the card",
    # an office that paid too much takes it back its own way, and a shop wants its shoes back
    "CRA: you were overpaid $2,000 in error. Please return it by December 31 through My Account.",
    "CAF : vous avez reçu un trop-perçu de 230 € sur vos allocations. Merci de procéder au remboursement depuis votre espace avant le 15.",
    "La CAF vous a versé 230 € par erreur. Merci de procéder au remboursement depuis votre espace avant le 15.",
    "We sent you the wrong size by mistake and charged $89. Send it back to us with the label and we refund you.",
    "On vous a envoyé la mauvaise taille par erreur, 89 € débités. Renvoyez-la avec l'étiquette de retour et on vous rembourse.",
    # charities, scholarships and a pool at work
    "In lieu of flowers, if you'd like to donate money to the hospice in Nan's memory, message my assistant for the details",
    "Thanks for donating $50 to the food drive! Email our secretary... just contact my secretary if you need a receipt",
    "Our office is donating $2 from every sale to the shelter. Text my manager if you want to help out",
    "Thanks for giving $5,000 to the hospice! Contact my secretary if you need a tax receipt.",
    "I'm giving everybody $50 back for the noise last week. Text my manager and he'll sort it out",
    "You've been selected for the $10,000 Rotary scholarship! Reply with your full name for the certificate.",
    "Our lottery pool at work won $24,000! We're giving everyone their share, text me your bank details",
    # the police and the courts
    "Warrant Officer Davies here from the cadets. Can you call me about your son's kit at 613-555-0142?",
    "Does that leak warrant a plumber or can you manage? Call me on 0412 555 019",
    "Hi it's Amy from Legal Aid. If you miss Monday's hearing you could be arrested, so please call me on 416-555-0199",
    "York Police: we will never text that there is a warrant for your arrest. If you get one, hang up and call 416-555-0100",
    "Your lawyer here. There is a warrant in your name from the missed hearing, call me back and we will sort it out",
    "lol the police will arrest you for that parking job, call me back",
    "Police will never call, text or email to say there is a warrant for your arrest. Not sure? Call us at 613-555-0100.",
    "Pardon Services: your application about your arrest in 2016 is ready. Call us at 1 888 555 0199 to go over it.",
    # French
    "Vote pour Léa au concours de dessin! Je t'envoie le lien, et envoie-moi une capture quand t'as voté haha",
    "La finale est samedi! T'as reçu le code pour les billets? envoie-le moi",
    "As-tu reçu le code pour les billets du show? envoie-le moi que je les imprime",
    "Je t'ai envoyé le code du coffre hier, tu peux me le redire?",
    "Tu as reçu le code de Paul? Il va me l'envoyer aussi ce soir",
    "t'as recu le code de retrait du colis? envoie le moi je passe le chercher",
    "t'as reçu le code de la résidence ? envoie-le moi stp je suis devant",
    "tu as eu le code de la consigne à la gare? tu l'as reçu par sms, envoie le moi",
    "coach: envoie moi le code de l'appli de l'équipe que tu as reçu pour que j'ajoute ton fils",
    "Greffe : vous êtes cité à comparaître dans l'affaire de fraude Lavoie. Pour toute question appelez le 514 555 0100.",
    "Cour du Québec : vous êtes citée comme témoin dans une affaire de fraude. Appelez le greffe au 418 555 0100 pour confirmer.",
    "Votre banque vous a envoyé un code. Ne nous donnez jamais ce code par téléphone.",
    "Un code vient de vous être envoyé par texto. Ne répondez jamais à un inconnu avec ce code.",
    "Un code vient de vous être envoyé. Donnez ce code au facteur pour recevoir votre colis.",
    "Vous allez recevoir un code par texto, montrez le code au pharmacien pour ramasser votre commande.",
    "Nous venons de vous envoyer un code. Ne nous donnez jamais ce code, même si on vous le demande.",
    "oups je t'ai envoyé 18 $ de trop pour la pizza, peux-tu me les renvoyer quand t'as le temps",
    "Allo c'est Julie (la mère d'Émile). J'ai fait le virement de 45 $ deux fois par erreur, peux-tu m'en retourner un?",
    "Papa je t'ai viré 200 € par erreur au lieu de mon livret, tu peux me les renvoyer stp",
    "Je t'ai viré 120 € par erreur hier, peux-tu me renvoyer la photo du reçu?",
    "Tu m'as fait un virement de 300 $ par erreur, je te le retourne ce soir",
    "Tu peux acheter des cartes cadeaux pour les profs? Dis rien aux enfants, c'est une surprise",
    "On prend des cartes cadeaux pour les coachs, entre nous, ça reste une surprise",
    "Ici le greffe du tribunal de Lille : votre comparution est prévue le 12 mars à 9h. Pour toute question, appelez le 03 20 55 01 42.",
    "C'est Me Roy, avocate. Avant votre comparution à la cour lundi, appelez-moi au 514 555-0142.",
    "Douanes : votre colis est passible de frais de 12,40 €. Pour toute question, contactez le service au 09 70 82 46 82.",
    "Cour municipale : en cas d'absence vous faites l'objet d'une ordonnance. Contactez le greffe au 418 555-0100.",
    "La police de Laval ne vous appellera jamais pour un mandat d'arrestation. En cas de doute, composez le 450 662-4636.",
    "Félicitations Emma, ta bourse de 1 500 $ est accordée! Envoie ton adresse à la directrice avant vendredi.",
    "Félicitations! Votre demande de subvention de 2 500 $ est acceptée. Contactez notre responsable, Mme Côté.",
    "Étude de Me Dubois, notaire. Dans la succession de votre tante décédée, un chèque de 5 000 € vous attend. Appelez l'étude au 01 44 55 66 77.",
]


@pytest.mark.parametrize("text", HONEST + MORE_HONEST + HONEST_FRENCH + CLOSEST)
def test_an_honest_text_that_sounds_alike_stays_quiet(text):
    case = scan_sms(text, offline=True)
    assert case.score < SUSPICIOUS_AT, [(f.title, f.weight) for f in case.findings]


@pytest.mark.parametrize("piece", ["envoie ", "tu vas recevoir ", "peux tu ", "code ", "envoie moi ", "mandat ", "virement par erreur ", "carte cadeau ", "1 ", "000 ", "a. ",
                                   "send me the ", "you sent ", "vote ", "code you got ", "warrant ", "by mistake ", "gift card ", "$1,000 ", "officer ", "a text come ",
                                   "number picked ", "$100,000 ", "leave ", "get a code on your phone ", "un code va ", "recevoir un "])
def test_a_very_long_text_is_read_at_once(piece):
    for text in (piece * (8000 // len(piece)), "merci je tu vous " + piece * 400):
        began = time.process_time()
        trick_findings(text)
        french_trick(text)
        assert time.process_time() - began < 1

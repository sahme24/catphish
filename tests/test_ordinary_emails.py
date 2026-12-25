"""What shops, schools, offices and families write that sounds a little like a scam email. None of it may get a warning in
a screenshot, whether the mail app is in the picture or not. All messages are invented."""

import pytest

from threadline.sms import scan_sms


def _mail(body: str) -> str:
    return f"9:41\n< Inbox\nLarkfield Office 9:41 AM\nTo: Jordan Reyes >\n\nA note\n\n{body}"


def _gmail(body: str) -> str:
    return f"9:41\n<\nA note Inbox\nLarkfield Office 3 hours ago\nto me v\n{body}\nReply Reply all Forward"


def _outlook(body: str) -> str:
    return f"9:41\n<\nA note\nLarkfield Office\n9:14 AM\nTo: You\n{body}\nReply all Forward"


APPS = pytest.mark.parametrize("app", [_mail, _gmail, _outlook, str], ids=["Mail", "Gmail", "Outlook", "only the message"])

ENGLISH = [
    "Our arts council grant cheque covers the entire event. Keep $150 for hall rental and send the rest to the youth orchestra as agreed.",
    "I got the rebate cheque from the power company. Keep $40 for your share of the bill and send me the difference when you have a minute.",
    "The deposit cleared this morning. Retain 10% for repairs and refund the balance to the tenant once the inspection is done.",
    "Welcome to the crew! We won't send a check to buy equipment. Your supervisor will issue boots on your first day at the site.",
    "Grandma put a check in the mail for your birthday. Your job is to cover the groceries on Saturday. Dad will bring dessert.",
    "Please submit a 12-word caption with your photograph by Friday. The yearbook club will check the spelling.",
    "Please send a twelve-word description of your favourite book for our library display.",
    "Enter your 12 words in alphabetical order on the spelling worksheet. Bring it on Thursday.",
    "Please confirm your 12-word slogan before we print the shirts. Last year's logo is attached for reference.",
    "On your Ledger itself, verify your recovery phrase with the Recovery Check app. Our staff will never ask for a copy.",
    "Our newsletter covers wallet safety this week. One message said \"enter your recovery phrase to continue\". Delete emails that say that.",
    "Your refund for the replacement ink is on its way. For the separate printer setup, use Quick Assist with our technician on Tuesday. Questions? "
    "Call 416-555-0137.",
    "The old travel account is now closed and your refund was credited yesterday. Open TeamViewer for our scheduled printer service. IT desk "
    "613-555-0123.",
    "Our small business workshop starts at noon. Use Quick Assist for help with the projector. The afternoon topic is unauthorized withdrawals. "
    "Registration 604-555-0132.",
    "Join us for coffee and quick support with your phone. We can also answer questions about the parking refund. 604-555-0109.",
    "Your laptop had a virus and we removed it. Call 416-555-0143 as soon as possible if the fan still rattles after collection.",
    "Your work computer is infected and we blocked it from the office network. Call the internal help desk at 416-555-0131 immediately and leave it on.",
    "The computer you dropped off was not infected. Call us right away at 613-555-0123 if you need to collect it before lunch.",
    "Please don't restart the lab computer before your session. If your computer shows a malware warning, call our school office at 604-555-0115.",
    "Please enter your date of birth and health card number in the patient portal before you arrive.",
    "To transfer a prescription, provide your insurance card number and date of birth to the pharmacist when you come in.",
    "For new hires: enter your social insurance number and banking details in the employee portal by the Tuesday before payday.",
    "Please provide your card number and CVV on the ballot terminal at the desk. We'll email a tax receipt separately.",
    "Please verify your card number and PIN at the cash machine before attempting another payment. You can visit any branch during opening hours.",
    "Jordan, submit your routing number and date of birth in the payroll portal so we can process your direct deposit.",
    "Our security talk is on Friday at 2. Never reply with your card number or PIN. If a message asks you to provide your card number and PIN, report it.",
    "Use your email password to open the invoice archive in the staff intranet. The old archive will stay read-only until Friday.",
    "Log in with your company credentials to complete the annual security course, otherwise VPN access is paused until the course is done.",
    "To open the attachment, use the existing email password. This is the encrypted copy I sent from the office a minute ago.",
    "Your password expires Friday. For now you can keep using your current password to sign in. The change prompt will appear on Friday.",
    "Please reset your password in the staff portal next time you sign in. Your current password remains valid until midnight.",
    "Please pay $15 for refundable travel insurance when you check out. Event staff will release the funds collected for the food bank on Monday.",
    "The buyer paid for the team trailer yesterday. Please pay $60 for insurance before taking it on the road.",
    "You'll pay $35 in refundable key deposits at the office. When you return the keys, we'll release your payment.",
    "Got your deposit, thanks! Can you send another $30 for the gas on Sunday?",
    "Pay $20 for the museum ticket and insurance at the office. The PTA will release funds from its bursary on Monday.",
    "If you're booking a different week, you can avoid Airbnb fees by booking direct on our own site. There's also a bank transfer option for repeat "
    "guests.",
    "We never ask guests to skip Airbnb fees. We'll only use e-transfer to refund the key deposit for direct bookings.",
    "The lesson compares how sellers avoid eBay fees. The part on bank transfer security is on page 5.",
    "You may be arrested if you skip the hearing. To avoid further action in a separate civil matter, pay the $100 filing fee before noon.",
    "Could you send $40 in gift cards to the kids for their birthdays? Theo likes the local bookshop.",
    "Could you send $25 in gift cards for the raffle table? Please leave the cards sealed and bring them to practice.",
    "Our cloud storage is almost full. Please update your folder list and move old videos to the archive by June 4.",
    "Update your backup settings before Sunday. Old cloud backups will be deleted during the migration. Shared folders are unaffected.",
    "The shared cloud album is getting full. Could you update your storage settings when you get a chance?",
    "Your mailbox is full. Please contact the building office so we can empty the parcel locker. Keep your mailbox key handy.",
    "Your invoice is paid. If you need to cancel Thursday's cleaning, call 604-555-0106 at least a day ahead.",
    "We couldn't process your May payment. Review it under Billing in the Harbour Fitness app or at reception.",
    "The $140 deposit for your room came through. If you didn't request the accessible shower, call 604-555-0111 to change rooms.",
    "New sign-in from your new phone. If this wasn't you, sign in to your account through our banking app and review your activity.",
    "I'll send you a cheque for $200. Keep $50 for gas and use the rest for groceries.",
    "Your refund cheque for $84.20 is in the mail. Keep this email for your records.",
    "The band gets a cheque at the door. Keep the receipt and send the rest of the forms to Sam.",
    "Write down your 24-word recovery phrase and keep it somewhere safe. Never share your recovery phrase with anyone.",
    "Nobody from our team will ask you to verify your recovery phrase.",
    "Our technician can connect with TeamViewer on Monday to set up the printer. There is no charge. Questions? 613-555-0144.",
    "Never let a caller talk you into installing AnyDesk to get a refund. Call us at 1-800-555-0144 if that happens.",
    "Your laptop is ready. It had a virus, which we removed. Call 613-555-0144 to arrange a pickup.",
    "We will never ask you to confirm your PIN or card number by email.",
    "To pay by phone, enter your account number and then your card number.",
    "Please provide your passport number and card details at check-in.",
    "Update your card details and billing address in the app.",
    "Sign in with your email and password to see your invoice.",
    "Sign in with your work account to open the document.",
    "All staff: log in with your network credentials by 5 PM to finish the training.",
    "The PDF statement is protected. Its password is the last four digits of your phone number.",
    "Pay the $50 refundable deposit to hold the hall. You get the money back after the party.",
    "Lift insurance is $20. Pay it with the form, and we collect the money on Monday.",
    "Avoid the service fee: pay your bill by e-transfer or at your bank.",
    "An officer will visit the school on Friday. Pay $5 for pizza or bring your own lunch.",
    "In this week's news: the city says drivers who skip the $50 fine could be arrested.",
    "I'll send $25 in gift cards to the winners of the raffle.",
    "You can pay up to $100 of your order with gift cards.",
    "Hi Jordan,\n\nWelcome to the team! For payroll, please send your SIN and your bank details to our office, or bring them on Monday.",
    "Welcome, Jordan!\n\nBefore your first payday, enter your bank routing number and your date of birth in the payroll app.",
]
FRENCH = [
    "J'ai reçu le chèque du propriétaire. Gardez 40 $ pour la peinture et envoyez le reste à Camille quand vous aurez le temps.",
    "Entrez les 12 mots de la semaine dans les cases du cahier. Apportez le cahier lundi.",
    "Confirmez votre slogan de 12 mots avant mercredi pour l'impression des affiches du tournoi.",
    "Votre remboursement pour le câble a été fait. Téléchargez TeamViewer avant notre rendez-vous pour l'imprimante. Le bureau répond au 514-555-0111.",
    "Pour la paie de juin, fournissez votre numéro d'assurance sociale et vos coordonnées bancaires dans le portail des employés.",
    "Veuillez entrer le numéro de votre carte et votre NIP au terminal du stationnement pour confirmer le paiement.",
    "Pour votre consultation, confirmez votre date de naissance au comptoir et apportez votre carte d'assurance maladie.",
    "Pour consulter votre facture, ouvrez le portail municipal avec votre mot de passe courriel habituel.",
    "Payez 25 $ pour l'assurance remboursable avant de prendre la caravane. Le trésorier doit libérer les fonds mardi.",
    "Pour éviter les frais Airbnb, réservez sur le site du gîte. Vous pourrez régler par virement sur place.",
    "Un mandat d'arrêt a été délivré dans un autre dossier. Pour éviter des frais de retard, payez 30 $ au greffe avant vendredi.",
    "Pouvez-vous payer 30 $ en cartes-cadeaux au comptoir et régler les taxes par carte de débit?",
    "Pour l'anniversaire de Nora, peux-tu envoyer 35 $ en cartes cadeaux à ta sœur? Elle va s'occuper du gâteau.",
    "Votre stockage cloud est saturé. Dernier avis avant le ménage des dossiers partagés. Pensez à déplacer les photos de l'équipe.",
    "Votre boîte est presque pleine. Archivez quelques conversations pour continuer à recevoir des courriels.",
    "Le paiement de 75 $ est reçu. Pour annuler le rendez-vous de jeudi, appelez le 514-555-0199.",
    "Votre colis est retenu car il manque le numéro d'appartement. Mettez votre adresse à jour sur https://livraisonsorme.example.",
    "Une connexion a été effectuée depuis un nouvel appareil. Si ce n'était pas vous, utilisez l'application de la caisse pour vérifier l'activité.",
    "N'envoyez jamais votre numéro de carte ou votre NIP par courriel. Présentez cette carte au guichet pour obtenir un nouveau NIP.",
    "Le chèque est arrivé. Tu peux garder les clés du local jusqu'à vendredi. Marie les reprendra après la réunion.",
    "Peux-tu confirmer le nombre de personnes pour le souper? On garde la petite salle si vous êtes moins de dix.",
]


def _check(text: str):
    case = scan_sms(text, offline=True, from_picture=True)
    return case.score, {f.title: f.weight for f in case.findings if f.weight}


@APPS
@pytest.mark.parametrize("message", ENGLISH + FRENCH)
def test_no_warning(app, message):
    score, why = _check(app(message))
    assert score < 20, why


# What a mail service writes when your mailbox fills up, and the same words with what only the fake ones want.
FULL = [
    "Your mailbox has reached 90% of its space. Sign in to webmail to delete older messages, or move large files to your computer.",
    "Your mailbox is almost full (47 GB of 50 GB). Please move older emails to the archive folder. After that, sending is blocked until there is room.",
    "Your storage is 92% full. You've used 13.8 GB of your 15 GB of free storage across Google Drive, Gmail, and Google Photos. "
    "Without room, you won't be able to send or receive emails.",
]


@APPS
@pytest.mark.parametrize("notice", FULL)
def test_a_real_notice_about_a_full_mailbox(app, notice):
    score, why = _check(app(notice))
    assert score < 20, why
    assert _check(app(f"{notice} Click below to verify your account and keep your mailbox."))[0] >= 20

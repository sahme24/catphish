"""Common scam emails in a screenshot, and the ordinary emails that use the same words.
All messages are invented."""

import time

import pytest

from threadline.email_tricks import WANTS_DETAILS, email_tricks
from threadline.sms import scan_sms

MAILBOX = "Says something is wrong with your mailbox"
BILL = "A bill with a number to call"
SOLD = "A bill for computer protection or crypto"
HELD = "Money that waits until you do something"
HACKED = "Says it hacked you"
CLOUD = "Says your cloud storage is ending"
CHEQUE = "A job that starts with a cheque"
CALL_US = "Something is wrong, and a number to call"
SHARED = "An alarm hidden in a shared file"
WALLET = "Wants you to verify a crypto wallet"
NOT_YOURS = "Crypto that isn't yours"
NAMELESS = "Doesn't use your name"
WON = "Prize you didn't enter for"
SAME = "Lets you keep a password that runs out"
CARDS = "Wants money in gift cards or crypto"
PASS_ON = "A cheque, and money you should send on"
VOICEMAIL = "Wants your email password to show you a message"
VIRUS = "Says your device has a virus"
JOB_FEE = "A job that costs money first"


def _mail(message: str, subject: str = "Notice", name: str = "Dana Reyes") -> str:
    return f"14:32 ul >\n\n< Inbox nN vv\n{name} 9:41 AM\nTo: Jordan Reyes >\n\n{subject}\n\n{message}"


def _gmail(message: str, subject: str = "Notice", name: str = "Dana Reyes") -> str:
    return (f"21:50 ul >\n\n< EH UM\n\n{subject} wW\n\nInbox\n\n{name} 3 hours ago qj\ntome v\n\n{message}\n\n"
            "S Reply S Reply all @ Forward")


APPS = pytest.mark.parametrize("app", [_mail, _gmail], ids=["Mail", "Gmail"])

SCAMS = [
    (MAILBOX, "You have 7 pending messages that could not be delivered to your inbox because of a storage error. Release them below."),
    (MAILBOX, "jordan@homepost.example has stopped receiving new messages. Review your settings to fix this."),
    (MAILBOX, "Incoming emails are on hold. The server couldn't synchronize them. RELEASE MESSAGES"),
    (MAILBOX, "Your email account will be deactivated in 24 hours. Click below to keep using it."),
    (MAILBOX, "Your webmail is out of date and will be closed today. Upgrade now to avoid losing your messages."),
    (MAILBOX, "Your mailbox is 98% full. Add more storage for free to go on receiving emails."),
    (MAILBOX, "Please confirm ownership of jordan@homepost.example to go on using it. Do not ignore this note."),
    (MAILBOX, "Your email password expires on 16 January. Please continue with verification to go on."),
    (MAILBOX, "To continue using jordan@homepost.example, please verify that this is your email address."),
    (MAILBOX, "Your webmail account requires an update. To help fight spam, validate your mailbox today."),
    (MAILBOX, "Domain ownership validation for homepost.example. Press the button to verify."),
    (MAILBOX, "You have [11] unapproved emails. This was a system delay. Release pending messages to your inbox."),
    (MAILBOX, "Your email account has been flagged as spam and will be disconnected from sending and receiving messages. Click below to stop this."),
    (MAILBOX, "Email verification is required to go on. VERIFY MY EMAIL"),
    (WANTS_DETAILS, "Your account is on hold.\n\nHello,\n\nWe're having some trouble with your current billing information. Update your payment details."),
    (WANTS_DETAILS, "Dear Customer,\n\nWe're having some trouble with your billing information. Please update your payment details below."),
    (WANTS_DETAILS, "Dear member,\n\nWe found unusual activity in your online banking and had to suspend it. Click here to confirm your identity."),
    (WANTS_DETAILS, "Hi jordan@homepost.example,\n\nYour membership is on hold because your payment was declined. UPDATE ACCOUNT NOW"),
    (WANTS_DETAILS, "Dear user, all your crypto assets are on lock because your account is not verified. Click the link below to verify your wallet."),
    (WANTS_DETAILS, "Dear customer,\n\nYour Netflix subscription has expired. Click here to update your payment details."),
    (CALL_US, "We blocked a suspicious sign-in to your account. If this wasn't you, call +1 (888) 555-0141 now."),
    (BILL, "Payment confirmation\nA payment of $536.00 to Larkfield Ltd was made.\nIf you want to cancel it, call our billing desk: +1 (888) 555-0141"),
    (BILL, "Invoice Number: F7W-2320\n$899.99 USD will be charged today.\nDidn't authorize this? Contact us at +1 805 555 0166 for a refund."),
    (SOLD, "Your Norton 360 plan was renewed. Order ID NT-44975. Total: $433.00. It will show on your statement in 24 hours."),
    (SOLD, "Geek Squad renewal\nYour auto-renewal went through. Amount charged: 299.97. Thank you for staying with us."),
    (HELD, "You have received $750.00 USD, pending. There is a problem crediting your account because it is not a business user. Expand your "
           "account to a business account to receive it."),
    (HELD, "A payment of $600.00 was sent to you by a buyer. Your profile is limited to receiving personal payments. Ask the buyer to send "
           "an additional $300 to lift the limit."),
    (HACKED, "You've been hacked. | now own your photos, videos and passwords.\nA few months ago | gained full access to your devices."),
    (HACKED, "Without you noticing, | installed a trojan on your computer and have been tracking your online activity. Your password was easy."),
    (CLOUD, "URGENT: your cloud storage is full! Upgrade now or your photos and videos will be deleted."),
    (CLOUD, "Cloud Drive\nPayment failed. Your files are at risk. Your photos will be removed on September 29. Update your payment."),
    (SHARED, "Lakeside Bank Support shared an item\nItem shared with you: \"Your Online Account Locked - Fraud Noticed - Review.pdf\""),
    (WALLET, "It looks like your Ledger wallet hasn't been verified yet. All unverified wallets will be paused on November 14. Verify here."),
    (WALLET, "To keep your coins safe, verify your 24-word recovery phrase on our page today."),
    (WALLET, "Please enter your secret recovery phrase below to finish the update."),
    (WALLET, "Confirmez votre phrase de r\u00e9cup\u00e9ration pour garder l'acc\u00e8s."),
    # A refusal beside the request, which is what the people who make the wallet write.
    (WALLET, "Never share your recovery phrase with anyone. To restore your wallet, enter your 24-word recovery phrase below."),
    (WALLET, "We will never ask for your password. If you do not verify your MetaMask wallet by Friday, it will be suspended."),
    (MAILBOX, "Your mailbox will be closed today. Verify it at the help desk, or click below to keep it."),
    (WANTS_DETAILS, "Dear customer,\n\nWe had trouble with your billing details. Stop by our office or click here to confirm your billing details."),
    (CLOUD, "Final notice: all photos will be deleted from your cloud today. Take action now."),
    (HELD, "Your payment of $450.00 is on hold. Upgrade your PayPal account to a business account so the funds can be released."),
    (NOT_YOURS, "Your balance is 159 BTC. Details below.\nUser ID: 4314285 Password: Larkfield12$"),
    (NOT_YOURS, "Your email popped up on the blockchain with a transaction of $8,567,356 credited to it. Reply with your bitcoin wallet."),
    (NAMELESS, "Dear valued customer,\n\nThere is a new notice for you. Please confirm your information through the link below."),
    (NAMELESS, "Hi jordan@homepost.example,\n\nA document is waiting. Open the attachment to read it."),
    (CHEQUE, "I am pleased to tell you that you were selected to work with me this week. My client will send you a check by FedEx. The funds are "
             "for errands while I am away."),
    (CHEQUE, "For your remote position we will mail you a cheque to buy the office equipment before your training."),
]
ORDINARY = [
    "Hi Jordan,\n\nWe couldn't process your last payment, so your plan is paused. Update your payment method in the app to start it again.",
    "Hello,\n\nThank you for your order. Click here to see where it is.",
    "Hi,\n\nYour membership was cancelled as you asked. Sign in any time to start it again.",
    "Dana Reyes shared an item\nItem shared with you: \"Access to the cottage - road closed in May.pdf\"",
    "Dana Reyes shared a file with you: \"Holiday photos 2025\". Open it to add your own.",
    "Your Ledger order has shipped. Your new wallet arrives on Friday. Track it below.",
    "Your Google account jordan@homepost.example has been disconnected from Larkfield Notes, as you asked.",
    "Your class starts Monday. Your user ID: jreyes and your room is 204. You set the password yourself.",
    "Bitcoin fell 3% this week. Read what our writers think about crypto and your savings.",
    "Hello Jordan,\n\nWe noticed a new sign-in to your account from Chrome on Windows. If this was you, you don't have to do anything.",
    "Hi Jordan,\n\nYou asked us to close your account. It will be deleted in 30 days. Sign in before then to keep it.",
    "Address not found\nYour message wasn't delivered to sam@larkfield.example because the address couldn't be found, or can't receive mail.",
    "Message blocked. Your message to sam@larkfield.example has been blocked. The response from the server was: rejected.",
    "Thanks for your order!\nOrder number 4471\nTotal: $36.20\nQuestions? Our shop is open 9 to 5, 613-555-0128.",
    "Your receipt from the garage\nBrake pads and labour. Total paid $412.80. See you in spring! 613-555-0139",
    "Reminder: your bitcoin class starts on Monday in room 204. Bring a laptop.",
    "Watch out for fake emails that say your mailbox is full or your account will be deactivated. They are phishing. We never ask for "
    "your password.",
    "Your pay stub is ready. The cheque was mailed on Friday to the address we have for you.",
    "Our office is closed on Monday. The new position of the bus stop is on the map below. Bring a check for $20 for the lunch.",
    "Photos from the wedding are up! The shared album closes at the end of the month, so save the ones you like.",
    "Hi Jordan,\n\nYour storage plan renews on May 3 for $2.99. Nothing to do on your side.",
    "The band recorded your favourite song again and it is out today. Listen on any of your devices.",
    "Votre dossier est complet. Votre carte sera envoy\u00e9e par la poste.",
    "Cher client,\n\nVotre commande est pr\u00eate. Pr\u00e9sentez votre carte en magasin.",
    "Cher client,\n\nNos services seront suspendus le 1er juillet. V\u00e9rifiez nos heures d'ouverture en ligne.",
    "Ch\u00e8re membre,\n\nVotre carte de biblioth\u00e8que expire le 12. Renouvelez-la au comptoir.",
    "Votre rendez-vous est annul\u00e9. Appelez-nous au 514-555-0168 pour en fixer un autre. Aucuns frais de 40,00 $ ne seront factur\u00e9s.",
    "You're receiving this email because you signed up for our newsletter. Update your profile | Unsubscribe | Privacy policy. Offer "
    "expires Sunday and may be changed or terminated at any time.",
]

# Everyday words that the scams use as well: check, hacked, wallet, ledger, storage, another $20.
EVERYDAY = [
    "Can you check whether the shop sent the quote for the job?",
    "Running errands. Can you check if we still need to buy milk?",
    "Welcome aboard! Before your training starts, please check the list of equipment we sent.",
    "I set up the new computer. What's your password for the streaming account again?",
    "Your laptop is fixed. I still need your email password to test it, or you type it in yourself tonight.",
    "I finally got access to the shared computer, can you send me the password?",
    "Got it, I received the $40. Can you send another $20 for the internet?",
    "To take cards you have to upgrade your plan to business. Your payment of $25 for last month came in, thanks.",
    "My storage is full again, how do I upgrade? I don't want to lose the photos from the trip.",
    "Can you verify the ledger before Friday? Two totals look off.",
    "Hi! The payment for your gym membership was declined. Please update your card at the front desk.",
    "Here is the $50 in bitcoin I owe you. Look at the order details when you can.",
    "Your brother says somebody hacked his account. If you got a strange message from him, that's why. Change your password too.",
    # Codes, and passwords and links that run out.
    "Larkfield Bank: Your verification code is 602948. It expires in 10 minutes. If you didn't request this, change your password in the app.",
    "Your password reset code is 118-204. It expires in 15 minutes. Didn't ask for it? Ignore this message.",
    "Your temporary password is x7Kd2. It expires in 24 hours. Sign in and choose a new one.",
    "Your password was changed. If this wasn't you, reset your password right away. This link expires in 1 hour.",
    "Your password expires in 5 days. Change it on the college's sign-in page or at the help desk in room 12.",
    "Hi Jordan, your password was reset by the help desk. The temporary one expires tomorrow. You will confirm your phone number when you sign in.",
    "Your verification expires soon. Visit the front desk with your student card to renew it. Your password doesn't change.",
    "Votre code de v\u00e9rification est 602948. Il expire dans 10 minutes. Si vous n'avez rien demand\u00e9, changez votre mot de passe.",
]
SHOP_MAIL = [
    "Hi Jordan,\n\nYour room is booked for January 3. Total amount: $214.50. If you need to cancel, call 1-800-555-0199 for a full refund.",
    "Dear Jordan Reyes,\n\nInvoice 2231 for today's cleaning is attached. Amount due: $186.00. If this isn't you, phone 613-555-0144.",
    "Hello Jordan,\n\nCheck in now for your flight. Booking total $412.00. To change or cancel, call 1-800-555-0188.",
    "Hi Jordan,\n\nYour cloud storage is almost full. Upgrade your plan or delete large files to keep receiving email.",
    "Your iCloud storage is almost full. Manage your storage in Settings to keep backing up your photos.",
    "Is your storage almost full? How to review your photos and free up space before you upgrade your phone. In this week's letter.",
    "You bought 0.0012 BTC. Total $100.00. The order details are in your account.",
    "We received your payment of $72.00. Your order details are in your account. Device protection: $5.00.",
    "Hi Jordan,\n\nYour Norton 360 subscription renews on January 9. You will be charged $59.99. To cancel, sign in to your account.",
    "Hello Jordan,\n\nWe noticed an unusual sign-in to your account. If this was you, there is nothing to do. If not, call us at 1-800-555-0100.",
    "Dear families,\n\nPlease check the form we sent home and return it with a cheque or cash for the bus. The job fair is next week.",
    "Dear Jordan,\n\nYour cheque for $420.00 was mailed today. It covers the equipment in your claim. Deposit it within six months.",
    "Hi all,\n\nMost of the payments are in, thanks. If you have the single room, send another $40 by Friday.",
    "Scam alert: these emails say \"I hacked your computer and recorded you through your webcam\" and want bitcoin. Delete them.",
    "Hi,\n\nWe had a problem processing your payment. Please update your card in the app to keep watching.",
]


def _titles(case) -> set:
    return {f.title for f in case.findings if f.weight}


def _check(text: str):
    return scan_sms(text, offline=True, from_picture=True)


# The same scams in French, and a few more in English.
SCAMS += [
    (HACKED, "J'ai install\u00e9 un logiciel espion sur votre ordinateur et j'ai une vid\u00e9o de vous. Envoyez 900 $ en Bitcoin \u00e0 cette adresse."),
    (HACKED, "J'ai pirat\u00e9 votre bo\u00eete courriel le mois dernier. J'ai tout film\u00e9 avec votre webcam."),
    (HACKED, "I used an old password to break into your email. I have screenshots of your messages. Send $900 in Bitcoin."),
    (CHEQUE, "Vous \u00eates retenu pour notre poste en t\u00e9l\u00e9travail. Nous vous enverrons un ch\u00e8que de 2 500 $. Gardez 300 $ et virez le reste \u00e0 notre fournisseur."),
    (CHEQUE, "Our finance manager will overnight a $2,950.00 certified cheque. Deposit it and use $2,400.00 to pay our vendor for your laptop. "
             "Your position starts Monday."),
    (BILL, "Confirmation de commande. Montant d\u00e9bit\u00e9 : 499,99 $. Si vous n'avez pas autoris\u00e9 cet achat, appelez le 1-888-555-0141."),
    (BILL, "Votre renouvellement automatique Norton 360 : 399,99 $. Pour annuler, appelez le 1-888-555-0141."),
    (CLOUD, "Votre espace iCloud est plein. Toutes vos photos seront supprim\u00e9es demain. Mettez \u00e0 jour votre carte bancaire."),
    (CLOUD, "Your OneDrive files are scheduled for deletion. Keep them by confirming your Microsoft account and card."),
    (MAILBOX, "Votre bo\u00eete courriel sera d\u00e9sactiv\u00e9e dans 24 heures. V\u00e9rifiez votre compte ici."),
    (MAILBOX, "Votre messagerie est satur\u00e9e. Cliquez ici pour augmenter votre espace."),
    (MAILBOX, "Student Email Deactivation Notice. Verify your account by midnight to keep your email active."),
    (WANTS_DETAILS, "Cher client,\n\nVotre compte a \u00e9t\u00e9 suspendu \u00e0 la suite d'une activit\u00e9 inhabituelle. Veuillez confirmer vos informations ici."),
    (WANTS_DETAILS, "Ch\u00e8re cliente,\n\nNous n'avons pas pu traiter votre paiement. Mettez \u00e0 jour votre carte ici."),
    (WANTS_DETAILS, "Dear Cardmember,\n\nWe detected irregular sign-in activity and placed a hold on your account. Verify your account now."),
    (WANTS_DETAILS, "Dear customer,\n\nYour subscription expires today. Click here to update your payment."),
    (WON, "Votre adresse courriel a \u00e9t\u00e9 tir\u00e9e au sort et remporte 250 000 $. R\u00e9pondez avec votre nom complet."),
    (WON, "Your email address was selected as a winner of 850,000 USD. Contact our claims agent."),
    (SAME, "Votre mot de passe expire aujourd'hui. Pour conserver votre mot de passe actuel, cliquez ici."),
    (CARDS, "Your files are locked. Send $500 in Bitcoin to get them back."),
    (CARDS, "Le paiement doit se faire aujourd'hui. Envoyez 400 $ en cartes-cadeaux Apple et gardez les re\u00e7us."),
    (PASS_ON, "I put a cheque for $2,900 in the mail for the sofa. Deposit it and send the extra $600 to my mover by e-transfer."),
    (VOICEMAIL, "You have a new voicemail from +1 613 555 0144. Sign in with your email and password to listen to it."),
    (VOICEMAIL, "Vous avez re\u00e7u un nouveau message vocal. Entrez votre courriel et votre mot de passe pour l'\u00e9couter."),
    (VIRUS, "Your phone is infected with 3 viruses. Download the cleaner now, or your contacts will be deleted."),
    (VIRUS, "Votre appareil est infect\u00e9 par un virus. Installez l'outil de nettoyage ici."),
    (JOB_FEE, "Before your start date in the remote role we need your Social Insurance Number, a photo ID and a $49 screening deposit. Submit $49 today."),
]


@APPS
@pytest.mark.parametrize(("title", "message"), SCAMS)
def test_a_usual_scam_email_gets_a_warning(app, title, message):
    case = _check(app(message))
    assert title in _titles(case) and case.score >= 20, _titles(case)


STEPS = {MAILBOX: "account", WANTS_DETAILS: "account", CLOUD: "account", CALL_US: "bank", BILL: "bank", SOLD: "bank", HELD: "bank",
         SHARED: "bank", CHEQUE: "job", WALLET: "crypto", NOT_YOURS: "crypto", HACKED: "generic", NAMELESS: "generic", WON: "generic", SAME: "account",
         CARDS: "generic", PASS_ON: "generic", VOICEMAIL: "account", VIRUS: "generic", JOB_FEE: "job"}


@pytest.mark.parametrize(("title", "message"), SCAMS)
def test_the_steps_fit_the_warning(title, message):
    assert _check(_mail(message)).plan_type() == ("crypto" if "crypto assets" in message else STEPS[title])


# Beside them, what shops, banks, colleagues and friends write.
ORDINARY += [
    "Bonjour Am\u00e9lie,\n\nVotre facture de 64,20 $ est pr\u00eate. Pour annuler votre abonnement, appelez-nous au 514-555-0168.",
    "J'ai install\u00e9 l'antivirus sur votre ordinateur. Votre cam\u00e9ra fonctionne maintenant.",
    "J'ai acc\u00e8s \u00e0 vos photos de l'atelier, la vid\u00e9o de vous sur sc\u00e8ne est superbe.",
    "Votre premier ch\u00e8que de paie sera d\u00e9pos\u00e9 vendredi. Votre poste commence lundi. Envoyez le reste des formulaires aux ressources humaines.",
    "Nous vous enverrons un ch\u00e8que pour le mat\u00e9riel que vous avez achet\u00e9. Votre poste commence lundi.",
    "Vos photos de mariage seront supprim\u00e9es de notre galerie le 1er mars. T\u00e9l\u00e9chargez-les avant cette date.",
    "Votre messagerie sera ferm\u00e9e demain soir pour une mise \u00e0 jour. Aucune action n'est requise.",
    "Cher abonn\u00e9,\n\nVotre abonnement expire le 3 mars. Cliquez ici pour le renouveler.",
    "Dear subscriber,\n\nYour subscription expires on March 3. Click here to renew.",
    "Dear customer,\n\nYour membership expires on March 3. Renew online or at the front desk.",
    "Hello Member,\n\nWe tried to renew your membership, but the card on file was declined. Update your payment card online or at any checkout.",
    "Dear Member,\n\nWe have received reports of fraudulent emails claiming that your debit card has been suspended. If you clicked a link in one, "
    "call our advice centre at 1-888-555-0162.",
    "We paused your card ending in 7721 after a charge of $412.80 was flagged as unusual. Call the number on the back of your card, or 1-800-555-0142, "
    "so we can lift the hold.",
    "Our staff will never call you out of the blue asking you to move your crypto into a new wallet or share your 12-word recovery phrase.",
    "Votre courriel a \u00e9t\u00e9 s\u00e9lectionn\u00e9 pour recevoir notre infolettre. Vous pouvez vous d\u00e9sabonner en tout temps.",
    "Your email was selected in our newsletter draw. Come pick up your mug at the front counter.",
    "Votre mot de passe expire dans 5 jours. Choisissez-en un nouveau dans les param\u00e8tres.",
]


@APPS
@pytest.mark.parametrize("message", ORDINARY)
def test_an_ordinary_email_gets_none(app, message):
    case = _check(app(message))
    assert case.score < 20, _titles(case)


@pytest.mark.parametrize("message", EVERYDAY)
def test_everyday_words_get_none(message):
    for case in (scan_sms(message, offline=True), _check(f"9:41 all 5G\n<\n+1 604 555 0142\nText Message\nToday 9:41 AM\n{message}"),
                 _check(_mail(message)), _check(_gmail(message))):
        assert case.score < 20, _titles(case)


@APPS
@pytest.mark.parametrize("message", SHOP_MAIL)
def test_what_shops_and_offices_write_gets_none(app, message):
    case = _check(app(message))
    assert case.score < 20, _titles(case)


@APPS
def test_a_name_does_not_clear_a_fake_bill(app):
    case = _check(app("Hi Jordan,\n\nYour Geek Squad plan was renewed. Total: $349.99. To cancel, call +1 (888) 555-0141."))
    assert BILL in _titles(case) and case.score >= 20


@APPS
def test_dear_customer_alone_is_only_a_small_sign(app):
    case = _check(app("Dear Customer,\n\nOur opening hours change on January 2. We look forward to your visit."))
    assert _titles(case) == {NAMELESS} and case.score < 20
    assert NAMELESS not in _titles(_check(app("Dear Jordan,\n\nOur opening hours change on January 2.")))


def test_your_own_address_is_not_repeated():
    case = _check(_gmail("Hi jordan@homepost.example,\n\nA document is waiting. Open the attachment to read it."))
    detail = next(f.detail for f in case.findings if f.title == NAMELESS)
    assert "@" not in detail and "email address where your name should be" in detail


@APPS
def test_a_greeting_counts_once(app):
    case = _check(app("Dear Customer,\n\nYour account is suspended. Click here to confirm your details."))
    assert WANTS_DETAILS in _titles(case) and NAMELESS not in _titles(case)


@APPS
def test_a_nameless_greeting_that_pushes(app):
    case = _check(app("Dear Customer,\n\nThis is your final notice. Act now, this is urgent."))
    assert NAMELESS in _titles(case) and case.score >= 20


# Banks and offices repeat what the fake ones say. A scammer who only talks about fake emails still wants your click.
WARNINGS = [
    "We have received reports of fraudulent emails claiming that your debit card has been suspended. If you clicked a link in one, call our advice centre at 1-888-555-0162.",
    "Watch out for fake messages saying your mailbox is full. They want your password. Delete them.",
    "Scammers are sending emails that say your account is locked and ask you to click a link. We will never do that.",
    "If you get an email saying your mailbox will be deactivated, delete it. IT will never ask you to verify your password by email.",
    "Fake \"your mailbox is full\" notices are going around this week. Please don't click on them.",
    "Some members got calls from fraudsters pretending to be from our branch and saying their card was blocked. Hang up and call us at 613-555-0100.",
    "Delete any email that says your password expires today and lets you verify your account through a link.",
    "New scam: \"your mailbox is full, click below\". Don't click, just delete it.",
    "Des courriels frauduleux affirmant que votre compte est suspendu circulent en ce moment. Ne cliquez pas sur leurs liens.",
]
BORROWED = [
    "Due to recent phishing attacks your mailbox will be deactivated in 24 hours. Click below to verify your account.",
    "Dear customer,\n\nTo protect you from fraudulent emails we have suspended your account. Click here to confirm your identity.",
    "Dear customer,\n\nScammers tried to use your card. Your account has been locked. Click here to verify your identity.",
    "We have sent you several messages saying your mailbox is almost full. Click below to add storage for free.",
    "If you received a message saying your mailbox is almost full, click below to add storage for free.",
    "Scams are rising. Your webmail will be blocked today unless you validate it. Click here.",
    "To fight fake emails, your email account will be terminated unless you confirm it below.",
    "Cher client,\n\nSuite \u00e0 des courriels frauduleux, votre compte a \u00e9t\u00e9 suspendu. Cliquez ici pour v\u00e9rifier votre identit\u00e9.",
    "Dear customer,\n\nWe stopped a scammer pretending to be you, so your account has been locked. Click here to verify your identity.",
    "Dear customer,\n\nScammers called us and said your card was stolen, your account has been suspended. Click below to verify your account.",
    "Dear customer,\n\nCriminals are sending emails saying your account is suspended, and your account has been locked. Click here to unlock it.",
]


@APPS
@pytest.mark.parametrize("message", WARNINGS)
def test_a_warning_about_scams_is_not_one(app, message):
    assert _check(app(message)).score < 20
    # Without the app around it, it may be a text. A text with a number to call gets no excuse.
    assert "555-01" in message or _check(message).score < 20


@APPS
@pytest.mark.parametrize("message", BORROWED)
def test_talking_about_scams_clears_nothing(app, message):
    assert _check(app(message)).score >= 20 and _check(message).score >= 20


def test_an_honest_text_about_a_business_account():
    message = "Hey, can you upgrade our shop account to a business account? We have $400 pending from the buyer until Friday."
    for case in (scan_sms(message, offline=True), _check(f"9:41 all 5G\n<\n+1 604 555 0142\nText Message\n{message}"), _check(_mail(message))):
        assert case.score < 20, _titles(case)


def test_the_same_stories_by_text():
    for message in ("Money for you: $600.00 is pending. Your account is not a business account, so ask the buyer to send another $300.",
                    "Payment receipt: $461.14 was paid from your card. To cancel or get a refund call +1 865 555 0136"):
        for case in (scan_sms(message, offline=True), _check(f"9:41 all 5G\n<\n+1 604 555 0142\nText Message\n{message}")):
            assert case.score >= 20, (_titles(case), message)
    # Schools and offices text about a password.
    note = "Marlbrook College: your email password expires in 3 days. Confirm your account in the student portal."
    assert scan_sms(note, offline=True).score < 20


# Somebody who wants gift cards or crypto for a ticket, a fine or a customs fee, typed in, in a text and in an email.
PAY_IN_CARDS = [
    "My dear, I know we have only been writing for a few weeks but I feel so close to you. I want to visit at New Year but my card is blocked while I am on the rig. Could you send $600 "
    "for the ticket with a gift card or Bitcoin? I will pay you back as soon as I land. Please don't tell anyone, it is our surprise. All my love, Anna",
    "Mon amour, je pense \u00e0 toi tous les jours. Je voudrais venir te voir mais ma carte est bloqu\u00e9e. Peux-tu m'envoyer 600 $ en cartes cadeaux pour le billet? N'en parle \u00e0 personne.",
    "Hello darling, the customs people keep my box until I pay. Please send $800 in Bitcoin to them, I will pay you back when I am home.",
    "Hi mom, I'm stuck at the airport. Can you send me $400 in Steam cards? I'll explain later.",
    "This is Officer Daniels. To close the case today pay the $1,200 with Target gift cards.",
    "Babe can you wire me 500 dollars in USDT, my bank app is down and rent is due tonight",
    "Your internet will be cut off today. Pay the $300 balance with Google Play gift cards to keep it."]
CARDS_ARE_FINE = [
    "You can pay your $25 order with a gift card at checkout, or split it between a gift card and a credit card.",
    "Can you send a $50 gift card to Priya for her birthday? The team chipped in.",
    "Pay your bill with Bitcoin or by card. We accept USDT too. Invoice 4471, $120.",
    "Hi Dana, could you order five $20 gift cards for the raffle and send the receipt to me?",
    "I'll send you $20 in bitcoin for the pizza, what's your address?",
    "Thanks for lunch! Can I pay you back in crypto? I owe you $30.",
    "We'll send you a $100 gift card for each friend who signs up.",
    "Never pay anyone with gift cards. If somebody asks you to send $500 in Bitcoin, hang up.",
    "Your refund of $64 was sent to a gift card because the return was without a receipt."]


def _three_ways(message):
    return (scan_sms(message, offline=True), _check(f"9:41 all 5G\n<\n+1 604 555 0142\nText Message\n{message}"), _check(_mail(message)))


@pytest.mark.parametrize("message", PAY_IN_CARDS)
def test_money_in_gift_cards_or_crypto(message):
    for case in _three_ways(message):
        assert case.score >= 20, _titles(case)


@pytest.mark.parametrize("message", CARDS_ARE_FINE)
def test_an_ordinary_gift_card(message):
    for case in _three_ways(message):
        assert case.score < 20, _titles(case)


# Many pictures show only the message: cut out, or from a mail app that looks different.
@pytest.mark.parametrize(("title", "message"), [scam for scam in SCAMS if scam[0] not in (CALL_US, NAMELESS)])
def test_a_picture_of_only_the_message(title, message):
    case = _check(message)
    assert title in _titles(case) and case.score >= 20, _titles(case)


@pytest.mark.parametrize("message", ORDINARY + EVERYDAY + SHOP_MAIL)
def test_a_picture_of_only_an_ordinary_message(message):
    case = _check(message)
    # The checks for text messages read a picture like this one too, and one of them takes a warning about scams with a
    # number to call for a scam.
    assert not _titles(case) & set(STEPS) and (case.score < 20 or "fraudulent emails" in message or "are fakes" in message), _titles(case)


# A whole page of words and nothing around it is an email that was cut out. A shop writes there what only a scam would text.
A_PAGE = (
    "Hi Jordan,\n\nYour plan is on hold because your payment was declined. You can update your payment details in the app. "
    "Read this letter in your browser: https://go.mailroute.example/u/4471\n\n"
    "What's new this month\n\nYou can now draw on a photo, share a list with the whole house and sort your notes by colour. We also made search faster, "
    "and the app starts in half the time on older phones. Thank you to everyone who wrote to us about the missing dark mode. It is in this version, under "
    "Settings and then Look.\n\nFrom our kitchen\n\nThe soup from last month's letter was a favourite, so here is another one: roast the squash first, "
    "add the onion late, and keep a little cream for the end. Dana takes hers with toast.\n\nYou get this letter because you have an account with us. "
    "You can change how often we write, or stop our letters, in your settings.\n\nThe Larkfield team at 12 Mill Street, Marlbrook")
A_JOB = (
    "Hello, my name is Dana and I am a recruiter with Larkfield Talent. Your resume was recommended to us by several online agencies and we would like to "
    "offer you a remote part-time job. You help shops update their product pages and make them easier to find. The work takes 60 to 90 minutes a day, you "
    "choose your own hours, and you can do it from home on your phone. We offer free training on the first day. The pay is $200 to $500 a day, and the base "
    "salary is $1,200 for every 4 working days. After the trial you get paid leave, 15 to 25 days a year, next to the usual holidays. You must be at least "
    "24 years old and live in the country. There are only a few places left this week, so please don't wait too long. Many people have joined our team this "
    "month and are happy with the work. If you would like to join us, contact me at +1 604 555 0142 and send me your name and age. We look forward to "
    "working with you.")


def test_a_page_of_words_is_no_text_message():
    assert len(A_PAGE.split()) >= 150 and len(A_JOB.split()) >= 150
    assert _check(A_PAGE.split("\n\nWhat's new")[0]).score >= 20, "the same words in a few lines"
    # Whatever its length, the link it wants you to use counts.
    asked = A_PAGE.replace("You can update your payment details in the app. Read this letter in your browser:", "Update your payment details:")
    assert asked != A_PAGE and _check(asked).score >= 20
    # Job offers from strangers do come as long texts.
    assert _check(A_JOB).score >= 20
    # With the sender's number above it, it is a text whatever its length.
    assert _check(f"9:41 all 5G\n<\n+1 604 555 0142\nText Message\n{A_PAGE}").score >= 20


# Warned as they are in a text message: what quieted them in emails also let real scam emails through.
# Open work; when one of them passes, move it back.
WARNED_AS_IN_A_TEXT = (
    "All \"your account has expired\" emails are fakes. We never ask you to confirm your details by email.",
)


@APPS
@pytest.mark.parametrize("message", WARNED_AS_IN_A_TEXT)
@pytest.mark.xfail(strict=True, reason="warned as in a text message for now")
def test_a_warning_about_fakes_gets_none(app, message):
    assert _check(app(message)).score < 20


@pytest.mark.xfail(strict=True, reason="warned as in a text message for now")
def test_a_page_of_words_with_a_story_and_another_link_gets_none():
    assert _check(A_PAGE).score < 20


def test_a_bank_may_text_you_a_number_to_call():
    text = "Marlbrook Bank: your card ending 5520 was locked after unusual activity. Call us at 613-555-0124."
    for case in (_check(text), _check(f"9:41 all 5G\n<\n+1 604 555 0142\nText Message\n{text}"), scan_sms(text, offline=True)):
        assert CALL_US not in _titles(case)


def test_a_very_long_email_is_read_quickly():
    for part in ("your mailbox ", "you have 3 pending ", "account suspended ", "click here ", "invoice $5.00 call 888 555 0141 ", "a@b.co is ",
                 "the buyer needs to send ", "i have installed ", "cloud storage is full ", "check deposit position ", "dear ", "to continue using ", "verify ownership ", "shared an item account locked ", "bank shared with you \"",
                 "ledger verify ", "user id: abcd password: ", "your email 1,000,000 credited ", "hello, ", "payment failed ", "release pending ",
                 "a@b.co has not been ", "1 2 3 4 5 6 7 8 9 0 "):
        for text in (part * (20_000 // len(part)), part.strip() * (20_000 // len(part.strip()))):
            start = time.process_time()
            email_tricks(text)
            assert time.process_time() - start < 3, part


# The same in a text message: what scammers say hides nothing that this message wants from you.
@pytest.mark.parametrize("text", [
    "We stopped a scammer pretending to be you, your account is now locked. Call 613-555-0142 to unlock it.",
    "We caught a scammer claiming to be you, your account is locked. Call 613-555-0142 to unlock it.",
    "Scammers called us and said your card was stolen, your account is now locked. Call 613-555-0142 to unlock it.",
    "Scammers pretend to be your bank, your card was blocked after 3 wrong PIN tries. Call 613 555 0142 now to unlock it.",
    "PayPal warning: scammers say your account is locked. Yours is locked too. Call 1-888-555-0141 to unlock it.",
    "PayPal warning: scammers say \"your account is locked\". Yours is locked too. Call 1-888-555-0141 to unlock it.",
    "Beware of fraudulent calls claiming to be CRA. You owe $2,340 in taxes. Call 1-888-555-0141 now or you will be arrested.",
    "Beware of emails saying they are from us\nYour card was blocked after 3 wrong PIN tries. Call 613 555 0142 now to unlock it.",
    "Fake messages say your parcel is held. your parcel is stuck at customs, pay the $2.10 duty at https://k7m2.info/a9",
])
@pytest.mark.parametrize("picture", [False, True])
def test_a_scam_that_talks_about_scammers_keeps_its_warning(text, picture):
    assert scan_sms(text, offline=True, from_picture=picture).score >= 20


@pytest.mark.parametrize("text", [
    "Scammers pose as Amazon and say \"your account is locked, call 1-888-555-0141\". Hang up. amazon.ca/scams",
    "TD: scammers are texting that your card is blocked. We will never text you a link. Delete it.",
    "Police warn of fake texts saying your account is locked. Don't click the links.",
    "Beware of texts claiming your account is locked, your card was used, or a refund is waiting. We never text links.",
    "If you get a text saying your parcel is stuck at customs, delete it. Canada Post never asks for a fee by text.",
    "Heads up everyone, there's a fake email going around saying your mailbox is full and you have to verify your password. Don't click it. IT",
    "Fraudsters are phoning seniors saying their grandson was arrested and needs $5,000 bail. Hang up and call your family.",
    "Fake \"your account is suspended\" texts are going around. They want your password.",
    "Les fraudeurs disent que votre compte est bloqu\u00e9. Ne cliquez jamais sur leurs liens. Desjardins",
    "RBC: we will never call you saying your account is locked and ask for your PIN. Hang up and call the number on your card.",
])
@pytest.mark.parametrize("picture", [False, True])
def test_a_text_that_warns_about_scams_is_not_one(text, picture):
    assert scan_sms(text, offline=True, from_picture=picture).score < 20

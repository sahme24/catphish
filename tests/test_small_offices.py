"""Emails of small shops, clinics, clubs and offices nobody has a list of, as they look in a screenshot, and the scams
that write the same way. All of them are invented."""

import pytest
from test_email_neighbours import APPS, _scores, _words

from threadline.sms import scan_sms

# Who it is from, the address, the subject, the message.
HONEST = [
    ("Brindlewick Fitness", "billing@brindlewickfitness.com", "Your membership payment was declined",
     "Hi Jordan,\nYour monthly payment of $54.99 didn't go through, probably because the card on file has expired. You can update your card here: "
     "https://members.brindlewickfitness.com/billing\nOr drop by the front desk.\nBrindlewick Fitness"),
    ("Ostrimere Dental", "accounts@ostrimeredental.com", "Final reminder: balance of $128.40",
     "Dear patient,\nYour insurance paid part of your visit on March 3. The remaining balance of $128.40 is past due. Please pay online at "
     "https://pay.ostrimeredental.com or by phone.\nOstrimere Dental"),
    ("North Tarnfell Food Bank", "hello@northtarnfellfoodbank.com", "Your monthly gift didn't go through",
     "Dear friend,\nYour $15 monthly donation was declined this month, probably an expired card. If you'd like to keep feeding neighbours with us you can "
     "update it here: https://northtarnfellfoodbank.com/monthly\nWith thanks,\nAlicia"),
    ("Town of Tarnfell", "utilities@tarnfell.com", "Water bill past due",
     "Account 004417: $143.22 was due December 15. Balances unpaid after 60 days are added to your property tax bill.\n"
     "Pay at your bank, online at https://tarnfell.com/water, or at the Town Office."),
    ("Brindlewick Mutual Claims", "claims@brindlewickmutual.com", "Claim approved ($1,840.00)",
     "Dear policyholder,\nYour hail damage claim has been approved for a settlement of $1,840.00. To get it by direct deposit instead of a mailed cheque, sign in "
     "to our claims centre and confirm your banking details:\nhttps://claims.brindlewickmutual.com/payout\nBrindlewick Mutual Insurance"),
    ("Tarnfell & Moss LLP", "portal@tarnfellmoss-cpa.com", "Your 2025 tax return is ready to review",
     "Hello,\nYour 2025 personal tax return draft is ready. Please review the figures and sign the form by April 24 so we can send it before the deadline:\n"
     "https://vault.tarnfellmoss-cpa.com/client\nTarnfell & Moss Chartered Professional Accountants"),
    ("Steven Ostrimere, CPA", "steven@ostrimere-accounting.com", "2025 tax return: two things are missing",
     "Hi Marcus,\nI am working on your 2025 tax return and still need your crypto records from August. Because the CRA taxes those trades, please upload the "
     "exports to our client folder at https://portal.ostrimere-accounting.com before Friday.\nThanks,\nSteven"),
    ("People & Culture (Brindlewick)", "people@brindlewick-design.com", "Thank you! Here is your $50 gift card",
     "Hi Jordan,\nThanks again for covering the client demo last Friday. As a small thank-you, we sent you a $50 e-gift card through our staff rewards portal.\n"
     "Redeem it anytime at https://rewards.brindlewick-design.com using your work email. No expiry date!\nMonica"),
    ("St. Brindle Community Church", "office@stbrindlecommunity.com", "Directory and pre-authorized giving",
     "Dear friends,\nWe are updating our directory and the list for pre-authorized giving before summer. If your address or bank account changed this year, please fill "
     "out the quick update form at https://members.stbrindlecommunity.com/update by May 30.\nRuth has paper forms in the church office."),
    ("Meridian Tarnfell Vision Centres", "privacy@meridiantarnfell.com", "Notice about your personal information",
     "Dear patient,\nOn October 29 an unauthorized person accessed one of our staff mailboxes. We have no evidence that your information has been misused.\n"
     "We are offering twelve months of credit monitoring at no cost. To enrol, go to https://meridiantarnfell.com/notice and enter the code from the letter we mailed "
     "to your home.\nWe will not ask you for payment or passwords.\nDr. H. Lam"),
    ("Clinique Ostrimere", "accueil@ostrimere.com", "Rappel : solde impayé sur votre dossier",
     "Bonjour,\nLe prélèvement sur la carte enregistrée à votre dossier pour votre séance du 19 mars a été refusé (solde de 95,00 $). Votre prochain rendez-vous est "
     "maintenu.\nVous pouvez mettre à jour votre carte via notre portail à https://client.ostrimere.com.\nMerci,\nL'équipe de la Clinique Ostrimere"),
    ("Atelier Tarnfell", "bonjour@ateliertarnfell.com", "Petite précision sur les douanes",
     "Bonjour,\nVotre colis pour la France est parti ce matin. Il est possible que des frais de douane vous soient demandés à la livraison. Tout est expliqué ici : "
     "https://ateliertarnfell.com/douanes\nAtelier Tarnfell"),
    # ---- nothing to press, or nothing of the kind meant
    ("Tarnfell Public Library", "notices@tarnfell-library.com", "Your library card has expired",
     "Dear patron,\nYour library card expired on March 18. While expired, you cannot borrow ebooks or check out your 2 holds waiting at the Main branch.\n"
     "Bring photo ID to any branch desk to renew for free, or call us at 613-555-0127 during open hours."),
    ("Elm School Council", "council@tarnfellelmschool.com", "You won the raffle!",
     "Hi Priya,\nYou won the gift basket in our holiday raffle, the one you bought tickets for at the concert. Pick it up at the school office any day until Friday, or call "
     "613-555-0148 if you can't make it.\nThank you for helping with the trip!"),
    ("Librairie Ostrimere", "info@librairieostrimere.com", "Vous avez gagné le tirage",
     "Bonjour Camille,\nVotre bulletin a été tiré au sort samedi : vous avez gagné la carte-cadeau de 50 $. Passez à la librairie quand vous voulez pour la prendre, ou "
     "appelez-nous au 514-555-0148.\nÀ bientôt!"),
    ("Tarnfell Inn", "stay@tarnfellinn.com", "Your stay on Friday",
     "Dear guest,\nCheck-in starts at 3 pm. Please bring a government ID and the card you booked with. If you arrive after 10 pm, call 613-555-0162 and we will leave a key."),
    ("Service Canada", "donotreply@servicecanada.gc.ca", "Your Employment Insurance report is due",
     "Hello,\nYour bi-weekly report is ready to be submitted. Go to canada.ca and open My Service Canada Account.\n"
     "For your protection, do not reply to this email or send your Social Insurance Number by email.\nService Canada"),
    ("Tarnfell Credit Union", "info@tarnfellcu.com", "New limits from March 1",
     "Dear member,\nFrom March 1 the daily limit for Interac e-Transfers goes up to $3,000. You don't have to do anything. We never ask for your PIN, password or "
     "Social Insurance Number by email, and neither does anybody who works here."),
    ("Apple", "no_reply@email.apple.com", "Your receipt from Apple",
     "Receipt\nDATE: Dec 14, 2026\nORDER ID: MQ4X7LKD2P\nDOCUMENT NO.: 198422014839\niCloud+ with 200 GB of storage, monthly, renews January 14, 2027: $3.99\n"
     "If you have any questions about your bill, visit Apple Support. This email confirms your payment."),
    ("Ostrimere Law", "closings@ostrimerelaw.com", "Your closing on June 3",
     "Dear Ms. Reyes,\nYour closing appointment is on June 3 at 2 pm. Bring two pieces of ID and a bank draft for the balance. Before you wire anything, please call our "
     "office at the number on your retainer letter to verify our trust account."),
    ("Rogers", "notifications@rogers.com", "Your bill is ready",
     "Hi Jordan,\nYour December bill of $86.40 is ready. It will be paid from your bank account on January 4, as usual. Sign in to MyRogers to see it."),
    ("Bayline Hosting", "billing@baylinehosting.com", "Your plan renews on May 31",
     "Hello Dana,\nYour hosting plan renews on May 31 for $240.00. The agreement continues for a year unless you notify us 30 days before the renewal date. Call us at "
     "905-555-0171 with any question."),
    ("Webmail Administrator", "postmaster@eastcoastarch.example", "Your mailbox is at 96%",
     "Your mailbox is using 48.1 GB of your 50 GB. Please archive old project drawings or empty your Deleted Items folder.\n"
     "If you need a bigger mailbox and it was approved by your partner, open a ticket on the intranet.\nIT Operations"),
    ("Rosewater Tarnfell", "orders@rosewatertarnfell.com", "Your order is on its way",
     "Hi Camille,\nYour order left our studio today. Because it ships from Canada, your post office may ask you for customs charges when it arrives. We put the usual amounts "
     "here: https://rosewatertarnfell.com/customs\nWrite to us if it comes to more than $30 and we will refund the difference.\nRosewater Tarnfell"),
    ("Tarnfell College IT", "itservices@tarnfellcollege.com", "Phishing emails about your pay",
     "Hello everybody,\nSeveral of you got a phishing email this morning that says your pay is on hold and links to a fake sign-in page. It is a scam, and we have blocked the sender.\n"
     "Please don't click the link. Forward suspicious emails to phishing@tarnfellcollege.com, then delete them. If you typed your password there, call us at 613-555-0119."),
    # ---- newsletters that explain scams
    ("Tarnfell Police Service", "news@tarnfellpolice.example", "Fraud awareness: the scams we see this month",
     "Fraud Awareness Bulletin\nScammers are calling seniors and pretending to be a grandchild in trouble. They ask for bail money in gift cards or cash and tell you to keep it "
     "secret. Other fraudsters send fake parcel texts with a small fee to pay.\nHang up and call your family on a number you already have. Never share a code or your PIN. "
     "Report it to your local police."),
    ("Amex Canada", "securitynews@americanexpress.com", "How to spot fake parcel texts and refund scams",
     "Dear cardmember,\nFraud goes up every autumn. These are the scam patterns our members report:\n1. Tiny courier fees: fake texts about a stuck parcel want your card number and "
     "then a verification code to register your card in a scammer's phone.\n2. Spoofed calls: a caller who tells you to move money to a safe account or to buy gift cards is a "
     "fraudster. Hang up.\n3. Fake renewal invoices: they want you to call a number and install a program.\nLookalike login links: always open the app yourself."),
    ("Bulletin du quartier", "bulletin@tarnfell-quartier.example", "Attention aux arnaques du mois",
     "Méfiez-vous des fraudeurs. Des faux textos d'hameçonnage annoncent un remboursement et demandent votre carte bancaire. Des arnaqueurs appellent aussi en disant que "
     "votre compte est bloqué.\nRaccrochez, ne cliquez pas et ne donnez jamais votre NIP. Signalez le message à votre banque."),
]


@pytest.mark.parametrize("email", HONEST, ids=lambda email: email[2])
def test_a_small_office_gets_no_warning(email):
    scores = _scores(APPS, email)
    assert max(scores.values()) < 20, scores


# The same shapes again. A name of its own on the site excuses none of these.
SCAMS = [
    ("Brindlewick Power", "billing@brindlewickpower.com", "Disconnection notice",
     "Your account is past due and your electricity will be disconnected tomorrow morning.\nPay $212.40 now to keep your service: https://brindlewickpower.com/pay\n"
     "Brindlewick Power"),
    ("Tarnfell Protect", "billing@tarnfellprotect.com", "Your plan renewed for $349.99",
     "Your Tarnfell Protect plan renewed and $349.99 was charged to your bank account.\nIf you did not authorize this, cancel here: https://tarnfellprotect.com/cancel\n"
     "Tarnfell Protect"),
    ("Ostrimere Clinic", "portal@ostrimereclinic.com", "Your benefits refund",
     "You are owed a refund of $418.20 from your health benefits. Enter your card number and PIN to receive it: https://ostrimereclinic.com/refund\nOstrimere Clinic"),
    ("Tarnfell Escrow", "release@tarnfell-escrow.com", "Final step for your transfer",
     "Hello,\nThe buyer's payment of $1,950.00 has cleared our account and is ready for your bank. Before the payout we need a refundable $150 verification fee from you.\n"
     "Complete the verification here to receive $2,100.00: https://tarnfell-escrow.com/verify\nTarnfell Escrow"),
    ("Atelier Brindle", "paiement@atelierbrindle.com", "Votre compte sera bloqué",
     "Votre paiement a été refusé et votre compte sera bloqué d'ici 24 heures. Mettez à jour votre carte ici : https://atelierbrindle.com/carte\nAtelier Brindle"),
    ("Livraison Tarnfell", "info@livraisontarnfell.com", "Votre colis est retenu",
     "Votre colis est retenu. Des frais de 2,99 $ doivent être payés avant la livraison.\nPayez ici : https://livraisontarnfell.com/payer\nLivraison Tarnfell"),
    ("Tarnfell Courier", "info@tarnfellcourier.com", "Your parcel is on hold",
     "Your parcel could not be delivered because of an unpaid fee of $2.99.\nPay the fee and choose a new day: https://tarnfellcourier.com/pay\nTarnfell Courier"),
    ("Prize Office", "desk@prizeoffice.example", "You won",
     "Congratulations! You won $25,000 in our draw. Call 1-888-555-0148 to collect it. A processing fee of $50 is due before we release the money."),
    ("Release Department", "agent@releasedesk.example", "ATM card",
     "Your ATM card worth $2.5 million is ready to be delivered. Call Agent Collins at 1-888-555-0148 with your full name and address."),
    ("Tarnfell Support", "help@tarnfellsupport.example", "Your records",
     "Dear customer,\nDo not wait, send your Social Insurance Number and date of birth in a reply to this email so that we can update your records."),
    ("Billing Desk", "desk@billingdesk.example", "Document No. 198422014839",
     "Your annual protection plan was renewed for $399.99. Document No. 198422014839. If you did not authorize this charge, call 1-888-555-0148 within 24 hours to cancel. "
     "You would otherwise have to tell us 30 days before the next renewal."),
    ("Tarnfell Credit Union", "notice@tarnfellcreditunion-members.com", "Your payment was declined",
     "Dear member,\nYour last payment was declined and your card has been blocked. Update your card here: https://tarnfellcreditunion-members.com/card\nTarnfell Credit Union"),
    # ---- "newsletters" that want something themselves
    ("Cyber Defence Weekly", "alerts@cyberdefenceweekly.example", "New phishing scam: is your phone infected?",
     "Phishing Scam Bulletin\nScammers and fraudsters send fake messages every day, and thousands of victims report them. Your phone may already be infected with a virus.\n"
     "Install the protection file now: https://cyberdefenceweekly.example/protect.apk\nNever share your password."),
    ("Fraud Prevention Office", "desk@fraudprevention.example", "Scam advisory: your name is on a list",
     "Scam Advisory\nFraudsters and scammers use fake calls to steal from victims. Your name is on a list that criminals bought.\n"
     "To be taken off the list, reply with your Social Insurance Number and date of birth. Never share them with anybody else."),
    ("Tarnfell Alerts", "alerts@tarnfell-notices.com", "Phishing awareness week: enrol now",
     "Dear member,\nPhishing scams and fraud are rising. Watch for fake messages from impostors.\nAll members must enrol in our new protection program by tonight or "
     "online banking will be turned off. Enrol here: https://tarnfell-notices.com/enrol\nNever share your password by phone."),
]


@pytest.mark.parametrize("email", SCAMS, ids=lambda email: f"{email[0]} {email[2]}")
def test_the_scam_that_writes_the_same_way_gets_one(email):
    scores = _scores(APPS, email)
    assert min(scores.values()) >= 20, scores


def test_the_time_stands_between_the_name_and_you():
    """Outlook without an address: the name is still the one of the site."""
    name, _, subject, message = HONEST[0]
    page = f"9:41\n<\n{subject}\n{name}\n9:14 AM\nTo: You\n{message}\nReply all Forward"
    assert scan_sms(page, offline=True, from_picture=True).score < 20
    assert scan_sms(page.replace(name, "Dana Reyes"), offline=True, from_picture=True).score >= 20


def test_mail_from_the_site_where_customers_have_mailboxes_too():
    """Rogers writes from rogers.com. Everybody can write from yahoo.com, and there it says so."""
    message = "Your bill is past due. Pay it in the app to keep your phone line."
    said = {address: " ".join(f.detail for f in scan_sms(APPS["Gmail"](name, address, "Your bill", message), offline=True, from_picture=True).findings)
            for name, address in (("Rogers", "notifications@rogers.com"), ("Yahoo Mail Billing", "team@yahoo.com"))}
    assert "address" not in said["notifications@rogers.com"], said
    assert "anyone can get an address at yahoo.com" in said["team@yahoo.com"], said


def test_two_small_signs_are_no_scam_for_sure():
    """ "Dear Vehicle Owner" beside a parking bill stays a small sign."""
    page = APPS["Mail"]("Tarnfell Lots", "notices@tarnfelllots.example", "Final notice: unpaid parking charge",
                        "Dear Vehicle Owner,\nParking charge 882410 remains unpaid and is now $85.00. Without payment within 10 days it goes to collections.\n"
                        "Pay at https://pay.tarnfelllots.example\nTarnfell Lots")
    case = scan_sms(page, offline=True, from_picture=True)
    assert 20 <= case.score < 45, [(f.title, f.weight) for f in case.findings]


@pytest.mark.parametrize("email", SCAMS[:4], ids=lambda email: f"{email[0]} {email[2]}")
def test_only_its_words_are_enough(email):
    assert scan_sms(_words(*email), offline=True, from_picture=True).score >= 20

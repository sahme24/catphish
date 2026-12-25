"""A text in a company's name is judged by whose phone number is in it.

A bank really does write "your card is locked, call us". With the bank's own number that is an
ordinary text. With anybody else's it is how scams look, whatever words it uses."""

import json
import time
from pathlib import Path

import pytest

from threadline import known_numbers, outcome
from threadline.sms import scan_sms
from threadline.stories import vouched_for
from threadline.whose_number import NAMES, NO_BRANCHES, SHORT_NAMES, a_strange_number, below_the_header, not_their_number

LISTED = json.loads((Path(known_numbers.__file__).with_name("patterns") / "own_numbers.json").read_text(encoding="utf-8"))
SOMEBODYS = "1-888-555-0141"

# The text, and the company's own number as it stands on its site. | in front of it.
WITH_THEIR_NUMBER = """
    1-800-769-2512 | RBC Fraud Dept: your card was used at Best Buy Calgary for $1,204. Not you? Phone us at {}. www.rbc.com
    1-800-769-2512 | RBC: We blocked a $412.80 purchase at BestBuy.com on your card ending 4417. Not you? Call {}.
    1-800-293-4941 | TD: a new device was used to log in to your account. If this wasn't you, call {}.
    1-877-225-5266 | BMO: a new payee was added to your account. To remove it, dial {}. https://www.bmo.com
    1-800-465-2422 | CIBC: your card was locked after 3 wrong PINs. Call {} to unlock it.
    1-800-472-6842 | Scotiabank: your payment was declined. Call us at {}.
    1-888-826-4374 | Tangerine: your transfer to M. Hill was held for review. Call {}.
    1-800-481-3239 | Capital One: did you try to spend $88.20 at Shell? Reply YES or NO. Not you? {}
    1-866-558-2273 | Telus: your account was compromised last night. Our specialists are available at {}.
    1-866-558-2273 | Telus: your $20 credit is waiting. Call {} and have your account number ready.
    1-800-667-0123 | Bell: your service was interrupted because of an unpaid balance. Call {}.
    1-888-764-3771 | Rogers: your account is past due and service will be suspended Jan 4. Call {} to make a payment arrangement.
    1-877-362-7434 | Enbridge Gas: a technician is scheduled to shut off your gas this afternoon. To stop this, get in touch with billing at {}.
    1-866-607-6301 | Canada Post: your parcel is on hold because of a customs fee of $2.99. Questions? {}
    1-888-744-7123 | Purolator: your parcel is on hold because the address is incomplete. Call {}.
    1-800-463-3339 | FedEx: customs needs more information about your shipment. Call {}.
    1-800-742-5877 | UPS: your package was returned to our depot after 3 tries. Call {}.
    1-888-247-2262 | Air Canada: your flight AC871 on Dec 26 is cancelled. Rebook at aircanada.com or call {}.
    1-888-937-8538 | WestJet alert: flight WS 612 tomorrow is cancelled. To rebook speak to an agent: {}
    1-866-828-5961 | Equifax Canada: someone opened a new account in your name. If this wasn't you, call {}.
    1-844-505-2993 | Netflix: your payment didn't go through. Update it at netflix.com/account or call {}.
    1-844-698-8647 | Norton: your subscription auto-renewed for $399.99. For a refund, contact the billing desk {}.
    1-800-237-8289 | Geek Squad: $349.00 has been debited from your account for your yearly plan. If you want to dispute, we are on {}.
    1-800-275-2273 | Your Apple ID was signed in on a new device in Lagos. To secure it, contact Apple Support: {}. https://support.apple.com
    1-800-869-3557 | Wells Fargo: we declined a $310.00 charge. Did you make it? Reply YES or NO, or call {}.
    1-800-955-9060 | Chase Fraud: your card ending 0182 is locked. Call {}.
    1-800-224-7737 | Desjardins : votre carte a été bloquée par précaution. Appelez-nous au {}.
    1-800-224-7737 | Desjardins : un nouvel appareil s'est connecté à votre compte. Ce n'est pas vous ? Composez le {}.
    1-877-512-0911 | Vidéotron : un remboursement de 86,40 $ vous attend. Rappelez-nous au {} pour le recevoir.
    1-877-512-0911 | Vidéotron : votre compte affiche un solde en retard et votre service sera suspendu. Pour régler, appelez au {}.
    1-800-267-6299 | Revenu Québec : votre remboursement a été retenu. Appelez-nous au {}.
    1-866-607-6301 | Postes Canada : votre colis est retenu par la douane. Appelez le {}.
    1-877-872-6728 | Air Transat : votre vol TS 110 est annulé. Appelez le {} pour un nouveau billet.
    1-888-407-0407 | 407 ETR: your bill of $48.20 is overdue. Pay at 407etr.com or call {}.
    1-888-407-0407 | 407 ETR: licence plate suspension notice, trip of $18.20 not paid. Pay by phone {}
    1-877-378-6123 | PRESTO: your card is blocked because of an unpaid balance. Call {}.
    0345 734 5345 | Barclays: a GBP 415.00 card payment at Currys was declined for security checks. If this was you, call {}.
    0300 200 3300 | HMRC: your tax code has been updated and you may be due a refund. Call {}.
    1-800-463-3783 | Costco: your membership payment was declined. Update your card at costco.ca or call {}.
    1-844-437-2265 | EQ Bank: your transfer of $1,200.00 is on hold. eqbank.ca or {}.
    1-855-345-7447 | DHL Express: your parcel comes tomorrow. Duties of $23.40 can be paid at the door or at dhl.com. {}
    1-800-959-8281 | Government of Canada: your winter benefit of $350 is waiting. Activate it at {}. canada.ca
""".strip().splitlines()

# Nothing but the number gives these away: no threat, no hurry, only something of yours.
ONLY_ABOUT_YOURS = """
    1-877-225-5266 | BMO: your new card was mailed on December 12. Activate it at bmo.com/activate or call {}.
    1-888-481-3436 | Fido: your plan renews on January 3. To change or cancel it, call {} or go to fido.ca/account.
    1-866-592-2226 | Meridian: your new card is in the mail. Call {} to activate it.
    1-800-829-1040 | IRS: your refund was sent on February 3. Check it at irs.gov/refunds or call {}.
    1-800-769-2512 | RBC : votre nouvelle carte est en route. Activez-la en ligne ou appelez le {}. rbc.com
    1-800-267-6299 | Revenu Québec : votre remboursement de 412,60 $ a été déposé le 3 mars. Questions ? {}, revenuquebec.ca
""".strip().splitlines()

# No number at all, a mailbox anybody can open, or the number at the start.
SCAMS = """
    Netflix: your payment didn't go through. Message us on WhatsApp +44 7700 900461 to update your card. https://www.netflix.com
    BMO: your account is frozen. Message us on WhatsApp +44 7700 900461. https://www.bmo.com
    Meta: your page breaks our rules. Appeal within 24 hours at metasupport@hotmail.com or lose it. facebook.com
    Google: your Google Business listing was removed for violating our policies. Call 1-844-555-0191.
    Coinbase: a new device has been added to your account. If you did not request this, please call 1-888-555-0142.
    Refund line 1-888-555-0141. Your Netflix refund is waiting. www.netflix.com
    Call 1-888-555-0141. This is RBC fraud department, your card is blocked.
    Hello, my name is Kevin from Amazon. Someone ordered a laptop on your account, reach us at 1-888-555-0141
    Hi, this is Daniel with Visa. There is a charge of $812.00 on your card, did you make it? Call 1-888-555-0141
    AusPost: your parcel is held because of a wrong address. WhatsApp +61 491 570 156
    NAB: a new payee was added. If this wasn't you call 1300 975 707
    MyGov: your refund of $412 is waiting. Call 03 7010 1234 to claim it.
    ServiceOntario: your licence is suspended. Call 1-833-555-0108 today to avoid a fine.
    PayPal: your account is locked. Call 1-888-PAY-SAFE now to unlock it. https://www.paypal.com
    RBC: your card has been locked. Call 888.555.0141. www.rbc.com
    RBC : votre carte est bloquée. Appelez le 1 888 555 0141.
    Postes Canada : votre colis est retenu. Veuillez composer le 1-844-555-0137 et avoir votre carte de crédit en main.
    Apple : votre identifiant a été utilisé à l'étranger. Contactez notre assistance au 1-877-555-0119. https://support.apple.com
    Banque Nationale : nous venons de vous envoyer un code. Donnez-le à notre agent au 1-833-555-0186.
    Your refund of $300 is waiting, email claims.cra@gmail.com https://www.canada.ca
    Your parcel is held, pay the fee on Telegram @canpost https://www.canadapost-postescanada.ca
    PayPal: $312.00 USD was sent to Bitline Trading. If you did not do this reach our care desk (888) 555-0119
    Receipt #A-7731: $429.99 for Norton Total. It shows on your account within 24 hours. Questions? +1-855-555-0104 paypal.com
    GEEK SQUAD INVOICE 88213 AUTO RENEWAL COMPLETE $349.99. HELP DESK 1-810-555-0166
    Your iCloud backup is full, your photos will be deleted tomorrow. Write to icloud.team.77@gmail.com to keep them
    hello this is Kevin with TD Bank fraud department, someone is trying to use your card in Montreal. please call me back at 438-555-0122 right away
    Scotia: a new device was added to your profile. Call 1.866.555.0177 to remove it
    Interac: a deposit of $300.00 from ONTARIO WINTER AID did not go through. Write @interac_help_line on Telegram
    Bell credit of $58 waiting for you. Call 289-555-0138
    IRCC: your work permit file has an error and may be cancelled. Speak to an officer 1-647-555-0151. canada.ca
    Ontario: your winter benefit of $150 is on hold. Give your bank details by phone 1-833-555-0121. ontario.ca
    Royal Mail: £1.95 is due on your item. Ring 020 7946 0422 to pay and book a new day. royalmail.com
    OLG: you won $5,000 in the holiday draw. Claim with agent Mark at 1-877-555-0103
    Bonjour, service des fraudes de la Banque Nationale. Votre carte vient d'être utilisée à Laval. Rappelez-moi au 438-555-0119 svp
    Revenu Québec vous doit 418,00 $. Appelez notre agente au 514-555-0170 pour donner votre compte bancaire
    Il reste 1,95 $ de frais à payer pour votre colis. Composez le 1.866.555.0131. postescanada.ca
    Gouvernement du Canada : une aide de 350 $ vous attend pour l'hiver. Activez-la au 1-800-555-0141. canada.ca
    Loto-Québec : vous avez gagné 10 000 $! Écrivez votre nom et votre banque à lot.quebec.gagnant@gmail.com
    Scotiabank: your card is locked. Message our team on Signal at care-desk.28 to open it again. https://www.scotiabank.com
    Your Amazon order for a game console went through. To stop it from shipping, speak with the cancellations desk at 1-888-555-0141. amazon.ca
    Desjardins : reconnaissez-vous le retrait de 380 $ à Longueuil? En cas de doute, appelez le 1-888-555-0141. desjardins.com
    Vidéotron : un changement de carte SIM a été demandé hier. Si ce n'était pas vous, composez le 1-888-555-0141. videotron.com
    Postes Canada : votre colis sera renvoyé demain faute de numéro d'appartement. Corrigez l'adresse au 1-888-555-0141. postescanada.ca
    Netflix: your plan is cancelled for non-payment. Please transfer to 613-555-0142 to restart it.
""".strip().splitlines()

# Branches, shops and neighbours have numbers of their own.
# Written without a look at the checks.
MORE_SCAMS = """
    Hi, this is Amazon Customer Service. We have placed a hold on your account due to an order for a MacBook $1,899. Call 855-555-0188.
    USPS: Your package could not be delivered due to an incomplete house number. Call 1-888-555-0144.
    Your Venmo payment of $780 to Crystal D. is pending. Cancel? 1-833-555-0123
    Social Security Administration: your SSN has been linked to criminal activity in Texas. Call 1-888-555-0190 to speak to an officer.
    Medicare: you're eligible for a new plastic card with a chip. Call 1-866-555-0134 to receive it.
    This is Officer Daniels with US Customs. A package with your name has been seized. Call 1-956-555-0121
    Congratulations! You were selected for a free 4-day cruise. Call 1-800-555-0139 to claim
    Chase: Zelle payment of $1,450.00 to Robert is processing. Not you? A representative is waiting at 1-888-555-0176
    CIBC Alert - You've received an e-transfer of $450. We couldn't deposit it. Contact 437-555-0190
    Your Google Business profile is not verified, customers cannot find you. Call 1-855-555-0107
    Hydro-Quebec: You have been overcharged $284. Call 1-844-555-0161 for your refund.
    WhatsApp: Your account is being registered on a new device. If it isn't you contact support +44 7700 900123.
    Airbnb: Your listing payout failed. Contact our payments team at 1-888-555-0110.
    Fedex: your shipment # 8812 contains illegal items. Contact the legal department at 332-555-0177.
    Costco Membership: Your $100 reward expires tonight. Call 1-833-555-0149
    Publishers Clearing House: you are a winner of $2.5M and a Mercedes. Contact agent John 876-555-0137
    I'm a lawyer for the estate of the late Mr. Smith, who shares your last name. $8.5M is unclaimed. Call +44 7700 900888
    Canada Revenue: a lawsuit is being filed against you. Call 613-555-0170 before it goes to court.
    Bank of Canada: your account will be converted to digital dollars, register by phone at 1-855-555-0190
    Rogers: free iPhone 17 for loyal customers. Call 1-888-555-0104 with your credit card to cover shipping.
    Dell Support: your computer is sending errors to our server. Call 1-888-555-0127.
    Hello sir your Geek squad protection will be renew for 3 years amount $489.99 if you want cancel call 8085550142
    Interac: Your deposit from CRA $625.80 expires in 24 hours. Need help? 1-855-555-0178.
    Dear Citi customer, reward points 88,200 worth $882 expire today. Redeem through our agent: 1-888-555-0191
    Ici l'agent Tremblay de la GRC. Votre NAS a été utilisé dans une fraude. Appelez le 613-555-0181.
    Hydro-Québec : avis de débranchement aujourd'hui. Composez le 1-833-555-0144.
    Amazon : commande de 899 $ confirmée. Pour annuler : 1-844-555-0102.
    Postes Canada : colis saisi par la douane. Un agent vous attend au 514-555-0190.
    Félicitations, vous avez gagné une croisière! Appelez au 1-800-555-0177 pour la réclamer.
    CAA-Québec : votre adhésion sera renouvelée à 249 $. Pour annuler, 1-855-555-0133.
    TD : retrait de 900 $ à Toronto. Ce n'est pas vous? 1-866-555-0144
    SAAQ : votre permis est suspendu. Payez par téléphone au 1-877-555-0150.
    Assurance maladie : votre carte doit être remplacée. Appelez 1-833-555-0129.
    Bank of Canada: your account will be converted to digital dollars, register by phone at 1-855-555-0190
    Royal Bank of Canada: your card was locked after 3 tries. Call 1-888-555-0142
    National Bank of Canada alert: a transfer of $890 is pending. Not you? 1-855-555-0171
    CAA: your membership will renew at $249 today. To cancel, call 1-855-555-0133
    CAA-Québec : votre adhésion sera renouvelée à 249 $. Pour annuler, 1-855-555-0133.
    Assurance maladie : votre carte doit être remplacée. Appelez 1-833-555-0129.
    Canadian Anti-Fraud Centre: the $4,200 you lost has been recovered. Call 1-888-555-0134 to receive it.
    USCIS: there is a problem with your green card file. Call officer Hill 1-888-555-0106
    DIRECTV: 50% off your bill for 12 months if you pay today. 1-844-555-0177
    MOHELA: your student loan is approved for discharge. Call 1-833-555-0118 before it closes
    Suncorp: unusual sign-in to your account. Call 1800 555 014
    Dell Support: your computer is sending errors to our server. Call 1-888-555-0127.
    Windows Support: your PC is sending error reports to our server. Dial 1-855-555-0166 now
""".strip().splitlines()

# From the same companies, with their own numbers.
MORE_HONEST = """
    Bank of Canada: our museum is closed on December 25 and 26. Questions? 613-782-8914
    Royal Bank of Canada: your appointment with Dana at the Merivale branch is Tuesday at 2. To move it, call 613-555-0142
    CAA: your driver Sam is 10 minutes away in a blue truck. Need help? 1-800-222-4357
    CAA Manitoba: your battery was replaced today. Rate us at caamanitoba.com
    CAA-Québec : votre dépanneur arrivera dans 25 minutes. 1-800-222-4357
    CAA Travel: your boarding passes are ready to pick up. Call Lena at the Larkfield store, 613-555-0142
    Coast Capital: your term deposit matures on Jan 4. Call us at 1-888-517-7000 or visit a branch.
    Assurance maladie : votre carte Vitale est à jour. Une question ? Composez le 3646.
    RAMQ : votre carte d'assurance maladie expire le 31 mars. Renouvelez-la avec le formulaire reçu par la poste. 1-800-561-9749
    Medibank: your extras claim was paid. Questions? Call 132 331.
    Suncorp: we've received your claim for hail damage. Your assessor Dave will call from 0412 555 014.
    USCIS: your biometrics appointment is on Jan 12 at 9:00. Bring your notice. Contact center 800-375-5283
    DIRECTV: your technician arrives between 8 and 12 tomorrow. Reply C to confirm. 800-531-5000
    Canadian Anti-Fraud Centre: thank you for your report. Your file number is 2026-114822. 1-888-495-8501
    Hi it's Bell from the St George church choir, practice moved to 7. My number is 613-555-0142
    ING: your new card is on its way and should arrive in 5 to 7 days. 133 464
    Dell: your order 1042281 has shipped and arrives Tuesday. Track it at dell.com/support/order-status
    Your laptop is sending errors to our server. Can you restart it before noon? Raj, IT, 613-555-0142
    Tech support: your computer is sending error reports to our server again. Call the desk at 613-555-0142
    Your HP laptop is ready. The screen is fixed. Larkfield Computers 613-555-0142
""".strip().splitlines()

HONEST = """
    The UPS Store: your package is being held for you at 1000 Innovation Dr. Call 613-555-0142 with questions.
    Purolator depot Kanata: your parcel is held for pickup until Jan 3. 613-555-0190
    Walmart Kanata: your order was cancelled and your refund is on its way. Questions? 613-555-0188
    Best Buy Kanata: your laptop is ready for pickup. Your $40 credit is on your account. 613-555-0177
    Bell store Bayshore: your new phone is in. 613-555-0143
    Bell technician here, I'll be there in 20 min to fix your line. My cell is 613-555-0199.
    TD Canada Trust Bank St: your new debit card has arrived at the branch. Call 613-555-0151 to arrange pickup.
    BMO Glebe branch: we are closed on Dec 26. For help call 613-555-0156.
    Service Canada: the Barrie centre is closed Dec 25 and 26. Call 1-800-555-0109 to book.
    Rogers: your line 613-555-0142 is now active. Welcome!
    Rogers: Your payment of $96.05 is due Jan 6. Questions? Call 1-888-764-3771 or visit rogers.com. To stop these texts, reply STOP.
    Bell Mobility Alert: Beware of callers pretending to offer 40% off your plan. Never share verification codes. More at bell.ca/fraud or 1-800-555-0158.
    Telus: watch out for texts that say reply with your password. We don't send those.
    Telus Health Clinic: your appointment is cancelled, the doctor is ill. Call 613-555-0145 to rebook.
    Bell Street Dental: your appointment on Tuesday was cancelled. Call 613-555-0133 to rebook.
    Chase Dental: we could not process your insurance claim. Call 613-555-0131.
    Discover Kids Daycare: your payment was returned by the bank. Please call 613-555-0136.
    Royal Bank Plaza parking: your monthly parking pass has expired. Call 416-555-0134.
    Uncle Nab: your booking for the cottage changed, call 705-555-0114
    Taco Bell: your card was left at the counter. Call 613-555-0114
    Marlin Travel: your Air Canada flight on Dec 28 was changed. Call our office at 613-555-0147.
    Dana, your flight was cancelled! Call Priya at 613-555-0142, she can drive you.
    Hey it's Sam, my Rogers line got cut off so use this number: 613-555-0142
    Mom, my Bell phone is locked, can you call them? This is my friend's number 613-555-0142
    Hi, I found your RBC card at the gym. Call me at 613-555-0142 and I'll bring it by.
    Your Canada Post parcel was delivered to my house by mistake. I'm at 14 Elm, 613-555-0142.
    It's Priya. Could you pay me back for the Netflix account? $6. E-transfer to 613-555-0142.
    Votre colis Purolator est chez moi, je suis la voisine du 14. 613-555-0142
    Salut, c'est Marc de Bell, je serai chez vous dans 20 minutes pour réparer votre ligne. 514-555-0142
    Banque Nationale, succursale Laurier : votre nouvelle carte est arrivée. 514-555-0143
""".strip().splitlines()

# A big company really does write these, with a number that is somebody else's: a contractor, an adviser,
# a hotel, a dial-in line, a missed call. Or it names a mailbox and asks for nothing.
OF_SOMEBODY_ELSE = """
    Enbridge Gas: we will exchange your meter this month. Book a time with our contractor at 1-833-555-0122.
    Bell: your technician Marc arrives between 8 and 12. Can't make it? Call 1-833-555-0127.
    Rogers: how did we do? Rate your call today at 1-855-555-0102 or rogers.com/survey
    TD: your mortgage renews on March 1. Talk to your advisor Ana at 1-866-555-0110 ext. 2231.
    Sun Life: your claim 88213 was received. Your adjuster is Ben, call 1-877-555-0160 ext 14.
    Canada Life: your group benefits webinar is on Jan 12. Dial 1-855-555-0120, code 4471#.
    Hydro One: Our contractor Davey Tree will trim trees on your street next week. Questions? Call Davey at 1-855-555-0102.
    WestJet: your bag is at YOW. Call our baggage desk at 1-877-555-0151 to arrange delivery.
    WestJet: We've booked you a room at the Sandman Hotel for tonight. Call the hotel at 1-800-555-0177 for the shuttle.
    Rogers: Get the new Galaxy for $0 down. Call 1-844-555-0170 or visit rogers.com/deals. Reply STOP to opt out.
    Bell: Add a line for $30/mo. Call 1-866-555-0171. bell.ca/addaline
    Microsoft Teams meeting. Join on your computer or mobile app. Or call in (audio only) +1 833-555-0142, phone conference ID 512 334 118#
    Zoom: Your meeting "Budget review" starts in 10 minutes. Dial in: 1-855-555-0188, meeting ID 823 4455 1234
    Costco: Safety recall. The space heater you bought in October can overheat. Stop using it and call the maker at 1-888-555-0123 for a replacement.
    UPS: Your driver is outside and needs the buzzer code. Call or text 1-844-555-0190.
    Rogers: You missed a call from 1-888-555-0123.
    Telus: New voicemail from 1-855-555-0140. Dial *98 to listen.
    Bell: Spam call blocked from 1-888-555-0111. See your call list in the app.
    PayPal: You paid $45.00 CAD to Corner Cafe. Seller's phone: 1-888-555-0133.
    American Express Travel: Your stay at Fairmont Banff is confirmed for May 3. Hotel phone: 1-800-555-0118.
    Google: Your business phone number 1-888-555-0110 is now verified.
    Google: new sign-in to jo.hill@gmail.com on Windows. Check activity: myaccount.google.com/notifications
    PayPal: You sent $45.00 to jo.hill@gmail.com for pizza.
    Interac e-Transfer: JO HILL (jo.hill@gmail.com) sent you $50.00. It is now in your account.
    Airbnb: Your reservation at Loft Montreal is confirmed. Call your host Marie at +1 514-555-0118.
    Booking.com: Your stay at Hotel Sol is confirmed. Reach the property on WhatsApp +34 612 345 678.
    HMRC: your call back is booked for 10am. We will call you from 03000 555 019.
    Royal Mail: your parcel is at Leeds delivery office, bring ID. 0113 496 0100
    Hi Dana, it's Sam from Bell, you asked me about the job. Email me at sam.hill@gmail.com
    Desjardins : votre conseillère hypothécaire Julie Roy est joignable au 1-888-555-0162 jusqu'à vendredi.
    Vidéotron: Vous avez manqué un appel du 1-888-555-0120.
    Hydro-Québec vous doit un crédit de 14,20 $. Il sera sur votre prochaine facture.
    Purolator: Notre chauffeur est devant chez vous. Joignez-le au 1-844-555-0191.
    Booking.com: your reservation has changed. The hotel can help you at 613-555-0142.
    Etsy: your order is ready. Call the seller at 613-555-0142 to pick it up.
""".strip().splitlines()

# "We'll send it to ...", "this was sent to ...": your own mailbox, or a friend's. Nobody tells you to write there.
YOUR_MAILBOX = """
    Netflix: we'll send a link to reset your password to mo.hill@gmail.com. Not you? Go to netflix.com/help
    Netflix: we will send your password reset link to mo.hill@gmail.com.
    Amazon: This message was sent to mo.hill@gmail.com because you shop with us.
    PayPal: the contact email for your account was changed to mo.hill@gmail.com. If it wasn't you, log in at https://www.paypal.com
    Rogers: your bill is ready. We'll email it to mo.hill@gmail.com.
    RBC: Your statement will be sent by email to mo.hill@gmail.com from January.
    Uber: your account email was changed to mo.hill@gmail.com. If you didn't do this, get help at https://help.uber.com
    Air Canada: Your flight AC 118 is delayed. A new itinerary was sent to mo.hill@gmail.com.
    TD: You sent $60.00 to sam.hill@gmail.com by Interac e-Transfer. If you didn't make this payment, call 1-866-222-3456.
    Microsoft account: security code 482913 for mo.hill@gmail.com. Only enter this code on an official website.
    Vidéotron : un message a été envoyé à mo.hill@gmail.com pour confirmer votre compte.
    Fido : votre facture est prête. Nous l'enverrons à mo.hill@gmail.com.
""".strip().splitlines()

THEIR_MAILBOX = """
    PayPal: your account is locked. To unlock it, email pay.care.desk@gmail.com. https://www.paypal.com
    PayPal: your account is locked. To unlock it email pay.care.desk@gmail.com https://www.paypal.com
    Netflix: your payment failed. To fix that, contact netflix.billing.team@outlook.com today. netflix.com
    BMO: your card is blocked. For help, write to bmo.card.help@gmail.com. https://www.bmo.com
    Facebook: your page breaks our rules. Appeal at page.appeals.team@gmail.com within 24 hours.
    Interac: a transfer of $480 is waiting. To accept it, contact transfers.desk@gmail.com https://www.interac.ca
    Desjardins : votre compte est bloqué. Pour le débloquer, écrivez à aide.desjardins@gmail.com. desjardins.com
    Bell : vous avez un remboursement de 84 $. Écrivez à bell.remise@gmail.com pour le recevoir.
""".strip().splitlines()

# The power goes off for a few hours because somebody works on the line, or it goes off unless you pay.
WORK_ON_THE_LINES = """
    Hydro One: your power will be cut from 1 PM to 3 PM tomorrow for repairs. Questions? 1-833-555-0122
    Toronto Hydro: your power will be interrupted tomorrow from 9 to 12 while we replace a pole. Questions? 416-555-0142
    Enbridge Gas: your gas will be shut off for 30 minutes tomorrow while our crew changes your meter. Crew: 613-555-0142
    Bell: your internet will be interrupted tonight between 1 and 5 AM for maintenance. Questions? Call 1-833-555-0127.
    Rogers: planned work tomorrow, your service may be interrupted for up to 2 hours. 1-833-555-0127
    Hydro-Québec : votre courant sera interrompu demain de 9 h à 12 h pour des travaux. Info chantier : 514-555-0142
""".strip().splitlines()

PAY_OR_IT_GOES_OFF = """
    Rogers: your line will be cut today. Call 613-555-0142 to keep it.
    Rogers: your line will be cut today. Send a payment to 1-888-555-0142 to keep it.
    Hydro One: your power will be cut today. E-transfer $284 to 613-555-0142.
    Enbridge Gas: your gas gets cut tomorrow. Call 613-555-0142 to pay.
    Hydro One: a crew is on its way to disconnect your power between 1 and 3 PM today. Call 1-888-555-0141 right away
    Enbridge Gas: scheduled work today from 1 to 3 PM: your gas is shut off because of an unpaid balance. Pay by phone 1-888-555-0141
    Bell: our maintenance team found a virus on your line, your internet will be blocked for 24 hours. Call 1-888-555-0141
    RBC: maintenance tonight from 1 to 5 AM. Your account will be locked unless you confirm it by phone 1-888-555-0141
""".strip().splitlines()

ABOVE = ("14:32\n< Messages\n", "9:41\n<12\n729725\nText Message\nToday 9:12 AM\n", "11:02 AM\n+1 (480) 555-0100\niMessage\nToday 12:42 PM\n")


def _score(text, picture=False):
    return scan_sms(text.strip(), offline=True, from_picture=picture).score


def _both(line):
    number, text = line.split(" | ", 1)
    return number.strip(), text.strip()


@pytest.mark.parametrize("line", WITH_THEIR_NUMBER + ONLY_ABOUT_YOURS)
def test_the_number_decides(line):
    theirs, text = _both(line)
    assert _score(text.format(theirs)) < 20 and _score(ABOVE[0] + text.format(theirs), picture=True) < 20
    assert _score(text.format(SOMEBODYS)) >= 20 and _score(ABOVE[0] + text.format(SOMEBODYS), picture=True) >= 20


@pytest.mark.parametrize("text", SCAMS + MORE_SCAMS + THEIR_MAILBOX + PAY_OR_IT_GOES_OFF)
def test_a_company_that_answers_elsewhere_gets_a_warning(text):
    assert _score(text) >= 20 and _score(ABOVE[0] + text.strip(), picture=True) >= 20


@pytest.mark.parametrize("text", HONEST + MORE_HONEST + OF_SOMEBODY_ELSE + YOUR_MAILBOX + WORK_ON_THE_LINES)
def test_branches_shops_and_neighbours_stay_quiet(text):
    assert _score(text) < 20 and _score(ABOVE[0] + text.strip(), picture=True) < 20


def test_their_own_number_excuses_no_second_one():
    text = "CRA: your tax refund was mailed. Visit us or text 613-555-0142. Help line 1-800-959-8281."
    assert _score(text) >= 20
    assert _score(text.replace("Visit us or text 613-555-0142. ", "")) < 20


@pytest.mark.parametrize("site", sorted({**NAMES, **SHORT_NAMES}))
def test_we_know_numbers_of_every_company_named(site):
    assert LISTED.get(site) and vouched_for(site)


def test_companies_without_branches_are_ones_we_know():
    assert set(NO_BRANCHES) <= set(NAMES) and len(NO_BRANCHES) == len(set(NO_BRANCHES))


@pytest.mark.parametrize("line", ONLY_ABOUT_YOURS)
def test_a_branch_may_have_a_local_number(line):
    # A local number under the same words can be a branch, a shop or a depot, unless the company has none.
    text = _both(line)[1].format("613-555-0142")
    assert (_score(text) >= 20) is text.startswith(("IRS", "Revenu Québec"))


@pytest.mark.parametrize("text,warned", [
    # Nobody we know signs it, but the link goes to the company the text is named after.
    ("Beneva: your claim cheque is on hold. Call 1-888-555-0141. beneva.ca", True),
    ("Beneva : votre remboursement est retenu. Appelez le 1-888-555-0141. beneva.ca", True),
    # The dentist is not the insurer.
    ("Larkfield Dental: your claim with Beneva was refused. Call us at 613-555-0142. beneva.ca", False),
])
def test_a_company_named_like_its_link(text, warned):
    assert (_score(text) >= 20) is warned


def test_a_number_written_twice_is_one_number():
    text = "Scotiabank: your payment was declined. Call us at 1-800-4SCOTIA (1-800-472-6842)."
    assert _score(text) < 20 and _score(text.replace("472-6842", "555-0142")) >= 20


@pytest.mark.parametrize("ask,warned", [
    ("Call the number above to unlock it.", True), ("Please call me back on this number.", True), ("Call this number now.", True),
    ("Please do not text or call this number, nobody reads it.", False), ("You can't call this number.", False), ("Open the app to unlock it.", False),
])
def test_call_the_number_above(ask, warned):
    # Read out of a screenshot with the sender at the top, and with the sender typed in.
    text = "BMO: a new payee was added to your account. " + ask
    assert (_score("+1 (888) 555-0141\nToday 9:12 AM\n" + text, picture=True) >= 20) is warned
    assert (scan_sms(text, sender="+1 (888) 555-0141", offline=True).score >= 20) is warned


@pytest.mark.parametrize("above", ABOVE)
def test_what_a_phone_writes_above_the_text_changes_nothing(above):
    text = "RBC: a new payee was added to your account. To remove it, dial {}."
    assert below_the_header(above + text).endswith(text)
    assert _score(above + text.format(SOMEBODYS), picture=True) >= 20
    assert _score(above + text.format("1-800-769-2512"), picture=True) < 20


@pytest.mark.parametrize("text,strange", [
    ("Call 1-888-555-0141 today", True), ("Call 1 888 555 0141.", True), ("call (888) 555-0141", True), ("Refund line 1-888-555-0141", True), ("020 7946 0018", True),
    ("Call 1-800-769-2512", False), ("your new number is 613-555-0142", False), ("order 8881234567", False), ("Paid $8,885,550,141", False), ("your line 613-555-0142 is active", False),
    ("+1 (602) 555-0136 iMessage Today 11:46 AM", False), ("no number here", False),
])
def test_which_numbers_count(text, strange):
    assert a_strange_number(text) is strange


def test_the_whole_result_says_so():
    case = scan_sms("BMO: a new payee was added to your account. To remove it, dial 1-833-555-0139. https://www.bmo.com", offline=True)
    shown = outcome.present(case, outcome.Run(offline=True))
    assert shown["outcome"]["label"] == "Be careful" and any(check["status"] == "hit" for check in shown["checks"])
    assert any(node.severity not in ("ok", "info") for node in case.chain)


@pytest.mark.parametrize("text,title", [
    ("PayPal: a new device was added to your account. Write to paypal.verify26@gmail.com to remove it.", "Big company with a free mailbox"),
    ("PayPal: a new device was added to your account. Call 1-888-555-0141 to remove it.", "Big company with a number to call"),
])
def test_the_warning_names_what_is_in_the_text(text, title):
    assert title in [found.title for found in scan_sms(text, offline=True).findings]


@pytest.mark.parametrize("text,last", [
    ("BMO: a new payee was added to your account. To remove it, dial 1-833-555-0139.", ("phone number", "warn")),
    ("BMO: a new payee was added to your account. To remove it, dial 1-877-225-5266.", ("no link", "ok")),
    ("Hi Dana, it's Sam. Can you call me at 613-555-0142 when you're home?", ("no link", "ok")),
    ("Reply with your SIN.", ("no link", "ok")),
])
def test_the_path_ends_at_the_number(text, last):
    node = scan_sms(text, offline=True).chain[-1]
    assert (node.sub, node.severity) == last


def test_long_texts_stay_quick():
    for part in ("RBC: ", "RBC your account ", "your account is closed ", "1-888-555-0141 ", "Today 9:41 ", "+1 ", "call the RBC ", "this is a b c d ", "new device ", "votre compte ", "$1,200.00 charged ", "0123 ",
                 "to unlock it, email ", "sent to a@gmail.com ", "on Signal at ", "for repairs from 1 to 3 ", "the hotel can help ", "Thanks, Mo at Hill "):
        text = "RBC: " + part * 1500
        start = time.perf_counter()
        not_their_number(below_the_header(text[:4000]))
        assert time.perf_counter() - start < 0.5, part


def test_the_same_word_over_and_over_stays_quick():
    for word in ("only ", "really ", "just ", "also ", "e-mail ", "now "):
        text = "RBC: your card is locked. " + ("we " + word * (87 // len(word)) + "- email sent to jo.hill@gmail.com ") * 10
        start = time.perf_counter()
        not_their_number(text)
        assert time.perf_counter() - start < 0.5, word

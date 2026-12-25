"""Scam texts with a number to call or a request for your card, next to a company's real link.

The link is real, so it used to clear the whole text. It says nothing about the number beside it."""

import re
import time

import pytest

from threadline import outcome
from threadline.sms import scan_sms
from threadline.text_calls import call_findings

# Each names a real company and carries its real address.
SCAMS = """
    RBC: Your account has been locked due to suspicious activity. Call 1-888-555-0141 to restore access. www.rbc.com
    TD Bank Alert: your debit card is suspended. Call 1-888-555-0141 immediately. td.com
    Scotiabank: we have blocked your online banking. To unblock it phone 1-888-555-0141. https://www.scotiabank.com
    Amazon: your account is on hold because of a billing problem. Call 1-888-555-0141 to fix it. https://www.amazon.ca
    Apple: your Apple ID was locked for security reasons. Call Apple Support at 1-888-555-0141. https://support.apple.com
    Netflix: your membership is suspended. Call 1-888-555-0141 to keep watching. netflix.com
    Interac: your profile was disabled. Contact 1-888-555-0141 to verify your identity. interac.ca
    Coinbase: withdrawals on your account are frozen. Call our support desk at 1-888-555-0141. https://www.coinbase.com
    Rogers: your line will be disconnected today. Call 1-888-555-0141 to stop it. rogers.com
    Facebook: your page will be deleted within 24 hours for breaking the rules. Call 1-888-555-0141 to appeal. facebook.com
    PayPal: a payment of $499.99 to GAMESTORE LTD was approved. If this wasn't you call 1-888-555-0141. https://www.paypal.com
    Amazon: your order of an iPhone 17 Pro ($1,429.00) has shipped. Didn't order this? Call 1-888-555-0141. amazon.ca/orders
    Best Buy: Geek Squad renewed for $349.99. To cancel within 24 hours call 1-888-555-0141. https://www.bestbuy.ca
    Norton: thank you for your purchase. $389.99 will be charged to your card today. To dispute the charge call 1-888-555-0141. norton.com
    CIBC Fraud: did you send an e-Transfer of $950.00 to M. Larkfield? If not, call 1-888-555-0141 right away. cibc.com
    Walmart: your PS5 order for $612.40 is confirmed. Not you? Speak to our fraud team: 1-888-555-0141. walmart.ca
    Visa: $812.00 at LARKFIELD ELECTRONICS is pending. Call 1-888-555-0141 to decline. www.visa.ca
    McAfee: your plan renews today for $299.99. Call 1-888-555-0141 for a refund. https://www.mcafee.com
    Apple Pay: $274.93 at Apple Store Orlando was approved. If you don't recognize this charge call 1-888-555-0141. apple.com
    Costco: we charged your card $129.00 for a membership you didn't ask for? Call 1-888-555-0141 to cancel. costco.ca
    Microsoft: unusual sign-in to your account from Russia. Call 1-888-555-0141 to secure it. https://account.microsoft.com
    Google: someone has your password. Call 1-888-555-0141 now. https://www.google.com
    Coinbase: a new device signed in from Lagos. If this was not you call 1-888-555-0141. coinbase.com
    PayPal: suspicious login detected. Our security team is waiting for your call at 1-888-555-0141. paypal.com
    Instagram: your account was opened on a new iPhone in Moscow. Call 1-888-555-0141 to lock it. instagram.com
    Canada Post: your parcel is on hold. Reply with your card number and expiry date to pay $2.99. https://www.canadapost.ca
    CRA: a refund of $412.60 is ready. Reply with your SIN and date of birth to receive it. https://www.canada.ca
    TD: to keep your account open, reply with your card number and PIN. td.com
    Netflix: payment failed. Send us your new card number by text to keep your plan. netflix.com
    Rogers: you overpaid $84.20. Text your banking details to 1-888-555-0141 for a refund. rogers.com
    Amazon: verify your account. Reply with your password. https://www.amazon.ca
    Service Canada: your benefits are paused. Text your social insurance number to 1-888-555-0141. canada.ca
    FedEx: customs fee of $3.40. Send a photo of your credit card to 1-888-555-0141. fedex.com
    Hydro One: we owe you $120.50. Reply with your bank account number to get paid. hydroone.com
    BMO: reply with the 6-digit code we just sent you to stop a transfer of $900. bmo.com
    RBC: your card was used in Toronto. To block it, reply with your full card number. rbc.com
    Walmart: you were picked for a $1,000 gift card. Call 1-888-555-0141 to claim. walmart.ca
    Costco: congratulations! You won a TV. Text WIN to 1-888-555-0141 to collect. costco.ca
    Tim Hortons: you're our winner of $5,000! Call 1-888-555-0141 before midnight. https://www.timhortons.ca
    CRA: there is a warrant for your arrest. Call Officer Hill at 1-888-555-0141 to settle it. https://www.canada.ca
    Service Canada: your SIN was used in a crime and will be suspended. Call 1-888-555-0141. canada.ca
    IRS: final notice. You owe $2,140 in back taxes. Call 1-888-555-0141 today to avoid legal action. irs.gov
    CBSA: a package in your name contains drugs. Call 1-888-555-0141 now or face charges. https://www.cbsa-asfc.gc.ca
    OPP: you missed jury duty. Pay the $800 fine by calling 1-888-555-0141. opp.ca
    Hydro One: your power will be cut in 30 minutes for an unpaid bill. Call 1-888-555-0141. hydroone.com
    Toronto Hydro: disconnection order issued. Pay by Interac to stop it, call 1-888-555-0141. torontohydro.com
    Enbridge: your gas will be shut off tonight. Call 1-888-555-0141 to pay. enbridgegas.com
    Amazon HR: earn $300 a day from home. Message us on WhatsApp +1 888 555 0141. https://www.amazon.jobs
    Indeed: your resume was approved. Remote job, $45 an hour. Text Anna at 1-888-555-0141. indeed.com
    Meta support: your account breaks our rules. Contact us on WhatsApp +1 888 555 0141 to keep it. https://www.facebook.com
    UPS: your parcel is held at customs. Call 1-888-555-0141 to pay $49 by gift card. ups.com
    Purolator: we have the wrong address for you. Call 1-888-555-0141 and confirm your card to get your parcel. purolator.com
    Amazon HR: we picked your profile for remote work, $300 a day. Contact Anna on Telegram @annahr. https://www.amazon.jobs
    Costco: congratulations, you won a TV! E-mail your address to costcoprize@gmail.com to collect. https://www.costco.ca
    Coca-Cola: your number won $500,000 in our draw. Write to cocacolaclaims@outlook.com. https://www.coca-cola.com
    RBC: invest $250 and earn $4,000 a week. Join our WhatsApp group today. rbc.com
    CRA: your refund of $412.60 is approved. E-mail your bank details to cra.refunds@gmail.com to claim it. canada.ca
    PayPal: your account is locked. Call +1 (888) 555-0141 now to unlock it. https://www.paypal.com
    PayPal: your account is locked. Call 1.888.555.0141 now to unlock it. https://www.paypal.com
    PayPal: your account is locked. Call 888 555 0141 now to unlock it. https://www.paypal.com
    HSBC: your account is locked. Call 020 7946 0141 now to unlock it. https://www.hsbc.co.uk
    HMRC: there is a warrant for your arrest. Ring 07700 900141 now. https://www.gov.uk
    ServiceOntario: your health card has been suspended. Call 1-888-555-0141 to reactivate it.
    Health Canada: your health card is blocked, call 1-888-555-0141 now to unblock it. ontario.ca
    Netflix: your card on file has expired. Call 1-888-555-0141 to update it. netflix.com
    RBC: your card has expired. Call 1-888-555-0141 to renew it. rbc.com
    ServiceOntario: your health card has expired. Call 1-888-555-0141 to renew it.
    Your bank card has expired. Call 1-888-555-0141 to renew it.
    Your credit card on file has expired. Call 1-888-555-0141 to update it.
""".strip().splitlines()

# What whoever answers will want: your card, a code, money for bail, a way into your computer.
ON_THE_CALL = """
    Your McAfee plan renewed for $399.99. To cancel and get your money back call 1-888-555-0141 within 24 hours.
    Geek Squad: $349.99 was taken from your account for your yearly plan. Refund line 1-888-555-0141
    Order from Amazon: MacBook Air $1,399.00 paid. Not your order? Ring 1-888-555-0141 to cancel it.
    Windows Defender found 5 viruses on your computer. Call Microsoft support at 1-888-555-0141 now.
    Your iPhone has been infected by a visited site. Call Apple at 1-888-555-0141 so we can clean it.
    This is Officer Daniel Grant, Canada Border Services. A parcel in your name was seized. Call me at 613-555-0142 to avoid arrest.
    Call Agent Miller at 202-555-0164 today about the levy on your bank account for unpaid back taxes.
    Toronto Hydro: your power goes off in 45 minutes for an unpaid bill of $284. Call 416-555-0142 to pay by e-transfer.
    Your gas will be disconnected within 1 hour because your last payment bounced. Call 613-555-0142 and pay with a prepaid card.
    You are owed $850 from the settlement. Call 1-888-555-0141 today and have your debit card ready.
    CRA: a refund of $612 is waiting. Call 1-888-555-0141 with your SIN and bank details ready. Offer ends today.
    Call 1-888-555-0141 right away and read the code we just sent you to our security team. RBC
    Send a picture of both sides of your credit card to 613-555-0142 and we'll return the deposit today.
    nana it's josh, I was in a car crash and they are holding me. I need $2,500 for bond. call my lawyer at 613-555-0142 and please dont tell dad
    Your package from China has illegal items in it. Call Inspector Hall at 613-555-0142 within 2 hours or we will charge you.
    TD: a payment of $900 to J. Reid is pending. Not you? Call 1-888-555-0141 and tell us the code you get.
    Votre antivirus McAfee a été renouvelé : 399,99 $. Pour annuler et être remboursé, appelez le 1-888-555-0141.
    Votre colis a été saisi à la frontière. Appelez l'agent Roy au 450-555-0142 d'ici 2 heures pour éviter une amende.
""".strip().splitlines()

FRENCH = """
    RBC : votre compte est bloqué. Appelez le 1-888-555-0141 pour le débloquer. rbc.com
    Desjardins : un virement de 950,00 $ a été envoyé. Ce n'est pas vous ? Appelez le 1-888-555-0141. desjardins.com
    Postes Canada : votre colis est retenu. Répondez avec votre numéro de carte pour payer 2,99 $. canadapost.ca
    Revenu Québec : un remboursement de 412,60 $ vous attend. Appelez le 1-888-555-0141 avec votre NAS. revenuquebec.ca
    Netflix : votre abonnement est suspendu. Appelez le 1-888-555-0141 pour le réactiver. netflix.com
    Hydro-Québec : votre courant sera coupé aujourd'hui. Appelez le 1-888-555-0141 pour payer. hydroquebec.com
    Banque Nationale : votre carte est suspendue. Appelez immédiatement le 1-888-555-0141. bnc.ca
    Interac : transaction suspecte de 1 240 $. Si vous n'avez pas fait cet achat, appelez le 1-888-555-0141. interac.ca
    Amazon : votre commande de 1 429 $ est confirmée. Vous n'avez pas passé cette commande ? Appelez le 1-888-555-0141. amazon.ca
    Vidéotron : votre ligne sera coupée ce soir. Réglez votre facture au 1-888-555-0141. videotron.com
    TD : répondez avec votre numéro de carte et votre NIP pour garder votre compte. td.com
    Bell : trop-perçu de 84,20 $. Envoyez-nous vos coordonnées bancaires pour le recevoir. bell.ca
    Desjardins : envoyez une photo de votre carte de crédit pour confirmer votre identité.
    Service Canada : votre NAS est suspendu. Appelez le 1-888-555-0141 pour le réactiver. canada.ca
    Purolator : textez votre numéro de carte au 1-888-555-0141 pour recevoir votre colis. purolator.com
    SAAQ : votre permis est suspendu. Appelez le 1-888-555-0141 maintenant. saaq.gouv.qc.ca
    Agence du revenu : un crédit de 320 $ est en attente. Appelez le 1-888-555-0141 pour le réclamer. canada.ca
    PayPal : un paiement de 499,99 $ a été approuvé. Pas vous ? Appelez le 1-888-555-0141. paypal.com
    Microsoft a trouvé 5 virus sur votre ordinateur. Appelez le 1-888-555-0141 maintenant.
    Hydro-Québec : votre courant sera coupé dans 45 minutes, facture impayée de 284 $. Appelez le 450-555-0142 pour payer par virement.
    Un remboursement de 612 $ vous attend. Appelez le 1-888-555-0141 avec votre carte de débit en main.
    Envoyez une photo des deux côtés de votre carte de crédit au 450-555-0142 pour recevoir votre remboursement.
    mamie c'est leo, jai eu un accident et la police me garde. il faut 2 500 $ de caution, appelle mon avocat au 450-555-0142 et dis rien a papa
    Appelez le 1-888-555-0141 et lisez-nous le code que vous venez de recevoir. Desjardins
""".strip().splitlines()

# Honest texts with a number and often a link: banks, shops, couriers, offices, clinics.
HONEST = """
    RBC: Did you attempt a $212.40 purchase at Larkfield on your card ending 4821? Reply YES or NO. Questions? Call 1-800-555-0134 or visit rbc.com
    Chase: Did you make a $84.10 purchase at LARKFIELD? Reply YES or NO. More: chase.com/fraud
    TD Fraud Alert: we noticed a $96.02 transaction at Larkfield Fuel. Reply Y if it was you, N if not. td.com/fraud
    American Express: a $310.00 charge at Larkfield Hotel was approved. Recognize it? Reply 1 for yes, 2 for no. americanexpress.com
    BMO: your new card was mailed on December 12. Activate it at bmo.com/activate or call 1-877-555-0134.
    CIBC: your payment of $240.00 to Larkfield Rentals was sent. Details: cibc.com or 1-800-555-0134.
    Scotiabank: your statement is ready. Sign in at scotiabank.com. Questions? 1-800-555-0134.
    RBC: your appointment with Dana Hill is on Thursday at 2 PM. To cancel or move it, call 416-555-0134. rbc.com/appointments
    Tangerine: your cheque deposit of $450.00 is on hold until January 4. Questions? Call 1-888-555-0134 or visit tangerine.ca/holds
    EQ Bank: your transfer of $1,200.00 has arrived. eqbank.ca or 1-844-555-0134.
    Desjardins : votre dépôt de 450,00 $ est retenu jusqu'au 4 janvier. Questions : 1-800-555-0134, desjardins.com
    Capital One: your payment is due January 9. Minimum $25.00. Pay at capitalone.ca or call 1-800-555-0134.
    Rogers: Your payment of $96.05 is due Jan 6. Questions? Call 1-888-555-0125 or visit rogers.com. To stop these texts, reply STOP.
    Bell: we couldn't process your payment of $84.20. Please update your card at bell.ca/mybell or call 1-866-555-0134.
    TELUS: your payment is overdue. Pay $121.10 by January 8 to keep your service. telus.com/pay or 1-866-555-0134.
    Hydro One: power is out in your area. We expect it back by 6 PM. Updates: hydroone.com/outages or 1-800-555-0134
    Enbridge Gas: a technician comes on January 8 between 8 and noon. To change the time, call 1-877-555-0134. enbridgegas.com
    Hydro Ottawa: planned work on your street on January 8, power off from 9 to 11 AM. Info: hydroottawa.com, 613-555-0134.
    Fido: your plan renews on January 3. To change or cancel it, call 1-888-555-0134 or go to fido.ca/account.
    Netflix: your membership ended. We'd love to have you back: netflix.com. Questions? 1-844-555-0134
    SaskPower: your bill of $142.60 is 10 days late. Pay at saskpower.com or call 1-888-555-0134 to set up a payment plan.
    Bell: your order 4471902 is confirmed. The installer comes on January 9. To cancel the visit call 1-866-555-0134. bell.ca/orders
    Best Buy: your order 48812 is ready for pickup until January 6. To cancel, call 1-866-555-0134. bestbuy.ca/orders
    Costco: your tires are in. Call 613-555-0134 to book an installation, or book online at costco.ca/tires
    Shoppers Drug Mart: your prescription is ready. Pick it up before January 9. Questions? 613-555-0134. shoppersdrugmart.ca
    Canadian Tire: your car is ready. Total $214.30. We close at 9 PM. 613-555-0134 canadiantire.ca
    IKEA: your delivery is on January 8 between 1 and 5 PM. To change it, call 1-866-555-0134 or visit ikea.ca/track
    Walmart: item missing from your order? You were refunded $12.40. Questions: 1-800-555-0134, walmart.ca/help
    Home Depot: your rental is due back today at 6 PM. Late returns are charged for a full day. 613-555-0134. homedepot.ca
    Amazon: your refund of $31.20 was issued to your card. See it at amazon.ca/orders
    Sephora: your order was cancelled and you were not charged. sephora.com or 1-877-555-0134
    Domino's: your order is on its way! To change it call 613-555-0134. Track it: dominos.ca
    Canada Post: a parcel is waiting at 12 Main St. Bring ID. Questions? 1-866-555-0134 or canadapost.ca/track
    UPS: we missed you today. We'll try again tomorrow. To pick it up instead, call 1-800-555-0134 or visit ups.com/track
    FedEx: duties of $31.41 are due on your parcel from Japan. Pay at fedex.com/pay or call 1-800-555-0134.
    DHL Express: your parcel comes tomorrow. Duties of $23.40 can be paid at the door or at dhl.com. 1-855-555-0167
    Purolator: your parcel is at our depot, 12 Industrial Ave. Open until 7 PM. purolator.com, 1-888-555-0134
    CRA: your notice of assessment is ready. Sign in to My Account at canada.ca/my-cra-account. Help: 1-800-555-0134
    Service Canada: your appointment is on January 9 at 10 AM. To cancel, call 1-877-555-0134. canada.ca
    ServiceOntario: your health card expires on February 2. Renew at ontario.ca/healthcard or call 1-866-555-0191.
    City of Ottawa: your property tax of $1,240 is due January 16. Pay at ottawa.ca/tax or call 3-1-1 (613-555-0134).
    WSIB: we need a form from you before we can pay your claim. Send it at wsib.ca/upload or call 1-800-555-0134.
    IRS: your refund was sent on February 3. Check it at irs.gov/refunds or call 800-555-0134.
    NHS: your appointment is on Monday at 9:40. To cancel or change it call 020 7946 0134 or visit nhs.uk/appointments
    Washington DSHS: your benefits review is due by January 10. Call 1-800-555-0134 or visit dshs.wa.gov/text. To stop receiving SMS texts from us, reply "STOP."
    Ottawa Public Library: your account is blocked because of a late book. Return it or call 613-555-0134. biblioottawalibrary.ca
    OCDSB: school is closed today because of snow. Updates: ocdsb.ca or 613-555-0134.
    Lifelabs: your results are ready at lifelabs.com. Questions? 1-877-555-0134
    OPP: we're looking for witnesses of a crash on Highway 7. Call 1-888-555-0134 or visit opp.ca/tips
    Jury duty: you must be at the courthouse on March 3 at 9 AM. Questions: 613-555-0134, ontariocourts.ca
    CBSA: we never text you about an arrest. If you got such a text, hang up and call 1-800-555-0134. canada.ca/fraud
    Air Canada: your flight AC 871 was cancelled. Choose another one at aircanada.com or call 1-888-555-0134.
    WestJet: your flight was moved to 6:15 PM. If the new time doesn't work, call 1-888-555-0134. westjet.com/manage
    VIA Rail: train 38 is 40 minutes late. viarail.ca, 1-888-555-0134
    407 ETR: your bill of $42.18 is ready. Pay at 407etr.com or call 1-888-555-0134.
    CAA: your membership ends on January 31. Renew at caa.ca or call 1-800-555-0134.
    Intact Insurance: your claim 4471902 was approved. We'll send $1,120.00 to your account. Questions? 1-866-555-0134, intact.ca
    Airbnb: your reservation was changed. Didn't ask for this? airbnb.ca/help or 1-855-555-0134
    Expedia: your booking is confirmed. To cancel, call 1-888-555-0134 or go to expedia.ca/trips before January 2.
    Enterprise: your rental ends today at 5 PM. To keep the car longer, call 613-555-0134. enterprise.ca
    Indeed: Larkfield Bakery wants to interview you on Monday. To cancel, call 613-555-0134. indeed.com/messages
    Canadian Blood Services: you can give again from January 4. Book at blood.ca or 1-888-555-0134.
    Red Cross: thank you for your gift of $50.00. Receipt: redcross.ca. Questions? 1-800-555-0134
    Look at this: a scammer stole $4,000 with a fake Amazon call, "not you? call 1-888-555-0141". https://www.cbc.ca/news/scam-1.74
    CIBC: a new phone was added to your account. If this wasn't you, call 1-800-555-0134. cibc.com
    Scotiabank: your password was changed on December 12. If you didn't do this, call 1-800-555-0134 or go to scotiabank.com/security
    TELUS: a SIM change was asked for on your line. If it wasn't you, call 1-866-555-0134 now. telus.com
    Rogers: your e-mail address was changed. Not you? Chat with us at rogers.com/support or call 1-888-555-0134
""".strip().splitlines()

# Honest texts that come close to one of the scams above.
NEXT_DOOR = """
    Campsite bookings open Monday at 7 AM. Call 613-555-0134 and have your credit card ready.
    Have your health card ready when you call 811 for a nurse.
    Your table for 8 is booked. We need a card to hold it: call 613-555-0134 with your credit card before 5 PM today. Bistro Marigold
    Hi Dana, your passport photos are ready. Call 613-555-0134 if you need them mailed.
    Read the code to the driver when your order arrives. Questions? Call 613-555-0134
    Call 1-800-555-0134 and read us the serial number on the back of your dishwasher, we'll book the recall repair.
    Call 1-800-555-0134 and read us the 4-digit code on your invoice to book the visit.
    Your dishwasher is part of a recall. The repair is free. Call 1-800-555-0134 with the model number.
    We found a virus on your laptop, Dana, and removed it. It's ready for pickup. Call 613-555-0134. PC Corner
    PC Corner: your computer is clean again, the virus is gone. Total $89.00. Call 613-555-0134 if you have questions.
    Flu virus clinic is today until 5 PM. Call 613-555-0134 to book a spot.
    Officer Martin here about your stolen bike report. Please call me at 613-555-0134, ref 22-1884.
    Constable Lee: we found the purse you reported stolen. Call 613-555-0134 to arrange pickup.
    Agent Reid from Larkfield Realty: the sellers accepted! Call me at 613-555-0134.
    Your tax return is filed, Dana! You'll get a refund of $412. Call 613-555-0134 if you have questions. Priya, Larkfield Tax
    Your property tax bill of $1,204 is due June 30. Pay at your bank or call 613-555-0134. City of Larkfield
    Water will be shut off on Elm Street today from 1 PM to 3 PM for repairs. Call 613-555-0134 with questions.
    Hydro One: power is out in your area until about 4 PM today. Call 1-800-555-0134 for updates.
    Enbridge: your bill of $312 is overdue. Call 1-877-555-0134 to set up a payment plan.
    Your internet plan renewed for $65 today. Call 1-888-555-0134 if you have questions. Rogers
    Norton: your plan renews on January 5 for $99.99. Manage it at my.norton.com.
    Geek Squad: your laptop is ready for pickup at Best Buy Larkfield. Total $89.99. Call 1-800-555-0134 with questions.
    Adobe: your plan ($719.88/yr) renews on June 2. To manage or cancel before renewal, visit adobe.com/account. Billing desk: 1-800-555-0149.
    Hi Dana, I ordered the wrong case on Amazon for $25. Call me at 613-555-0134 if you want it, or I'll cancel it.
    Grandma it's Leo, we posted the photos of the cabin! Call me at 613-555-0134 tonight
    Grandma it's Daniel, don't tell mom but we're throwing her a surprise party! Call me at 613-555-0134
    Police let us go after the accident, everyone is fine. Call me at 613-555-0134. Love, Daniel
    Your savings bond matures today: $1,800. Call your branch at 613-555-0134 to talk about what's next. TD
    Send me a photo of the front and back of your health card for the clinic form please.
    Please bring a void cheque for payroll on Monday, or send a photo of it to HR at 613-555-0134.
    Duty of $24.85 is owing on your parcel. Pay at the post office on pickup. Call 1-866-555-0134 with questions. Canada Post
    Your compensation for flight AC418: $400 was sent to your card. Questions? Call 1-888-555-0134. Air Canada
    Air Canada: you may be owed compensation for your delayed flight. File a claim at aircanada.com.
    You qualify for a $50 rebate on your new thermostat. Mail the form with your receipt, or call 1-800-555-0134.
    Get 50% off a new iPhone in store this week. Call 416-555-0134 to book. Bell Larkfield
    Larkfield Hotel: your deposit of $50 was charged. To cancel your booking call 613-555-0134 by Friday.
    Missing court on May 21 may lead to a warrant. Room 304, 9:00 AM. Clerk: 613-555-0134
    Bylaw Officer Reid: your parking dispute hearing is June 4. Call 613-555-0134 to move it. No penalty is due before then.
    Dana, the police want a copy of the penalty notice for the insurance. Call Officer Lee at 613-555-0134.
    Hey can you text me your Netflix password? Want to watch the new season with the kids
    Mom what's the wifi password? Text it to me pls
    Send me your bank details and I'll pay you back for the tickets
    Text me your card number and I'll book the hotel for us
    Dad, call me at 613-555-0134 when you land, my phone died
    Reply with your PIN drop so I can find the campsite
    I won the TV in the raffle at work!! Call me 613-555-0134
    Reply with your health card number and version code to confirm your visit on Monday. Larkfield Clinic, 613-555-0134
    Larkfield Library: reply with your library card number to renew all your books.
    Text your postal code to 613-555-0134 for snow plow updates. City of Larkfield
    Enbridge: reply with your account number and we'll look into it. enbridgegas.com
    Reply with your order number so we can find it. Best Buy, bestbuy.ca
    Larkfield Dental: please reply with your date of birth to confirm your booking.
    Larkfield Clinic: text a photo of the front and back of your insurance card to 613-555-0134 before your visit.
    Please reply with the last 4 digits of your card so I can find your receipt. Larkfield Shoes 613-555-0134
    Larkfield HR: enter your SIN and bank details in the staff portal, never by text. Questions? 613-555-0134
    RBC will never text you asking for your card number or PIN. If someone does, call the number on your card. rbc.com/fraud
    Never reply with your password or PIN. Report fake texts to 7726. rogers.com/fraud
    CRA never texts you about a refund or asks for your SIN by text. Learn more: canada.ca/taxes-fraud
    Police: callers claiming to be from Service Canada say your SIN was used in a crime. It's a scam. Don't call back. opp.ca
    Apple Store: your repair is ready. Total $129.00. Questions? 613-555-0134 apple.com/ca/retail
    Walmart Pharmacy: your refill is ready. $12.40 due. To cancel, call 613-555-0134. walmart.ca
    Costco Tire Centre: your tires ($812.40) are in. Call 613-555-0134 to book. costco.ca
    Best Buy: Geek Squad will be at your home on January 9 between 8 and noon. Questions? 1-800-555-0134
    Netflix: your sign-in code is 448120. Never share it. Questions? netflix.com/help
    PayPal: you sent $40.00 to Dana Hill. See it at paypal.com/activity
    Microsoft Store: your order is on its way. Track it: microsoft.com/orders
    Amazon: your driver is 3 stops away. Call 613-555-0134 to reach them. amazon.ca/orders
    Google Fi: your bill of $42.10 was paid. Questions? 1-844-555-0134 fi.google.com
    eBay: your item sold for $84.20! Ship it by Friday. ebay.ca
    Costco: a product you bought (item 4471) was recalled. Stop using it and bring it back for a full refund. costco.ca/recalls
    Larkfield Toys: the wagon you bought from us was recalled. Bring it back for a full refund. Dana, 613-555-0134
    Canadian Tire: your order was cancelled because the heater was recalled. Your refund of $84.20 is on its way. canadiantire.ca
    Hydro Ottawa: you're on a payment plan. Next payment of $60.00 is January 9. hydroottawa.com, 613-555-0134
    Your jury duty on March 3 was cancelled. You don't need to call. Ontario Courts, 613-555-0134
    You are on call for jury duty from March 3. Call 613-555-0134 after 6 PM to hear if you're needed. You are paid $40 a day.
    Police: drugs take-back day on Saturday at 12 Main St. Bring old pills. Questions? 613-555-0134
    Border services: the bridge is closed tonight. Call 1-800-555-0134 for wait times.
    Larkfield Self Storage: did you mean to leave unit 14 open? If not, call 613-555-0134 and we'll lock it.
    Did you order the salmon or the chicken for Saturday? If not decided yet call me 613-555-0134
    You're booked for a cleaning on January 9. A $40 fee applies if you cancel late. To cancel, call 613-555-0134.
    Uber Eats: did you get your order? If not, contact us in the app.
    Larkfield Movers: did you still want the van on Saturday? $50 deposit due. If not, call 613-555-0134.
    Border services: the bridge is closed tonight. Call 1-800-555-0134 for wait times.
    Larkfield Family Services is closed on Monday. For emergencies call 613-555-0134.
    Service Canada: our offices are closed on December 25 and 26. Call 1-800-555-0134 on Monday.
    Larkfield Mobile Service: we're closed today because of the snow. Call 613-555-0134 to move your visit.
    Access road closed until Friday. Call 613-555-0134 with questions. City of Larkfield
    Line 1 is closed between St Clair and Union this weekend. Info: 416-555-0134
    Can you text me a photo of the front and back of my credit card? I left it at home. 613-555-0134
    Dana, read me the code on the lockbox when you get there. 613-555-0134
    Tell them the security code is 4417 at the gate, call me at 613-555-0134
    When the plumber comes give him the security code for the gate and call me at 613-555-0134
    Give us the security code for the building so the driver can get in, or call 613-555-0134. Larkfield Movers
    Questions about your phone plan? Call 1-888-555-0134 and have your account PIN ready.
    Three people were arrested after a break-in on Elm Street. If you have video, call Detective Hill at 613-555-0134. Larkfield Police
    A man was arrested on your street last night. You are safe. Questions? Call Officer Lee at 613-555-0134.
    IT notice: a virus is going around in attachments. Don't open them. Questions? Call the tech support desk at 613-555-0134.
    Dana, your laptop has malware, please call the IT help desk at 613-555-0134 before you log in again.
    We found malware on a shared Windows laptop. Please bring yours to room 12 or call tech support at 613-555-0134.
    Hi Dana, we can refund your deposit today. Call the front desk at 613-555-0134 with your card number. Larkfield Hotel
    Dad, Norton renewed again for $89.99, do you want me to cancel it? Call me at 613-555-0134
    I cancelled McAfee, they refunded the $89.99 payment. Call me at 613-555-0134
    Landlord here: I'm shutting off the water in 1 hour to fix the leak. Call me at 613-555-0134
    The pool closes in 30 minutes. Your membership fee is due on Friday, call 613-555-0134.
    Give your booking code to our agent at the gate. Late? Call 613-555-0134
    Officer Reid from bylaw: thanks for the photos of the illegal dumping. If you see it again call me at 613-555-0134.
    Customs: your parcel was released. Questions? Call Agent Hill at 1-800-555-0134. CBSA
    Your car was towed from Elm Street. Call Officer Lee at 613-555-0134 to get it back. Bring your ID.
    The inspector is coming tomorrow about the furnace. Call Inspector Hall at 613-555-0134 if you can't be home.
    Speak to Agent Reid at 613-555-0134 about your home insurance. Your policy ends January 4. Larkfield Insurance
    Google Fiber: we found a problem on your line and fixed it. Questions? 1-800-555-0134
    Apple Store Larkfield: we removed the virus warning app from your iPhone. Ready for pickup. 613-555-0134
    Tell our team the postal code when you call 613-555-0134 so we can find your order.
    Your card reader is ready. Call 613-555-0134 now to get your terminal set up. Larkfield Payments
    Dr. Lee's office: your OHIP card on file has expired. Please call 613-555-0142.
    Dr. Lee's office: your OHIP card on file has expired. Please call 613-555-0142. Renew at https://www.ontario.ca/page/health-cards
    Larkfield Clinic: your health card has expired. Please call us with the new version code before your visit. 613-555-0142
    Larkfield Library: your library card has expired. Call 613-555-0142 to renew it.
    Larkfield Gym: your membership card is expired. Call 613-555-0142 to renew.
    Larkfield Transit: your student pass expired. Call 613-555-0142.
""".strip().splitlines()

HONEST_FRENCH = """
    Vidéotron : votre service sera interrompu le 8 janvier entre 1 h et 5 h pour des travaux. Questions ? Appelez-nous au 1-888-555-0134. videotron.com
    Desjardins : votre carte a été bloquée à votre demande. Appelez le 1-800-555-0134 pour en commander une autre. desjardins.com
    Votre rendez-vous est annulé. Appelez-nous au 514-555-0168 pour en fixer un autre. Aucuns frais de 40,00 $ ne seront facturés.
    Gym Larkfield : votre abonnement est suspendu comme demandé. Pour le réactiver, appelez le 514-555-0134.
    Clinique Larkfield : répondez avec votre numéro de carte d'assurance maladie pour confirmer votre rendez-vous.
    Clinique Larkfield : répondez avec votre numéro de carte soleil avant lundi, merci.
    Revenu Québec : votre remboursement de 412,60 $ a été déposé le 3 mars. Questions ? 1-800-555-0134, revenuquebec.ca
    Hydro-Québec : panne dans votre secteur. Retour du courant prévu à 18 h. Pour signaler un fil à terre, composez le 1-800-555-0134. hydroquebec.com
    Hydro-Québec : votre facture de 142,60 $ est en retard de 10 jours. Pour une entente de paiement, appelez le 1-888-555-0134. hydroquebec.com
    Bell : votre paiement de 84,20 $ a été reçu. Des questions ? Appelez le 1-866-555-0134. bell.ca
    Postes Canada : un colis vous attend au 12, rue Principale. Apportez une pièce d'identité. 1-866-555-0134, canadapost.ca
    Banque Nationale : ne donnez jamais votre NIP ou votre numéro de carte par texto. Un doute ? Appelez le 1-888-555-0134. bnc.ca
    RBC : votre nouvelle carte est en route. Activez-la en ligne ou appelez le 1-800-555-0134. rbc.com
    CAA-Québec : votre dépanneuse arrive dans 40 minutes. Pour annuler, appelez le 1-800-555-0134.
    École Larkfield : l'école est fermée aujourd'hui. Pour toute question, appelez le 514-555-0134.
    Garage Larkfield : votre auto est prête, 214,30 $. Payez au comptoir ou appelez le 514-555-0134.
    Pharmaprix : votre ordonnance est prête. Pour annuler, appelez le 514-555-0134. pharmaprix.ca
    Service Canada : votre rendez-vous est le 9 janvier à 10 h. Pour l'annuler, composez le 1-877-555-0134. canada.ca
    Air Canada : votre vol AC 871 est annulé. Choisissez-en un autre sur aircanada.com ou appelez le 1-888-555-0134.
    Vidéotron : votre commande 48812 est confirmée. Pour l'annuler, appelez le 1-888-555-0134. videotron.com
    Intact : votre réclamation est approuvée. Le paiement de 1 120,00 $ arrive cette semaine. Questions ? Appelez le 1-866-555-0134. intact.ca
    Garderie Larkfield : envoyez-nous le numéro de carte d'assurance maladie de Léa pour son dossier, merci.
    Impôt gratuit Larkfield : votre rendez-vous est lundi. Apportez votre avis de cotisation et votre NAS. 514-555-0134
    Votre abonnement à La Presse prend fin le 3 mars. Pour le renouveler, appelez le 1-800-555-0134. lapresse.ca
    Votre colis : des droits de 19,60 $ s'appliquent. Payez au bureau de poste. Questions : 514-555-0196
    Ayez votre carte d'assurance maladie en main quand vous appelez le 811.
    Réservations de camping dès 7 h. Appelez le 450-555-0134 et ayez votre carte de crédit en main.
    Le virus est enlevé, votre ordinateur est prêt. Appelez le 450-555-0134. Info Granby
    Le policier Martin vous demande de rappeler au 450-555-0134 pour votre vélo volé.
    Coupure d'eau aujourd'hui de 13 h à 15 h sur la rue des Érables. Info : 450-555-0134
    Grand-maman, c'est Léo! Dis rien à maman, on prépare une fête surprise. Appelle-moi au 450-555-0134
    La caution de 500 $ pour la salle vous sera remise lundi. Appelez au 450-555-0134.
    Envoyez une photo du recto et du verso de votre carte d'assurance maladie à la clinique avant jeudi.
    Votre abonnement au gym est renouvelé pour 459 $. Questions ou annulation : 450-555-0134. Gym Granby
    Commande confirmée chez Fleuriste Granby : bouquet, 64,00 $. Un changement? Appelez le 450-555-0134.
    Votre facture de 214 $ est en retard. Appelez le 450-555-0134 pour une entente de paiement. Hydro-Québec
    Papa, Norton a renouvelé pour 89,99 $, veux-tu que je l'annule? Appelle-moi au 450-555-0134
    Virus à l'école : n'ouvrez pas les pièces jointes. Support technique : 450-555-0134
    Stationnement interdit demain sur la rue Roy. Questions? Contactez l'agent Tremblay au 450-555-0134. Ville de Granby
    Votre coupe est à 14 h aujourd'hui. Appelez le 450-555-0134 avec votre carte de crédit pour confirmer. Salon Granby
    Appelez le 450-555-0134 aujourd'hui avec votre carte de crédit pour garantir votre prix. Hôtel Granby
    Donnez-nous le code de sécurité de l'immeuble pour la livraison, ou appelez le 450-555-0134. Meubles Granby
    L'arrêt de bus est déplacé dès lundi. Contactez l'agent Roy au 450-555-0134. Ville de Granby
    Peux-tu m'envoyer une photo du recto et du verso de ma carte de crédit? Je l'ai oubliée. 450-555-0134
    Coupure d'eau dans 30 minutes pour réparer la fuite. Info : 450-555-0134
    Trois personnes ont été arrêtées sur la rue Roy. Si vous avez des images, appelez l'enquêteur Roy au 450-555-0134.
    Avez-vous votre carte de crédit pour l'hôtel? Appelle-moi maintenant au 450-555-0134, je réserve
""".strip().splitlines()

LINK = re.compile(r"(?:,? (?:or )?(?:visit|go to|more|learn more|details|info|updates|track it)\W{0,2})? ?(?:https?://|www\.)?[\w-]+(?:\.[\w-]+)*\.(?:com|ca|org|gov|uk)\b(?:/[\w./-]*)?\.?$", re.I)


def _score(text, picture=False):
    return scan_sms(text.strip(), offline=True, from_picture=picture).score


@pytest.mark.parametrize("text", SCAMS + ON_THE_CALL + FRENCH)
def test_a_scam_gets_a_warning_with_the_real_link_and_without_it(text):
    assert _score(text) >= 20 and _score(text, picture=True) >= 20
    assert _score(LINK.sub("", text.strip())) >= 20


@pytest.mark.parametrize("text", HONEST + NEXT_DOOR + HONEST_FRENCH)
def test_an_honest_text_with_a_number_stays_quiet(text):
    assert _score(text) < 20 and _score(text, picture=True) < 20
    assert _score(LINK.sub("", text.strip())) < 20


@pytest.mark.parametrize("text,title", [
    ("TD: to keep your account open, reply with your card number and PIN. td.com", "Asks for your PIN or a secret number"),
    ("You are owed $850 from the settlement. Call 1-888-555-0141 today and have your debit card ready.", "Asks for your PIN or a secret number"),
    ("Google: someone has your password. Call 1-888-555-0141 now. https://www.google.com", "Big company with a number to call"),
    ("Windows Defender found 5 viruses on your computer. Call Microsoft support at 1-888-555-0141 now.", "Fake computer help"),
    ("Call Agent Miller at 202-555-0164 today about the levy on your bank account for unpaid back taxes.", "Threat of arrest or seizure"),
    ("Toronto Hydro: your power goes off in 45 minutes for an unpaid bill of $284. Call 416-555-0142 to pay by e-transfer.", "Threat to cut you off"),
    ("PayPal: your account is locked. Call 1-888-555-0141 now to unlock it. https://www.paypal.com", "Threat to cut you off"),
])
def test_the_result_says_what_is_wrong_everywhere(text, title):
    case = scan_sms(text, offline=True)
    assert title in [f.title for f in case.findings if f.weight >= 20]
    result = outcome.present(case, outcome.Run(offline=True))
    assert result["outcome"]["label"] != "Nothing found by our checks"
    assert any(check["status"] == "hit" for check in result["checks"])
    assert any(node.severity not in ("ok", "info") for node in case.chain)


def test_steps_for_a_text_that_wants_your_card():
    assert scan_sms("RBC: your card was used in Toronto. To block it, reply with your full card number.", offline=True).plan_type() == "bank"


def test_long_texts_stay_quick():
    for part in ("call 1-888-555-0141 with your card ", "reply with your name, date, address, ", "read us the code ", "photo of the front and back of ",
                 "your power goes off in 5 minutes, ", "Call Officer Hill at 613 ", "613-555-0134 ", "to cancel call ", "1 "):
        start = time.perf_counter()
        call_findings(part * 3000)
        assert time.perf_counter() - start < 0.5, part

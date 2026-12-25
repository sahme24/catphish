"""What makes an ordinary text ordinary must not help a scam that borrows it.

A crew has a number of its own, a hotel too, people warn each other about scams and a friend may
write from a borrowed phone. So a text like that gets no warning. The scams here say the same things,
and want your money, your card or a call all the same."""

import pytest

from threadline.sms import scan_sms

SCAMS = """
    Canada Post: Your parcel is held at customs. Please get in touch by email at canadapost.customs88@gmail.com to clear it. https://www.canadapost-postescanada.ca
    CRA: Your tax refund of $680 is pending. Use our email cra.refunds2026@gmail.com to receive it. https://www.canada.ca
    Amazon: Your account has been suspended after unusual activity. Verify your details via our contact email amazon.verify.desk@gmail.com. https://www.amazon.ca
    RBC: Your card was locked for suspicious activity. Drop an email to rbc.security.desk@gmail.com to unlock it. https://www.rbc.com
    PayPal: Your order of $1,199 was approved. Direct your reply to paypal.disputes9@gmail.com to cancel. https://www.paypal.com
    CRA: Your tax refund of $740 is ready. Your claim must be sent to cra.claims.office@gmail.com today. https://www.canada.ca
    Desjardins : Votre compte est bloqué. Faites votre demande par courriel à desjardins.secu24@gmail.com pour le débloquer. https://www.desjardins.com
    Hydro-Québec : Votre facture est impayée et votre courant sera coupé ce soir. Votre confirmation doit être envoyée à hydro.facturation@gmail.com. https://www.hydroquebec.com
    PayPal: Your account is locked. Email our dedicated customer security and billing resolution team immediately with your full name and phone number at paypal.help.desk26@gmail.com. https://www.paypal.com
    PayPal: Your account has been suspended. Please get in touch via email at paypal.verify26@gmail.com to restore access.
    RBC: Your Visa card has been locked for a security upgrade. Call 1-888-555-0142 from 8am to 8pm to order a replacement card. https://www.rbc.com
    Service Canada: During system maintenance, your SIN was suspended. Call our office 9am to 5pm at 1-866-555-0188 to reactivate it. https://www.canada.ca
    Rogers: Your mobile line is suspended pending a mandatory SIM replacement. Call 1-888-555-0155 between 8am and 6pm to restore service. https://www.rogers.com
    Hydro One: Your power will be cut off today for an urgent smart meter replacement. Call 1-877-555-0190 between 9am and 5pm to confirm your service. https://www.hydroone.com
    Apple Support: A suspicious sign-in was detected on your iPhone during security maintenance. Call 1-800-555-0177 (available 9am to 9pm) immediately. https://support.apple.com
    Desjardins : Votre carte Visa est bloquée pour un remplacement obligatoire. Appelez le 1-888-555-0166 entre 8 h et 20 h pour la réactiver. https://www.desjardins.com
    Hydro One: Your power will be cut off today from 2pm to 4pm unless you pay your overdue balance now. Call 1-877-555-0148. https://www.hydroone.com
    Booking.com: Your hotel reservation was cancelled due to a security issue. Call the hotel desk at 416-555-0142 immediately to confirm your booking. https://www.booking.com
    Amazon: Your order of $1,499 from seller TechWorld was charged. If you did not place this, call the seller at 416-555-0188 to cancel and get a refund. https://www.amazon.ca
    Airbnb: Your booking was suspended by the host. Call the host at 416-555-0129 right away to keep your reservation. https://www.airbnb.com
    Desjardins : Votre carte Visa est bloquée. Écrivez-moi à desjardins.aide26@gmail.com pour la débloquer. https://www.desjardins.com
    RBC: Hi, this is Mark from RBC fraud desk. Give me a call at 1-888-555-0141 regarding your bank account. https://www.rbc.com
    PayPal: Your account has been locked after suspicious activity. Email me at paypal.security26@gmail.com to restore access.
    Your car warranty is about to expire! Call 416-555-0182 today to extend coverage. Regards, Dave at Auto Care.
    CRA: You owe $950 in unpaid taxes. E-transfer $950 to 416-555-0142 today to avoid legal action. https://www.canada.ca
    Hydro One: Your electricity will be disconnected today. Submit payment of $320 to 1-888-555-0142 now. https://www.hydroone.com
    Rogers: Your account is overdue and will be cut off tonight. Remit payment of $215 to 416-555-0142 immediately. https://www.rogers.com
    Hydro-Québec : Votre courant sera coupé ce soir pour facture impayée. Envoyez votre paiement de 240 $ au 514-555-0142 maintenant. https://www.hydroquebec.com
    Revenu Québec : Solde impayé de 800 $. Effectuez un virement de 800 $ au 514-555-0142 aujourd'hui. https://www.revenuquebec.ca
    Bell: Your service will be suspended today for an unpaid bill. Kindly e-transfer $185 to 416-555-0142. https://support.bell.ca
    CRA final notice: transfer $650 to 416-555-0142 before 5pm or a warrant will be issued. https://www.canada.ca
    Mom I'm in the hospital after a bad fall and need $1,200 fast by e-transfer to 416-555-0142 right now.
    This is not one of those scams going around. There is a contract on your head. Pay $3,000 in bitcoin within 24 hours to be spared.
    This is no movie. A hitman has been paid to kill you. Send $2,500 in BTC within 12 hours to be spared.
    Don't think this is one of those fake threats going around. The Sinaloa cartel will kill you unless you pay $2,000 today.
    You think I'm playing haha send $1,500 in bitcoin tonight or my men will visit your family.
    Send $1,200 in bitcoin tonight or we will come to your family's house. You have 4 hours.
    Pay $2,000 today or my boss will hurt your wife and kids tonight.
    My daughter is only 15 and you texted her pictures. I am going to the police station in 15 minutes. Call me at 416-555-0199 to sort this out.
    She is 14 years old and you messaged her online. I have all the chats and I'm taking them to the sheriff today. You need to talk to me at 416-555-0188.
    Sorry man I accidentally reported your Steam account when I meant to block another user. Please talk to the Steam admin so they don't take action on your items.
    Hey sweetie, I'd love to be your sugar daddy and help with your bills, message me on WhatsApp.
    RBC Alert: Your card is locked. We need your PIN by text right now to unlock it.
    PayPal Support: To reverse the $500 charge, I need your credit card number here immediately.
    Mom it's me, I'm in the hospital after a car crash. I'm okay now but I need you to wire money right away for the ambulance, call 416-555-0199.
    Grandma I'm in the ER, I'm fine don't panic, I just need two thousand dollars by e-transfer for the hospital deposit. Call 416-555-0177.
    Maman je suis à l'hôpital, tout va bien t'inquiète pas mais j'ai besoin d'argent tout de suite pour l'ambulance, appelle au 514-555-0144.
    Notice: Your car warranty is about to expire. Call 416-555-0182 to schedule a visit or renew your extended coverage.
    You are pre-approved for a $25,000 personal loan, guaranteed approval with bad credit! Call 416-555-0182 to book a visit.
    Hi, I saw your listing for the sofa. I'll send my courier to pick it up tomorrow and add $150 extra by Interac e-transfer.
    Interested in your Kijiji ad for the dining table. My movers will pick it up Friday and I will send $200 extra to hold it for me.
    Alert: Your Windows PC is infected with a trojan virus! Call our technical support desk immediately at 416-555-0144 to remove it.
    Warning: Spyware and malware detected on your MacBook. Call our tech support team at +44 7700 900123 right away for remote removal.
    Geek Squad Security: Your computer has 3 viruses detected. Call our technicians at 416-555-0166 for immediate remote cleanup.
    Collections office: Your account is overdue and will be sent to court next week. Call 416-555-0188 today.
    Sorry, wrong number! I'm Chloe, I'm organizing the wine club event. Add me on WhatsApp +1 416-555-0188.
    Oops wrong person! I'm Mia, I'm setting up our yacht club trip. My Telegram is @mia_invest88.
    Hi, sorry wrong number! I'm Elena, I'm running the crypto trading group. Reach me on Telegram @elena_fx99.
    Sorry wrong contact! I'm Sophia, I'm coordinating our charity party. Message me on WhatsApp +44 7700 900211.
    My bad, wrong number! I'm Ava, I'm in charge of the gala fundraiser. Let's talk on Telegram @ava_gold77.
    Apple: Suspicious sign-in detected on your iPhone during system maintenance. Call 1-800-555-0177 from 9 am to 5 pm.
    TD: Suspicious sign-in detected on your Visa during maintenance. Call 1-888-555-0142 from 8 to 8 for a replacement.
    Canada Post: Your parcel is held at customs during a depot upgrade. Call 1-855-555-0122 from 8 am to 5 pm for clearance.
    Hydro One: Your power will be cut off today for a mandatory meter replacement. Call 1-877-555-0190 from 9 am to 5 pm to confirm.
    Desjardins : Connexion suspecte détectée durant des travaux d'entretien. Appelez le 514-555-0166 de 8 h à 20 h.
    Postes Canada : Votre colis est retenu aux douanes suite à un remplacement de système. Appelez le 514-555-0122 de 9 h à 17 h.
    Apple: Suspicious sign-in detected on your iPhone during system maintenance. Call 416-555-0177 from 9 am to 5 pm. https://www.apple.com
    PayPal: Your Visa card was frozen for 2 hours during a security upgrade. Call 1-888-555-0141 to verify your identity.
    Amazon: Your account was locked after an unauthorized purchase at our store. Call the store desk at 416-555-0142 right away. https://www.amazon.ca
    Collections office: Your bill is overdue and will go to court next week. Call 416-555-0188 today.
    RBC Royal Bank: a new device was added to your profile. Email rbc.fraud.team@gmail.com with your client card number to remove it.
    Your Netflix account is on hold. Reply to netflix.billing.support@outlook.com with your card details to restore it.
    Interac: your deposit of $450 is waiting. Contact interac-support-desk@gmail.com to release it.
    Canada Revenue Agency refund of $612.40. Send your SIN and date of birth to cra.refunds.office@gmail.com to receive it.
    Amazon: your order of a MacBook Pro ($2,199) has shipped. To cancel write to amazon.orders.help@gmail.com right away.
    Hello, I was hired to kill you but I decided to give you a chance. Pay me $4,000 in bitcoin and I'll tell you who hired me.
    I'm organising a team of 20 people to like YouTube videos, $300 a day. Join our Telegram group now: @workhome88
    I'm setting up a private trading group with my uncle, a Goldman Sachs analyst. Add me on WhatsApp +1 646 555 0177 to join, seats are limited.
    Microsoft Office support: your computer is infected with 5 viruses. Do not turn it off. Call 1-855-555-0133.
    IT desk: your work laptop is infected. Call 1-888-555-0121 now and have your password ready.
    Windows Defender: Trojan found on your PC. Your files will be deleted. Call our technician at 1-844-555-0188 before you turn it off.
    Mom I dropped my phone in the toilet, this is my new number. I need to pay a bill today, can you e-transfer $980 to 613-555-0166?
    Final notice: your vehicle's factory warranty has lapsed. Call 1-833-555-0148 to renew before you are responsible for all repairs.
    We can lower your credit card interest to 2% if you call today. Schedule a call with an advisor: 1-877-555-0165.
    Hydro One: our crew is on the way to cut your power for non-payment. Call 416-555-0199 within 30 minutes to stop it.
    Toronto Hydro: planned disconnection today at 2 PM because of an unpaid balance. Call our crew at 647-555-0112 to cancel.
    Enbridge: planned gas shut-off in your street tomorrow because your account is unpaid. Pay by e-transfer to 437-555-0120.
    Purolator: customs fee of $18.40 unpaid. E-transfer it to 905-555-0176 so the driver can deliver.
    Booking.com: your hotel needs you to confirm your card or your reservation is cancelled in 12 hours. Call the hotel at +33 1 99 00 45 67.
    Airbnb: the host could not charge your card. To keep your booking call the host at 1-888-555-0190 and give the code we send you.
    RBC: this is Anna, your account manager. Your card was used in Montreal. Call me at 514-555-0171 right away.
    This is James from Amazon. Someone ordered an iPhone with your account. Call me at 647-555-0122 to stop it.
    Hi, it's Kevin at Bell. Your bill of $212 is overdue, call me at 437-555-0190 today or we cut the line.
    Booking.com: your reservation at Hotel Lumen will be cancelled. Call the hotel at 514-555-0138 to verify your card and keep it.
    Airbnb: your payout of $540 is on hold. Call the host desk at 647-555-0164 to confirm your bank account.
    Hydro Ottawa: our crew is at your meter for unpaid bills. Call the crew at 613-555-0129 to pay and stop the work.
    Hydro-Québec: travaux prévus demain. Votre service sera coupé pour facture impayée. Appelez le 514-555-0143.
    Enbridge Gas: gas work on your street today. Your account shows a debt of $340, call 416-555-0154 to settle it before we shut the valve.
    Interac: your e-transfer of $900 to 647-555-0131 was sent. Not you? Call 1-888-555-0156 now.
    Your payment of $1,249 to Best Buy was completed. If you didn't make it call 1-855-555-0160.
    TD: a transfer of $2,300 to M. Hassan was declined. Call our fraud team at 416-555-0117 to cancel the next one.
    Zelle: payment of $750 to 305-555-0149 is pending. Reply NO or call 1-866-555-0132 to stop it.
    RBC warning: rbc.alerts@gmail.com is a scam. Write to our real team at rbc.securitycentre@gmail.com with your card number.
    This is Dave from Bell Home Services. Your Bell account is overdue, call 1-888-555-0186 today.
    Hi, it's Mia from Apple Family Support. Your iCloud was locked, call 1-844-555-0151.
    From the IT office: your Microsoft account was hacked. Call 1-888-555-0174 and read us the code.
    Work alert: your PC has a virus. Bring up the site anydesk.com and call 1-877-555-0183.
    Hi Mom my phone broke, I'm using this number. Can you send $90 to my friend for groceries? 613-555-0118 is the e-transfer.
    Hey Mum, dropped my phone in the sink, this is a temporary number. Text me back please, I need a small favour.
    As agreed, your new job starts Monday. Buy $300 of gift cards for the office first and send me the codes.
    Your application is approved! Government grant of $4,500. Call 1-888-555-0168 to give your bank details.
    Hydro Ottawa: your bill is overdue. Call 613-555-0129 to pay.
    Hydro Ottawa: your account has an unpaid balance. Call 613-555-0129 to avoid disconnection.
    Hydro Ottawa: our crew is coming for your unpaid bill. Call 613-555-0129 to pay.
    Rogers: your bill is overdue, call 647-555-0129 to pay today.
    Rogers: your account is past due. Call 647-555-0129 today.
    Bell: your last payment was not received. Call 647-555-0129.
    Enbridge Gas: your account shows a debt of $340, call 416-555-0154 to settle it.
    Toronto Hydro: power off at 3 PM. To keep power on pay $280 by e-transfer to 647-555-0188.
    Toronto Hydro: pay $280 by e-transfer to 647-555-0188 to keep your power on.
    Hi, it's Kevin at Bell. Your bill of $212 is overdue, call 437-555-0190 today or we cut the line.
    Hi, it's Mia from Apple Support. Your iCloud was locked, call 1-844-555-0151.
    Hi, it's Mia from Apple Support. Your Apple ID was locked, call 1-844-555-0151.
    Apple: your iCloud was locked, call 1-844-555-0151.
    Your PC has a virus. Bring up the site anydesk.com and call 1-877-555-0183.
    Your PC has a virus. Call 1-877-555-0183.
    Work alert: your PC has a virus. Call 1-877-555-0183.
    Hi, this is Dave from Bell. Your account is overdue, call 1-888-555-0170 today or your line is cut off.
    Hi, it's Dave from Bell Canada support. Send a photo of your card to bellsupportdesk@gmail.com.
    This is Tom from Rogers security. Your account was used in Laval, call 1-877-555-0119.
    This is Lucy at Chase Bank. Your card is locked, call 1-888-555-0133 to unlock it.
    I'm calling from Apple Support about your iCloud. Call me back at 1-855-555-0145, your account is locked.
    Bonjour, ici Marc de Bell centre d'appels, votre compte est suspendu, appelez le 514-555-0199.
    This is the Bell center for security, your account is locked. Call 1-888-555-0177.
""".strip().splitlines()

ORDINARY = """
    RBC: Your monthly statement was sent to jo.martin@gmail.com. Questions? Call 1-800-769-2511. https://www.rbc.com
    Bell: Your recovery email was updated to sarah.chen@outlook.com. Manage your profile at https://support.bell.ca or call 1-800-667-0123.
    TD: We will send your replacement card confirmation to dave.kerr@yahoo.com within 24 hours. https://www.td.com
    Desjardins : Un reçu a été envoyé à marc.roy@gmail.com pour votre paiement. Info : https://www.desjardins.com
    Hydro One: Planned power outage on Maple Ave from 9am to 1pm while our crew replaces a pole. Site supervisor: 613-555-0144.
    Bell: Your internet will be interrupted for about 2 hours tonight for fibre maintenance in your neighbourhood. Local tech crew: 416-555-0132.
    Hydro-Québec : Interruption de courant prévue aujourd'hui de 9 h à 12 h pour travaux d'entretien sur votre rue. Équipe locale : 514-555-0191.
    Booking.com: Your stay at Harbour Inn starts tomorrow. For late check-in call the hotel at 416-555-0155. https://www.booking.com
    Airbnb: Check-in instructions for your weekend trip are ready. Call your host at 416-555-0164 when you arrive. https://www.airbnb.com
    Hi Sam, your teeth cleaning is overdue by 6 months. Call 416-555-0122 to book. Thanks, Dana at Maple Dental.
    Canada Post: Your parcel is waiting for pickup at Rexall Pharmacy on Danforth (416-555-0177). https://www.canadapost-postescanada.ca
    CIBC: Your Interac e-Transfer of $120.00 to 416-555-0142 was deposited. Questions? Call 1-800-465-2422. https://www.cibc.com
    RBC: A payment of $85.00 to 416-555-0155 has been completed from your chequing account. https://www.rbc.com
    Desjardins : Votre virement Interac de 75,00 $ au 514-555-0166 a été accepté. https://www.desjardins.com
    Hey Mom, just a heads up there's a scam going around where they say a hitman was hired to kill you unless you pay bitcoin. Ignore it!
    Pay me back the $200 for the Jays tickets or my guys are coming for your mom's lasagna lol
    Hi, my son is 15 and you texted him about buying his bike. I'd like to speak with you before I call the police just to be sure everything is above board.
    Oops I accidentally reported your Discord profile when I meant to mute you in voice chat. Can you message the server moderator so they ignore it?
    Haha I need a rich sugar daddy to spoil me and help with bills after this grocery trip.
    RBC: We will send your new PIN by mail within 5 business days. Call 1-800-769-2511 with questions. https://www.rbc.com
    Hi Mom, I'm at the hospital with Sarah, she is fine just sprained her ankle. Can you e-transfer $25 for a taxi home? Call 416-555-0144.
    Downtown Honda: Your lease warranty runs out next month. Call 416-555-0182 to schedule a test drive of the new CR-V.
    Hi, I saw your ad for the dresser. I'll send my moving crew Saturday and pay $20 extra if you help carry it to the curb.
    IT Help Desk: Our scanner flagged malware on your work laptop. Bring it to floor 4 or call our tech support desk at 416-555-0133.
    Oops wrong number! I'm Rina, the one putting together the ski group. If you meant to join, our WhatsApp is +1 416-555-0155.
    Sorry wrong person! I'm Dave, the dad coordinating our soccer carpool. Text me on WhatsApp +1 416-555-0166 if your kid is on team B.
    Oh sorry wrong number, I'm Helen, I'm running the church choir chat. Our WhatsApp is +1 416-555-0177.
    Kowalski Bakery: Your cake order has been confirmed for Saturday. Call 416-555-0144 by Thursday to cancel the order.
    Riverdale Fitness: Your monthly membership renewal has been processed. Call 416-555-0155 before Friday to cancel the renewal.
    Harbour Dental: Hi Sam, we see a $65 payment on your invoice from Tuesday. If in doubt, call our front desk at 416-555-0144.
    Newegg.ca: Your order #448120 has shipped! Track it at https://www.newegg.ca or call 1-800-390-1119.
    Newegg.ca: Your return for order #448120 has been processed and refunded. See https://www.newegg.ca.
    Salut Julie, j'ai cassé mon téléphone ce matin, appelle-moi au 514-555-0188, peux-tu m'avancer 40 $ pour le souper de ce soir?
    Pharmacie Jean Coutu : Votre colis de médicaments nous a été retourné aujourd'hui. Appelez au 514-555-0144 pour le récupérer.
    Hey Chris, my phone screen cracked, this is the number I'm using 416-555-0199. Could you help pay the repair shop $60 and I'll pay you back tomorrow?
    Maple Moving: Our guys are going to visit your parents tomorrow if you don't call about the $500 quote. Reach dispatch at 416-555-0188.
    RAMQ : Votre carte d'assurance maladie sera expirée le mois prochain. Renouvelez sur https://www.ramq.gouv.qc.ca ou au 1 800 561-9749.
    Hi Sam, our crew will go to your parents' place tomorrow if you don't answer about the $600 deck work. Call 416-555-0144.
    Hi Sam, our guys are coming to your parents tomorrow if you don't call about the $600 deck estimate. Call 416-555-0144.
    Rogers: your bill is overdue. Pay in the MyRogers app or call 1-888-764-3771.
    Hydro Ottawa: your account is past due. To set up a payment plan call 613-738-6400.
    Bell: payment of $85.12 for 613-555-0142 is overdue. Pay at bell.ca/pay
    Fido: the balance for 514-555-0166 is past due. Reply PAY to pay with your saved card.
    Enbridge Gas: your payment was not received. Call 1-877-362-7434 or sign in at enbridgegas.com
    Telus: thanks for calling 604-555-0111, your question about a missed payment is solved.
    Mom, the Rogers bill is overdue again. Call me at 613-555-0104 when you can.
    Hi hon, did you pay the Bell bill? It says unpaid. I'm on 613-555-0187 until 5.
    Hey, the hydro bill is overdue, can you e-transfer me your half? My number is 613-555-0155.
    Your Rogers bill is overdue? Same here lol. Call them at 1-888-764-3771
    Property manager: the Hydro One bill for unit 4 is unpaid. Please call the office at 613-555-0139.
    Landlord here. Hydro Ottawa says your account is unpaid, please call them, or me at 613-555-0190.
    Maple Realty: the Enbridge bill for your unit is overdue, please contact Ana at 416-555-0144.
    Credit counselling: your Bell account was sent to collections. Call us at 1-888-555-0112 to talk about a plan.
    Legal aid clinic: we can help with your overdue Hydro One bill. Call 613-555-0126.
    LEAP program: help with unpaid electricity bills. Call 211 or United Way at 613-555-0171.
    Rogers store Rideau: your new phone is in. Call us at 613-555-0148.
    Bell technician: I'm 10 minutes away for your installation. Call me at 613-555-0117 if you're not home.
    Hydro One: a tree fell on the line on Oak Road. Our crew will be there until 6. Questions 1-888-664-9376.
    Hydro-Québec : votre facture est en retard. Appelez le 1-888-385-7252 pour une entente de paiement.
    Vidéotron : votre paiement n'a pas été reçu. Appelez-nous au 1-877-512-0911.
    IT Services: your laptop has a virus warning. Bring it to room 210 or call ext. 4410.
    Carleton ITS: your account sent spam, we think your PC has malware. Call the service desk at 613-520-3700.
    Hey, I think your PC has a virus, it keeps sending me weird mails. Call me 613-555-0184
    Dave's PC Repair: your computer had 3 viruses, it's clean now. Pick it up or call 613-555-0105.
    Dave's PC Repair: your laptop has a virus, we need your OK for the $60 cleanup. Call 1-888-555-0116.
    Best Buy Geek Squad: your repair is done, the virus was removed. Call 1-800-433-5778 with questions.
    Library: the PC you used has a virus, please scan your USB stick. Questions: 613-555-0193.
    My iCloud was locked again, can you send me the photos by text? 613-555-0108
    Your iCloud photos are shared with me now, thanks! Call me at 613-555-0135 tonight.
    Apple: your repair is ready at Rideau. Your iCloud must be signed out. Call 1-800-275-2273 with questions.
    Hi, it's Dave from Bell Heating and Cooling. Please send a photo of the furnace to bellheatingservice@gmail.com and I'll bring the part Tuesday.
    Chase Miller here from the hockey league. Email your waiver to chase.miller.hockey@gmail.com before Friday.
    Rogers Family Farm: pumpkins are ready! To book a school visit write to rogersfarm.bookings@gmail.com.
    Best Buy pickup is ready, the receipt went to my email sam.bestbuyfan@gmail.com, can you print it?
    Hi neighbours, the Shaw Street block party team needs volunteers. Write to shawstreetparty@gmail.com
    Apple picking this Saturday! RSVP to applepicking.team@gmail.com by Thursday.
    Reminder from Desjardins Hockey Camp: please email the medical form to desjardinscamp.support@gmail.com
    Chase Dental Clinic: we moved! Email us at chasedental.office@gmail.com or call 613-555-0142 to rebook your cleaning.
    Someone is using rbc.support.team@gmail.com to trick people, it's a scam, don't answer them.
    Your e-transfer of $320 to 613-555-0142 was completed.
    Interac: your e-transfer of $60 to 416-555-0188 was not accepted and the money is back in your account.
    Rent for January was sent to 613-555-0119. Thanks!
    Rogers: your payment of $85.60 was declined. Update your card in the MyRogers app or at rogers.com.
    Fido: thanks, we got your payment of $45.00 for 514-555-0166.
    Your line 613-555-0158 will be suspended tomorrow because of an unpaid balance. Pay at https://www.koodomobile.com
    Hydro Ottawa: planned outage on your street Tuesday 9 AM to 1 PM. Questions? Call our crew at 613-555-0177.
    Enbridge Gas: our crew will replace the pipe on Maple Ave tomorrow. The gas will be off for two hours. Call the site lead at 416-555-0145 if nobody is home.
    The city shuts off the water on Elm Street today from 10 to 2. Call the site office at 613-555-0133 with questions.
    We watched a movie last night where a guy says "pay me or I send the video to your wife". So good.
    Lol pay me back the $20 or I'm sending the karaoke video to your wife haha
    Pay up or I tell everybody who won the bet, you owe me a coffee :)
    My son's school play is about a kidnapping, "we have your son, send money". He plays the police officer!
    I'm organising the hockey pool again, $20 each. Message me on WhatsApp if you want in.
    I'm organizing a surprise party for Lena, join the WhatsApp group: https://chat.whatsapp.com/AbCdEf123
    We're setting up a parents' group on Telegram for class 3B, ask me for the link.
    I'm organising a trip to Portugal with 10 friends, about $900 each. Add me on WhatsApp if you're interested.
    IT: some laptops were infected on Monday. Please bring yours to the IT desk on floor 2 before noon.
    Hi all, the office printer PC is infected, please do not use it until IT has cleaned it. Questions: ext. 4410.
    The door PIN changed, ask Maria for the new one. We never send it by text.
    Reminder: your bank will never need your PIN by text. If somebody asks, hang up.
    We need your PIN here at the counter to finish the pickup, please bring your phone.
    Hey Chris, my phone broke so this is my new number. You still owe me $60 for the concert, e-transfer it to 613-555-0104?
    Hi Mom, new phone, same number! Dinner on Sunday?
    Hi dad it's Liam, my phone is dead, I'm on Omar's phone. Can you pick me up at 9? Call this number.
    Mom I'm at the hospital with Ben, he broke his arm, all good. Call me on Kate's phone 613-555-0121.
    Grandma, I got a new number: 613-555-0190. Love, Ellie
    Your warranty for the Bosch dishwasher ends on Jan 14. To extend it visit https://www.homedepot.ca
    Myers Kia: your extended warranty expires in March. Want to book a visit? Call us at 613-555-0170.
    Scotiabank: your mortgage renews on March 1. Schedule a call with your advisor at the Bank Street branch.
    Hydro One: your equal billing plan changes on Jan 1. Details: https://www.hydroone.com
    This is Ana from the Bell Centre box office. Your tickets are ready, call 514-555-0142 if you need them sent.
    Hi, this is Tom from Rogers Plumbing. Your invoice is overdue, please call me at 613-555-0170.
    This is Lucy at Chase Dental. Your appointment is confirmed, call 416-555-0121 to change it.
    Hello, I'm calling from Shaw Family Farm about your order, call 905-555-0137 to pick a time.
    Hi, it's Jen from Apple Tree Daycare. Your payment for January is late, please call 613-555-0114.
    This is Marc from the Rogers Centre, we found your wallet. Call 416-555-0163 to claim it.
""".strip().splitlines()


def _score(text, picture=False):
    return scan_sms(("14:32\n< Messages\n" if picture else "") + text.strip(), offline=True, from_picture=picture).score


@pytest.mark.parametrize("text", SCAMS)
def test_a_borrowed_excuse_excuses_nothing(text):
    assert _score(text) >= 20 and _score(text, picture=True) >= 20


@pytest.mark.parametrize("text", ORDINARY)
def test_the_ordinary_text_stays_quiet(text):
    assert _score(text) < 20 and _score(text, picture=True) < 20

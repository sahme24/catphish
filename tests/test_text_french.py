"""Scam texts in French, and the honest texts closest to them. All messages here are invented."""

import time
import unicodedata

import pytest

from threadline.sms import scan_sms
from threadline.stories import as_told
from threadline.text_french import french_findings

from growth import growth

LINK = "https://k7m2-info.com/a9"

SCAMS = {
    "\"Wasn't you?\" with an unknown link": [
        "Un virement de 1 120 $ a été demandé sur votre compte. Si ce n'est pas vous, annulez ici : " + LINK,
        "Nouvel appareil ajouté à votre compte. Vous n'êtes pas à l'origine ? Bloquez-le : " + LINK,
        "Un bénéficiaire (J. MARTIN) a été ajouté. Si vous n'avez pas fait cette demande, annulez-la via " + LINK,
        "Votre virement instantané de 950 € va partir. Pas vous ? Cliquez ici " + LINK,
        "Un achat de 245 € est en cours sur votre carte. Si vous n'en êtes pas l'auteur, faites opposition sur " + LINK,
        "Connexion depuis Paris à 03 h 12. Si ce n'était pas vous, sécurisez votre accès : " + LINK,
        "Paiement de 61,40 $ accepté. Annulez-le si ce n'est pas vous " + LINK,
        "Un numéro a été ajouté à votre profil. Si c'est pas toi, clique ici " + LINK,
    ],
    "Parcel that needs something from you": [
        "Postes Canada : votre colis est retenu au centre de tri. Payez les frais de douane de 2,99 $ ici : " + LINK,
        "Postes Canada: Votre paquet n'a pas pu être livré, l'adresse est incomplète. Mettez à jour votre adresse: " + LINK,
        "Purolator : livraison échouée, reprogrammez la livraison et réglez 1,95$ de frais de traitement " + LINK,
        "Ton colis est bloqué à la douane, clique ici pour payer les frais " + LINK,
        "Bonjour, votre envoi n'a pas pu être remis faute de numéro civique. Précisez votre adresse : " + LINK,
        "Colis en attente de dédouanement. Réglez 2,99$ ici " + LINK,
        "Mondial Relay : colis retourné sous 48 h sans action. Programmez une nouvelle livraison " + LINK,
    ],
    "Unpaid toll or ticket": [
        "SAAQ : contravention impayée de 128 $ à votre nom. Payez dès ce soir ou votre permis tombe : " + LINK,
        "Ville de Montréal : votre constat d'infraction est en retard, réglez votre amende ici " + LINK,
        "Péage A-25 : un solde impayé de 6,49 $ est à votre dossier. Évitez des frais : " + LINK,
        "Vous avez un constat de stationnement non payé, dernier rappel avant majoration " + LINK,
        "A30 Express : votre passage au pont n'a pas été payé. Réglez 5,20 $ maintenant : " + LINK,
        "Ville de Laval : amende de stationnement non réglée, des frais s'ajouteront demain. " + LINK,
        "Pont A-25 : solde de 7,80 $ dû. Payez pour éviter une pénalité " + LINK,
        "Antai : dossier d'infraction en attente de règlement " + LINK,
        "Votre vignette Crit'Air est obligatoire, commandez-la avant l'amende : " + LINK,
    ],
    "Benefit or tax money on hold": [
        "RAMQ : votre carte soleil expire bientôt. Renouvelez-la en remplissant le formulaire : " + LINK,
        "Revenu Québec : vous avez droit à un crédit de solidarité de 412 $. Réclamez-le ici " + LINK,
        "SAAQ: mise a jour requise de votre permis de conduire. Completez votre dossier: " + LINK,
        "RAMQ : vos renseignements sont périmés. Mettez à jour votre dossier pour garder votre couverture " + LINK,
        "Nouvelle Carte Vitale prête pour vous, remplissez vite le formulaire " + LINK,
        "SAAQclic : votre dossier sera fermé si vous ne confirmez pas votre identité " + LINK,
        "Votre immatriculation sera suspendue, vérifiez votre dossier " + LINK,
    ],
    "Refund with an unknown link": [
        "ARC : un remboursement d'impôt de 388,20 $ vous attend. Déposez-le ici : " + LINK,
        "Hydro-Québec : vous avez été surfacturé. Un remboursement de 142,60 $ est disponible : " + LINK,
        "Virement Interac de 250,00 $ de Hydro-Quebec en attente. Déposez vos fonds : " + LINK,
        "Bell vous a envoyé un remboursement de 73,20 $. Cliquez pour le déposer dans votre compte " + LINK,
        "Revenu Québec vous doit 412,80 $. Acceptez le dépôt : " + LINK,
        "ARC: ton remboursement est pret, depose le maintenant " + LINK,
        "Vidéotron : vous avez payé en double, récupérez 84,20 $ " + LINK,
    ],
    "Threat to cut you off": [
        "Desjardins : votre accès AccèsD est suspendu. Validez votre identité : " + LINK,
        "Banque Nationale : activité inhabituelle dans votre compte. Vérifiez vos informations ici " + LINK,
        "Caisse Desjardins - votre carte a ete bloquee pour raison de securite, debloquez la ici " + LINK,
        "Vidéotron : votre facture est impayée, votre service sera interrompu aujourd'hui. Régularisez : " + LINK,
        "Hydro-Québec : votre paiement de juin a été refusé. Évitez le débranchement, payez ici " + LINK,
        "Desjardins : votre profil AccèsD a été verrouillé. Déverrouillez-le " + LINK,
        "BNC: nous avons bloque une transaction de 612$. Verifiez votre compte " + LINK,
        "Hydro-Québec : dernier avis avant coupure. Réglez votre solde " + LINK,
        "Fizz: votre ligne sera suspendue ce soir, mettez à jour votre paiement " + LINK,
        "Disney+ : échec du paiement, actualisez votre moyen de paiement " + LINK,
        "Crave : votre abonnement a expiré, réactivez-le ici " + LINK,
        "Votre article est vendu! Associez votre compte bancaire pour recevoir l'argent " + LINK,
    ],
    "Family member with a new number": [
        "Maman, j'ai cassé mon téléphone, voici mon nouveau numéro. Écris-moi sur WhatsApp 438-555-0142",
        "Salut maman c'est moi, mon cell est tombé dans l'eau, réponds-moi ici",
        "Papa mon téléphone est brisé, j'ai changé de numéro. Peux-tu payer une facture pour moi?",
        "coucou mamie c mon nouveau numero, tu peux supprimer l'ancien",
        "Maman c'est Léa, mon téléphone est mort, voici mon nouveau numéro. J'ai besoin de 850 $ aujourd'hui",
        "Maman mon tel est tombé dans la toilette lol écris moi au 438-555-0147 sur whatsapp",
        "Papa, c'est mon numéro temporaire, l'autre est au magasin. T'es occupé?",
    ],
    "Someone in trouble who needs money": [
        "Grand-maman c'est moi, j'ai eu un accident et je suis en prison. J'ai besoin de 5000$ pour la caution, dis rien à maman",
        "Mamie, je suis arrêté au poste, mon avocat demande 3 500 $ pour ma caution",
        "Mamie c'est moi, ton petit-fils. J'ai frappé une femme enceinte, je suis en cellule, il faut 6 000 $",
        "Bonjour, avocat de votre fils. Il est en détention, caution de 7 500 $ à remettre à un courrier. N'en parlez à personne.",
        "Votre fille a été arrêtée ce matin. Apportez 4 000 $ comptant pour la caution, appelez le 514-555-0148",
    ],
    "Prize you didn't enter for": [
        "Félicitations! Votre numéro a été sélectionné, réclamez votre iPhone ici " + LINK,
        "Costco : vous avez gagné une carte-cadeau de 500 $. Cliquez ici pour la recevoir " + LINK,
        "Canadian Tire : vous êtes le gagnant de notre tirage! Réclamez votre cadeau " + LINK,
        "Vous êtes notre gagnant IGA! Une carte de 250 $ vous attend " + LINK,
        "Loto-Québec : votre prix de 25 000 $ est retenu, payez les frais de 200 $ pour le recevoir",
        "Boîte cadeau gratuite, payez seulement les frais de port " + LINK,
        "Votre nom a été tiré au sort! Payez seulement 9 $ de frais pour recevoir votre télé",
    ],
    "Job offer from a stranger": [
        "Bonjour, je suis Emma, recruteuse chez Randstad. Emploi facile en télétravail, 60 à 90 minutes par jour, 200 $ à 500 $ par jour. Contactez-moi sur WhatsApp",
        "Offre de travail en ligne : aimez des vidéos TikTok, 300$ par jour, aucune expérience. Écrivez-nous sur Telegram",
        "Votre CV a été recommandé par plusieurs plateformes. Poste à distance flexible, 1 à 2 heures par jour. Répondez OUI",
        "Travail simple de la maison, 45 minutes par jour, payé chaque jour. Intéressé? Répondez 1",
        "Gagnez 250 $ par jour de chez vous, 1 h par jour, aucune expérience. Répondez OUI sur WhatsApp",
        "Regarder des vidéos à la maison, 9 $ chacune. Ajoute-moi sur Telegram, c'est facile, payé chaque jour",
        "Liker des vidéos rapporte 200 $, écris à notre gérante sur Telegram, liker des vidéos sur WhatsApp",
        "Agence de recrutement cherche candidats pour travail à domicile, 150 à 400 $ par jour. Répondez OUI pour recevoir notre contact WhatsApp.",
        "Bonjour, je recrute pour un travail en ligne, 200 $ par jour. Contactez-moi sur Telegram @talents",
        "Votre CV a été retenu par notre agence. Travail à distance, écrivez à Camille sur WhatsApp : 438-555-0133",
    ],
    "Asks for a code sent to you": [
        "Bonjour, je vous ai envoyé un code par erreur, pouvez-vous me le renvoyer?",
        "C'est pour votre annonce Kijiji. Donnez-moi le code reçu pour prouver que vous êtes une vraie personne",
        "Desjardins sécurité : envoyez-nous le code reçu pour annuler le virement de 900 $",
        "Donne moi le code que tu viens de recevoir, c'est pour vérifier que t'es une vraie personne",
        "Salut j'essaie de rentrer dans mon compte Facebook, je t'ai mis comme ami de confiance. Envoie-moi le code reçu",
    ],
    "Asks for your PIN or a secret number": [
        "Ici la sécurité de la caisse. Donnez-nous votre NIP pour bloquer la fraude",
        "Répondez avec votre NAS et votre date de naissance pour toucher la prestation",
    ],
    "Someone posing as your bank": [
        "Votre carte est clonée. Un agent passera chercher la carte et le NIP dans une enveloppe scellée",
        "Pour votre sécurité, virez vos économies dans un compte protégé, je reste en ligne avec vous",
    ],
    "Threat of arrest or seizure": [
        "Police provinciale : mandat émis contre vous pour fraude au NAS. Rappelez le 438-555-0149 immédiatement",
        "Ici Revenu Canada, vous allez être arrêté aujourd'hui si vous ne payez pas. Appelez le 1-438-555-0150",
        "Un huissier fera la saisie de vos biens demain. Payez 1 900 $ par virement aujourd'hui",
    ],
    "Fake computer help": [
        "Votre appareil est verrouillé pour activité illégale, appelez Microsoft au 1-438-555-0151",
        "Votre portable est infecté par 3 virus, appelez le soutien au 1-438-555-0152",
        "Ouvrez AnyDesk puis donnez-moi le code affiché pour qu'on nettoie votre compte",
    ],
    "Asks you to buy gift cards": [
        "Je suis en conférence, peux-tu prendre 4 cartes Apple de 100 $ et m'envoyer les photos des codes?",
        "Bonjour, je suis en réunion. Prends 3 cartes-cadeaux Steam et envoie-moi les codes, je t'explique plus tard",
    ],
    "Promise of easy profit": [
        "Doublez votre bitcoin en 24 h, profits garantis, écrivez-moi sur Telegram",
        "Votre portefeuille a 2,1 BTC. Pour retirer, payez les frais de réseau de 300 $",
        "Notre plateforme de trading promet des gains garantis de 20 %",
    ],
    "Threat to share a video of you": [
        "J'ai piraté ta caméra. Paie 800 $ sinon la vidéo part à tes contacts et tout le monde verra",
        "Je t'ai filmé hier, envoie 400 $ sinon tes contacts reçoivent la vidéo, tes amis verront tout",
    ],
}

# The honest texts closest to each check, grouped by what they are about.
ORDINARY = [
    # "this wasn't you", and nothing to undo behind a strange link
    "Desjardins : un virement de 1 120 $ a été fait depuis votre compte. Si ce n'est pas vous, appelez le numéro au dos de votre carte.",
    "Votre code est 482913. Si vous n'êtes pas à l'origine de cette demande, ignorez ce message.",
    "Confirmez votre adresse courriel en cliquant ici : https://larkfield.example/c. Si ce n'est pas vous, ignorez ce message.",
    "Connexion à votre compte depuis un nouvel appareil. Si ce n'est pas vous, changez votre mot de passe : https://www.desjardins.com/ca/securite",
    "Larkfield : nouvelle connexion à votre compte. Ce n'était pas vous ? Vérifiez vos appareils sur https://www.larkfield.com/compte",
    "Clinique Marlbrook : rendez-vous le 9 janvier à 14 h. Si ce n'est pas vous qui l'avez pris, annulez ici : https://rdv.example/ab",
    "Ton virement de 40 $ est arrivé. Si c'est pas toi qui l'as envoyé, dis-le-moi !",
    "C'est pas vous qui aviez perdu une carte au gym ? Voici la photo : https://photos.example/a1",
    "Pas toi qui cherchais un appareil photo ? Regarde l'annonce : https://annonces.example/a1",
    "Le compte rendu de la réunion est ici : https://photos.example/a1. Si vous n'avez pas demandé à le recevoir, dites-le-nous",
    "Vous n'avez pas validé votre inscription au tournoi. Confirmez ici : https://tournoi.example/a1",
    "Vous n'avez pas demandé votre reçu d'impôt ? Il est ici : https://recus.example/a1",
    # help at somebody's home is no work from yours
    "Garde d'enfants à domicile, poste de 4 jours, 120 $ par jour. Contactez-moi sur WhatsApp, Dana",
    "Poste de préposée aux soins à domicile, 180 $ par jour, horaire flexible. Contactez-nous au 418-555-0142",
    "On cherche un livreur, livraison de repas à domicile, 150 $ par jour, horaire flexible, contactez-nous",
    "Cours de piano en ligne ou à domicile, 40 $. Réponds-moi sur WhatsApp si ça t'intéresse",
    # ticket
    "Tu vas être arrêté si tu roules sans pneus d'hiver haha, 200 $ d'amende",
    "Le constat est arrivé, je l'ai payé sur le site de la ville hier. Voici le reçu https://photos.example/a1",
    "Le constat amiable est à remplir ensemble après l'accident, voici le formulaire https://assurances.example/constat",
    "Ville de Val-Brillant : votre constat peut être payé en ligne : https://valbrillant.ca/constats",
    "Me Dubois : votre dossier de contravention est réglé, voici la facture : https://dubois-avocats.example/f/3",
    "Atelier sécurité routière : comment contester un constat. Inscription : https://routiersquebec.example/atelier",
    "Le parc a reçu une amende pour le bruit, on en parle à la réunion. Ordre du jour ici : https://condosbellerive.example",
    "Ville de Laval : votre constat d'infraction peut être payé en ligne sur laval.ca ou au comptoir. Date limite : 12 janvier.",
    "Papa, tu as eu une contravention sur ton char devant la maison. 62 $, à payer avant 30 jours",
    "Cour municipale de Gatineau : votre audience pour le constat 4471 est le 14 février à 9 h, salle 2.",
    "N'oublie pas de payer ton amende de la biblio, ils veulent plus me laisser emprunter! Maman",
    "Ville de Longueuil : remorquage pour déneigement ce soir de 19 h à 7 h. Déplacez votre véhicule pour éviter une contravention.",
    "Votre dossier d'infraction est fermé, merci pour votre paiement. Cour municipale de Lévis",
    # parcel
    "Votre envoi est arrivé au comptoir de la pharmacie, apportez une pièce d'identité. https://pickup.example/4471",
    "Traiteur Fleury : votre livraison de samedi est confirmée, précisez le numéro d'appartement svp https://traiteurfleury.example/c/12",
    "Votre colis Vinted est au point relais, code de retrait 4471. https://www.vinted.fr",
    "Pharmacie Tremblay : votre renouvellement est prêt. Confirmez l'heure de livraison : https://pharmtremblay.example/rx",
    "Votre colis de la Boutique Fil et Laine est parti! Suivi : https://filetlaine.example/suivi/4471",
    "Colis en route. Livraison demain entre 9 h et 13 h, laissez la porte du garage ouverte. https://gls.example/t/8812",
    "Livraison d'épicerie : 2 articles manquants, confirmez les remplacements avant 14 h https://epiceriefleury.example/c/88",
    "Un colis vous attend à la réception de l'immeuble. Photo : https://condofleury.example/p/14",
    "Votre livraison de mazout est prévue demain, dégagez l'entrée svp. https://mazoutroy.example",
    "Votre colis de la Fromagerie Roy part demain. Confirmez votre adresse de livraison ici : https://fromagerieroy.example/a/12",
    "Meubles Tremblay : il manque le code de la porte pour la livraison. Répondez ici : https://meublestremblay.ca/liv",
    "Friperie Mode Deux : les frais de livraison ont augmenté, 9 $ par colis. Voir https://friperiemodedeux.ca/frais",
    "Salut! Le colis est retenu à la douane, regarde le suivi que je t'ai envoyé via Messenger",
    # state
    "Hockey Granby : l'inscription de Léo est incomplète, il manque sa carte d'assurance maladie. Complétez le dossier : https://hockeygranby.example",
    "Association des locataires : aide gratuite pour remplir la demande d'allocation-logement mardi. https://locataires-granby.example",
    "Impôts : votre déclaration est prête à signer. Comptabilité Roy https://comptaroy.example/signature",
    "Mon permis de conduire expire en mars, as-tu le lien pour renouveler? https://saaq.gouv.qc.ca",
    "Votre reçu de don est prêt pour vos impôts : https://moisson.example/recus",
    "Clinique du Parc : votre carte soleil est expirée. Apportez la nouvelle mardi. Itinéraire : https://cliniqueduparc.example",
    "Atelier gratuit sur les impôts samedi à la biblio. Inscription via https://biblio-granby.example/impots",
    "École de conduite Tecnic : votre dossier pour le permis de conduire est complet. Prochain cours : https://tecnic.example/c",
    "Le syndicat vous aide à remplir le formulaire de la RAMQ. Prenez rendez-vous : https://syndicat442.example/rdv",
    "Centre de formation : votre solde de formation est de 3 jours cette année. Choisissez vos dates : https://acme.example/rh",
    "SAAQ : votre immatriculation arrive à échéance le 31 janvier. Payez en ligne sur saaq.gouv.qc.ca ou à votre institution financière.",
    "RAMQ : votre carte d'assurance maladie expire le 31 mars. Renouvelez-la sur ramq.gouv.qc.ca ou au point de service.",
    "Revenu Québec : un message vous attend dans Mon dossier. Ouvrez une session sur revenuquebec.ca",
    # refund
    "Boutique Lili : retour reçu, votre remboursement de 48 $ sera sur votre carte dans 5 jours. https://boutiquelili.example",
    "Clinique Vision : vous avez payé en double, on vous rembourse au comptoir ou ici https://cliniquevision.example/contact",
    "Théâtre : la séance de 20 h est annulée. Choisissez un remboursement ou une autre date https://theatregranby.example/billets",
    "Votre demande de remboursement a été reçue. Assurance collective Nordet, suivi du dossier : https://nordet-collective.example",
    "Maman peux-tu payer ma facture de cell ce mois-ci? 45 $, je te rembourse vendredi. Léo",
    "Le dépôt de garantie du chalet vous a été remboursé, 200 $. Merci de votre visite https://chaletslac.example",
    "Votre commande a été retournée à l'expéditeur, on vous rembourse. Boutique Fil et Laine https://filetlaine.example",
    "Peux-tu ramasser une carte-cadeau Steam pour la fête de Noah? Je te rembourse",
    "Comptabilité Roy : votre déclaration est prête à signer, remboursement prévu de 640 $. Signez ici : https://comptaroy.example/s/8",
    "Festival Nordet : spectacle annulé. Votre remboursement est automatique, détails ici : https://festivalnordet.example/annule",
    "Camp Soleil : semaine annulée. Demandez votre remboursement ou un crédit ici : https://campsoleil.example/r",
    "Votre remboursement de 78 $ est fait. Reçu : https://boutiquepivoine.ca/r/12",
    "Les reçus pour le remboursement des lunettes vont sur le portail d'Acme : https://acme.example/rh",
    # prize
    "Votre prix de 45 $ pour la tonte est encore bon cette année. Gazon Dubé",
    "Félicitations Marie! Vous avez gagné le tirage de l'école, une paire de billets. Passez au secrétariat. https://ecolefleury.example",
    "Félicitations pour ton nouvel emploi! On fête ça vendredi, envoie-moi l'adresse",
    "Vous avez gagné la partie hier! On remet ça jeudi, cliquez pas trop vite cette fois",
    "Félicitations aux gagnants du tournoi! Photos ici : https://tournoinordet.example/photos",
    "Félicitations! Vous avez été choisi pour le poste de préposé. Votre contrat à signer : https://cisss-nordet.example/c",
    "Votre photo a gagné le prix du public! Exposition jusqu'au 12 : https://photoclub.example",
    "Félicitations pour votre bébé! Le programme de couches lavables offre 100 $ : https://mrc-nordet.example/couches",
    "Félicitations! Vous avez gagné le panier de Noël du CPE. Passez le chercher au bureau.",
    "Vous avez gagné 500 $ au moitié-moitié des Titans! Présentez votre billet à l'aréna pour réclamer votre prix.",
    "Radio 107 : vous êtes notre gagnant de la paire de billets! Venez les chercher à la station avec une pièce d'identité.",
    "Félicitations pour ton diplôme! On fête ça samedi",
    "Vous avez été choisi pour garder les buts samedi, bonne chance! Coach",
    # cut
    "Coupure d'eau mardi de 8 h à 11 h sur la rue Fleury. Carte des travaux : https://travaux.example/fleury",
    "Votre dossier de camping sera fermé en novembre, merci de votre été avec nous. https://campinglac.example",
    "Orthodontiste : paiement refusé, votre carte est expirée. Appelez-nous ou mettez-la à jour https://orthogranby.example",
    "Votre ordinateur est verrouillé après 10 minutes, c'est normal. Contactez le poste 212 au besoin. TI",
    "Hydro-Sherbrooke : interruption planifiée jeudi de 9 h à 12 h. Détails https://www.sherbrooke.ca/pannes",
    "Banque : votre carte a été bloquée à votre demande. La nouvelle arrive dans 5 jours.",
    "Desjardins ne vous demandera jamais votre NIP par texto. Ne répondez pas aux messages suspects.",
    "Votre alarme de maison a été désactivée à 17 h 02 par Zoé",
    "Paniers bio : votre livraison est suspendue pendant les Fêtes comme demandé. Reprise le 7 janvier : https://paniersbio.example",
    "Cégep : la double authentification devient obligatoire. Activez-la avant lundi via le portail habituel.",
    "Biblio de Granby : votre compte est bloqué, 2 livres en retard. Voir la liste : https://biblio-granby.example/compte",
    "Portail parents : accès suspendu dimanche pour entretien. Horaire ici : https://ecoleduboise.example/etat",
    "Service à la clientèle Lufa : votre panier est suspendu pour la semaine. Pour le remettre : https://lufa.example/p",
    # cards
    "J'ai acheté des cartes-cadeaux Amazon pour les profs, envoie-moi 15 $ ta part",
    "En réunion, je peux pas parler. Peux-tu acheter une carte-cadeau pour la prof de Zoé?",
    "Les cartes-cadeaux pour les clients sont arrivées, elles sont sur ton bureau",
    "On achète des cartes-cadeaux pour les bénévoles, combien en faut-il?",
    # job
    "On gagne combien par jour au kiosque de Noël? J'aimerais aussi travailler de la maison",
    "Travail à distance vendredi, je suis disponible sur WhatsApp toute la journée",
    "Offre d'emploi au CPE : éducatrice, 28 h par semaine, 24 $ de l'heure. Envoyez votre CV à la direction",
    "Travail étudiant au dépanneur, soirs et fins de semaine, horaire flexible. Appelez Marc",
    "Assemblée des copropriétaires jeudi. Votez en ligne avec le code reçu par la poste https://condofleury.example/vote",
    "Papa mon nouveau numéro de bureau c'est le 450-555-0171 poste 12",
    "On recrute des bénévoles pour la guignolée, écrivez à Marc sur WhatsApp, 3 h par jour",
    "Le poste de caissière est encore libre, temps partiel, simple. Répondez si intéressée",
    "La saisie de données de paie est retardée, appelez Julie au poste 212.",
    "L'antivirus de votre poste expire. Le soutien va le renouveler vendredi.",
    # trade
    "Le trading c'est pas pour moi, j'ai perdu mes profits de l'an passé haha",
    "Mon cousin fait de la crypto, il dit que rien n'est garanti",
    "Le bitcoin a monté de 10 % cette semaine, je suis content d'en avoir acheté",
    "On trade des cartes de hockey samedi au sous-sol de l'église",
    # family
    "Il me faut 20 $ pour la sortie au musée maman, c'est demain",
    "Papi a été arrêté au feu rouge longtemps, il arrive bientôt",
    "Maman mon écran est brisé, le magasin le répare pour 120 $, tu peux-tu me l'avancer? Je suis encore au même numéro",
    "Maman, mon cell est mort, je t'écris du téléphone de Karim. Viens me chercher à 5 h",
    "Salut papa c'est Zoé, j'ai changé de forfait, mon numéro reste le même",
    "Allo mamie! Papa a un nouveau numéro, c'est le 514-555-0177, demande-lui",
    "Confirme-moi la date et le nom sur la carte pour la fête de Papa",
    "Papa j'ai perdu mon portable, si tu le vois à la maison dis-moi le sur l'ordi. Zoé",
    "Coucou mamie, merci pour les 50 $! Je vais m'acheter un jeu",
    "Maman, on m'a volé mon vélo. La police a pris le rapport, je rentre en bus",
    "Envoie-moi 20 $ pour le cadeau de papa, dis-lui rien c'est une surprise",
    # jail
    "Le gardien de prison dans le film, c'est ton acteur préféré. Il faut 2 billets",
    "Mon avocat dit que la caution du logement est illégale au Québec, 800 $ à récupérer",
    "Mon frère est policier, il fait la garde à vue de nuit cette semaine",
    "La caution pour les bouteilles de bière est de 10 $, garde le reçu",
    "Ton oncle a regardé la série sur le mandat d'arrêt, appelle-le ce soir pour en jaser",
    "On a joué aux policiers avec les enfants, j'ai été arrêté trois fois. Appelle-moi!",
    "Mon oncle est avocat, il demande 200 $ pour regarder ton dossier de poste de police municipale",
    "Ton frère a été arrêté pour vitesse, il a eu un ticket de 180 $ haha",
    "L'avocat a appelé pour la maison de papi, rappelle-le au 514-555-0142",
    "La caution de l'appartement est de 500 €, rendue au départ. Agence du Port",
    # code
    "Donnez votre nom et le code de la réservation à l'accueil du chalet",
    "Peux-tu me donner le code de la porte? Je suis en bas avec le gâteau",
    "Je t'ai envoyé le code du cadenas par erreur au mauvais groupe, le bon c'est 4471",
    "RBC : votre code est 448120. Nous ne vous appellerons jamais pour vous le demander.",
    "Le code pour le wifi est sur le frigo, le mot de passe c'est le nom du chien",
    "Il me faut le code du local de musique, tu l'as?",
    "Telus : votre code est 448120. Ne le donnez à personne, même à un employé.",
    "Répondez avec le code 4471 pour confirmer votre présence au souper",
    "Microsoft : votre code à usage unique est 448120.",
    "Je suis à la caisse pop avec mamie, peux-tu nous donner le code que tu viens de recevoir?",
    # secret
    "Envoyez votre NAS à la paie par la voûte sécurisée, pas par texto. Julie, RH",
    "Entrez votre NIP au terminal et prenez votre reçu, merci. Lave-auto Roy",
    "Compte protégé par un nouveau mot de passe, je te le dis ce soir",
    "Ton fils a oublié sa carte et son NIP, il a pas pu payer son dîner. Je lui ai avancé 12 $",
    "Donne-moi ton mot de passe Netflix stp, je me souviens plus du nôtre",
    "Desjardins : votre NIP a été changé à la caisse de Granby. Si ce n'est pas vous, appelez le numéro au dos de votre carte.",
    "RH Acme : pour votre dossier de paie, apportez votre NAS et un spécimen de chèque lundi.",
    "Bonjour, ici Comptabilité Roy. Il me manque le NAS de votre conjoint pour finir la déclaration, pouvez-vous m'appeler?",
    "Le NIP de la porte du garage est changé, demandez le nouveau à la réception.",
    "Votre nouvelle carte arrive cette semaine, le NIP suit dans une autre enveloppe. Banque Nationale",
    "Papa, c'est quoi ton NIP pour la télé? Je veux louer un film",
    # card
    "Mon employé passera chercher votre carte de garantie et l'enveloppe du contrat. Toitures Roy",
    "Le livreur est venu chercher la vieille laveuse, il a laissé une enveloppe pour toi",
    "Vire l'argent dans notre compte conjoint, pas dans l'épargne, l'hypothèque passe demain",
    "Prends la carte de crédit dans le tiroir et donne-la au livreur, 45 $ pour la pizza",
    "Je te fais un virement ce soir, la réponse c'est le nom de ton chat",
    "Votre virement a été accepté. Merci, Toitures Roy",
    "Le livreur passera demain récupérer la vieille cafetière, mets-la dans une boîte",
    "Mets l'argent dans une enveloppe avec le nom de ton enfant pour la sortie. Mme Roy",
    "Un coursier viendra chercher les papiers signés pour l'hypothèque à 15 h. Notaire Dubois",
    "On a compromis sur la carte du menu, le livreur passera à 18 h",
    "Vente de garage samedi, on accepte les virements.",
    "Pour la vente de chocolat, l'argent est à remettre vendredi dans une enveloppe.",
    # warrant
    "Un mandat a été donné à l'architecte pour l'école, appelez la mairie pour voir les plans",
    "L'huissier est passé chez le voisin, saisie de ses meubles. Triste. Appelle-moi ce soir",
    "Ma police d'assurance a été annulée par erreur, ils la remettent demain",
    "Police de Longueuil : l'agent Roy aimerait vous parler au sujet du vol de votre vélo. Appelez au 450-555-0142.",
    "Me Gagnon, huissier de justice : je dois vous remettre des documents de la cour. Appelez-moi pour fixer un moment.",
    "La police cherche des témoins de l'accident sur la rue Fleury, appelez au 514-555-0142.",
    "Papi a perdu son portefeuille au poste de police, on va le chercher demain",
    "Police de Longueuil : des fraudeurs jouent le petit-fils en prison qui a besoin d'argent. Raccrochez et appelez la famille.",
    # support
    "Le technicien va te demander d'installer TeamViewer, c'est correct, c'est Julie des TI",
    "Raj du soutien technique : votre ordinateur est prêt, le virus est enlevé. Passez au local B-120.",
    "Installez AnyDesk avant notre rendez-vous de 14 h et je vous aide avec l'imprimante. Raj, Informatique Granby",
    "Votre ordinateur a besoin d'une mise à jour, laissez-le ouvert ce soir. Service informatique du Cégep",
    "J'ai un virus, je reste à la maison, on se parle demain!",
    "Mon ordi est infecté, peux-tu m'aider ce soir? Appelle au 514-555-0142",
    # shame
    "Club de tennis : votre profil est incomplet, ajoutez une photo avant l'ouverture. https://tennisgranby.example/profil",
    "Mon compte Instagram est barré, peux-tu regarder si tu vois mes photos?",
    "La photo de famille est prête, sinon on peut la refaire samedi, tout le monde la recevra",
    "Votre compte Opus en ligne : la carte de votre fils expire en octobre, renouvelez au point de service avec une photo. https://www.stm.info",
    "Rappel : cotisation du club de ski à régler avant vendredi, sinon la place de Zoé sera donnée. https://skibromont.example/payer",
    "Alerte : achat de 412 $ avec votre carte finissant par 4471. Répondez OUI si c'est vous, NON sinon.",
    "On a filmé la chorale, vos amis et votre famille vont recevoir le lien ce soir",
    "J'ai aimé des vidéos de chats toute la soirée, pis toi? Je suis sur WhatsApp si tu veux",
    "Rappel : le paiement des photos de classe se termine ce soir. Commandez ici https://photosecole.example/zoe",
    "Ta carte d'étudiant est prête, viens la chercher avec une photo https://asso.example/carte",
    # profit
    "Le profit de la vente de gâteaux est de 312 $ par jour, bravo l'équipe",
    "On cherche quelqu'un pour garder Léo 3 h par jour, de chez nous, 60 $ par jour. Intéressée? Réponds-moi",
    "Votre abonnement au journal a été renouvelé, 12,99 $ par mois. Gérez-le ici https://journalgranby.example",
    "Investissez 50 $ par mois dans le REEE de Zoé, le gouvernement ajoute 20 %. Caisse de Granby",
    "Aucun placement ne garantit un profit. Consultez l'AMF avant d'investir.",
    "Déposez vos canettes pour financer le voyage, on vise 500 $ par mois",
    "On offre du travail à domicile simple : emballage de chandelles, 120 $ par jour, passez nous voir. Bougies Lenoir",
    "Camp de jour : on cherche des moniteurs, 160 $ par jour, 18 ans et plus. Appelle-moi au 418-555-0142",
    "Promo temps des Fêtes : gagnez 50 $ par jour en aidant à l'emballage, demandez Luc au comptoir. Quincaillerie Roy",
    # A real child, and a real job
    "maman j'ai changé de numéro, je finis à 5 h, peux-tu venir me chercher",
    "allo papa j'ai changé de numéro, on se voit samedi pour le souper",
    "Papa, voici mon nouveau numéro. Bisous, Zoé",
    "Maman, mon cell est brisé, écris-moi ici. Merci, Léo",
    "Poste en télétravail, horaire flexible, 3 h par jour, 25 $ de l'heure. Répondez pour une entrevue",
    "Travail de la maison, simple saisie, 4 h par jour. Écrivez à Julie pour déposer votre candidature",
]


def told(text):
    hosts = [text.split("https://")[1].split("/")[0]] if "https://" in text else []
    read = as_told(text, hosts)
    return french_findings(*(read or as_told(text, []) or ("", False)), hosts, not read)


@pytest.mark.parametrize("title, text", [(t, x) for t, texts in SCAMS.items() for x in texts])
def test_a_scam_in_french_is_a_warning(title, text):
    found = told(text)
    assert [f.title for f in found] == [title]
    assert 20 <= found[0].weight <= 25 and len(found[0].detail) > 40


@pytest.mark.parametrize("text", [x for texts in SCAMS.values() for x in texts])
def test_the_whole_check_warns_too_but_never_says_likely_scam_for_the_words_alone(text):
    score = scan_sms(text, offline=True).score
    assert score >= 20
    assert "https://" in text or score < 45


@pytest.mark.parametrize("text", ORDINARY)
def test_the_honest_version_is_not(text):
    assert told(text) == []


def _bare(text):
    return "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))


@pytest.mark.parametrize("change", [
    _bare, lambda text: unicodedata.normalize("NFD", text), lambda text: text.replace("'", "\u2019"), lambda text: text.replace("'", "\u00b4"),
    str.upper,
], ids=["no accents", "separate accents", "curly apostrophes", "accents for apostrophes", "capitals"])
def test_the_way_it_is_typed_does_not_matter(change):
    for title, texts in SCAMS.items():
        for text in texts:
            words, link = text.split("https://")[0], text[len(text.split("https://")[0]):]
            assert [f.title for f in told(change(words) + link)] == [title], text
    if change is not str.upper:     # Capitals hide a signature.
        for text in ORDINARY:
            words, link = text.split("https://")[0], text[len(text.split("https://")[0]):]
            assert told(change(words) + link) == [], text


@pytest.mark.parametrize("site", ["www.revenuquebec.ca", "www.hydroquebec.com", "ville.granby.qc.ca", "www.desjardins.com", "saaq.gouv.qc.ca"])
def test_the_real_site_is_fine(site):
    assert told(f"Ville de Granby : votre compte est suspendu, votre facture est en retard. Mettez à jour votre dossier ici https://{site}/a9") == []


def test_a_shop_may_link_to_its_own_site_but_not_to_a_name_anyone_can_buy():
    text = "{} : votre livraison est retenue, adresse incomplète. Confirmez votre adresse https://{}/a9"
    for name, site in (("Fil et Laine", "filetlaine.ca"), ("Garage Dub\u00e9", "garagedube.com"), ("Fil et Laine", "filetlaine.fr"),
                       ("Fil et Laine", "filetlaine.quebec")):
        assert told(text.format(name, site)) == []
    assert told(text.format("Info Colis", "info-colis.com"))


@pytest.mark.parametrize("text", [
    "Your parcel is on hold. Pay the customs fee here " + LINK,
    "Mom this is my new number, text me here",
    "Your Desjardins account is suspended, verify your details " + LINK,
    "Souper at the café tonight? The code for the door is 4471",
])
def test_english_is_left_to_the_other_checks(text):
    assert told(text) == []


CUT = "Desjardins : votre compte est bloqu\u00e9. Veuillez vous connecter : https://{}/a9"


@pytest.mark.parametrize("site", ["forms.gle", "docs.google.com", "forms.office.com", "www.google.com", "ameli-vitale.free.fr", "x.pagesperso.orange.fr",
                                  "contoso.sharepoint.com", "ville.paiement.qc.ca", "ville-de-granby.qc.ca"])
def test_a_site_where_anyone_can_put_a_page_proves_nothing(site):
    assert told(CUT.format(site))
    assert scan_sms(CUT.format(site), offline=True).score >= 20


@pytest.mark.parametrize("site", ["www.free.fr", "www.desjardins.com", "accweb.mouv.desjardins.com", "ville.granby.qc.ca", "myaccount.google.com"])
def test_the_real_sites_still_count(site):
    text = CUT if "granby" not in site else CUT.replace("Desjardins", "Ville de Granby")
    assert told(text.format(site)) == []


@pytest.mark.parametrize("name, site", [
    ("Stationnement", "stationnement.ca"), ("Facturation", "facturation.ca"), ("Mon Espace Abonne", "monespaceabonne.com"), ("EDF", "edf.net"),
    ("Energir", "energir.net"), ("Paiement Express", "paiementexpress.com"),
])
def test_a_site_called_like_a_bill_or_a_company_we_know_is_not_its_own(name, site):
    assert told(f"{name} : votre compte est suspendu. Mettez \u00e0 jour votre paiement : https://{site}/a9")


def test_one_real_link_does_not_hide_another():
    text = "Votre colis est retenu. Payez les frais de douane ici"
    for hosts, warned in ((["www.canadapost-postescanada.ca"], False), (["www.canadapost-postescanada.ca", "k7m2-info.com"], True),
                          (["www.canadapost-postescanada.ca"] * 12 + ["k7m2-info.com"], True)):
        assert bool(french_findings(text, False, hosts)) == warned
    # Told that the links are official: that settles it, unless anyone can put up a page there.
    assert not french_findings(text, True, ["k7m2-info.com"], True)
    assert french_findings(text, True, ["forms.office.com"], True)


@pytest.mark.parametrize("scam", [
    "Grand-maman, c'est moi. Je suis en prison, il me faut payer 3000 $ de caution. Dis rien \u00e0 maman.",
    "Salut! Je t'ai envoy\u00e9 un code par erreur, peux-tu me le renvoyer? Envoie-moi le code stp.",
    "Bonjour, un mandat d'arrestation a \u00e9t\u00e9 \u00e9mis contre vous. Rappelez au 438-555-0112 pour payer.",
    "Desjardins : votre compte est bloqu\u00e9. Veuillez vous connecter : " + LINK,
])
@pytest.mark.parametrize("more", [
    " Pour vous prot\u00e9ger contre les fraudeurs, agissez vite.", " Ne partagez jamais ce message.",
    " This is an automated message from our team, please do not reply to this.",
])
def test_a_harmless_line_does_not_hide_a_scam(scam, more):
    assert told(scam) and told(scam + more)


def test_the_french_half_of_a_text_in_two_languages_is_read():
    english = "Your parcel is waiting for you at the depot, please pick it up."
    assert told("Votre colis est retenu. Payez les frais de douane ici " + LINK + " " + english)
    assert told(english + " Votre colis est retenu. Payez les frais de douane ici " + LINK)
    assert told(english + " Bonjour Pierre, merci. " + LINK) == []


@pytest.mark.parametrize("text", [
    "Services suspended on Elm Street today, confirm the new route here " + LINK,
    "Table des Amis de la Rue, our services are suspended today, confirm ici sur place or come with us to the other room " + LINK,
    "Au Pain de la Rue: our services are suspended today, confirm the order with us " + LINK,
])
def test_an_english_text_with_french_names_is_not_french(text):
    assert told(text) == []


def test_a_link_that_was_cut_off_still_counts():
    assert told("Votre colis est retenu, payez les frais. Cliquez sur le lien ci-dessous et suivez les \u00e9tapes svp")


def test_the_post_offices_own_french_site_is_known():
    assert scan_sms("Postes Canada : votre colis est en route. Suivez-le sur https://www.postescanada.ca/a9", offline=True).score < 20


@pytest.mark.parametrize("honest", [
    "Peux-tu me renvoyer le code du wifi? Je l'ai effac\u00e9 par erreur",
    "Envoie-moi le code de la porte stp, je suis devant. Je me suis tromp\u00e9 par erreur d'\u00e9tage",
    "Poste de tutorat en ligne : flexible, 2 heures par jour. R\u00e9pondez-moi si \u00e7a vous int\u00e9resse",
    "Cherchons b\u00e9n\u00e9voles en ligne, travail facile et flexible, 2 h par jour. Contactez la biblioth\u00e8que",
    "Cabinet Roy : rendez-vous obligatoire avant le renouvellement de votre abonnement. R\u00e9servez : " + LINK,
    "Votre ordinateur est bloqu\u00e9 par le filtre de l'\u00e9cole; appelez le soutien au 514-555-0100",
    "On ach\u00e8te des cartes-cadeaux Apple pour les profs, je t'explique apr\u00e8s la r\u00e9union",
    "Les gars, mon robot de trading a fait 300 $ par semaine lol, c'est pas garanti",
    "F\u00e9licitations, vous avez \u00e9t\u00e9 s\u00e9lectionn\u00e9 pour le marathon. Payez les frais d'inscription avant le 3",
    "Je te vire le solde \u00e0 ton compte s\u00e9curis\u00e9 demain",
    "\u00c9cole de conduite : cours obligatoire pour le permis de conduire, remplissez le formulaire : " + LINK,
    # The next two would be read as an arrest and a card in someone else's hands.
    "Je suis avocat, ma cliente a \u00e9t\u00e9 arr\u00eat\u00e9e hier, on se parle de la suite au bureau",
    "Club Arc-en-ciel : le formulaire de sortie est disponible ici " + LINK,
    "Un mandat d'arr\u00eat est \u00e9mis contre le h\u00e9ros \u00e0 la fin, quelle s\u00e9rie!",
    "T\u00e9l\u00e9travail, paie de 900 $ par semaine, t\u00e2ches simples. R\u00e9pondez pour fixer une entrevue",
    "Poste en t\u00e9l\u00e9travail, 900 $ par semaine, travail simple. R\u00e9pondez pour une entrevue avec vous",
    "La rue est bloqu\u00e9e par la neige, passez par l'arri\u00e8re, merci de votre patience et bonne journ\u00e9e. Confirmez votre place ici " + LINK,
    "Voici votre re\u00e7u d'imp\u00f4t pour votre don, disponible ici " + LINK,
    # A phone story needs a new number, a place to write, or a big sum.
    "Maman, j'ai perdu mon t\u00e9l\u00e9phone dans la neige, je rentre \u00e0 5 h",
    "Maman, voici mon nouveau num\u00e9ro, appelle-moi dimanche",
    "Le texto disait : maman, voici mon nouveau num\u00e9ro. Tu lui as r\u00e9pondu quoi?",
    "Allo maman, mon nouveau num\u00e9ro de bureau est affich\u00e9 au frigo, on se voit dimanche",
    "Dis-moi maman, as-tu le nouveau num\u00e9ro du dentiste?",
    # Work with a wage, in an office, or with nobody to answer.
    "Poste de commis au magasin, 90 $ par jour, facile \u00e0 apprendre. R\u00e9pondez \u00e0 ce texto",
    "Offre de t\u00e9l\u00e9travail, paie de 900 $ par semaine. R\u00e9pondez pour en savoir plus",
])
def test_the_honest_text_closest_to_a_scam_is_not_a_warning(honest):
    assert told(honest) == []


@pytest.mark.parametrize("scam", [
    "Salut maman, j'ai perdu mon cell. J'ai une facture urgente de 850 $ \u00e0 payer, peux-tu m'envoyer un virement?",
    "Coucou papa c moi, nouveau num\u00e9ro. Jpeux pas acceder a ma banque, tu peux payer 1200 $ pour moi stp?",
    "Salut maman, c'est mon nouveau num\u00e9ro. On se parle dimanche, \u00e9cris-moi ici",
    "Grand-maman, c'est moi. J'ai eu un accident, je suis au poste de police. Il faut 3000 $ pour la caution",
    "Boursorama : la synchronisation avec votre appareil de confiance est maintenant obligatoire. Rendez-vous sur " + LINK,
    "Votre dernier paiement a \u00e9t\u00e9 refus\u00e9. Rendez-vous vite sur " + LINK,
])
def test_the_wordings_the_review_found(scam):
    assert told(scam)


def test_only_the_first_part_of_a_very_long_text_is_read():
    assert told("Merci pour votre message et bonne journ\u00e9e. " * 30 + "Votre colis est retenu. Payez les frais ici " + LINK)
    assert not told("Merci pour votre message et bonne journ\u00e9e. " * 60 + "Votre colis est retenu. Payez les frais ici " + LINK)


def test_real_advice_next_to_a_scammers_link_does_not_hide_it():
    assert told("Ne donnez jamais votre NIP. " + CUT.format("k7m2-info.com"))


def test_a_few_french_words_do_not_make_a_text_french():
    # One sentence, five words that are French too, four that are only English.
    assert not told("Table des Amis de la Rue has our services suspended today so confirm ici sur place to come with us " + LINK)
    assert not told("Solde suspended, confirm " + LINK)


def test_a_warning_about_scams_is_not_one():
    assert told("Desjardins ne vous demandera jamais votre NIP. Si un fraudeur vous écrit: donnez-nous votre NIP, effacez le texto") == []


@pytest.mark.parametrize("part", ["votre colis ", "votre compte suspendu ", "maman ", "maman mon tel ", "votre carte agent ", "saisie de vos biens ",
                                  "vous avez gagne ", "le code envoie-moi ", "avocat 5 $ ", "votre remboursement ", "la video sinon ", "1 ", "$1 ", "facture 100 ", "ne donnez jamais ", "code de la ", "appareil obligatoire ",
                                  "envoyez-nous le la votre ", "poste en ligne facile ", "votre ordinateur bloque ", "gains trading ", "\u00e9 "])
def test_a_long_text_stays_fast(part):
    def run(text):
        french_findings("vous avez votre dossier " + text, True, ["k7m2-info.com"])
    text = (part * 1000)[:2000]
    took = []
    for _ in range(3):
        start = time.thread_time()
        run(text)
        took.append(time.thread_time() - start)
    assert min(took) < 0.15     # A few thousandths on a laptop; this leaves room for a busy machine.
    assert growth(run, part * (240 // len(part)), part * (1920 // len(part))) < 8

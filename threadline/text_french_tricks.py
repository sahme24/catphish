"""The scams of text_tricks.py in French: somebody wants a code that came to your phone, money
"sent by mistake", gift cards kept quiet, a call about a warrant, or hands out money.

Written for the way people type on a phone, without accents, apostrophes and hyphens: "jai", "tes",
"peux tu". Friends and shops write about the same things, so each check needs what only the scammer
asks for next to how the text explains it."""

from __future__ import annotations

import re

from .stories import _TO_ITS_END, _any, _near

_SUM = r"(?:\d[\d .,]{0,9} ?(?:\$|€|e\b|eur\w*|dollars?|cad|balles|piasses?)|[$€] ?\d)"
_CAN_YOU = (r"(?:peu[xt]? tu|tu p(?:eu)?[xt]|tu peu|pouvez vous|vous pouvez|pourrai[st] tu|tu pourrai[st]|pourriez vous|vous pourriez|merci de|veuillez|faudrait|il faut|svp|stp|priere de|"
            r"(?:auriez vous|aurais tu|avoir|ayez) (?:la |l)?(?:bonte|gentillesse|amabilite|obligeance) de|je (?:te|vous) (?:prie|demande|supplie) de|serait il possible de|est ce que (?:tu|vous) \w+)")

# --- A code that reached your phone, and somebody who wants to hear it.
_CODE = r"(?:codes?|nip temporaire|(?:les |ces |\d |quatre |cinq |six )chiffres|verification(?= (?:est|sest|a ete|va)\b))"
_LINK = r"(?:lien|capture|screen\w*|photo de lecran|url)"
_CAME = (r"(?:(?:tu|vous|ta|tas|t)(?: (?!me |nous )\w+){0,3} (?:recevoir|recevra[si]?|recevrez|recu|recois|recevez)\b|"
         r"(?:je|jai|nous|on|ils?|elles?|google|facebook|insta\w*)(?: \w+){0,3} (?:[tvl]?envoy(?:e|er|ons)|[tl]?envoie|tenverra\w*|enverra\w*|texte|transmis|declenche)\b|"
         r"(?:recu|envoye|transmis|affiche)e?s? (?:par|sur|dans|en|a linstant|a l instant)\b|\b(?:code|chiffres|lien)(?: (?:de )?\w+)? recus?\b|\b(?:ta|vous a) (?:ete )?(?:transmis|envoye|texte)\b|"
         r"\best (?:parti|arrive|rendu|alle|tombe)e?s? (?:chez|sur|dans) (?:toi|vous|ton|ta|votre)\b|\bqui (?:arrive|sen vient|va arriver|vient darriver|vient de rentrer)\b|\bdemande un (?:code|lien) sur (?:ton|ta|votre)\b|"
         r"\b(?:mis|donnes?|entre|utilise|inscrit) (?:ton|votre) (?:num\w*|cell\w*|tel\w*)\b|"
         r"\bv(?:iens?|ient|enons|as?|ais) (?:de |d)?(?:s|l|te |vous |t)?(?:afficher|arriver|envoyer|texter|tomber|recevoir|transmettre)\b|\b(?:des|quand|lorsqu?e?) ?(?:quil|il|tu le|le (?:texto|sms|code|message)) (?:arrive|recois)\b)")
_GIVE = (r"(?:r?envo(?:ie|yez)|(?:re)?donnez?|(?:re)?dis|(?:re)?dites|passez?|(?:re)?transfere[zr]?|transmet(?:s|tez)|communique[zr]?|recopie[zr]?|file[zs]?|"
         r"copie[zr]?|partagez?|texte[zr]?|lis|lisez|dicte[zr]?|repete[zr]?|ecri(?:s|vez)|montre[zr]?|forward\w*)")
_GIVING = (r"(?:r?envoy(?:er|ant)|(?:re)?donner|(?:re)?dire|passer|(?:re)?transferer|transmettre|communiquer|recopier|copier|partager|texter|lire|dicter|"
           r"repeter|ecrire|montrer|fournir|forwarder)")
# "Il va me renvoyer le code" asks you for nothing.
_NOT_THEY = r"(?<!\bva )(?<!\bvont )(?<!\bdoit )(?<!\bveut )(?<!\bdevait )"
_TO_ME = (rf"(?:\b{_GIVE} (?:le |la |les |ca |juste |vite )?(?:moi|nous)\b|{_NOT_THEY}\b(?:me|nous) (?:le |la |les |l)?{_GIVING}\b|"
          rf"{_NOT_THEY}\bmenvoy(?:er|ant|ez)\b|\ben menvoyant\b|"
          r"\b(?:tu|vous) (?:me|nous) (?:le |la |les |l)?(?:r?envo(?:ies?|yez)|(?:re)?donne[sz]?|(?:re)?dis|(?:re)?dites|passe[sz]?|transfere[sz]?|transmet(?:s|tez)|texte[sz]?|copie[sz]?|forward\w*|partage[sz]?|file[sz]?)\b)")
_WITH_IT = (rf"(?:\brepon(?:ds|dez|dre)(?: \w+){{0,4}} (?:avec|par) (?:le |ce |les |ces |un |ton |votre )?(?:\w+ )?{_CODE}|"
            rf"\b(?:{_GIVE}|{_GIVING})(?: ou \w+)?(?: \w+){{0,2}} (?:le|ce|les|ces|votre|ton) {_CODE})")
_A_CODE, _CODE_CAME, _WANTS_IT = _any(rf"\b{_CODE}\b"), _any(_CAME), _any(_TO_ME, _WITH_IT)
_ANSWER_WITH_IT = _any(_WITH_IT, rf"{_TO_ME}.{{0,40}}\b{_CODE}\b")
_FOR_THE_BANK = _any(r"\b(?:banqu\w+|banq|desjardins|caisse|carte|virements?|paiements?|transactions?|achats?|prelevements?|debits?|compte|fraudes?|opposition|securite)\b")
_TO_STOP_IT = _any(r"\b(?:l?annul\w+|bloqu\w+|debloqu\w+|stopp\w+|l?arret\w+|supprim\w+|rejet\w+|refus\w+|securis\w+|contest\w+|rembours\w+)\b")
_NEVER = _any(r"\bjamais\b", r"\b(?:ne|n|le|la|les) (?:\w+ )?(?:donne|partage|envoie|repond|communique|transmet)\w* (?:surtout )?(?:pas|a personne)\b", r"\bpartagez? pas\b",
              r"\b(?:pirate[re]?|arnaqu\w+|fraudeurs?|hameconnage|faux concours)\b.{0,40}\b(?:code|vote|lien)\b")
# The code of a door or a sale lets nobody into your account, and a family shares one television.
_HARMLESS = _any(r"\bcodes? (?:\w+ )?(?:(?:de|du|des|pour|a|au|sur) )?(?:la |le |les |notre |votre |ton |mon )?(?:porte|portail|d?entree|wi ?fi|promo\w*|rabais|reduction|postal|l?alarme|garage|barriere|"
                 r"l?immeuble|l?interphone|cadenas|casier|cabanon|piscine|vestimentaire|couleur|chalet|d?equipe|stationnement|zoom|classe|cours|vestiaire|boite a cles?|l?ascenseur|local|reunion|residence|batiment|consigne|velo|antivol)\b",
                 r"\b(?:netflix|disney|crave|prime video|spotify|sur (?:la|ma|ta|notre) (?:tele|television|tv))\b",
                 r"\bcodes? (?:\w+ )?(?:du|de|des|de la|de l|pour|sur) ?(?:le |la |les |un |une |l)?(?:coffre\w*|routeur|modem|box|billets?|places|show|spectacle|concert|match|gym|frigo|camion|remise|cle|cles|eleve|scolaire|quiz|kahoot)\b",
                 r"\bcodes? (?:de |sur )?lappli(?:cation)? (?:de |du )?(?:l |la )?l?(?:equipe|ecole|club|classe)\b", r"\bcodes? (?:amis?|eleve|etudiant|scolaire|joueur|client|famille|equipe)\b|\b(?:fortnite|roblox|minecraft|nintendo|pokemon|animal crossing|sur (?:la|ma|ta) switch|kahoot)\b",
                 r"\b(?:au|a la|a votre|a notre|a l|en|du) ?(?:livreurs?|comptoir|caisses?|caissiere?|chauffeur|receptionniste|accueil|coursier|pharmacie\w*|vendeu\w+|magasin|succursale|guichet|bureau de poste|point relais|placeur|ouvreuse)\b",
                 r"\bavec (?:mamie|papi|mamy|papy|maman|papa|grand[ -]?m\w+|grand[ -]?p\w+)\b")
# "T'as reçu le code du colis? Envoie-le-moi, je passe le chercher" is a friend. The one who says "vous" may be a false courier.
_PARCEL, _FORMAL = _any(r"\bcodes? (?:de retrait )?(?:du |de ton |de ta |de la |pour le |pour ton )?(?:colis|paquet|commande)\b"), _any(r"\b(?:vous|votre|vos|(?!assez\b)\w{3,}ez)\b")
_MY_ACCOUNT = _any(r"\b(?:insta\w*|facebook|fb|messenger|snap\w*|tik ?tok|telegram|whats ?app|discord|gmail|icloud|compte|profil)\b", r"\b(?:recuper\w+|debloqu\w+|contact de confiance|amis? de confiance)\b")
_VOTE = _any(r"\bvot(?:e|er|ez|es)\b", r"\b(?:concours|candidature|ambassad\w+)\b", r"\bbesoin de (?:ta|votre|vos|ta petite) voix\b")
# No real vote needs your WhatsApp.
_WITH_YOUR_ACCOUNT = _any(r"\b(?:connect\w+|identifi\w+) (?:avec|par|via|sur|a) (?:ton |votre )?(?:whats ?app|telegram)\b", r"\bcode (?:de |sur |recu sur |par )?(?:ton |votre )?(?:whats ?app|telegram)\b")
_NUMBER_TO_ME = _any(r"\b(?:recevoir|recevras?|recevrez|recois|recevez) un (?:\w+ )?(?:numero|code|texto|sms|message)\b.{0,40}\b(?:envo(?:ie|yez)|transfere[zr]?|donne[zr]?) (?:le |la )?moi\b")
# "New phone, I can't get back in, a number will ring at yours."
_NEW_PHONE = _any(r"\b(?:change de (?:cell\w*|tel\w*|num\w*|portable)|nouveau (?:cell\w*|tel\w*|num\w*|portable)|perdu mon (?:cell\w*|tel\w*|portable))\b", r"\bpeu[xt] (?:pas|plus|pu) (?:me (?:re)?connecter|rentrer|entrer)\b")
_NUMBER_COMES = _any(r"\b(?:un|des|le) (?:\w+ )?(?:numeros?|chiffres|message|texto|sms) (?:va|vont) (?:\w+ )?(?:sonner|arriver|rentrer|apparaitre|safficher) (?:\w+ )?(?:chez|sur|dans) (?:toi|vous|ton|ta|votre)\b")
_VOTED = _any(r"\b(?:quand|une fois que|apres que|des que|si) (?:tas|tu as|tauras|tu auras|vous avez|vous aurez) (?:\w+ )?vote\b", r"\b(?:as tu|tas|avez vous|vous avez) (?:deja |bien )?vote\b")
_LINK_CAME, _LINK_BACK = _any(rf"\b(?:{_LINK}|{_CODE})\b.{{0,60}}{_CAME}", rf"{_CAME}.{{0,60}}\b(?:{_LINK}|{_CODE})\b"), _any(rf"{_TO_ME}.{{0,40}}\b(?:{_LINK}|{_CODE})\b", _WITH_IT)

# "Transfere le moi sans l'ouvrir": nobody honest asks that.
_UNOPENED = _any(r"\bsans (?:le |la |l|y |meme )?(?:ouvrir|cliquer|toucher|regarder|louvrir)\b", r"\b(?:clique|ouvre|touche)\w* (?:pas|surtout pas)\b")

# --- Money "sent by mistake". What came may be fake or stolen, and what goes back is your own.
_PAID = r"(?:[tl]?envoy(?:e|er)|virer?|transfere|paye|verse|regle|depose|recu|mis|virements?|virment|transfert|depot|interac|paylib|wero|lydia|paypal|paiement|versement|revolut|bizum|credite|tombes? (?:dans|sur) (?:ton|votre) compte)"
_WRONG = (r"(?:par (?:erreur|accident|megarde|inadvertance|distraction)|(?:une|mon|cette|petite|grosse) erreur|erreur (?:de|sur|dans)|(?:une|sa|ma) (?:faute|coquille|fausse manip\w*)|fausse manip\w*|(?:de|en) trop|trop (?:eleve|cher|paye)|"
          r"au lieu d|mauvais(?:e)? (?:\w+ )?(?:compte|num\w*|personne|adresse|destinataire|contact|courriel|cellulaire|montant)|tromp(?:e|ee|er|ant|es)\b|(?:lancien|un ancien|le vieux|un autre) (?:num\w*|compte|contact)|"
          r"cest (?:toi|vous) qui (?:la|las|les|lavez|lauriez|as|avez) (?:eu|recu)|n?etait pas pour (?:toi|vous)|inverse (?:un|deux|les) chiffres?|un chiffre de|doigt a glisse|cest alle (?:a|chez) (?:toi|vous)|cetait pour (?:mon|ma|mes|une? autre))")
_MONEY_SENT = _any(_SUM, r"\b(?:envoy\w+|vire[rz]?|transfere[rz]?) \d{2,5}\b(?! (?:messages?|photos?|fois|textos?|courriels?|personnes?|invitations?)\b)")
_PAID_WRONG = _any(rf"\b{_PAID}\b.{{0,90}}\b{_WRONG}", rf"\b{_WRONG}.{{0,70}}\b{_PAID}\b")
# An office that paid too much takes it back its own way, and a shop wants its shoes back.
_AN_OFFICE = _any(r"\b(?:caf|cpam|ameli|france travail|pole emploi|impots|tresor public|arc|revenu quebec|retraite quebec|rrq|ramq|cnesst|service canada|allocations?|vos prestations?|trop percus?)\b")
_BY_APP = _any(r"\b(?:interac|wero|paylib|paypal|lydia|revolut|bizum|pcs|transcash|neosurf|cartes? cadeaux?|crypto\w*|bitcoins?|western union|moneygram)\b")
_GOODS = _any(r"\bmauvaise? (?:taille|couleur|pointure|article|modele|produit|commande|colis)\b", r"\betiquette (?:de )?retour\b")
# "Papa, je t'ai viré 200 € par erreur" is a child.
_TO_FAMILY = re.compile(r"\W{0,3}(?:(?:salut|coucou|allo|oups|bonjour|cc|desolee?)\W{1,3})?(?:papa|maman|mamie|papi|mamy|papy|cherie?|mon amour|bebe)\b")
_BY_MISTAKE = _any(r"\bpar (?:erreur|accident|megarde|inadvertance|distraction)\b", r"\b(?:mauvais(?:e)?|tromp\w+|fausse manip\w*)\b")
_A_SUM = re.compile(r"(\d{1,3}(?:[ .,]\d{3}){1,3}|\d{1,7})(?:[.,]\d{1,2})? ?(?:\$|\u20ac|e\b|eur\w*|dollars?|cad|balles|piasses?)|[$\u20ac] ?(\d{1,7})")
# "Je te renvoie 20 $" and "la banque va me rembourser" ask you for nothing.
_I_GIVE = "".join(rf"(?<!\b{who} )" for who in (
    "je te", "je vous", "je le", "je la", "je les", "je lui", "je leur", "je", "on te", "on vous", "on", "nous vous", "je ten", "je vous en", "je te le", "je te la", "je te les",
    "je vous le", "je vous la", "je vous les", "on te le", "on te les", "on vous le", "on vous les", "nous vous le", "nous vous les", "je le lui", "je les lui"))
_BACK = r"(?:renvoyer|retourner|rembourser|remettre|rendre|revirer|retransferer|refaire|reenvoyer|restituer|recrediter)"
# "Peux-tu me renvoyer le formulaire?" is no money.
_A_PAPER = r"(?! (?:le |la |les |mon |ton |ma |ta |une? |ce |cette |votre )?(?:recus?|photos?|formulaires?|fichiers?|courriels?|documents?|factures?|liens?|textos?|messages?|cles?|livres?|papiers?|contrats?))"
_RETURN_IT = _any(rf"\b{_CAN_YOU}\b.{{0,30}}\b{_BACK}\b{_A_PAPER}", rf"\b{_BACK}\b.{{0,30}}\b(?:svp|stp|sil (?:te|vous) plait)\b",
                  rf"{_I_GIVE}\b(?:renvoie|renvoyez|retourne|retournez|remboursez?|rends|rendez|revire|revirez)\b(?! (?:toi|vous)\b)",
                  rf"\b{_CAN_YOU}\b.{{0,40}}\b(?:interac|virement|transfert|versement)\b.{{0,12}}\bretour\b", r"\b(?:proceder|procedez|effectuer|faire|faites) (?:au|le|un|votre) remboursement\b",
                  # What you were paid too much goes on to somebody else: the mover, the driver.
                  rf"\b(?:{_CAN_YOU}|tu)\b.{{0,30}}\b(?:transferer|envoyer|virer|donner|remettre|verser|payer)\b.{{0,40}}\b(?:a|au) (?:mon|ma|notre|le|la) (?:\w+ )?(?:demenageur\w*|transporteur\w*|livreur\w*|chauffeur\w*|agente?|soeur|frere|collegue|cousine?|ami\w*)\b")

# --- Gift cards for somebody you can't call, or who wants it kept quiet.
_KIND = r"(?:google ?play|itunes|steam|apple|amazon|xbox|play ?station|psn|razer|paysafe\w*|transcash|neosurf|pcs|visa|sephora|cadeaux?|prepayees?)"
_CARD = _any(rf"\b(?:cartes?|coupons?|recharges?|tickets?) (?:de |des |d)?(?:cadeaux? )?{_KIND}\b", r"\b(?:transcash|neosurf|paysafecards?)\b")
_BUY = _any(r"\b(?:[mdlt]|jen)?achet(?:e|er|es|ez)\b", r"\b(?:prend(?:s|re|ez)|commande[rz]?|trouve[rz]?|procure[rz]?|ramasse[rz]?|ramene[rz]?|chercher|besoin|il me (?:les |la |en )?faut|me faudrait|men faut)\b")
_SEVERAL = _any(r"\b(?:\d{1,2}|deux|trois|quatre|cinq|six|sept|huit|dix|plusieurs|quelques|des|les) (?:\w+ )?(?:cartes|coupons|recharges|tickets|codes|transcash|neosurf)\b", r"\bcarte\b.{0,30}\bet une (?:autre )?(?:carte|recharge)\b")
_NUMBERS = _any(r"\b(?:les|des|leurs?|chaque) (?:codes?|numeros)\b", r"\bgratt\w+\b|\bphotos?\b(?! (?:du|de ton|de votre) (?:recu|ticket de caisse|facture))", r"\bcodes? (?:au dos|a larriere|derriere|grattes?|de recharge)\b")
_HUSH = _any(r"\brien a (?:personne|t[aoe]n?s?|vos|votre|maman|papa)\b", r"\bdi(?:s|tes|re) rien\b", r"\ben parle\w* (?:a |pas )", r"\bsurprise\b.{0,40}\b(?:reste|garde\w*|secret)\b", r"\bgarde\w* (?:le |la |ca )?(?:\w+ )?(?:secret|silence)\b", r"\ba personne\b", r"\bsans (?:en |le |rien )?(?:parler|dire)\b", r"\bdiscr\w+\b", r"\bparle\w* (?:en |leur en )?pas\b", r"\ben (?:douce|cachette)\b", r"\bentre nous\b", r"\bconfidentiel\w*\b",
             r"\bgarde\w* (?:ca|cela|le) (?:secret|pour (?:toi|vous))\b")
_CANT_TALK = _any(r"\bpeu[xt] pas (?:te |vous |trop |prendre )?(?:parler|appeler|repondre|telephoner|dappels?)\b", r"\b(?:sans|interdit|impossible|defendu|pas le droit) (?:de |pouvoir |d)?(?:te |vous |t)?(?:parler|appeler|repondre|telephoner|joindre)\b",
                  r"\bsans (?:reseau|telephone|voix|micro)\b", r"\b(?:micro|haut parleur|telephone|cell\w*|ligne) (?:\w+ )?(?:ne |est )?(?:marche|fonctionne|brise|casse|coupe|mort)\w*\b", r"\b(?:plus|perdu) (?:de |la |ma )(?:voix|reseau)\b", r"\b(?:ecris|repond\w*) (?:moi )?(?:juste |seulement |uniquement )?(?:ici|par (?:texto|message|sms|ecrit))\b", r"\bappel\w+ (?:moi )?pas\b", r"\ben (?:pleine )?(?:seance|reunion|conference|consultation|meeting)\b",
                  r"\bcoince\w*\b", r"\bchange de num\w*\b", r"\bnouveau num\w*\b")

# Who the cards are for when nobody is lying.
_AN_OCCASION = _any(r"\b(?:profs?|professeure?s?|enseignant\w*|educat\w+|entraineu\w+|coachs?|garderie|cpe|tirage|tombola|anniversaire|fete|party|souper|mariage|noel|retraite|depart|"
                    r"pour (?:les |des )?(?:filles|gars|garcons|enfants|jeunes|petits)|(?:papa|maman|mamie|papi|grand[ -]?m\w+|grand[ -]?p\w+))\b")

# --- "There is a warrant, call this number."
_POWER = _any(r"\b(?:police|policiere?|sq|spvm|spvq|opp|rcmp|surete du quebec|gendarm\w+|grc|brigade|interpol|europol|tribunal|cour|procureur|parquet|magistrat|juge|greffe|huissiers?|sherif|revenu quebec|agence du revenu|larc|"
              r"finances publiques|fisc|dgfip|spf|impots|douanes?|douaniers?|frontaliers?|asfc|immigration|ircc|prefecture|securite sociale|assurance maladie|cnil|pharos|agent|sergent|brigadier|capitaine|lieutenant|inspect\w+|enquet\w+|"
              r"officier|commissa\w+|policiers|arc(?! en ciel)|ministere|service des mandats|antai|amendes?|federal\w*|gouvernement|cellule|avocat general)\b", r"\bmandat\b.{0,24}\b(?:a votre nom|contre vous)\b")
_THREAT = _any(r"\bmandat (?:d|contre|a votre|est|sera|emis|pret|actif)", r"\b(?:avant|d|votre|une?|l|toute) ?(?:arrestation|saisie|garde a vue|perquisition|incarceration|expulsion|detention)\b",
               r"\bvous (?:serez|allez etre|risquez|encourez|faites lobjet)\b.{0,40}\b(?:arrete\w*|detenue?s?|garde a vue|prison|poursuivi\w*|poursuites?|enquete|procedure|mandat|saisie|condamne\w*|expulse\w*|ordonnance)\b", r"\bvous arreter\b|\bvenir vous chercher\b",
               r"\b(?:poursuites?|procedure|enquete|action|affaire) (?:\w+ )?(?:judiciaires?|penales?|criminelles?|dexpulsion|de saisie)\b", r"\bplainte (?:a ete |est |penale )?(?:deposee )?(?:contre vous|a votre (?:encontre|nom)|vous vise)\b", r"\bdossier criminel\b",
               r"\bgel (?:de|du)\b", r"\bmanque votre comparution\b.{0,80}\b(?:mandat|arret\w+)\b", r"\bmandat\b.{0,20}\b(?:a votre nom|contre vous)\b", r"\bblanchiment\b", r"\btrafic de (?:drogue|stupefiants)\b", r"\bfraude (?:fiscale|a votre nom)\b",
               r"\b(?:suspendu|annule|bloque|utilise|implique|compromis|apparait|associe|cite(?!e?s? (?:a|comme|en tant)\b))\w*\b.{0,60}\b(?:crimes?|criminel\w*|escroquerie|fraude|infractions?|delits?|blanchiment)\b", r"\binfractions? (?:\w+ )?(?:graves?|majeures?|penales?|criminelles?)\b",
               r"\b(?:transmi\w+|transfere\w*|envoye\w*) (?:\w+ )?(?:au|a la|a un) (?:tribunal|justice|parquet|procureur|huissier|juge)\b", r"\bimmobilisation (?:du|de votre) vehicule\b", r"\bpassibles? (?:de |d)(?:\w+ )?(?:prison|poursuites?|arrestation|emprisonnement|incarceration)\b")
_CALL_THEM = _any(r"\b(?:r?appel\w*|telephon\w+|contact\w+|communiqu\w+|compos\w+|joign\w+|joindre|parle\w*)\b.{0,70}(?:\b|\+)(?:\d[ .()-]{0,2}){9,13}\b",
                  r"\bcompos\w+ le \d\b", r"\b(?:contact\w+|ecri\w+|repond\w*|joign\w+)\b.{0,50}\b(?:whats ?app|telegram)\b", r"\brappelez(?: \w+)? avant qu\w*\b")
# "Répondez OUI dans les 30 minutes": an office doesn't settle a warrant by text.
_ANSWER_NOW = _any(r"\brepond\w* (?:(?:tout de suite|vite|immediatement|rapidement|sans delai|maintenant|dossier|oui|ok|stop|urgent) ?){1,3}(?:a ce (?:sms|message|texto)|dans les|avant|pour|afin|sinon|par|$|[.,!])",
                   r"\brepond\w* (?:a|par|sur|via|directement) .{0,20}\b(?:sms|message|texto|numero|oui|whatsapp|telegram)\b.{0,60}\b(?:afin|pour|avant|sinon|sans quoi)\b")
_NEWS = _any(r"\b(?:temoins?|renseignements? sur|a ete arrete\w*|un suspect|suspects|objet perdu|retrouve\w*|jures?|benevol\w*)\b", r"\bsi vous avez (?:des |une? |ete |vu )", r"\b(?:en cas dabsence|si vous ne (?:vous )?(?:presentez|venez|comparaissez))\b", r"\b(?:fraudeurs|arnaqu\w+|escrocs|hameconnage|faux (?:policiers?|agents?|huissiers?)|(?:font|fait|faire|faisant) passer pour)\b")

# "La police ne vous appellera jamais pour un mandat": the police warning you of these texts.
_ADVICE = _any(r"\b(?:appel|contact|demand|envo|ecri|text|telephon)\w* jamais\b(?! (?:plus|encore|deux fois))" + _TO_ITS_END)

# --- Nobody rich hands out money by text.
_BIG = r"(?:(?:\d{1,3}(?:[ .,]\d{3}){1,4}|\d{4,7}|(?:\d{1,3}|un|deux|trois|cinq|dix) (?:mille|millions?)) ?(?:de )?(?:\$|€|e\b|eur\w*|dollars?|cad|francs)|\d{1,3} millions?\b)"
_GIVES = (r"(?:dons?|donation|subvention|legs|legue\w*|leguer|heritage|heritiers?|testament|succession|fortune|donner?|distribu\w+|recevoir|recevez|offr\w+|partage\w*|cede\w*|attribue\w*|remet\w*|beneficie[rz]\w*|aide (?:\w+ )?(?:financiere|directe|gratuite|familiale|humanitaire)|"
          r"prix (?:comptant|en argent)|cadeau|benis\w*|cheque|cagnotte|gros lot|gain|recompense|bourse|virement|decede\w*|defunt\w*)")
_HANDOUT = _any(rf"\b{_GIVES}\b.{{0,130}}{_BIG}", rf"{_BIG}.{{0,110}}\b(?:dons?|heritage|heritiers?|succession|fortune|gagnante?s?|cadeau|sans remboursement|a votre nom|vous attend\w*)\b")
_CHOSEN = _any(r"\b(?:choisi\w*|selectionne\w*|designe\w*|beneficiaires?|beneficiez|heureux elus?|au hasard|personne honnete|familles? meritantes?|inconnue?s?|philanthrope|bienfaiteur|mecene|gagnante?s?|don (?:prive|charitable|exceptionnel)|cancer|mourante?|a quelquun|tiree?s? au sort|mill(?:ionn|iard)aires?|"
               r"subvention (?:privee|directe)|legs|partage de fortune|gravement malade|veuve|jackpot|felicitations?)\b", r"\b(?:vous|te|t) ?(?:revient|reviennent|attribue|offre|offrent|legue|attend|attendent)\b", r"\b(?:vous a|ta) (?:choisi|attribue|legue|laisse|designe|selectionne)\b", r"\ba (?:votre|ton) nom\b", r"\b(?:aux?|les) \d+ premiers?\b",
               r"\bdefunte? (?:mari|epoux|epouse|femme|pere|mere)\b", r"\bdieu\b.{0,30}\b(?:guide|conduit|mene|envoye)\w*\b", r"\b(?:porte|portant|meme) (?:\w+ )?(?:votre|ton) nom\b", r"\b(?:votre|ton|un|une) (?:\w+ )?(?:defunte?|oncle|tante|parente?|ancetre|cousine?)\b.{0,40}\b(?:decede\w*|mort|defunt|laisse|legue)\b", r"\b(?:laisse|laissant|sans) (?:de |d)?(?:testament|heritiers?)\b", r"\bon partage\b")
_WHO = r"(?:\w+ )?(?:avocate?|notaire|agente?|gestionnaire|assistante?|cabinet|etude|equipe|secretaire|conseill\w+|manager|tresori\w+|responsable|huissier|comptable|banqui\w+|pasteur|directeur|directrice|charge de dossier|representante?)"
_CLAIM_IT = _any(rf"\b(?:contact\w+|appel\w+|ecri\w+|joign\w+|texte\w*|repond\w*|transmet\w+|envoy\w+)\b.{{0,60}}\b(?:mon|ma|notre|le|la|mes|nos|son|sa) {_WHO}\b", r"\brepond\w* .{0,60}\b(?:pour|afin de|avant que) (?:le |la |les |l|d|ne )?(?:recevoir|reclamer|debloquer|obtenir|toucher|en profiter|valider|letat)\b",
                 r"\brepond\w* (?:vite|oui|amen|gagnant|reclamer|don|merci|ok)\b", r"\b(?:appel\w+|contact\w+)\b.{0,60}\b(?:pour (?:le |la |les |ouvrir|lancer|reclamer|recevoir|debloquer|toucher)|on partage)", r"\b(?:appel\w+|contact\w+|ecri\w+)\b.{0,60}(?:\b|\+)(?:\d[ .()-]{0,2}){9,13}\b",
                 r"\b(?:envo[iy]|transmet|donn|communiqu)\w+ (?:moi |nous )?(?:vite )?(?:vos|votre|tes|ton) (?:coordonnees|nom|adresse|infos?|informations|courriel|mail|iban|rib|numero)\b",
                 r"\brepond\w* (?:avec (?:votre|ton|vos|tes) (?:nom|adresse|coordonnees)|si (?:tu es |vous etes |cela vous |ca t )?interess\w+)\b",
                 r"\bje (?:souhaite|veux|voudrais|desire) (?:vous|te) (?:faire (?:un )?don|leguer|donner|offrir)\b")
# A real office hands out a receipt, a raffle still sells its tickets, and a grant names what it is for.
_OFFICE = _any(r"\brecus?\b.{0,20}\bimpots?\b", r"\bmerci (?:pour|de) votre don\b", r"\bjusqua \d", r"\b(?:a gagner|courez la chance|participez|billets? (?:en vente|a \d)|tentez votre chance)\b", r"\b(?:renovations?|thermopompe|borne|isolation|hypotheque|salaire|embauche)\b",
              r"\b(?:votre|ta|la|notre) (?:demande|candidature|dossier) (?:de |d)?(?:bourse|subvention|pret|aide)\b", r"\b(?:votre|ta) bourse (?:de |d)")
# An aunt can leave you a little money. The letter about a fortune is the scam.
_ESTATE = _any(r"\b(?:succession|heritage|heritiers?|testament|decede\w*|defunt\w*)\b")


def loose(plain: str) -> str:
    """Text without accents, the way people type it on a phone: "j'ai", "j ai" and "jai" are the same."""
    text = re.sub(r"(?<=\w)[-\u2010-\u2015](?=\w)", " ", plain.replace("'", ""))
    return re.sub(r"\b([cdjlmnst]|qu) (?=[aeiouyh]\w)", r"\1", text)


def _said(text: str) -> str:
    """Without the sentences that tell you never to do it."""
    return " ".join(part for part in re.split(r"(?<=[.!?]) |\n", text) if not _NEVER.search(part))


def _large(text: str, least: int) -> bool:
    """No sum, or one that is worth a scammer's time. Friends sort out a pizza by themselves."""
    sums = [int(re.sub(r"\D", "", found[1] or found[2])) for found in _A_SUM.finditer(text)]
    return not sums or max(sums) >= least


def _in_one(text: str) -> str:
    """Without the full stops between words. Our reader puts one before every word that starts with a
    capital: "répondez. OUI", "une carte. Apple"."""
    return re.sub(r"(?<=\w)\. (?=\w)", " ", text)


def _wants_your_code(text: str) -> bool:
    if _HARMLESS.search(text) or _PARCEL.search(text) and not _FORMAL.search(text):
        return False
    if _near(_A_CODE, _CODE_CAME, text, 90) and _near(_A_CODE, _WANTS_IT, text, 170):
        return True
    return _near(_ANSWER_WITH_IT, _TO_STOP_IT, text, 120) and bool(_FOR_THE_BANK.search(text))


def _wants_your_link(text: str) -> bool:
    back = _LINK_BACK.search(text) or _WANTS_IT.search(text) and _UNOPENED.search(text)
    return bool(_LINK_CAME.search(text) and back and not _HARMLESS.search(text))


def french_trick(plain: str) -> str:
    """Which of the scams a French text tells, or nothing. `plain` has no accents and small letters."""
    text = loose(plain)
    said, text = _in_one(_said(text)), _in_one(text)
    if _VOTE.search(said) and not _VOTED.search(said) and (_wants_your_code(said) or _wants_your_link(said) or not _HARMLESS.search(said) and (
            _NUMBER_TO_ME.search(said) or _WITH_YOUR_ACCOUNT.search(said))):
        return "vote"
    if _wants_your_code(said) or _MY_ACCOUNT.search(said) and _wants_your_link(said) or \
            _NEW_PHONE.search(said) and _NUMBER_COMES.search(said) and (_WANTS_IT.search(said) or _LINK_BACK.search(said)):
        return "code"
    if _MONEY_SENT.search(text) and not _TO_FAMILY.match(text) and not (_AN_OFFICE.search(text) and not _BY_APP.search(text)) and not _GOODS.search(text) and _near(_PAID_WRONG, _RETURN_IT, text, 160) and _large(text, 50 if _BY_MISTAKE.search(text) else 100):
        return "mistake"
    if _near(_BUY, _CARD, text, 90) and (_HUSH.search(text) or _CANT_TALK.search(text)) and (_SEVERAL.search(text) or _NUMBERS.search(text)) and \
            not (_AN_OCCASION.search(text) and not _NUMBERS.search(text)):
        return "cards"
    calm = _ADVICE.sub(" ", text)
    if _near(_POWER, _THREAT, calm, 170) and (_near(_THREAT, _CALL_THEM, calm, 200) or _near(_THREAT, _ANSWER_NOW, calm, 200)) and not _NEWS.search(calm):
        return "warrant"
    if _HANDOUT.search(text) and _CHOSEN.search(text) and _CLAIM_IT.search(text) and not _OFFICE.search(text) and \
            not (_ESTATE.search(text) and not _large(text, 10_000) and "million" not in text):
        return "handout"
    return ""

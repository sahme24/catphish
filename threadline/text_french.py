"""Scam texts in French, for Quebec first and France second.

Read last, and only when a text is mostly French, so English texts never get
here. Banks, couriers and offices write honest texts about the same things. So
nearly every check needs a link nobody can vouch for, next to what only the
scammer asks for: a fee, your details, or a click to fix something.

All patterns are written without accents: the text is read that way too."""

from __future__ import annotations

import re
import unicodedata
from itertools import islice

from .known_numbers import CALLS
from .models import WARN, Finding
from .stories import _any, _near, _on, anyone_can_post, at_a_start, names_itself, vouched_for
from .text_french_tricks import french_trick
from .urlscan import _registered_domain

# Real sites the other lists don't have.
_SITES = (
    "revenuquebec.ca", "hydro.quebec", "postescanada.ca", "loto-quebec.com", "energir.com", "banquelaurentienne.ca", "beneva.ca",
    "caaquebec.com", "clicsante.ca", "bonjour-sante.ca", "pharmaprix.ca", "familiprix.com", "uniprix.com", "brunet.ca", "iga.net",
    "purolator.com", "stm.info", "rtcquebec.ca", "exo.quebec", "longueuil.quebec", "croixbleue.ca", "ia.ca",
    "ameli.fr", "caf.fr", "service-public.fr", "antai.fr", "laposte.fr", "colissimo.fr", "chronopost.fr", "mondialrelay.fr", "dpd.fr",
    "orange.fr", "www.free.fr", "mobile.free.fr", "sfr.fr", "edf.fr", "engie.fr", "bouyguestelecom.fr", "labanquepostale.fr", "credit-agricole.fr", "societegenerale.fr",
    "bnpparibas", "mabanque.bnpparibas", "boursorama.com", "doctolib.fr", "sncf-connect.com", "33700.fr", "bpost.be",
    "post.lu", "proximus.be", "snb.ca", "gnb.ca",
)
# Anyone can put up a page here, or send you on to one, so a link there says
# nothing about who wrote the text.
_ANYONES = (
    "linktr.ee", "pagesperso.orange.fr", "monsite.orange.fr", "perso.sfr.fr", "leboncoin.fr",
)
# The town has to be the one the text names: "Ville de Granby: ..., ville.granby.qc.ca".
_TOWN_SITE = re.compile(r"(?:www\.)?ville\.([\w-]{3,40})\.qc\.ca")
# Anyone can register "info-colis.com" and sign as "Info Colis".
_BAIT = re.compile(r"critair|colis|livraison|post|douane|amende|infraction|antai|vignette|impot|rembours|vitale|ameli|cpf|ramq|saaq|revenu|"
                   r"hydro|interac|desjardins|banque|compte|client|securi|gouv|service")

# A name made only of these is nobody's: "facturation.ca", "monespaceabonne.com".
_ANY_NAME = re.compile(r"mon|votre|espace|abonn\w{0,4}?|factur(?:ation|es?)?|paiements?|payer|express|stationnement|contraventions?|constats?|peages?|"
                       r"assurances?|assur|suivi|verif\w*|confirm\w*|connexion|soldes?|dossiers?|urgent|support|credits?|prets?|alloc\w*|permis|"
                       r"sante|relais|transport|primes?|cadeaux?|concours|emplois?|travail|infos?|ville|quebec|france|canada|-")
_LISTED = frozenset(_registered_domain(site).split(".")[0] for site in _SITES)

_FRENCH = re.compile(r"\b(?:vous|votre|vos|veuillez|nous|notre|une|avec|dans|cette|ces|est|sont|etes|avez|bonjour|merci|salut|allo|coucou|"
                     r"je|tu|ton|mon|ma|mes|moi|au|aux|le|la|les|des|du|de|sur|pour|par|pas|que|qui|et|ou|ete|suite|colis|frais|"
                     r"facture|maman|papa|carte|lien|jour|compte|paiement|livraison|remboursement|dernier|derniere|avant|sous|sera|ce|cher|chere|dossier|ici|doit|depot|[a-z]{3,}ez|"
                     r"jai|tai|cest|peu[xt]|svp|stp|dsl|envoye|envoie|mais|pcq|aussi|"
                     r"[cdjlmnqst]'\w+)\b")
_ENGLISH = re.compile(r"\b(?:the|your|you|please|is|are|was|to|and|of|with|will|this|that|have|has|we|our|for|from|it|be|in|an|my|me|"
                      r"if|not)\b")

_LOST_LINK = _any(r"\b(?:ici|via|lien|sur|site|suivant|cliquant|https?|www)\b[^\w?]{0,8}$", r"\w ?(?::|-{0,2}>|=)[^\w?]{0,8}$",
                  r"\b(?:cliqu\w+|appuy\w+) (?:\w+ ){0,2}(?:ici|lien|dessous)\b", r"\b(?:lien|formulaire|site) ci[- ](?:dessous|joint|apres)\b",
                  r"\b(?:via|sur|par|suivant|suivez) (?:le|ce|notre) lien\b")
# "We never ask for this" and "never give your PIN", and not just any word about fraud.
_NEVER = _any(r"\b(?:demand|envoy|cliqu)\w+ jamais\b", r"\bjamais\b.{0,30}\bdemand\w*\b",
              r"\bne (?:\w+ )?(?:donn|partag|communiqu|envoy|divulgu)\w+ jamais (?:\w+ ){0,3}(?:nip|nas|code|mot de passe|numero|renseignements?|informations?|donnees)\b")
# Somebody who describes such a text quotes it, so the whole sentence is theirs.
_ABOUT_FAKES = _any(r"\b(?:fraudeur|arnaqueur)s?\b", r"\bfau(?:x|sse) (?:courriels?|textos?|sms|messages?|mails?)\b", r"\b(?:textos?|sms|messages?|courriels?) frauduleux\b")

_SUM = r"(?:\d[\d .,]{0,9} ?(?:\$|€|eur\w*|dollars?|cad)|[$€] ?\d)"
_FIX = (r"(?:verifi\w+|confirm\w+|valid\w+|reactiv\w+|debloqu\w+|deverrouill\w+|actualis\w+|mettre a jour|mettez a jour|mise a jour de vos|"
        r"connect(?:er|ez)|(?:s')?(?:identifi|authentifi)\w+|regularis\w+|retabl\w+|approuv\w+|complet(?:er|ez)|remplir|remplissez|corrig\w+)")

# --- Parcels: a fee, or an address to fix.
_PARCEL = _any(r"\b(?:colis|livraison|paquet|affranch\w+|votre envoi)\b")
_FEE = _any(r"\baucun aff\w+", r"\b(?:pay\w+|regl\w+|acquitt\w+)\b.{0,30}\b(?:frais|droits?|taxes?|douan\w+|ici|montant)\b",
            r"\bconfirm\w+ (?:le|votre) paiement\b", r"\bfrais (?:de |d')?(?:douan\w+|ports?|importation|supplementaires|traitement|"
            r"reexpedition)\b")
_PARCEL_STUCK = _any(r"\b(?:probleme|erreur|echec|erron\w+|incorrect\w*|incomplet\w*|invalide|manquant\w*|retenue?|bloquee?|en attente|"
                     r"pas pu|avons essaye|retourne\w* sous)\b")
_FIX_DELIVERY = _any(rf"\b(?:{_FIX}|precisez|re-?confirm\w+|(?:re)?programm\w+)\b.{{0,30}}\b(?:adresse|livraison|informations|coordonnees|creneau)\b",
                     r"\bcliqu\w+ ici\b", r"\bsuivez les instructions\b")

# --- Tickets and stickers
_TICKET = _any(r"\b(?:contravention|infraction|amende|constat(?! (?:a remplir|amiable))|peage|antai|crit'?air|poursuites? judiciaires?)\b", r"\b(?:passage|pont)\b.{0,20}\ba-?(?:25|30)\b", r"\ba-?(?:25|30)\b.{0,20}\b(?:passage|pont)\b")
_TICKET_ASK = _any(r"\b(?:impaye\w*|pas ete paye\w*|non (?:regle|paye)\w*|en attente de reglement|commandez|retard|relance|majoration|sous peine|en attente|dossier d'infraction|recuperer|regler|regularis\w+|payer|"
                   r"payez)\b")

# --- Cards, benefits and tax money
_STATE = _any(r"\b(?:carte vitale|formulaire vitale|assurance maladie|carte soleil|ramq|saaq|revenu quebec|saaqclic|avis de cotisation|immatriculation sera (?:radiee|suspendue|annulee)|agence du revenu|(?<!-)arc(?!-)|ameli|(?<!recu d')(?<!recus d')impots?|cpf|prestations?|"
              r"d\.?i\.?f|solde (?:de |pour (?:la |votre )?)?formation|allocations?|caf|fonds de solidarite|credit (?:d'impot|de solidarite|tps)|"
              r"euros? d'aide|aide (?:de \d|a la consommation)|permis de conduire)\b")
_STATE_ASK = _any(rf"\b(?:{_FIX}|formulaire|reclam\w+|cliqu\w+|clique|en suivant|commandez|radiee?|renouvellement obligatoire|disponible|beneficiez|recevrez|"
                  r"admissibles?|eligibles?|echeance|expir\w+)\b")
# A clinic, a tax clinic or an accountant, and not the office itself.
_HELPER = _any(r"\b(?:apportez|vous aide|aide gratuite|inscription|il manque|atelier|rendez-vous (?:avec|chez)|prenez rendez-vous|ecole de conduite|cours (?:obligatoire|theorique|de conduite)|garderie|cpe)\b", r"\bdeclaration\b.{0,30}\b(?:signer|prete)\b")

# --- Accounts, lines and bills
_ACCOUNT = _any(r"\b(?:compte|acces\w?|carte|ligne|abonnement|services?|espace|connexion|passe de securite|cle digitale|appareil de confiance|"
                r"facture|prelevement|paiement|contrat|solde|profil)\b")
_CUT_OFF = _any(r"\b(?:suspen\w+|bloqu\w+|verrouill\w+|desactiv\w+|restrict\w+|inhabituel\w*|suspecte?s?|frauduleu\w+|rejet\w*|echec|refusee?s?|"
                r"clotur\w+|mise en demeure|demande d'activation|erreur critique|(?:action|verification|mise a jour|confirmation|activation|identification|validation|authentification|synchronisation)\b.{0,60}\bobligatoire|interromp\w+|interruption|coupure|debranch\w*|sera (?:ferme|supprime|annule)e?s?|sous (?:24|48) ?h\w*|plus que \d+ ?h)\b")
_DO_IT = _any(rf"\b(?:{_FIX}|repond\w+|activer|activez|payez ici|cliqu\w+|rendez-vous (?:\w+ )?(?:sur|ici|via)|rendre|suivez (?:le|ce|les|ces) (?:lien|etapes?|instructions?)|regler|reglez|utilis\w+ le lien)\b")
_YOUR_DETAILS = _any(r"\b(?:actualis\w+|mettre a jour|mettez a jour|confirm\w+|verifi\w+) vos (?:\w+ )?(?:informations?|coordonn\w+|donnees) "
                     r"(?:personnelles|bancaires|de (?:facturation|paiement))\b", r"\b(?:liez|associez|ajoutez) votre (?:compte|carte) bancaire\b",
                     r"\babonnement\b.{0,30}\bexpire\w*\b.{0,30}\breactivez\b", r"\b(?:page|compte)\b.{0,10}\bsera (?:supprimee?|desactivee?)\b")

# --- "If this wasn't you, cancel it here"
_MOVED = _any(r"\b(?:virements?|paiements?|transactions?|transferts?|achats?|prelevements?|retraits?|debits?|operations?|commandes?|beneficiaires?|connexions?|appareils?|"
              r"mots? de passe|numeros?|cartes?|comptes?)\b")
_NOT_ME = _any(r"\b(?:n'?|c'?)?(?:est|etait|etes|etiez|es) pas (?:de )?(?:vous|toi)\b(?! qui\b)", r"(?:^|[.!?:;,(-]) ?pas (?:vous|toi) ?\?",
               r"\bpas (?:a l'?origine|l'?(?:auteur|initiat)\w*)\b",
               r"\b(?:n'?)?(?:avez|as|aviez|avais) pas (?:vous-meme |toi-meme )?(?:autoris|fait|demand|effectu|initi|valid|pass|ajout|realis|approuv|reconnu)\w*\b",
               r"(?:^|[.!?:;,(/$\u20ac-]) ?pas (?:votre|ton|de vous|de toi)\b[^.!?]{0,20}\?", r"\bne (?:l[ea]s? )?reconna(?:issez|is) pas\b", r"\bpour (?:confirm|autoris|valid|accept|approuv)er\b\W{0,3}sinon\b", r"\bnon (?:autoris|reconnu)\w*\b", r"\b(?:sans votre (?:accord|autorisation)|a votre insu)\b")
_UNDO_IT = _any(r"\b(?:annul|bloqu|refus|stopp|arret|contest|securis|rejet|supprim|signal|verifi|cliqu)(?:ez|er|e)\b", r"\b(?:faites|faire|former) opposition\b")
# "If this wasn't you, ignore this message" asks for nothing.
_IGNORE = _any(r"(?<!n')\bignore[rz]?\b(?! pas)")

# --- Refunds and prizes
_REFUND = _any(r"\b(?:rembours|indemnis)\w+\b", r"\b(?:surfactur\w+|trop[- ]percu|acquittement|preleve en double|debitee? deux fois|paye en double)\b",
               rf"\bvous doit {_SUM}", rf"\b(?:virement|{_SUM})\b.{{0,40}}\b(?:en attente|credites?)\b")
_REFUND_ASK = _any(r"\b(?:formulaire|reclam\w+|confirm\w+|identifi\w+|enregistr\w+|cliqu\w+|en attente|depos(?:er|ez|e le)|recuperez|accept(?:er|ez)|"
                   r"demande via|disponible|rendez-vous (?:\w+ )?sur|suivre|eligibles?)\b")
_WON = _any(r"\b(?:felicitations?|tiree?s? au sort|gagnante?|(?:avez|as|a) (?:ete )?(?:gagn(?:e|er|ez)|selectionnee?|choisie?)|jeu concours|votre prix de \d[\d ,]{0,8})\b")
_PRIZE = _any(r"\b(?:reclam\w+|cliqu\w+|cadeaux?|votre (?:lot|prix)|smartphone|iphone|carte-cadeau|carte de \d{2,4})\b")

# --- These need no link: they ask you to answer, call or pay.
_KIN = r"(?:maman|mamman|papa|mamie|mamy|papi|papy|grand[- ]?(?:maman|papa|mere|pere))"
_HI_KIN = rf"^\W{{0,4}}(?:(?:re|hey|hi|salut|allo|coucou|bonjour|bonsoir|cc|slt)\W{{1,3}})?(?:c'est moi\W{{1,3}})?{_KIN}\b"
_NEW_NUMBER = _any(_HI_KIN + r".{0,160}\b(?:(?:voici|c'est|c|j'ai|enregistre|note|sur) (?:mon |un |ce )?(?:nouveau|autre) num\w*|"
                   r"(?:j'ai|je) chang\w+ de num\w*|num\w* (?:temporaire|provisoire))\b", _HI_KIN + r"[^.!?]{0,20}[,.!:] ?(?:mon )?nouveau num\w*\b", _HI_KIN + r".{0,160}\bmon (?:nouveau|autre) num\w* (?:est|c'est|:)")
_BROKEN = _any(_HI_KIN + r".{0,120}\b(?:telephone|tel|cell?|cellulaire|portable|ecran|sim)\b.{0,30}\b(?:cass\w+|bris\w+|perdu|vole|mort|tombe|"
               r"fonctionne plus|marche plus|hs|noye)\b", _HI_KIN + r".{0,80}\b(?:cass\w+|bris\w+|perdu|echappe) mon (?:\w+ )?"
               r"(?:telephone|tel|cell?|cellulaire|portable|ecran)\b")
# "C'est moi, j'ai \u00e9chapp\u00e9 mon t\u00e9l\u00e9phone dans l'eau. Appelle au 438-..., j'ai besoin d'un virement."
_PHONE_BROKE = _any(r"\b(?:cass\w+|bris\w+|perdu|echappe|noye) mon (?:\w+ )?(?:telephone|tel|cell?|cellulaire|portable)\b",
                    r"\bmon (?:telephone|tel|cell?|cellulaire|portable)\b.{0,30}\b(?:cass\w+|bris\w+|vole|mort|tombe|noye|fonctionne plus|marche plus)\b")
_I_NEED_MONEY = _any(rf"\b(?:besoin|peux[- ]tu|pourrais[- ]tu|envoie|prete|avance)\b.{{0,40}}(?:\b(?:virement|interac|argent)\b|{_SUM})")
_WRITE_HERE = _any(r"\b(?:ecris|texte|reponds?|contacte|envoie|parle)[- ]moi\b.{0,30}\b(?:ici|whats ?app|ce num\w*|nouveau num\w*|la(?=\W*(?:$|[.!?,])))\b",
                   r"\b(?:ecrire|envoyer|texter|repondre|message)\b.{0,20}\b(?:ici|whats ?app|ce num\w*|nouveau num\w*)\b")
_REAL_CHILD = _any(r"\bc'est (?!(?:moi|mon|urgent|important|mort|casse|un|une|le|la|les|ta|ton|tes|ma|mes|ce|ca|presse|pressant|grave|tres|trop|vraiment|super|pour|pas|plus|bien|bon|fini|correct|ok|juste|que|quoi|brise|perdu|vole)\b)[a-z]{2,14}\b", r"\b(?:petite?|fils|fille) [a-z]{2,14}\b[,.!]",
                   r"\b(?:on se voit|j'arrive|venir me chercher|a la maison|souper)\b",
                   r"\bnum\w* (?:du|de la|de l'|pour|au)\b")
_WEEKDAY = re.compile(r"\b(?:lundi|mardi|mercredi|jeudi|vendredi|samedi|dimanche)\b")
# Read from the text as it was written, with its capitals.
_SIGNED = re.compile(r"[.!?,] ?(?!Merci|Bisous|Maman|Papa)[A-ZÀ-Ý][a-zà-ÿ]{1,14}\W{0,3}$|\b(?:de|avec) [A-Z][a-z]{2,14}\b")
_SEND_MONEY = _any(rf"\b(?:envo\w+|virement|vire|payer|besoin|prete\w*|transf\w+)\b.{{0,40}}(?:{_SUM}|\b(?:argent|facture|\d{{3,5}})\b)")
_BIG_SUM = _any(r"\b(?:virement|envo\w+|payer|facture|urgen\w+)\b.{0,60}\d{3}",
                r"\d{3} ?(?:\$|€|eur\w*|dollars?).{0,60}\b(?:virement|envo\w+|payer|facture|urgen\w+)\b")
_JAIL = _any(r"\bla police (?:me|m'a|nous) (?:\w+ )?(?:garde|retient|retenue?|detient|gardee?)\b", r"\b(?:en prison|garde a vue|en detention|en cellule|menott\w+|(?:suis|ete|est|fait) (?:en etat d'arrestation|arretee?|arreter))\b")
_BAIL = _any(r"\bil (?:me |nous )?faut (?:payer )?\d", r"\b(?:caution|avocat)\b.{0,60}\d{3}", r"\d{3}.{0,60}\b(?:caution|avocat)\b",
             r"\b(?:dis|dites|parle|parlez)\b.{0,6}\b(?:rien|pas)\b.{0,20}\b(?:maman|papa|parents|personne|famille)\b")
_LAWYER = _any(_HI_KIN + r".{0,160}\b(?:avocat|poste de police|commissariat)\b.{0,60}\bcaution\b(?! (?:de|du|pour) (?:l'|la |le |mon |notre )?(?:appart\w*|appartement|loyer|logement|location|auto|chalet))")
# This one has to come with a number: a grandchild who only tells you about it will call you.
_LAWYER_SECRET = _any(_HI_KIN + r".{0,160}\b(?:avocat|police|commissariat)\b.{0,80}\b(?:dis|dites|parle|parlez)\b.{0,8}\b(?:rien|pas|personne)\b.{0,25}\b(?:maman|papa|parents|personne|famille)\b",
                      _HI_KIN + r".{0,160}\b(?:dis|dites|parle|parlez)\b.{0,8}\b(?:rien|pas|personne)\b.{0,25}\b(?:maman|papa|parents|personne|famille)\b.{0,80}\b(?:avocat|police|commissariat)\b",
                      _HI_KIN + r".{0,160}\bn'en (?:parle|parlez|dis|dites)\b.{0,8}\bpersonne\b.{0,60}\b(?:avocat|police|commissariat)\b",
                      _HI_KIN + r".{0,160}\b(?:avocat|police|commissariat)\b.{0,80}\bn'en (?:parle|parlez|dis|dites)\b.{0,8}\bpersonne\b")
_CODE = _any(r"\b(?:donne|envoie|envoye|renvoie|transfere|communique|partage|texte)(?:z|r)?[- ](?:le[- ])?(?:moi|nous)\b.{0,30}\bcode\b",
             r"\b(?:me|nous) (?:le )?(?:donner|envoyer|renvoyer|transferer|communiquer|transmettre)\b.{0,30}\bcode\b",
             r"\bcode\b.{0,60}\b(?:(?:donne|envoie|renvoie|transfere|communique|texte)z?[- ](?:le[- ])?(?:moi|nous)|me le (?:donner|envoyer|"
             r"renvoyer|transferer))\b")
# The code of a door, the wifi or a sale lets nobody into your account.
_HARMLESS_CODE = _any(r"\bcodes? (?:(?:de|du|des|pour)(?: la| le| l')? ?|d'(?:entree de )?(?:la |l')?)?(?:porte|entree|wi-?fi|promo\w*|rabais|reduction|postal|"
                      r"alarme|garage|barriere|immeuble|cadenas|casier|cabanon|piscine|cours|vestimentaire|couleur)\b")
_CODE_WHY = _any(r"\b(?:par erreur|ancien num\w*|vraie? (?:personne|acheteur|vendeur)|ami de confiance|mon (?:compte )?(?:facebook|instagram|whats ?app)|pas (?:une? )?(?:arnaque|robot|bot)|"
                 r"(?:annuler|bloquer|arreter) (?:le|la|ce|cette) (?:virement|paiement|transaction|achat))\b")

# --- Easy work
_JOB = _any(r"\b(?:emplois?|travail\w*|postes?|recrut\w+|offre|mission|temps partiel|gagnez)\b")
_REAL_JOB = _any(r"\bentrevue\b", r"\bentretien\b", r"\bcandidature\b", r"\bde l'heure\b")
_REMOTE = _any(r"\b(?:teletravail|en ligne|a distance|a domicile|(?:depuis|de) (?:chez (?:vous|toi)|la maison|votre (?:telephone|domicile)))\b")
_ANSWER = _any(r"\b(?:whats ?app|telegram|repond\w+|contact\w+|ecri(?:vez|s)|cliqu\w+|interesse\w*)\b")
_JOB_SIGNS = (
    _any(r"\b\d{2,3}(?: ?(?:-|a) ?\d{2,3})? ?min\w*\b.{0,8}\bjour\b", r"\b\d(?: ?(?:-|a) ?\d)? ?h(?:eures?)? par jour\b"),
    _any(rf"{_SUM}.{{0,12}}\b(?:par|/) ?(?:jour|semaine)\b", rf"{_SUM} ?/ ?(?:jour|semaine|j)\b", r"\bpaye\w* (?:chaque jour|quotidien\w*)\b|\bpaie quotidienne\b"),
    _any(r"\b(?:facile|simple|sans experience|aucune experience|flexible)s?\b"),
    _any(r"\b(?:votre (?:profil|cv)|vos coordonnees)\b.{0,50}\b(?:plateformes?|recommand\w+|agences?|retenu|remarque)\b"),
    _any(r"\b(?:whats ?app|telegram)\b"),
)
# Care, cooking or a delivery at somebody's home isn't work from your own.
_AT_THEIR_HOME = _any(r"\b(?:soins?|aides?|gard\w+|menages?|services?|cours|coiffure|infirmi\w+|repas|livr\w+|tutorat|entretien|reparations?|visites?)\b(?: [\w'-]+){0,3} a domicile\b")

# --- Said by people who pose as your bank, the police, a helper or your boss
# "Veuillez repondre a ce courriel avec ...".
_PLEASE = r"(?:veuillez|merci de|priere de|vous devez|svp|s'il vous plait) (?:nous )?(?:repondre|envoyer|donner|communiquer|transmettre|fournir)(?: (?:directement )?(?:a ce|au|par|dans ce) (?:courriel|message|mail|texto|e-mail))?"
_SECRET = _any(rf"\b(?:repondez(?: a ce (?:courriel|message|mail|texto|e-mail))?|{_PLEASE}|envoyez|donnez|(?<!doit )(?<!devra )donner|communiquez|confirmez|si vous me donnez)[- ](?:(?:moi|nous|ici|avec|par texto|le|la|votre|ton|numero|de|"
               r"client|et|carte)[ ,]{1,2}){1,8}(?:nip|nas|mot de passe|numero d'assurance sociale|code que vous venez)\b(?!.{0,60}\bpas par\b)")
_CARD_NUMBER = _any(rf"\b(?:repondez(?: a ce (?:courriel|message|mail|texto|e-mail))?|{_PLEASE}|envoyez|textez|donnez|communiquez|confirmez|inscrivez|transmettez|ecrivez)[- ](?:(?:moi|nous|ici|avec|par|texto|le|la|votre|vos|une|photo|de|numero|nom|tout|suite|vite|maintenant|immediatement|rapidement)[ ,]{{1,2}}){{0,7}}"
                    r"(?:numeros? de (?:votre |la )?carte|cvv|cryptogramme|(?:coordonnees|informations?|donnees|renseignements|infos) bancaires?|carte (?:de credit|de debit|bancaire))\b"
                    r"(?![-. ]{1,2}(?:sante|soleil|opus|d'assurance|vitale|de membre|membre|d'?abonne\w*|de bibliotheque|(?:de )?fidelite|d'?etudiant)|.{0,60}\b(?:pas par|portail|site|application|succursale)\b)")
_CARD_PHOTO = _any(r"\b(?:photos?|copies?|images?)\b.{0,30}\b(?:recto|verso|deux cotes|avant|arriere|dos)\b(?:(?!\bma\b).){0,30}\bcartes? (?:de credit|de debit|bancaires?|visa|mastercard)\b")
_READ_CODE = _any(r"\b(?:lisez|dites|dictez|donnez|communiquez)[- ](?:moi|nous)[- ](?:le|votre|vos) codes?\b.{0,30}\b(?:recevoir|recu|envoye\w*|unique|(?:de )?verification|\d chiffres)\b",
                  r"\bcode\b.{0,50}\b(?:lisez|lis|redis|redites|dites|dictez|repetez)[- ](?:le|moi)[- ](?:le|moi)\b")
_COURIER = _any(r"\bcartes? (?:bancaires?|de (?:credit|debit|guichet|banque)|visa|mastercard)\b.{0,90}\b(?:messager|coursier|agente?|livreur|employee?|chauffeur|representante?)\b.{0,50}\b(?:la|les) (?:chercher|ramasser|recuperer|prendre|reprendre)\b",
                r"\b(?:messager|coursier|agente?|livreur|employee?|chauffeur|representante?)\b.{0,50}\b(?:chercher|ramasser|recuperer|prendre|reprendre) (?:votre|vos|la|les) (?:\w+ )?cartes? (?:bancaires?|de (?:credit|debit|guichet|banque)|visa|mastercard)\b",
                r"\bcarte\b.{0,60}\b(?:coursier|agent|livreur|employe)\b.{0,60}\b(?:recuperer|chercher|ramasser|prendre)\b.{0,80}\b(?:nip|enveloppe)\b")
_AT_YOUR_DOOR = _any(r"\b(?:chez vous|[\u00e0a] (?:votre|ton) (?:domicile|porte|adresse|maison|logement|appartement|residence)|nip|enveloppe|compromise?s?|clonee?s?|copiee?s?|expiree?s?|bloquee?s?|fraud\w*|remplac\w+|enquete|detrui\w+|piratee?s?|pour votre (?:securite|protection))\b")
_TO_A_SAFE_ACCOUNT = _any(r"\b(?:transfer|vir|depos)(?:ez|er) (?:votre|vos|tout votre|le) (?:\w+ )?(?:solde|fonds|argent|epargnes?|economies)\b.{0,30}"
                          r"\bcompte (?:securise|protege(?! contre)|de securite|temporaire)\b")
_WARRANT = _any(r"\bmandat (?:d'arret|d'arrestation|d'amener)?.{0,20}\b(?:a votre nom|contre vous|emis)\b", r"\bsaisie de vos (?:biens|meubles|comptes?|salaires?)\b",
                r"\bvous (?:serez|allez etre) arretee?\b")
_CALL_NOW = _any(r"\b(?:appelez|rappelez|contactez|virement|payez|reglez|composez)\b.{0,100}")
# A number to call about a blocked account, a payment or a refund, with or without a link beside it.
_CALL_IT = _any(r"\b(?:(?:appel|rappel|telephon|compos|contact|joign|signal)\w+|textez|parlez|opposition\b\W{0,3}(?=\+?\d)|(?:payez|reglez|payer|regler)\b[^!?.]{0,40}\bau)\b[^!?]{0,60}?\+?\(?\d(?:[ ().-]{0,2}\d){8,13}(?!\d)")
_YOUR_LINE = _any(r"\bvotre (?:\w+ ){0,2}?(?:carte (?:sante|soleil|d'assurance maladie)|courant|electricite|gaz|chauffage|eau|permis|immatriculation|nas|numero d'assurance sociale|ligne|forfait)\b")
_STOPS = _any(r"\b(?:sera|va etre|seront|est|a ete|etre) (?:\w+ )?(?:coupee?s?|debranchee?s?|interrompue?s?|suspendue?s?|annulee?s?|bloquee?s?)\b")
_TO_FIX_IT = _any(r"\b(?:pour|afin de|et|ou) (?:(?:le|la|les|l'|en|y)[ ]?)?(?:debloqu|reactiv|retabl|verifi|confirm|evit|payer|payez|regl|regularis|conserv|gard|recuper|activ|securis|annul|deverrouill)\w*",
                  r"\b(?:immediatement|maintenant|tout de suite|au plus vite|sans tarder|sans delai|d'urgence|urgent)\b")
# You asked for it, or it says why in words you can check.
_WHY_CUT = _any(r"\b(?:a votre demande|comme (?:demande|convenu)|vous (?:avez|nous avez) (?:signale|declare|demande)|livres? en retard|(?:trois|3|plusieurs|trop de|mauvais|mauvaise) (?:\w+ )?(?:essais|tentatives|nip|codes?|mots? de passe)|"
                r"travaux|entretien|maintenance|vacances|chalet|voyage)\b")
_A_PAYMENT = _any(r"\b(?:virements?|paiements?|transactions?|transferts?|achats?|preleve\w*|retraits?|debits?|debitee?s?|commandes?|renouvel\w+)\b")
# What whoever answers will ask for. A campsite wants your card too, but nobody needs it to give you money.
_PASS_READY = _any(r"\b(?:avec|ayez|gardez) (?:votre|vos) (?:\w+ ){0,3}?(?:nip|mots? de passe|codes? (?:secret|de securite))\b.{0,15}\b(?:en main|sous la main|pret\w*|a portee)\b", r"\bayez (?:votre|vos) (?:\w+ ){0,3}?(?:nip|mots? de passe)\b.{0,8}\bet (?:appel|compos|telephon)\w*")
# Nobody at a bank or an office may hear these. A voicemail box and a door have a code of their own.
_TELL_THEM = _any(r"\b(?:avec|donnez|fournissez|communiquez|transmettez|dites|confirmez|precisez|(?:appelez|composez|telephonez)\b[^.!?]{0,60}\b(?:entrez|tapez|saisissez))(?:[- ](?:nous|moi|lui|leur|l'agente?|a l'agente?))? (?:votre|vos) (?:(?!wi-?fi|porte)[\w-]+ ){0,6}?(?:nip|mots? de passe|cvv|cryptogramme)\b")
_OWN_CODE = _any(r"\b(?:boite vocale|messagerie vocale|wi-?fi|porte|entree|casier|reunion|conference|routeur|garage)\b")
_CARD_READY = _any(r"\b(?:avec|ayez|gardez|preparez|fournissez|donnez) (?:votre|vos|le numero de votre) (?:\w+ (?:et|ou) (?:votre |vos )?)?(?:cartes? (?:de credit|de debit|bancaires?|visa|mastercard)|numeros? de (?:votre )?carte|nas|"
                   r"(?:coordonnees|informations?|infos) bancaires?|specimen de cheque)\b")
_FOR_MONEY = _any(r"\b(?:rembours\w*|indemnis\w*|compensation|credit de|vous (?:est|sont) dus?|gagne\w*|douanes?|dedouan\w*|saisie?s?|expediteur|penalite)\b")
_HURRY = _any(r"\b(?:maintenant|tout de suite|immediatement|vite|aujourd'hui|ce soir|sans delai|sans tarder|vous attend\w*|expir\w+|d'ici|dans (?:les )?\d{1,3} ?(?:min\w*|h\w*)|avant \d{1,2} ?h)\b")
_GUARD_BRAND = _any(r"\b(?:norton|mcafee|lifelock|avast|kaspersky|webroot|bitdefender|geek squad)\b")
_MONEY_BACK = _any(r"\b(?:annul\w*|rembours\w*|contest\w*)\b")
_AN_AGENT = _any(r"\b(?:appelez|rappelez|contactez|composez|joignez|parlez)\b[^!?.]{0,25}(?:\b|')(?:agente?|inspect(?:eur|rice)|enquet(?:eur|rice)|offici(?:er|ere)|huissiere?)\b[^!?]{0,40}\d{3}\W{1,2}\d{3}")
_THREAT = r"(?:saisie?s?|amende|penalites?|mandat|arretee?|arrestation|poursuites?|huissier)"
_PRESSED = _any(rf"\b(?:votre|vos|vous)\b[^.!?]{{0,80}}\b{_THREAT}\b", rf"\b{_THREAT}\b[^.!?]{{0,80}}\b(?:votre|vos|contre vous|a votre nom)\b", rf"\b(?:eviter|empecher|stopper|arreter) (?:la |le |l'|une? |les |des |toute )?{_THREAT}\b")
_BUG = r"(?:virus|logiciels? (?:espions?|malveillants?)|infectee?s?)"
_YOUR_DEVICE = r"(?:(?:votre|vos) (?:\w+ )?(?:ordinateur|telephone|appareil|portable|cellulaire|iphone|ipad|pc|mac|tablette|windows|photos|donnees)|i ?cloud)"
_VIRUS = _any(rf"\b{_BUG}\b.{{0,80}}\b{_YOUR_DEVICE}\b", rf"\b{_YOUR_DEVICE}\b.{{0,80}}\b{_BUG}\b")
_THEIR_DESK = _any(r"\b(?:apple|icloud|microsoft|windows|google|android)\b", r"\b(?:support|soutien|service|assistance) techniques?\b", r"\ba distance\b", r"\b(?:un|notre|nos|le) techniciens?\b")
_CLEANED = _any(r"\b(?:enlevee?s?|supprimee?s?|retiree?s?|nettoyee?s?|pret|prete|venir le chercher)\b")
_CALL_ME = _any(r"\b(?:r?appelle|texte|ecris)[- ]moi\b")
_CUT_IN_MINUTES = _any(r"\b(?:coupe\w*|coupure|debranch\w+|suspend\w*|interromp\w+)\b.{0,50}\b(?:dans|d'ici) (?:les )?\d{1,3} ?(?:min\w*|h(?:eures?)?)\b")
_NOT_PAID = _any(r"\b(?:impayee?s?|en souffrance|en retard|refusee?|solde|facture)\b")
_A_NUMBER, _THEIR_NUMBER = _any(r"\+?\(?\d(?:[ ().-]{0,2}\d){8,13}(?!\d)"), _any(CALLS)
_MONEY_WAITS = _any(rf"{_SUM}(?!\w).{{0,40}}\b(?:en attente|vous attend\w*|a votre nom)\b", rf"\bcredit de {_SUM}")
_REFUND_WAITS = _any(r"\b(?:vous attend|en attente|reclam\w+|recevoir|recuper\w+|obtenir|encaiss\w+|avec votre (?:nas|nip|numero de carte))\b")
_INFECTED = _any(r"\bvotre (?:ordinateur|appareil|telephone|portable|pc|windows|iphone)\b.{0,30}\b(?:infecte|pirate|bloque(?! par)|compromis|verrouille)\b.{0,100}"
                 r"\b(?:appelez|contactez|composez)\b.{0,40}\d{3}\W{1,2}\d{3}", r"\b(?:anydesk|teamviewer)\b.{0,60}\bdonn\w+[- ](?:moi|nous)\b")
_CARDS = _any(r"\bcartes?[- ](?:cadeaux? )?(?:google ?play|itunes|steam|apple|amazon|cadeaux?)\b")
_CARD_CODES = _any(r"\b(?:gratt\w+|photos? des? (?:codes?|cartes?|dos)|envo\w+[- ](?:moi )?les (?:codes?|numeros))\b",
                   r"\b(?:t'|vous |t )explique\w* (?:plus tard|apres)\b")
_BUY = _any(r"(?<!on )\bachet(?:e|er|ez)\b", r"\b(?:besoin|peux-tu|pouvez-vous|pourrais-tu|pourriez-vous|procure\w*|prends|prenez|gratt\w+)\b", r"\benvo\w+[- ](?:moi|nous)\b")
_PROFIT = _any(r"\b(?:gains?|profits?|rendements?|benefices?)\b.{0,30}(?<!pas )\bgaranti\w*", r"(?<!pas )\bgaranti\w*\b.{0,20}\b(?:gains?|profits?|rendements?)\b",
               r"\bpour retirer\b.{0,40}\b(?:regle[rz]|paye[rz]|depose[rz])\b", r"\d ?\$ par (?:mois|semaine|jour)\b")
_TRADING = _any(r"\b(?:crypto\w*|bitcoin|btc|trad(?:ing|es?|er)|signaux|notre (?:ia|plateforme|robot)|usdt|forex)\b")
_TO_YOU = _any(r"\b(?:vous|votre|vos|notre|nos|groupe|rejoi\w+|contacte\w*|ecri\w+|inscri\w+|clique\w*|depose\w*|investi\w*|retirer)\b")
_LIKES = _any(r"\b(?:aimer|liker|noter|evaluer|visionner|regarder) des (?:videos?|produits?|hotels?|applis?|articles?)\b.{0,120}\b(?:telegram|whats ?app)\b")
_SHAME = _any(r"\b(?:enregistre\w*|filme\w*|videos?|photos?|webcam|camera)\b.{0,120}\bsinon\b.{0,40}\b(?:amis|contacts|famille|proches|abonnes)\b"
              r".{0,30}\b(?:recoi\w+|recevr\w+|verr\w+|tout)\b")
_PRIZE_FEE = _any(r"\b(?:payez|reglez|juste|seulement|contre)\b.{0,60}\b(?:frais(?! (?:d'inscription|de scolarite|au ))|port|pour (?:le |la |les )?recevoir)\b")
# "Écrivez votre nom et votre banque à lot.gagnant@gmail.com."
_PRIZE_FOR_BANK = _any(r"\b(?:envo\w+|donn\w+|ecri\w+|transmet\w+|confirm\w+|texte\w*)\b.{0,40}\b(?:banque|iban|rib|(?:compte|carte|coordonnees|informations?) bancaires?)\b")
_BIG_PRIZE_BY_MAIL = _any(r"(?:\b\d{1,3}[ .,]\d{3}|\b\d{4,}|\bmillions?)\b.{0,160}\b(?:envo\w+|ecri\w+|repond\w+|contact\w+|reclam\w+)\b.{0,60}@(?:gmail|hotmail|outlook|yahoo)\.\w{2,3}\b")
_DEBTS = _any(r"\b(?:redui\w+|reduction|effac\w+|elimin\w+|diminu\w+|annul\w+|couper)\b.{0,50}\bdettes?\b", r"\bdettes?\b.{0,50}\b(?:reduites?|reduction|effacees?|eliminees?|diminuees?|annulees?|coupees?)\b")
_YOU_QUALIFY = _any(r"\bvous\b[^.!?]{0,30}\b(?:admissibles?|eligibles?|qualifi\w+|selectionnee?|approuvee?)\b", r"\bdossiers? (?:montrent|indiquent)\b")
_YOUR_DEBT = _any(r"\b(?:vos|votre)\b[^.!?]{0,30}\bdettes?\b", r"\bdettes? (?:de cartes?|fiscales?|d'impots?|de credit)\b")
_HOW_MUCH = _any(r"\d{2} ?%", r"\bmoitie\b", _SUM)
_COUNSEL = _any(r"\b(?:syndic|conseill\w+|rendez-vous|rencontre|comme convenu|vous avez demande\w*|votre demande)\b")
_YOUR_AD = _any(r"\b(?:toujours|encore) (?:disponible|a vendre|en vente)\b", r"\bdisponible ?\?", r"\bvotre annonce\b")
_SENDS_HIM = _any(r"\b(?:mon|un|le|notre) (?:demenageur|transporteur|agent|livreur|coursier|chauffeur)\b")
_PAYS_EXTRA = _any(r"\bje\b[^.!?]{0,50}\b(?:supplement|en plus|extra)\b", r"\b(?:cheque (?:certifie|de banque)|traite bancaire)\b")
# "Mauvais num\u00e9ro! Vous avez l'air gentil, mon WhatsApp est le ..."
_WRONG = _any(r"\bmauvais(?:e)? (?:num\w*|personne|contact)\b", r"\btrompee? de (?:num\w*|personne)\b")
_MY_CHAT = _any(r"\b(?:telegram|whats ?app|wechat|snapchat|instagram)\b\W{0,3}(?:(?:est|c'est|le|sur|au|mon|id|num\w*)\W{1,3}){0,3}(?:@\w{4,}|\+?\(?\d[\d ()-]{8,})")
_SAYS_HELLO = _any(r"\b(?:je suis|je m'appelle|moi c'est|mon nom est)\b", r"\bvous (?:avez l'air|semblez|etes) (?:\w+ )?(?:gentille?|sympa\w*|aimable)\b", r"\b(?:amis?|connaissance|destin|discuter|bavarder)\b")
# "Vous avez gagn\u00e9 un iPhone chez Costco! T\u00e9l\u00e9phonez au 1-833-..." The school's own draw has a local number.
_YOU_WON = _any(r"\bvous (?:avez|etes) (?:ete )?(?:gagn\w+|tiree?s? au sort|selectionnee?|choisie?)\b[^.!?]{0,60}\b(?:iphone|smartphone|ipad|samsung|voyage|croisiere|voiture|carte-cadeau|carte cadeau|\d{3,})\b")
_FREE_LINE = _any(r"(?<![\d.-])(?:\+?1[ .-]?)?\(?8(?:00|33|44|55|66|77|88)\)?[ .-]{0,2}\d{3}[ .-]?\d{4}(?!\d)")
_FREE = _any(r"\bgratuite?s?\b.{0,60}\b(?:juste|seulement|sauf|uniquement|que) (?:payer |regler )?les frais (?:d'envoi|de port|de livraison|d'expedition)\b")

_NOTES = {
    "parcel": ("Parcel that needs something from you",
               "It says a parcel is stuck until you pay a fee or fix your address, and its link isn't a site we know. Look up the "
               "parcel on the courier's own site, with the number from the shop you ordered from.", 20),
    "ticket": ("Unpaid toll or ticket",
               "It says you owe a fine or need a sticker, and its link isn't a site we know to be official. Check on the city's or "
               "government's own site instead.", 20),
    "state": ("Benefit or tax money on hold",
              "It says a government card, refund or benefit needs you to click and fill something in. Sign in to the "
              "government's own site to check, and don't use the link in this message.", 20),
    "cut": ("Threat to cut you off",
            "It says an account, bill or phone line needs fixing now, through a link that isn't a site we know. Don't use the "
            "link. Open the company's own app or call the number on your card or bill.", 20),
    "cut call": ("Threat to cut you off",
                 "It says an account, card or service is blocked or about to be, and gives you a number to call. Don't use that number. "
                 "Open the company's own app or call the number on your card or bill.", 20),
    "undo call": ("Common scam story with a number to call",
                  "It talks about a payment you may not know about and gives a number to call. Scammers answer numbers like that. "
                  "Call the number on your card or the official website instead.", 20),
    "state call": ("Benefit or tax money on hold",
                   "It says money from the government is waiting and gives you a number to call. Sign in to the government's own site to "
                   "check, or look up the office's number yourself.", 20),
    "undo": ("\"Wasn't you?\" with an unknown link",
             "It reports a change or payment you may not know about, and its link isn't a site we know to be official. Open the "
             "company's own app to check.", 20),
    "refund": ("Refund with an unknown link",
               "It offers you money back if you click, and its link isn't a site we know to be official. Real refunds go back to "
               "your card or account by themselves.", 20),
    "prize": ("Prize you didn't enter for",
              "It says you won or were picked for something you didn't enter. The next step is a fee or your card details. Don't pay to get a prize.", 20),
    "family": ("Family member with a new number",
               "It may be your child, but scammers send these same words to strangers and ask for money next. Call the old number "
               "before you answer or send anything.", 20),
    "jail": ("Someone in trouble who needs money",
             "It says somebody close to you is under arrest and needs money now. Scammers use this on grandparents. Don't answer. "
             "Call that person on the number you already have.", 25),
    "code": ("Asks for a code sent to you",
             "It asks you to pass on a code. That code can let them into your account. Never share one.", 25),
    "job": ("Job offer from a stranger",
            "It offers you easy work you didn't ask for and wants you to answer. Look the company up yourself before you send any "
            "details, and never pay to get a job.", 20),
    "secret": ("Asks for your PIN or a secret number",
               "It asks you to send a card number, PIN, password, code or social insurance number. No bank, phone company or office asks "
               "for that by text. Don't answer.", 25),
    "card": ("Someone posing as your bank",
             "It wants you to hand over your card or move your money to keep it safe. No bank does that. Call the number on the back "
             "of your card.", 25),
    "warrant": ("Threat of arrest or seizure",
                "It says you will be arrested or lose your things unless you call or pay now. Police and courts don't do that by "
                "text. Look up the office's number yourself and ask.", 25),
    "support": ("Fake computer help",
                "It says your device has a problem and wants you to call or let someone in. Don't call and don't install anything. "
                "Ask somebody you know to look at it.", 25),
    "cards": ("Asks you to buy gift cards",
              "Somebody you may know asks for gift cards, and can't talk or wants it kept quiet. Call that person on the number you "
              "already have before you buy anything.", 20),
    "mistake": ("Money sent to you by mistake",
                "It says money reached you by mistake and asks for it back. That money can be fake or stolen, and what you send back is "
                "your own. Look in your bank's own app, and let the bank return it.", 20),
    "vote": ("Asks for your vote with a code or link",
             "Votes like this are a way to take over accounts. Never pass on a code or link you were sent, even to a friend: their "
             "account may have been taken over.", 20),
    "debt": ("Debt help you didn't ask for",
             "It says you qualify to have a debt cut. Companies that text this to strangers often take high fees first, and some only want "
             "your details. For honest help, look up a non-profit credit counsellor yourself.", 20),
    "buyer": ("Buyer who pays extra and sends somebody",
              "A buyer who hasn't seen it, pays more than you ask and sends a mover or an agent is a known trick. The cheque or transfer is "
              "fake, and you pay the mover with your own money. Hand over nothing before the money is really yours.", 20),
    "stranger": ("Stranger who keeps chatting",
                 "It starts as a wrong number and then wants to get to know you. Scammers begin this way and talk about money weeks "
                 "later. You don't have to answer.", 20),
    "handout": ("Large sum of money from a stranger",
                "It promises you a large sum of money. Nobody gives that away by text, and the next step is a fee. If it names a real "
                "office, look up its number yourself and ask.", 25),
    "invest": ("Promise of easy profit",
               "It promises profit from trading or crypto, or wants money before you can take yours out. Real investments never "
               "guarantee a gain. Don't send money.", 20),
    "shame": ("Threat to share a video of you",
              "It wants money or it will send a video to people you know. Don't pay, and don't answer. Keep the messages and tell "
              "the police.", 25),
}


def _plain(text: str) -> str:
    """The text in small letters, without accents and with one kind of apostrophe."""
    text = unicodedata.normalize("NFKD", re.sub("[\u2018\u2019\u02bc`\u00b4]", "'", text))
    return re.sub(r"\s+", " ", "".join(c for c in text if not unicodedata.combining(c))).lower()


def _french_part(plain: str, linked: bool) -> str:
    """The text without its English sentences and its advice about scams, or nothing if
    the rest isn't French. `linked` says it has a link, and then advice excuses nothing."""
    kept, french, english = [], set(), set()
    # A sentence ends at a full stop, or right after a link.
    for part in re.split(r"(?<=[.!?:]) |\n", re.sub(r"(https?://\S+) ", r"\1\n", plain)):
        here, there = set(_FRENCH.findall(part)), set(_ENGLISH.findall(part))
        if len(there) <= len(here):
            kept.append(part)
            french |= here
            english |= there
    if not linked:
        # Advice excuses its own sentence, and nothing that stands before it.
        kept = [part[:tip.start()] if (tip := _NEVER.search(part)) else part for before, part in zip([""] + kept, kept)
                if not _ABOUT_FAKES.search(part) and not (before.endswith(":") and _ABOUT_FAKES.search(before))]
    return " ".join(kept) if len(french) >= 3 and len(french) > 2 * len(english) else ""


def _anyones(host: str) -> bool:
    return anyone_can_post(host) or _on(host, _ANYONES) or host in ("google.com", "www.google.com")


def _known(host: str, plain: str) -> bool:
    if vouched_for(host) or _on(host, _SITES):
        return True
    town = _TOWN_SITE.fullmatch(host)
    if town:
        name = re.escape(town[1]).replace(r"\-", "[- ]")
        return bool(re.match(rf"\W{{0,3}}(?:la )?ville d(?:e |')(?:la |l')?{name}\b", plain))
    name = re.sub(r"\.(?:fr|quebec|be|lu)$", ".com", host)
    label = _registered_domain(name).split(".")[0]
    return names_itself(plain, name) and not _BAIT.search(host) and label not in _LISTED and len(_ANY_NAME.sub("", label)) >= 3


def _new_number(plain: str, text: str) -> bool:
    here = bool(_WRITE_HERE.search(plain))
    if not (at_a_start(_NEW_NUMBER, plain) or at_a_start(_BROKEN, plain) and (here or _BIG_SUM.search(plain))):
        return False
    return bool(_SEND_MONEY.search(plain)) or not (
        _REAL_CHILD.search(plain) or _SIGNED.search(text) or _WEEKDAY.search(plain) and not here)


def _asks_for_a_code(plain: str) -> bool:
    asked = _HARMLESS_CODE.sub(" ", plain)
    return _near(_CODE, _CODE_WHY, asked, 120) or bool(_READ_CODE.search(asked))


def _not_me(plain: str) -> bool:
    """A payment or a change that may not be yours, and a link to undo it."""
    for doubt in islice(_NOT_ME.finditer(plain), 20):
        before = re.split(r"[.!?]", plain[max(0, doubt.start() - 80):doubt.start()])[-1]
        after = plain[doubt.end():doubt.end() + 80]
        if (_UNDO_IT.search(before) or _UNDO_IT.search(after)) and not _IGNORE.search(after) and \
                _MOVED.search(plain, max(0, doubt.start() - 160), doubt.end() + 60):
            return True
    return False


def _a_number_to_call(plain: str) -> str:
    called = _A_NUMBER.search(plain)
    # Nobody may ask for these, not even on the bank's own number.
    ready = _PASS_READY.search(plain)
    if (called or _THEIR_NUMBER.search(plain)) and (
            ready and (called or "passe" in ready[0]) or called and _TELL_THEM.search(plain) and not _OWN_CODE.search(plain) and not _NEVER.search(plain) or _CARD_READY.search(plain) and _FOR_MONEY.search(plain) and _HURRY.search(plain)):
        return "secret"
    if called:
        if _GUARD_BRAND.search(plain) and not _CALL_ME.search(plain) and re.search(_SUM, plain) and _A_PAYMENT.search(plain) and _MONEY_BACK.search(plain):
            return "undo call"
        if _AN_AGENT.search(plain) and _PRESSED.search(plain):
            return "warrant"
        if _VIRUS.search(plain) and _THEIR_DESK.search(plain) and not _CLEANED.search(plain):
            return "support"
        if _CUT_IN_MINUTES.search(plain) and _NOT_PAID.search(plain):
            return "cut call"
    if not _CALL_IT.search(plain):
        return ""
    doubt = _NOT_ME.search(plain)
    if doubt and _CALL_IT.search(plain, max(0, doubt.start() - 100), doubt.end() + 120) and not _IGNORE.search(plain, doubt.end(), doubt.end() + 60) and \
            _A_PAYMENT.search(plain, max(0, doubt.start() - 160), doubt.end() + 60):
        return "undo call"
    if (_near(_STATE, _REFUND, plain, 120) or _near(_STATE, _MONEY_WAITS, plain, 120)) and _REFUND_WAITS.search(plain) and not _HELPER.search(plain):
        return "state call"
    if _WHY_CUT.search(plain):
        return ""
    if _near(_ACCOUNT, _CUT_OFF, plain, 80) and _near(_CUT_OFF, _CALL_IT, plain, 160) and _TO_FIX_IT.search(plain) or \
            _near(_YOUR_LINE, _STOPS, plain, 60) and _near(_STOPS, _CALL_IT, plain, 120):
        return "cut call"
    return ""


def _story(plain: str, text: str, sent: bool) -> str:
    if _new_number(plain, text) or _PHONE_BROKE.search(plain) and _I_NEED_MONEY.search(plain) and _CALL_IT.search(plain) and not _REAL_CHILD.search(plain):
        return "family"
    if _near(_JAIL, _BAIL, plain) or at_a_start(_LAWYER, plain) or _A_NUMBER.search(plain) and at_a_start(_LAWYER_SECRET, plain):
        return "jail"
    if _asks_for_a_code(plain):
        return "code"
    for name, check in (("secret", _SECRET), ("secret", _CARD_NUMBER), ("secret", _CARD_PHOTO), ("card", _TO_A_SAFE_ACCOUNT), ("support", _INFECTED), ("shame", _SHAME), ("job", _LIKES)):
        if check.search(plain):
            return name
    if _COURIER.search(plain) and _AT_YOUR_DOOR.search(plain):
        return "card"
    if _near(_WARRANT, _CALL_NOW, plain, 160):
        return "warrant"
    if _near(_CARDS, _CARD_CODES, plain, 120) and _BUY.search(plain):
        return "cards"
    if _near(_PROFIT, _TRADING, plain, 120) and _TO_YOU.search(plain):
        return "invest"
    if _near(_WON, _PRIZE_FEE, plain, 120) or _near(_WON, _PRIZE_FOR_BANK, plain, 160) or _near(_WON, _BIG_PRIZE_BY_MAIL, plain, 60) or \
            _near(_YOU_WON, _CALL_IT, plain, 80) and _FREE_LINE.search(plain):
        return "prize"
    if _DEBTS.search(plain) and _YOUR_DEBT.search(plain) and _YOU_QUALIFY.search(plain) and _HOW_MUCH.search(plain) and _A_NUMBER.search(plain) and not _COUNSEL.search(plain):
        return "debt"
    if _YOUR_AD.search(plain) and _SENDS_HIM.search(plain) and _PAYS_EXTRA.search(plain):
        return "buyer"
    if _WRONG.search(plain) and _MY_CHAT.search(plain) and _SAYS_HELLO.search(plain):
        return "stranger"
    if _JOB.search(plain) and _REMOTE.search(_AT_THEIR_HOME.sub(" ", plain)) and _ANSWER.search(plain) and not _REAL_JOB.search(plain) and \
            sum(bool(sign.search(plain)) for sign in _JOB_SIGNS) >= 2 and any(sign.search(plain) for sign in _JOB_SIGNS[1::2]):
        return "job"
    if trick := french_trick(plain) or _a_number_to_call(plain):
        return trick
    if not sent:
        return ""
    if _not_me(plain):
        return "undo"
    if _near(_TICKET, _TICKET_ASK, plain, 120):
        return "ticket"
    if _near(_PARCEL, _FEE, plain, 120) or _near(_PARCEL, _PARCEL_STUCK, plain, 120) and _near(_PARCEL, _FIX_DELIVERY, plain, 120):
        return "parcel"
    if _near(_STATE, _STATE_ASK, plain, 120) and not _HELPER.search(plain):
        return "state"
    if _near(_REFUND, _REFUND_ASK, plain, 120):
        return "refund"
    if _near(_WON, _PRIZE, plain, 120) or _FREE.search(plain):
        return "prize"
    if _YOUR_DETAILS.search(plain) or _near(_ACCOUNT, _CUT_OFF, plain, 80) and _near(_CUT_OFF, _DO_IT, plain, 160):
        return "cut"
    return ""


def french_findings(text: str, sent: bool, hosts: list[str], official: bool = False, own: tuple[str, ...] = ()) -> list[Finding]:
    """At most one warning for a text in French. `sent` says it sends you to a
    link we can't vouch for, `hosts` are the sites it links to, `official` says
    those are all official (see stories.as_told), `own` are called what the sender
    of an email calls itself."""
    plain = _french_part(_plain(text[:2000]), bool(hosts))
    if not plain:
        return []
    if hosts:
        sent = any(_anyones(host) for host in hosts) or not official and not all(host in own or _known(host, plain) for host in hosts[:50])
    else:
        sent = sent or bool(_LOST_LINK.search(plain))
    name = _story(plain, unicodedata.normalize("NFC", text[:2000]), sent)
    if not name:
        return []
    title, detail, weight = _NOTES[name]
    return [Finding(WARN, title, detail, weight=weight, category="content")]

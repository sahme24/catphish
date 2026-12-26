"""Fake recruiters and fake job offers in French, for `job_offers`, which has the warnings.

The patterns are written without accents: the text is read that way too. As in English,
an offer, a job test, a fee or a parcel is no warning by itself, only what comes with it."""

from __future__ import annotations

import re
import unicodedata

from .stories import _any

_GAP = r"[^.!?]"
_REST_OF_SENTENCE = re.compile(r"(?:[^.!?\n]|[.!?](?=\w)){0,240}")
_FRENCH = re.compile(r"\b(?:vous|votre|vos|nous|notre|bonjour|une|pour|avec|est|sont|sur|dans|avant|les|des)\b", re.I)

_JOB = _any(r"\b(?:postes?|emplois?|embauch\w+|candidat\w*|recrut\w+|entrevues?|entretiens?|stages?|teletravail|representante?s? (?:\w+ )?loca(?:l|le|ux)|travail(?:lez|ler|lant)? (?:a (?:domicile|distance)|de (?:la maison|chez))|"
            r"developpeu\w+|a domicile|clients? myster\w+|agents? de paiements?|fournisseur)\b")
_OFFERS = _any(
    r"\b(?:candidature|profil|cv|dossier) (?:a ete|est|a bien ete) (?:retenu|selectionne|accepte|approuve|choisi)e?s?\b",
    r"\bvous (?:etes|avez ete) (?:\w+ )?(?:retenu|embauche|selectionne|engage|choisi)e?s?\b", r"\b(?:felicitations|bravo) pour votre (?:nouveau poste|nouvel emploi|embauche)\b",
    r"\b(?:voulons|souhaitons|aimerions|desirons) vous (?:embaucher|engager|recruter|offrir (?:le|un|ce) (?:poste|emploi))\b", r"\bnous vous offrons (?:le|un|ce) (?:poste|emploi)\b",
    r"\bvous avez (?:obtenu|decroche) (?:le|un) (?:poste|emploi)\b", r"\bvotre (?:poste|emploi)\b.{0,30}\best confirme\b")
_TALKED = _any(r"\b(?:suite a|apres|lors de|merci pour|depuis) (?:votre|notre|l') ?(?:\w+ )?(?:entrevue|entretien|rencontre|appel|conversation|discussion)\b",
               r"\b(?:ravis?|plaisir|contente?s?|adore) (?:de |a )?(?:vous |te |t')(?:avoir )?rencontre", r"\bcomme convenu\b")
_REMOTE = _any(r"\b(?:teletravail|a distance|a domicile|en ligne|de la maison|(?:de )?chez vous)\b")
_NO_INTERVIEW = _any(r"\bsans (?:aucune? )?(?:entrevue|entretien)\b", r"\baucune? (?:entrevue|entretien) (?:n'est )?(?:requise?|necessaire)\b")
_TODAY = _any(r"\b(?:aujourd'hui|ce soir|maintenant|immediat\w*|sans tarder|d'ici 24 ?h\w*|avant (?:minuit|\d{1,2} ?h(?: ?\d\d)?))\b")
_SIGN_IT = _any(rf"\b(?:telecharg\w+|ouvr\w+|sign(?:er|ez))\b{_GAP}{{0,50}}\b(?:contrat|offre|lettre)\b")
_COME_BY = _any(r"\b(?:passe[rz]?|venir|venez|en personne|sur place)\b")

_CODE = r"(?:projet|depot|code|script|application)"
_GET_CODE = _any(rf"\b(?:clon(?:er|ez)|telecharg(?:er|ez)|dezipp(?:er|ez)|recuper(?:er|ez))\b{_GAP}{{0,40}}\b{_CODE}\b", r"\bclon(?:er|ez) (?:https?://|le\b)", r"\bgit clone\b")
_RUN_IT = _any(r"\b(?:npm|yarn|pnpm|pip3?|python3?|node|docker) (?:install|run|start|dev|compose|\S{1,40}\.py)\b",
               rf"\b(?:lanc|execut)(?:er|ez)(?: (?:le|la|l'|les|ce|notre)| ?-le)?\b{_GAP}{{0,30}}\b(?:{_CODE}|\w{{1,40}}\.(?:sh|bat|cmd|ps1|py|exe))\b", r"\b(?:l'|le |les )(?:executer|lancer)\b")
_HAND_IN = _any(rf"\b(?:envoy|remett|soumett)\w*\b{_GAP}{{0,60}}\b(?:d'ici|avant|quand|lorsque|dans les)\b")
_SHIELD = r"(?:anti-?virus|defender|pare-?feu)"
_SHIELD_OFF = _any(rf"\bdesactiv(?:er|ez)\b{_GAP}{{0,30}}\b{_SHIELD}\b", rf"\b{_SHIELD}\b.{{0,80}}\b(?:le|la|les) desactiver\b", rf"\b{_SHIELD}\b.{{0,80}}\bdesactivez[- ]l[ea]s?\b")
_DONT = _any(r"\b(?:ne|jamais|sans|pas|evitez de|eviter de|interdit de)\b[^.!?;:,]{0,30}$")
_SO_NOT = re.compile(r"[^.!?,]{0,4}\b(?:pas|jamais)\b", re.I)

_FEE = _any(rf"\b(?:regler|payer|verser|paye[rz]|regle[rz]|verse[rz]|envoye[rz])\b{_GAP}{{0,60}}\b(?:frais|depot|caution|trousse|formation|materiel)\b")
_BACK = _any(rf"\brembours\w*\b{_GAP}{{0,60}}\b(?:paie|paye|salaire|semaine|mois)\b")
_RAIL = _any(r"\b(?:interac|virement|cartes?-? ?cadeaux?|crypto\w*|bitcoins?|usdt|western union|moneygram|paypal)\b")
_POLICE = _any(r"\b(?:poste de police|police de|service de police|gardez (?:votre|le|vos) recus?)\b")
_CHEQUE = _any(r"\bcheques?\b.{0,250}\bdepose[rz]?\b", r"\bdepose[rz]\b.{0,40}\bcheque\b")
_SPEND_IT = _any(rf"\b(?:transfere[rz]|envoye[rz]|vire[rz]|remette[rz]|payer|payez)\b{_GAP}{{0,80}}\b(?:fournisseur|vendeur)\b", r"\b(?:cartes?-? ?cadeaux?|bitcoins?|moneygram|western union)\b")
_PARCELS = _any(r"\b(?:recev\w+|arriv\w+|receptionn\w+|livres?)\b[^.!?]{0,60}\b(?:votre (?:adresse|domicile|maison)|chez vous|a domicile)\b")
_COLIS = _any(r"\bcolis\b")
_SEND_ON = _any(r"\b(?:reexpedi\w+|renvo(?:yez|yer|ie)|expedi(?:ez|er))\b")
_FUNDS = _any(rf"\b(?:paiements?|fonds|argent|sommes?|virements?)\b{_GAP}{{0,60}}\b(?:sur|dans|a) votre (?:\w+ )?compte\b")
_KEEP = _any(rf"\b(?:gard\w+|conserv\w+|commission)\b{_GAP}{{0,30}}\d ?%", r"\d ?% (?:de )?(?:commission|du montant)\b", r"\bgard\w+ \d{1,2} ?%")
_REST = _any(rf"\b(?:env(?:o|er)\w+|transfer\w+|vir(?:ez|er)|remett\w+)\b{_GAP}{{0,30}}\b(?:reste|solde|difference|montant)\b")
_ID_PHOTO = _any(r"\b(?:photo|copie|numerisation)\b[^.!?]{0,30}\b(?:permis|passeport|piece d'identite|carte d'identite)\b")
_NUMBER = _any(r"\b(?:nas|assurance sociale|(?:coordonnees|informations|infos) bancaires)\b")
_BANK_LOGIN = _any(rf"\b(?:envoy|entr|fourni|saisi|donn|indiqu|rempli|inscri)\w*\b{_GAP}{{0,80}}\b(?:identifiants? (?:bancaires?|de (?:votre )?banque)|mot de passe (?:bancaire|de (?:votre )?banque))\b")
_CHAT = _any(r"\b(?:telegram|signal)\b", r"\bwhats ?app\b")
_CHAT_INTERVIEW = _any(rf"\b(?:entrevue|entretien)\b{_GAP}{{0,60}}\b(?:telegram|signal|messagerie|texto|clavardage)\b")
_START = _any(r"\b(?:commencer|debuter|demarrer|formation|integration)\b")
_EASY = _any(r"\b(?:saisie de donnees|(?:aucune|sans|pas d') ?experience|testeu\w+|assistante? virtuel\w*)\b")
_BIG_PAY = _any(r"\b(?:[4-9]\d|1\d\d)(?:,\d\d)? ?\$ ?(?:/ ?|de l'|par )h(?:eure)?\b", r"\b\d{3} ?\$ ?(?:/ ?|par )(?:jour|visite)\b", r"\$ ?\d{3} ?(?:/ ?|par )jour\b")
_ANSWER = _any(r"\brepondez(?: par)? [\"']?(?:oui|ok)\b", r"\b(?:ecrivez|textez)[- ](?:nous|moi)\b")
_HIRING = _any(r"\b(?:candidat\w*|recrut\w+|embauch\w+|engager|entrevues?|entretiens?|developpeu\w+|test technique)\b", r"\bvotre (?:profil|cv|github)\b")
_ABOUT_THEM = _any(r"\bils (?:\w+ )?(?:demand\w+|envo\w+|offr\w+|veulent|pretend\w+|disent)\b", r"\b(?:fraudeurs?|arnaqu\w+|escrocs?|frauduleu\w+|mefiez-vous|(?:nous )?ne (?:vous )?(?:demand|exig)\w+ jamais|ne (?:vous )?demandera\w* jamais)\b")


def left_out(told: re.Pattern, text: str) -> str:
    """The text without what it only tells about: from these words to the end of their sentence."""
    kept, at = [], 0
    for hit in told.finditer(text):
        if hit.start() >= at:
            kept.append(text[at:hit.start()])
            at = _REST_OF_SENTENCE.match(text, hit.end()).end()
    return " ".join([*kept, text[at:]])


def _shield_off(text: str) -> bool:
    return any(not _DONT.search(text[max(0, hit.start() - 60):hit.start()]) and not _SO_NOT.match(text, hit.start() + 8) for hit in _SHIELD_OFF.finditer(text))


def french_story(text: str, unknown: bool) -> tuple[str, bool] | None:
    """Which story of `job_offers` this piece tells, and whether that is sure. `unknown`: it links to a site nobody can vouch for."""
    if len(_FRENCH.findall(text[:1500])) < 3:
        return None
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if not unicodedata.combining(c))
    if not _JOB.search(text):
        return None
    text = left_out(_ABOUT_THEM, text)
    offers, talked, remote, no_interview, today = (bool(sign.search(text)) for sign in (_OFFERS, _TALKED, _REMOTE, _NO_INTERVIEW, _TODAY))
    no_interview = no_interview and not _COME_BY.search(text)
    if _shield_off(text):
        return "shield", True
    if _HIRING.search(text) and _GET_CODE.search(text) and _RUN_IT.search(text) and not (talked and _HAND_IN.search(text)):
        return "code", False
    if _BANK_LOGIN.search(text) or offers and not talked and (no_interview or remote) and _ID_PHOTO.search(text) and _NUMBER.search(text):
        return "papers", False
    if _CHEQUE.search(text) and _SPEND_IT.search(text):
        return "cheque", False
    if _FEE.search(text) and _BACK.search(text) and _RAIL.search(text) and not _POLICE.search(text):
        return "pay", False
    if _FUNDS.search(text) and _KEEP.search(text) and _REST.search(text) or _COLIS.search(text) and _PARCELS.search(text) and _SEND_ON.search(text):
        return "mule", False
    if _CHAT.search(text) and (_CHAT_INTERVIEW.search(text) or offers and remote and _START.search(text)):
        return "chat", False
    if offers and unknown and not talked and today and _SIGN_IT.search(text):
        return "sign", no_interview
    if no_interview and offers and not talked:
        return "stranger", False
    if remote and _EASY.search(text) and _BIG_PAY.search(text) and (offers or _ANSWER.search(text)):
        return "easy", False
    return None

"""Scam stories in Spanish, Portuguese, German, Turkish and French.

The same few stories come in every language: your account is blocked until
you confirm your details, a parcel waits until you pay a fee, and a tax office,
a lawyer or a debt collector wants money now or offers a refund. Banks,
couriers and offices write honest messages about the same things, so a story
only counts when the topic, the trouble and what it asks you to do stand close
together, and the caller has to add that it sends you to a link nobody can
vouch for. A warm message about a parcel from grandma asks for nothing, and an
honest notice links to the company's own site.

All patterns are written in small letters and without accents: the text is
read that way too, with the Turkish dotless i read as i and the German sharp s
as ss. French texts have their own, fuller check in text_french; this one
reads French emails, and French texts that one lets through.
"""

from __future__ import annotations

import re
import unicodedata
from itertools import islice

from .models import WARN, Finding


def _any(*parts: str) -> re.Pattern:
    return re.compile("|".join(parts))


def plain(text: str) -> str:
    """The text in small letters, without accents and with one kind of apostrophe."""
    text = text.replace("\u0131", "i").replace("\u0130", "I").replace("\u00df", "ss").replace("\u1e9e", "ss")
    text = unicodedata.normalize("NFKD", re.sub("[\u2018\u2019\u02bc`\u00b4]", "'", text))
    return " ".join("".join(c for c in text if not unicodedata.combining(c)).lower().split())


# Words that show which language a message is written in. Each list leaves out
# the words it shares with the others ("de" is Spanish, Portuguese, French and
# Turkish), so a count of two or more is a fair sign.
_MARKERS = {
    "es": frozenset("el los las del usted su sus hemos ha sido una esta este aqui pague haga tiene cuenta paquete envio "
                    "para por con datos hoy horas su tu tus ya le".split()),
    "pt": frozenset("voce sua seu suas seus nao foi em do da dos das uma esta aqui tem conta encomenda agora "
                    "com para pelo pela os ao sera".split()),
    "de": frozenset("sie ihr ihre ihren ihrem ihres und der die das nicht wurde werden bitte mit von fur ist ein eine "
                    "auf konnte jetzt sofort wir uns zu im".split()),
    "tr": frozenset("ve bir bu icin ile olarak lutfen sayin hemen size sizin nolu adiniza tarafindan siz "
                    "hesabiniz kargonuz gonderiniz bilgilerinizi borcunuz".split()),
    "fr": frozenset("vous votre vos le la les des du est une pour avec dans sur pas nous etre cliquez colis sera "
                    "au aux ce cette avant aujourd ici frais dernier avis".split()),
    "en": frozenset("the your you please is are to and of with will this we our has have been from here".split()),
}
# Letters only Turkish writes, among these languages. Not the s with a tail: old Romanian uses it too.
_TURKISH_LETTERS = re.compile("[\u0131\u0130\u011f\u011e]")
_WORD = re.compile(r"[a-z]+")
_ORDER = ("tr", "de", "pt", "es", "fr")


def language(text: str, folded: str) -> str:
    """"es", "pt", "de", "tr" or "fr" for a message mostly in that language, else ""."""
    words = {word.group() for word in islice(_WORD.finditer(folded), 400)}
    counts = {code: len(words & markers) for code, markers in _MARKERS.items()}
    if _TURKISH_LETTERS.search(text[:3000]):
        counts["tr"] += 2
    best = max(_ORDER, key=lambda code: counts[code])
    if counts[best] < 2 or counts[best] <= counts["en"]:
        return ""
    return best


# The stories, one set of words for each language.
# about: what it is about. trouble: what is wrong. ask: what it wants you to do.
_STORIES: dict[str, dict[str, tuple[re.Pattern, re.Pattern, re.Pattern]]] = {
    "es": {
        "cut": (
            _any(r"\b(?:cuenta|tarjeta|acceso|banca (?:online|movil|digital)|clave|contrasena|usuario)\b"),
            _any(r"\b(?:suspendid[ao]s?|bloquead[ao]s?|bloqueo|restringid[ao]s?|desactivad[ao]s?|inusual(?:es)?|sospechos[ao]s?|"
                 r"no autorizad[ao]s?|fraudulent[ao]s?|caducad[ao]s?|sera (?:cancelad|eliminad|cerrad)[ao])\b"),
            _any(r"\b(?:verifi\w+|confirm[ae]\w*|valid[ae]\w*|reactiv\w+|desbloque\w+|actualic\w+|actualiz[ae]\w*|acced[ae]\w*|"
                 r"introduzca\w*|inicie sesion|haga clic|pulse)\b")),
        "parcel": (
            _any(r"\b(?:paquete|envio|pedido|encomienda|entrega)\b"),
            _any(r"\b(?:retenid[ao]|aduanas?|no (?:pudo|pudimos|ha podido|hemos podido) (?:ser )?entrega\w*|entrega fallida|"
                 r"direccion (?:incompleta|incorrecta)|en espera|tasa|gastos de (?:envio|aduana))\b"),
            _any(r"\b(?:pague|pagar|abone|abonar|actualic\w+|actualiz[ae]\w*|confirm[ae]\w*|reprogram\w+|haga clic|pulse)\b")),
        "debt": (
            _any(r"\b(?:hacienda|agencia tributaria|aeat|dgt|multas?|deudas?|embargos?|sancion(?:es)?|procedimiento judicial|"
                 r"abogados?|recobro|cobro)\b"),
            _any(r"\b(?:embargo|embargar|acciones legales|medidas legales|procedimiento|recargo|impagad[ao]s?|vencid[ao]s?|"
                 r"ultimo aviso|aviso final|pendientes? de pago)\b"),
            _any(r"\b(?:pague|pagar|pagando|abone|regularic\w+|regularizar|haga clic|pulse|acced[ae]\w*)\b")),
        "refund": (
            _any(r"\b(?:reembolsos?|devolucion(?:es)?)\b"),
            _any(r"\b(?:pendientes?|disponibles?|a su favor|tiene derecho|esperando)\b"),
            _any(r"\b(?:solicit[ae]\w*|reclam[ae]\w*|confirm[ae]\w*|haga clic|pulse|introduzca\w*)\b")),
    },
    "pt": {
        "cut": (
            _any(r"\b(?:conta|cartao|acesso|senha|cadastro|chave pix)\b"),
            _any(r"\b(?:bloquead[ao]s?|bloqueio|suspens[ao]s?|suspend\w+|restrit[ao]s?|desativad[ao]s?|suspeit[ao]s?|"
                 r"nao autorizad[ao]s?|incomum|irregular(?:es)?|expirad[ao]s?|sera (?:cancelad|encerrad|bloquead)[ao])\b"),
            _any(r"\b(?:confirm[ae]\w*|verifi\w+|valid[ae]\w*|atualiz[ae]\w*|desbloque\w+|regulariz\w+|reativ\w+|acess[ae]\w*|"
                 r"aceda|clique|toque|insira|informe)\b")),
        "parcel": (
            _any(r"\b(?:encomendas?|pacotes?|entregas?|remessas?|objeto)\b"),
            _any(r"\b(?:retid[ao]s?|alfandega\w*|taxad[ao]s?|nao (?:foi possivel|conseguimos) entregar|tentativa de entrega|"
                 r"endereco (?:incompleto|incorreto)|aguard\w+|taxa\w*)\b"),
            _any(r"\b(?:pague|pagar|liberar|libertar|atualiz[ae]\w*|confirm[ae]\w*|reagend\w+|clique|toque)\b")),
        "debt": (
            _any(r"\b(?:receita federal|financas|autoridade tributaria|cpf|nif|dividas?|debitos?|serasa|protesto|multas?|"
                 r"processo judicial|advogad[ao]s?|cobranca)\b"),
            _any(r"\b(?:irregular(?:es)?|bloqueio|penhora|protesto|acao judicial|pendentes?|aviso final|ultimo aviso|vencid[ao]s?|"
                 r"em atraso)\b"),
            _any(r"\b(?:pague|pagar|regulariz\w+|quit[ae]\w*|clique|acess[ae]\w*|aceda)\b")),
        "refund": (
            _any(r"\b(?:reembolsos?|restituicao|devolucao)\b"),
            _any(r"\b(?:disponive(?:l|is)|pendentes?|a receber|tem direito|aguardando)\b"),
            _any(r"\b(?:reclam[ae]\w*|solicit[ae]\w*|resgat[ae]\w*|confirm[ae]\w*|clique|toque|insira)\b")),
    },
    "de": {
        "cut": (
            _any(r"\b(?:konto|kontos|karte|zugang|online-?banking|pushtan\w*|tan-?verfahren|kundenkonto|passwort)\b"),
            _any(r"\b(?:gesperrt|sperrung|eingeschrankt|einschrankung|deaktiviert|ungewohnlich\w*|verdachtig\w*|unbefugt\w*|"
                 r"unberechtigt\w*|lauft ab|ablauft|abgelaufen|wird geschlossen|gekundigt)\b"),
            _any(r"\b(?:bestatig\w+|verifizier\w+|aktualisier\w+|entsperr\w+|reaktivier\w+|freischalt\w+|anmelden|einloggen|"
                 r"klicken|sichern sie|legitimier\w+)\b")),
        "parcel": (
            _any(r"\b(?:paket\w*|sendung\w*|lieferung|zustellung|packchen)\b"),
            _any(r"\b(?:nicht zugestellt|konnte nicht|zoll\w*|zuruckgehalten|festgehalten|unvollstandig\w*|fehlgeschlagen|"
                 r"wartet auf|gebuhr\w*)\b"),
            _any(r"\b(?:zahl(?:en|ung)|bezahl\w+|begleich\w+|bestatig\w+|aktualisier\w+|klicken|neu planen)\b")),
        "debt": (
            _any(r"\b(?:finanzamt|mahnung|inkasso\w*|forderung(?:en)?|rechtsanwalt\w*|anwaltskanzlei|kanzlei|gericht\w*|"
                 r"vollstreckung\w*|pfandung\w*|bussgeld\w*|schulden|zahlungsruckstand)\b"),
            _any(r"\b(?:letzte mahnung|rechtliche schritte|gerichtlich\w*|pfandung|vollstreckung|inkasso|offen(?:e|en|er)?|"
                 r"uberfallig\w*|ausstehend\w*|nicht beglichen)\b"),
            _any(r"\b(?:zahlen|bezahlen|begleich\w+|uberweis\w+|klicken)\b")),
        "refund": (
            _any(r"\b(?:steuerruckerstattung|ruckerstattung|erstattung|steuererstattung|gutschrift)\b"),
            _any(r"\b(?:anspruch|verfugbar|bereit|ausstehend\w*|wartet)\b"),
            _any(r"\b(?:beantrag\w+|fordern sie|bestatig\w+|klicken|geben sie)\b")),
    },
    "tr": {
        "cut": (
            _any(r"\b(?:hesab\w*|hesap\w*|kart\w*|sifre\w*|internet subesi|mobil bankacilik|uyelig\w*)"),
            _any(r"\b(?:askiya|bloke|kapatil\w*|kapanacak\w*|durdurul\w*|kisitlan\w*|supheli|yetkisiz|olagan ?disi|"
                 r"sifirlan\w*|sona er\w*|iptal edil\w*)"),
            _any(r"\b(?:dogrula\w*|onayla\w*|guncelle\w*|tikla\w*|giris yap\w*|aktif et\w*|aktiflestir\w*|girin|giriniz)")),
        "parcel": (
            _any(r"\b(?:kargo\w*|gonderi\w*|paket\w*|teslimat\w*)"),
            _any(r"\b(?:teslim edilemedi\w*|teslim edilemiyor|bekletil\w*|beklemede|gumruk\w*|eksik adres|adres\w* (?:hatali|eksik)|"
                 r"alikonul\w*|odenmedi\w*)"),
            _any(r"\b(?:ode(?:yin|yiniz|me)\w*|ucret\w*|guncelle\w*|tikla\w*|dogrula\w*|onayla\w*)")),
        "debt": (
            _any(r"\b(?:icra\w*|haciz\w*|hukuk burosu|avukat\w*|vergi\w*|borc\w*|e-?devlet|sgk|trafik ceza\w*|tahsilat\w*|"
                 r"mahkeme\w*)"),
            _any(r"\b(?:icra takibi|haciz|yasal (?:islem|takip)\w*|dava\w*|baslatil\w*|uzlasma\w*|gecikme\w*|odenmemis\w*|"
                 r"gonderilecek\w*)"),
            _any(r"\b(?:ode(?:yin|yiniz|me)\w*|tikla\w*|girin|giriniz|basvur\w*)")),
        "refund": (
            _any(r"\b(?:iade\w*)"),
            _any(r"\b(?:hazir\w*|tanimlan\w*|hak kazan\w*|bekliyor|beklemektedir)"),
            _any(r"\b(?:tikla\w*|girin|giriniz|basvur\w*|kart bilgi\w*|onayla\w*)")),
    },
    "fr": {
        "cut": (
            _any(r"\b(?:compte|carte|acces|espace client|mot de passe|identifiants?)\b"),
            _any(r"\b(?:suspendue?s?|bloquee?s?|restreinte?s?|desactivee?s?|inhabituel\w*|suspecte?s?|non autorisee?s?|"
                 r"verrouillee?s?|sera (?:ferme|supprime|annule)e?)\b"),
            _any(r"\b(?:verifi\w+|confirm\w+|valid\w+|reactiv\w+|debloqu\w+|mettre a jour|mettez a jour|connectez|cliquez|"
                 r"identifiez)\b")),
        "parcel": (
            _any(r"\b(?:colis|livraison|envoi|paquet)\b"),
            _any(r"\b(?:en attente|retenue?|bloquee?|douanes?|pas pu etre livre|echec|incomplete?)\b"),
            _any(r"\b(?:pay\w+|regl\w+|frais|mettre a jour|mettez a jour|cliquez|reprogramm\w+)\b")),
        "debt": (
            _any(r"(?<![\w-])arc(?![\w-])|\b(?:agence du revenu|revenu quebec|impots?|mise en demeure|huissiers?|recouvrement|"
                 r"dettes?|creances?|amendes?)\b"),
            _any(r"\b(?:mise en demeure|impayee?s?|poursuites?|saisie|dernier avis|en retard|sans paiement)\b"),
            _any(r"\b(?:pay\w+|regl\w+|cliquez)\b")),
        "refund": (
            _any(r"\b(?:remboursements?)\b"),
            _any(r"\b(?:disponible|en attente|admissible|vous attend)\b"),
            _any(r"\b(?:reclam\w+|cliquez|deposez|confirm\w+)\b")),
    },
}

# "We will never ask for your password" and "don't share your card details with anyone": advice, in a sentence of its own.
_NEVER = {
    "es": _any(r"\b(?:nunca|jamas)\b"), "pt": _any(r"\b(?:nunca|jamais)\b"), "de": _any(r"\b(?:niemals|nie)\b"),
    "tr": _any(r"\b(?:asla|hicbir zaman|itibar etme\w*|istemez|sormaz|talep etmez)\b",
               r"\b(?:paylas|ver|soyle|ilet|gir|gonder|tikla|cevap ver|yanitla)(?:mayin|meyin|mayiniz|meyiniz|mamalisiniz|memelisiniz)\b"),
    "fr": _any(r"\bjamais\b"),
}
_SENTENCE_END = re.compile(r"(?<=[.!?]) |\n")


def without_advice(folded: str, code: str) -> str:
    """The folded text without its sentences of advice, as in "never share your card details"."""
    never = _NEVER[code]
    return " ".join(part for part in _SENTENCE_END.split(folded) if not never.search(part))


# "Nothing to pay", "already paid", "no fees": a parcel notice that asks for no money.
_PAID = {
    "es": _any(r"\bya (?:\w+ ){0,2}(?:pagad|abonad)[ao]s?\b", r"\b(?:esta|estan) (?:pagad|abonad)[ao]s?\b",
               r"\bno (?:se )?(?:requiere|necesita|hace falta|hay que|tiene que|tienes que|debe|debes|es necesario|es preciso) "
               r"(?:\w+ ){0,2}(?:pago|pagar|abonar)\b",
               r"\b(?:sin|ningun) (?:\w+ )?(?:pago|costo|coste|cargo|gastos|tasas?)\b", r"\bnada (?:que|por) pagar\b",
               r"\bgratis\b", r"\bgratuit[ao]s?\b"),
    "pt": _any(r"\bja (?:\w+ ){0,2}(?:pag[ao]s?|quitad[ao]s?)\b", r"\b(?:esta|estao|foi|foram) pag[ao]s?\b",
               r"\bnao (?:e |sera )?(?:necessario|preciso|precisa|tem que|tera que) (?:\w+ ){0,2}(?:pagamento|pagar)\b",
               r"\b(?:sem|nenhum|nenhuma) (?:\w+ )?(?:pagamento|taxas?|custos?|tarifas?|cobrancas?)\b", r"\bnada a pagar\b",
               r"\bgratis\b", r"\bgratuit[ao]s?\b"),
    "de": _any(r"\bkeine (?:\w+ )?(?:zahlung|gebuhr\w*|kosten)\b", r"\b(?:bereits|schon) (?:\w+ )?(?:bezahlt|beglichen|entrichtet|gezahlt)\b",
               r"\b(?:ist|sind|wurde|wurden) (?:bezahlt|beglichen|entrichtet)\b", r"\bnichts (?:zu )?(?:zahlen|bezahlen)\b",
               r"\b(?:kostenlos|kostenfrei|gebuhrenfrei)\b"),
    "tr": _any(r"\bodendi\b", r"\bodenmis(?:tir)?\b", r"\bodemeniz? alin\w*", r"\btahsil edil(?:di|mistir)\b",
               r"\bodeme (?:\w+ )?(?:gerekmez|gerekmiyor|gerekmemektedir)\b", r"\bodeme yapmaniza gerek\w*",
               r"\bucret(?:i)? (?:yok|yoktur|alinmaz|alinmayacak\w*)\b", r"\bucretsiz\w*"),
    "fr": _any(r"\baucuns? (?:\w+ )?(?:paiement|frais)\b", r"\b(?:sans|pas de) (?:\w+ )?frais\b", r"\brien a (?:payer|regler)\b",
               r"\bdeja (?:\w+ )?(?:payee?s?|reglee?s?|acquittee?s?)\b",
               r"\b(?:est|sont|ont ete|a ete) (?:payee?s?|reglee?s?|acquittee?s?)\b", r"\bgratuit\w*"),
}
# "Pay 1.99 here", "enter your card details": with one of these, "nothing to pay" elsewhere in it counts for nothing.
_DEMAND = {
    "es": _any(r"(?<!no )\b(?:pague|abone)\b(?! nada)", r"\b(?:realice|efectue|haga) (?:el|su) pago\b",
               r"\bdatos de (?:su |tu )?tarjeta\b", r"\bnumero de (?:su |tu )?tarjeta\b"),
    "pt": _any(r"(?<!nao )\bpague\b(?! nada)", r"\b(?:efetue|realize|faca) o pagamento\b",
               r"\bdados do (?:seu )?cartao\b", r"\bnumero do (?:seu )?cartao\b"),
    "de": _any(r"\b(?:zahlen|bezahlen|begleichen|uberweisen) sie\b(?! nichts)", r"\bbitte (?:zahlen|bezahlen|begleichen|uberweisen)\b(?! sie nichts)",
               r"\bkartendaten\b", r"\bkreditkart\w*"),
    "tr": _any(r"\b(?:odeyin|odeyiniz|odemek icin|odeme yapin|odeme yapiniz|odemenizi yapin\w*)\b", r"\bkart bilgi\w*"),
    "fr": _any(r"\b(?:payez|reglez)\b(?! (?:rien|pas))", r"\bveuillez (?:payer|regler)\b",
               r"\b(?:effectuez (?:le |votre )?|procedez au )paiement\b", r"\b(?:carte bancaire|coordonnees bancaires)\b"),
}

NOTES = {
    "cut": ("Threat to cut you off",
            "It says an account or card is blocked or about to be, and asks you to confirm your details through a link that "
            "isn't a site we know. Don't use the link. Open the company's own app or call the number on your card.", 20),
    "parcel": ("Parcel that needs something from you",
               "It says a parcel is stuck until you pay a fee or fix your address, and its link isn't a site we know. Look up the "
               "parcel on the courier's own site, with the number from the shop you ordered from.", 20),
    "debt": ("Threat of arrest or seizure",
             "It threatens you with a debt, a fine or legal action unless you pay now, through a link that isn't a site we know. "
             "Real offices and lawyers send a letter. Look up their number yourself and ask there.", 20),
    "refund": ("Benefit or tax money on hold",
               "It says money is waiting for you if you click and fill something in, and its link isn't a site we know. Real "
               "refunds go back to your account by themselves. Sign in to the office's own site to check.", 20),
}

_READ = 3000
_REACH = 120


def _near(first: re.Pattern, second: re.Pattern, text: str) -> bool:
    return any(second.search(text, max(0, hit.start() - _REACH), hit.end() + _REACH)
               for hit in islice(first.finditer(text), 50))


def story(text: str) -> tuple[str, str] | None:
    """(story, language) for a message that tells one of the stories, else None.
    It says nothing about links: the caller adds that."""
    text = text[:_READ]
    folded = plain(text)
    code = language(text, folded)
    if not code:
        return None
    folded = without_advice(folded, code)
    paid = bool(_PAID[code].search(folded)) and not _DEMAND[code].search(folded)
    for name, (about, trouble, ask) in _STORIES[code].items():
        if name == "parcel" and paid:
            continue
        if _near(about, trouble, folded) and _near(about, ask, folded):
            return name, code
    return None


def abroad_findings(text: str, sent: bool) -> list[Finding]:
    """At most one warning for a text in one of these languages. `sent` says it
    sends you to a link we can't vouch for: without that, nothing is said."""
    if not sent:
        return []
    told = story(text)
    if not told:
        return []
    title, detail, weight = NOTES[told[0]]
    return [Finding(WARN, title, detail, weight=weight, category="content")]


# Who it says it is, next to where it came from.
_BAIT = frozenset("""
seguridad seguranca guvenlik sicherheit securite security secure avisos aviso alerta alertas alerte alert clientes cliente
client clients kunden kunde kundenservice musteri service servicio servicios servico servicos destek support soporte suporte
info bilgi online web conta cuenta konto hesap compte aduana alfandega zoll gumruk douane envios envio entrega entregas paket
pakete kargo colis livraison zustellung teslimat reembolso reembolsos remboursement erstattung iade regularizar regularizacao
tahsilat notificacion notificaciones notificacao bildirim mahnung mahnstelle forderung verificacion verificacao verifizierung
dogrulama verify verification update login acceso acesso zugang giris portal pagos pago pagamento pagamentos zahlung odeme
tracking rastreio seguimiento takip sendung
""".split())
# Tax offices write from their government's own addresses.
_OFFICES = (
    (re.compile(r"\b(?:agencia tributaria|hacienda|aeat)\b"), ("agenciatributaria.es", "agenciatributaria.gob.es", "aeat.es", "gob.es")),
    (re.compile(r"\b(?:receita federal|receita)\b"), ("gov.br",)),
    (re.compile(r"\b(?:autoridade tributaria|portal das financas|financas)\b"), ("gov.pt", "portaldasfinancas.gov.pt")),
    (re.compile(r"\b(?:gelir idaresi|vergi dairesi|e-?devlet)\b"), ("gov.tr",)),
)
_NAME_PART = re.compile(r"[a-z]+")


def posing_sender(shown: str, domain: str) -> bool:
    """True when the address doesn't look like the sender's own."""
    name, domain = plain(shown), domain.lower().rstrip(".")
    for office, sites in _OFFICES:
        if office.search(name):
            return not any(domain == site or domain.endswith("." + site) for site in sites)
    labels = domain.split(".")
    parts = {part.rstrip("0123456789") for label in labels[:-1] for part in label.split("-")} - {""}
    if len(parts) < 2:
        return False
    words = {word for word in _NAME_PART.findall(name) if len(word) >= 3} - _BAIT
    return bool(words & parts) and bool(parts & _BAIT)

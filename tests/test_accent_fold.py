"""English scams that hide their words behind accent marks, and real accented
languages that must not be mistaken for them. Every message is invented."""
import time

import pytest

from threadline.disguise import reveal
from threadline.scanner import SUSPICIOUS_AT, scan
from threadline.sms import scan_sms

TITLE = "Words disguised with look-alike letters"


def email(subject, body, sender="Support <help@mail.example>"):
    return (f"From: {sender}\nTo: you@home.example\nSubject: {subject}\n"
            f"Content-Type: text/plain; charset=utf-8\n\n{body}\n").encode()


# English scams written with marks on the words a filter looks for.
SCAM_TEXTS = [
    "Your pàrcel delìvery fàiled. Update your ádress here: https://parcel-redo.example/u",
    "Ýour accóunt is lócked. Vérify now to avoid closure: https://acct-check.example/v",
    "We could not process your páyment. Your subscription will be suspénded today: "
    "https://billing-fix.example",
    "Your pa\u0301ssword expires today. Confirm it here: https://mail-keep.example/p",
    "A tòll balance is unpàid on your plate. Pay the fee within 24 hours: https://toll-due.example",
]
SCAM_EMAILS = {
    "sextortion, light marks": email(
        "I know your pássword",
        "I know your pássword and I have recorded you through your camera. Send 0.05 bítcoin "
        "to my wállet within 48 hours or the video goes to all your contacts."),
    "sextortion, marks on every letter": email(
        "Ṭḥḕ ṽḯḍḗṏ",
        "Ḯ ḥặṽḕ ḁḉḉḕṡṡ ṭṏ ẏṏṳṙ ḍḕṽḯḉḕ ặṅḍ Ḯ ṙḕḉṏṙḍḕḍ ẏṏṳ. [qx7] Ṣḕṅḍ $1500 ḯṅ ḅḯṭḉṏḯṅ ṭṏ "
        "ṭḥḕ ẇặḻḻḕṭ ḅḕḻṏẇ. [zt2] Ẏṏṳ ḥặṽḕ ṭẇṏ ḍặẏṡ, ṭḥḕṅ ṭḥḕ ṽḯḍḕṏ ḯṡ ṡḕṅṭ ṭṏ ặḻḻ ẏṏṳṙ "
        "ḟṙḯḕṅḍṡ. ṭḥḯṡ ḯṡ ẏṏṳṙ ḟḯṅặḻ ẇặṙṅḯṅḡ."),
    "bank, stroke letters": email(
        "Security alert",
        "Yøur bank acçøunt has been suspended. Please cønfirm yøur identity and passwørd "
        "at https://bank-safe.example to keep using your card."),
    "refund, combining marks": email(
        "Refund",
        "You are owed a re\u0301fund of $312. Enter your ca\u0300rd details to receive the "
        "pa\u0301yment: https://refund-now.example"),
}

# Everyday messages with the accents their languages need.
ORDINARY_TEXTS = [
    # French
    "Bonjour Marie, votre crédit a bien été versé. Merci et à bientôt !",
    "Les détails de la réunion de mercredi sont dans le document partagé. "
    "Le débit de la connexion était faible hier soir.",
    "La commande est complète, elle a été expédiée ce matin. Bonne journée à vous.",
    "Ton abonnement a expiré la semaine dernière, on le renouvelle ensemble ce week-end ?",
    # Spanish
    "Hola Lucía, ¿quedamos el miércoles para el café? Mañana te envío la información del viaje.",
    "El código de la puerta es el de siempre. Gracias por tu ayuda con la mudanza, José.",
    # Portuguese
    "Oi João, a reunião foi remarcada para sexta. Não esqueça de trazer o relatório. Obrigado!",
    "Você recebeu o cartão de aniversário? A mãe mandou lembranças e um beijo.",
    # German
    "Hallo Jürgen, die Sitzung ist am Donnerstag. Bitte bring die Unterlagen für die Prüfung mit.",
    "Grüße aus München! Das Wetter ist schön und wir haben viel Spaß beim Wandern.",
]
ORDINARY_EMAILS = {
    "French bank statement": email(
        "Votre relevé de compte",
        "Bonjour, votre relevé de décembre est disponible. Crédit : 1 200,00 €. Débit : 845,30 €. "
        "Les détails sont dans votre espace client. Merci de votre confiance.",
        "Banque <releve@banque.example>"),
    "German school newsletter": email(
        "Elternbrief Dezember",
        "Liebe Eltern, die Weihnachtsfeier findet am Freitag in der Aula statt. Bitte geben "
        "Sie die Anmeldung bis Mittwoch zurück. Mit freundlichen Grüßen, Frau Müller",
        "Schule <info@schule.example>"),
    "Portuguese order update": email(
        "Seu pedido",
        "Olá Ana, seu pedido número 4471 já saiu para entrega e deve chegar amanhã. "
        "Obrigado por comprar conosco. Atenção: não é preciso fazer nada.",
        "Loja <pedidos@loja.example>"),
    "Spanish club notice": email(
        "Reunión del club",
        "Hola a todos, la próxima reunión será el jueves a las ocho. Traed vuestras ideas "
        "para la excursión de enero. Un saludo, Martín",
        "Club <club@montana.example>"),
    "English with names and loan words": email(
        "Friday",
        "Lunch at the café with José and Zoë on Friday? Bring your résumé, and the Crédit "
        "Agricole details for the transfer we talked about. Thanks!",
        "Sam <sam@home.example>"),
}

# Languages with marks on most letters that CatPhish has no pack for.
OTHER_LANGUAGES = [
    "Chúc mừng sinh nhật! Hẹn gặp lại bạn vào cuối tuần nhé.",
    "Dziękuję za wczorajsze spotkanie, było bardzo miło. Pozdrawiam serdecznie.",
    "Děkuji za pozvání, uvidíme se v sobotu před kinem.",
]


def titles(case):
    return [f.title for f in case.findings]


@pytest.mark.parametrize("text", SCAM_TEXTS)
def test_accented_scam_texts_are_flagged(text):
    case = scan_sms(text, "", offline=True)
    assert TITLE in titles(case) and case.score >= SUSPICIOUS_AT, (case.score, titles(case))


@pytest.mark.parametrize("name", SCAM_EMAILS)
def test_accented_scam_emails_are_flagged(name):
    case = scan(SCAM_EMAILS[name], offline=True)
    assert TITLE in titles(case) and case.score >= SUSPICIOUS_AT, (case.score, titles(case))


@pytest.mark.parametrize("text", ORDINARY_TEXTS + OTHER_LANGUAGES)
def test_ordinary_accented_texts_stay_clean(text):
    assert reveal(text) == (text, [])
    case = scan_sms(text, "", offline=True)
    assert TITLE not in titles(case) and case.score < SUSPICIOUS_AT, (case.score, titles(case))


@pytest.mark.parametrize("name", ORDINARY_EMAILS)
def test_ordinary_accented_emails_stay_clean(name):
    case = scan(ORDINARY_EMAILS[name], offline=True)
    assert TITLE not in titles(case) and case.score < SUSPICIOUS_AT, (case.score, titles(case))


@pytest.mark.parametrize("text, clean", [
    ("Send bítcoin to my wállet", "Send bitcoin to my wallet"),
    ("your pa\u0301ssword", "your password"),
    ("Yøur passwørd", "Your password"),
])
def test_marked_words_are_folded(text, clean):
    words, found = reveal(text)
    assert words == clean and found


def test_the_folded_text_is_read_for_scam_wording():
    words, _ = reveal("Pléase vérify your accóunt within 24 hóurs or it will be clósed.")
    assert "verify your account" in words and "within 24 hours" in words


@pytest.mark.parametrize("piece", ["é", "ḟặ ", "a\u0301", "Crédit ", "ı"])
def test_long_accented_text_stays_fast(piece):
    start = time.perf_counter()
    reveal("the and your " + piece * 100_000)
    assert time.perf_counter() - start < 2

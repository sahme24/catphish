"""Brands claimed in the sender's name (threadline/auth.py, threadline/urlscan.py).

Every message is invented. Senders that aren't the brand use reserved domains
(example.com and friends), so nothing here names a real person or a real
mailbox. Each scam scored under "Suspicious" before these brands were added.
"""
import re

import pytest

from threadline.scanner import SUSPICIOUS_AT, scan
from threadline.sms import scan_sms
from threadline.urlscan import analyze_url, is_legit_brand_domain, match_brand

CLAIM = "Sender name doesn't match the address"


def make_email(display, address, subject, body, auth=""):
    headers = f"Authentication-Results: mx.example.net; {auth}\r\n" if auth else ""
    return (
        headers
        + f"From: {display} <{address}>\r\n"
        "To: you@example.net\r\n"
        f"Subject: {subject}\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        f"{body}\r\n"
    )


SCAMS = {
    "ledger": ("Ledger Support", "alerts@example.com", "Your device needs attention",
               "Hello, please review the recent change to your wallet settings."),
    "trezor": ("Trezor Suite", "team@example.org", "Firmware notice",
               "A new release is ready for your hardware wallet."),
    "exodus": ("Exodus Wallet", "help@example.net", "Wallet notice",
               "We noticed a change on your wallet this week."),
    "kraken": ("Kraken Support", "desk@example.com", "Account review",
               "Please look at the recent activity on your profile."),
    "fidelity": ("Fidelity Investments", "notice@example.org", "Statement ready",
                 "Your quarterly statement is ready to view."),
    "turbotax": ("Intuit TurboTax", "returns@example.net", "Your return",
                 "There is an update about your return this year."),
    "mercadopago": ("Mercado Pago", "avisos@example.com", "Aviso importante",
                    "Hola, hay una novedad en tu cuenta."),
    "nubank": ("Nubank", "contato@example.org", "Aviso",
               "Ola, temos uma novidade para voce."),
    "bradesco": ("Bradesco", "atendimento@example.net", "Comunicado",
                 "Prezado cliente, veja o comunicado anexo."),
    "spotify": ("Spotify", "billing@example.com", "Your plan",
                "Hi, there is an update about your plan."),
    "icloud": ("iCloud Storage", "storage@example.org", "Storage notice",
               "Your photos and files are almost out of room."),
    "social security": ("Social Security Administration", "office@example.net", "Statement",
                        "Your annual statement is now available."),
    "gls": ("GLS Parcel Service", "parcel@example.com", "Your parcel",
            "Your parcel is waiting at the depot."),
    "geek squad": ("Geek Squad Billing", "orders@example.org", "Your plan renewal",
                   "Thank you for staying with us another year."),
    "gouv.fr": ("impots.gouv.fr", "service@example.net", "Avis",
                "Bonjour, un avis est disponible dans votre espace."),
    "gov.br": ("Receita Federal gov.br", "aviso@example.com", "Comunicado",
               "Prezado contribuinte, consulte o comunicado."),
    "steam": ("Steam Support", "noreply@example.org", "Account notice",
              "A change was made to your profile."),
    "zoom": ("Zoom Meetings", "meet@example.net", "Missed meeting",
             "You have a recording waiting."),
    "norton": ("Norton 360", "renew@example.com", "Plan renewal",
               "Your plan renews this month."),
    "ebay": ("eBay Customer Service", "orders@example.org", "Your order",
             "Thank you for your order."),
}


@pytest.mark.parametrize("name", sorted(SCAMS))
def test_a_brand_in_the_name_from_another_address_is_suspicious(name):
    display, address, subject, body = SCAMS[name]
    case = scan(make_email(display, address, subject, body), offline=True)
    assert any(f.title == CLAIM for f in case.findings), case.findings
    assert case.score >= SUSPICIOUS_AT


ORDINARY = {
    # People and companies whose names contain a brand's word.
    "a person called Ledger": ("Heath Ledger", "heath@example.com", "Dinner",
                               "Are we still on for Friday?"),
    "The Ledger newspaper": ("The Ledger", "news@example.com", "Morning headlines",
                             "Here is today's news from around the county."),
    "Fidelity Bank": ("Fidelity Bank", "hello@example.org", "Branch hours",
                      "Our branch hours change next week."),
    "Intuitive Surgical": ("Intuitive Surgical", "news@example.net", "Quarterly update",
                           "Our quarterly update for partners."),
    "a person called Adebayo": ("Adebayo Okafor", "ade@example.com", "Photos",
                                "Here are the photos from the weekend."),
    "a person called McAfee": ("Jane McAfee", "jane@example.org", "Book club",
                               "The next book is on the shelf."),
    "a law firm called Norton": ("Norton Rose Fulbright", "events@example.net", "Seminar",
                                 "Join our seminar next month."),
    "a STEAM newsletter": ("STEAM Education Newsletter", "editor@example.com", "This week",
                           "Ideas for science and art lessons."),
    "a brewery called Kraken": ("Kraken Brewing Co", "taproom@example.org", "New beer",
                                "A new stout is on tap."),
    "a camera club called Zoom": ("Zoom Photography Club", "club@example.net", "Meetup",
                                  "This month we shoot the harbour."),
    "a name that is an iCloud address": ("jane.doe@icloud.com", "jane.doe@icloud.com",
                                         "Hi", "Long time no see!"),
    "Campus Psychology": ("Campus Psychology", "office@example.com", "Office hours",
                          "Office hours are posted for the term."),
    # The real brands.
    "Spotify from its own domain": ("Spotify", "no-reply@spotify.com", "New music for you",
                                    "Your weekly mix is ready."),
    "Zoom from its own domain": ("Zoom", "no-reply@zoom.us", "Meeting recording",
                                 "Your cloud recording is ready."),
    "a French office": ("impots.gouv.fr", "ne-pas-repondre@dgfip.finances.gouv.fr",
                        "Avis", "Un avis est disponible dans votre espace."),
}


@pytest.mark.parametrize("name", sorted(ORDINARY))
def test_ordinary_names_and_real_brands_are_not_flagged(name):
    display, address, subject, body = ORDINARY[name]
    case = scan(make_email(display, address, subject, body), offline=True)
    assert not any(f.title == CLAIM for f in case.findings), case.findings
    assert case.score < SUSPICIOUS_AT


def test_a_newsletter_sent_through_a_mailing_service_is_proven_by_dkim():
    # The From domain is the mailing service's, but the passing DKIM
    # signature names spotify.com, so the name is true.
    raw = make_email("Spotify", "hello@news.mailer.example", "Your year in music",
                     "Here is your year in music.",
                     auth="spf=pass smtp.mailfrom=news.mailer.example; "
                          "dkim=pass header.d=spotify.com; dmarc=pass header.from=spotify.com")
    case = scan(raw, offline=True)
    assert not any(f.title == CLAIM for f in case.findings), case.findings
    assert case.score < SUSPICIOUS_AT


def test_the_same_newsletter_without_the_signature_is_flagged():
    raw = make_email("Spotify", "hello@news.mailer.example", "Your year in music",
                     "Here is your year in music.")
    case = scan(raw, offline=True)
    assert any(f.title == CLAIM for f in case.findings)


def test_a_common_word_name_alone_needs_a_money_word():
    # "Ledger" alone could be a newspaper. A money word in the subject makes
    # it odd, but only a small warning.
    raw = make_email("Ledger", "alerts@example.com", "Account locked", "Please check.")
    found = [f for f in scan(raw, offline=True).findings if f.title == CLAIM]
    assert found and found[0].weight == 10


def test_lookalike_links_and_senders_for_new_brands():
    assert match_brand("binance-verify.example")[0] == "binance"
    assert match_brand("trezor-io.example")[0] == "trezor"
    assert match_brand("mercadopago-seguro.example")[0] == "mercadopago"
    assert any("impersonates" in f for f in analyze_url("https://metamask-restore.example/x").flags)
    case = scan(make_email("Binance", "no-reply@binance-security.example", "Notice",
                           "Please read this notice."), offline=True)
    assert any(f.title == "Domain impersonation" for f in case.findings)


@pytest.mark.parametrize("domain", ["trevor.com", "finance.com", "shopify.com", "kraken.io",
                                    "exodus-travels.com", "intuitive.com", "ellipse.com"])
def test_real_words_near_a_brand_are_not_lookalikes(domain):
    assert match_brand(domain) is None


def test_mail_from_a_provider_named_almost_like_a_brand_gets_no_warning():
    case = scan(make_email("Anna Nowak", "anna.nowak@interia.pl", "Friday", "See you at noon."), offline=True)
    assert case.verdict == "LIKELY CLEAN"
    assert not any(f.title == "Domain impersonation" for f in case.findings)


@pytest.mark.parametrize("domain", ["lnterac.com", "interacc.com", "binnance.com", "bihance.com"])
def test_misspelled_brands_are_still_lookalikes(domain):
    assert match_brand(domain)


def test_real_brand_sites_are_not_lookalikes():
    for domain in ("trezor.io", "nubank.com.br", "mercadopago.com.br", "binance.us", "instagr.am"):
        assert match_brand(domain) is None


def test_government_suffixes_prove_a_sender_but_are_not_one_site():
    # A page on some town's gov.br site can still be borrowed by a scammer.
    assert not is_legit_brand_domain("prefeitura.example.gov.br")
    assert not is_legit_brand_domain("gouv.fr")


# Security review of the first version (PR #122): names that are not the brand.
NOT_THE_BRAND = {
    "a person's address on a gov.br site": (
        "maria.souza@saude.gov.br", "maria@example.com", "Reuniao",
        "Segue a pauta da reuniao."),
    "a person sent through a gouv.fr list": (
        "Jean Dupont via ac-paris.gouv.fr", "jean@example.org", "Conseil de classe",
        "Le conseil de classe est jeudi."),
    "GLS Bank": ("GLS Bank", "service@example.net", "Kontoauszug",
                 "Ihr Kontoauszug ist bereit."),
    "BNP Paribas Fortis Easy Banking": (
        "BNP Paribas Fortis Easy Banking", "info@example.com", "Nouvelle version",
        "Une nouvelle version de l'app est disponible."),
    "a bank called Menu Bank": ("Menu Bank", "hello@example.org", "Branch hours",
                                "Our branch hours change next week."),
    "a QuickBooks consultant": ("Acme QuickBooks Consulting", "office@example.net",
                                "Year-end checklist", "Here is our year-end checklist."),
    "a Spotify partner": ("Ticketmaster x Spotify", "presale@example.com", "Presale",
                          "Fans of the band can join the presale."),
}


@pytest.mark.parametrize("name", sorted(NOT_THE_BRAND))
def test_names_that_only_contain_a_brand_are_not_flagged(name):
    display, address, subject, body = NOT_THE_BRAND[name]
    case = scan(make_email(display, address, subject, body), offline=True)
    assert not any(f.title == CLAIM for f in case.findings), case.findings


@pytest.mark.parametrize("display", ["QuickBooks Payments", "Easybank", "Nubank Alerts",
                                     "Spotify Premium", "Sp0tify"])
def test_the_brand_names_themselves_still_count(display):
    case = scan(make_email(display, "billing@example.com", "Your plan",
                           "There is an update about your plan."), offline=True)
    assert any(f.title == CLAIM for f in case.findings), case.findings


def test_a_long_name_ending_in_a_government_suffix_is_quick():
    import time

    from threadline.auth import _NAMES
    text = "a " * 20000 + "gov br"
    start = time.perf_counter()
    for pattern, _ in (_NAMES["govbr"], _NAMES["gouvfr"]):
        re.subn(rf"\b(?:{pattern})\b", " ", text)
    assert time.perf_counter() - start < 1


@pytest.mark.parametrize("domain", ["tresor.de", "balance.com", "tdbank.ca", "interia.pl", "interfax.ru",
                                    "inter.it", "behance.net", "case.edu", "metabase.com", "onelook.com",
                                    "yousign.com", "linkin.bio", "banesco.com"])
def test_real_names_one_letter_from_a_brand_are_not_lookalikes(domain):
    assert match_brand(domain) is None
    assert not any("impersonates" in f for f in analyze_url(f"https://{domain}/x").flags)


# Real companies and projects, all on the public list of the most visited sites.
@pytest.mark.parametrize("domain", [
    "elliman.com", "maybank.com", "netwrix.com", "turbocad.com", "interface.com", "aubank.in", "brake.co.uk", "instarem.com",
    "goincase.com", "integra.net", "metapack.com", "coingate.com", "easybook.com", "sedex.com", "opple.com", "asnbank.nl",
    "paypay.ne.jp", "imazon.org.br", "amaron.com", "treezor.com", "appie.nl", "ontrac.com", "interact.eu", "gointeract.io",
    "interacty.me", "eurotax.at", "amazona.de", "amazone.de", "amazone.net", "doc2sign.com", "office360s.com", "itlook.com.br",
    "msoutlook.info", "interpc.pl", "interax.io", "interact.sh", "intraco.co.id", "metamark.co.uk", "cinebase.com", "goole.co.uk",
    "interq.or.jp", "ficbook.net", "setflix.co.kr", "tbank.ru", "nbank.de", "chbase.com", "neutrik.com", "nutricia.com", "oceanbase.com", "paypay.com", "paypak.com.pk", "netclix.com", "chaser.com", "pypl.com", "isybank.com", "coinboss.com"])
def test_a_company_with_a_name_a_little_like_a_famous_one_is_no_fake(domain):
    assert match_brand(domain) is None
    text = scan_sms(f"Reminder: your invoice is due on Friday. You can pay here: https://{domain}/pay", offline=True)
    mail = scan(make_email("Accounts", f"billing@{domain}", "Your invoice for December",
                           f"Hello,\n\nYour invoice for December is ready: https://{domain}/invoices/4417\n\nThank you"), offline=True)
    assert text.score < SUSPICIOUS_AT and mail.score < SUSPICIOUS_AT


@pytest.mark.parametrize("domain, brand", [
    ("facbook.com", "facebook"), ("faceboook.com", "facebook"), ("facebokk.com", "facebook"), ("instgram.com", "instagram"),
    ("lnstaqramm.com", "instagram"), ("netfilx.com", "netflix"), ("netflixtv.com", "netflix"), ("paypol.com", "paypal"),
    ("amozon.com", "amazon"), ("coiinbase.com", "coinbase"), ("coinbaseuk.com", "coinbase"), ("cuinbose.com", "coinbase"),
    ("microsotf.com", "microsoft"), ("microsoftzp.com", "microsoft"), ("nnicrosoft.com", "microsoft"), ("interacc.com", "interac"),
    ("lnterac.com", "interac"), ("einterac.net", "interac"), ("myinterac.ca", "interac"), ("applle.com", "apple"), ("chasee.com", "chase"), ("feddex.com", "fedex"),
    ("metemosk.com", "metamask"), ("mateamask.com", "metamask"), ("binancezk.com", "binance"), ("linkedln.com", "linkedin"),
    ("facbook.co.uk", "facebook"), ("nettfllix.top", "netflix"), ("netwlix.top", "netflix"), ("coimbace.xyz", "coinbase"),
    ("amazone.shop", "amazon"), ("amazona.example", "amazon"), ("netfliks.com", "netflix"), ("netflics.com", "netflix"),
    ("intreac.com", "interac"), ("inetrac.ca", "interac"), ("interak.com", "interac"), ("interec.ca", "interac"),
    ("fedexs.net", "fedex"), ("fedx.com", "fedex"), ("fdex.ca", "fedex"), ("aple.com", "apple"), ("appsle.top", "apple"), ("ch0ase.com", "chase"),
    ("applel.live", "apple"), ("payal.info", "paypal"), ("interact.top", "interac"), ("intrac.ca", "interac"), ("interax.net", "interac"),
    ("metamark.io", "metamask"), ("setflix.top", "netflix"), ("nnicrosoft-login.example", "microsoft"), ("coinboss.info", "coinbase"), ("paypay.ca", "paypal"), ("amazone.ca", "amazon"), ("netclix.live", "netflix")])
def test_a_fake_that_is_nearly_the_name_is_still_one(domain, brand):
    assert match_brand(domain)[0] == brand


def test_a_banks_newer_addresses_are_its_own():
    for site in ("banco.bradesco", "seguros.bradesco", "bradescopj.com.br", "www.bradescovp.com.br"):
        assert match_brand(site) is None
    assert match_brand("banco-bradesco.example") and match_brand("banco.bradesco.example") and match_brand("bradescopf.com.br")


def test_a_free_starter_address_at_microsoft_keeps_its_warning():
    """Anybody can open one with any name in front, and many scam emails come from there."""
    case = scan(make_email("Riverside Bank Alerts", "alerts@riversidebank.onmicrosoft.com", "A new message for you",
                           "You have a new secure message from the bank. Please read it today."), offline=True)
    assert case.score >= SUSPICIOUS_AT


def test_a_company_that_moved_is_no_copy_of_itself():
    """metamask.io sends its own visitors on to metamask.com."""
    assert match_brand("metamask.com") is None and is_legit_brand_domain("support.metamask.com")
    assert match_brand("metamask.example") and match_brand("metamask-com.example")

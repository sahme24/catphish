"""Offers and threats in emails, judged with who sent them. Every message is invented."""

import random
import re
from dataclasses import replace
from email.message import EmailMessage

import pytest
from growth import growth
from ordinary_mail import MAIL, NO_DMARC

from threadline import mail_offers
from threadline.auth import auth_findings, group_mail, vouched_sender
from threadline.imposters import _links_above, _standing_in, imposter_findings
from threadline.parser import parse_email
from threadline.passed_on import first_sent, note_and_first_sent
from threadline.scanner import SUSPICIOUS_AT, scan


def mail(sender, subject, body, extra=None, html=False):
    domain = sender.rsplit("@", 1)[-1].strip(">")
    head = {"From": sender, "To": "sam@home.example", "Subject": subject, "Message-ID": "<m1@" + domain + ">",
            "Authentication-Results": f"mx.home.example; spf=pass smtp.mailfrom={domain}; dkim=pass header.d={domain}; "
                                      f"dmarc=pass header.from={domain}", **(extra or {})}
    m = EmailMessage()
    for name, value in head.items():
        m[name] = value
    if html:
        # Most companies hide the address of a link behind words.
        shown = re.sub(r"https?://\S+?(?=\.?(?:\s|$))", lambda found: f'<a href="{found.group()}">Open</a>', body)
        m.set_content("<html><body>" + shown.replace("\n", "<br>\n") + "</body></html>", subtype="html")
    else:
        m.set_content(body)
    return m.as_bytes()


@pytest.mark.parametrize("html", [False, True], ids=["text", "html"])
@pytest.mark.parametrize("name", MAIL)
def test_ordinary_mail_stays_unflagged(name, html):
    case = scan(mail(*MAIL[name], html=html), offline=True)
    assert case.score < SUSPICIOUS_AT, [(f.title, f.weight) for f in case.findings if f.weight]


# Name of the case: (sender, subject, body, the warning it must get)
SCAMS = {
    "casino": ("Lucky Palace <hi@tractorparts.example>", "150 free spins for you", "Your 300% welcome bonus is ready. No deposit needed. https://go.bright.example/a", "Casino offer"),
    "casino in German": ("Glück <x@malerei.example>", "Dein Bonus", "200 Freispiele im Casino, ohne Einzahlung. https://go.bright.example/a", "Casino offer"),
    "airdrop": ("Token Desk <desk@gardenclub.example>", "Exclusive airdrop", "You are eligible. Claim your 500 USDT airdrop before midnight. https://go.bright.example/a", "Crypto "),
    "wallet closing": ("Support <help@oakbakery.example>", "Action needed", "Your wallet has not been verified and will be suspended. Verify your wallet: https://go.bright.example/a", "wallet"),
    "shop gift": ("Costco Rewards <win@oakbakery.example>", "You have been selected", "Answer a short survey and claim your free gift. https://go.bright.example/a", "Gift in a shop's name"),
    "fortune": ("Mrs Ada Cole <ada@oakbakery.example>", "Dear friend", "My name is Mrs Ada Cole, a widow with cancer. I want to donate the sum of $4,500,000 to you for charity. "
                "Reply to me with your full name.", "offering a fortune"),
    "proposal": ("Mr Carl Voss <carl@oakbakery.example>", "Urgent", "Good day. I am Mr Carl Voss, head of finance at a bank. I have a confidential business proposal. Contact me for more details.", "Business proposal"),
    "loan": ("Quick Funds <funds@gmail.com>", "Loan offer", "We give loans at 2% interest without collateral. Contact us if interested.", "Loan offer"),
    "bill": ("Billing <b7@oakbakery.example>", "Order confirmation", "Your Norton 360 renewal. Order number 5519. Total paid USD389.99. To cancel call +1 (555) 010-0199.", ""),
    "crime shop": ("Tools <t@oakbakery.example>", "fresh stock", "We sell smtp, cpanel, rdp, shells, mailers and leads. Fresh smtp for spamming. https://go.bright.example/a", "tools for scammers"),
    "dating": ("Mila <mila@oakbakery.example>", "hello mister", "I am a lonely woman looking for a man. Want to chat with me? I can send my photos.", "Dating message"),
    "cure": ("Health Desk <a@oakbakery.example>", "Weird trick ends nerve pain", "Doctors won't tell you this 7-second ritual that melts nerve pain overnight. https://go.bright.example/a", "Miracle cure"),
    "famous name": ("Elon Musk Energy <a@oakbakery.example>", "Cut your power bill", "This small box saves power. Unsubscribe here. https://go.bright.example/a", "famous person"),
    "password": ("Mail Desk <a@oakbakery.example>", "Notice", "Your email password expires today. Keep the same password: https://go.bright.example/a", ""),
    "parcel in Spanish": ("Aviso <a@oakbakery.example>", "Paquete pendiente de entrega", "Abrir https://go.bright.example/a", "Parcel message"),
    "random address": ("Garden Sheds <xkqvbtz@oakbakery.example>", "Half price sheds", "New sheds for less. Unsubscribe here. https://go.bright.example/a", "made-up address"),
    "bare number": ("Garden Sheds <deals@oakbakery.example>", "Half price sheds", "New sheds for less. Unsubscribe here. http://203.0.114.9/a", "bare number"),
    "nobody": ("Garden Sheds <deals@oakbakery.example>", "Half price sheds", "New sheds for less. Unsubscribe here. https://go.bright.example/a", "Nobody stands"),
}


@pytest.mark.parametrize("name", SCAMS)
def test_scam_gets_a_warning(name):
    sender, subject, body, title = SCAMS[name]
    # Only the last two depend on nothing vouching for the sender.
    case = scan(mail(sender, subject, body, NO_DMARC if name in ("nobody", "bare number") else None, html=True), offline=True)
    assert case.score >= SUSPICIOUS_AT, [(f.title, f.weight) for f in case.findings if f.weight]
    assert any(title in f.title for f in case.findings if f.weight), [f.title for f in case.findings]


@pytest.mark.parametrize("name", ["casino", "airdrop", "shop gift", "fortune", "cure"])
def test_a_pretend_reply_is_read_like_any_other_email(name):
    sender, subject, body, title = SCAMS[name]
    titles = [f.title for f in scan(mail(sender, "Re: " + subject, body), offline=True).findings if f.weight]
    assert any(title in t for t in titles), titles


@pytest.mark.parametrize("name,filler", [(name, "x\n" * 9000) for name in ("casino", "shop gift", "fortune", "cure")] + [
    (name, "".join(f"line {n}\n" for n in range(3000))) for name in ("shop gift", "fortune")])
def test_filler_above_the_message_does_not_hide_it(name, filler):
    sender, subject, body, title = SCAMS[name]
    titles = [f.title for f in scan(mail(sender, subject, filler + body), offline=True).findings if f.weight]
    assert any(title in t for t in titles), titles


def test_only_one_offer_is_reported():
    body = " ".join(body for _, _, body, _ in SCAMS.values())
    email = parse_email(mail("Costco Casino <a@oakbakery.example>", "hello", body, NO_DMARC))
    assert len(imposter_findings(email, ["go.bright.example"])) == 1


FORWARDS = {
    "English": "Fwd: {s}|---------- Forwarded message ---------\nFrom: {n} <{a}>\nDate: Fri, May 8, 2026\nSubject: {s}\nTo: <jo@gmail.com>\n\n",
    "Portuguese": "Enc: {s}|De: {n} <{a}>\nEnviado: sexta-feira, 8 de maio de 2026 10:01\nPara: jo@gmail.com\nAssunto: {s}\n\n",
    "German": "WG: {s}|Von: {n} <{a}>\nGesendet: Freitag, 8. Mai 2026 10:01\nAn: jo@gmail.com\nBetreff: {s}\n\n",
    "French": "TR: {s}|De : {n} <{a}>\nEnvoyé : vendredi 8 mai 2026 10:01\nÀ : jo@gmail.com\nObjet : {s}\n\n",
    "Spanish": "RV: {s}|De: {n} <{a}>\nEnviado el: viernes, 8 de mayo de 2026\nPara: jo@gmail.com\nAsunto: {s}\n\n",
    "Dutch": "FW: {s}|Van: {n} <{a}>\nVerzonden: vrijdag 8 mei 2026\nAan: jo@gmail.com\nOnderwerp: {s}\n\n",
}


@pytest.mark.parametrize("language", FORWARDS)
def test_forward_is_judged_by_who_sent_it_first(language):
    subject, top = FORWARDS[language].format(s="150 free spins for you", n="Lucky Palace", a="hi@tractorparts.example").split("|")
    raw = mail("Jo <jo@gmail.com>", subject, "Is this real?\n\n" + top + SCAMS["casino"][2])
    inner = first_sent(parse_email(raw))
    assert (inner.from_display, inner.from_addr, inner.subject) == ("Lucky Palace", "hi@tractorparts.example", "150 free spins for you")
    assert inner.dmarc != "pass" and not inner.proven_domains
    assert any("Casino offer" in f.title for f in scan(raw, offline=True).findings)


@pytest.mark.parametrize("name", ["casino", "wallet closing", "shop gift", "fortune"])
def test_a_scam_above_a_pretend_forward_is_still_read(name):
    sender, subject, body, title = SCAMS[name]
    below = "\n\nFrom: Ruth Klein <ruth@kleinhome.example>\nSent: Friday, May 8, 2026\nTo: Sam\nSubject: Lunch\n\nSee you at noon."
    titles = [f.title for f in scan(mail(sender, "Fw: " + subject, body + below), offline=True).findings if f.weight]
    assert any(title in t for t in titles), titles


def test_a_wallet_threat_from_a_company_that_says_who_it_is():
    body = "Bluepeak Wallet has not received your papers. All unverified wallets will be suspended on Friday. Verify your wallet: https://go.bright.example/a"
    found = scan(mail("Bluepeak Wallet <help@bluepeakwallet.example>", "Last reminder", body), offline=True).findings
    assert any(f.title == "Threat to close a crypto wallet" for f in found)


def test_a_long_address_does_not_slow_down_each_link_of_a_wallet_threat():
    """The sender's site is worked out once, not again for every link."""
    body = "Bluepeak Wallet has not received your papers. All unverified wallets will be suspended on Friday. Verify your wallet."
    hosts = [f"h{i}.bluepeakwallet.example" for i in range(2_000)]

    def read(length):
        email = parse_email(f"From: help@{'a.' * length}bluepeakwallet.example\nSubject: Last reminder\n\n{body}\n".encode())
        mail_offers.offer_findings(email, body, hosts)
    assert growth(read, 10, 5_000, times=1) < 3     # the same links, once from a short address and once from a long one


def test_a_threat_above_a_pretend_forward_means_the_link_below_it():
    body = ("Bluepeak Wallet has not received your papers. All unverified wallets will be suspended on Friday. Verify your wallet with the link below.\n\n"
            "From: Bluepeak Help <help@bluepeakwallet.example>\nSent: Friday, May 8, 2026\nSubject: Papers\n\nOpen https://go.bright.example/a")
    found = scan(mail("Bluepeak Wallet <help@bluepeakwallet.example>", "Fw: Papers", body), offline=True).findings
    assert any(f.title == "Threat to close a crypto wallet" for f in found)


@pytest.mark.parametrize("line", ["Finn Hall &lt;finn@fintechforum.example&gt;", "Finn Hall &lt;<a href='mailto:finn@fintechforum.example'>finn@fintechforum.example</a>&gt;",
                                  "Finn Hall"])
def test_a_link_belongs_to_the_part_it_stands_in(line):
    page = ("<html><body>Our help page is <a href='https://pineexchange.example/help'>here</a>.<br><br>From: " + line + "<br>Date: Monday<br>"
            "Subject: Conference<br><br><a href='https://fintechforum.example/join'>Join us</a></body></html>")
    m = EmailMessage()
    m["From"], m["Subject"] = "Pine Exchange <news@pineexchange.example>", "Fwd: Conference"
    m.set_content(page, subtype="html")
    note, inner = note_and_first_sent(parse_email(m.as_bytes()))
    sites = ["pineexchange.example", "fintechforum.example"]
    assert _links_above(note, inner, sites) == sites[:1]
    # A note without a link of its own means the one below it.
    assert _links_above(note, inner, sites[1:]) == sites[1:]


def test_a_forward_with_a_site_for_every_link_is_read_in_time():
    """All the sites are found in one reading: a long forwarded page with a different
    site behind every link isn't searched again for each one."""
    head = ("See <a href='https://first.example/'>first.example</a>!<br><br>From: Bo &lt;bo@far.example&gt;<br>"
            "Date: Monday<br>Subject: hello<br><br>")
    m = EmailMessage()
    m["From"], m["Subject"] = "Ana <ana@home.example>", "Fwd: hello"
    m.set_content("<html><body>" + head + "Hi</body></html>", subtype="html")
    note, inner = note_and_first_sent(parse_email(m.as_bytes()))
    forwards = {}
    for n in (150, 1200):
        # One letter of every address is written as a character code, so no site stands in the page as it is.
        sites = [f"{'a' * 60}.{i}.example" for i in range(n)]
        page = head + "".join(f'<a href="http://&#97;{site[1:]}/">y</a>' for site in sites) + "~" * (1000 * n)
        forwards[n] = replace(note, pages=[page]), ["first.example", *sites]
    assert growth(lambda n: _links_above(forwards[n][0], inner, forwards[n][1]), 150, 1200) < 3


@pytest.mark.parametrize("alone, together", [(0, 10**6), (0, 0), (0, 12)])
def test_sites_stand_where_in_finds_them(monkeypatch, alone, together):
    """Found together or one at a time, a site stands in a text just where `in` finds it:
    inside another site, overlapping one, in odd letters, or empty."""
    monkeypatch.setattr("threadline.imposters._MOST_ALONE", alone)
    monkeypatch.setattr("threadline.imposters._MOST_TOGETHER", together)
    assert _standing_in(["", "b.co", "ab.co", "b.c", "cox", "a.c", "zz"], "xab.cox") == {"", "b.co", "ab.co", "b.c", "cox"}
    assert _standing_in(["", "a"], "") == {""}
    rng = random.Random(5)

    def word(letters, most):
        return "".join(rng.choice(letters + rng.choice(["", " ", "\n", "z"])) for _ in range(rng.randint(0, most)))

    for _ in range(2000):
        letters = rng.choice(["ab", "ab.", "a-b.", "a]\\^-[", "a\0b", "a\u00e9\u65e5.", "a"])
        sites = list(dict.fromkeys(word(letters, 6) for _ in range(rng.randint(0, 12))))
        text = word(letters, rng.choice([0, 5, 40]))
        assert _standing_in(sites, text) == {site for site in sites if site in text}, (sites, text)


@pytest.mark.parametrize("sites", [["sign-here.example", "docusign.net"], ["docusign.net", "sign-here.example"]])
@pytest.mark.parametrize("alone, together", [(100, 600_000), (0, 600_000), (0, 0)])
def test_a_docusign_link_below_clears_no_copy(monkeypatch, sites, alone, together):
    """A copy of a DocuSign email that passes on another one, with DocuSign's own link only
    in the part below, is still a copy, however the sites are looked for."""
    monkeypatch.setattr("threadline.imposters._MOST_ALONE", alone)
    monkeypatch.setattr("threadline.imposters._MOST_TOGETHER", together)
    m = EmailMessage()
    m["From"], m["Subject"] = "Ana <ana@home.example>", "Fwd: hello"
    m.set_content("<html><body><p>Please review the document. Do not share this email. DocuSign</p>"
                  "<p><a href='http://sign-here.example/x'>Open</a></p><p>From: Bo &lt;bo@far.example&gt;<br>Date: Monday<br>"
                  "Subject: hello</p><p>Hi <a href='http://docusign.net/a'>here</a></p></body></html>", subtype="html")
    email = parse_email(m.as_bytes())
    assert [f.title for f in imposter_findings(email, sites)] == ["Copies a DocuSign email"]


def test_ordinary_message_has_nothing_passed_on():
    assert first_sent(parse_email(mail("Jo <jo@gmail.com>", "Re: lunch", "From: the station, walk left.\nSubject: to change."))) is None
    assert first_sent(parse_email(mail("Jo <jo@gmail.com>", "Fwd: lunch", "See you at noon."))) is None


def test_discussion_group_mail():
    group = {"List-Id": "<garden.lists.example>", "To": "garden@lists.example", "Reply-To": "garden@lists.example",
             "Authentication-Results": "mx.home.example; spf=pass smtp.mailfrom=garden-bounces@lists.example"}
    assert group_mail(parse_email(mail("Ana <ana@home.example>", "Seeds", "Anyone?", group)))
    # An old email that no mailbox ever checked.
    assert group_mail(parse_email(mail("Ana <ana@home.example>", "Seeds", "Anyone?", {**group, "Authentication-Results": ""})))
    # Somebody else passed the check, not the group.
    assert not group_mail(parse_email(mail("Ana <ana@home.example>", "Seeds", "Anyone?", {
        **group, "Authentication-Results": "mx.home.example; spf=pass smtp.mailfrom=home.example"})))
    # The same headers on mail sent to one person prove nothing.
    assert not group_mail(parse_email(mail("Ana <ana@home.example>", "Seeds", "Anyone?", {**group, "To": "sam@home.example"})))
    assert not group_mail(parse_email(mail("Ana <ana@home.example>", "Seeds", "Anyone?")))


def _to_a_group(sites, extra=""):
    """An email to a mailing list that names these sites in its List-Post headers."""
    posts = "".join("List-Post: " + " ".join(f"<g@{site}>" for site in sites[i:i + 100]) + "\n" for i in range(0, len(sites), 100))
    return parse_email(f"{posts}To: g@{sites[0]}\nFrom: Ana <ana@home.example>\n{extra}Subject: Seeds\n\nAnyone?\n")


def test_a_group_email_with_many_sites_is_read_in_time():
    """Each site of the group is looked up once among the domains that passed, not compared with each of them."""
    emails = {n: replace(_to_a_group([f"s{i}.example" for i in range(n // 16)]),
                         proven_domains=tuple(f"p{i}.example" for i in range(n // 16))) for n in (1_200, 9_600)}
    assert growth(lambda n: group_mail(emails[n]), 1_200, 9_600) < 3


def test_a_long_reply_address_to_a_group_is_read_in_time():
    """The site of the reply address is worked out once, not again for each site of the group."""
    emails = {n: _to_a_group([f"s{i}.example" for i in range(n // 4)], f"Reply-To: y@{'b.' * (n // 2)}example\n")
              for n in (1_200, 9_600)}
    # Addresses are cut short, so the slow way shows less here than in the others.
    assert growth(lambda n: auth_findings(emails[n]), 1_200, 9_600) < 2


def test_a_long_sender_with_many_passed_domains_is_read_in_time():
    """The sender's site is worked out once, not again for each domain that passed."""
    email = parse_email(mail("Ana <ana@home.example>", "Seeds", "Anyone?"))
    emails = {n: replace(email, from_addr="a@" + "a." * (n // 2) + "example",
                         proven_domains=tuple(f"d{i}.example" for i in range(n // 8))) for n in (1_200, 9_600)}
    assert growth(lambda n: vouched_sender(emails[n]), 1_200, 9_600) < 3


def test_reply_address_at_the_senders_own_mailing_service():
    def mismatch(sender, reply):
        case = scan(mail(sender, "News", "Our news.", {"Reply-To": reply}), offline=True)
        return any(f.title == "Reply-To mismatch" and f.weight for f in case.findings)
    assert mismatch("Shop <news@shop.example>", "deals@elsewhere.example")
    assert not mismatch("Fernhill <fernhillbooks@mailer.example>", "fernhillbooks@fernhill.example")


@pytest.mark.parametrize("host,number", [("203.0.114.9", True), ("8-8-4-4.cloud.example", True), ("192.168.1.1", False), ("10.0.0.7", False),
                                         ("v1.2.3.example", False), ("999.1.1.1", False)])
def test_link_to_a_bare_number(host, number):
    assert bool(mail_offers._bare_number([host])) is number


@pytest.mark.parametrize("site,label", [("mail.bakery.co.uk", "bakery"), ("bakery.zendesk.com", "bakery"), ("shop.uk.com", "shop"), ("example", "")])
def test_the_part_of_a_site_that_is_a_name(site, label):
    assert mail_offers.own_label(site) == label


HARD = ["free spins ", "claim your airdrop ", "wallet ", "1,000,000 ", "loan ", "a@b.example ", "a.b.c.d.", "your package ", "norton 360 ", "password for ",
        "From: a\n", "send my ", "x", "-", "casino bonus ", "bitcoin received ", "$ 1", "looking ", "weird nerve ", "unsubscribe "]


@pytest.mark.parametrize("piece", HARD)
def test_long_mail_is_read_quickly(piece):
    def read(body):
        email = parse_email(mail("Lucky <a@oakbakery.example>", "Fwd: hello", "From: a\nDate: b\n" + body, NO_DMARC))
        mail_offers.offer_findings(email, body, ["go.bright.example"])
        first_sent(email)
        group_mail(email)
    short = piece * (4000 // len(piece))
    assert growth(read, short, short * 8) < 4

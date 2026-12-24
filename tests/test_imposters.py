"""Polished emails that pass every mail check and speak as somebody else.

All of these are invented. Each scam has an ordinary email beside it that uses
the same words, and must not be flagged."""

import time
from email.message import EmailMessage

import pytest

from threadline.imposters import imposter_findings
from threadline.parser import parse_email
from threadline.scanner import scan


def mail(sender, subject, body, to="sam@home.example"):
    domain = sender.rsplit("@", 1)[-1].strip(">")
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = sender, to, subject
    m["Authentication-Results"] = (f"mx.home.example; spf=pass smtp.mailfrom={domain}; "
                                   f"dkim=pass header.d={domain}; dmarc=pass header.from={domain}")
    m.set_content(body)
    return m.as_bytes()


GEEK = ("Geek Squad\nYour plan is set to renew automatically.\nReceipt No: 88213377\nRenewal total: $241.36\n"
        "To review your plan contact our support desk at (555) 010-4477.")
SIGN = ("You have a document to review and sign\nREVIEW DOCUMENT https://files.lamp-studio.example/a\n"
        "All parties have completed the DocuSign documents.\nDo Not Share This Email")
SCAMS = {
    "ledger": ("Ledger <noreply@survey-tool.example>", "Update required",
               "A new update is available for your Ledger device. Install it: https://survey-tool.example/x"),
    "first name": ("Katie from Ledger <hi@gym-tools.example>", "Security disclosure",
                   "Some Ledger customers were affected. Take action: https://gym-tools.example/x"),
    "greek letters": ("[ L\u0395DG\u0395R ] <support@rule.example>", "Final notice",
                      "Your Ledger device needs an update https://rule.example/x"),
    "geek squad": ("Paid Customer <kaew5521@gmail.com>", "Purchase record", GEEK),
    "calendar": ("Ann Arra <sof99@brk.example>", "Payment confirmation", GEEK),
    "signing": ("eSign <eric@ericdesign.example>", "eSign", SIGN),
    "fake forward": ("Document <alerts@plugs.example>", "FW: Complete: contract", SIGN),
    "signing with help links": ("eSign <eric@ericdesign.example>", "eSign",
                                SIGN + "\nHelp: https://www.docusign.com https://na3.docusign.net/x"),
    "antivirus": ("Billing Alert <x@pier.example>", "Card details",
                  "Your antivirus subscription for Windows expired on January 5. Renew subscription now: "
                  "https://go.example/1"),
    "cloud": ("Payment System <a@gymnics.example>", "Renewal attempt failed",
              "Your cloud storage account is suspended. Update your payment information: https://go.example/1"),
    "wallet app": ("Wallet News <i6@isp-mail.example>", "Desktop",
                   "Dear Bitcoin Core user, download the updated Bitcoin Core app now: https://go.example/1"),
    "benefits": ("Benefits <survey@qp.example>", "Statement ready",
                 "Your official Social Security monthly statement is ready: https://go.example/1"),
    "icloud check": ("Noreply <care@clinic.example>", "Reminder",
                     "Your iCloud account is pending verification. Complete it immediately: https://go.example/1"),
    "airdrop": ("Rewards <note@coats.example>", "Unclaimed",
                "Your wallet has unclaimed tokens and NFTs. Claim your rewards: https://go.example/1"),
    "court": ("Judicial Notification <survey@qp.example>", "Legal notice",
              "United States District Court summons. A complaint has been filed against you: https://go.example/1"),
    "small capitals": ("ᴘᴀʏᴍᴇɴᴛ ᴅᴇᴄʟɪɴᴇᴅ <news@wine.example>", "Update",
                       "Your photos and videos will be deleted on Monday. Take action: https://go.example/1"),
    "dotted": ("P.A.Y.M.E.N.T <news@wine.example>", "Blocked",
               "Final warning: all your 𝐩𝐡𝐨𝐭𝐨𝐬 will be removed on Sunday. https://go.example/1"),
    "airdrop only": ("Tokens <a@shoes.example>", "Claim your airdrop", "Claim your share now: https://go.example/1"),
    "fortune": ("Rick Hale <rick@ong.example>", "Dear beneficiary",
                "Dear beneficiary, I am Mr Rick Hale. You will receive a donation of $20,000,000. "
                "Kindly reply with your full names."),
}
ORDINARY = {
    "ledger itself": ("Ledger <news@ledger.com>", "Update", "Update your Ledger device: https://www.ledger.com/x"),
    "newspaper": ("The Ledger <news@theledger.example>", "Morning news",
                  "City council votes on the new bridge. https://theledger.example/a"),
    "crypto news": ("Coin Weekly <hi@coinweekly.example>", "This week",
                    "Coin Weekly: Ledger announced a new hardware wallet app version. https://coinweekly.example/a"),
    "friend about geek squad": ("Jo Park <jo@gmail.com>", "laptop",
                                "I renewed Geek Squad for $200, call them at (555) 010-4477 if yours breaks too."),
    "antivirus seller": ("Bitsafe <hi@bitsafe.example>", "Renew",
                         "Your Bitsafe antivirus subscription expired. Renew now: https://bitsafe.example/r"),
    "docusign itself": ("Ana via DocuSign <dse@docusign.net>", "Complete: lease",
                        SIGN.replace("files.lamp-studio.example", "na4.docusign.net")),
    "colleague signing": ("Ana Ruiz <ana@lampstudio.example>", "Lease",
                          "Please review and sign the lease in DocuSign when you can. "
                          "https://na4.docusign.net/x"),
    "cloud provider": ("Boxly <hi@boxly.example>", "Storage",
                       "Your Boxly cloud storage is almost full. Upgrade your plan: https://boxly.example/u"),
    "leather wallet": ("Hide & Co <shop@hideco.example>", "New in",
                       "Introducing our new leather wallet, now in brown. https://hideco.example/w"),
    "accountant": ("Lee Accounting <lee@leeaccounting.example>", "Taxes",
                   "Your tax statement is ready. Lee Accounting. https://leeaccounting.example/s"),
    "court news": ("The Herald <news@herald.example>", "Today",
                   "The Herald: a federal court ruled that you are party to the class action. https://herald.example/a"),
    "court article": ("R. A. Hart <rah@ship.example>", "Verdict",
                      "The district court found for the defendant. Read it: https://news.example/a"),
    "crypto shop": ("Coinly <hi@coinly.example>", "Rewards",
                    "Your Coinly wallet has unclaimed tokens. Claim your rewards: https://coinly.example/r"),
    "icloud itself": ("Apple <noreply@email.apple.com>", "Your account",
                      "Verify your iCloud account immediately: https://icloud.com/x"),
    "charity": ("Food Bank <hi@foodbank.example>", "Thank you",
                "Dear friend, donors gave $2.4 million to our charity this year. https://foodbank.example/a"),
    "investor news": ("Fund Desk <hi@funddesk.example>", "Update",
                      "The fund manager moved 30 million this quarter. For more information visit https://funddesk.example"),
    "initials": ("U.S.A.F. Museum <hi@museum.example>", "Open day", "The U.S.A.F. museum opens. https://museum.example"),
    "cloud course": ("Data School <hi@dataschool.example>", "Course",
                     "Data School: learn cloud storage billing, update your skills today. https://dataschool.example/c"),
}


def new(raw):
    email = parse_email(raw)
    hosts = [w.split("/")[2] for w in email.body_text.split() if w.startswith("https://")]
    return imposter_findings(email, hosts)


@pytest.mark.parametrize("name", SCAMS)
def test_polished_scam_gets_a_warning(name):
    assert len(new(mail(*SCAMS[name]))) == 1
    assert scan(mail(*SCAMS[name]), offline=True).score >= 20


@pytest.mark.parametrize("name", ORDINARY)
def test_ordinary_email_with_the_same_words_does_not(name):
    assert new(mail(*ORDINARY[name])) == []


def test_real_reply_and_passed_on_message_are_left_alone():
    sender, _, body = SCAMS["ledger"]
    assert new(mail(sender, "Re: Update required", body)) == []
    passed_on = "Is this real?\n\n---------- Forwarded message ----------\nFrom: Ledger <a@b.example>\n" + body
    assert new(mail("Jo <jo@gmail.com>", "Fwd: Update required", passed_on)) == []


def test_passed_on_message_is_judged_by_its_first_sender():
    # Mail programs also copy the date and the subject. Then it is clear who sent it first.
    passed_on = ("Is this real?\n\n---------- Forwarded message ----------\nFrom: Ledger <a@b.example>\n"
                 "Date: Fri, May 8, 2026\nSubject: Update required\n\n" + SCAMS["ledger"][2])
    assert new(mail("Jo <jo@gmail.com>", "Fwd: Update required", passed_on))
    assert not new(mail("Jo <jo@gmail.com>", "Fwd: Update required", passed_on.replace("a@b.example", "news@ledger.com")))


@pytest.mark.parametrize("name", SCAMS)
def test_a_line_that_looks_like_an_old_email_excuses_nothing(name):
    sender, subject, body = SCAMS[name]
    line = "On Mon, Dec 14, 2026 at 3:14 PM Sam Lee <sam.lee@gmail.com> wrote:"
    assert new(mail(sender, subject, f"{line}\n\n{body}"))
    assert new(mail(sender, subject, f"{body}\n\n{line}\n> See you on Monday"))


def test_an_answer_to_a_companys_email_is_left_alone():
    quoted = "Is this yours?\n\nOn Mon, Dec 14, 2026 at 3:14 PM Geek Squad <orders@geeksquad.com> wrote:\n> " + GEEK.replace("\n", "\n> ")
    assert new(mail("Jo Park <jo@gmail.com>", "Re: Purchase record", quoted)) == []


@pytest.mark.parametrize("name,address,owner", [
    ("Trust Wallet", "no-reply@bridge.example", "no-reply@trustwallet.com"),
    ("Crypto.com", "support@surveys.example", "hello@crypto.com")])
def test_new_wallet_names(name, address, owner):
    def titles(sender):
        return {f.title for f in scan(mail(f'"{name}" <{sender}>', "Hello", "Hello there"), offline=True).findings}
    assert "Sender name doesn't match the address" in titles(address)
    assert "Sender name doesn't match the address" not in titles(owner)


@pytest.mark.parametrize("name", ["lCIoud_Support", "lCloud", "iCloud Support Team"])
def test_icloud_spelled_with_swapped_letters(name):
    raw = mail(f'"{name}" <admission@school.example>', "Reminder", "Hello there")
    assert "Sender name doesn't match the address" in {f.title for f in scan(raw, offline=True).findings}


@pytest.mark.parametrize("sender,flagged", [("jo-club.example@shared1.ccsend.com", False),
                                            ("jo-other.example@shared1.ccsend.com", True),
                                            ("jo-club.example@somewhere.example", True)])
def test_a_newsletter_service_that_spells_out_the_real_address(sender, flagged):
    raw = mail(f"Club <{sender}>", "News", "Hello all").replace(b"Subject:", b"Reply-To: jo@club.example\nSubject:", 1)
    assert ("Reply-To mismatch" in {f.title for f in scan(raw, offline=True).findings}) is flagged


def test_one_warning_for_a_borrowed_name():
    raw = mail("Trust Wallet <a@bridge.example>", "Verify",
               "Your trust wallet has not been verified. Verify your wallet https://bridge.example/x")
    titles = [f.title for f in scan(raw, offline=True).findings if f.weight]
    assert titles.count("Sender name doesn't match the address") == 1
    assert "Crypto wallet message from an unknown sender" not in titles


@pytest.mark.parametrize("piece", ["your cloud ", "your antivirus ", "renew ", "order #", "install wallet ",
                                   "your social security ", "expired your ", "a" * 50])
def test_long_text_stays_quick(piece):
    email = parse_email(mail("Ledger <a@b.example>", "Hi", (piece * 4000)[:60_000]))
    start = time.perf_counter()
    imposter_findings(email, ["b.example"])
    assert time.perf_counter() - start < 2


@pytest.mark.parametrize("piece", ["icloud ", "court ", "wallet claim ", "tokens ", "a.b.c.d.", "dear friend ", "claim airdrop ", "transfer "])
def test_long_text_stays_quick_for_the_newer_rules(piece):
    test_long_text_stays_quick(piece)

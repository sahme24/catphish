"""Fake "your mailbox is full" emails that ask for your password, and the real
storage notices, newsletters and conversations that look like them.

Every message is invented. Real domains appear only for the big providers.
"""
import time

import pytest

from threadline.scanner import SUSPICIOUS_AT, scan
from threadline.stories import _MAILBOX_FULL, _MAILBOX_SIGN_IN

FULL = "Full mailbox, and a link to sign in"


def email(sender, subject, body, extra="", to="jo@example.org", kind="plain"):
    return (f"{extra}From: {sender}\nTo: {to}\nSubject: {subject}\nMIME-Version: 1.0\n"
            f"Content-Type: text/{kind}; charset=utf-8\n\n{body}\n").encode()


def passed(domain):
    """What the reader's mail service writes when the sign-in checks pass."""
    return (f"Authentication-Results: mx.example.org; dkim=pass header.i=@{domain} header.s=s1;\n"
            f" spf=pass smtp.mailfrom=bounce@{domain}; dmarc=pass header.from={domain}\n")


SCAMS = {
    "own throwaway site": email(
        "IT Support <support@mail-desk.example>", "Mailbox full",
        "Your mailbox is full. You can no longer receive new messages. Verify your password within 24 "
        "hours to keep your account: https://mail-desk.example/verify"),
    "link elsewhere": email(
        "Mail Admin <admin@webmail-storage.example>", "Your mailbox storage is full",
        "Your mailbox is 98% full. Incoming mail will be rejected. Verify your password here to get more "
        "storage: https://quota-upgrade.example/login"),
    "its own sign-in checks pass": email(
        "IT Support <support@mail-desk.example>", "Mailbox full",
        "Your mailbox is full. You can no longer receive new messages. Verify your password within 24 "
        "hours to keep your account: https://mail-desk.example/verify", passed("mail-desk.example")),
    "quota percentage": email(
        "Webmail Team <notice@inbox-care.example>", "Quota warning",
        "You have used 99% of your mailbox quota.\nLog in to increase your storage limit:\n"
        "https://inbox-care.example/quota"),
    "exceeded its limit": email(
        "Help Desk <desk@post-office.test>", "Storage limit",
        "Dear user,\n\nYour mailbox has exceeded its storage limit. You will not be able to send or receive "
        "mail until you re-validate your mailbox.\n\nSign in to re-validate: https://revalidate.test/box"),
    "messages on hold": email(
        "Message Center <hold@relay-center.example>", "6 messages on hold",
        "6 incoming messages are on hold because your inbox is full.\n\nSign in to release them:\n"
        "https://release.example/m"),
    "percentage with a decimal": email(
        "IT Support <support@mail-desk.example>", "Storage",
        "Your mailbox storage has reached 98.9% on the server. Verify your email password to avoid losing "
        "messages: https://mail-desk.example/verify"),
    "button with no address": email(
        "Email Service <noreply@box-service.example>", "Action needed",
        "<p>Your email storage is almost full and new messages are being returned.</p>"
        "<p><a href='https://box-service.example/a'>Confirm password</a></p>", kind="html"),
    "email account over quota": email(
        "System Administrator <sysadmin@host-alerts.example>", "Email account over quota",
        "Your email account is over quota. Enter your email and password on the page below to upgrade for "
        "free.\nhttps://alerts-page.example/up"),
    "Spanish": email(
        "Soporte <soporte@correo-ayuda.example>", "Buzón lleno",
        "Su buzón de correo está lleno y no puede recibir mensajes nuevos. Verifique su contraseña aquí: "
        "https://correo-ayuda.example/verificar"),
    "French": email(
        "Support <support@messagerie-aide.example>", "Boîte pleine",
        "Votre boîte mail est pleine. Vous ne recevrez plus de messages. Confirmez votre mot de passe ici : "
        "https://messagerie-aide.example/verifier"),
}

HOSTING = ("Hello Jo,\n\nThe mailbox info@jos-bakery.example is at 91% of its 5 GB limit. When a mailbox is full, new mail "
           "is returned to the sender.\n\nDelete old mail or move to a larger plan in your control panel:\n"
           "https://my.northhost.example/plans\n\nNorthhost will never ask for your password by email.")

GENUINE = {
    "Gmail storage": email(
        "Google <no-reply@google.com>", "Your Gmail storage is 95% full",
        "Your account is almost out of storage. When it is full you can't send or receive emails in Gmail.\n"
        "Get more storage: https://one.google.com/storage\nSign in to manage your storage: "
        "https://accounts.google.com/", passed("google.com")),
    "Outlook storage": email(
        "Microsoft Outlook <no-reply@microsoft.com>", "Your mailbox is almost full",
        "Your mailbox is almost full. Sign in to free up space or get more storage: "
        "https://outlook.live.com/mail/options", passed("microsoft.com")),
    "hosting company": email(
        "Northhost <support@northhost.example>", "Mailbox info@jos-bakery.example is nearly full", HOSTING,
        passed("northhost.example")),
    "hosting company, checks not shown": email(
        "Northhost <support@northhost.example>", "Mailbox info@jos-bakery.example is nearly full", HOSTING),
    "hosting company, log in to your panel": email(
        "Northhost <support@northhost.example>", "Mailbox nearly full",
        "Hello Jo,\n\nYour mailbox info@jos-bakery.example is 91% full. Log in to your control panel to delete "
        "old mail or change your plan: https://my.northhost.example/login", passed("northhost.example")),
    "hosting company that never asks": email(
        "Northhost <support@northhost.example>", "Mailbox nearly full",
        "Hello Jo,\n\nYour mailbox info@jos-bakery.example is almost full. We will never ask you to confirm your "
        "password by email. Plans: https://my.northhost.example/plans", passed("northhost.example")),
    "hosting company's support team": email(
        "Support Team <support@northhost.example>", "Mailbox nearly full",
        "Hello Jo,\n\nYour mailbox info@jos-bakery.example is almost full. Log in to delete old mail: "
        "https://my.northhost.example/login\n\nThe Northhost team", passed("northhost.example")),
    "IT department's outside help desk": email(
        "IT Support <tickets@deskline.example>", "Your mailbox is almost full",
        "Your mailbox is 95% full. Sign in and empty your deleted items: https://outlook.office.com/mail/"),
    "sign-up email": email(
        "Fernway Market <accounts@fernway.example>", "Confirm your account",
        "Confirm your account to finish signing up: https://fernway.example/c/77\nNo email from us? Check your "
        "spam folder, or if your inbox is full, make some room.", passed("fernway.example")),
    "university IT": email(
        "Lakeside University IT <it-help@lakeside.example>", "Your mailbox is almost full",
        "Your mailbox is 96% full. Sign in to Outlook on the web and empty your deleted items: "
        "https://mail.lakeside.example/", passed("lakeside.example"), to="jo@lakeside.example"),
    "security blog on this scam": email(
        "Safe Inbox Weekly <news@safe-inbox.example>", "The mailbox full scam",
        "This week: the fake storage notice. The email says \"your mailbox is full, verify your password\" "
        "and links to a copy of a sign-in page. Never sign in from a link like that. Read more: "
        "https://safe-inbox.example/mailbox-full", passed("safe-inbox.example")),
    "company teaching its staff": email(
        "Harbour Training <courses@harbour-training.example>", "How to spot phishing",
        "Phishing emails often claim that your mailbox is full and ask you to confirm your password. Report "
        "them. Start the course: https://harbour-training.example/course"),
    "colleague asking for a resend": email(
        "Sam Lee <sam.lee@birch-design.example>", "Re: drawings",
        "Hi Jo, my mailbox was full so your last email bounced. Could you please resend the drawings? Or put "
        "them here: https://files.birch-design.example/drop\nSam"),
    "colleague who had to sign in again": email(
        "Sam Lee <sam.lee@birch-design.example>", "Re: drawings",
        "Sorry for the delay. My inbox was full and I had to sign in to webmail to clear it. Drawings are at "
        "https://files.birch-design.example/d/12\nSam"),
    "cloud storage receipt": email(
        "Cloudshelf <billing@cloudshelf.example>", "Your receipt",
        "Thanks for your payment of $2.99 for 100 GB of storage. Your plan renews on January 4. Log in to see "
        "your invoices: https://cloudshelf.example/account", passed("cloudshelf.example")),
    "cloud storage nearly full": email(
        "Cloudshelf <hello@cloudshelf.example>", "Your storage is almost full",
        "You have used 95% of your 5 GB of file storage. Sign in to get more space: "
        "https://cloudshelf.example/plans", passed("cloudshelf.example")),
    "password reset you asked for": email(
        "Fernway Market <accounts@fernway.example>", "Reset your password",
        "You asked to reset your password. Choose a new password here: https://fernway.example/reset/8812\n"
        "If this wasn't you, ignore this email.", passed("fernway.example")),
    "scam somebody passed on": email(
        "Priya Nair <priya.nair@gmail.com>", "Fwd: Mailbox full",
        "Is this one real?\n\n---------- Forwarded message ---------\n"
        "From: IT Support <support@mail-desk.example>\nSubject: Mailbox full\n\n"
        "Your mailbox is full. Verify your password within 24 hours: https://mail-desk.example/verify"),
    "scam somebody quotes": email(
        "Priya Nair <priya.nair@gmail.com>", "is this a scam?",
        "Hi Jo, I got an email that says \"your mailbox is full, verify your password\" with a link to "
        "https://mail-desk.example/verify. Is it a scam?"),
    "newsletter with both far apart": email(
        "Office Tips <tips@office-tips.example>", "Ten tips for a tidy week",
        "Tip 1: if your mailbox is full, sort it by size and delete the largest messages first. "
        + "Tip 2: plan your day before you open your email. Take a walk at lunch. " * 8
        + "Log in to read the rest: https://office-tips.example/ten", passed("office-tips.example")),
    "French hosting notice": email(
        "Hébergeur Nord <support@hebergeur-nord.example>", "Boîte mail presque pleine",
        "Votre boîte mail info@boulangerie.example est presque pleine. Supprimez d'anciens messages ou changez "
        "d'offre : https://hebergeur-nord.example/offres", passed("hebergeur-nord.example")),
}


def show(case):
    return case.score, [(f.title, f.weight) for f in case.findings if f.weight]


@pytest.mark.parametrize("name", SCAMS)
def test_a_full_mailbox_that_wants_your_password_gets_a_warning(name):
    case = scan(SCAMS[name], offline=True)
    assert case.score >= SUSPICIOUS_AT, show(case)


@pytest.mark.parametrize("name", GENUINE)
def test_a_real_notice_or_a_conversation_stays_clean(name):
    case = scan(GENUINE[name], offline=True)
    assert case.score < SUSPICIOUS_AT, show(case)
    assert FULL not in [f.title for f in case.findings], show(case)


@pytest.mark.parametrize("text", [
    "your mailbox is " * 12_500, "sign in " * 25_000, "verify your " * 16_667, "you have used 99% of " * 9_524,
    "messages " * 22_223, "a" * 200_000, " " * 200_000, "your mailbox is full " * 9_524])
def test_long_hostile_text_is_read_quickly(text):
    start = time.perf_counter()
    for pattern in (_MAILBOX_FULL, _MAILBOX_SIGN_IN):
        for _ in pattern.finditer(text):
            pass
    assert time.perf_counter() - start < 2

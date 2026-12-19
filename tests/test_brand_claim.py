"""A known brand in the sender's name or subject, sent from someone else's domain.

Covers a password manager alert sent from an unrelated domain, plus real mail from
the company and ordinary mail that must stay clean.

Every sender that isn't the brand uses a reserved domain (example, .example).
"""
import re

from threadline.scanner import MALICIOUS_AT, SUSPICIOUS_AT, scan

CLAIM = "Sender name doesn't match the address"
ALARM = "Fake security alert"
SUBJECT = "Says it is about a company that didn't send it"

PASSKEY_BODY = """Hi,

A new passkey was just added to your 1Password vault.

Device: Chrome on Windows 11
Location: Rotterdam, Netherlands
Time: Dec 17, 11:41 PM

Not you? Remove it now. Until you do, this device can open every
password in your vault.

Remove this passkey:
{link}

1Password Account Security
"""


def make_email(display, address, subject, body, domain=None, return_path=None, extra=""):
    domain = domain or address.rsplit("@", 1)[1]
    return (
        f"Return-Path: <{return_path or address}>\r\n"
        "Authentication-Results: mx.example.net;\r\n"
        f"\tspf=pass smtp.mailfrom={(return_path or address).rsplit('@', 1)[1]};\r\n"
        f"\tdkim=pass header.d={domain} header.s=sel1;\r\n"
        f"\tdmarc=pass (p=none) header.from={address.rsplit('@', 1)[1]}\r\n"
        f"From: {display} <{address}>\r\n"
        "To: you@example.net\r\n"
        f"Subject: {subject}\r\n"
        f"{extra}"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        f"{body}\r\n"
    )


def titles(case):
    return [f.title for f in case.findings]


def hacked_school(display="1Password Security"):
    return make_email(
        display, "it-helpdesk@harrowgate-college.example",
        "New passkey added to your 1Password vault",
        PASSKEY_BODY.format(link="https://harrowgate-college.example/~alumni/1password/remove-passkey"))


def test_a_1password_alert_from_a_hacked_school_is_a_likely_scam():
    case = scan(hacked_school(), offline=True)
    claim = next(f for f in case.findings if f.title == CLAIM)
    assert re.search(r"from harrowgate-college\.example, not 1password\.com\.", claim.detail)
    # The reason mentions the passing mail checks.
    assert "only proves harrowgate-college.example sent it" in claim.detail
    assert ALARM in titles(case)
    assert case.score >= MALICIOUS_AT, case.findings


def test_the_brand_name_alone_without_an_alert_is_still_a_warning():
    case = scan(make_email("1Password", "news@harrowgate-college.example", "Holiday hours",
                           "Our office is closed next week."), offline=True)
    assert CLAIM in titles(case) and ALARM not in titles(case)
    assert SUSPICIOUS_AT <= case.score < MALICIOUS_AT


def test_the_same_alert_from_1password_itself_is_clean():
    raw = make_email("1Password", "hello@1password.com",
                     "New passkey added to your 1Password vault",
                     PASSKEY_BODY.format(link="https://my.1password.com/profile/passkeys"))
    case = scan(raw, offline=True)
    assert CLAIM not in titles(case) and ALARM not in titles(case), case.findings
    assert case.score < SUSPICIOUS_AT


def test_the_same_alert_through_a_mailing_service_signed_by_1password_is_clean():
    # Real mail from the company, sent through its mailing service.
    raw = make_email("1Password", "no-reply@mail.sender.example",
                     "New passkey added to your 1Password vault",
                     PASSKEY_BODY.format(link="https://my.1password.com/profile/passkeys"),
                     domain="1password.com", return_path="bounces+123@em.sender.example")
    case = scan(raw, offline=True)
    assert CLAIM not in titles(case) and SUBJECT not in titles(case), case.findings
    assert case.score < SUSPICIOUS_AT


def test_a_newsletter_about_password_managers_is_clean():
    raw = make_email(
        "Weekly Security Digest", "editor@digest.example",
        "1Password, LastPass and Google: should you switch to passkeys?",
        "This week: 1Password and Bitwarden now let you sign in with a passkey, Google turns "
        "on two-factor for everyone, and Microsoft explains how to reset your password "
        "safely. Read the full story: https://digest.example/passkeys")
    case = scan(raw, offline=True)
    assert not {CLAIM, ALARM, SUBJECT} & set(titles(case)), case.findings
    assert case.score < SUSPICIOUS_AT


def test_a_forwarded_alert_from_a_person_is_not_a_claim():
    raw = make_email("Jane Doe", "jane@example.org",
                     "Fwd: New passkey added to your 1Password vault",
                     "Is this real? ---------- Forwarded message ---------\n"
                     + PASSKEY_BODY.format(link="https://my.1password.com/profile/passkeys"))
    case = scan(raw, offline=True)
    assert not {CLAIM, ALARM, SUBJECT} & set(titles(case)), case.findings


def test_people_and_words_that_contain_a_password_manager_are_not_claims():
    for display in ("Sam Keeper", "Zoo Keeper Team", "Goal Keeper Club"):
        case = scan(make_email(display, "club@example.com", "Password reset for the club site",
                               "Reset your password before Friday."), offline=True)
        assert CLAIM not in titles(case), (display, case.findings)


def test_other_password_managers_in_the_name_are_claims():
    for display in ("LastPass Security", "Bitwarden", "Dashlane Support", "NordPass",
                    "Keeper Security"):
        case = scan(make_email(display, "alerts@example.com", "New sign-in to your vault",
                               "A new device signed in. Not you? Lock your vault."), offline=True)
        assert CLAIM in titles(case) and ALARM in titles(case), (display, case.findings)
        assert case.score >= MALICIOUS_AT


def test_a_brand_in_the_subject_under_an_office_name_is_a_small_warning():
    # A company named only in the subject.
    raw = make_email("Account Security", "it-office@harrowgate-college.example",
                     "New sign-in to your Microsoft account",
                     "We noticed a new sign-in. Review it here: "
                     "https://harrowgate-college.example/review")
    case = scan(raw, offline=True)
    found = [f for f in case.findings if f.title == SUBJECT]
    assert found, case.findings
    assert case.score < SUSPICIOUS_AT, case.findings
    assert "not a Microsoft address" in found[0].detail


def test_a_brand_in_the_subject_with_a_link_elsewhere_is_suspicious():
    # A company named in the subject, with a link to another site.
    raw = make_email("Account Security", "it-office@harrowgate-college.example",
                     "New sign-in to your Microsoft account",
                     "We noticed a new sign-in. If this wasn't you, verify your account now: "
                     "https://account-review.example/verify")
    case = scan(raw, offline=True)
    assert SUBJECT in titles(case)
    assert case.score >= SUSPICIOUS_AT, case.findings


def test_a_subject_without_an_account_alert_is_not_a_claim():
    raw = make_email("IT Office", "it-office@harrowgate-college.example",
                     "Microsoft Teams training on Friday",
                     "Bring a laptop to room 204.")
    assert SUBJECT not in titles(scan(raw, offline=True))


def test_a_blog_post_about_passkeys_under_an_office_name_is_clean():
    raw = make_email("Account Updates", "news@blog.example", "Why we love 1Password passkeys",
                     "1Password now supports passkeys. Here is how we set them up.")
    case = scan(raw, offline=True)
    assert not {CLAIM, ALARM, SUBJECT} & set(titles(case)), case.findings


def test_a_reply_about_an_alert_is_not_a_claim():
    raw = make_email("IT Office", "it-office@harrowgate-college.example",
                     "Re: New sign-in to your Microsoft account",
                     "Thanks, that sign-in was me.")
    assert SUBJECT not in titles(scan(raw, offline=True))


def test_a_brand_name_with_an_alert_word_deep_in_the_body_is_only_the_name_warning():
    raw = make_email("PayPal", "mail@shop.example", "Your order has shipped",
                     "Thanks for your order. It ships today.\n\n"
                     "Tip: you can reset your password any time from your profile.")
    case = scan(raw, offline=True)
    assert CLAIM in titles(case) and ALARM not in titles(case), case.findings


def test_lastpass_mail_from_its_parent_company_is_not_a_claim():
    raw = make_email("LastPass", "no-reply@logmein.com", "New sign-in to your vault",
                     "A new device signed in. Not you? Lock your vault.")
    case = scan(raw, offline=True)
    assert CLAIM not in titles(case) and ALARM not in titles(case), case.findings

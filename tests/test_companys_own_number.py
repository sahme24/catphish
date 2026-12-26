"""An email in a screenshot that wants you to call. The number a company prints on its own site is
nothing to warn about, a stranger's number is. All messages are invented, the companies' numbers are real."""

import pytest

from test_email_neighbours import APPS, _scores, _words
from threadline.stories import is_account_page

LOOKS = APPS | {"words": _words}
STRANGER = "1-888-555-0141"

# The company, its address, the subject, its number, the message.
CALLS = [
    ("TD", "alerts@td.com", "Your card", "1-866-222-3456",
     "Dear customer,\nWe placed a hold on your TD card after a charge of $642.19. Call us at {} to tell us if it was you."),
    ("Netflix", "info@account.netflix.com", "Your membership is on hold", "1-844-505-2993",
     "Dear customer,\nYour last payment was declined and your Netflix membership is on hold. Call {} to sort it out."),
    ("Norton", "no-reply@norton.com", "Your renewal", "1-833-344-2846",
     "Dear customer,\nYour Norton 360 plan was renewed today for $389.99. If you did not authorize this charge, call {} within 24 hours."),
    ("PayPal", "service@paypal.com", "You sent a payment", "1-888-221-1161",
     "Dear customer,\nYou sent $499.99 to Coinbase. If you did not make this payment, call us at {}."),
    ("Desjardins", "avis@desjardins.com", "Votre carte", "1-800-224-7737",
     "Cher membre,\nNous avons bloqu\u00e9 votre carte Desjardins apr\u00e8s un achat de 642,19 $. Appelez le {} pour confirmer vos transactions."),
    ("Meridian", "alerts@meridiancu.ca", "Your debit card", "1-866-592-2226",
     "Dear member,\nWe blocked a purchase of $389.99 on your Meridian card. Speak to our fraud team at {} to approve or cancel it."),
]


@pytest.mark.parametrize("name, address, subject, number, message", CALLS, ids=lambda part: part if part in dict.fromkeys(c[0] for c in CALLS) else "")
def test_whose_number_it_is_decides(name, address, subject, number, message):
    own = _scores(LOOKS, (name, address, subject, message.format(number)))
    assert max(own.values()) < 20, own
    strange = _scores(APPS, (name, "alerts@card-notices.example", subject, message.format(STRANGER)))
    assert min(strange.values()) >= 20, strange


# The company's own number or link stands in all of these, and what they want from you is something else.
NOT_CALMED = [
    ("Netflix", "help@nflx-account.example", "On hold",
     "Dear customer,\nWe're having some trouble with your payment details.\nUPDATE ACCOUNT NOW\nQuestions? Call 1-844-505-2993"),
    ("TD", "alerts@td-notices.example", "Another number",
     "Dear customer,\nWe placed a hold on your TD card after a charge of $642.19. Call us at 1-888-555-0141 to tell us if it was you. https://www.td.com/ca/en/personal-banking"),
    ("TD", "alerts@td-notices.example", "Another link",
     "Dear customer,\nWe placed a hold on your TD card. Confirm your card here: https://td-card-check.example/unlock or call 1-866-222-3456."),
    ("PayPal", "service@pp-notices.example", "By reply",
     "Dear customer,\nYou sent $499.99 to Coinbase. If you did not make this payment, reply to this email with your card number and PIN, or call 1-888-221-1161."),
    ("Norton", "billing@nrtn-plan.example", "Two numbers",
     "Dear customer,\nYour Norton 360 plan was renewed today for $389.99. To cancel, call our refund desk at 1-888-555-0141. Norton's main line 1-833-344-2846 can't cancel this order."),
]


@pytest.mark.parametrize("email", NOT_CALMED, ids=lambda email: email[2])
def test_the_real_number_excuses_nothing_else(email):
    scores = _scores(APPS, email)
    assert min(scores.values()) >= 20, scores


@pytest.mark.parametrize("url, own", [
    ("https://github.com/password_reset/abc123?token=1", True), ("https://github.com/settings/security", True), ("https://github.com/login?return_to=%2F", True),
    ("https://github.com/users/jreyes/emails/4471/confirm_verification/ab", True), ("https://gitlab.com/users/password/edit?reset_password_token=x", True),
    ("https://github.com/login/oauth/authorize?client_id=abc123", False), ("https://github.com/login/device", False), ("https://github.com/settings-help/account", False),
    ("https://github.com/jreyes/settings", False), ("https://github.com.password-reset.example/settings", False), ("https://gitlab.com/users/jreyes", False),
    ("https://notgithub.com/settings", False)])
def test_your_account_page_on_a_site_for_everybody(url, own):
    """Anybody can have a page on GitHub. The ones for your own account are GitHub's."""
    assert is_account_page(url) is own

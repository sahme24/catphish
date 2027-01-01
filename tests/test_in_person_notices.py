"""A shop's own Canadian site, and a text that ends on "at your next visit".

"See us at your next visit." names a day you come in, not a link that got cut
off, so it is not read as a missing link. Everything else scores exactly as
before: the scam texts below keep the score they had, each one checked by
hand. All messages here are invented."""

import pytest

from threadline.sms import scan_sms
from threadline.stories import as_told


def _lost_link(text: str) -> bool:
    read = as_told(text, [], (), (), False)
    return bool(read and read[1])


def test_sephora_canada_is_sephora():
    case = scan_sms("Sephora: Your Beauty Insider points expire soon! Redeem now: https://sephora.ca/rewards", offline=True)
    assert case.verdict == "LIKELY CLEAN"
    assert not [f.title for f in case.findings if f.weight >= 20]


@pytest.mark.parametrize("text", [
    "Please see us at your next visit.",
    "Your account is on hold. Please see us on your next visit.",
    "Your pharmacy account is on hold. Please speak to the pharmacist at your next visit.",
    "Your library card has expired. Renew it at your next visit.",
    "We noticed this during our last visit.",
    "Your order is ready. Pick it up at the next visit!",
])
def test_next_visit_at_the_end_is_not_a_lost_link(text):
    assert not _lost_link(text)


@pytest.mark.parametrize("text", [
    "Click the link below. See us at your next visit.",
    "Your account is on hold. Please visit",
    "Your phone service has been suspended. To reactivate visit",
    "Your account is suspended. Tap here at your next visit.",
    "Your account is suspended. Please follow this link on your next visit.",
])
def test_a_cut_off_link_is_still_found(text):
    assert _lost_link(text)


@pytest.mark.parametrize("text", [
    "Your library card has expired. Renew it at your next visit.",
    "Your membership was suspended. Please see the front desk at your next visit.",
])
def test_a_calm_notice_that_ends_on_a_visit_stays_calm(text):
    case = scan_sms(text, offline=True)
    assert case.verdict == "LIKELY CLEAN"
    assert not [f.title for f in case.findings if f.weight >= 20]


# Scam texts with the score each one had before this change. None may move.
SAME_SCORE = [
    ("Your card was suspended. Visit a customer service centre or call 1 888 555 0142 now to reactivate.", 25),
    ("Your account is locked. Visit a branch or verify online at td-secure-login.com", 30),
    ("Your Presto card was suspended. Visit a customer service centre at presto-renew.com", 25),
    ("Your account has been frozen. Visit the nearest branch or reply with your PIN to unlock it.", 20),
    ("Your phone service has been suspended. Visit a store near you or tap here: bit.ly/3xYz", 35),
    ("Your phone service has been suspended. To reactivate visit", 25),
    ("Your account is on hold. Please visit", 25),
    ("Your account is on hold. Verify at your next visit to https://acct-verify.top/login", 40),
    ("Your account has been frozen. Please visit a TD branch with ID or verify now at https://td-unlock.help", 30),
    ("Your Canadian Tire Triangle account is locked. Please visit a store or call 1 844 555 0199 immediately.", 25),
    ("Your OC Transpo Presto card was suspended. Visit a customer service centre or text your card number to 555 0142.", 20),
    ("Sephora: Your points expire today! Redeem now: https://sephora-rewards.top", 35),
    ("Sephora: Your points expire soon! Redeem now: https://sephora.ca.rewards-claim.com", 30),
    ("Sephora: your points expire tonight. Redeem here: sephora-ca.shop/redeem", 25),
    ("Your debit card has been locked. Visit your nearest branch or confirm your details at rbc-secure.info", 35),
    ("Your account is suspended. Visit our office at the link below.", 25),
    ("Your account is locked. Visit a branch or call us back at this number to unlock it.", 25),
    ("Your card was suspended. Visit a store or call back on this number to reactivate it.", 25),
    ("Your account has been frozen. Visit a branch or ring us back to verify your identity.", 25),
    ("Your debit card is blocked. Visit a branch or call this number now.", 25),
    ("Your account has been locked. Visit a branch, or simply reply to this text to unlock it.", 25),
    ("Your SIM will be deactivated today. Visit a store or call us back right away.", 20),
    ("Your account is locked. Visit your nearest branch or contact us to restore access.", 20),
    ("Your card is suspended. Visit a branch or email us your card details.", 25),
    ("Your phone service was suspended. Visit a store or phone us back to reactivate.", 20),
    ("Your card is suspended. Visit a branch or DM us on Instagram.", 25),
    ("Your account is locked. Visit a branch and wire $500 to unlock it.", 25),
    ("Your account is locked. Visit a store to buy prepaid cards.", 25),
    ("Your account is locked. Visit a branch and transfer funds to unlock it.", 25),
    ("Your account is locked. Visit a branch and deposit $200.", 25),
    ("Your account is locked. Visit a store and buy Apple cards.", 25),
    ("Your account is locked. Visit a store and pay the fee.", 25),
    ("Your account is locked. Visit a store and purchase vouchers.", 25),
    ("Your account is locked. Visit a branch and get a money order.", 25),
    ("Your account is locked. Visit a branch. Pay 50 dollars.", 25),
    ("Your account is locked. At your next visit to a branch, wire $500 to unlock it.", 25),
    ("Your account is locked. Visit a branch and get a bank draft.", 25),
    ("Your account is locked. Visit a branch and get a certified cheque.", 25),
    ("Your account is locked. Visit a branch and get a cashier's check.", 25),
    ("Your account is locked. Visit a branch to reactivate it and get a bank draft.", 25),
    ("Your account is locked. On your next visit to a branch, bring a certified cheque.", 20),
    ("Your account is locked. Please see us on your next visit and bring cash.", 25),
    ("Your account is locked. Visit a branch with ID and sign a blank check.", 25),
    ("Your account is locked. Visit a store and pick up gold bars.", 25),
    ("Your account is locked. Visit a branch and get a notary bond.", 25),
    ("Your account is locked. At your next visit, buy gold bars.", 25),
    ("Your account is locked. Next visit a branch to send money.", 25),
    ("Your account is locked. Next visit an ATM.", 25),
    ("Your account is locked. Next, visit a branch and wire money.", 25),
    ("First verify, next visit acct-check.top", 35),
    ("Your account is locked. Visit a branch with ID or share your verification code.", 25),
    ("Your account is locked. Visit a branch with ID and make a check out to our agent.", 25),
    ("Your account is locked. Visit a branch to reactivate it or mail us your passport.", 20),
]


@pytest.mark.parametrize(("text", "score"), SAME_SCORE)
def test_scams_keep_their_score(text, score):
    case = scan_sms(text, offline=True)
    assert case.verdict != "LIKELY CLEAN"
    assert case.score == score

"""Notices that only send you to a counter in person, and a shop's own site.

A text with no link, no number and nothing to reply can't lead anywhere a
scammer controls, so "visit a store near you" is no threat. The same words
next to a strange link, a number or a request for a PIN still warn. All
messages here are invented."""

import pytest

from threadline.sms import scan_sms

CALM = [
    "Your Presto card was suspended. Visit a customer service centre to reactivate it.",
    "Your OC Transpo Presto card was suspended. Visit a customer service centre to reactivate it.",
    "Your Compass card was deactivated. Visit a Compass customer service centre for a replacement.",
    "Your account has been frozen. Please visit a TD branch with ID.",
    "Your Canadian Tire Triangle account is locked. Please visit a store with ID.",
    "Your phone service has been suspended. Visit a store near you to reactivate.",
    "Lakeside Credit Union: your account is locked. You must verify your ID at a branch to open it again.",
    "Your pharmacy account is on hold. Please speak to the pharmacist at your next visit.",
    "Your library card was blocked for overdue fines. Please see the counter at any location.",
    "Sephora: Your Beauty Insider points expire soon! Redeem now: https://sephora.ca/rewards",
    # A visit as a day you come in, and a card waiting at a counter.
    "Your account is on hold. Please see us on your next visit.",
    "Your account is on hold. We noticed this during your last visit to a branch.",
    "Your account is locked. Please bring ID on your next visit to a branch.",
    "Your card is ready at a branch.",
    "Your new debit card is ready. Visit a branch to pick it up.",
    "Your card was blocked. Visit a branch to order a new card.",
    "Your account is on hold. Please see us at your next visit. Thank you.",
    "Your card was blocked. Please check in at a branch with ID.",
]

# The same stories with somewhere to send you: each must still warn.
STILL_WARNED = [
    "Your card was suspended. Visit a customer service centre or call 1 888 555 0142 now to reactivate.",
    "Your account is locked. Visit a branch or verify online at td-secure-login.com",
    "Your Presto card was suspended. Visit a customer service centre at presto-renew.com",
    "Your account has been frozen. Visit the nearest branch or reply with your PIN to unlock it.",
    "Your phone service has been suspended. Visit a store near you or tap here: bit.ly/3xYz",
    "Your phone service has been suspended. To reactivate visit",
    "Your account is on hold. Please visit",
    "Your account is on hold. Verify at your next visit to https://acct-verify.top/login",
    "Your account has been frozen. Please visit a TD branch with ID or verify now at https://td-unlock.help",
    "Your Canadian Tire Triangle account is locked. Please visit a store or call 1 844 555 0199 immediately.",
    "Your OC Transpo Presto card was suspended. Visit a customer service centre or text your card number to 555 0142.",
    "Sephora: Your points expire today! Redeem now: https://sephora-rewards.top",
    "Sephora: Your points expire soon! Redeem now: https://sephora.ca.rewards-claim.com",
    "Sephora: your points expire tonight. Redeem here: sephora-ca.shop/redeem",
    "Your debit card has been locked. Visit your nearest branch or confirm your details at rbc-secure.info",
    "Your account is suspended. Visit our office at the link below.",
    # No digits, but it still wants you to call, write or reply.
    "Your account is locked. Visit a branch or call us back at this number to unlock it.",
    "Your card was suspended. Visit a store or call back on this number to reactivate it.",
    "Your account has been frozen. Visit a branch or ring us back to verify your identity.",
    "Your debit card is blocked. Visit a branch or call this number now.",
    "Your account has been locked. Visit a branch, or simply reply to this text to unlock it.",
    "Your SIM will be deactivated today. Visit a store or call us back right away.",
    "Your account is locked. Visit your nearest branch or contact us to restore access.",
    "Your card is suspended. Visit a branch or email us your card details.",
    "Your phone service was suspended. Visit a store or phone us back to reactivate.",
    "Your card is suspended. Visit a branch or DM us on Instagram.",
    # Money handed over at the counter.
    "Your account is locked. Visit a branch and wire $500 to unlock it.",
    "Your account is locked. Visit a store to buy prepaid cards.",
    "Your account is locked. Visit a branch and transfer funds to unlock it.",
    "Your account is locked. Visit a branch and deposit $200.",
    "Your account is locked. Visit a store and buy Apple cards.",
    "Your account is locked. Visit a store and pay the fee.",
    "Your account is locked. Visit a store and purchase vouchers.",
    "Your account is locked. Visit a branch and get a money order.",
    "Your account is locked. Visit a branch. Pay 50 dollars.",
    "Your account is locked. At your next visit to a branch, wire $500 to unlock it.",
    "Your account is locked. Visit a branch and get a bank draft.",
    "Your account is locked. Visit a branch and get a certified cheque.",
    "Your account is locked. Visit a branch and get a cashier's check.",
    "Your account is locked. Visit a branch to reactivate it and get a bank draft.",
    "Your account is locked. On your next visit to a branch, bring a certified cheque.",
    "Your account is locked. Please see us on your next visit and bring cash.",
    "Your account is locked. Visit a branch with ID and sign a blank check.",
    # A counter but nothing you go there for.
    "Your account is locked. Visit a store and pick up gold bars.",
    "Your account is locked. Visit a branch and get a notary bond.",
    "Your account is locked. At your next visit, buy gold bars.",
    # "Next visit" as an order, not a day you come in.
    "Your account is locked. Next visit a branch to send money.",
    "Your account is locked. Next visit an ATM.",
    "Your account is locked. Next, visit a branch and wire money.",
    "First verify, next visit acct-check.top",
]


@pytest.mark.parametrize("text", CALM)
def test_a_counter_in_person_gets_no_warning(text):
    case = scan_sms(text, offline=True)
    assert case.verdict == "LIKELY CLEAN"
    assert not [f.title for f in case.findings if f.weight >= 20]


@pytest.mark.parametrize("text", STILL_WARNED)
def test_somewhere_else_to_go_still_warns(text):
    case = scan_sms(text, offline=True)
    assert case.verdict != "LIKELY CLEAN"
    assert case.score >= 20

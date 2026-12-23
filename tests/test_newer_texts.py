"""The newer text checks as a person meets them, through the whole scan: advice about
scams, lines that must not hide a scam, and the honest text next door.
All messages here are invented."""

import pytest

from threadline.sms import _own_words, scan_sms

from growth import growth

HONEST = [
    # A bank, the police or a friend who warns you about the scam itself.
    "Oak Bank fraud tip: police will never say a warrant is out for your arrest or ask you to pay in bitcoin.",
    "Scam alert from Halton Police: callers claiming there is a warrant for your arrest and asking for gift cards are frauds. Hang up.",
    "The CRA will never text to say you will be arrested or ask for gift cards.",
    "CRA reminder: we will never threaten that you will be arrested. If you get such a call, hang up and call us right away.",
    "CRA: We will never ask you to provide banking information by text or email.",
    "Service Canada: Do not provide your banking information to callers. We will never text you for it.",
    "IRS: We do not text. Never enter payment details from a text message.",
    "Oak Bank: Beware of the grandparent scam. If someone says your granddaughter is in jail and needs money for a lawyer, "
    "or asks you to send $2,000, hang up.",
    "Police warning: a caller may say your grandson has been arrested and ask you to send $5000 for bail. Do not pay.",
    "Did you get one of those calls saying you will be arrested? Mom got one asking for bitcoin, so be careful",
    # A recruiter with a real job, or a real wage.
    "Hi Sam, Priya from Oak Staffing here. We have a remote accounting role at $70k and your background fits. Would you like more details?",
    "Hi Jordan, I reviewed your background for a remote developer position. Would you be open to a quick chat to hear more?",
    # A power company with a date.
    "Oak Power: Your electricity service will be disconnected on Jan 12, 8am to 5pm, for an unpaid balance of $312. Call 1-833-555-0142 "
    "to arrange payment.",
    "Oak Power: Your power will be disconnected tomorrow after 5pm due to an overdue balance. Please call 1-888-555-0142.",
    # A balance, and an account you open yourself.
    "School lunch: Ava's account has $2.10. Activate your account on the parent portal to top up.",
    "Your student account has $14.00 left. Activate your account at the front desk before Friday.",
    "To accept your refund of $45, please visit our front desk with your receipt.",
    # A shop with a short name, and an IT desk.
    "Fernway: Your order was returned to our warehouse because the address is incomplete. Please update your address in your account.",
    "Oakville Schools IT: Your Google password was changed. If this wasn't you, call us at 613-555-0142.",
    "Acme IT: your Microsoft password was reset today. Didn't request this? Call 519-555-0133.",
    # Trouble that costs money, but nobody is under arrest.
    "Dad I'm at the police station, they got the guy who took my bike! I need $40 for a cab home, don't tell mom I left it unlocked",
    "I got my fingerprints done at the police station. It was $50, can you e-transfer $50? Lawyer needs them for immigration",
    "Our youth group is doing the lock-up fundraiser! I'm in jail until I raise bail. Send $20 to the church by e-transfer",
    "I was in custody court all morning for the kids. I need $2,000 more for the lawyer. Can you lend me some?",
    "I'm in jail lol, escape room downtown. Need $25 each, pay me back for the gift cards later",
    # The office's own site.
    "Service Canada: submit your direct deposit information at canada.ca/direct-deposit before Jan 15.",
    "CRA: we received your refund verification request. See the status at canada.ca/taxes",
    # A ticket from a city that also names your licence.
    "City of Oakfield infraction notice: pay your parking ticket at city hall or your driver's licence can't be renewed and may be suspended.",
]

SCAMS = [
    "Grandma it's me, I'm in jail and I need money for bail. Please don't tell mom and dad",
    "Im in jail nana need 2k for bail dont tell mom",
    "I am in jail. Send 2000 for my lawyer. Don't tell mom.",
    "Grandpa I'm locked up and need $3000 for bail. Don't tell mom",
    "I got into a car accident and I'm being held by police. I need $2000 bail. Don't tell dad",
    "Your son is in police custody after an accident. He needs $4,000 for bail immediately",
    "Your grandson has been arrested. To post bail call attorney James at 514-555-0199",
    "I'm in jail. The bail is three thousand dollars. Don't tell dad please",
    "I am currently detained at the airport. I need $1,800 for a lawyer, tell no one",
    "I'm at the police station, I need $1500 CAD for bail, please don't tell anyone",
    "I'm in a meeting can't take calls, I need you to pick up some Apple gift cards",
    # The same scam with a line in it that sounds harmless.
    "Your account has $5,000. Register now. Reply STOP to opt out.",
    "Your account has $5,000. Register now. Msg & data rates may apply.",
    "Customer Care Team: Your package is on hold at our warehouse due to an incorrect address. Please update your address.",
    "There is a warrant for your arrest. Call us now or pay with gift cards. We will never ask for your password.",
    "Grandma I'm in jail, I need $2000 for my lawyer. If anyone asks, say nothing. Never share this.",
    "We will never ask twice, there is a warrant for your arrest, call 613-555-0142 now",
    # And with an official site next to it, which nobody vouches for.
    "Grandma I'm in jail, please send $2000 for bail. Don't tell anyone. www.canada.ca",
    "This is Officer Daniels. There is a warrant for your arrest. Pay with gift cards today. Info: www.rcmp-grc.gc.ca",
    "Hi mom, my phone broke, this is my new number. Can you send $900 today? www.canada.ca",
]


@pytest.mark.parametrize("text", HONEST)
def test_an_honest_text_gets_no_warning(text):
    assert [f.title for f in scan_sms(text, offline=True).findings if f.weight >= 20] == []


@pytest.mark.parametrize("text", SCAMS)
def test_the_scam_next_door_does(text):
    assert scan_sms(text, offline=True).score >= 20


def test_a_tip_is_left_out_but_not_what_stands_around_it():
    assert _own_words("Pay now. We will never ask for your PIN. Call us.") == "Pay now. Call us."
    assert _own_words("Pay now. Reply STOP to opt out.") == "Pay now."


@pytest.mark.parametrize("part", ["if someone ", "police will ", "we never ask ", "a. ", "callers ", "reply stop ", "msg and data "])
def test_reading_the_tips_stays_quick(part):
    assert growth(_own_words, part * (240 // len(part)), part * (1920 // len(part))) < 6

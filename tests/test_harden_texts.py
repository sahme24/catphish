"""One ordinary line next to a scam must not take its warning away, and the honest twins stay quiet."""

import textwrap
import time

import pytest

from test_email_stories import email
from threadline import friendly
from threadline.scanner import scan
from threadline.sms import _own_words, scan_sms
from threadline.stories import _PASSED_ON, _about_its_site, at_a_start, pieces, sentences, unwrap
from threadline.text_offers import _NEW_NUMBER

BAIL = "This is attorney Lee Birch. Your nephew has been arrested. Bail is $6,000, tell nobody"
NUMBER = "Mum it's urgent, this is my new number"
PAYPAL = "PayPal: your account was logged in from a new phone in Regina. If not you, call 613 555 0142 now"
BROKEN = "Mom my phone fell in the pool and is dead! Text my new number 613 555 0142"
CARD = "Your card was blocked after 3 wrong PIN tries. Call 613 555 0142 now to unlock it."
DRAW = "Your number was picked in our winter draw! Call 613 555 0142 to collect your car"
CUSTOMS = "Your parcel is stuck at customs, pay the $2.10 duty at https://k7m2.info/a9"
CHAT = "We had a quiet week at the cottage and the lake was calm. "


def score(text):
    return scan_sms(text, offline=True).score


# --- 1. Tips -------------------------------------------------------------------

@pytest.mark.parametrize("tip", ["Never give your code to strangers", "We never ask for your password.", "Scammers pretend to be your bank"])
@pytest.mark.parametrize("scam", [BAIL, NUMBER])
def test_a_tip_excuses_only_itself(scam, tip):
    # Glued on without a full stop, on its own line, and in front.
    for text in (f"{scam} {tip}", f"{scam}\n{tip}", f"{tip}\n{scam}"):
        assert score(text) >= 20, text


@pytest.mark.parametrize("scam", ["your grandson was arrested tonight and needs $5,000 bail", "mum this is my new number, I need $900 today",
                                  "and your nephew has been arrested. Bail is $6,000, tell nobody"])
def test_a_tip_ends_where_the_sender_goes_on_after_a_comma(scam):
    for tip in ("Never send money to strangers", "We never ask for your password"):
        assert score(f"{tip}, {scam}") >= 20, tip


def test_what_scammers_say_stays_their_words():
    assert score("Scammers say your grandson was arrested, your bail is $5,000 and a courier is on the way") < 20
    assert _own_words("Never pay a caller, a courier or a stranger") == ""


def test_a_tip_goes_to_the_end_of_its_sentence():
    assert _own_words("Pay today We will never ask you to read out a code. Call us") == "Pay today. Call us"
    assert _own_words("Reply STOP to opt out Mum it's me") == "Mum it's me"


@pytest.mark.parametrize("text", [
    "We will never ask you to reply with a code to stop a transfer.",
    "If someone texts you saying mom I'm in jail and need bail money, call the police.",
    "Desjardins ne vous demandera jamais votre NIP. Si un fraudeur vous écrit: donnez-nous votre NIP, effacez le texto",
])
def test_a_real_tip_stays_quiet(text):
    assert score(text) < 20


def test_french_advice_excuses_only_its_own_sentence():
    scam = "Maman, voici mon nouveau numéro. J'ai besoin de 850 $ aujourd'hui."
    assert score(scam) >= 20
    assert score(f"{scam} Ne donnez jamais votre code.") >= 20


# --- 2. Official links -----------------------------------------------------------

@pytest.mark.parametrize("scam", [CARD, PAYPAL, DRAW, BROKEN])
@pytest.mark.parametrize("link", ["https://www.ontario.ca", "https://docs.google.com/d/a1", "Ontario https://www.ontario.ca",
                                  "https://www.afterpay.com", "https://www.scotiabank.com"])
def test_somebody_elses_official_link_excuses_nothing(scam, link):
    assert score(f"{scam} See {link}") >= 20
    assert score(f"{link} {scam}") >= 20


@pytest.mark.parametrize("text", [
    "Rogers: your bill of $80 is overdue. Pay at https://www.rogers.com or call 1-888-764-3771.",
    "RBC: a purchase of $64 was made on your card. If this was not you, call 1-800-769-2511 or visit https://www.rbcroyalbank.com",
    "Purolator: we could not deliver your parcel. Call 1-888-744-7123 or see https://www.purolator.com",
    "Service Canada: your passport is ready for pickup. Questions? Call 1-800-567-6868 or visit https://www.canada.ca",
    "Royal Bank: your card has been blocked. Call 1-800-769-2555 to unblock it. https://www.rbc.com",
    "Bank of Montreal: your card has been blocked. Call 1-877-225-5266 to unblock it. https://www.bmo.com",
    "Dr. Lee's office: your OHIP card on file has expired. Please call 613-555-0142. Renew at https://www.ontario.ca/page/health-cards",
    "Scam alert: texts say you have unpaid tolls and your licence will be suspended. Do not click. https://ottawa.ca/scams",
])
def test_a_company_with_its_own_link_and_number_stays_quiet(text):
    assert score(text) < 20


# People know a company by other names than its address does.
@pytest.mark.parametrize("text, host", [
    ("Royal Bank of Canada: your card", "rbcroyalbank.com"), ("Canadian Imperial Bank: your card", "cibc.com"), ("National Bank: your card", "nbc.ca"),
    ("TD Insurance: your policy", "tdinsurance.com"), ("Sun Life: your claim", "mysunlife.ca"), ("Enbridge: your bill", "enbridgegas.com"),
    ("your rogers bill is overdue", "rogers.com"), ("YOUR ROGERS BILL IS OVERDUE", "rogers.com"), ("Your Discover card is locked", "discover.com"),
    ("AT&T: your bill", "att.com"), ("H&M: your order", "hm.com"), ("Next: your order is late", "next.co.uk"), ("Toronto District School Board: closed", "tdsb.on.ca"),
    ("City of Ottawa: your tax bill", "ottawa.ca"), ("Ministry of Transportation: your plate", "ontario.ca"), ("BC Services Card: your visit", "www2.gov.bc.ca"),
    ("DVLA: your tax is due", "www.gov.uk"), ("Halifax: your card ending 1234", "halifax.co.uk"), ("City of Halifax: parking", "halifax.ca"),
])
def test_a_text_names_the_company_behind_the_link(text, host):
    assert _about_its_site(text, [host])


@pytest.mark.parametrize("text, host", [
    ("A purchase of $1,299 is pending", "chase.com"), ("After 3 wrong tries your card is locked", "afterpay.com"), ("Your next order is late", "next.co.uk"),
    ("Ring us today", "ring.com"), ("Hello, your card is locked", "hellofresh.ca"), ("Home delivery failed", "homedepot.com"), ("Bank help: your card", "scotiabank.com"),
    ("Your card is locked. Ontario", "ontario.ca"), ("Ottawa info", "ottawa.ca"), ("Mum my phone broke, this is my new number", "mun.ca"),
])
def test_an_everyday_word_or_a_place_names_no_company(text, host):
    assert not _about_its_site(text, [host])


@pytest.mark.parametrize("link", ["", "https://k7m2.info/a9", "https://www.ontario.ca", "Ontario https://www.ontario.ca"])
def test_a_warrant_you_can_settle_by_phone_is_a_warning_next_to_any_link(link):
    assert score(f"There is a warrant for your arrest. Call 613 555 0142 to settle it. {link}") >= 20


def test_the_link_itself_does_not_name_the_company():
    assert _about_its_site("Rogers: your bill is ready", ["www.rogers.com"])
    assert not _about_its_site("Your bill is ready https://www.rogers.com/pay", ["www.rogers.com"])
    assert not _about_its_site("Not you? Reach our team on 613 555 0142", ["www.ontario.ca"])
    assert not _about_its_site("Google Docs: your bill is ready", ["docs.google.com"])


# --- 3. Forwarded emails -----------------------------------------------------------

RECEIPT = ("Your subscription has been auto-renewed for $349.99. If you did not authorize this, "
           "call our support team at 1-888-555-0123.")
MAILBOX = "Your mailbox is full. Verify your password within 24 hours: https://mail-desk.example/verify"
SAM_WROTE = "On Mon, Dec 14, 2026 at 3:14 PM Sam Lee <sam.lee@gmail.com> wrote:"


def mail_score(sender, body, subject="Notice"):
    return scan(email(sender, subject, body), offline=True).score


@pytest.mark.parametrize("sender, body", [("Norton Billing <nb7731@gmail.com>", RECEIPT), ("IT Support <support@mail-desk.example>", MAILBOX)])
def test_a_forwarded_line_switches_nothing_off(sender, body):
    assert mail_score(sender, body) >= 20
    for marker in ("---------- Forwarded message ----------", "Begin forwarded message:", "On Friday at noon Sam wrote:", SAM_WROTE):
        assert mail_score(sender, f"{marker}\n\n{body}") >= 20, marker
        assert mail_score(sender, f"{body}\n\n{marker}") >= 20, marker


def test_words_under_real_forward_lines_still_count():
    heads = "---------- Forwarded message ---------\nFrom: Sam Lee <sam.lee@gmail.com>\nDate: Mon, Dec 14, 2026\nSubject: Hi\n\n"
    assert mail_score("IT Support <support@mail-desk.example>", heads + MAILBOX) >= 20
    assert mail_score("Norton Billing <nb7731@gmail.com>", heads + RECEIPT) >= 20
    assert mail_score("Norton Billing <nb7731@gmail.com>", heads.replace(" <sam.lee@gmail.com>", "") + RECEIPT) >= 20


def test_an_answer_to_somebodys_real_receipt_stays_quiet():
    body = ("Thanks, I will file it.\n\nOn Mon, Dec 14, 2026 at 3:14 PM Apple <no_reply@email.apple.com> wrote:\n"
            "> Your purchase was completed. $4.99.\n> If you did not authorize this purchase, call 1-800-555-0136.")
    assert mail_score("Jo Park <jo.park@gmail.com>", body, "Re: Your receipt") < 20


@pytest.mark.parametrize("marker", [
    "---------- Forwarded message ---------\nFrom: A <a@b.example>\nDate: Mon\nSubject: x\n",
    "-----Original Message-----\nFrom: A\nSent: Monday\nTo: B\n", "Begin forwarded message:\n\nFrom: A\nSubject: x\n",
    "-----Message d'origine-----\nDe : A\nEnvoyé : lundi\n", SAM_WROTE, "Le lun. 14 déc. 2026 à 15:14, Sam Lee a écrit :",
])
def test_what_mail_programs_write_is_still_a_forward(marker):
    assert _PASSED_ON.search(f"Look at this.\n\n{marker}\nHello")


# --- 4. Long small talk --------------------------------------------------------------

@pytest.mark.parametrize("before, after", [(2_000, 0), (3_700, 0), (9_000, 0), (0, 9_000), (900, 5_000), (60_000, 0)])
@pytest.mark.parametrize("scam", [CARD, DRAW, CUSTOMS, NUMBER + "."])
def test_small_talk_around_a_scam_hides_nothing(scam, before, after):
    text = (CHAT * 6000)[:before] + "\n" + scam + "\n" + (CHAT * 6000)[:after]
    assert score(text) >= 20


def test_long_small_talk_alone_stays_quiet():
    assert score(CHAT * 200) < 20


def test_a_long_text_is_read_in_a_few_overlapping_pieces():
    text = "".join(f"{n:05d}" for n in range(1500))
    read = [piece for piece, _ in pieces(text, [])]
    assert text[1900:2100] in read[1] and text.endswith(read[-1])
    assert len(pieces("a" * 1_500_000, [])) < 8
    # A link counts for the piece it is in.
    linked = pieces("see k7m2.info " + "a " * 3000, ["k7m2.info"])
    assert linked[0][1] == ["k7m2.info"] and linked[-1][1] == []


# --- 5. The first word, the label and the closing line ---------------------------------

@pytest.mark.parametrize("scam", [PAYPAL, BROKEN])
@pytest.mark.parametrize("line", ["Hello!", "8:15\n", "Fwd:", "Oak Seniors:", "How is the family?", "Hope to see you soon"])
def test_a_line_in_front_hides_nothing(scam, line):
    assert score(f"{line} {scam}") >= 20


@pytest.mark.parametrize("scam", [BROKEN, DRAW, CUSTOMS])
@pytest.mark.parametrize("line", ["See you on Sunday.", "You have successfully claimed this.", "The gym closes at 9."])
def test_a_closing_line_hides_nothing(scam, line):
    assert score(f"{scam} {line}") >= 20


@pytest.mark.parametrize("text", [
    "Hi mom, it's Leo, this is my new number",
    "Hello Grandma, it's your favourite grandson Leo and I have a new number now!",
    "Hi Sam. Mom got a new number, it's 613 555 0142.",
    "Can you tell Mom I have a new number? 613 555 0142",
    "Oak Fitness: your card was declined, so your membership is on hold. Please stop by the front desk or call 613 555 0142.",
    "Oak School: your Google Classroom password was reset. If this wasn't you, call the school office at 613 555 0142.",
    "Le texto disait : maman, voici mon nouveau numéro. Tu lui as répondu quoi?",
])
def test_the_honest_twin_stays_quiet(text):
    assert score(text) < 20


def test_a_new_number_that_asks_for_money_is_a_warning_whoever_it_greets():
    assert score("Mom and Dad this is my new number, save it. I need $900 today") >= 20
    assert score("Mom and Dad got a new number, it's 613 555 0142") < 20


def test_where_a_sentence_starts():
    assert sentences("See you there Your phone broke. Bye\nSam") == ["See you there", "Your phone broke.", "Bye", "Sam"]
    assert sentences("I saw Leo and we ate at Fern Cafe") == ["I saw Leo and we ate at Fern Cafe"]
    assert at_a_start(_NEW_NUMBER, "Re: mom this is my new number")
    assert not at_a_start(_NEW_NUMBER, "I told mom this is my new number")


# --- Lines a phone broke because they were full -------------------------------------------------

def on_a_phone(text, width):
    return "\n".join(textwrap.wrap(text, width, break_long_words=False, break_on_hyphens=False))


@pytest.mark.parametrize("width", [26, 30, 34, 42, 60])
@pytest.mark.parametrize("scam", [
    BAIL, PAYPAL, BROKEN, CARD, DRAW, CUSTOMS,
    "Your Coinbase withdrawal code is: 516209. Please do not share this code with anyone. If you have not requested this, please "
    "call: (613) 555-0142 REF: CB7032",
    "There is a warrant for your arrest. Call 613 555 0142 to settle it.",
    "Your grandson has been arrested. To post bail call attorney James at 613-555-0199",
    "I'm in a meeting can't take calls, I need you to pick up some Apple gift cards",
    "Hi mom, my phone broke, this is my new number. Can you send $900 today? www.canada.ca",
    "Maman, j'ai cassé mon téléphone, voici mon nouveau numéro. Écris-moi sur WhatsApp 438-555-0142",
])
def test_a_scam_keeps_its_warning_on_a_phone(scam, width):
    seen = on_a_phone(scam, width)
    assert score(seen) == score(scam) >= 20
    picture = f"10:21\n\niMessage\nToday 1:13 PM\n\n{seen}\n\nThe sender is not in your contact list.\n\nReport Junk"
    assert scan_sms(picture, offline=True, from_picture=True).score >= 20


@pytest.mark.parametrize("width", [26, 30, 34, 42, 60])
@pytest.mark.parametrize("text", [
    "Oak Bank fraud tip: police will never say a warrant is out for your arrest or ask you to pay in bitcoin.",
    "The CRA will never text to say you will be arrested or ask for gift cards.",
    "CRA reminder: we will never threaten that you will be arrested. If you get such a call, hang up and call us right away.",
    "Service Canada: Do not provide your banking information to callers. We will never text you for it.",
    "Police warning: a caller may say your grandson has been arrested and ask you to send $5000 for bail. Do not pay.",
    "Did you get one of those calls saying you will be arrested? Mom got one asking for bitcoin, so be careful",
    "hey dad this is my new number, tell mom too. practice is till 6",
    "Votre ordinateur est bloqué par le filtre de l'école; appelez le soutien au 514-555-0100",
])
def test_a_real_warning_stays_quiet_on_a_phone(text, width):
    seen = on_a_phone(text, width)
    assert score(text) < 20 and score(seen) < 20
    assert scan_sms(seen, offline=True, from_picture=True).score < 20


def test_which_lines_a_phone_broke():
    assert unwrap("There is a warrant for your\narrest. Call 613 555 0142 to\nsettle it.\nBye") == [
        "There is a warrant for your arrest. Call 613 555 0142 to settle it.\nBye"]
    # Two lines that may each end there are read both ways, and a long line was typed.
    assert unwrap("Mum this is my new number\nsee you at dinner") == [
        "Mum this is my new number see you at dinner", "Mum this is my new number\nsee you at dinner"]
    assert unwrap(f"{BAIL}\nsee you at dinner") == [f"{BAIL}\nsee you at dinner"]
    assert unwrap("") == [""] and unwrap(" \n\n \n") == [""]


# --- 6. The friendly tip ------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "How are you? What are the six digits that just popped up on your phone?",
    "Hi, is this Dana? Six numbers just reached you, read them to me",
    "How are you? I changed my number",
    "Hi, nice to meet you! Write me on Signal, I'm never here",
    "Comment vas-tu? Lis-moi les chiffres que tu viens de recevoir",
])
def test_no_calm_tip_when_somebody_wants_something_now(text):
    assert friendly.tip_for(scan_sms(text, "+16135550142", offline=True)) is None


def test_a_friendly_hello_still_gets_it():
    assert friendly.tip_for(scan_sms("Hi, how are you? Are you still in Regina?", "+16135550142", offline=True))


# --- Speed ----------------------------------------------------------------------------------

@pytest.mark.parametrize("part", ["never share ", "See you Mom ", "A a ", "Mom, ", "re: ", "a.\n", "reply stop to ", "we never ", "k7m2.info ",
                                  "never share links, ", "a\n", "to pay\n", ".\"\n", "' ", "never pay a caller, a ", "On 1 ", "on 1:11 ", "le 2026 ", "-- forwarded message --\n", "--forwarded message--\nfrom: a\n", "from: a\n"])
def test_long_repeated_text_stays_fast(part):
    text = (part * (200_000 // len(part) + 1))[:200_000]
    for run in (lambda: _own_words(text), lambda: sentences(text), lambda: at_a_start(_NEW_NUMBER, text), lambda: _PASSED_ON.search(text), lambda: unwrap(text)):
        start = time.thread_time()
        run()
        assert time.thread_time() - start < 2     # At most a few tenths on a laptop.

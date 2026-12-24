"""One more ordinary line, or letters drawn differently, must not make a warning go away. Every message is invented."""
import time

import pytest
from growth import growth
from test_email_scams import mail
from test_letters import SCAMS, UNPROVEN

from threadline.content import content_findings
from threadline.disguise import plain_letters, reveal
from threadline.letters import letter_findings
from threadline.parser import parse_email
from threadline.scanner import MALICIOUS_AT, SUSPICIOUS_AT, scan
from threadline.sms import scan_sms

SMALL_TALK = "The garden did well this year and the neighbours came by for tea on Sunday. "
LETTERS = {name: scam for name, scam in SCAMS.items() if name in (
    "gift cards from the boss", "a discreet request", "salary paid elsewhere", "video of you", "easy job", "secret shopper", "private lender",
    "extra for the courier", "rental nobody can show", "free piano", "stranded", "grandchild in jail")}


def score(sender, body, html=False):
    return scan(mail(sender, "Hello", body, UNPROVEN, html), offline=True).score


# Each one used to end the reading of the whole email: a warning, a footer, a kind word or sheer length.
@pytest.mark.parametrize("line", [
    "Never send gift cards.", "Scam awareness week starts today", "Hi! This is a hoax.", "There is no recording.", "Opt out", "Update preferences",
    "Come and see us in the spring.", "We are pitching in for the garden.", SMALL_TALK * 40, SMALL_TALK * 130,
], ids=lambda line: line[:22] + str(len(line)))
@pytest.mark.parametrize("where", ["{line}\n\n{body}", "{body}\n\n{line}", "{body} {line}"], ids=["above", "below", "same line"])
def test_an_ordinary_line_does_not_free_a_scam_letter(line, where):
    freed = [name for name, (sender, body, _) in LETTERS.items() if score(sender, where.format(line=line, body=body)) < SUSPICIOUS_AT]
    assert freed == []


def test_a_line_in_the_middle_does_not_free_a_scam_letter():
    for line in ("Do not send bitcoin.", "On Friday at the market Kim wrote:", "Manage your preferences", SMALL_TALK * 60):
        for name, (sender, body, _) in LETTERS.items():
            first, rest = body.split(". ", 1)
            assert score(sender, f"{first}.\n\n{line}\n\n{rest}") >= SUSPICIOUS_AT, (line, name)


@pytest.mark.parametrize("line", ["Could you feed the fish?", "Are you free on Sunday at 2 pm?"])
def test_a_friendly_question_does_not_excuse_a_stranger_who_wants_your_number_or_a_transfer(line):
    for name in ("a discreet request", "send me your number", "wire before noon"):
        assert score(SCAMS[name][0], SCAMS[name][1] + " " + line) >= SUSPICIOUS_AT, name


def test_an_everyday_word_does_not_name_the_sender():
    # The sender's site is called "mail", and that is in every "email".
    sender, body, _ = SCAMS["antivirus renewed"]
    assert score(sender, body + " This email was sent to all customers.") >= SUSPICIOUS_AT


def test_a_warning_without_a_full_stop_takes_no_words_of_the_letter_with_it():
    sender, body, _ = SCAMS["gift cards from the boss"]
    assert score(sender, "Fraud alert\n" + body) >= SUSPICIOUS_AT
    assert score(sender, "Fraud alert\n" + body, html=True) >= SUSPICIOUS_AT


# Name: (the scam as the police, a bank or a paper tells it, the same words said to you)
TOLD = {
    "retold": ("Police warn of a letter. The sender claims they hacked your computer and filmed you, and that your friends will see the video unless you pay "
               "in bitcoin. There is no video.",
               "I hacked your computer and filmed you. Your friends will see the video unless you pay me in bitcoin. There is no video."),
    "quoted": ('Scam alert. This one is going around: "Can you buy gift cards for our clients today? I will reimburse you, send me the codes."',
               "Scam alert. Can you buy gift cards for our clients today? I will reimburse you, send me the codes."),
}


@pytest.mark.parametrize("html", [False, True], ids=["text", "html"])
@pytest.mark.parametrize("name", TOLD)
def test_news_about_a_scam_is_quiet_and_the_scam_with_a_warning_is_not(name, html):
    news, scam = TOLD[name]
    assert score("City Paper <news@citypaper.example>", news, html) < SUSPICIOUS_AT
    assert SUSPICIOUS_AT <= score("K <k77@anon.example>", scam, html)


def test_a_copy_of_the_letter_under_a_warning_is_a_doubt_and_no_verdict():
    copy = "Scam alert. Here is the letter.\n\n" + SCAMS["not a scammer"][1]
    assert SUSPICIOUS_AT <= score("City Paper <news@citypaper.example>", copy) < MALICIOUS_AT
    assert score(*SCAMS["not a scammer"][:2]) >= MALICIOUS_AT


# --- newsletters and long emails tell many stories --------------------------------

NEWS = {
    "jobs": "Campus digest. Jobs: library helper, earn $100 per day, flexible hours, no experience needed, part time. The chess club is on Telegram and WhatsApp.",
    "loans": "We offer loans from 5,000 to 50,000 CAD at 8% interest rate. Apply online, checking your rate changes nothing, and there is never an upfront fee.",
    "travel": "A reader writes: we were robbed in Rome and were stuck for days. The hotel wanted money, so my sister had to wire cash.",
}


@pytest.mark.parametrize("name", NEWS)
def test_a_newsletter_from_its_own_address_is_quiet_and_from_a_free_one_is_not(name):
    body = NEWS[name] + "\n\nUnsubscribe | Manage preferences"
    assert score("Oak News <news@oaknews.example>", body) < SUSPICIOUS_AT <= score("Oak News <oaknews7731@gmail.com>", body)


def test_the_last_line_of_a_newsletter_excuses_no_threat_and_no_gift_cards():
    for name in ("video of you", "gift cards from the boss"):
        assert score("Oak News <news@oaknews.example>", SCAMS[name][1] + "\n\nUnsubscribe") >= SUSPICIOUS_AT, name


def test_a_long_email_that_catches_up_is_no_vague_favour():
    asks = ("Are you available? I have a small task for you.", "I'm in a meeting and can't talk.")
    apart, together = f"\n\n{SMALL_TALK * 12}\n\n".join(asks), " ".join(asks)
    for sender in ("Kim <kim@oakbakery.example>", "Kim <kim.oak@gmail.com>"):
        assert score(sender, apart) < SUSPICIOUS_AT <= score(sender, together)


def test_your_own_company_may_show_you_such_a_letter():
    training = "Scam awareness month. Here is a typical letter.\n\n" + SCAMS["not a scammer"][1]
    own, other = "IT <it@home.example>", "IT <it@anon.example>"         # it is sent to sam@home.example
    assert scan(mail(own, "Hello", training), offline=True).score < SUSPICIOUS_AT <= scan(mail(other, "Hello", training), offline=True).score
    assert scan(mail(own, "Hello", SCAMS["not a scammer"][1]), offline=True).score >= SUSPICIOUS_AT


# --- letters nobody can see, or drawn in another style ---------------------------

UNSEEN = {"soft hyphen": "\u00ad", "joiner": "\u034f", "hangul filler": "\u3164", "variation selector": "\ufe0f", "more selectors": "\U000e0103",
          "tag": "\U000e0041", "khmer": "\u17b5", "music": "\U0001d175", "delete": "\x7f", "control": "\x01", "late control": "\x9d", "empty braille": "\u2800"}


def split(text, unseen):
    return " ".join(w if "." in w or len(w) < 4 else w[:2] + unseen + w[2:] for w in text.split(" "))


def drawn(text, capital, small):
    return "".join(chr(ord(c) - 65 + capital) if "A" <= c <= "Z" else chr(ord(c) - 97 + small) if "a" <= c <= "z" else c for c in text)


@pytest.mark.parametrize("change", [*(lambda t, u=u: split(t, u) for u in UNSEEN.values()), lambda t: drawn(t, 0xFF21, 0xFF41),
                                    lambda t: drawn(t, 0x1D400, 0x1D41A), lambda t: drawn(t, 0x1D5D4, 0x1D5EE)],
                         ids=[*UNSEEN, "full-width", "bold", "sans bold"])
def test_the_checks_read_what_a_person_reads(change):
    text = "Your card was blocked after 3 wrong PIN tries. Call 613 555 0142 now to unlock it."
    assert plain_letters(change(text)) == text
    assert scan_sms(change(text), "", offline=True).score >= SUSPICIOUS_AT
    for name, (sender, body, _) in LETTERS.items():
        assert letter_findings(parse_email(mail(sender, "Hello", change(body), UNPROVEN))), name


def test_a_subject_is_read_that_way_too():
    sender, body, _ = SCAMS["gift cards from the boss"]
    first, rest = body.split(". ", 1)
    assert letter_findings(parse_email(mail(sender, drawn(first, 0x1D5D4, 0x1D5EE), rest, UNPROVEN)))


def test_people_are_shown_the_original():
    text = "Your par\u00adcel is held, \U0001d5f0\U0001d5ee\U0001d5f9\U0001d5f9 us"
    assert reveal(text)[0] == "Your parcel is held, call us"
    assert scan(mail("Post <a@b.example>", "Hello", text), offline=True).body_preview.strip() == text


def test_soft_hyphens_are_no_disguise_but_other_unseen_letters_are():
    news = "Our news\u00adletter: garden\u00ading, neigh\u00adbours and the communi\u00adty"
    assert reveal(news) == ("Our newsletter: gardening, neighbours and the community", [])
    assert reveal(news.replace("\u00ad", "\u034f"))[1] and reveal(news.replace("\u00ad", "\u00ad\u200b"))[1]


def test_quotes_from_the_wrong_alphabet_are_no_disguise():
    # Old mail programs name one alphabet and write another, and then every apostrophe comes out as a control character.
    assert reveal("It\x92s ready, don\x92t wait \x96 thanks") == ("Its ready, dont wait  thanks", [])


@pytest.mark.parametrize("text", ["Crédit à l’été, déjà vu", "मुझे कल फ़ोन करें", "您的包裹，请付款！", "مرحبا، كيف حالك؟", "10 m² at 20 ℃, 5 ½ ™"])
def test_other_writing_is_left_alone(text):
    assert plain_letters(text + " \uff23\uff41\uff4c\uff4c\uff01") == text + " Call!"


def test_letters_far_down_are_read_too():
    assert reveal("a " * 40_000 + "ac\u00adcount")[0].endswith("a account")


@pytest.mark.parametrize("piece", ["there is no video. ", "it says \"", ": \"", "they claim ", "never send money, ", "gift card chip in. ", "are you free for a task ", "a\n",
                                   "piano ", "pay bitcoin "])
def test_long_letters_with_warnings_are_read_in_time(piece):
    def read(body):
        letter_findings(parse_email(mail("Lucky <a@oakbakery.example>", "Hello", SCAMS["gift cards from the boss"][1] + "\n\n" + body, UNPROVEN)))
    assert growth(read, (piece * 9000)[:9000], (piece * 72000)[:72000]) < 4


@pytest.mark.parametrize("piece", ["a\u00ad", "\uff21", "\uff01", "a" + "\u00ad" * 50, "\U0001d5d4\ufe0f "])
def test_styled_letters_are_read_in_time(piece):
    start = time.thread_time()
    reveal((piece * 200_000)[:200_000])
    assert time.thread_time() - start < 2


def test_styled_words_count_for_the_wording_checks():
    assert content_findings(reveal(drawn("Please verify your account immediately", 0xFF21, 0xFF41))[0])[2]

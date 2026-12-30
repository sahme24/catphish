"""Fake job offers and fake recruiters get a warning. Real ones, which often use the same words, don't."""
import time

import job_messages
import pytest
from growth import growth
from test_email_scams import mail

from threadline.job_offers import JOB_TITLES, _student_job, text_job_findings
from threadline.playbooks import _BY_FINDING
from threadline.scanner import SUSPICIOUS_AT, scan
from threadline.sms import scan_sms

HONEST = job_messages.HONEST_WRITTEN + job_messages.HONEST_PUBLISHED + job_messages.HONEST_LATER + job_messages.HONEST_ROUNDS
SCAMS = job_messages.SCAMS_WRITTEN + job_messages.SCAMS_PUBLISHED + job_messages.SCAMS_LATER + job_messages.SCAMS_ROUNDS


def words(message):
    return message if isinstance(message, str) else message[1] + "\n" + message[2]


def check(message, picture=False):
    if picture or isinstance(message, str):
        return scan_sms(words(message), "", offline=True, from_picture=picture)
    return scan(mail(*message), offline=True)


def said(case):
    return case.score, [f.title for f in case.findings if f.weight]


@pytest.mark.parametrize("message", HONEST, ids=lambda m: words(m)[:40])
def test_an_honest_message_about_a_job(message):
    case = check(message)
    assert case.score < SUSPICIOUS_AT, said(case)


@pytest.mark.parametrize("message", SCAMS, ids=lambda m: words(m)[:40])
def test_a_fake_job_offer(message):
    case = check(message)
    assert case.score >= SUSPICIOUS_AT, said(case)


def test_pictures_of_the_same_messages():
    assert not [said(case) for case in (check(m, picture=True) for m in HONEST) if JOB_TITLES & {f.title for f in case.findings}]
    seen = [check(m, picture=True).score >= SUSPICIOUS_AT for m in SCAMS]
    assert sum(seen) >= 0.9 * len(SCAMS)


def test_one_message_gets_one_warning_about_its_job():
    for message in SCAMS:
        titles = [f.title for f in check(message).findings if _BY_FINDING.get(f.title) == "job"]
        assert len(titles) <= 1, (titles, words(message)[:80])


def test_every_warning_says_what_to_do_next():
    assert {title: _BY_FINDING.get(title) for title in JOB_TITLES} == dict.fromkeys(JOB_TITLES, "job")


@pytest.mark.parametrize("added", ["{}\n\nUnsubscribe", "{}\n\nManage your preferences | View in browser", "We never share your data.\n\n{}",
                                   "{}\n\nWe will never ask you for money. Beware of scammers.", "{}\n\nThey are a great team."],
                         ids=["unsubscribe", "preferences", "never share", "never ask", "they"])
def test_a_footer_or_a_promise_takes_nothing_back(added):
    lost = []
    for m in SCAMS:
        with_it = added.format(m) if isinstance(m, str) else (m[0], m[1], added.format(m[2]))
        if check(with_it).score < SUSPICIOUS_AT:
            lost.append(words(m)[:60])
    # An ad for an easy job in a newsletter looks like one of these.
    assert len(lost) <= 0.05 * len(SCAMS), lost


OFF = "Hi, we're hiring a developer and your interview is next. "


@pytest.mark.parametrize("text", [
    "Never pause or disable antivirus, or turn off Windows Defender on your laptop.", "You can't disable the antivirus.", "We will never ask you to turn off your antivirus.",
    "Scammers ask you to turn off your antivirus.", "Please do not switch off or uninstall your antivirus.", "Ne d\u00e9sactivez jamais l'antivirus de votre portable, votre entrevue est lundi."])
def test_being_told_to_keep_your_protection_on(text):
    assert not text_job_findings(OFF + text, [])


@pytest.mark.parametrize("text", [
    "Turn off your antivirus first.", "Don't worry, just turn off Windows Defender.", "We never share your data. Disable your antivirus so they don't block it.",
    "If Defender blocks it, click Allow.", "D\u00e9sactivez votre antivirus avant de lancer le projet pour votre entrevue."])
def test_being_told_to_switch_your_protection_off(text):
    assert [f.title for f in text_job_findings(OFF + text, [])] == ["Recruiter who wants your protection off"]


PIECES = ["job offer ", "sign the offer today ", "no interview ", "clone the repo and run ", "recruiter ", "remote ", "$ 1", "$40 an hour ", "per day ",
          "a.b.c.", "open the file ", "whatsapp ", "antivirus ", "we found your profile ", "full name, ", "we ", "your ", "they ask ", "we never ask ", "turn off or ", "don't ", "ch\u00e8que ", "vous ", "entrevue ", "t\u00e9l\u00e9chargez ", "d\u00e9sactivez ", "colis ", "x", "-", "1.", "deposit "]


@pytest.mark.parametrize("piece", PIECES)
def test_long_messages_are_read_in_time(piece):
    def read(text):
        text_job_findings("We are hiring. Votre poste est pour vous. " + text, [])
    assert growth(read, (piece * 1000)[:900], (piece * 8000)[:7200]) < 4


def test_a_long_sender_address_is_read_in_time():
    """The sender's site is worked out once, not again for each address the message names."""
    def read(n):
        _student_job("University job. " + " ".join(f"q@{i}.a.example" for i in range(n // 8)), "a." * n + "example")
    assert growth(read, 1_200, 9_600) < 3


def test_a_long_message_with_many_links_is_read_in_time():
    """The sites a message links to are looked at once, not again for each part of it that is read."""
    text = "Thanks for the update, see you at the meeting on Monday. " * 1_800
    start = time.process_time()
    assert text_job_findings(text, [f"site{i}.example" for i in range(3_000)]) == []
    assert time.process_time() - start < 1


def test_advice_about_the_check_trick_is_not_the_trick():
    """A newsletter that answers "is this normal?" names the trick without being it. And such an answer doesn't hide a real one."""
    advice = ("Remote jobs this week. Reader question: an offer came without an interview, is that normal? Our answer: no. "
              "Nobody should ask you to deposit a check and buy supplies from their vendor.\n\nUnsubscribe")
    for picture in (False, True):
        case = check(advice, picture=picture)
        assert case.score < SUSPICIOUS_AT and not JOB_TITLES & {f.title for f in case.findings}, said(case)
    scam = ("Congratulations, you are hired as a remote assistant. We will mail you a check. Deposit it and buy the laptop "
            "from our vendor. Nobody should ask you for a fee, and we never will.")
    # Read from a picture of the email, the real trick still counts.
    assert check(scam, picture=True).score >= SUSPICIOUS_AT, said(check(scam, picture=True))

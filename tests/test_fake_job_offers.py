"""Fake job offers and fake recruiters get a warning. Real ones, which often use the same words, don't."""
import job_messages
import pytest
from growth import growth
from test_email_scams import mail

from threadline.job_offers import JOB_TITLES, text_job_findings
from threadline.playbooks import _BY_FINDING
from threadline.scanner import SUSPICIOUS_AT, scan
from threadline.sms import scan_sms

HONEST = job_messages.HONEST_WRITTEN + job_messages.HONEST_PUBLISHED + job_messages.HONEST_LATER
SCAMS = job_messages.SCAMS_WRITTEN + job_messages.SCAMS_PUBLISHED + job_messages.SCAMS_LATER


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


PIECES = ["job offer ", "sign the offer today ", "no interview ", "clone the repo and run ", "recruiter ", "remote ", "$ 1", "$40 an hour ", "per day ",
          "a.b.c.", "open the file ", "whatsapp ", "antivirus ", "we found your profile ", "full name, ", "we ", "your ", "x", "-", "1.", "deposit "]


@pytest.mark.parametrize("piece", PIECES)
def test_long_messages_are_read_in_time(piece):
    def read(text):
        text_job_findings("We are hiring. " + text, [])
    assert growth(read, (piece * 1000)[:900], (piece * 8000)[:7200]) < 4

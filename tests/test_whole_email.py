"""An email is read to its end, however it was copied and however it's built."""

import base64
import itertools
import quopri
import re
import time
import tracemalloc

import pytest
from growth import growth

from threadline.parser import parse_email
from threadline.scanner import SUSPICIOUS_AT, scan

SCAM = ("Your Netflix account is suspended. Verify your password and card number within 24 hours "
        "or it will be closed: http://netflix-billing-update.xyz/login")
HI = "Hi, see you on Monday."
CODED = base64.b64encode(f"<p>{SCAM}</p>".encode()).decode()
EMAIL = ("Delivered-To: me@home.example\nReceived: by mx.home.example; Thu, 17 Dec 2026 04:00:00 -0800\n"
         "From: Netflix <a@evil.example>\nReply-To: b@other.example\nSubject: Account\nMIME-Version: 1.0\n"
         f"Content-Type: text/html; charset=utf-8\nContent-Transfer-Encoding: base64\n\n{CODED}\n")
# Gmail's "Show original", with the whole page selected.
GMAIL_PAGE = ("Original Message\n\nMessage ID\t<abc@evil.example>\nCreated at:\tThu, Dec 17, 2026 at 7:00 AM\n"
              "From:\tNetflix <a@evil.example>\nTo:\tme@home.example\nSubject:\tAccount\n"
              "SPF:\tFAIL with IP 203.0.113.9 Learn more\nDKIM:\t'PASS' with domain evil.example Learn more\n"
              "DMARC:\t'FAIL' Learn more\n\n\nDownload Original\n\nCopy to clipboard\n\n")
LINK = "http://netflix-billing-update.xyz/login"


def links(case) -> list[str]:
    return [url.url for url in case.urls]


def part(kind: str, text: str, extra: str = "") -> str:
    return f"--b\nContent-Type: {kind}\n{extra}\n{text}\n"


def mail(*parts: str, kind: str = "mixed") -> str:
    return ("From: Sam <sam@home.example>\nSubject: Hello\nMIME-Version: 1.0\n"
            f"Content-Type: multipart/{kind}; boundary=b\n\n{''.join(parts)}--b--\n")


@pytest.mark.parametrize("above", [
    "\n", "\r\n \r\n", "   ", "\ufeff", "Is this real?\n\n", "Is this one real\n", "Question: is it real?\n\n",
    "From the bank: is it real?\n\n", ">From a@b Thu Dec 17 10:00:00 2026\n", GMAIL_PAGE, GMAIL_PAGE + " \n",
    "Urgent: is it real?\n", "x\n" * 50_000])
def test_words_above_an_email_dont_hide_it(above):
    alone, case = scan(EMAIL, offline=True), scan(above + EMAIL, offline=True)
    assert alone.score >= SUSPICIOUS_AT
    assert (case.verdict, case.score, links(case)) == (alone.verdict, alone.score, links(alone))
    email = parse_email(above + EMAIL)
    assert (email.from_addr, email.reply_to, email.subject) == ("a@evil.example", "b@other.example", "Account")
    # They're read as well: the scam could stand above an email someone made up.
    words = re.sub("(SPF|DKIM|DMARC):.*|>From a@b.*", "", above).strip("\ufeff").split()
    assert all(word in email.body_seen for word in words)
    assert not email.cut


@pytest.mark.parametrize("above", ["", "From a@b Thu Dec 17 10:00:00 2026\n", ">From a@b Thu Dec 17 10:00:00 2026\n",
                                   "X-Note: a\n", "Thread-Topic: a\n b\n", ":: a\n", ": a\nX-Note: a\n"])
def test_a_short_email_is_found_below_the_line_of_a_mailbox_file(above):
    email = parse_email(f"{above}Received-SPF: fail (x)\nFrom: Sam <a@evil.example>\nSubject: Hi\n\nHello\n")
    assert (email.from_addr, email.spf, email.subject) == ("a@evil.example", "fail", "Hi")


@pytest.mark.parametrize("above", [f"{LINK}\n", f"Is it real?\n{LINK}\n", f"Hi\nUrgent: go to {LINK}\n",
                                   f"Urgent: go to\n {LINK}\n", f"From now on your account is limited: {LINK}\n"])
def test_a_link_right_above_an_email_is_read(above):
    case = scan(above + EMAIL.replace(CODED, base64.b64encode(b"Hello").decode()), offline=True)
    assert links(case) == [LINK]
    assert case.headers["from_addr"] == "a@evil.example"


@pytest.mark.parametrize("first, what, read", [
    ("Reply-To: Sam <sam@home.example>\n", "reply_to", "sam@home.example"),
    ('Content-Disposition: attachment; filename="bill.pdf.js"\n', "attachments", "bill.pdf.js"),
    (':: a\nContent-Disposition: attachment; filename="bill.pdf.js"\n', "attachments", "bill.pdf.js"),
    ("List-Unsubscribe: <http://192.0.2.55/stop>\n", "body_text", ""),
    ("From a@b.example Thu Dec 17 10:00:00 2026\n", "body_text", ""),
])
def test_headers_can_come_in_any_order(first, what, read):
    email = parse_email(f"{first}{EMAIL}")
    found = getattr(email, what)
    assert (found[0]["filename"] if what == "attachments" else found) == read
    assert email.from_addr == "a@evil.example"
    assert not scan(f"{first}From: Shop <a@shop.example>\nSubject: Hi\n\nHello\n", offline=True).urls


def test_a_made_up_header_cant_hide_the_words():
    # Someone pastes a message, and lines in it look like the source of an email.
    call = SCAM.replace(LINK, "call 1-888-555-0199")
    kinds = ["text/plain", "text/html", "text/calendar", "image/png", "image/png; name=a.png", "nonsense",
             "application/pgp-signature", "message/rfc822", "message/delivery-status",
             "multipart/mixed", "multipart/mixed; boundary=x", "multipart/alternative; boundary=x"]
    places = ["{}", "{}\n--x\n\nhello\n--x--\n", "--x\n\nhello\n--x--\n{}\n", "--x\n\n{}\n--x--\n"]
    for above, kind, coding, charset, place, words in itertools.product(
            ("", "Look at this:\n\n"), kinds, ("7bit", "base64", "x-uuencode"), ("", "; charset=utf-16"),
            places, (SCAM, call)):
        text = (f"{above}From: x@y.example\nMIME-Version: 1.0\nContent-Type: {kind}{charset}\n"
                f"Content-Transfer-Encoding: {coding}\n\n{place.format(words)}")
        email = parse_email(text)
        assert "suspended" in email.body_seen + email.body_also, text
        assert (LINK in email.body_text + "".join(email.pages)) == (words is SCAM), text
    # Words that only show when the coding is ignored are checked too.
    wording = {f.title for f in scan(call, offline=True).findings if f.category == "content"}
    assert "Urgency and pressure language" in wording
    for coding, charset in (("7bit", "; charset=utf-16"), ("base64", ""), ("x-uuencode", "; charset=utf-16")):
        text = (f"From: x@y.example\nMIME-Version: 1.0\nContent-Type: text/plain{charset}\n"
                f"Content-Transfer-Encoding: {coding}\n\n{call}")
        assert wording <= {f.title for f in scan(text, offline=True).findings}, text


@pytest.mark.parametrize("charset", ["utf-32", "cp037", "utf-7"])
@pytest.mark.parametrize("kind", ["text/plain", "image/png", "message/delivery-status"])
@pytest.mark.parametrize("coding", ["7bit", "base64"])
@pytest.mark.parametrize("above", ["", "Look at this:\n\n"], ids=["top", "below words"])
def test_a_made_up_coding_that_changes_letters_cant_hide_the_scam(above, coding, kind, charset):
    # Read in that coding, the words someone pasted are broken, or there's no link in them. They're
    # read as written too.
    text = (f"{above}From: x@y.example\nMIME-Version: 1.0\nContent-Type: {kind}; charset={charset}\n"
            f"Content-Transfer-Encoding: {coding}\n\n{SCAM}\n")
    case, email = scan(text, offline=True), parse_email(text)
    assert links(case) == [LINK] and case.score >= SUSPICIOUS_AT
    assert "suspended" in email.body_seen + email.body_also


@pytest.mark.parametrize("charset", ["", "; charset=utf-8", "; charset=utf-16", "; charset=cp037"])
@pytest.mark.parametrize("kind", ["image/png", "application/octet-stream"])
@pytest.mark.parametrize("coding", ["7bit", "base64"])
def test_a_link_alone_in_a_made_up_part_below_the_words_is_found(coding, kind, charset):
    words, _, link = SCAM.rpartition(" ")
    text = (f"{words}\n\nFrom: x@y.example\nMIME-Version: 1.0\nContent-Type: {kind}{charset}\n"
            f"Content-Transfer-Encoding: {coding}\n\n{link}\n")
    case = scan(text, offline=True)
    assert links(case) == [LINK] and case.score >= SUSPICIOUS_AT


@pytest.mark.parametrize("charset, before, after", [
    ("iso-2022-jp-2", "\x1b$B", "\x1b(B"), ("iso-2022-jp-3", "\x1b$B", "\x1b(B"),
    ("iso-2022-kr", "\x1b$)C\x0e", "\x0f"), ("utf-7", "+", "-")])
@pytest.mark.parametrize("kind", ["image/png", "application/octet-stream"])
def test_a_link_between_switching_signs_in_a_made_up_part_is_found(kind, charset, before, after):
    words, _, link = SCAM.rpartition(" ")
    text = (f"Hey check this out:\n\nFrom: x@y.example\nMIME-Version: 1.0\nContent-Type: {kind}; charset={charset}\n"
            f"Content-Transfer-Encoding: 7bit\n\n{words} {before}{link}{after}\n")
    case = scan(text, offline=True)
    # UTF-7's "-" can stay on the link: it's a letter links may have.
    assert [url.removesuffix("-") for url in links(case)] == [LINK] and case.score >= SUSPICIOUS_AT


@pytest.mark.parametrize("data", [
    '{"status":"down","check":"http://10.0.0.5:8080/health","dash":"https://bit.ly/3xYzAbc"}',
    '{"status": "down", "check": "http://10.0.0.5:8080/health", "dash": "https://bit.ly/3xYzAbc"}',
    '{\n  "status": "down",\n  "check": "http://10.0.0.5:8080/health",\n  "dash": "https://bit.ly/3xYzAbc"\n}',
    '{"check": "http://10.0.0.5:8080/health"}\n{"dash": "https://bit.ly/3xYzAbc"}',
    '<?xml version="1.0"?>\n<status check="http://10.0.0.5:8080/health" dash="https://bit.ly/3xYzAbc"/>'],
    ids=["min", "spaced", "pretty", "lines", "xml"])
@pytest.mark.parametrize("kind", ["application/json", "application/octet-stream", "application/ics"])
@pytest.mark.parametrize("coding", ["7bit", "base64"])
def test_a_file_of_data_with_links_gives_no_warning(coding, kind, data):
    if coding == "base64":
        data = base64.b64encode(data.encode()).decode()
    text = (f"From: Monitor <alerts@status.example>\nTo: me@home.example\nSubject: Status\nMIME-Version: 1.0\n"
            f"Content-Type: {kind}\nContent-Transfer-Encoding: {coding}\n\n{data}\n")
    assert scan(text, offline=True).score < SUSPICIOUS_AT


@pytest.mark.parametrize("first", [
    "\n", "\r\n", "\n\n", "   \n\n", "\r", "\r\r", " \r\r", "\ufeff", "\ufeff\n", "\x0c\n", "\x0b\n", "\x0c",
    "From a@b.example Thu Dec 17 04:00:00 2026\n\n"],
    ids=["lf", "crlf", "two", "spaces", "cr", "two cr", "space cr", "bom", "bom lf", "ff", "vt", "ff alone", "mailbox"])
@pytest.mark.parametrize("kind", ["application/json", "image/png"])
def test_a_link_alone_after_an_empty_first_line_is_found(first, kind):
    # Python finds no headers, so mail programs read all of it as words, link included.
    text = (f"{first}From: Monitor <alerts@status.example>\nTo: me@home.example\nSubject: Status\n"
            f"MIME-Version: 1.0\nContent-Type: {kind}\nContent-Transfer-Encoding: 7bit\n\n{LINK}\n")
    case = scan(text, offline=True)
    assert links(case) == [LINK] and case.score >= SUSPICIOUS_AT


@pytest.mark.parametrize("body", [
    "{link}\n", '{{"next": "{link}"}}\n', "Click here: {link}\n"], ids=["alone", "data", "words"])
@pytest.mark.parametrize("kind", ["application/octet-stream", "application/json", "image/png"])
def test_a_link_in_quoted_printable_after_an_empty_first_line_is_found(kind, body):
    # As pasted, the link keeps its "=3D": that's how mail programs show it.
    link = "http://netflix-billing-update.xyz/login?next=3Daccount&id=3D7"
    text = ("\nFrom: Netflix <info@netflix-billing-update.xyz>\nTo: me@home.example\nSubject: Billing\n"
            f"MIME-Version: 1.0\nContent-Type: {kind}\nContent-Transfer-Encoding: quoted-printable\n\n"
            + body.format(link=link))
    case = scan(text, offline=True)
    assert link in links(case) and case.score >= SUSPICIOUS_AT


def test_a_paste_with_a_link_in_thousands_of_hidden_parts_is_read_in_time():
    """The hidden parts' links are found among pieces of the paste, cut once: a long paste with a
    different link in each of thousands of parts no mail program shows isn't searched again for
    each one."""
    def paste(n):
        parts = "".join(f"--b\nContent-Type: a/b\nContent-Transfer-Encoding: base64\n\n"
                        f"{base64.b64encode(f'://{i:05}aaaaaaaa'.encode()).decode()}\n" for i in range(n))
        return ("\nFrom: a@b.example\nSubject: x\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n"
                f"{parts}--b\nContent-Type: a/b\n\n{'a' * 1000 * n}\n--b--\n").encode()
    pastes = {n: paste(n) for n in (150, 1200)}
    # Reading each part takes as long as searching it here, so a search per part over the whole paste comes to about 4.
    assert growth(lambda n: parse_email(pastes[n]), 150, 1200) < 2.5


@pytest.mark.parametrize("kind_room", [256, 10**12])
def test_only_a_hidden_link_written_in_the_paste_is_checked(monkeypatch, kind_room):
    """Looked for among pieces of the paste or in all of it, a hidden part's link counts only where
    it stands in the paste as written: one in base64 doesn't."""
    monkeypatch.setattr("threadline.names_in._KIND_ROOM", kind_room)
    coded = base64.b64encode(b"://00001aaaaaaaa").decode()
    text = ("\nFrom: Monitor <alerts@status.example>\nTo: me@home.example\nSubject: Status\nMIME-Version: 1.0\n"
            "Content-Type: multipart/mixed; boundary=b\n\n"
            f"--b\nContent-Type: image/png\nContent-Transfer-Encoding: base64\n\n{coded}\n"
            f"--b\nContent-Type: image/png\nContent-Transfer-Encoding: 7bit\n\n{LINK}\n--b--\n")
    case = scan(text, offline=True)
    assert links(case) == [LINK] and case.score >= SUSPICIOUS_AT


def test_hz_letters_without_their_end_signs_in_a_picture_dont_show_as_words():
    line = "~{" + "I<Ef3OM8D1N$N#3^B3BT@2DONU!#ILJB5P;AO==-Dj>{0A>Q7?G_>t?i:iM:#,LgAa5'BD5]=d:s5.L{" * 2
    text = ("From: Anna <anna@example.com>\nSubject: Hello\nMIME-Version: 1.0\nContent-Type: image/png; charset=hz\n"
            f"Content-Transfer-Encoding: 7bit\n\n{line}: https://example.com/a\n{line}\n")
    case, email = scan(text, offline=True), parse_email(text)
    assert "I<Ef3OM8D1N" not in email.body_seen
    assert not [f for f in case.findings if f.title == "Shouting case"]


def test_words_that_look_like_an_email_dont_hide_what_follows():
    log = "Content-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\n"
    assert links(scan(f"Hello, this is the log:\n{log}{SCAM}", offline=True)) == [LINK]


def test_a_line_with_only_spaces_doesnt_end_the_headers():
    email = parse_email("Hi\n" + EMAIL.replace("From:", " \nFrom:"))
    assert (email.from_addr, email.body_seen) == ("a@evil.example", SCAM + "\n\nHi")


def test_a_scam_above_a_made_up_email_is_read():
    case = scan(f"{SCAM}\n\n" + EMAIL.replace(CODED, base64.b64encode(b"Hello").decode()), offline=True)
    assert "http://netflix-billing-update.xyz/login" in links(case)


@pytest.mark.parametrize("words", [
    f"Reminder: {SCAM}", f"Dear customer:\n\n{SCAM}", f"Important: please read\n{SCAM}",
    "http://netflix-billing-update.xyz/login\nYour Netflix account is suspended. Verify your password.",
    "Notice: account\nStatus: suspended\nLink: http://netflix-billing-update.xyz/login\nVerify your password",
    "From: Netflix\nSubject: Account\nStatus: suspended\nLink: http://netflix-billing-update.xyz/login\nVerify it",
    f"To: suspended customers, log in at {LINK}\nVerify your password", f"Reminder: {'x' * 250_000} {SCAM}",
])
def test_only_the_words_of_an_email_are_read(words):
    case = scan(words, offline=True)
    assert case.score >= SUSPICIOUS_AT
    assert links(case) == ["http://netflix-billing-update.xyz/login"]
    assert "suspended" in parse_email(words).body_seen


def test_the_first_letter_stays_as_it_is():
    # Full-width signs start with the same byte as the mark some files start with.
    for words in ("（重要）お荷物のお届け", "！Hello", "é: hello", "\u200bHello"):
        assert parse_email(f"\ufeff\n{words}").body_seen == words


@pytest.mark.parametrize("email", [
    mail(part("text/html", HI), part("text/html", SCAM)),
    mail(part("text/html", HI), part("text/html", SCAM), kind="related"),
    mail(part("text/html", ""), part("text/html", SCAM)),
    mail(part("text/html", HI), part("text/plain", SCAM)),
    mail(part("text/plain", HI), part("text/plain", SCAM)),
    mail(part("text/plain", HI), part("text/html", HI), part("text/html", SCAM), kind="alternative"),
    mail(part("text/plain", HI), part("text/html", SCAM, "Content-Disposition: attachment\n")),
    mail(part("text/plain", HI), part("message/rfc822", f"From: x@y.example\nSubject: Account\n\n{SCAM}")),
    mail(part("text/plain", HI), part("application/xhtml+xml", f"<p>{SCAM}</p>")),
    mail(part("text/plain", HI), part("text/html; name=x.html", SCAM)),
    mail(part("text/plain", HI), part("text/plain", SCAM, "Content-Disposition: inline; filename=x.txt\n")),
    # A line between two parts only has to start with the boundary.
    mail(part("text/plain", HI), part("text/html", SCAM)).replace("--b\n", "--b_two\n"),
])
def test_a_scam_in_any_part_is_read(email):
    case = scan(email, offline=True)
    assert case.score >= SUSPICIOUS_AT
    assert links(case) == ["http://netflix-billing-update.xyz/login"]
    assert "suspended" in parse_email(email).body_seen


CODED_PART = part("text/html", CODED, "Content-Transfer-Encoding: base64\n")


@pytest.mark.parametrize("parts", [
    f"--b--\n{CODED_PART}", f"Hi\n--b--\n{CODED_PART}", f"--b--\n--b--\n{CODED_PART}", f"--b--  \n{CODED_PART}",
    f"--b--\n{SCAM}\n", f"--b--\nNotice: {SCAM}\n", f"{part('text/plain', HI)}--b--\n{CODED_PART}",
    part("multipart/mixed; boundary=c", "--c--\n" + CODED_PART.replace("--b", "--c")) + part("text/plain", HI),
    # The same line is there more than once, or the parts around these have one too.
    part("text/plain", f"{HI}\n--c--\n{HI}") + part("multipart/mixed; boundary=c", f"--c--\n{SCAM}"),
    part("multipart/mixed; boundary=c", f"--c--\n{HI}\n--c--\n{HI}") + part("multipart/mixed; boundary=c", f"--c--\n{SCAM}"),
    part("multipart/mixed; boundary=c", f"--c\n\n{HI}\n--c--") + part("multipart/mixed; boundary=c", f"--c--\n{SCAM}"),
    part("multipart/mixed; boundary=c", f"--c--\n{part('multipart/mixed; boundary=d', f'--d--{chr(10)}{SCAM}')[4:]}"),
])
def test_a_scam_below_the_line_that_ends_the_parts_is_read(parts):
    # When that line comes first, Python leaves out everything below it.
    for end in ("\n", "\r\n", "\r"):
        case = scan(mail(parts).replace("\n", end), offline=True)
        assert case.score >= SUSPICIOUS_AT
        assert links(case) == [LINK]


@pytest.mark.parametrize("parts", [
    CODED_PART.replace("--b", "--c"), CODED_PART.replace("--b\n", "--b\n\n"), CODED_PART.replace("--b", "--b:"),
    part("multipart/mixed; boundary=b", CODED_PART), part("multipart/mixed; boundary=c", CODED_PART),
    part("multipart/mixed", CODED_PART), part("text/plain", f"{HI}\n{CODED_PART.replace('--b', '--c')}"),
    f"Notice: {SCAM}\n--c\nContent-Type: text/plain\n\n{HI}\n", f"From Monday: {SCAM}\n--c\nContent-Type: text/plain\n\n{HI}\n",
])
def test_a_scam_is_read_when_the_lines_between_parts_are_wrong(parts):
    for above in ("", "Hi\n"):
        case = scan(mail(f"{above}{parts}"), offline=True)
        assert case.score >= SUSPICIOUS_AT
        assert links(case) == [LINK]


@pytest.mark.parametrize("kind", ["text/x", "text/markdown", "text/calendar", "text/x-vcard"])
def test_every_kind_of_text_is_read(kind):
    email = mail(part("text/plain", HI), part(kind, SCAM))
    assert links(scan(email, offline=True)) == [LINK]
    assert "suspended" in parse_email(email).body_seen


def test_an_invitation_is_read_the_way_a_calendar_shows_it():
    event = ("BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:8F0C2A@home.example\nSUMMARY:Your account\\, suspended\n"
             f"DESCRIPTION;LANGUAGE=en:Log in here: {LINK[:30]}\n {LINK[30:]}\\nToday\nEND:VEVENT\nEND:VCALENDAR\n")
    email = mail(part("text/plain", HI), part("text/calendar; method=REQUEST", event))
    assert links(scan(email, offline=True)) == [LINK]
    assert parse_email(email).body_seen.split("\n\n") == [HI, f"Your account, suspended\nLog in here: {LINK}\nToday"]


@pytest.mark.parametrize("event", [
    "SUMMARY:Budget review\nLOCATION:Microsoft Teams Meeting\nDESCRIPTION:Join: https://teams.microsoft.com/l/meetup-join/1\n"
    "X-MICROSOFT-SCHEDULINGSERVICEUPDATEURL:https://api.scheduler.teams.microsoft.com/teams/1/2/19_meeting_3@thread.v2/0\n",
    "SUMMARY:Weekly sync\nLOCATION:https://work.webex.com/work/j.php?MTID=1\nDESCRIPTION:Join here:\\nhttps://work.webex.com/"
    "work/j.php?MTID=1\\nTest it: https://work.webex.com/work/t.php?MTID=1\\nPhone: https://work.webex.com/work/p.php?MTID=1\n",
])
def test_an_ordinary_invitation_gets_no_points(event):
    event = f"BEGIN:VCALENDAR\nMETHOD:REQUEST\nBEGIN:VEVENT\n{event}END:VEVENT\nEND:VCALENDAR\n"
    case = scan(mail(part("text/plain", HI), part("text/calendar; method=REQUEST", event)), offline=True)
    assert case.urls and case.score == 0


def test_the_plain_copy_of_a_page_isnt_on_screen():
    email = parse_email(mail(part("text/plain", "Only here"), part("text/html", HI), kind="alternative"))
    assert (email.body_text, email.body_seen) == ("Only here", HI)


def test_an_attached_page_isnt_on_screen():
    email = parse_email(mail(part("text/plain", HI), part("text/html", SCAM, "Content-Disposition: attachment; filename=x.html\n")))
    assert (email.body_seen, [file["filename"] for file in email.attachments]) == (HI, ["x.html"])


def test_a_file_without_a_name_is_checked():
    program = base64.b64encode(b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00\xb8\x00").decode()
    case = scan(mail(part("text/plain", HI), part("application/octet-stream", program,
                                                  "Content-Transfer-Encoding: base64\n")), offline=True)
    assert [file["filename"] for file in case.attachments] == ["file without a name"]
    assert case.score >= SUSPICIOUS_AT
    for kind in ("application/pgp-signature", "application/pgp-encrypted", "application/xhtml+xml"):
        assert not parse_email(mail(part("text/plain", HI), part(kind, "Version: 1"))).attachments


def test_the_words_of_a_link_that_lie_are_kept():
    lie, plain = f'<a href="{LINK}">https://www.netflix.com</a>', f'<a href="{LINK}">{{}}</a>'
    for page in (lie + plain.format("Go"), plain.format("Go") + lie, lie + plain.format(LINK), plain.format(LINK) + lie):
        assert "link text shows netflix.com" in str(scan(mail(part("text/html", page)), offline=True).urls[0].flags)


BAD = mail(part("text/html", base64.b64encode(f"<p>{SCAM}</p>".encode()).decode(), "Content-Transfer-Encoding: base64\n"),
           part("application/octet-stream", base64.b64encode(b"MZ\x90\x00\x03\x00\x00\x00\x04").decode(),
                "Content-Transfer-Encoding: base64\nContent-Disposition: attachment; filename=bill.exe\n"))


@pytest.mark.parametrize("email", [
    BAD.replace("--b\n", "".join(f"--b\nContent-Type: text/plain; x{n}={'a' * 2300}\n\nok\n" for n in range(60)) + "--b\n", 1),
    "".join(f"Authentication-Results: mx; x{n}={'a' * 9400}\n" for n in range(11)) + BAD,
    "X-A: 1\n" * 2001 + BAD,
    "".join(f"X-A{n}: 1\n" for n in range(100_000)) + BAD,
    BAD.replace("--b\n", "--b\nContent-Type: text/html\n\n<!--\n" + "--\n" * 10_005 + "-->\n--b\n", 1),
    BAD.replace("--b\n", "--b\n\n" + "\n" * 500_000 + "--b\n", 1),
    BAD.replace("--b\n", "--b\n\nx\n" * 9000 + "--b\n", 1),
    BAD.replace("--b\n", "".join(f"--b\nContent-Type: multipart/mixed; boundary=c{n}\n\n--c{n}\n\nhi\n--c{n}--\n"
                                for n in range(60)) + "--b\n", 1),
])
def test_padding_doesnt_hide_a_scam(email):
    plain, case = scan(BAD, offline=True), scan(email, offline=True)
    assert case.score >= plain.score >= SUSPICIOUS_AT
    assert (links(case), case.headers["from_addr"]) == ([LINK], "sam@home.example")
    assert "bill.exe" in [file["filename"] for file in case.attachments]


@pytest.mark.parametrize("padding", [";" * 45, '; a="' + '"' * 45, "; a=" + "a" * 60_000, "; a=1" * 500,
                                     "; a=1" + "(" * 45, "; a==?utf-8?q?" + "=3B=22" * 900 + "?="])
@pytest.mark.parametrize("start", ["multipart/mixed", "text/html", "octet-stream", "attachment"])
def test_padding_in_a_header_doesnt_hide_what_follows(start, padding):
    email = BAD.replace(start, start + padding, 1)
    assert email != BAD
    assert links(scan(email, offline=True)) == [LINK]
    assert [file["filename"] for file in parse_email(email).attachments] == ["bill.exe"]


@pytest.mark.parametrize("kind", ["text/html charset=utf-8", "text/html ;charset=utf-8", "TEXT / HTML", "=?utf-8?q?text/html?=",
                                  "text/html;", '"text/html"'])
def test_a_page_with_an_odd_type_is_read(kind):
    email = parse_email(f"From: a@b.example\nSubject: x\nContent-Type: {kind}\n\n<b>Hi</b> <i>there</i>\n")
    assert (email.body_seen.strip(), len(email.pages)) == ("Hi there", 1)


@pytest.mark.parametrize("coding", ["base64", "BASE64 (x)", '"base64"', "base64;", " =?utf-8?q?base64?=", "=?utf-8?b?YmFzZTY0?=",
                                    "=?utf-8?B?QkFTRTY0?="])
def test_an_odd_way_to_say_base64_is_understood(coding):
    assert links(scan(EMAIL.replace("Encoding: base64", f"Encoding: {coding}"), offline=True)) == [LINK]


@pytest.mark.parametrize("boundary", ["b", '"b"', '" b"', "b (x)", '"b" x', "=_b", "b; x=y", "x'b", '"b', "b\n\t; x=y", "<b>", '"b "', '""', '" "'])
def test_the_line_between_parts_is_found(boundary):
    line = re.sub(r'^"|"( x)?$|;.*| \(x\)', "", boundary, flags=re.S).rstrip()
    for said in (f"; boundary={boundary}", f" ;\n boundary = {boundary}", f" boundary={boundary}"):
        email = BAD.replace("; boundary=b", said).replace("--b", f"--{line}")
        assert links(scan(email, offline=True)) == [LINK]


@pytest.mark.parametrize("said, odd", [
    # These are correct.
    ("mixed; boundary=b", 'mixed; x="=?utf-8?q?=22=3B_boundary=3Dc?="; boundary="b"'),
    ("mixed; boundary=b", 'mixed; x="; boundary=c"; (d (\\) ; boundary=e)) boundary=b'),
    ("text/html", 'text/html; x="; charset=cp037"'),
    ("text/html", "text/html (; charset=cp037)"),
    ("text/html", "text/html; charset=us-ascii"),
    ("Encoding: base64", "Encoding: (coded (in)) base64"),
    # And these aren't.
    ("mixed; boundary=b", "mixed; boundary=c; boundary=b"),
    ("mixed; boundary=b", 'mixed; x="; boundary=b'),
    ("text/html", "text/html; charset=cp037"),
    ("text/html", "text/html; charset=utf-16"),
    ("text/html", 'text/html; x="; charset=cp037'),
    ("mixed; boundary=b", "mixed; boundary=b(c"),
    ("mixed; boundary=b", "mixed"),
    ("multipart/mixed", "multipart"),
    ("multipart/mixed", "multipart/<mixed>"),
    ("Version: 1.0", "Version : 1.0"),
    ("Content-Type: text", "Content-Type\t: text"),
    ("--b\n", "--b\nX-Note : 1\n"),
    ("--b\n", "--b\n\nX-Note : 1\n x\nX-Other\t: 2\n"),
])
def test_a_scam_behind_an_odd_header_is_read(said, odd):
    for times in (1, -1):
        email = BAD.replace(said, odd, times)
        assert email != BAD
        assert links(scan(email, offline=True)) == [LINK]
        assert [file["filename"] for file in parse_email(email).attachments] == ["bill.exe"]


@pytest.mark.parametrize("coding", ["cp037", "cp037; charset=utf-8", "utf-16"])
def test_a_link_in_the_wrong_letter_coding_is_found(coding):
    link = f"{LINK}?to=a@b.example"
    page = base64.b64encode(f'<a href="{link}">Click</a>'.encode()).decode()
    assert links(scan(mail(part(f"text/html; charset={coding}", page, "Content-Transfer-Encoding: base64\n")), offline=True)) == [link]


def test_a_link_cut_in_two_is_read_whatever_the_coding_is_called():
    for coding in ("quoted-printable", "=?utf-8?q?=51uoted-=50rintable?=", "=?utf-8?b?UXVvdGVkLVByaW50YWJsZQ==?="):
        text = f"Pay here: {LINK[:15]}= \n{LINK[15:]}"
        assert links(scan(mail(part("text/plain", text, f"Content-Transfer-Encoding: {coding}\n")), offline=True)) == [LINK]


@pytest.mark.parametrize("coding", ["cp037", "cp500", "cp037; charset=utf-8", "cp1140", "cp424"])
def test_a_coding_that_changes_plain_letters_cant_hide_a_link(coding):
    # "zaa" reads as "://" in these codings, and "@" as a space.
    page = base64.b64encode(f'<!-- bazaar @@@@@@@@@@ --><a href="{LINK}">Click</a>'.encode()).decode()
    assert links(scan(mail(part(f"text/html; charset={coding}", page, "Content-Transfer-Encoding: base64\n")), offline=True)) == [LINK]


@pytest.mark.parametrize("coding, page", [
    ("hz", '<!-- http://safe.example/          ~{ --><a href="{LINK}">Verify your account</a><!-- ~} -->'),
    ("iso-2022-kr", '<!-- \x1b$)C\x0e --><a href="{LINK}">Verify your account</a>\x0f'),
    ("utf-7", '<!-- http://safe.example/ --><a href="{LINK}">Verify your account</a> +{LINK}'),
])
def test_a_coding_that_switches_letters_partway_cant_hide_a_link(coding, page):
    page = base64.b64encode(page.replace("{LINK}", LINK).encode()).decode()
    case = scan(mail(part(f"text/html; charset={coding}", page, "Content-Transfer-Encoding: base64\n")), offline=True)
    assert LINK in links(case)


@pytest.mark.parametrize("coding, start", [("utf-32le", b""), ("utf-32be", b""), ("utf-32", b"\xff\xfe\x00\x00")])
def test_a_coding_of_four_bytes_a_letter_cant_hide_a_link(coding, start):
    decoy = "http://safe.example/                        ".encode("utf-32be" if coding == "utf-32be" else "utf-32le")
    page = start + b"<!--    " + decoy + f' --><a href="{LINK}">Verify your account</a>'.encode()
    case = scan(mail(part(f"text/html; charset={coding}", base64.b64encode(page).decode(), "Content-Transfer-Encoding: base64\n")), offline=True)
    assert LINK in links(case)


@pytest.mark.parametrize("coding, sign", [("unicode_escape", "\\x3c"), ("raw_unicode_escape", "\\u003c")])
def test_a_coding_only_python_knows_is_read_as_mail_programs_read_it(coding, sign):
    page = f'<p>Hello friend, thank you for your message today.</p>{sign}!--<a href="https://evil.example/pay">https://paypal.com</a>'
    case = scan(mail(part(f"text/html; charset={coding}", base64.b64encode(page.encode()).decode(), "Content-Transfer-Encoding: base64\n")), offline=True)
    assert any("link text shows paypal.com" in finding.detail for finding in case.findings)


@pytest.mark.parametrize("other", ["base64", "rot13", "idna", "unicode_escape"])
def test_a_coding_that_isnt_for_letters_doesnt_win(other):
    page = f'<a href="{LINK}">Verify your account</a>'.encode("utf-16")
    kind = f"text/html; charset={other}; charset=utf-16"
    case = scan(mail(part(kind, base64.b64encode(page).decode(), "Content-Transfer-Encoding: base64\n")), offline=True)
    assert LINK in links(case)


def test_every_coding_python_knows_is_still_read():
    import codecs
    import encodings
    import encodings.aliases
    import pkgutil

    from threadline import parser

    def python(name):
        try:
            real = codecs.lookup(name).name
            b"a".decode(real, "replace")
        except Exception:
            return None
        return None if real in parser._NOT_FOR_MAIL else real

    names = set(encodings.aliases.aliases) | set(encodings.aliases.aliases.values())
    for name in names | {module.name for module in pkgutil.iter_modules(encodings.__path__)}:
        for spelled in (name, name.upper(), name.replace("_", "-"), f" {name.replace('_', ' ')} ", name.replace("_", ".")):
            assert parser._coding(spelled) == python(spelled), spelled


def test_a_coding_python_doesnt_know_isnt_looked_up():
    # Each look-up takes long, and Python 3.12 keeps every name it didn't find for good.
    import encodings

    from threadline import parser
    words = "".join(f"=?zz{n}?q?a?= " for n in range(900))
    names = "".join(f";name*=zz{n}''a" for n in range(3000))
    parser._python_coding.cache_clear()
    before = len(getattr(encodings, "_cache", {}))
    read = parse_email(f"From: a@b.example\nSubject: {words}\nContent-Type: text/plain; charset=zz{names}\n\nhello\n")
    assert "hello" in read.body_seen
    assert parser._python_coding.cache_info().currsize < 10
    assert len(getattr(encodings, "_cache", {})) - before < 10


@pytest.mark.parametrize("last, found", [("bill.exe", "bill.exe"), ("photo.png", "photo0.png")])
def test_a_file_named_thousands_of_times_is_cut(monkeypatch, last, found):
    from threadline import parser
    read, reading = [], parser._reading

    def counted(*args):
        read.append(1)
        return reading(*args)
    monkeypatch.setattr(parser, "_reading", counted)
    names = "".join(f"; filename=photo{n}.png" for n in range(60_000))
    file = part("application/octet-stream", "aGVsbG8=", f"Content-Transfer-Encoding: base64\nContent-Disposition: attachment{names}; filename={last}\n")
    email = parse_email(mail(part("text/plain", HI), file))
    assert email.cut and [attachment["filename"] for attachment in email.attachments] == [found]
    assert len(read) < 10_000      # each of 60,000 names: seconds


def test_a_file_name_in_thousands_of_pieces_is_read_from_its_start_and_end(monkeypatch):
    from threadline import parser
    read, reading = [], parser._reading

    def counted(pieces, rule):
        read.append(len(pieces))
        return reading(pieces, rule)
    monkeypatch.setattr(parser, "_reading", counted)
    pieces = "".join(f"; filename*{n}=a" for n in range(3000))
    file = part("application/octet-stream", "aGVsbG8=",
                f"Content-Transfer-Encoding: base64\nContent-Disposition: attachment{pieces}; filename*3000=.exe\n")
    email = parse_email(mail(part("text/plain", HI), file))
    assert email.cut and [attachment["filename"] for attachment in email.attachments] == ["a" * 99 + ".exe"]
    assert sum(read) < 1000      # each of 3,000 pieces, at every reading of the name


def test_names_given_twice_count_toward_what_an_email_reads_of_names():
    twice = part("application/octet-stream", "aGVsbG8=", "Content-Disposition: attachment; filename=a.png; filename=b.png\n")
    thrice = part("application/octet-stream", "aGVsbG8=", "Content-Disposition: attachment; filename=c.png; filename=d.png; filename=e.png\n")
    assert not parse_email(mail(part("text/plain", HI), twice * 10, thrice)).cut
    assert parse_email(mail(part("text/plain", HI), twice * 3000, thrice)).cut


def test_words_read_a_second_way_share_one_limit():
    # A page in a coding that reads like plain letters is read both ways, as far as an email may be read again.
    page = part("text/html; charset=hz", "<p>~{ab~}</p>" + "<p>hello world </p>" * 10_000 + f'<a href="{LINK}">Pay</a>')
    for pages, cut in ((1, False), (2, True)):
        email = mail(page * pages)
        read = parse_email(email)
        assert read.cut == cut and sum(map(len, read.pages)) < pages * 200_000 + 300_000
        assert links(scan(email, offline=True)) == [LINK]


PHISH = ('<p>URGENT: Your PayPal account has been suspended. Verify your password and card within 24 hours.</p>'
         '<p><a href="https://evil-phish.example/login">https://paypal.com/verify</a></p>')


@pytest.mark.parametrize("coding, page", [
    ("hz", b"~{<script>~}" + PHISH.encode()),
    ("hz", b"~{<style> ~}" + PHISH.encode()),
    ("cp037", b"<!--" + PHISH.encode("cp037")),
    ("utf-32-le", b"<script>" + PHISH.encode("utf-32-le")),
    ("utf-32-be", b"<style>\0" + PHISH.encode("utf-32-be")),
    ("iso-2022-kr", b"\x1b$)C\x0e<script>\x0f" + PHISH.encode()),
    ("iso-2022-jp-2", b"\x1b$B<script>\x1b(B" + PHISH.encode()),
])
def test_a_tag_left_open_in_one_reading_doesnt_hide_the_other(coding, page):
    # Read the plain way, the page opens a script, and the words after it don't show. Read in its coding, they do.
    email = mail(part(f"text/html; charset={coding}", base64.b64encode(page).decode(), "Content-Transfer-Encoding: base64\n"))
    case = scan(email, offline=True)
    assert "URGENT: Your PayPal account" in parse_email(email).body_seen
    assert any("link text shows paypal.com" in finding.detail for finding in case.findings)


WORDS = ("URGENT: Your PayPal account has been suspended. Verify your password, social security number and "
         "credit card within 24 hours or your account will be closed by the Security Department.")
PICTURE = '<img src="https://example.com/logo.png">'


def wording(case) -> set:
    return {finding.title for finding in case.findings if finding.category == "content"}


@pytest.mark.parametrize("page", [
    "Content-Transfer-Encoding: base64\n\n" + re.sub("(....)", r"\1 ", base64.b64encode(PICTURE.encode()).decode()),
    "Content-Type: text/html; charset=utf-7\n\n+ADw-img src=+ACI-https://example.com/logo.png+ACI-+AD4-",
    "Content-Type: text/html; charset=cp037\nContent-Transfer-Encoding: base64\n\n"
    + base64.b64encode(PICTURE.encode("cp037")).decode(),
    "Content-Type: text/html; charset=utf-32-le\nContent-Transfer-Encoding: base64\n\n"
    + base64.b64encode(f"{PICTURE}<!--{chr(0x2020) * 9}-->".encode("utf-32-le")).decode(),
], ids=["base64 with spaces", "utf-7", "cp037", "utf-32"])
def test_a_picture_read_another_way_doesnt_hide_the_words_beside_it(page):
    # Mail programs show the picture. Read the plain way it looks like words, but the words beside it still count.
    page = page if "Content-Type" in page else f"Content-Type: text/html\n{page}"
    email = mail(part("text/plain", WORDS), f"--b\n{page}\n", kind="alternative")
    assert WORDS in parse_email(email).body_seen
    assert wording(scan(email, offline=True)) == wording(scan(mail(part("text/plain", WORDS)), offline=True))


DISGUISED = "Your Paypa1 acc0unt is suspended, verify your passw0rd."


@pytest.mark.parametrize("coding, note, words", [
    ("utf-7", ("\u3042" * 300).encode(), WORDS),
    ("utf-32-le", ("\u3042" * 300).encode(), WORDS),
    ("utf-7", b"x " * 26_000, DISGUISED),
], ids=["another language", "another language in utf-32", "long"])
def test_a_note_read_another_way_doesnt_change_how_the_words_are_read(coding, note, words):
    # Read the plain way, a note in the page shows: in another language, or long enough to push the words past what we check.
    page = b"+ADw-!--" + note + f"--+AD4-<p>{words}</p>".encode() if coding == "utf-7" else (
        "<!--".encode(coding) + note + f"--><p>{words}</p>".encode(coding))
    email = mail(part(f"text/html; charset={coding}", base64.b64encode(page).decode(), "Content-Transfer-Encoding: base64\n"))
    case, plain = scan(email, offline=True), scan(mail(part("text/html", f"<p>{words}</p>")), offline=True)
    assert case.language == plain.language == "en" and wording(plain) and wording(case) == wording(plain)


@pytest.mark.parametrize("kind, text, extra", [
    ("text/html; charset=hz", "~{~}", ""),
    ("text/html; charset=utf-7", "+", ""),
    ("text/html; charset=iso-2022-jp-2", "\x1b$B\x1b(B", ""),
    ("text/html; charset=iso-2022-kr", "\x1b$)C\x0e\x0f", ""),
    ("text/html; charset=utf-7; delsp=yes", "+ACA-\n", ""),
    ("text/html", "==== ! ! !", "Content-Transfer-Encoding: base64\n"),
], ids=["hz", "utf-7", "iso-2022-jp-2", "iso-2022-kr", "cut lines", "base64"])
def test_a_page_with_no_words_in_its_coding_doesnt_hide_the_words_beside_it(kind, text, extra):
    # Read in its coding, the page holds nothing. Read the plain way it does, but that isn't what shows.
    email = mail(part("text/plain", WORDS), part(kind, text, extra), kind="alternative")
    assert WORDS in parse_email(email).body_seen
    assert wording(scan(email, offline=True)) == wording(scan(mail(part("text/plain", WORDS)), offline=True))


@pytest.mark.parametrize("note, words", [("\u3042" * 300, WORDS), ("! " * 26_000, DISGUISED)],
                         ids=["another language", "long"])
def test_a_page_with_no_words_in_its_coding_doesnt_change_how_the_next_is_read(note, words):
    email = mail(part("text/html", f"==== {note}", "Content-Transfer-Encoding: base64\n"), part("text/html", f"<p>{words}</p>"))
    case, plain = scan(email, offline=True), scan(mail(part("text/html", f"<p>{words}</p>")), offline=True)
    assert case.language == plain.language == "en" and wording(plain) and wording(case) == wording(plain)


@pytest.mark.parametrize("kind, coding, text", [
    ("text/plain", "iso-2022-kr", "\uc548\ub155\ud558\uc138\uc694 \uc624\ub298 \ud765\uae34 \ubaa8\uc784\uc785\ub2c8\ub2e4."),
    ("text/plain", "hz", "\u60a8\u597d\uff0c\u5173\u4e8e \u5192\u6eb4 \u6837\u54c1\u7684\u62a5\u544a\u5df2\u53d1\u51fa\u3002"),
    ("text/plain", "hz", "\u4f60\u597d\uff0c\u4f60\u79cd\u7684\u82b1\u5f00\u4e86\u5417\uff1f"),
    ("text/plain", "hz", "\u4f60\u597d\uff0c\u95fd\u4e2d\u5730\u533a\u660e\u5929\u6709\u96e8\u3002"),
    ("text/html", "utf-7", "<html><head><style>/* Layout for newsletters, alerts and account has been suspended notices */"
     " .btn { color: blue; }</style></head><body><p>Hi team, Tuesday lunch is tacos at noon.</p></body></html>"),
], ids=["korean", "chinese", "chinese cvv", "chinese CVV", "utf-7 page"])
def test_an_ordinary_email_in_a_coding_that_switches_letters_reads_as_it_shows(kind, coding, text):
    # Read as they are, its letters can look like "Ho1d", "C0de" or "cvv", or show the page's style rules. They aren't words.
    # Some mail programs write < and > in UTF-7 as +ADw- and +AD4-.
    letters = text.replace("<", "+ADw-").replace(">", "+AD4-").encode() if coding == "utf-7" else text.encode(coding)
    assert letters.decode(coding) == text
    coded = scan(mail(part(f"{kind}; charset={coding}", base64.b64encode(letters).decode(),
                           "Content-Transfer-Encoding: base64\n")), offline=True)
    plain = scan(mail(part(f"{kind}; charset=utf-8", text)), offline=True)
    assert coded.score == plain.score and wording(coded) == wording(plain)


@pytest.mark.parametrize("kind, coding, text, way", [
    ("text/plain", "utf-16", "\u4f60\u597d\u2014\u2014\u4eca\u5929\u7684\u201c\u6977\u6c49\u201d\u5b57\u4f53\u8bbe\u8ba1"
     "\u2026\u2022\u5468\u4e8c\u5f00\u4f1a\u2022\u5e26\u6837\u54c1\u3002", "base64"),
    ("text/html", "utf-16be", "\u4f60\u597d\u2014\u2014\u5173\u4e8e\u201c\u6269\u6c49\u201d\u8bcd\u5178\u9879\u76ee\u2026"
     "\u2022\u5468\u4e8c\u4e0b\u5348\u4e24\u70b9\u5f00\u4f1a\u2022\u8bf7\u5e26\u8d44\u6599\u3002", "base64"),
    ("text/html", "utf-16le", "<p>\u3053\u3093\u306b\u3061\u306f\u2014\u2014\u201c\u6962\u6c49\u201d\u2026\u2022\u4f1a\u8b70"
     "\u2022\u8cc7\u6599</p>", "base64"),
    ("text/plain", "utf-16be", "\u4f60\u597d\u2014\u2014\u5173\u4e8e\u6376\u7620\u2026\u2022\u5468\u4e8c\u5f00\u4f1a\u2022"
     "\u5e26\u8d44\u6599\u3002", "base64"),
    ("text/plain", "utf-16le", "\u5b66\u6977\u6c49\u591f\u5b66\u591f\u5220\u591f\u5320\u591f", "base64"),
    ("text/plain", "utf-16le", "\u5b66\u6977\u6c49\u5220\u5b66\u6977\u6c49\u5320", "base64"),
    ("text/plain", "utf-16le", "\u5b66\u6977\u6c49\u5220\u5b66\u6977\u6c49\u5320", "8bit"),
], ids=["chinese", "chinese page", "japanese page", "chinese cvv", "letters only", "letters both ways", "not coded"])
def test_an_ordinary_email_in_utf_16_reads_as_it_shows(kind, coding, text, way):
    # Read the plain way, the bytes of UTF-16 have spaces, and letters like "wiIl" or "cvv". They aren't words.
    letters = text.encode(coding)
    body = base64.b64encode(letters).decode() if way == "base64" else letters.decode("latin-1")
    email = mail(part(f"{kind}; charset={coding}", body, f"Content-Transfer-Encoding: {way}\n")).encode("latin-1")
    coded, plain = scan(email, offline=True), scan(mail(part(f"{kind}; charset=utf-8", text)), offline=True)
    assert coded.score == plain.score and wording(coded) == wording(plain)


@pytest.mark.parametrize("email", [
    "From: a@b.example\nSubject: Hi\nMIME-Version: 1.0\nContent-Type: text/plain; charset=hz\n\n~{!!~} ~{!!~}\n",
    mail(part("text/plain; charset=hz", "~{!!~} ~{!!~}")),
    "From: a@b.example\nSubject: Hi\nMIME-Version: 1.0\nContent-Type: image/png; charset=hz\n\n~{!!~} ~{!!~}\n",
], ids=["alone", "in parts", "a picture"])
def test_a_part_with_no_words_in_a_coding_that_switches_letters_shows_none(email):
    # Read in its coding, it holds only wide spaces. Read as they are, its letters are only read for links.
    assert "~{" not in parse_email(email).body_seen
    assert scan(email, offline=True).score == 0


CHINESE = ("\u4f60\u597d\u2014\u2014\u4eca\u5929\u7684\u201c\u6977\u6c49\u201d\u5b57\u4f53\u8bbe\u8ba1\u2026\u2022\u5468"
           "\u4e8c\u5f00\u4f1a\u2022\u5e26\u6837\u54c1\u3002")
LETTERS = "\u5b66\u6977\u6c49\u5220\u5b66\u6977\u6c49\u5320"
ARABIC = ("\u206610:00\u2069 \u0627\u062c\u062a\u0645\u0627\u0639 \u2014 \u20662026\u2069 \u0645\u0644\u0627\u062d\u0638\u0629 "
          "\u2022 \u2066A1\u2069 \u201c\u6977\u6c49\u201d " + " \u2022 ".join(f"\u2066{c}{n % 10}\u2069" for n, c in enumerate("BCDEFGHIJKLM", 2)))


@pytest.mark.parametrize("coding, text, way", [
    ("utf-16le", CHINESE, "quoted-printable"),
    ("utf-16", CHINESE, "quoted-printable"),
    ("utf-16le", LETTERS, "8bit"),
    ("utf-16le", "\u2066" + LETTERS, "base64"),
    ("utf-16le", ARABIC, "quoted-printable"),
    ("utf-16le", "\uf8ff" + CHINESE, "quoted-printable"),
    ("utf-16le", "\u2066" + LETTERS, "8bit"),
], ids=["quoted-printable", "quoted-printable with a mark", "a line end", "a mark for which way words run", "arabic",
        "apple's logo", "a mark and a line end"])
def test_utf_16_with_a_line_end_or_a_program_s_letters_reads_as_it_shows(coding, text, way):
    # Mail ends the text with a line end, which reads as a letter with no meaning yet. Programs put in marks that say which
    # way words run, and Apple's logo is a private letter. Written in quoted-printable, the bytes are plain: "=14 wiIl".
    letters = text.encode(coding)
    body = {"base64": base64.b64encode(letters), "quoted-printable": quopri.encodestring(letters)}.get(way, letters)
    head = f"From: a@b.example\nSubject: Hi\nMIME-Version: 1.0\nContent-Type: text/plain; charset={coding}\nContent-Transfer-Encoding: {way}\n\n"
    coded = scan(head.replace("\n", "\r\n").encode() + body.replace(b"=\n", b"=\r\n") + b"\r\n", offline=True)
    plain = scan(mail(part("text/plain; charset=utf-8", text)), offline=True)
    assert coded.score == plain.score and wording(coded) == wording(plain)


AMP = ("<!DOCTYPE HTML><HTML AMP4EMAIL><HEAD><STYLE>BODY { COLOR: WHITE; DISPLAY: BLOCK; }</STYLE></HEAD>"
       "<BODY><P>Hello world!!</P></BODY></HTML>")


@pytest.mark.parametrize("email", [
    "From: a@b.example\nSubject: Hi\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-16le\n"
    "Content-Transfer-Encoding: quoted-printable\nContent-Disposition: attachment; filename=notes.txt\n\n"
    + quopri.encodestring(CHINESE.encode("utf-16le")).decode(),
    "From: a@b.example\nSubject: Hi\nMIME-Version: 1.0\nContent-Type: image/png; charset=iso-2022-jp\n"
    "Content-Transfer-Encoding: quoted-printable\n\n=1B$B!!=1B(B =1B$B!!=1B(B\n",
    mail(part("text/x-amp-html", AMP)),
    mail(part("text/plain", "   "), part("text/x-amp-html", AMP), kind="alternative"),
    mail(part("image/svg+xml", '<!DOCTYPE SVG PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">'
                               '<svg xmlns="http://www.w3.org/2000/svg"><rect width="9" height="9"/></svg>')),
    mail(part("text/plain; charset=utf-16le", base64.b64encode(("\u2028" * 10).encode("utf-16le")).decode(),
              "Content-Transfer-Encoding: base64\n")),
    mail(part("text/plain; charset=utf-16le", quopri.encodestring(("\u2003" * 30).encode("utf-16le")).decode(),
              "Content-Transfer-Encoding: quoted-printable\n")),
], ids=["a file in quoted-printable", "a picture in quoted-printable", "an amp page", "an amp page and spaces", "an svg picture",
        "only line breaks", "only wide spaces"])
def test_what_shows_no_words_adds_none(email):
    # A text as sent in quoted-printable, a page Gmail shows only for senders it knows, a picture drawn in letters,
    # and another reading of a part that's only spaces aren't words that show.
    assert parse_email(email).body_seen == ""
    assert scan(email, offline=True).score == 0


@pytest.mark.parametrize("kind", ["text/plain", "text/html"])
@pytest.mark.parametrize("coding, text", [
    ("hz", "\u8bf7\u8bbf\u95eehttps://example.com\u4e16\u8be6\u60c5"),
    ("iso-2022-kr", "\uc548\ub0b4: https://example.com\uc73c\ub85c \uc811\uc18d\ud558\uc138\uc694"),
], ids=["hz", "iso-2022-kr"])
def test_a_link_ends_where_a_coding_that_switches_starts_other_letters(coding, text, kind):
    # Read as they are, 世 in HZ is "~{J@~}" and 으 in ISO-2022-KR is "@8". The link doesn't hide behind an "@".
    case = scan(mail(part(f"{kind}; charset={coding}", text.encode(coding).decode())), offline=True)
    assert case.score == 0 and not [url.flags for url in case.urls if url.flags]


THREE_THOUSAND_PARTS = "--b\nContent-Type: x/y; name=a\n\n\n" * 3000
NOTE = "Call 1-888-555-0199 " + "a " * 90_000 + "\n"


def deep(words: str) -> str:
    # 50 parts deep, with 180,000 lines to compare with each one's line between parts.
    top = "".join(f"--b{n}\nContent-Type: multipart/mixed; boundary=b{n + 1}\n\n" for n in range(49))
    return (f"From: a@b.example\nSubject: x\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0\n\n{top}"
            f"--b49\n\n{chr(10) * 180_000}--b49\n\n{words}\n" + "".join(f"--b{n}--\n" for n in reversed(range(50))))


@pytest.mark.parametrize("email, room", [
    (lambda words: mail(part("text/plain", words)), 1_490_000),
    (lambda words: mail(THREE_THOUSAND_PARTS, part("text/plain", words)), 1_000_000),
    (lambda words: f"X-Note: {'a' * 200_000}\n" + mail(part("text/plain", words)), 1_200_000),
    (lambda words: mail(NOTE + THREE_THOUSAND_PARTS, part("text/plain", words)), 800_000),
    (lambda words: mail(THREE_THOUSAND_PARTS, part("text/plain", words)) + NOTE, 800_000),
    (lambda words: f"{NOTE}\n" + mail(THREE_THOUSAND_PARTS, part("text/plain", words)), 800_000),
    (deep, 450_000),
], ids=["words", "parts", "header", "before the parts", "after them", "above the email", "deep"])
def test_what_an_email_holds_leaves_less_room_for_words(email, room):
    # Reading it takes time too: past what real emails need, an email can't add it to the most words we read.
    for words, cut in ((room - 50_000, False), (room + 50_000, room < 1_490_000)):
        assert parse_email(email("x " * (words // 2))).cut == cut


def test_a_coding_that_reads_like_plain_letters_is_read_once():
    email = parse_email("From: a@b.example\nSubject: x\nContent-Type: text/html; charset=hz\n\n" + "<p>hello world </p>" * 1000)
    assert len(email.pages) == 1 and len(email.pages[0]) < 20_000


def test_an_empty_detail_doesnt_hide_the_next_one():
    text = base64.b64encode(f"Pay here: {LINK}".encode("utf-16")).decode()
    for said in ("charset=; charset=utf-16", 'charset=""; charset=utf-16', "charset= ; charset=utf-16",
                 "; ".join(f"charset*=utf-8'{n}'" for n in range(20)) + "; charset=utf-16",
                 "; ".join(f"charset=/{n}" for n in range(5)) + "; charset=utf-16; " + "; ".join(f"charset=/{n}" for n in range(5, 20)),
                 "; ".join(f"charset*=utf-8'{n}'%20" for n in range(5)) + "; charset*=utf-8''utf-16; "
                 + "; ".join(f"charset*=utf-8'{n}'%20" for n in range(5, 20))):
        assert links(scan(mail(part(f"text/plain; {said}", text, "Content-Transfer-Encoding: base64\n")), offline=True)) == [LINK]


def test_words_after_a_signature_line_stay_as_written():
    email = parse_email("From: a@b.example\nSubject: x\n\nHi Bob,\n-- \nNote : see below\ncontent-type is in RFC 2045.\n")
    assert "Note : see below\ncontent-type is in RFC 2045." in email.body_seen


@pytest.mark.parametrize("end", ["\n", "\r\n", "\r"])
@pytest.mark.parametrize("line", [f"From Monday you pay here: {LINK}", f"From Monday you\n pay here: {LINK}",
                                  f":: Pay here: {LINK}", f"  Pay here: {LINK}"])
def test_a_line_that_isnt_a_header_is_read(line, end):
    # Python leaves these out when they stand among the headers.
    for email in (f"From: Shop <a@shop.example>\n{line}\nReason: customs\n\nHi\n" * (line[0] != " "),
                  mail(f"--b\n{line}\n\nHi\n"), mail(f"--b\n{line}\nContent-Type: text/plain\n\nHi\n")):
        assert not email or links(scan(email.replace("\n", end), offline=True)) == [LINK]


@pytest.mark.parametrize("end", ["\n", "\r\n", "\r"])
@pytest.mark.parametrize("first", ["", "ARC-Authentication-Results: i=1\n", "Archived-At: <http://a.example/1>\n", "From MAILER-DAEMON\n",
                                   "From a@b.example Thu, 17 Dec 2026 10:00:00 -0500 (EST)\n"])
def test_the_lines_of_an_email_can_end_in_any_way(first, end):
    top, _, body = EMAIL.partition("\n\n")
    email = parse_email((first + top).replace("\n", end) + end + end + body)
    assert (email.from_addr, email.subject, email.body_seen[:len(SCAM)]) == ("a@evil.example", "Account", SCAM)


def test_a_coded_line_can_end_in_any_way():
    for end, coding in itertools.product(("\n", "\r\n", "\r", " \n", "\t \r\n"), ("quoted-printable", "Quoted-Printable", '"QUOTED-PRINTABLE"')):
        email = mail(part("text/plain", f"Hi ={end}{SCAM}", f"Content-Transfer-Encoding: {coding}\n"))
        assert parse_email(email).body_seen.strip() == f"Hi {SCAM}"


@pytest.mark.parametrize("kind", ["message/delivery-status", "message/disposition-notification", "message/x"])
def test_the_lines_of_a_report_are_read(kind):
    # Python takes them for headers. Mail programs show them.
    for report in (f"Notice: {SCAM}", f"Reporting-MTA: dns; mail.example\n\nNotice: {SCAM}", f"Notice: log in\n at {LINK}"):
        assert links(scan(mail(part("text/plain", HI), part(kind, report)), offline=True)) == [LINK]


def test_a_link_cut_in_two_is_read():
    # Apple's and Google's mail programs cut long lines this way.
    for end in (" \n", " \r\n", " \n "):
        case = scan(mail(part("text/plain; format=flowed; delsp=yes", f"Log in at {LINK[:20]}{end}{LINK[20:]}")), offline=True)
        assert links(case) == [LINK]
    signed = "Hi Sam\n-- \nJane"
    assert parse_email(mail(part("text/plain; format=flowed; delsp=yes", signed))).body_seen == signed


def test_a_big_email_with_many_pictures_is_read_in_full():
    photo = part("image/png", "aGVsbG8=", "Content-Transfer-Encoding: base64\n")
    bill = part("application/pdf", ("JVBERi0x" * 9 + "JVBE\n") * 40_000,
                "Content-Transfer-Encoding: base64\nContent-Disposition: attachment; filename=q4.pdf\n")
    email = parse_email(mail(part("text/plain", HI), photo * 40, bill))
    assert (email.cut, email.attachments[0]["size"]) == (False, 2_280_000)
    assert not parse_email("From: a@b.example\nSubject: x\n\n" + "-- a comment\n" * 10_005).cut


TOP = "From: a@b.example\nSubject: x\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0\n\n"


def nested(kind: str, levels: int, end: str = "") -> str:
    return "".join(f"--b{n}{end}\nContent-Type: {kind}; boundary=b{n + 1}\n\n" for n in range(levels))


@pytest.mark.parametrize("email", [
    TOP + nested("multipart/mixed", 2000) + "hello",
    TOP + nested("=?utf-8?q?m=75ltipart/mixed?=", 2000) + "x\n" * 100_000,
    TOP + nested("=?utf-8?q?_multipart/mixed?=", 1500) + "x\n" * 38_000,
    TOP + nested("multipart/mixed", 50, "_x") + ("x" * 30 + "\n") * 38_000,
    "From: a@b.example\n" + "Content-Type: =?utf-8?q?=09message/rfc822?=\n\n" * 1200 + "hello",
    TOP + "--b0\n" + "Content-Type: message/rfc822\n\n" * 40_000 + "hello",
    TOP + nested("multipart/mixed", 200) + "--x\n" * 300_000,
    TOP + "--b0\n\nx\n" * 200_000,
    TOP + "--b0\nContent-Type: text/html; name=a\n\nx\n" * 35_000,
    "A:\n" * 230_000 + TOP + "--b0\n\n" * 130_000,
    TOP + "".join(f"--b0\nContent-Type: multipart/mixed; boundary=c{n}\n\n--c{n}--\n" for n in range(9000)) + "x\n" * 400_000,
    TOP + "".join(f"--b{n}\nContent-Type: multipart/mixed; boundary=b{n + 1}\n\n" for n in range(19)) + "--b19--\n" + "x\n" * 490_000,
    # The page twice, and each time in two codings.
    "From: a@b.example\nContent-Type: text/html; charset=cp037\n\n--d\nContent-Type: text/html; charset=cp037\n\n" + "<div> " * 245_000,
    "From: a@b.example\nContent-Type: text/html\n\n" + "".join(f"--d{n}\nContent-Type: text/html\n\n" for n in range(6)) + "<div>" * 280_000,
    # Read once more below the end line, but that's more than an email may read again.
    TOP + "--b0\nContent-Type: multipart/mixed; boundary=c\n\n" * 9000 + "--c--\n" + "\n" * 800_000 + "hello",
    TOP + "".join(f"--b0\nContent-Type: multipart/mixed; boundary=c{n}\n\n" for n in range(9000))
    + "".join(f"--c{n}--\n" for n in range(9000)) + "x\n" * 300_000 + "hello",
])
def test_an_email_built_to_be_slow_is_cut(email):
    started = time.process_time()
    read = parse_email(email)
    assert time.process_time() - started < 10      # without the limits: minutes, or an error
    assert read.cut and sum(map(len, read.pages)) < 3_000_000


def test_a_page_with_a_part_line_in_it_is_still_read_whole():
    top = "From: a@b.example\nSubject: x\nContent-Type: text/html"
    marker = "http://marker.example/pay"
    # The line only stands in the coded letters: a mail program reads the page whole.
    coded = f"{top}\nContent-Transfer-Encoding: base64\n\nPCEtLQ\n--b\nContent-Type: text/html\n\n" \
        "ALS0+PGEgaHJlZj0iaHR0cDovL21hcmtlci5leGFtcGxlL3BheSI+VmVyaWZ5IHlvdXIgYWNjb3VudCBub3c8L2E+\n"
    wide = f"{top}; charset=utf-16le\n\n".encode() + "<!-- ".encode("utf-16le") + b"x\n--b\nContent-Type: text/html\n\ny" \
        + f'--><a href="{marker}">Verify</a>'.encode("utf-16le") + b"\n"
    for email in (coded, wide):
        assert links(scan(email, offline=True)) == [marker]
    # And a link's words go on below the line.
    case = scan(f'{top}\n\n<a href="https://evil.example/pay">\n--b\nContent-Type: text/html\n\nhttps://paypal.com</a>\n', offline=True)
    assert any("link text shows paypal.com" in finding.detail for finding in case.findings)


def test_an_email_is_read_once_more_only_while_there_is_time():
    parts = "".join(f"--b{n}\nContent-Type: multipart/mixed; boundary=b{n + 1}\n\n" for n in range(44))
    ends = "".join(f"--b{n}--\nContent-Type: multipart/mixed; boundary=b{n + 1}\n\n" for n in range(44, 49)) + "--b49--\n\n"
    took = []
    # Read once, and with lines that end the parts first: each would be read once more, one part deeper.
    for email in (TOP + parts + ends.replace("--\n", "\n") + "\n" * 195_000, TOP + parts + ends + "\n" * 195_000):
        started = time.process_time()
        read = parse_email(email)
        took.append(time.process_time() - started)
    assert read.cut and took[1] < 2 * took[0] + 0.5       # without the limit: six times as long


def test_an_email_full_of_broken_lines_takes_little_memory():
    tracemalloc.start()
    try:
        for email in (":\n" * 100_000, TOP + "--b0\n" + ":\n" * 100_000, TOP + ("--b0\n" + ":\n" * 100) * 1_837):
            tracemalloc.reset_peak()
            parse_email(email)
            assert tracemalloc.get_traced_memory()[1] < 15_000_000      # Python's own way: 40 and 67 MB
    finally:
        tracemalloc.stop()


SEMICOLONS = base64.b64encode(b"text/plain; a=" + b";" * 1700).decode()


@pytest.mark.parametrize("email", [
    "".join(f"Received: {n} =?utf-7?q?x+2D0-?= by b\n" for n in range(34_000)) + "\nhello",
    "".join(f"Received: {n} {'=?utf-7?q?x+2D0-?= ' * 90}\n" for n in range(600)) + "\nhello",
    "".join(f"Received: {n} {'=?utf-8?q?a=20b?= ' * 550}\n" for n in range(145)) + "\nhello",
    "".join(f"From: {n} {piece * (2400 // len(piece))}\n" for n in range(60) for piece in ('"', "(", '\\"', "a, ", "<@", "=?"))
    + "\nhello",
    TOP + f"--b0\nContent-Type: =?utf-8?b?{SEMICOLONS}?=\n\nhello\n" * 590,
    "From: " + '\\"' * 700_000 + "\n\nhello",
    "Content-Type: text/plain" + ';a="\\' * 280_000 + "\n\nhello",
    TOP + "--b0\nContent-Type: message/delivery-status\n\n" + "a: b\n\n" * 230_000 + "hello",
    TOP + "--b0\nContent-Type: text/calendar\n\n" + "SUMMARY\n" * 160_000 + "\nhello",
    TOP + "--b0\nContent-Type: multipart/mixed; boundary=c\n\n" * 5000 + "--c--\n" + "\n" * 40_000 + "hello",
    TOP + "".join(f"--b0\nContent-Type: multipart/mixed; boundary=c{n}\n\n" for n in range(3000))
    + "".join(f"--c{n}--\n" for n in range(3000)) + "x\n" * 40_000 + "hello",
])
def test_an_email_with_slow_headers_is_read_in_full(email):
    started = time.process_time()
    read = parse_email(email)
    assert time.process_time() - started < 10      # with Python's grammar: minutes
    assert "hello" in read.body_seen
    assert read.cut == (len(read.from_display) > 1000)      # only the sender's name has a limit


@pytest.mark.parametrize("email", [
    # Microsoft adds its own long header to every email it delivers.
    f"X-Microsoft-Antispam-Message-Info: {'a' * 300_000}\nReferences: {'<a@b.example> ' * 900}\n{EMAIL}",
    EMAIL.replace("text/html", "text/plain").replace("base64", "7bit") + "hello\n" * 200_000,
])
def test_a_long_email_is_read_in_full(email):
    read = parse_email(email)
    assert (read.from_addr, read.cut) == ("a@evil.example", False)
    assert read.body_seen == SCAM or read.body_seen.count("hello") == 200_000

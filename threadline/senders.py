"""A person's own trusted and blocked senders, and what they do to a result.

One rule comes before the others: trusting somebody never hides a serious
warning. Trust can only stop a few minor signs (MINOR below) from showing
"Be careful" on their own, and only when our extension took the email from the
mailbox itself and the mail service that received it says it passed the
sender's sign-in checks. Everything not on that list counts as serious, so a
new check is serious until somebody decides otherwise.

    blocked                       at least "Be careful"
    trusted, sign-in checks fail  at least "Be careful"
    trusted and proven            "Be careful" becomes "Nothing found" when
                                  only minor signs led to it
    trusted, not proven           no change

"Likely scam" never changes. The lists belong to one account. They are applied
after the scan is finished and never become findings, so the AI, the saved
verdict, the public counts and other accounts never see them.

The proof is read from the email's headers, so where the email came from
matters. A pasted or uploaded one is whatever somebody gave the person: its
words can start with headers their writer made up. It can fail the check, and
that adds a warning, but it never proves anything (fetched). Only an email the
extension took from the mailbox can, and only with the marks of a mail service
we know, in the place where only that service writes. Even then the sign-in
checks speak for the sender's mail service, not for the person at the keyboard,
which is why trust does no more than quiet a minor sign.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, replace
from email.utils import getaddresses

import idna

from . import outcome, playbooks
from .models import INFO, OK, WARN
from .parser import _FREE_TEXT_RE, ParsedEmail, _find_source, _person, read_message
from .redirects import CROSS_DOMAIN_TITLE
from .urlscan import PLAIN_HTTP

TRUSTED = "trusted"
BLOCKED = "blocked"
LISTS = (TRUSTED, BLOCKED)
LIMIT = 200     # entries in each list, for one account

# How a scan ended for the sender's address.
PROVEN = "proven"
FAILED = "failed"       # "" when the headers can't say
ASKS = "asks"           # proven, but about money or secrets, so trust quiets nothing


# ---- the address ---------------------------------------------------------

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_DOMAIN = re.compile(rf"(?=.{{4,253}}\Z)(?:{_LABEL}\.)+(?=[a-z0-9-]*[a-z]){_LABEL}")
_MAILBOX = re.compile(r"[^\s\"(),:;<>@\[\]\\*]{1,64}")
_PHONE = re.compile(r"\+?[0-9\s().\-/]{3,40}")


def _hidden(text: str) -> bool:
    """True if some of it doesn't show, or turns the text around."""
    return any(unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp") for c in text)


def _domain(name: str) -> str:
    """The domain as mail servers write it. Letters outside English become
    xn--..., so a look-alike is another address and looks like one."""
    name = name.strip().rstrip(".").lower()
    if not name.isascii():
        try:
            name = idna.encode(name, uts46=True).decode("ascii")
        except idna.IDNAError:
            return ""
    return name if _DOMAIN.fullmatch(name) else ""


def _address(raw: str) -> str:
    if len(getaddresses([raw])) != 1:
        return ""
    address = _person(read_message(b"From: " + raw.encode("utf-8", "replace") + b"\n\n"), "from")[1]
    mailbox, _, domain = address.rpartition("@")
    mailbox, domain = unicodedata.normalize("NFC", mailbox), _domain(domain)
    return f"{mailbox}@{domain}" if domain and _MAILBOX.fullmatch(mailbox) else ""


def _text_sender(raw: str) -> str:
    """A phone number, a short code or a name such as "MyBank"."""
    if _PHONE.fullmatch(raw):
        number = re.sub(r"[^0-9]", "", raw)
        if len(number) > 6 and raw.startswith(("+", "00")):
            return "+" + (number if raw.startswith("+") else number[2:])
        # North American numbers are written with and without the 1.
        if len(number) == 10:
            return "+1" + number
        return "+" + number if len(number) == 11 and number[0] == "1" else number
    name = " ".join(unicodedata.normalize("NFKC", raw).casefold().split())
    return name if len(name) <= 64 and re.search(r"\w", name) else ""


def clean(raw, kind: str = "email") -> str:
    """The sender as it is kept and compared, or "" when it isn't one exact
    address or text sender."""
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 512:
        return ""
    raw = raw.strip()
    if _hidden(raw):
        return ""
    return _address(raw) if kind != "sms" or "@" in raw else _text_sender(raw)


def can_trust(sender: str) -> bool:
    """Email only, since anybody can fake the number on a text. Not when the
    part before the @ has letters that can pass for others: those show as they
    are, so nobody could tell the two apart in the list."""
    return "@" in sender and sender.isascii()


# ---- is it really from them ----------------------------------------------

_EXTENSION = re.compile(r"(?:chrome|moz|safari-web)-extension://[A-Za-z0-9._-]+")

_BY_RE = re.compile(r"\s*(?:from\s+\S+\s+)?by\s+(\S+)", re.I)
_RESULT_RE = re.compile(r"\s*(spf|dkim|dmarc)\s*=\s*([a-z]+)\b", re.I)
_FROM_DOMAIN_RE = re.compile(r"\bheader\.from\s*=\s*([^\s;]+)", re.I)
_END_RE = re.compile(rb"\r?\n\r?\n|\r\r")
_MAX_HEADERS = 300_000


def _google(host: str) -> bool:
    # 2002:a05: is how Gmail writes its own machines, the newest hop.
    return host == "mx.google.com" or host.startswith("2002:a05:")


def _microsoft(host: str) -> bool:
    return host.endswith(".outlook.com")


def _yahoo(host: str) -> bool:
    return host.endswith(".yahoo.com")


# The mail services that check every email that comes in and write their answer
# above everything the sender wrote. Another service may write nothing, and
# then a line that looks like its answer can be the sender's own.
_SERVICES = (_google, _microsoft, _yahoo)


def _plain(value: str) -> str:
    """A header without comments and quoted words, which can hold words the
    sender chose. "" when it can't be read for certain."""
    value = " ".join(value[:10_000].split())
    for _ in range(5):
        value = _FREE_TEXT_RE.sub(" ", value)
    return "" if re.search(r'[()"\\]', value) else value


def _signed_by(service, header: str, hops: list) -> bool:
    """True if this answer has the form its mail service gives it."""
    first = header.split(";")[0].strip().lower()
    if service is _google:
        return first == "mx.google.com" and any(host == first for host in hops)
    if service is _microsoft:       # no name, but always its own extra result
        return bool(hops) and "=" in first and bool(re.search(r"\bcompauth\s*=", header, re.I))
    return service is _yahoo and _yahoo(first)


def _answer(items: list) -> tuple[str, bool]:
    """The newest sign-in results, and whether the mail service that received
    the email certainly wrote them. Nothing below the first hop that isn't that
    service's own can count: the sender may have written it."""
    service, hops, newest, before = None, [], None, []
    for name, value in items:
        name = name.lower()
        if name == "authentication-results" and newest is None:
            newest, before = _plain(str(value)), list(hops)
        elif name.startswith("x-gmail-fetch"):
            return newest or "", False      # collected from another mailbox
        elif name == "received":
            by = _BY_RE.match(_plain(str(value)))
            host = by[1].lower().rstrip(".;") if by else ""
            if service is None:
                service = next((known for known in _SERVICES if known(host)), None)
            if service is None or not service(host):
                break
            hops.append(host)
    if newest is None:
        newest = next((_plain(str(v)) for n, v in items if n.lower() == "authentication-results"), "")
        return newest, False
    return newest, service is not None and _signed_by(service, newest, before)


def _refused(spf: str, dkim: str, dmarc: str) -> bool:
    bad = ("fail", "softfail", "permerror")
    return dmarc in bad or dmarc != "pass" and (spf in bad or dkim in bad)


# Money and secrets. The mailbox of somebody you trust can be broken into, and
# then this is what the email asks for, in a hurry and with every sign-in check
# passed. The other checks don't know all of these stories, so an email that
# mentions one of them keeps its warning.
_ASKS = re.compile(
    r"\b(?:gift ?cards?|vouchers?|wire|wiring|bank(?:ing)?|iban|swift|routing number|"
    r"account (?:number|details)|e-?transfers?|transfer|invoices?|payments?|overdue|unpaid|"
    r"(?:send|need|lend|owe)\b.{0,20}\b(?:money|cash|funds)|bitcoin|btc|usdt|crypto\w*|wallets?|"
    r"pass ?words?|pass ?codes?|pins?|codes?|log ?-?in|sign ?-?in|verify|"
    r"social (?:insurance|security)|credit card|whatsapp|telegram|remote access|anydesk|teamviewer)\b",
    re.I)


def _about_money_or_secrets(*texts: str) -> bool:
    return any(_ASKS.search(" ".join(unicodedata.normalize("NFKC", t).split())) for t in texts)


def fetched(origin: str, raw: str) -> bool:
    """True if our extension took this email from the mailbox itself. It sends
    those with the line ends of mail (\\r\\n). The box for pasted text in its
    window can only hold bare ones, so what is pasted there doesn't count."""
    head = raw[:65536].partition("\r\n\r\n")[0]
    return bool(_EXTENSION.fullmatch(origin or "")) and "\r\n" in head and \
        "\n" not in head.replace("\r\n", "")


def check(email: ParsedEmail, taken: bool = False) -> str:
    """How sure we are that this email comes from the address in From: PROVEN,
    ASKS, FAILED or "". `taken` says the extension fetched it (see fetched)."""
    found = _origin(email)
    if found == PROVEN and not taken:
        return ""
    if found == PROVEN and _about_money_or_secrets(
            email.subject, email.body_text, email.body_seen, email.body_hidden, email.body_also):
        return ASKS
    return found


def _origin(email: ParsedEmail) -> str:
    """PROVEN needs the receiving mail service's own DMARC pass for exactly the
    domain in From."""
    above, source = _find_source(email.raw)
    end = _END_RE.search(source, 0, _MAX_HEADERS)
    if source[:1] in (b"\r", b"\n") or not end and len(source) > _MAX_HEADERS:
        return ""       # no headers, or more than any real email has
    items = read_message(source[:end.start() if end else len(source)] + b"\r\n\r\n").raw_items()
    items = [(name, str(value)) for name, value in items]

    newest, theirs = _answer(items)
    parts = newest.split(";")
    results: dict = {}
    for part in parts:
        if found := _RESULT_RE.match(part):
            results.setdefault(found[1].lower(), found[2].lower())
    failed = _refused(email.spf, email.dkim, email.dmarc) or \
        _refused(*(results.get(k, "") for k in ("spf", "dkim", "dmarc")))

    senders = [value for name, value in items if name.lower() == "from"]
    if len(senders) != 1:
        return FAILED if senders else ""        # a real email never has two
    named = [address for _, address in getaddresses(senders)]
    ours = email.from_addr
    dmarc = [part for part in parts if re.match(r"\s*dmarc\s*=", part, re.I)]
    domains = _FROM_DOMAIN_RE.findall(dmarc[0]) if len(dmarc) == 1 else []
    if (theirs and not above.strip() and not email.cut and results.get("dmarc") == "pass"
            and len(domains) == 1 and len(re.findall(r"\bdmarc\s*=", newest, re.I)) == 1):
        if _domain(domains[0]) != _domain(ours.rpartition("@")[2]):
            return FAILED       # proven to be somebody else
        if len(named) == 1 and named[0].lower() == ours and named[0].isascii() == ours.isascii():
            return PROVEN
    return FAILED if failed else ""


# ---- what counts as minor ------------------------------------------------

# The signs trust may quiet, by title, and why each is safe to quiet when we
# know who wrote the email. Only as a "warn" about wording. Keep this short:
# anything that isn't here is serious.
MINOR = {
    "Urgency and pressure language":
        "Shops and clubs write \"last chance\" and \"act now\" in ordinary mail.",
    "Excessive punctuation":
        "Rows of exclamation marks are a writing style.",
    "Shouting case":
        "Capital letters are a writing style too, and sale mail is full of them.",
}
# And one about links: an address that starts with http:// and has nothing else
# odd about it. Old newsletters still use those.

# Notes that only say what was looked at, or what ordinary newsletters do too.
# Any other note is serious.
_PLAIN_NOTES = {
    "No links present", "Domain age", "URLhaus", CROSS_DOMAIN_TITLE,
    "Long redirect chain", "Return-Path on a mailing service", "Reputation checks skipped",
    "Some providers skipped", "Some links withheld from URLhaus",
}


def _minor_link(finding, case) -> bool:
    return (finding.category == "url" and finding.title.startswith("Suspicious link: ")
            and finding.detail.endswith(f": {PLAIN_HTTP}.")
            and all(u.flags in ([], [PLAIN_HTTP]) for u in case.urls))


def _is_minor(finding, case) -> bool:
    return finding.severity == WARN and (
        finding.category == "content" and finding.title in MINOR or _minor_link(finding, case))


def _worrying(page: dict) -> bool:
    """A page behind a link that we couldn't see, or that wants something."""
    return bool(page.get("threat_level") not in (None, "", "none") or page.get("has_password_field")
                or page.get("credential_fields") or page.get("run_command")
                or page.get("copied_signs") or page.get("bot_blocked"))


# Outside checks and our own readers. One of these that was asked and didn't
# answer leaves a hole, and trust doesn't cover holes.
_MUST_ANSWER = (outcome.VIRUSTOTAL, outcome.URLHAUS, outcome.ABUSEIPDB, outcome.HYBRID, outcome.RDAP,
                outcome.REDIRECTS, outcome.IMAGES, outcome.SPAMASSASSIN)


def _unfinished(case) -> bool:
    """True if a check was tried and gave no full answer, or couldn't start."""
    return any(item["answered"] < item["count"] if item["what"] in _MUST_ANSWER else
               item["what"] == outcome.SPAMASSASSIN_PART or item["what"] == outcome.BAYES and not item["count"]
               for item in case.activity)


def only_minor(case, run: outcome.Run) -> bool:
    """True if minor signs are all there is behind a "Be careful"."""
    if case.kind != "email" or run.ai_flagged or case.score >= outcome.MALICIOUS_AT:
        return False
    if any(outcome.from_verdict(v) == outcome.LIKELY_SCAM
           for v in (case.verdict, case.rules_verdict or case.verdict)):
        return False
    if _unfinished(case) or any(c["status"] == outcome.FAILED for c in outcome.check_list(case, run)):
        return False    # we couldn't look at everything
    if any(isinstance(page, dict) and _worrying(page) for page in [*run.sandbox, *run.deep_pages]):
        return False
    if any(isinstance(step, dict) and step.get("failed") for step in run.deep_steps or []):
        return False    # nor could the AI, when it looked further
    # An attached file, or a scam story we know the plan for. check() has read
    # the whole email for money and secrets; this is what we kept of it.
    if case.attachments or case.resolved_scam_type() != playbooks.GENERIC or \
            _about_money_or_secrets(str(case.headers.get("subject", "")), case.body_preview):
        return False
    signs = [f for f in case.findings if f.weight > 0 or f.severity != OK
             and not (f.severity == INFO and f.title in _PLAIN_NOTES)]
    return bool(signs) and all(_is_minor(f, case) for f in signs)


# ---- the result ----------------------------------------------------------

def result_for(mark: str, check: str, key: str, minor: bool) -> str:
    """The result to show, from the scan's own result (`key`). The one place
    that decides, for the page and for history."""
    if mark == BLOCKED or mark == TRUSTED and check == FAILED:
        return outcome.CANT_CONFIRM if key == outcome.NOTHING_FOUND else key
    if mark == TRUSTED and check == PROVEN and key == outcome.CANT_CONFIRM and minor:
        return outcome.NOTHING_FOUND
    return key


@dataclass
class View:
    """One sender on one account's lists, for one scan."""
    sender: str = ""        # as clean() gives it
    mark: str = ""          # "trusted", "blocked" or ""
    check: str = ""         # PROVEN, ASKS, FAILED or ""
    # The list it's on now, when that isn't the mark that counts (later_mark).
    now: str | None = None
    # False when the page sent the scan back to us, so its signs are only what
    # the page says they are, or when history keeps a more serious result for
    # the same message. Then trust quiets nothing.
    quiet: bool = True
    # The scan's own result, before the lists. apply() fills these in, and
    # history keeps them, so the lists never change what a scan found.
    key: str = ""
    score: int = 0
    minor: bool = False
    neutral: bool = False   # "Nothing found by our checks"


_FIRST = "Check with the person or company on a number you already have before you act."
_WARNINGS = "There are warning signs. "
NAME = "Your senders"
_BLOCKED = "This says it's from a sender you blocked."
_NOT_THEM = "This says it's from someone you trust, but it isn't proven to be them."
_UNPROVEN = "You trust this sender, but we can't prove this came from them, so that changed nothing."
_SURE = "You trust this sender, and this email passed their mail service's sign-in checks."
_QUIET = " Small signs alone didn't count."
_STILL = " We still show every serious warning."


def apply(view: View, shown: dict, case, run: outcome.Run) -> dict:
    """The fields of outcome.present() with this account's lists applied."""
    own = shown["outcome"]
    view.key, view.score, view.neutral = own["key"], shown["score"], own["tone"] == "neutral"
    view.minor = view.quiet and view.key == outcome.CANT_CONFIRM and only_minor(case, run)
    key = result_for(view.mark, view.check, view.key, view.minor)
    note, status = "", outcome.DONE
    if view.mark == BLOCKED:
        note, status = _BLOCKED, outcome.HIT
    elif view.mark == TRUSTED and view.check == FAILED:
        note, status = _NOT_THEM, outcome.HIT
    elif view.mark == TRUSTED and view.check in (PROVEN, ASKS):
        note = _SURE + (_QUIET if key != view.key else
                        _STILL if key != outcome.NOTHING_FOUND else "")
    elif view.mark == TRUSTED:
        note, status = _UNPROVEN, outcome.SKIPPED

    shown = {**shown, "sender_list": {
        "sender": view.sender, "list": view.mark if view.now is None else view.now, "note": note,
        "can_trust": can_trust(view.sender) and case.kind == "email" and key != outcome.LIKELY_SCAM}}
    if not note:
        return shown
    if key != view.key:
        # Worked out again, so small signs that now stand under a warning are
        # shown as warnings, and the other way round.
        if key == outcome.NOTHING_FOUND:
            told = outcome.present(replace(case, verdict=outcome.VERDICTS[key], rules_verdict="",
                                           score=outcome.fit(view.score, key)),
                                   replace(run, at_least=""))
        else:
            told = outcome.present(case, replace(run, at_least=key))
            told["outcome"]["advice"] = told["outcome"]["advice"].replace(_WARNINGS + _FIRST, _FIRST)
        told["outcome"]["case_score"] = own["case_score"]
        shown.update(told)
    if status == outcome.HIT:
        shown["outcome"] = {**shown["outcome"], "advice": f"{note} {shown['outcome']['advice']}"}
    # First, because the extension shows a limited number of checks.
    shown["checks"] = [{"name": NAME, "status": status, "detail": note}, *shown["checks"]]
    return shown


def later_mark(now: str, saved: dict | None) -> str:
    """Which mark counts when a link is opened for a finished scan. A page
    opened later may only add to a result, so a sender trusted since then
    doesn't quiet it, and one taken off the blocked list keeps its warning."""
    before = (saved or {}).get("list_mark", "")
    failed = (saved or {}).get("sender_check") == FAILED
    if now == BLOCKED or before == BLOCKED:
        return BLOCKED
    if failed and TRUSTED in (now, before):
        return TRUSTED
    return TRUSTED if now == before == TRUSTED else ""

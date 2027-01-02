"""Smishing (SMS/text-message scam) analysis.

Texts have no headers to authenticate, so the investigation leans on the
other analyst signals: who the sender claims to be vs. where the link really
goes, domain age, urgency language, and sender-number heuristics.
Produces the same Case shape as an email scan.
"""

from __future__ import annotations

import re
from collections.abc import Collection

from . import base_models
from .abroad import abroad_findings
from .advice import advice_for
from .clickfix import message_finding
from .content import PRESSURE, content_findings
from .disguise import disguise_findings, reveal
from .email_picture import (
    _WRITE_TO, asked_sites, calls_the_company, email_findings, fetch_it_yourself, name_on_top, only_sends_a_card, without_app, without_buttons, words_of_email,
)
from .email_tricks import WANTS_DETAILS, about_scams, email_tricks, nobody_greeted, without_promises, without_tales
from .excerpt import excerpt, start_and_end
from .injection import injection_findings
from .job_offers import text_job_findings
from .known_numbers import as_links, in_digits, without_payees
from .models import BAD, INFO, OK, WARN, Case, ChainNode, Finding, case_id_for, tidy
from .own_site import own_sites
from .playbooks import known_story
from .reputation import reputation_findings
from .scanner import _SEV_ORDER, _url_findings, _verdict
from .shown_sender import MISMATCH, links_elsewhere, sender_in_picture, shown_sender_findings
from .stories import (
    _KNOWN_NAME, OPEN_SITES, STORY_NEAR, TEXT_SITES, anyone_can_post, as_told, is_a_forum, is_account_page, names_itself, pieces, rejoin_post_link,
    sentences, story_findings, text_story_findings, unwrap, vouched_for,
)
from .text_calls import call_findings
from .text_classics import classic_findings
from .text_french import french_findings
from .text_offers import offer_findings
from .text_problems import problem_findings
from .text_sender import from_abroad, poses_as_office, split_picture, words_of_sender
from .text_tricks import trick_findings
from .urlscan import (
    OTHER_TRADE, URL_RE, _safe_urlparse, analyze_url, bare_links, is_about_a_company, refang, unwrap_safe_links,
)
from .whose_number import a_strange_number, means_the_sender

# Organizations smishers impersonate BY NAME in the message text, mapped to
# the domains they actually send from. A brand mention + a link anywhere
# else is the classic smishing lure.
LURE_BRANDS: dict[str, tuple[str, ...]] = {
    "cra": ("canada.ca",),
    "canada revenue": ("canada.ca",),
    "service canada": ("canada.ca",),
    "canada post": ("canadapost.ca", "canadapost-postescanada.ca", "postescanada.ca", "postescanada-canadapost.ca"),
    "postes canada": ("canadapost.ca", "canadapost-postescanada.ca", "postescanada.ca", "postescanada-canadapost.ca"),
    "interac": ("interac.ca",),
    "td": ("td.com",),
    "rbc": ("rbcroyalbank.com", "rbc.com", "royalbank.com"),
    "bmo": ("bmo.com",),
    "cibc": ("cibc.com",),
    "scotiabank": ("scotiabank.com",),
    "national bank": ("nbc.ca",),
    "amazon": ("amazon.com", "amazon.ca", "amzn.to"),
    "netflix": ("netflix.com",),
    "apple": ("apple.com", "icloud.com"),
    "usps": ("usps.com",),
    "ups": ("ups.com", "theupsstore.ca", "theupsstore.com"),
    "fedex": ("fedex.com",),
    "dhl": ("dhl.com",),
    "purolator": ("purolator.com",),
    "e-zpass": ("e-zpassny.com",),
    "407 etr": ("407etr.com",),
}

# The same words when they aren't the company: "sign-ups", "Apple Tree Daycare",
# "TD Garden", or a shop that says how it ships or how you can pay.
_NOT_THE_BRAND = re.compile(
    rf"\b{OTHER_TRADE}\b|"
    r"\b\w+-ups\b|\bups (?:and downs|battery|backup)\b|\b(?:big|green|golden|red|little|crab|candy|wild|sweet)[ -]apple\b|"
    r"\bapple (?:health(?: \(medicaid\))?(?= (?:coverage|plan|renewal))|trees?|pick(?:ing|ers?)|orchards?|pies?|cider|valley|farms?|"
    r"pay receipt)\b|\btd garden\b|\bamazon (?:rain ?forest|river|basin)\b|\bnational bank holiday\b|"
    r"\b(?:by|with|via) interac(?: e-?transfer)? (?:at the|in)\b|"
    r"\bwe (?:ship|send|mail)\w* (?:\w+ ){0,3}(?:with|by|via|through|using) (?:canada post|ups|usps|fedex|dhl|purolator)\b|"
    r"\b(?:ships|shipped) (?:by|via|with) (?:canada post|ups|usps|fedex|dhl|purolator)\b|"
    # An insurer that has "mailed your cheque today via Canada Post".
    r"\b(?:ch(?:e|\u00e8)ques?|letter|lettre|documents?|forms?|t4s?|statements?)\b(?:[^.!?]|[.!?](?=\S)){0,120}\b(?:mailed|posted|sent|envoy\u00e9e?s?|post\u00e9e?s?|exp\u00e9di\u00e9e?s?)\b[^.!?]{0,30}\b(?:by|via|with|through|par) "
    r"(?:canada post|postes canada|usps|royal mail)\b|"
    # An accountant or a school that mentions the tax office.
    r"(?:,|\b(?:for|in|from|with|using|and|or)) apple mail\b|"
    r"\b(?:on|in|through|with|your|via) (?:the )?cra my (?:account|business account)\b|\b(?:because|since|the way|how|what|that|as) (?:the )?cra (?:treats?|considers?|taxes|counts|sees|calls|defines|asks for)\b", re.I)

# The company is what the message is about: "you received an Interac e-Transfer, deposit it here". A credit union that only lists its limits is not.
_DEAL = (r"\b(?:receiv\w+|sent|deposit\w*|accept|claim|waiting|pending|expir\w+|refund\w*|order|purchase|charged|account|parcel|package|delivery|on hold|verif\w+|"
         r"locked|suspended|limited|declined|failed|re[c\u00e7]u|attente|d[e\u00e9]p[o\u00f4]t|colis|compte)\b")
_A_BRAND = rf"\b(?:{'|'.join(map(re.escape, LURE_BRANDS))})\b"
_ABOUT_THE_BRAND = re.compile(rf"{_A_BRAND}[^.!?]{{0,80}}{_DEAL}|{_DEAL}[^.!?]{{0,80}}{_A_BRAND}", re.I)
_GATEWAY = "Sent through an email-to-SMS gateway"
# More than a plain http link, capitals or one pressing word, which ordinary emails have too.
_A_REAL_SIGN = 10
_A_SMALL_SIGN = 5
_A_SHORT_TEXT = 40      # words
_ITS_LINES = 2          # the words and the link, or the words and "Reply STOP"
# An address that a phone company gives a phone: the number itself, or one of the sites that turn an email into a text.
_A_PHONE = re.compile(r"(?:(?:\+?1[-.]?)?[2-9]\d\d[-.]?[2-9]\d\d[-.]?\d{4}|\+\d{8,15})@")
_TEXT_GATEWAYS = frozenset((
    "txt.bell.ca", "txt.bellmobility.ca", "txt.bellmobilite.ca", "vmobile.ca", "pcs.rogers.com", "sms.fido.ca", "msg.telus.com",
    "msg.koodomobile.com", "text.mts.net", "sms.sasktel.com", "txt.freedommobile.ca", "txt.att.net", "mms.att.net", "vtext.com",
    "vzwpix.com", "vzpix.com", "tmomail.net", "messaging.sprintpcs.com", "pm.sprint.com", "email.uscc.net", "mms.uscc.net",
    "sms.cricketwireless.net", "mms.cricketwireless.net", "mymetropcs.com", "sms.myboostmobile.com", "msg.fi.google.com",
    "txt.voice.google.com", "mailmymobile.net", "text.republicwireless.com"))
_EMAIL_SENDER_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DIGITS_RE = re.compile(r"\d")
# A bank that doesn't say which one it is.
_YOUR_ACCOUNT_RE = re.compile(r"\byour (?:\w{1,20} ){0,2}account (?:is|was|has|will)\b|\bonline banking\b|"
                              r"\bdear (?:\w{1,20} ){0,3}customer\b", re.I)


_GREETING = re.compile(r"(?:hi|hello|dear|good (?:morning|afternoon|evening))\b", re.I)
_BYE = r"(?:(?:best|kind|warm) regards|regards|best(?: wishes)?|sincerely|yours truly|many thanks|thanks|thank you)"
_SIGN_OFF = re.compile(rf"{_BYE}[,!.]?", re.I)
_SIGNED = re.compile(rf"{_BYE}, ?[\w'\u2019.-]{{1,20}}(?: [\w'\u2019.-]{{1,20}}){{0,3}}", re.I)


# A pasted note about one's own pay details is often honest. The scam wants it done before the next pay.
_NEXT_PAY = re.compile(r"\b(?:next|this|upcoming|coming) pay(?:roll|check|cheque|day)?\b", re.I)


# "Your mailbox is full" and "your payment failed" are true at times. The scam needs you to do something with the message
# itself. A real notice can send you to a known company's own site, or to the app or settings you already have.
_NOTICES = ("Says something is wrong with your mailbox", WANTS_DETAILS)
_OWN_PLACE = re.compile(r"\b(?:in|from|through|using|open|to) (?:the |your |our )?(?:[\w'\u2019+&-]{1,20} ){0,3}(?:app|settings|control panel)\b", re.I)
_WITH_THIS = re.compile(r"\b(?:click\w*|tap|press|buttons?|below|here|attach\w*|enclosed|scan|qr|reply|respond|write back|(?:this|the|following|secure) (?:[\w-]{1,20} )?(?:link|page|form|portal)|"
                        r"install\w*|download\w*|telegram|whats ?app|pass ?words?|passcodes?|codes?|pin)\b|"
                        # An address written so that it is no link: "larkfield-pay . com", "larkfield-pay[.]com".
                        r"\w \. ?[a-z]{2}|[\[(]\.[\])]", re.I)


def _fixed_elsewhere(words: str, hosts: list[str], links: list[str]) -> bool:
    """Whether a notice leaves nothing to press, open, call or answer in the message, and says where else to go."""
    if _WITH_THIS.search(words) or _WRITE_TO.search(words) or a_strange_number(in_digits(words[:20_000])):
        return False
    if links:
        return all(map(vouched_for, hosts))
    return bool(_OWN_PLACE.search(words))


def _pasted_letter(message: str, sender: str) -> bool:
    """A page of words, or the goodbye and name under a letter. Keep short texts as texts."""
    if sender.strip() and (not _EMAIL_SENDER_RE.fullmatch(sender.strip()) or _is_a_text_gateway(sender)):
        return False
    if len(message.split()) >= _A_PAGE:
        return True
    lines = [line.strip() for line in message.splitlines()]
    while lines and not lines[-1]:
        lines.pop()
    full = [line for line in lines if line]
    if _GREETING.match(message.lstrip()) and len(full) >= 3 and _SIGNED.fullmatch(full[-1]):
        return True
    # The name, and perhaps a title and a company, stand below the goodbye, which has an empty line above it.
    return any(_SIGN_OFF.fullmatch(line) and at and not lines[at - 1] and any(lines[at + 1:]) for at, line in enumerate(lines) if at >= len(lines) - 5)


def _from_an_address() -> Finding:
    return Finding(INFO, "Sent from an email address",
                   "Every email is, so that alone says nothing. If you got this as a text message, be careful: "
                   "companies rarely text from an email address.", category="sender")


def _is_a_text_gateway(sender: str) -> bool:
    sender = sender.strip().lower()
    return bool(_A_PHONE.match(sender)) or sender.rpartition("@")[2] in _TEXT_GATEWAYS


def _sent_as_a_text(message: str, findings: list[Finding]) -> bool:
    """True if a message with an email address as its sender counts as a text sent through a gateway. People also paste
    an email here and type who sent it, and every email comes from an address. So the address only adds to another sign
    of a scam, one that weighs something by itself, and never to a page of words: that is an email and no text. A line or
    two look like a text, without the greeting and the name below that an email has, so there a small sign will do."""
    words = len(message.split())
    strongest = max((f.weight for f in findings if f.category != "sender"), default=0)
    if strongest >= _A_REAL_SIGN:
        return words < _A_PAGE
    lines = sum(bool(line.strip()) for line in message.splitlines())
    return strongest >= _A_SMALL_SIGN and words < _A_SHORT_TEXT and lines <= _ITS_LINES


def _sender_findings(sender: str, in_picture: bool = False, big_name: bool = False) -> list[Finding]:
    """`in_picture` says the sender was read from a screenshot. Findings are
    shared further than the picture is, so then they don't repeat it. A clinic,
    a landlord and a friend text from a full number too, so one in a picture
    only counts when the text is about a `big_name` (see _about_a_big_name)."""
    sender = sender.strip()
    named = "" if in_picture else f" ({sender})"
    if not sender:
        return [Finding(INFO, "Sender not provided",
                        "No sender number was given, so number heuristics skipped.",
                        category="sender")]
    digits = "".join(_DIGITS_RE.findall(sender))
    if _EMAIL_SENDER_RE.match(sender):
        return [Finding(WARN, _GATEWAY,
                        f"The text came from an email address{named}, not a "
                        "phone number. Legitimate organizations rarely text this "
                        "way; scammers use gateways to send in bulk.",
                        weight=15, category="sender")]
    if len(digits) in (5, 6):
        return [Finding(INFO, "Shortcode sender",
                        f"{sender} is a registered shortcode. These are harder "
                        "to spoof, but shortcodes can still be leased by scammers.",
                        category="sender")]
    if len(digits) >= 10 and in_picture and not big_name:
        return [Finding(INFO, "Regular phone number",
                        "The text came from a regular number. People, clinics and small "
                        "businesses use those too, so that alone says nothing.",
                        category="sender")]
    if len(digits) >= 10:
        return [Finding(WARN, "Full phone number, not a shortcode",
                        f"The text came from a regular number{named}. Banks, "
                        "carriers, and government agencies almost always use "
                        "registered shortcodes, so a 10-digit sender is a smishing "
                        "hallmark.", weight=10, category="sender")]
    return [Finding(INFO, "Unrecognized sender format", sender, category="sender")]


def _email_sender(address: str) -> Finding:
    """What a picture of an open email can say about who sent it."""
    if address:
        return Finding(INFO, "The picture shows the sender's address",
                       "We compare it with the sender's name. A picture can't prove who sent it.", category="sender")
    return Finding(INFO, "The picture doesn't show the sender's address",
                   "Open the sender's details in your mail app and take the picture again, and we can compare it with the name.",
                   category="sender")


def _about_a_big_name(words: str) -> bool:
    """True if a text names a bank, courier, carrier or government office, or
    writes about your account the way a bank does."""
    return bool(_KNOWN_NAME.search(words) or _YOUR_ACCOUNT_RE.search(words))


def _abroad_findings(sender: str, posing: bool) -> list[Finding]:
    """An office in Canada or the US that writes from another country's number."""
    if not posing or not from_abroad(sender):
        return []
    return [Finding(
        WARN, "Says it's an office here, sent from abroad",
        "It's written as if a Canadian or US road, post or government office sent it, but it came from a "
        "phone number in another country. Those offices don't text from abroad. Don't use its link or "
        "number. Go to the office's own website yourself to check.",
        weight=25, category="sender")]


def _lure_findings(text: str, urls) -> list[Finding]:
    findings: list[Finding] = []
    lowered = text.lower()
    named = _NOT_THE_BRAND.sub(" ", lowered)
    link_domains = {u.domain for u in urls if u.domain}
    for site in filter(is_about_a_company, link_domains):      # a link to a fan site alone says nothing in the company's name
        named = named.replace(site, " ")
    # A courier naming the shop it delivers for, or a bank naming the shop you
    # paid, links to its own site. That is no disguise.
    ours = bool(urls) and all(vouched_for(_host(u)) for u in urls)

    # Brand named in the text, but no link goes to that brand's real domain.
    for brand, legit in LURE_BRANDS.items():
        if not re.search(rf"\b{re.escape(brand)}\b", named):
            continue
        display = brand.upper() if len(brand) <= 4 else brand.title()
        if link_domains and not ours and not any(
                d == real or d.endswith("." + real)
                for d in link_domains for real in legit):
            findings.append(Finding(
                BAD, f'Brand lure: "{display}"',
                f"The message invokes {display} but links to "
                f"{', '.join(sorted(link_domains))} instead of {legit[0]}. "
                "Impersonating a trusted brand while linking elsewhere is the "
                "defining smishing pattern.", weight=30, category="domain"))
        break

    if not urls and any(w in lowered for w in ("call", "reply", "text back")):
        findings.append(Finding(
            INFO, "Callback lure",
            "No link, but the message asks you to call or reply. Verify any "
            "number independently before responding.", category="content"))
    return findings


# A bank or the police describing a scam: "we never ask for", "if someone says", "callers claiming".
_WHO_WARNS = r"(?:we|police|rcmp|banks?|courts?|cra|irs|canada|government|agenc(?:y|ies)|officers?)"
_TIP = re.compile(
    rf"(?P<advice>\b{_WHO_WARNS}(?: \w+){{0,2}} (?:never|not|don'?t|doesn'?t|won'?t)(?: ever| just)? (?:\w+ (?:or|to) )?"
    r"(?:ask|say|text|call|threaten|demand|request|tell|accept|require|contact)\b|"
    r"\b(?:never|do not|don'?t) (?:enter|give|provide|share|send|pay|text)\b[^,;]{0,60}\b(?:callers?|strangers?|(?:text|phone|e-?mail)s?(?: messages?)?|"
    r"links?)\b)|"
    r"\bif (?:someone|somebody|anyone|a caller|you (?:get|got|receive)|they)\b[^.]{0,40}\b(?:says?|claims?|asks? you|calls?|texts?|message)\b|"
    # "Text CLAIM to 555..." is what a scammer says, not a tip about texts.
    r"\b(?:callers?|scammers?|fraudsters?|(?:calls|texts|messages)(?= (?:(?:that|which) )?(?:say|claim|ask))|(?:call|text|message)(?= (?:say|claim|ask)(?:s|ing)\b))\b.{0,20}"
    r"\b(?:claim\w*|say\w*|pretend\w*|pos(?:e|ing)|ask\w*)\b", re.I)
# "Never send money to strangers, your grandson was arrested": advice, then the sender's own words.
_ADVICE_ENDS = re.compile(r"[^,;]{0,100}?(?:[,;] (?:but |and |so )?| but | and )(?=(?:(?:hi|hey|hello) )?(?:your|this is|it'?s|i'?m|i am|my|we have|we'?ve|"
                          r"you have|you'?ve|mu+m+y?|mo+m+y?|dad+y?|gran(?:ny|dma|dpa|d)?|nana?)\b|(?:\w+ ){0,2}\w+ ?: )", re.I)
# "Reply STOP and the code we sent you" is no way out.
_OPT_OUT = re.compile(r"\b(?:reply|text|send|txt)\W{1,3}(?:stop|end|quit|unsubscribe|arret)\b(?! (?:and|with|plus|followed by) (?:[\w-]+ ){0,4}?"
                      r"(?:\w*codes?|digits|pin|otp)\b)(?: (?:to|2) (?:opt[ -]?out|\w{1,15}))?[.!]?|"
                      r"\bmsg ?(?:&|and|/) ?data rates (?:may )?apply\b[.!]?", re.I)
_REACHES_YOU = re.compile(r"\d(?:[ ().+-]{0,2}\d){6}|https?:|www\.", re.I)


def _own_words(text: str) -> str:
    """The text without its opt-out line and without tips about scams. A tip goes
    from where it starts to the end of its sentence, or to where the sender starts
    a new one after a comma. So whatever stands before it stays, and so does a
    sentence that holds a number or a link. Sentences that ran together get their
    full stop back."""
    kept = []
    for part in sentences(_OPT_OUT.sub(" ", text)):
        tip = None if len(part) > 300 or _REACHES_YOU.search(part) else _TIP.search(part)
        if tip:         # what follows "scammers say" is still what the scammer says
            over = _ADVICE_ENDS.match(part, tip.end()) if tip["advice"] else None
            part = part[:tip.start()] + (part[over.end():] if over else "")
        part = " ".join(part.split())
        if kept and kept[-1][-1].isalnum() and part:
            kept[-1] += "."
        if part:
            kept.append(part)
    return " ".join(kept)


def _newer_stories(lines: str, hosts: list[str], official: tuple[str, ...], own: tuple[str, ...], whole: bool) -> list[Finding]:
    """`lines` is the text with its line breaks: a new line starts a new sentence."""
    for piece, sites in pieces(lines, hosts):
        read = as_told(piece, sites, official, own, whole)
        # An official site next to it proves nothing when the text asks you to call, reply or pay.
        _, sent = read or ("", False)
        # The sentence finder reads English: it ends a sentence before every German noun, so the
        # other languages are read as they were written.
        text = _own_words(piece).replace("\u2019", "'")
        found = problem_findings(text, sent, sites, not read) or offer_findings(text, sent, sites, not read) or \
            french_findings(text, sent, sites, not read, own if whole else ()) or trick_findings(text) or call_findings(text, sites, whole) or \
            classic_findings(text) or abroad_findings(piece, sent)
        if found:
            return found
    return []


def _host(link) -> str:
    return (_safe_urlparse(link.goes_to or link.url).hostname or "").lower()


def _build_chain(sender: str, urls, findings, wanted: Collection[str] = (), number: bool = False) -> list[ChainNode]:
    """`wanted` are the sites we don't know that it wants you to use. `number` says it gives you a phone number that no
    company we know prints on its site."""
    def by_cat(cat: str, sev: str) -> bool:
        return any(f.category == cat and f.severity == sev and f.title != MISMATCH for f in findings)

    sender_sev = WARN if by_cat("sender", WARN) else INFO
    sender_sub = "gateway/number" if sender_sev == WARN else (sender[:16] or "unknown")
    if strange := next((f for f in findings if f.title == MISMATCH), None):
        sender_sub, sender_sev = "name doesn't fit", strange.severity
    chain = [ChainNode("Sender", sender_sub, sender_sev)]

    lure_sev = BAD if by_cat("domain", BAD) else \
        WARN if by_cat("content", WARN) or by_cat("content", BAD) else OK
    chain.append(ChainNode("Lure", "brand impersonation" if lure_sev == BAD
                           else "pressure tactics" if lure_sev == WARN
                           else "plain text", lure_sev))

    if urls:
        # The one it wants you to use, and never the company's own when there is another.
        worst = min(urls, key=lambda u: (not u.flags, _host(u) not in wanted, vouched_for(_host(u))))
        link_sev = WARN if worst.flags else OK
        if by_cat("url", BAD) or by_cat("reputation", BAD) or lure_sev == BAD:
            link_sev = BAD
        chain.append(ChainNode("Link", worst.domain[:22] or "?", link_sev))
        # Inferred from the link for now; sandbox.chain_after_detonation
        # rewrites it from the real page when the link gets opened.
        chain.append(ChainNode("Landing Page",
                               "suspected phish" if link_sev == BAD else "not visited",
                               link_sev if link_sev == BAD else INFO))
    else:
        # Without a link, the number is where it wants you to go.
        trap = number and any(f.category == "content" and f.weight >= 20 for f in findings)
        chain.append(ChainNode("Payload", "phone number", WARN) if trap else ChainNode("Payload", "no link", OK))
    return chain


# Far more than any real text has.
_MOST_LETTERS = 100_000
_MOST_LINKS = 200


_A_PAGE = 150       # words


def scan_sms(text: str, sender: str = "", offline: bool = False,
             enrich=None, on_progress=None, from_picture: bool = False) -> Case:
    """Investigate a text message. `enrich(sender, urls) -> list[Finding]`
    lets the caller add instance history the engine can't know.

    `from_picture` says the text was read out of a screenshot. Reading mixes up
    letters such as l and I by itself, so that proves nothing there. If nobody
    typed the sender, the rules use the one the picture shows at the top. Only
    the rules: it isn't put in the case or given to `enrich`, so it is never
    saved, looked up or compared with anybody's lists.

    `on_progress(step: str, data: dict)` callback for streaming progress updates.
    """
    if on_progress:
        on_progress("parse_started", {})

    cut = len(text) > _MOST_LETTERS
    text, sender = tidy((start_and_end(text, _MOST_LETTERS), sender))
    text = rejoin_post_link(unwrap_safe_links(refang(text.strip())))
    # A phone's header around the message isn't part of its words. The links,
    # and everything that is shown or kept, still come from the whole picture.
    seen_sender, message = split_picture(text) if from_picture else ("", text)
    shown = sender_in_picture(text) if from_picture and not seen_sender else None
    # In a picture of an open email its own words count, not the "View security details" of the app around them.
    letter = shown and (without_app(shown.letter) or words_of_email(text)) or ""
    if from_picture:
        message = letter or words_of_sender(message)
    a_text = bool(seen_sender) or _is_a_text_gateway(sender)     # and surely no email
    if sender.strip():
        seen_sender = ""
    links = list(dict.fromkeys([m.rstrip(".,;") for m in URL_RE.findall(text)] + bare_links(text)))
    cut = cut or len(links) > _MOST_LINKS
    urls = [analyze_url(link) for link in start_and_end(links, _MOST_LINKS)]

    if on_progress:
        on_progress("urls_extracted", {
            "count": len(urls),
            "urls": [{"url": u.defanged, "domain": u.domain} for u in urls[:20]],
        })

    # Language-aware content signals (urgency incl. SMS-specific phrasing,
    # info requests, authority claims) from the config-driven layer.
    lines, disguised = reveal(message)
    as_sent = lines
    # A picture of a text shows a sender or a few lines. A page of words and nothing around it is mostly an email.
    long = bool(letter) or from_picture and not (seen_sender or sender.strip()) and len(lines.split()) >= _A_PAGE
    if letter:
        lines = without_buttons(lines)
    everything, lines = lines, without_tales(lines, from_picture, short=not long)
    words = " ".join(lines.split())
    language, by_words, matched_phrases = content_findings(without_promises(words) if long else words, kind="email" if long else "sms", style=not long)
    lang_findings = list(by_words)
    if not from_picture:
        lang_findings += disguise_findings(disguised)
    lang_findings += injection_findings(text)
    if command := message_finding(words):
        lang_findings.append(command)

    posing = bool(seen_sender or sender) and poses_as_office(
        lines, any(not vouched_for(_host(u)) for u in urls))
    findings = [_email_sender(shown.address)] if letter and not sender.strip() else \
        _sender_findings(seen_sender or sender, bool(seen_sender), posing or _about_a_big_name(words[:2000]))
    findings += _abroad_findings(seen_sender or sender, posing)
    hosts = [_host(u) for u in urls]
    linked = [(_safe_urlparse(u.goes_to or u.url).hostname or "").lower() for u in urls]
    # A text starts with who it is from. An email has that above its words, and at the end.
    named = own_sites(shown.name or name_on_top(text) if letter else "", words, message, hosts) if long else ()
    # In an email the link that counts is the one it wants you to use, and not the others at the end.
    asked = asked_sites(words, hosts[:50]) if long else []
    # GitHub's page for your password is its own, though strangers have pages there too.
    account_pages = tuple(h for h in dict.fromkeys(hosts) if h and all(is_account_page(u.goes_to or u.url) for host, u in zip(hosts, urls) if host == h))
    strange = [h for h in asked if not vouched_for(h) and h not in account_pages]
    # Whoever explains scams uses their words.
    explains = long and not strange and about_scams(everything, lines)
    if explains:
        lang_findings, matched_phrases = [f for f in lang_findings if f not in by_words], []
    if letter:
        findings += links_elsewhere(shown.name or name_on_top(text), shown.address, strange or asked or [h for h in hosts if h]) or \
            strange and (_ABOUT_THE_BRAND.search(words) or not set(strange) <= set(named)) and _lure_findings(f"{shown.name} {words}", [u for u in urls if _host(u) in strange]) or []
    else:
        findings += _lure_findings(words, urls)
    findings += lang_findings
    told: list[Finding] = []
    if not explains and not any(f.title.startswith("Brand lure") for f in findings):
        # The number on a bank's own site is as good as a link to that site, and proves nothing about another number beside it.
        with_links, theirs = as_links(lines)
        if theirs and not a_strange_number(with_links):
            lines, hosts = with_links, hosts + [site for site in theirs if site not in hosts]
        lines = without_payees(in_digits(lines))
        if (seen_sender or sender) and means_the_sender(lines[:4000]):
            lines += f"\n{seen_sender or sender}"
        words = " ".join(lines.split())
        # What stands in a company's forum is not the company's word.
        forums = tuple(h for h in hosts if is_a_forum(h))
        official = tuple(site for site in TEXT_SITES + tuple(d for domains in LURE_BRANDS.values() for d in domains)
                         if not any(h.endswith("." + site) for h in forums)) + tuple(h for h in hosts if vouched_for(h)) + account_pages
        # More sites than a few is no ordinary text.
        own = named if long else tuple(h for h in hosts if not vouched_for(h) and names_itself(words, h)) if len(hosts) <= 10 else ()
        shared = OPEN_SITES + tuple(h for h in hosts if anyone_can_post(h))

        told = story_findings(words, hosts, official + shared + own, near=STORY_NEAR if long else 0) or \
            text_story_findings(words, hosts, official, own, whole=long) or \
            next(filter(None, (_newer_stories(part, hosts, official, own, long) for part in unwrap(lines, from_picture))), [])
        if letter and told and told[0].title == "Boss or agency asking for gift cards or a favour" and only_sends_a_card(words):
            told = []
        if long and fetch_it_yourself(told, words, hosts):
            told = []
        if letter:
            mail = email_findings(letter, shown.name, shown.address)
        elif from_picture and not (seen_sender or sender.strip()):
            # Many pictures of an email show nothing around it that says so.
            mail = email_findings(message, sure=False)
        else:
            mail = [f for f in (email_tricks(words, by_email=False),) if f]
            if not from_picture and _pasted_letter(message, sender):
                # Keep any stronger text warning. A paste has no verified mail headers.
                extra = [] if about_scams(everything, without_tales(everything)) else email_findings(message, sure=False)
                extra = [f for f in extra if f.title != "Asks to change where a salary goes" or _NEXT_PAY.search(message)]
                extra = [f for f in extra if f.title not in _NOTICES or not _fixed_elsewhere(words, hosts, links)]
                if extra and (not mail or extra[0].weight > mail[0].weight):
                    kept = mail if mail and mail[0].weight >= sum(f.weight for f in told) else told
                    # Its title can switch the job check off, so count both ways and never end up with less.
                    before, after = (sum(f.weight for f in some + text_job_findings(as_sent, linked, findings + some)) for some in (kept, extra))
                    if after >= before:
                        mail = extra
        # One story, one warning: the one that says most.
        if mail and mail[0].weight >= sum(f.weight for f in told):
            told = mail
    findings += told
    findings += text_job_findings(as_sent, linked, findings)
    if letter and not explains and not any(f.title == WANTS_DETAILS for f in told):
        findings += [f for f in (nobody_greeted(words, any(f.title == PRESSURE for f in findings), calls_the_company(words), not told),) if f]
    if shown and shown.address:
        findings += shown_sender_findings(*shown)
    if cut:
        findings.append(Finding(
            WARN, "We couldn't read all of this text",
            "It is far longer than any real text message, so we read the start and the end. "
            "Check the part you're unsure about by itself.", weight=20, category="content"))
    findings += _url_findings(urls)
    activity: list[dict] = []
    findings += reputation_findings("", urls, offline=offline, kind="sms",
                                    activity=activity)
    if enrich:
        findings += enrich(sender, urls)
    # Only now is it clear whether anything else is wrong. The base models weigh in last, so they can see what the rules
    # found. An address that may say nothing is no reason for them, but a scam they know is one to count the address.
    unsure = [f for f in findings if f.title == _GATEWAY] if not a_text and not _sent_as_a_text(everything, findings) else []
    known = base_models.findings("sms", message, [f for f in findings if f not in unsure], activity=activity)
    if unsure and not _sent_as_a_text(everything, known):
        findings = [_from_an_address() if f in unsure else f for f in findings]
    findings += known
    findings.sort(key=lambda f: _SEV_ORDER.get(f.severity, 9))

    # The end of an ordinary email often holds a number too, so there the warning has to be about it.
    number = any("number to call" in f.title for f in told) if long else a_strange_number(in_digits(message[:4000]))
    score = min(sum(f.weight for f in findings), 100)
    verdict, confidence = _verdict(score)
    preview = excerpt(text)

    # Substrings the UI should visually mark: matched content phrases,
    # invoked brand names, and every link that raised a flag.
    lowered = text.lower()
    highlights = list(dict.fromkeys(matched_phrases))
    highlights += [b for b in LURE_BRANDS
                   if re.search(rf"\b{re.escape(b)}\b", lowered)]
    # A brand lure makes the link itself the payload, so mark every link then that isn't a known company's own.
    # A name that doesn't fit the sender's address says nothing about the links.
    lure_fired = any(f.category == "domain" and f.severity == BAD and f.title != MISMATCH
                     for f in findings)
    highlights += [u.url for u in urls if u.flags or lure_fired and not vouched_for(_host(u))]

    return Case(
        case_id=case_id_for(f"{sender}\n{text}".encode()),
        verdict=verdict,
        confidence=confidence,
        score=score,
        headers={
            "from": sender or "unknown sender",
            "from_addr": sender.strip().lower(),
            "reply_to": "",
            "return_path": "",
            "subject": (text[:80] + "…") if len(text) > 80 else text,
            "date": "",
        },
        auth={"spf": "n/a", "dkim": "n/a", "dmarc": "n/a",
              "spf_detail": "", "dkim_detail": "", "dmarc_detail": "",
              "sender_ip": ""},
        urls=urls,
        findings=findings,
        chain=_build_chain(sender, urls, findings, strange, number),
        body_preview=preview,
        attachments=[],
        kind="sms",
        language=language,
        highlights=highlights,
        recommendations=advice_for("sms", verdict, findings),
        scam_type=known_story(words),
        activity=activity,
    )

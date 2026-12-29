"""Polished emails that borrow a company's name and pass every mail check.

A scammer who sends from a hacked site or a mailing service passes SPF, DKIM
and DMARC, because those only prove which address sent the email. What gives
these away is the mismatch: the email speaks as Ledger, Geek Squad or DocuSign,
or about your antivirus or cloud storage, and the address belongs to somebody
else the email never mentions.

Real shops and newsletters write about the same products, so each rule needs
the claim, the demand and the wrong sender together.
"""

from __future__ import annotations

import re
import unicodedata
from array import array
from dataclasses import replace

from .auth import _REPLY, FREEMAIL, _seen, _words, borrowed_name, from_brand, group_mail, vouched_sender
from .copied_page import display_name
from .disguise import _OTHER_ALPHABETS
from .mail_offers import offer_findings, own_label, talks_about_large_sums
from .models import BAD, INFO, WARN, Finding
from .parser import ParsedEmail
from .passed_on import note_and_first_sent
from .stories import _CANCEL, _EMAIL_PHONE, _MONEY, _PASSED_ON, _any, _flat, _ways_out
from .urlscan import BRANDS, NAME_ONLY, _registered_domain, is_legit_brand_domain

# Names that are ordinary words on their own. The sender being called only that
# counts when the email also talks about what the company sells.
_BARE = {
    "ledger": _any(r"\byour ledger\b", r"\bledger (?:live|wallet|device|nano|flex|stax|wallets|devices|customers?|users?)\b",
                   r"\b(?:hardware|crypto\w*) wallets?\b", r"\btrezor\b", r"\b(?:recovery|seed|secret) phrase\b"),
    "exodus": _any(r"\bexodus wallet\b", r"\bcrypto\w*\b", r"\b(?:recovery|seed|secret) phrase\b"),
    "kraken": _any(r"\bcrypto\w*\b", r"\bkraken (?:support|account|pro)\b", r"\b(?:bitcoin|ethereum|btc|eth)\b"),
    "norton": _any(r"\banti-?virus\b", r"\bnorton (?:360|lifelock|security)\b", r"\bdevice protection\b"),
    "mcafee": _any(r"\banti-?virus\b", r"\bmcafee (?:total|livesafe|security)\b", r"\bdevice protection\b"),
}
_UNSEEN = re.compile("[\u00ad\u034f\u061c\u200b-\u200f\u2060-\u2064\ufeff]")
_DOTTED = r"(?<![\w.])(?:[A-Za-z]\.){3,20}[A-Za-z](?![\w.])"     # P.a.y.m.e.n.t
_SMALL_CAPS = str.maketrans("ᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘʀꜱᴛᴜᴠᴡʏᴢ", "abcdefghijklmnoprstuvwyz")
_FROM_TEAM = re.compile(r"^(?:[a-z]+ (?:from|at) |the )?(\w+)(?: (?:team|app|com|io|official|inc|news|updates?|alerts?))?$")

# Whoever really sells these names itself in its own emails, so a sender the
# email never mentions is the sign. These may write about each other's.
_SECURITY_SELLERS = ("norton.com", "nortonlifelock.com", "lifelock.com", "gendigital.com", "mcafee.com", "avast.com",
                     "avg.com", "avira.com", "bitdefender.com", "eset.com", "kaspersky.com", "trendmicro.com",
                     "malwarebytes.com", "webroot.com", "sophos.com", "f-secure.com", "totalav.com", "microsoft.com",
                     "bestbuy.com", "bestbuy.ca", "geeksquad.com", "dell.com", "hp.com", "lenovo.com", "acer.com",
                     "asus.com", "cleverbridge.com", "digitalriver.com")
_STORAGE_SELLERS = ("apple.com", "icloud.com", "google.com", "microsoft.com", "onedrive.com", "dropbox.com",
                    "dropboxmail.com", "box.com", "amazon.com", "amazon.ca", "mega.nz", "mega.io", "pcloud.com",
                    "samsung.com", "verizon.com", "att.com", "adobe.com")
_LOST = (r"(?:expir\w*|suspend\w*|suspension|terminat\w*|de-?activat\w*|inactive|cancel+ed|unprotected|delet\w*|removed|"
         r"(?:renewal|payment) (?:attempt )?(?:has )?(?:failed|declined)|(?:is|almost|nearly) full|blocked|locked)")
_ANTIVIRUS = r"(?:anti-?virus|norton|mcafee|(?:device|computer|pc|virus|total) (?:protection|security))"
_ANTIVIRUS_LOST = _any(rf"\byour\b[^.!?]{{0,40}}\b{_ANTIVIRUS}\b[^.!?]{{0,60}}\b{_LOST}\b",
                       r"\byour (?:pc|computer|device|devices)\b[^.!?]{0,40}\b(?:unprotected|at risk|vulnerable)\b")
_CLOUD = r"(?:i?cloud(?: storage| account| drive| id)?|photos? storage|photos(?: and| &) videos|photos will be)"
_CLOUD_LOST = _any(rf"\byour\b[^.!?]{{0,40}}\b{_CLOUD}\b[^.!?]{{0,60}}\b{_LOST}\b",
                   rf"\b{_LOST}\b[^.!?]{{0,60}}\byour\b[^.!?]{{0,30}}\b{_CLOUD}\b")
_FIX_IT = _any(r"\btake action\b", r"\b(?:final|last) (?:notice|warning|reminder)\b", r"\bpayment (?:has )?(?:failed|declined)\b",
               r"\b(?:renew|re-?activate|restore|upgrade|update|verify|confirm)\b[^.!?]{0,50}"
               r"\b(?:now|today|subscription|protection|plan|payment|billing|information|details|account|storage|access)\b")

# Your "wallet" is a leather one in ordinary mail, so the email has to be about crypto.
_WALLET = _any(r"\b(?:crypto|hardware|bitcoin|desktop|trust|electrum|seedless|self-custody|browser|cache|web3|defi) ?wallets?\b",
               r"\bwallet (?:app|desktop|extension|address|connect)\b", r"\bbitcoin core\b",
               r"\b(?:recovery|seed|secret) phrase\b", r"\bmetamask\b", r"\bcrypto (?:holders|users)\b")
# Any other "wallet" needs a word only crypto uses.
_ANY_WALLET = _any(r"\bwallets?\b")
_CRYPTO = _any(r"\b(?:nfts?|airdrops?|blockchain|ethereum|bitcoin|btc|eth|usdc|usdt|solana|stablecoin|tokens?|crypto\w*|"
               r"web3|on-?chain|digital assets?|seed phrase)\b", r"\bavailable assets\b")
# Offers that are about crypto whether or not they say "wallet".
_GIVEAWAY = _any(r"\bair ?drops?\b", r"\bstaking rewards\b", r"\btoken (?:redistribution|allocation|distribution)\b",
                 r"\b(?:ftx|blockfi|celsius)\b[^.!?]{0,80}\b(?:bankruptcy|refund|withdraw\w*|distribution|creditors?)\b")
_WALLET_STEP = _any(
    r"\bclaim\b[^!?]{0,60}\bair ?drop\b", r"\b(?:initiate|begin|complete)\b[^.!?]{0,30}\bwithdrawal\b[^.!?]{0,30}\bassets\b",
    r"\b(?:claim|reclaim|unclaimed|eligible|redeem|qualif\w+)\b[^.!?]{0,80}\b(?:airdrops?|tokens?|nfts?|usdc|usdt|eth|btc|rewards?|fees?|payout)\b",
    r"\b(?:airdrops?|tokens?|nfts?|usdc|usdt|rewards?)\b[^.!?]{0,60}\b(?:claim|reclaim|unclaimed|eligible|redeem|never claimed)\b",
    r"\bverify\w*\b[^.!?]{0,30}\bsecur\w+\b[^.!?]{0,30}\bwallet\b",
    r"\b(?:verify|validate|synchroni[sz]e|sync|migrate|re-?activate|restore|secure|re-?connect)\b[^.!?]{0,40}\b(?:wallets?|assets|account)\b",
    r"\bwallet\b[^.!?]{0,60}\b(?:not (?:yet )?been verified|disabled|suspended|restricted|deactivated|must be|unverified)\b",
    r"\b(?:introduc\w+|announc\w+|release of|launch of|download|install|updated?|upgrade)\b[^.!?]{0,70}"
    r"\b(?:desktop|wallet|browser extension|bitcoin core|app(?:lication)?|firmware|version)\b",
    r"\bcompliance (?:notice|review|update)\b")
_CRYPTO_SELLERS = tuple(d for b in ("ledger", "trezor", "metamask", "coinbase", "binance", "exodus", "kraken", "leap",
                                    "trustwallet", "cryptocom", "ellipal") for d in (BRANDS | NAME_ONLY)[b])

_STATEMENT = _any(r"\byour\b[^.!?]{0,40}\bsocial security\b[^.!?]{0,30}\bstatement\b",
                  r"\b(?:irs|internal revenue service|canada revenue agency)\b[^.!?]{0,40}\b(?:tax )?statement\b",
                  r"\btax statement (?:for tax year \d{4} )?(?:is (?:now )?|has been )(?:available|ready|prepared)\b")
_COURT = _any(r"\b(?:district|federal|supreme|county|circuit) court\b", r"\bcourt (?:system|case|notification|notice|summons)\b")
_COURT_STEP = _any(r"\bcomplaint has been filed against you\b", r"\byou\b[^.!?]{0,60}\b(?:summons|summoned)\b",
                   r"\byou (?:are|have been)\b[^.!?]{0,40}\b(?:party|named|served|required to appear)\b",
                   r"\byour case (?:file|documents?)\b")
# Apple's own account notices only ever come from Apple.
_ICLOUD = _any(r"\bicloud\b[^.!?]{0,60}\bverif\w+", r"\bverif\w+\b[^.!?]{0,60}\bicloud\b")
_ICLOUD_STEP = _any(r"\b(?:loss of|lose) (?:access|contacts?|data|photos|mail)\b", r"\bclosure\b", r"\bimmediately\b", r"\bpending\b",
                    r"\bfinal reminder\b", r"\b(?:complete|yet to complete)\b[^.!?]{0,30}\bverif\w+")
_GOVERNMENT = ("gov", "gc.ca", "canada.ca", "gov.uk", "gov.au")

_PLAN = _any(r"\bgeek ?squad\b", r"\b(?:norton|mcafee|lifelock)\b", r"\banti-?virus\b")
_RENEWS = _any(r"\b(?:auto(?:matic(?:ally)?)?[- ]?)?renew(?:s|ed|al|ing)?\b", r"\bmembership\b", r"\bsubscription\b")
_NUMBERED = _any(r"\b(?:receipt|invoice|order|bill|transaction|ref(?:erence)?|billing reference|customer|client|account)\s*"
                 r"(?:no|id|number|reference)?\s*[.:#(]{1,3}\s*[#{(]?[a-z0-9_-]{5,}", r"\b(?:bill|receipt|invoice|order) [a-z]*\d[a-z0-9]{6,}\b",
                 r"\b(?:bill|receipt|invoice|order) [a-z]{1,5}-\d[a-z0-9-]{3,}\b")

_PLAN_TERM = _any(r"\b\d+[- ]?(?:years?|months?)\b", r"\bprotection\b")

# The letter from a stranger with millions to give away or move.
_FORTUNE = (
    _any(r"(?:[$£€]|\busd?\b|\beuros?\b) ?\$? ?\d{1,3}(?:[,.]\d{3}){2,}", r"\b\d+(?:\.\d+)? ?(?:million|billion)\b",
         r"\b(?:large|huge) (?:sum|amount)\b"),
    _any(r"\b(?:beneficiary|next of kin|inheritance|bequest|fund manager|charity|charitable|humanitarian|donat\w+)\b",
         r"\b(?:transfer|transferring|move|invest)\b[^.!?]{0,40}\b(?:his|her|the|this|my) (?:fund|funds|money|sum)\b"),
    _any(r"\b(?:my name is|i am) (?:mr|mrs|ms|miss|dr|barr\w*|engr|sgt|rev|[a-z]+ [a-z]+, (?:a|an|the))\b", r"\bon behalf of (?:mr|mrs|my client)\b",
         r"\b(?:childless|widow|cancer|terminal\w*|god bless|in the name of god|peace of god)\b"),
    _any(r"\b(?:your full names?|contact me|get back to (?:me|us)|reply (?:me|back|urgently)|kindly (?:contact|reply|respond|get))\b",
         r"\b(?:for more|further) (?:details|information)\b", r"\bexpecting your (?:response|reply)\b"),
    _any(r"\bdear (?:friend|beneficiary|sir|beloved|sir/madam)\b", r"\bhello (?:my )?(?:dear )?friend\b", r"\battention please\b",
         r"\bemail address (?:has been|was) selected\b", r"\b(?:surprise|confidential\w*)\b"),
)

_SIGNING = ("docusign.com", "docusign.net")
# The fixed wording of DocuSign's own emails.
_SIGN_LAYOUT = (
    re.compile(r"\bdo not share this e-?mail\b", re.I),
    re.compile(r"\ball parties have (?:completed|signed)\b", re.I),
    re.compile(r"\b(?:review|view(?: completed)?|sign|access) (?:the )?documents?\b", re.I),
    re.compile(r"\balternate signing method\b|\babout docusign\b|\bdocusign electronic signature service\b", re.I),
    re.compile(r"\b(?:sent you|you have received|you have) a document to review and sign\b", re.I),
)


def _plain(text: str) -> str:
    """Letters from other alphabets and small capitals, as ordinary ones."""
    text = unicodedata.normalize("NFKC", _UNSEEN.sub("", text)).translate(_OTHER_ALPHABETS).translate(_SMALL_CAPS)
    return re.sub(_DOTTED, lambda m: m.group().replace(".", ""), text)


def _unnamed(email: ParsedEmail, text: str, sender: str) -> bool:
    """True if the email never mentions the site it came from. A real company
    says who it is; a hacked site or a throwaway address isn't mentioned."""
    if sender in FREEMAIL:
        return True
    name = re.sub(r"[^a-z0-9]", "", own_label(sender))
    return name not in re.sub(r"[^a-z0-9]", "", f"{email.from_display} {text}".lower())


def _fortune(text: str) -> Finding | None:
    """Money from a stranger. Charities and investors use some of these words,
    so it takes four of the five signs."""
    if sum(bool(p.search(text)) for p in _FORTUNE) < 4:
        return None
    return Finding(
        WARN, "A stranger offering a fortune",
        "Somebody you don't know says there is a large sum for you to receive, share or look after. It is one of the "
        "oldest scams: next come fees to pay, and the money never arrives.", weight=30, category="content")


def _claimed(email: ParsedEmail, text: str) -> Finding | None:
    """A sender called just "Ledger" writing about Ledger devices from elsewhere."""
    match = _FROM_TEAM.match(_words(_plain(_seen(email.from_display))))
    # "Iedger", with a capital i in front, reads as Ledger.
    said = match.group(1) if match else ""
    brand = next((b for b in _BARE if b.replace("i", "l") == said.replace("i", "l")), "")
    # A first name "from Ledger" is a claim whatever the email is about, unless the site has that name too.
    person = re.match(r"[a-z]+ from ", _words(_plain(email.from_display))) and brand not in email.from_addr.rsplit("@", 1)[-1].lower()
    if not brand or not person and not _BARE[brand].search(text):
        return None
    owners = (BRANDS | NAME_ONLY)[brand]
    if from_brand(email, owners):
        return None
    sender = email.from_addr.rsplit("@", 1)[-1].lower()
    label = display_name(brand)
    return Finding(
        WARN, "Uses a company's name from another address",
        f'The sender is called "{email.from_display}" and writes about {label}, but the email came from {sender}, '
        f"not {owners[0]}. Open the {label} app or site yourself instead of using this email.",
        weight=30, category="domain")


def _renewal(email: ParsedEmail, text: str, sender: str) -> Finding | None:
    """A Geek Squad or antivirus renewal, with a price and a phone number, from
    Gmail or from a site it never mentions."""
    if not (_PLAN.search(text) and _MONEY.search(text) and _NUMBERED.search(text) and _EMAIL_PHONE.search(text)
            and _unnamed(email, text, sender)):
        return None
    # Without the word, it has to sell a plan and a free mailbox has to give the number for a refund.
    if not _RENEWS.search(text) and not (sender in FREEMAIL and _PLAN_TERM.search(text) and _CANCEL.search(_ways_out(text))):
        return None
    if from_brand(email, _SECURITY_SELLERS):
        return None
    where = f"a free {sender} address" if sender in FREEMAIL else f"{sender}, which it never mentions"
    return Finding(
        WARN, "Renewal notice from an unknown sender",
        f"It looks like a bill for a security plan and gives a phone number, but it came from {where}. "
        "The number on a fake bill reaches the scammer. Check in the account you really have.",
        weight=30, category="content")


def _lost_service(email: ParsedEmail, text: str, sender: str, hosts: list[str]) -> Finding | None:
    """Your antivirus or cloud storage is ending, says somebody it never names."""
    if not hosts or not _unnamed(email, text, sender):
        return None
    crypto = _WALLET.search(text) or _ANY_WALLET.search(text) and _CRYPTO.search(text) \
        or _GIVEAWAY.search(text)
    if crypto and _WALLET_STEP.search(text) and not from_brand(email, _CRYPTO_SELLERS):
        return Finding(
            WARN, "Crypto wallet message from an unknown sender",
            f"It wants you to claim crypto, or to update or verify a wallet, but it came from {sender}, a name it never "
            "mentions. Links like this empty real wallets. Use only the app you already have.",
            weight=30, category="content")
    if _STATEMENT.search(text) and not from_brand(email, _GOVERNMENT):
        return Finding(
            WARN, "Government statement from an unknown sender",
            f"It says a tax or benefit statement is ready, but it came from {sender}, which it never mentions. "
            "Type the government's address yourself instead of using this link.",
            weight=30, category="content")
    if _COURT.search(text) and _COURT_STEP.search(text) and not from_brand(email, _GOVERNMENT):
        return Finding(
            WARN, "Court notice from an unknown sender",
            f"It says you are part of a court case, but it came from {sender}, which it never mentions. Courts don't "
            "send case files this way. Look up the court's number yourself.",
            weight=30, category="content")
    if _ICLOUD.search(text) and _ICLOUD_STEP.search(text) and not from_brand(email, ("apple.com", "icloud.com")):
        return Finding(
            WARN, "iCloud warning that Apple didn't send",
            f"It says your iCloud account needs checking, but it came from {sender}. Look in your device's own "
            "settings instead of using this email.", weight=30, category="content")
    if not _FIX_IT.search(text):
        return None
    for lost, sellers, what in ((_ANTIVIRUS_LOST, _SECURITY_SELLERS, "antivirus"),
                                (_CLOUD_LOST, _STORAGE_SELLERS, "cloud storage")):
        if lost.search(text) and not from_brand(email, sellers):
            return Finding(
                WARN, "Service warning from an unknown sender",
                f"It says your {what} is ending and wants you to act, but it came from {sender}, a name it never "
                "mentions. Check in the app you really use, not with this link.",
                weight=30, category="content")
    return None


def _signing(email: ParsedEmail, text: str, sender: str, hosts: list[str]) -> Finding | None:
    """DocuSign's own layout, sent by someone else and leading somewhere else."""
    if not re.search(r"docu ?sign|e-?sign", text, re.I) or from_brand(email, _SIGNING):
        return None
    marks = sum(bool(p.search(text)) for p in _SIGN_LAYOUT)
    # A thorough copy loads DocuSign's own pictures and help pages, so a link
    # there only clears an email that shares a little of the wording.
    known = any(h == d or h.endswith("." + d) for h in hosts for d in _SIGNING)
    if not hosts or marks < (3 if known else 2):
        return None
    return Finding(
        WARN, "Copies a DocuSign email",
        f"It is laid out like a DocuSign request, but it came from {sender}, not DocuSign. "
        "Ask the person who is meant to have sent it before you open anything.",
        weight=30, category="content")


def _fake_reply(email: ParsedEmail) -> bool:
    """True for a "Re:" that answers nothing: every mail program notes which email a
    reply belongs to. Without the headers we can't tell."""
    head = re.split(rb"\r?\n\r?\n", email.raw[:200_000], maxsplit=1)[0]
    return bool(re.search(rb"^message-id:", head, re.I | re.M)) and not re.search(rb"^(?:in-reply-to|references):", head, re.I | re.M)


_READ = 12_000


def _readings(email: ParsedEmail) -> list[str]:
    """What to read of an email: the start, and for a long one the end as well, so
    filler above the message doesn't hide it. A line that repeats counts once."""
    body = "\n".join(dict.fromkeys(line.strip() for line in email.body_seen.splitlines()))
    parts = [body[:_READ]]
    if len(body) > _READ:
        # The start comes along because that is where a sender says who it is.
        parts.append(f"{body[-_READ // 2:]}\n{body[:_READ // 2]}")
    return [_plain(_flat(f"{email.subject}\n{part}")) for part in parts]


# The owner of the address asks mailboxes to turn away mail that fails the check, or says they needn't.
_TURN_AWAY = re.compile(r"\b(?:p|policy|action)\s*=\s*(?:o|pct\.)?(?:reject|quarantine)\b", re.I)
_LET_IN = re.compile(r"\b(?:p|policy|action)\s*=\s*none\b", re.I)


# Mailboxes for people: the free ones, and those of internet companies and smaller mail services.
_PERSONAL = FREEMAIL | frozenset("""
    msn.com live.co.uk live.fr hotmail.fr hotmail.co.uk hotmail.de hotmail.es hotmail.it outlook.fr outlook.de outlook.es outlook.it
    me.com mac.com ymail.com rocketmail.com yahoo.co.uk yahoo.fr yahoo.de yahoo.es yahoo.it yahoo.in yahoo.co.in yahoo.com.au yahoo.com.br
    aim.com fastmail.com fastmail.fm pm.me protonmail.ch zoho.com zohomail.com tutanota.com tuta.com hey.com hushmail.com email.com
    gmx.de gmx.net web.de t-online.de freenet.de laposte.net orange.fr wanadoo.fr free.fr sfr.fr mail.ru yandex.com yandex.ru
    qq.com 163.com 126.com naver.com hanmail.net rediffmail.com
    rogers.com bell.net sympatico.ca shaw.ca videotron.ca telus.net cogeco.ca cogeco.net eastlink.ca sasktel.net mts.net teksavvy.com
    comcast.net verizon.net att.net sbcglobal.net bellsouth.net cox.net charter.net earthlink.net optonline.net frontier.com juno.com
    windstream.net centurylink.net btinternet.com sky.com talktalk.net virginmedia.com ntlworld.com blueyonder.co.uk eircom.net
    bigpond.com bigpond.net.au optusnet.com.au iinet.net.au xtra.co.nz
""".split())


def _posed_as(domain: str) -> bool:
    """The address of a company scammers pose as."""
    return domain not in FREEMAIL and is_legit_brand_domain(domain)


def ease_a_sloppy_setup(email: ParsedEmail, findings: list[Finding]) -> list[Finding]:
    """Small clubs and shops often set their own address up wrong. Then the checks pass, but for the
    company that sends their email, and that says little. Not so for a company scammers pose as, an
    owner who asks for strict checks or whose wish isn't known, or a person's mailbox."""
    domain = email.from_addr.rsplit("@", 1)[-1].lower()
    lenient = email.dmarc == "permerror" or _LET_IN.search(email.dmarc_detail) and not _TURN_AWAY.search(email.dmarc_detail)
    if (email.spf, email.dkim) != ("pass", "pass") or domain in _PERSONAL or _posed_as(domain) or not lenient:
        return findings
    return [replace(f, severity=INFO, weight=min(f.weight, 5),
                    detail=f"{f.detail} This happens with some small senders, and also with forged addresses, so it says little on its own.")
            if f.title == "Partial authentication failure" else f for f in findings]


def forged_address(email: ParsedEmail) -> list[Finding]:
    """The mailbox found that somebody else sent the email, not the owner of the address in "From".
    Only for a company scammers pose as and for an owner who asks for strict checks. auth.py counts the
    failed check itself. Together they say "be careful": honest email can break on its way too."""
    domain = email.from_addr.rsplit("@", 1)[-1].lower()
    checks, ours = (email.spf, email.dkim, email.dmarc), _posed_as(domain)
    if not domain or email.auth_earlier_pass or vouched_sender(email) or all(c in ("fail", "softfail", "permerror") for c in checks):
        return []       # passed on, or auth.py already says all of it
    refused = email.dmarc == "fail" and (ours or _TURN_AWAY.search(email.dmarc_detail))
    if not refused and not (ours and email.dmarc in ("unknown", "none") and email.spf in ("fail", "softfail") and email.dkim != "pass"):
        return []
    if not ours and group_mail(email):
        return []       # a club's list passes on what its members write. Anyone can start a list, so never for a company.
    person = domain in _PERSONAL
    instead = ("Ask the sender another way instead of answering it." if person else
               f"Open {_registered_domain(domain)} yourself instead of using this email." if ours else
               "Look up their website or number yourself instead of using this email.")
    return [Finding(
        BAD, "The sender's address may be forged",
        f"It says it's from {email.from_addr if person else domain}, but the mailbox it arrived in checked and "
        f"couldn't confirm that. Scammers can put any address on an email. {instead}", weight=5, category="domain")]


def imposter_findings(email: ParsedEmail, hosts: list[str], named: bool = False) -> list[Finding]:
    """At most one warning. `hosts` are the sites the email sends you to, and
    `named` says the sender's name was already caught as a borrowed one."""
    if named:
        return []
    parts = note_and_first_sent(email)
    if parts:
        note, inner = parts
        found = borrowed_name(inner, inner.from_addr.rsplit("@", 1)[-1].lower()) or _imposter(inner, hosts, True) or \
            _imposter(note, _links_above(note, inner, hosts))
    elif start := _PASSED_ON.search(email.body_seen[:20_000]):
        # An answer to an earlier email. What the sender wrote above that is still theirs to answer for.
        above = email.body_seen[:start.start()]
        found = _imposter(replace(email, body_seen=above) if above.strip() else email, hosts)
    else:
        found = _imposter(email, hosts)
    return [found] if found else []


# Up to this many sites are each looked for on their own. More are found together in one reading.
_MOST_ALONE = 100
# How many letters of sites at most are found together, the shortest sites first. Far more than a
# real email needs. The rest, sites with names longer than any real one, are each looked for on their own.
_MOST_TOGETHER = 600_000


def _links_above(note: ParsedEmail, inner: ParsedEmail, hosts: list[str]) -> list[str]:
    """The sites that the note above a passed-on email leads to. A note without a link
    of its own means the ones below it."""
    above, below = note.body_seen.lower(), inner.body_seen.lower()
    # A web page hides most addresses behind words, so there its source says where they are.
    page, sender = "\n".join(note.pages).lower(), inner.from_addr or inner.from_display.lower()
    if sender and (starts := page.find(sender)) >= 0:
        above, below = page[:starts], page[starts:]
    # Each site is looked for once, however many links lead there.
    sites = list(dict.fromkeys(hosts))
    shown_above = _standing_in(sites, above)
    if not shown_above:
        return hosts
    only_below = _standing_in([site for site in sites if site not in shown_above], below)
    return [host for host in hosts if host not in only_below]


def _standing_in(sites: list[str], text: str) -> set[str]:
    """The sites that stand somewhere in the text, as `in` finds them, without reading a long
    text again for each of many sites."""
    if len(sites) <= _MOST_ALONE:
        return {site for site in sites if site in text}
    letters = "".join(sorted(set().union(*sites)))
    if not letters:
        return set(sites)       # an empty name stands in any text
    # A site can only stand inside a stretch of its own letters, so each different stretch is read once.
    stretches = {m.group() for m in re.finditer(f"[{re.escape(letters)}]+", text)}
    gap = next(ch for ch in map(chr, range(0x110000)) if ch not in letters)
    by_length, size, together = sorted(sites, key=len), 0, 0
    for site in by_length:
        size += len(site)
        if size > _MOST_TOGETHER:
            break
        together += 1
    joined = gap.join(stretches)
    return _found_together(by_length[:together], stretches) | {site for site in by_length[together:] if site in joined}


def _found_together(sites: list[str], stretches: set[str]) -> set[str]:
    """Which of the sites stand in the stretches, found in one reading of each (Aho-Corasick).
    The sites make a tree of places, one place for each start of a site. For every place, `kids`
    holds the letters that lead on from it, `first` the place the first of them leads to, and
    `back` the place of the longest end of it that is also the start of a site."""
    sites = sorted(set(sites))
    kids, first, back, ends = [""], array("i", [0]), array("i", [0]), {}
    at, live, depth = [0] * len(sites), range(len(sites)), 0
    # One letter of every site at a time, so a place's shorter ends already have their own places.
    while live:
        going, before, after = [], -1, ""
        for i in live:
            site = sites[i]
            if len(site) == depth:
                ends[at[i]] = site
                continue
            place, letter = at[i], site[depth]
            if place != before or letter != after:
                # A new place. The sites are in order, so all the letters after a place come together.
                if place != before:
                    first[place] = len(kids)
                kids[place] += letter
                end = 0
                if place:
                    end = back[place]
                    while end and letter not in kids[end]:
                        end = back[end]
                    end = first[end] + kids[end].index(letter) if letter in kids[end] else 0
                kids.append("")
                first.append(0)
                back.append(end)
                before, after = place, letter
            at[i] = first[place] + kids[place].index(letter)
            going.append(i)
        live, depth = going, depth + 1
    reached = bytearray(len(kids))
    reached[0] = 1
    for stretch in stretches:
        place = 0
        for letter in stretch:
            while place and letter not in kids[place]:
                place = back[place]
            step = kids[place].find(letter)
            place = first[place] + step if step >= 0 else 0
            reached[place] = 1
    # A place reached also reaches every shorter end of it. Later places are never nearer the root.
    for place in range(len(kids) - 1, 0, -1):
        if reached[place]:
            reached[back[place]] = 1
    return {site for place, site in ends.items() if reached[place]}


def _imposter(email: ParsedEmail, hosts: list[str], passed_on: bool = False) -> Finding | None:
    sender = email.from_addr.rsplit("@", 1)[-1].lower()
    for end, text in enumerate(_readings(email)):
        found = None
        if sender:
            # A calendar invitation counts as forwarded, and scammers put "FW:" on a
            # message nobody forwarded, so these two don't stop for it.
            found = _signing(email, text, sender, hosts) or _renewal(email, text, sender)
            if not found and not _REPLY.match(email.subject):
                found = _claimed(email, text) or not end and not talks_about_large_sums(email, text) and _fortune(text) or _lost_service(email, text, sender, hosts)
        found = found or offer_findings(email, text, hosts, _fake_reply(email) or passed_on, passed_on or group_mail(email))
        if found:
            return found
    return None

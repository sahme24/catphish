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

from .auth import _REPLY, FREEMAIL, _seen, _words, from_brand
from .copied_page import display_name
from .disguise import _OTHER_ALPHABETS
from .models import WARN, Finding
from .parser import ParsedEmail
from .stories import _EMAIL_PHONE, _MONEY, _PASSED_ON, _any, _flat
from .urlscan import BRANDS, NAME_ONLY, _registered_domain

# Names that are ordinary words on their own. The sender being called only that
# counts when the email also talks about what the company sells.
_BARE = {
    "ledger": _any(r"\bledger (?:live|wallet|device|nano|flex|stax|wallets|devices|customers?|users?)\b",
                   r"\b(?:hardware|crypto\w*) wallets?\b", r"\btrezor\b", r"\b(?:recovery|seed|secret) phrase\b"),
    "exodus": _any(r"\bexodus wallet\b", r"\bcrypto\w*\b", r"\b(?:recovery|seed|secret) phrase\b"),
    "kraken": _any(r"\bcrypto\w*\b", r"\b(?:bitcoin|ethereum|btc|eth)\b"),
    "norton": _any(r"\banti-?virus\b", r"\bnorton (?:360|lifelock|security)\b", r"\bdevice protection\b"),
    "mcafee": _any(r"\banti-?virus\b", r"\bmcafee (?:total|livesafe|security)\b", r"\bdevice protection\b"),
}
_SMALL_CAPS = str.maketrans("ᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘʀꜱᴛᴜᴠᴡʏᴢ", "abcdefghijklmnoprstuvwyz")
_FROM_TEAM = re.compile(r"^(?:[a-z]+ (?:from|at) |the )?(\w+)(?: (?:team|app|com|io|official|inc))?$")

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
_CLOUD = r"(?:i?cloud(?: storage| account| drive| id)?|photos? storage|photos(?: and| &) videos)"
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
_WALLET_STEP = _any(
    r"\b(?:claim|reclaim|unclaimed|eligible|redeem|qualif\w+)\b[^.!?]{0,80}\b(?:airdrops?|tokens?|nfts?|usdc|usdt|eth|btc|rewards?|fees?|payout)\b",
    r"\b(?:airdrops?|tokens?|nfts?|usdc|usdt|rewards?)\b[^.!?]{0,60}\b(?:claim|reclaim|unclaimed|eligible|redeem|never claimed)\b",
    r"\bverify\w*\b[^.!?]{0,30}\bsecur\w+\b[^.!?]{0,30}\bwallet\b",
    r"\b(?:verify|validate|synchroni[sz]e|sync|migrate|re-?activate|restore|secure|re-?connect)\b[^.!?]{0,40}\b(?:wallets?|assets|account)\b",
    r"\bwallet\b[^.!?]{0,60}\b(?:not been verified|disabled|suspended|restricted|deactivated|must be|unverified)\b",
    r"\b(?:introduc\w+|announc\w+|release of|launch of|download|install|updated?|upgrade)\b[^.!?]{0,70}"
    r"\b(?:desktop|wallet|browser extension|bitcoin core|app(?:lication)?|firmware|version)\b",
    r"\bcompliance (?:notice|review|update)\b")
_CRYPTO_SELLERS = tuple(d for b in ("ledger", "trezor", "metamask", "coinbase", "binance", "exodus", "kraken", "leap",
                                    "trustwallet", "cryptocom", "ellipal") for d in (BRANDS | NAME_ONLY)[b])

_STATEMENT = _any(r"\byour\b[^.!?]{0,40}\bsocial security\b[^.!?]{0,30}\bstatement\b",
                  r"\b(?:irs|internal revenue service|canada revenue agency)\b[^.!?]{0,40}\b(?:tax )?statement\b",
                  r"\btax statement is (?:now )?(?:available|ready)\b")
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
                 r"(?:no|id|number|reference)?\s*[.:#(]{1,3}\s*[#{(]?[a-z0-9_-]{5,}", r"\b(?:bill|receipt|invoice|order) [a-z]*\d[a-z0-9]{6,}\b")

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
    return text.translate(_OTHER_ALPHABETS).translate(_SMALL_CAPS)


def _unnamed(email: ParsedEmail, text: str, sender: str) -> bool:
    """True if the email never mentions the site it came from. A real company
    says who it is; a hacked site or a throwaway address isn't mentioned."""
    if sender in FREEMAIL:
        return True
    name = re.sub(r"[^a-z0-9]", "", _registered_domain(sender).split(".")[0])
    return name not in re.sub(r"[^a-z0-9]", "", f"{email.from_display} {text}".lower())


def _claimed(email: ParsedEmail, text: str) -> Finding | None:
    """A sender called just "Ledger" writing about Ledger devices from elsewhere."""
    match = _FROM_TEAM.match(_words(_plain(_seen(email.from_display))))
    brand = match.group(1) if match else ""
    if brand not in _BARE or not _BARE[brand].search(text):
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
    if not (_PLAN.search(text) and _RENEWS.search(text) and _MONEY.search(text) and _NUMBERED.search(text)
            and _EMAIL_PHONE.search(text) and _unnamed(email, text, sender)):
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
    crypto = _WALLET.search(text) or _ANY_WALLET.search(text) and _CRYPTO.search(text)
    if crypto and _WALLET_STEP.search(text) and not from_brand(email, _CRYPTO_SELLERS):
        return Finding(
            WARN, "Crypto wallet message from an unknown sender",
            f"It wants you to update, install or verify a crypto wallet, but it came from {sender}, a name it never "
            "mentions. Fake wallet apps empty real wallets. Get updates only inside the app you already have.",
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


def imposter_findings(email: ParsedEmail, hosts: list[str], named: bool = False) -> list[Finding]:
    """At most one warning. `hosts` are the sites the email sends you to, and
    `named` says the sender's name was already caught as a borrowed one."""
    sender = email.from_addr.rsplit("@", 1)[-1].lower()
    if named or not sender or _PASSED_ON.search(email.body_seen[:20_000]):
        return []
    text = _plain(_flat(f"{email.subject}\n{email.body_seen[:12_000]}"))
    # A calendar invitation counts as forwarded, and scammers put "FW:" on a
    # message nobody forwarded, so these two don't stop for it.
    found = _signing(email, text, sender, hosts) or _renewal(email, text, sender)
    if not found and not email.forwarded and not _REPLY.match(email.subject):
        found = _claimed(email, text) or _lost_service(email, text, sender, hosts)
    return [found] if found else []

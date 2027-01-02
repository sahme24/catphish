"""Offers and threats in an email, judged together with who sent it.

A casino, a shop or a crypto exchange writes about bonuses, gifts and wallets
every day, and says who it is while doing it. The scam copies come from a
hacked school, a throwaway name or a mailing service somebody else pays for,
which the email never mentions. So nearly every story here needs two things:
the offer, and a sender that has nothing to do with it.

The few that don't (a stranger's millions, a shop for stolen logins) are about
things no honest stranger offers.
"""

from __future__ import annotations

import ipaddress
import re
from itertools import islice

from .auth import _OFFICE_WORDS, _REPLY, FREEMAIL, from_brand, through_mailing_service, vouched_sender
from .copied_page import display_name
from .models import WARN, Finding
from .parser import ParsedEmail
from .stories import _EMAIL_PHONE, _MONEY, _any
from .urlscan import BRANDS, NAME_ONLY, _registered_domain, is_shared_site, is_legit_brand_domain

# Services that send email for anybody who opens an account. Their name in the
# email says nothing about who wrote it.
_ANYBODYS = frozenset((
    "zendesk.com", "freshdesk.com", "typeform.com", "surveymonkeyuser.com", "surveymonkey.com", "firebaseapp.com",
    "zohosalesiq.com", "jotform.com", "onmicrosoft.com", "web.app", "myshopify.com", "helpscoutapp.com",
    "intercom-mail.com", "tawk.to", "crisp.help", "govdelivery.com"))
# Words in a sender's name that don't say who it is.
_NOT_A_NAME = _OFFICE_WORDS | set(
    "airdrop alerts award awards best bitcoin blockchain bonus bonuses casino cash claim club coin coins community crypto "
    "cryptocurrency customers daily deal deals email exclusive finance free gift gifts health home inside insurance jackpot "
    "lucky market money network news newsletter offer offers online partner partners prize promo promotion protocol "
    "rewards reward sales savings secret solution solutions special spins store survey surveys token tokens trust "
    "vip wallet wallets web3 welcome wellness winner world".split())


def site_of(email: ParsedEmail) -> str:
    return email.from_addr.rsplit("@", 1)[-1].lower()


# Endings with a part before the last dot that belongs to nobody: school.edu.ar, shop.uk.com.
_ENDINGS = frozenset("ac co com edu gen go gob gouv gov ltd mil ne net nom or org sch web".split())
_SOLD_ENDINGS = frozenset("it.com uk.com us.com za.com eu.com co.com ru.com br.com de.com sa.com gr.com jpn.com".split())


def own_label(sender: str) -> str:
    """The part of an address's site that is the sender's own name: "bakery" for
    mail.bakery.co.uk, and "bakery" for bakery.zendesk.com too."""
    parts = sender.lower().split(".")
    if len(parts) < 2:
        return ""
    last_two = ".".join(parts[-2:])
    shared = len(parts[-1]) == 2 and parts[-2] in _ENDINGS or last_two in _SOLD_ENDINGS or last_two in _ANYBODYS
    if shared:
        return parts[-3] if len(parts) > 2 else ""
    return parts[-2]


def _squeezed(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def stranger(email: ParsedEmail, text: str) -> bool:
    """True if nothing ties the sender's address to the sender's name or the words of the
    email: a free mailbox, a service anyone can send from, or a site it never mentions."""
    sender = site_of(email)
    label = _squeezed(own_label(sender))
    if sender in FREEMAIL or not label:
        return True
    name = email.from_display.lower()
    # "Lakeside Rewards" from lakeside-news.example is the same company.
    if any(len(word) >= 4 and word not in _NOT_A_NAME and word in label for word in re.findall(r"[a-z0-9]+", name)):
        return False
    # St Mary Parish of Oakville writes from smpo.example.
    initials = "".join(word[0] for word in re.findall(r"[a-z0-9]+", name))
    if len(initials) >= 3 and initials in label:
        return False
    return label not in _squeezed(f"{name} {text}")


def _replies_elsewhere(email: ParsedEmail) -> bool:
    sender = site_of(email)
    replies_to = email.reply_to.rsplit("@", 1)[-1].lower() if "@" in email.reply_to else ""
    return bool(replies_to) and replies_to != sender and (replies_to in FREEMAIL or _registered_domain(replies_to) != _registered_domain(sender))


def says_who_it_is(email: ParsedEmail, text: str) -> bool:
    """True if the sender's address is proven, named in the email and where the answer goes.
    Investors and charities write about large sums too, but they do this. The stranger with
    a fortune writes from a hacked or free address."""
    return not stranger(email, text) and not _replies_elsewhere(email) and (vouched_sender(email) or through_mailing_service(email))


# Said to the reader, about money that is theirs to have.
_YOUR_FORTUNE = _any(
    r"\byou(?! (?:\w+ ){0,3}(?:name|make|add|list|include) )(?:'re| are| were| have been| will be)? (?:\w+ ){0,4}(?:beneficiary|next of kin|heir)\b",
    r"\byour (?:\w+ ){0,2}(?:inheritance|compensation|winnings?|consignment|beneficiary)\b",
    r"\b(?:releas|claim|transfer|receiv|collect|access|process|pay|deliver|remit)\w*\b[^.!?]{0,30}\byour (?:\w+ ){0,2}funds?\b",
    r"\byour (?:\w+ ){0,2}funds?\b[^.!?]{0,40}\b(?:releas|transferred|approved|ready|waiting|available|deliver|credited|paid)\w*\b",
    r"\b(?:transfer|release|remit|donat|deliver|give|giving|pay|paid|send)\w*\b"
    r"(?:(?!\bthanks to you\b|\b(?:writ|reach|speak|talk|appeal|turn)(?:e|ing)?(?: out)? to you\b|\b(?:receipt|booklet|brochure|guide|newsletter) (?:\w+ ){0,4}to you\b)[^.!?]){0,80}\b(?:to you|into your (?:\w+ )?account)\b",
    r"\b(?:transfer|release|remit|donat|deliver|give|giving|pay|send)\w*\b[^.!?]{0,40}[$£€] ?\d{1,3}(?:[,.]\d{3})+[^.!?]{0,60}(?<!\bthanks )\bto you\b",
    r"\byou to (?:receive|inherit|claim) (?:it|them|(?:\w+ ){0,3}(?:sum|funds?|money|fortune|estate|donation|grant)|[$£€] ?\d[\d.,]*)\b",
    r"(?:[$£€] ?\d[\d.,]*|\b(?:million|thousand|dollars|euros|pounds))(?: \w+){0,2} for you\b",
    r"\b(?:send|provide|give|forward|submit|confirm|supply|furnish|include|reply with|need|require)\b[^.!?\n]{0,60}"
    r"\byour (?:bank (?:details|account)|account (?:details|number)|passport)\b",
    # A form to fill in.
    r"\byour (?:bank (?:details|account)|account (?:details|number)|passport)\b[^.!?\n]{0,20}(?::|\.\.|__)")
# Said in scams and by ordinary charities.
_MAYBE_YOURS = _any(
    r"\byour (?:\w+ ){0,2}funds?\b",
    r"\b(?:send|provide|give|forward|submit|confirm|supply|furnish|include|reply with|need|require)\b[^.!?\n]{0,60}\byour full names?\b",
    r"\byour full names?\b[^.!?\n]{0,20}(?::|\.\.|__)")
# Asks the reader to give.
_GIVE_US = _any(
    r"\b(?:make|making|send|consider) (?:a|an|your|another) (?:\w+ ){0,2}(?:donation|gift|contribution|pledge)\b",
    r"\b(?:please|will you|can you|could you|would you|if you can|to) (?:\w+ )?(?:donate|give|chip in)\b(?! (?:it|this|that|the|part|some|half|\d+ ?%))",
    r"\bdonate (?:now|today|here|online|before|by|[$£€] ?\d)", r"\byour (?:\w+ )?(?:donations?|gift) (?:today |now )?(?:will (?:help|go|pay|be (?:sent|used|matched|doubled))|goes?|helps?|pays?|provides?|keeps?|makes?)\b",
    r"\b(?:leave|leaving) (?:us )?(?:a|your) (?:\w+ )?(?:gift|legacy)\b", r"\byou give\b")
# Money a person has and wants to pass on.
_THEIR_MONEY = _any(
    r"\b(?:inherit\w*|lottery|jackpot|fortune|widow|philanthropist)\b", r"\bmy (?:late|dead|deceased|money|funds?|wealth|estate|client)\b",
    r"\b(?:donation|gift|grant|sum|money|funds?|cheque|check)\b[^.!?]{0,60}\bfor you\b",
    r"\b(?:give|gives|giving|donate|donates|donating)(?: out| away)? (?:\w+ ){0,3}[$£€] ?\d{1,3}(?:[,.]\d{3})+", r"\bgiv(?:e|ing) (?:out|away) (?:the|this|my) (?:money|funds?|sum)\b",
    r"\bi (?:have|had|want|wish|need|am)\b[^.!?]{0,40}(?:[$£€] ?\d|\b(?:million|(?:trusted|honest|trustworthy|reliable) (?:person|friend|partner))\b)",
    r"\byou(?:'ll| will| would| can| may)? (?:\w+ )?(?:receive|keep|won)\b",
    r"\b(?:chosen|selected|picked|choose) you\b|\byou (?:\w+ ){0,3}(?:chosen|selected|picked)\b")


def talks_about_large_sums(email: ParsedEmail, text: str) -> bool:
    """True for a charity or an investor writing about its own millions. It says who it is,
    and doesn't say that the money is for you. Also true for a small charity's appeal from a
    free mailbox."""
    start = text[:12_000]
    if _YOUR_FORTUNE.search(start):
        return False
    asks = bool(_GIVE_US.search(start))
    maybe = bool(_MAYBE_YOURS.search(start))
    if says_who_it_is(email, text):
        return asks or not maybe
    return asks and not maybe and not _replies_elsewhere(email) and not _MOVES_MONEY.search(start) and not _THEIR_MONEY.search(start)


def _elsewhere(hosts: list[str], sender: str, text: str) -> str:
    """The first site the email sends you to that is neither the sender's nor named in it."""
    own, words = _registered_domain(sender), _squeezed(text)
    for host in hosts:
        site = _registered_domain(host)
        if site and (site != own or is_shared_site(host) and host != sender) and \
                (is_shared_site(host) or _squeezed(site.split(".")[0]) not in words):
            return host
    return ""


_ADDRESSES = re.compile(r"\b(?:https?://|www\.)\S{1,2000}|\S{1,100}@\S{1,200}|\b[\w-]{1,63}(?:\.[\w-]{1,63}){1,6}\b", re.I)


def _never_named(hosts: list[str], text: str) -> bool:
    """True if the email sends you to sites and mentions none of them."""
    words = _squeezed(text)
    for host in hosts:
        label = _squeezed(own_label(host))
        if len(label) > 3 and label in words or label and len(label) <= 3 and re.search(rf"\b{label}\b", text, re.I):
            return False
    return bool(hosts)


def _signs(patterns: tuple[re.Pattern, ...], text: str) -> int:
    return sum(bool(p.search(text)) for p in patterns)


# --- Casinos ---------------------------------------------------------------

_SPINS = r"(?:free ?spins?|freispiele?n?|tours? (?:gratuits?|offerts?)|giros? gratis|tiradas gratis|giri gratis|gratis ?spins?|fs)"
_CASINO = (
    _any(r"\b(?:casinos?|kasino|spielbank|betting|bookmaker|sportsbook|slots?|slot ?machines?|roulette|blackjack|jackpots?|"
         r"igaming|gambling|lottery)\b", r"casino\b", r"\w{3}(?:spins|slots)\b"),
    _any(rf"\b\d{{1,4}} ?(?:\+ ?)?{_SPINS}\b", rf"\b{_SPINS}\b", r"\bno deposit\b", r"\b(?:ohne|keine) einzahlung\b",
         r"\bplay for free and win\b", r"\bdarmow\w+ (?:spin\w*|obrot\w+)\b", r"\bbez depozytu\b", r"\brodadas gr[aá]tis\b", r"\bilmaiskierrok\w+\b", r"\bgratisspinn\b", r"\bsenza deposito\b", r"\bsem dep[oó]sito\b", r"\bsans dépôt\b", r"\bsin depósito\b", r"\bfree chip\b"),
    _any(r"\b\d{2,4} ?% ?(?:\w+ ){0,3}(?:bonus|up to|bis|match|deposit|jusqu)", r"\b(?:welcome|vip|deposit|willkommens|cash) ?(?:bonus|pack\w*)\b",
         r"\bb[o0]nus\b[^.!?]{0,60}(?:[$£€]|\b(?:eur|usd|cad|aud)\b) ?\d", r"(?:[$£€]) ?\d[\d.,]*[^.!?]{0,40}\bb[o0]nus\b",
         r"\b(?:payout|auszahlung|gutgeschrieben|gutschrift)\b"),
)

_SPINS_FOR_YOU = _any(rf"\b\d{{2,4}} ?(?:x ?|bonus )?{_SPINS}\b")

# --- Crypto ----------------------------------------------------------------

_COIN = (r"(?:nfts?|air ?drops?|blockchain|ethereum|bitcoins?|btc|eth|usdc|usdt|tether|solana|dogecoin|cardano|litecoin|xrp|xlm|ripple|kucoin|bybit|okx|uniswap|pancakeswap|phantom wallet|bisq|electrum|wasabi wallet|stablecoins?|"
         r"crypto(?:s|currenc\w+|coins?)?|kryptow\w+|criptomoneda\w*|web3|free mint|gain/loss statement|blockfi|ftx|bittrex|decentrali[sz]ed|on-?chain|digital assets?|seed phrase|defi|opensea|metamask|ledger live|"
         r"(?:hardware|crypto|bitcoin|trust|cold) wallets?|\$[a-z]{3,8} (?:tokens?|coins?|trophy|loot|presale|airdrop|rewards?))")
_WALLETS = tuple(d for b in ("ledger", "trezor", "metamask", "coinbase", "binance", "exodus", "kraken", "leap", "trustwallet",
                             "cryptocom", "ellipal") for d in (BRANDS | NAME_ONLY)[b])
_IS_CRYPTO = _any(rf"(?<!\w){_COIN}\b")
_CRYPTO_ASKS = _any(
    r"\b(?:claim|reclaim|redeem|unlock|receive|withdraw\w*|mint|join|participate|eligible|allocation|secure your)\b[^!?]{0,90}"
    r"(?:\b(?:air ?drops?|tokens?|nfts?|coins?|presale|rewards?|bonus|loot ?box|trophy|bonanza|holdings|cashback|assets|"
    r"funds|btc|eth|usdc|usdt|xrp)\b)",
    r"\b(?:air ?drops?|tokens?|nfts?|coins?|presale|loot ?box|trophy|buyback|cashback)\b[^!?]{0,90}"
    r"\b(?:claim\w*|redeem|unlock\w*|awaits?|invited|exclusive|limited|join|ready|participate|act now|register)\b",
    r"\bconnect your wallet\b", r"\b(?:invited|welcome|exclusive|join|hours?|official|live)\b[^!?]{0,60}\bair ?drop\b",
    r"\b(?:stake|staking|accelerator program|buyback program|free mint|web3 domain)\b", r"\bmint your\b",
    r"\b(?:blockfi|ftx|bittrex)\b[^!?]{0,120}\b(?:bankruptcy|holdings|payment|distribution|refund|creditors?)\b",
    r"\b(?:issue|failure)\b[^.!?]{0,60}\b(?:updat\w+|installing)\b",
    r"\b(?:connect|verify|validate|sync\w*|migrate|update|re-?activate|restore)\b[^.!?]{0,40}\bwallets?\b",
    r"\bwallets?\b[^.!?]{0,90}\b(?:pending verification|verified|suspen\w+|disabled|closed|locked|restricted|kyc)\b",
    r"\b(?:transfer|migrat\w+|upgrade)\b[^.!?]{0,60}\b(?:contract|your assets|your wallet)\b",
    r"\b(?:introduc\w+|announc\w+|launch\w*|release\w*|download|now on)\b[^.!?]{0,90}\b(?:desktop|windows|app(?:lication)?|extension|firmware|version)\b",
    r"\b(?:update|verification|identification)\b[^.!?]{0,30}\b(?:required|needed|pending|not (?:yet )?(?:been )?received)\b",
    r"\b(?:buyer|offer)\b[^.!?]{0,40}\b(?:nft|asset|collectible|opensea)\w*\b",
    r"\binvest\w*\b[^!?]{0,160}\b(?:daily payments?|guarante\w+|profits?|passive income|earn\w*|noch heute|heute|today|promo code)\b", r"\bfree btc\b", r"\b(?:gain/loss|tax) statements?\b")
# "0.94 BTC received", "withdraw 120097 USDT": money that isn't there.
_SUM = r"(?:\+? ?\d[\d.,]* ?(?:btc|eth|usdt|usdc|bitcoins?)|[$£€] ?\d[\d.,]*|\d[\d.,]* ?[$£€])"
_COINS_WAITING = _any(
    rf"\b(?:received?|earned|won|withdraw(?:al)?|credited|balance|claim|payment)\b[^!?]{{0,80}}(?<![\w.]){_SUM}[^!?]{{0,160}}\b(?:btc|bitcoin|eth|"
    r"usdt|mining|crypto(?:currency)?|coinbase|binance)\b",
    rf"\b(?:btc|bitcoin|usdt|mining|crypto(?:currency)?|coinbase|binance)\b[^!?]{{0,160}}\b(?:received?|earned|won|withdraw(?:al)?|credited|balance)\b[^!?]{{0,80}}{_SUM}",
    r"\bwithdraw(?:al)? (?:of )?(?:the )?(?:your )?funds?\b[^!?]{0,60}\b(?:usdt|btc|eth)\b",
    r"\breceive a bitcoin payment\b", r"\bincoming transaction\b[^?]{0,160}\bwithdrawal\b",
    r"\bbitcoin (?:transfer|payment)\b[^!?]{0,60}\b(?:credited|receive|balance|received)\b",
    r"\bfree btc\b")

# Only a wallet on a phone or computer can be verified or suspended.
_WALLET_TROUBLE = _any(
    r"\b(?:verify|validate|re-?activate|synchroni[sz]e)\b[^.!?]{0,30}\b(?:your|their|all) wallets?\b", r"\bwallet suspension\b",
    r"\b(?:your|unverified|inactive|unauthenticated) wallets?\b[^.!?]{0,60}\b(?:not (?:yet )?been verified|suspen\w+|disabled|be closed|pending verification|kyc)\b")
_WALLET_THREAT = _any(
    r"\bwallets?\b[^.!?]{0,90}(?<!not )(?<!n't )(?<!never )(?<!not be )(?<!n't be )(?<!never be )(?<!not get )"
    r"\b(?:suspended|terminated|deactivated|disabled|frozen|(?:be|get|been|or) (?:closed|locked|blocked|restricted|lost))\b",
    r"\b(?:lose access to|suspension of|suspend|close|block|freeze)\b[^.!?]{0,20}\b(?:your|unverified|all) wallets?\b")
_WALLET_CHECK = _any(r"\b(?:verif\w+|unverified|validat\w+|authenticat\w+|re-?activat\w+|synchroni[sz]\w+|kyc)\b")
# Pages anyone can put up in a minute, and never where a real payment waits.
_QUICK_PAGE = _any(r"\b(?:pages\.dev|graph\.org|telegra\.ph|forms\.yandex\.(?:com|ru)|workers\.dev|forms\.gle)\b")
_MONEY_SLIPPED_IN = _any(r"\+ ?[$£€] ?\d[\d.,]* ?(?:➡|👉|>>|=>|→)", r"\bwithdraw(?:al)?\b[^!?]{0,40}\bfunds\b")
_EASY_MONEY = _any(r"\b(?:first payment within|get money|online work)\b", r"\bdaily payments from\b",
                   r"\bearn (?:up to )?[$£€] ?\d[\d,.]* (?:a|per|every) (?:day|hour|week)\b")

# --- Gifts in a big shop's name -------------------------------------------

_SHOPS: dict[str, tuple[str, ...]] = {
    "lowe'?s": ("lowes.com", "lowes.ca"), "home depot": ("homedepot.com", "homedepot.ca"), "costco": ("costco.com", "costco.ca", "costco.co.uk"),
    "walmart": ("walmart.com", "walmart.ca"), "target": ("target.com",), "sam'?s club": ("samsclub.com",), "cvs": ("cvs.com",),
    "walgreens": ("walgreens.com",), "best buy": ("bestbuy.com", "bestbuy.ca"), "harbor freight": ("harborfreight.com",),
    "ace hardware": ("acehardware.com",), "harry ?(?:&|and) ?david": ("harryanddavid.com",), "kohl'?s": ("kohls.com",),
    "macy'?s": ("macys.com",), "aldi": ("aldi.com", "aldi.us", "aldi.co.uk", "aldi.de"), "lidl": ("lidl.com", "lidl.de", "lidl.co.uk"),
    "tesco": ("tesco.com",), "currys(?: pc world)?": ("currys.co.uk",), "carrefour": ("carrefour.com", "carrefour.fr", "carrefour.es"),
    "canadian tire": ("canadiantire.ca", "triangle.com"), "shoppers drug mart": ("shoppersdrugmart.ca", "pcoptimum.ca"),
    "tim hortons": ("timhortons.com", "timhortons.ca"), "starbucks": ("starbucks.com", "starbucks.ca"), "shein": ("shein.com",),
    "jumbo": ("jumbo.com",), "dick'?s sporting goods": ("dickssportinggoods.com", "dcsg.com"), "sephora": ("sephora.com", "sephora.ca", "sephora.fr"),
    "ikea": ("ikea.com",), "marriott": ("marriott.com",), "t-?mobile": ("t-mobile.com",), "verizon": ("verizon.com",),
    "venmo": ("venmo.com",), "cash ?app": ("cash.app", "square.com"), "louis vuitton": ("louisvuitton.com",),
    "ray-?ban": ("ray-ban.com",), "yeti": ("yeti.com",), "aarp": ("aarp.org",),
    "dollar general": ("dollargeneral.com",), "dollar tree": ("dollartree.com",), "kroger": ("kroger.com",), "publix": ("publix.com",), "trader joe'?s": ("traderjoes.com",),
    "whole foods": ("wholefoodsmarket.com", "amazon.com"), "tractor supply": ("tractorsupply.com",), "bass pro(?: shops)?": ("basspro.com",), "cabela'?s": ("cabelas.com",),
    "southwest airlines": ("southwest.com",), "delta air ?lines": ("delta.com",), "chick-?fil-?a": ("chick-fil-a.com",), "omaha steaks": ("omahasteaks.com",),
    "bed bath (?:&|and) beyond": ("bedbathandbeyond.com",), "loblaws?": ("loblaws.ca", "pcoptimum.ca"), "sobeys": ("sobeys.com",), "rite aid": ("riteaid.com",),
    "asda": ("asda.com",), "sainsbury'?s": ("sainsburys.co.uk",), "argos": ("argos.co.uk",), "john lewis": ("johnlewis.com",), "boots": ("boots.com",),
    "marks (?:&|and) spencer": ("marksandspencer.com",), "rewe": ("rewe.de",), "edeka": ("edeka.de",), "kaufland": ("kaufland.de", "kaufland.com"), "mediamarkt": ("mediamarkt.de", "mediamarkt.com", "mediamarkt.es", "mediamarkt.nl"),
    "rossmann": ("rossmann.de",), "decathlon": ("decathlon.com", "decathlon.fr", "decathlon.de", "decathlon.ca"), "leclerc": ("e.leclerc",), "auchan": ("auchan.fr",),
    "mercadona": ("mercadona.es",), "albert heijn": ("ah.nl",), "bol\\.com": ("bol.com",), "dyson": ("dyson.com", "dyson.co.uk", "dyson.ca"), "stanley": ("stanley1913.com",),
    "makita": ("makitatools.com", "makita.ca"), "dewalt": ("dewalt.com",), "milwaukee tools?": ("milwaukeetool.com",), "le creuset": ("lecreuset.com",),
    "at&t": ("att.com", "att-mail.com"), "xfinity": ("xfinity.com", "comcast.net", "comcast.com"), "blue ?cross(?: blue ?shield)?": ("bcbs.com",),
    "state farm": ("statefarm.com",), "united ?healthcare": ("uhc.com",),
}
_SHOP = re.compile(r"(?<![\w-])(?:" + "|".join(f"({name})" for name in _SHOPS) + r")(?![\w-])", re.I)
_GIFT = _any(
    r"\b(?:claim|get|receive|confirm|collect|unlock|open|view|win|won)\b[^.!?]{0,70}\b(?:gifts?|rewards?|prizes?|tool ?set|gift ?cards?|voucher|"
    r"money ?card|basket|mystery box|drill|cooler|surprise)\b",
    r"\b(?:gifts?|rewards?|prizes?|tool ?set|gift ?cards?|money ?card|basket)\b[^.!?]{0,70}\b(?:waiting|awaits?|claim|yours|selected|for you)\b",
    r"\b(?:you (?:have been|are|were|'ve been)|you've been) (?:\w+ )?(?:selected|chosen|handpicked|picked)\b",
    r"\bfree gift\b", r"\b(?:survey|questionnaire)\b[^.!?]{0,90}(?:[$£€] ?\d|\b(?:reward|gift|promo|win)\b)",
    r"\bup to (?:8|9)\d ?%", r"\bsave 9\d ?%", r"\bcaja misteriosa\b|\bcadeau\b|\bwinnen\b|\bgewinn\w*\b")

# Said to you, so a friend who asks about a gift basket from Costco doesn't count.
_YOURS = _any(r"\b(?:claim|confirm|congratulations|selected|chosen|handpicked|survey|awaits?|is waiting|you(?:'ve| have) won|eligible)\b", r"\byour free gift\b")

# --- A stranger's money ----------------------------------------------------

_BIG_SUM = _any(r"(?:[$£€]|\b(?:usd?|eur|gbp|euros?)) ?\$? ?\d{1,3}(?:[,.]\d{3}){1,}", r"\b\d{1,3}(?:[,.]\d{3}){2,}(?:\.\d\d)?\b",
                r"\b\d+(?:\.\d+)? ?(?:m|million|billion|thousand)\b", r"\b(?:large|huge|substantial|total) (?:sum|amount)\b")
_MOVES_MONEY = _any(
    r"\b(?:release|transfer\w*|payment|remittance|disburse\w*)\b[^.!?]{0,60}\b(?:of )?(?:your|the|this|huge|these) (?:\w+ ){0,3}(?:fund|funds|sum|money)\b",
    r"\b(?:approved|release)\b[^.!?]{0,40}\b(?:the )?(?:sum|amount|funds?) of\b", r"\b(?:dormant|unclaimed|abandoned|over-?invoiced) (?:\w+ )?(?:funds?|accounts?|deposits?|sum)\b",
    r"\b(?:inheritance|bequeath\w*|next of kin|beneficiary|restitution|compensation (?:fund|payment)|consignment)\b",
    r"\b(?:move|receive|re-?invest|transfer|invest)\b[^.!?]{0,50}\b(?:asset funds?|(?:his|her|the|this|my) (?:funds?|money|fortune)|into your account)\b",
    r"\byou have (?:just )?received a payment of\b")
_FREE_MONEY = _any(
    _MOVES_MONEY.pattern, r"\b(?:donat\w+|give out|giving)\b[^.!?]{0,90}\b(?:to you|people|fortune|charit\w+)\b",
    # A windfall said to be yours: a prize you never entered, a gift from a rich stranger, money someone left you.
    r"\byou(?:'ve| have)? (?:\w+ ){0,2}(?:been )?(?:awarded|granted|won|selected|chosen|picked|approved)\b[^.!?]{0,80}"
    r"\b(?:donations?|grant|sum|prize|award|cash|payout|beneficiar\w+|lottery|jackpot|winners?|lucky)\b",
    r"\byou have (?:a|an) (?:\w+ ){0,2}(?:donation|grant|inheritance|compensation|payout)\b",
    r"\b(?:donation|grant|compensation|inheritance|payout|prize|winnings|payment)\b[^.!?]{0,60}\b(?:approved|ready|awaiting)\b[^.!?]{0,30}"
    r"\b(?:for (?:you|disbursement|release|payment|transfer|payout)|disbursement|release)\b",
    r"\byour (?:\w+ ){0,2}(?:payout|winnings|prize money|atm card)\b", r"\bin your name\b[^!?]{0,60}\batm card\b",
    r"\bone of the (?:\w+ ){0,2}lucky\b", r"\b(?:lucky|random(?:ly)?(?: selected| chosen)?) (?:\w+ )?(?:winners|ones|individuals|beneficiar\w+|recipients)\b",
    r"\bnamed you (?:as )?(?:his|her|their|the|a) (?:\w+ )?(?:beneficiary|next of kin|heir)\b",
    r"\b(?:like|want|wish) you to (?:inherit|receive|have) (?:it|them|my|the|this)\b",
    r"\b(?:your|the) (?:lost |stolen )?funds?\b[^.!?]{0,40}\b(?:have been |has been |were )?(?:recovered|retrieved)\b")
_WHO_SAYS = _any(
    r"\b(?:i'?m|i am|my name is|this is|from) (?:the )?(?:mr|mrs|ms|miss|dr|barr\w*|engr|sgt|rev|prince|princess|sir)\b",
    r"\bmy name is\b", r"\b(?:central|world|united) bank\b", r"\bunited nations?\b", r"\b(?:imf|ecowas|fbi|interpol|moneygram|western union)\b",
    r"\b(?:regional|bank|branch|audit\w*|finance) (?:managing )?(?:manager|director|head)\b", r"\bhead of (?:finance|audit\w*|operations|foreign)\b", r"\bphilanthropist\b",
    r"\battn ?[:;]", r"\battention ?: ?(?:ceo|director|sir|friend|beneficiary)", r"\b(?:confidential|foreign) client\b", r"\bformer (?:minister|president)\b")
_WRITE_BACK = _any(
    r"\breply\b[^.!?]{0,40}(?:\bto\b|\bfor\b|:|\bif\b|\bback\b|\burgent)", r"\b(?:contact|email|write|get back to) (?:me|us|him|her|the (?:bank|law\w*|lawyer))\b",
    r"\byour (?:full )?names?\b", r"\b(?:for )?(?:more|further) (?:details|information)\b", r"\b(?:are you|if you(?:'re| are)?) interested\b",
    r"\bcontact\b[^.!?]{0,60}@", r"\breply (?:now|immediately|urgently|with)\b", r"\bkindly (?:reply|respond|get back|contact)\b",
    r"\bcontact (?:our|the) (?:\w+ ){0,2}(?:department|office|agent)\b", r"\b(?:provide|confirm|complete|fill (?:in|out)|send)(?: us)?(?: with)? the following\b",
    r"\bwhats ?app\b")
_PLEADING = _any(
    r"\b(?:cancer|widow|orphans?|refugee|late (?:father|husband|client)|diagnosed|god bless|orphanage)\b",
    r"\b(?:dearest|dear (?:friend|beneficiary|beloved|sir|email owner)|my dear|hello (?:my )?(?:dear )?friend|good day|compliments? of the)\b",
    r"\b(?:never met|not met before|surprise|no previous correspondence|honest|trust(?:ed|worthy)?|utmost|urgent response|pleasant greetings|beneficial to both)\b",
    r"\b(?:ivory coast|burkina faso|nigeria|benin|ghana|togo|sierra leone|ouagadougou|abidjan)\b")
_PROPOSAL = _any(
    r"\b(?:noble|business|lucrative|profitable|confidential|mutual|investment|important) (?:/ ?\w+ )?(?:/ ?\w+ )?(?:proposal|proposition|deal|transaction|collaboration)\b", r"\binvestment proposition\b", r"\bcollaboration opportunity\b")
_LOAN = _any(r"\bloans?\b[^.!?]{0,120}\b(?:\d(?:\.\d+)? ?% (?:interest|per annum|rate)|without collateral|no collateral|bad credit|no credit check)\b",
             r"\b(?:interest rate|without collateral|bad credit|no credit check)\b[^.!?]{0,120}\bloans?\b",
             r"\bloans?\b[^.!?]{0,60}\bwithout collateral\b")
_BORROW = _any(r"\bqualify to borrow\b", r"\b(?:pre-?approved|approved) for (?:a |an |your |up to )[^.!?]{0,40}\bloan\b", r"\b(?:lending|loans?|cash) for bad credit\b")

# --- Fake bills ------------------------------------------------------------

_BILL = _any(r"\b(?:receipt|invoice|order|confirmation|acquisition|delivery|renewal|transaction|purchase)\b[^.!?]{0,40}\b(?:no|number|id|date|details|summary|record)\b",
             r"\byour order is confirmed\b", r"\btotal paid\b", r"\bauto(?:matic)?[- ]?(?:debit|renewal)\b")
_STUCK_SUM = re.compile(r"\b(?:usd|cad|gbp|eur|aud)\d", re.I)       # USD449.11
_BILLED_BY = {"paypal": BRANDS["paypal"], "norton": NAME_ONLY["norton"], "mcafee": NAME_ONLY["mcafee"],
              "geek squad": BRANDS["geeksquad"], "coinbase": BRANDS["coinbase"], "binance": BRANDS["binance"]}
# Written as the company. A plumber who takes PayPal only names it.
_BILLER = re.compile(rf"\b({'|'.join(_BILLED_BY)})(?:,? (?:llc|inc)\b| (?:notification|money|your order|website|exchange|360|total protection|"
                     r"confirmation|membership)\b)", re.I)

# --- Tools for scammers, romance, cures ------------------------------------

_CRIME = (_any(r"\bsmtps?\b"), _any(r"\bc-?panels?\b"), _any(r"\brdp(?:'?s)?\b"), _any(r"\bshells?\b"), _any(r"\b(?:php ?)?mailers?\b"),
          _any(r"\bleads?\b"), _any(r"\bweb ?mails?\b"), _any(r"\b(?:office ?365|combo ?lists?|cards|accounts)\b"))
_CRIME_SALE = _any(r"\bspamming\b", r"\b(?:fresh|high) (?:smtp|inbox|leads|databases?)\b", r"\bshells?\b", r"\binbox[- ]ready\b",
                   r"\b(?:leak(?:ed)?|sell|sale) (?:leads?|database|email list)\b")
_DATE = (
    _any(r"\b(?:unmarried|single|lonely|solitary|divorced|sincere) (?:\w+ ){0,3}(?:girl\w*|wom[ae]n|lady|mistress|girlfr?iend)\b", r"\b(?:im|i'm|i am) (?:\w+ )?(?:lonely|single|solitary|unmarried)\b"),
    _any(r"\b(?:looking|searching|waiting|trying to find|find|want)\b[^.!?]{0,40}\b(?:man|male|men|guy|mister|gentleman|buddy|friend|husband|dude)\b", r"\bseeking\b[^.!?]{0,30}\b(?:man|men|guy|dude|gentleman)\b"),
    _any(r"\b(?:send|show|reply)\b[^.!?]{0,20}\b(?:my )?(?:photos?|pictures?|pics?)\b", r"\bmy instagram\b", r"\bi can send (?:you )?my\b"),
    _any(r"\b(?:reply|write|text|message|mail) (?:to )?me\b[^.!?]{0,30}@", r"\bmy (?:e-?mail|telegram|whatsapp)\b"),
    _any(r"\b(?:mister|mr\.?|my sir|my dear)\b[^.!?]{0,40}\b(?:chat|talk|speak|know me|meet)\b", r"\b(?:chat|talk|speak)\b[^.!?]{0,30}\b(?:with me|mister|my)\b", r"\b(?:want|wish) to (?:know|meet) (?:me|you)\b"),
    _any(r"\b(?:get acquainted|relationship|my age|what is your age|where are you from|what state are you from)\b"),
)
_ADULT = _any(r"\b(?:intimate services|adult (?:entertainment|dating)|sex (?:toy|partner|tonight|dating)|beautiful women|discree?te? service|"
              r"dating (?:site|offer)|(?:local|hot|senior) singles|singles near you|russian (?:brides?|beaut\w+))\b")
_BODY = (r"(?:nerve pain|neuropathy|sciatica|back pain|arthritis|tinnitus|ear ?wax|ear ringing|ringing (?:in|ears)|prostate|catheter|bladder|mucus|lungs?|blood (?:sugar|pressure)|"
         r"cholesterol|diabetes|herpes|treat hearing|hearing loss|vision(?: loss)?|glasses|joints?|joint (?:health|pain)|knees?|weight|belly|fat|carbs?|pounds|lbs|metabolism|"
         r"memory loss|dementia|alzheimer'?s|brain fog|vertigo|thyroid|menopause|testosterone|parasites?|constipation|bowels?|eczema|psoriasis|wrinkles|dark spots|varicose veins|"
         r"gums|teeth|insomnia|erections?|erectile|hard-?ons?|stay hard|libido|swollen (?:feet|ankles|legs)|toenails?|fungus|hair (?:loss|growth))")
_CURE = _any(
    rf"\b(?:trick|secrets?|ritual|tonic|hack|loophole|weird|strange|odd|ingredient|discovery|remed(?:y|ies)|this one|before bed|breakthrough|recipe|spoonful|routine|detox|real (?:reason|problem|cause)|stops? working|hiding place|causes this|bizarre|ancient|simple test|common drink|breakfast drink|home remedy|mineral|gelatin|root cause)\b[^!?]{{0,160}}\b{_BODY}\b",
    rf"\b{_BODY}\b[^!?]{{0,160}}\b(?:trick|secrets?|ritual|tonic|hack|weird|strange|odd|ingredient|discovery|remed(?:y|ies)|breakthrough|recipe|spoonful|routine|detox|real (?:reason|problem|cause)|stops? working|hiding place|causes this|bizarre|ancient|simple test|common drink|breakfast drink|home remedy|mineral|gelatin|root cause)\b",
    r"\bdiet (?:product|pills?|gumm\w+)\b", r"\bblood sugar (?:solution|support|trick)\b")
_DOUBTFUL = _any(r"\b(?:shocking|shocked|banned|suppressed|buried?|hiding|censor\w*|big pharma|doctors? (?:hate|won't|don't)|you won't believe|nobody believed|exposed|revealed|"
                 r"leaked|uncovered|instant(?:ly)?|overnight|in (?:just )?\d+ (?:seconds|minutes|days)|melts?|strips?|destroy\w*|revers\w+|no side effects|"
                 r"viral|natural(?:ly)?|exposes|killer|huge discount|amazing sale|nobody|researchers|most people|\w+ologists?|surgeon|harvard|numbness|seniors|secretly|hidden|worse|killing you|scientists|forever|for good|finally)\b", r"\b\d+[- ]second\b")
_PILLS = _any(r"\bv[il1]agra\b[^.!?]{0,20}\bc[il1]a[il1][il1]s\b")
_FAMOUS = _any(r"\b(?:elon(?:'s)?(?: musk)?|elonmusk|musk(?:'s)?|oprah(?:'s|’s)?|mark cuban|bill gates|dr\.? oz|dr\.? phil|joe rogan|warren buffett|mr\.? ?beast|jeff bezos|kevin o'?leary|gordon ramsay|martin lewis)\b")
_FAMOUS_OFFER = _any(r"\b(?:energy|electric\w*|power|savings?|crypto\w*|airdrop|invent\w+|wellness|gumm(?:y|ies)|tokens?|secret|giveaway|invest\w*|trading|platform|keto|cbd|diet)\b")

_UNSUBSCRIBE = _any(r"\bunsubscribe\b", r"\bopt[- ]?out\b", r"\bview (?:this email )?in (?:your )?browser\b", r"\bsubscri\w+\b", r"\bnewsletter\b")

# --- Parcels and passwords ------------------------------------------------

_PARCEL = _any(
    r"\b(?:parcel|package|shipment|delivery)\b[^.!?]{0,60}\b(?:pending|failed|on hold|held|waiting|suspended|undeliver\w+|could(?:n't| not)|unable|attempt\w*|stuck|returned)\b",
    r"\b(?:pending|failed|missed|unable to|attempted|undelivered|unsuccessful)\b[^.!?]{0,40}\b(?:parcel|package|shipment|deliver\w*)\b",
    r"\b(?:paquete|env[ií]o|entrega)\b[^.!?]{0,40}\b(?:pendiente|retenido|fallid[ao]|pendente|perdid[ao])\b", r"\bfalha na entrega\b",
    r"\b(?:encomenda|pacote)\b[^.!?]{0,40}\b(?:pendente|retid[ao]|aguardando)\b",
    r"\bcolis\b[^.!?]{0,40}\b(?:en attente|bloqu\w+|retenu|suspendu)\b", r"\bpakets?\b[^.!?]{0,40}\b(?:wartet|zugestellt werden|angehalten|ausstehend)\b",
    r"\bpakket\b[^.!?]{0,40}\b(?:wacht|niet bezorgd|vastgehouden)\b", r"\bpacco\b[^.!?]{0,40}\b(?:in attesa|in giacenza|bloccato|sospeso)\b")
_PASSWORD_ENDS = _any(
    r"\b(?:e-?mail|mailbox|webmail|office ?365|outlook)\b[^.!?]{0,60}\bpassword\b[^.!?]{0,40}\b(?:expir\w+|run out)\b",
    r"\bpassword (?:for|of|to) [^.!?]{0,80}@[^!?]{0,80}\b(?:expir\w+|run out)\b", r"\b(?:keep|retain) (?:the |my |your )?(?:same|current) password\b")

# --- Account trouble -------------------------------------------------------

_KNOWN = {"paypal": BRANDS["paypal"], "microsoft": BRANDS["microsoft"] + BRANDS["office365"], "outlook": BRANDS["outlook"], "apple": BRANDS["apple"],
          "netflix": BRANDS["netflix"], "amazon": BRANDS["amazon"], "ledger": NAME_ONLY["ledger"], "metamask": BRANDS["metamask"],
          "coinbase": BRANDS["coinbase"], "binance": BRANDS["binance"], "opensea": ("opensea.io",), "trezor": BRANDS["trezor"]}
_KNOWN_ACCOUNT = re.compile(rf"\b(?:your |the )?({'|'.join(_KNOWN)})\b(?: user| service| wallet| device| \w+)? (?:accounts?|agreement|consent|id|devices?|wallet)\b", re.I)
_ACCOUNT_TROUBLE = _any(
    r"\b(?:limited|suspended|locked|restricted|on hold|deactivated|unauthori[sz]ed activity|loss of access|requires? (?:immediate )?attention|(?:will|may) be (?:closed|lost|disabled))\b",
    r"\b(?:verify|confirm|accept|update|complete)\b[^.!?]{0,50}\b(?:account|agreement|identity|terms|information|verification|policy|device)\b")
_YOUR_SERVICE = _any(
    r"\b(?:your (?:security|device protection)|antivirus|cloud(?: storage)?)\b[^.!?]{0,40}\b(?:subscription|storage|license|plan|service|limit|coverage)?\b[^.!?]{0,40}"
    r"\b(?:expired|exceeded|inactive|suspended|terminat\w+|removed|failed|full)\b")
_SERVICE_PAY = _any(r"\b(?:renew|update|upgrade)\b[^.!?]{0,60}\b(?:licen[cs]e|payment|plan|storage|subscription|today|now)\b")


_RANDOM = re.compile(r"[bcdfghjklmnpqrstvwxz]{5}|(?:[a-z]+\d+){2}|^[a-z]{2,}\d*[bcdfghjklmnpqrstvwxz]{4}|^[a-z]*[bcdfghjklmnpqrstvwxz]{4}[a-z]?$|q[^u\W\d_]")
_IP_IN_NAME = re.compile(r"(?:^|[.-])(\d{1,3})[.-](\d{1,3})[.-](\d{1,3})[.-](\d{1,3})(?=$|\.)")


def _made_up(email: ParsedEmail) -> bool:
    """The part before the @ is letters nobody chose: "xkqvbt". Mailing systems also use codes, but
    theirs have marks in them (bounce-123-x), and a person's own name or initials are not random."""
    local = email.from_addr.lower().split("@")[0]
    if not re.fullmatch(r"[a-z0-9]{5,40}", local) or not _RANDOM.search(local):
        return False
    return not any(word in local for word in re.findall(r"[a-z]{3,}", email.from_display.lower()))


def _bare_number(hosts: list[str]) -> str:
    """A link to a machine by its number, or to a name that only spells the number out.
    Numbers at home or in an office (192.168.1.1) don't count."""
    for host in hosts:
        found = _IP_IN_NAME.search(host)
        try:
            if found and ipaddress.ip_address(".".join(found.groups())).is_global:
                return host
        except ValueError:
            continue
    return ""


def _warn(title: str, detail: str, weight: int) -> Finding:
    return Finding(WARN, title, detail, weight=weight, category="content")


def _money_letter(text: str, replies_elsewhere: bool, unknown: bool) -> Finding | None:
    """The letter from a banker, a widow or an official with money to move."""
    start = text[:6000]
    if unknown and _LOAN.search(start) and _WRITE_BACK.search(start):
        return _warn("Loan offer from a stranger",
                     "It offers a loan you didn't ask for, on terms no real lender gives. The next step is a fee or your bank details. "
                     "Look up a lender yourself and check that it is licensed.", 20)
    count = _signs((_BIG_SUM, _FREE_MONEY, _WHO_SAYS, _WRITE_BACK, _PLEADING), start)
    if _FREE_MONEY.search(start) and _WRITE_BACK.search(start) and count + replies_elsewhere >= 4:
        return _warn("A stranger offering a fortune",
                     "Somebody you don't know says there is a large sum for you to receive, share or look after. It is one of the "
                     "oldest scams: next come fees to pay, and the money never arrives.", 30)
    if _PROPOSAL.search(start) and _WRITE_BACK.search(start) and (replies_elsewhere or count >= 3):
        return _warn("Business proposal from a stranger",
                     "Somebody you don't know has a proposal and wants you to write back for the details. It usually ends in fees to pay. "
                     "Don't reply.", 20)
    return None


def _only_goes_to(hosts: list[str], owners: tuple[str, ...]) -> bool:
    return bool(hosts) and all(any(h == d or h.endswith("." + d) for d in owners) for h in hosts)


def _shop_gift(email: ParsedEmail, text: str, sender: str, unknown: bool, hosts: list[str]) -> Finding | None:
    named = _SHOP.search(email.from_display) or unknown and hosts and _YOURS.search(text[:4000]) and _SHOP.search(text[:1500])
    if not named or not _GIFT.search(f"{email.from_display} {text[:4000]}"):
        return None
    owners = next(o for o, hit in zip(_SHOPS.values(), named.groups()) if hit)
    if from_brand(email, owners) or _only_goes_to(hosts, owners):
        return None
    # "Deals at Costco" from a coupon site is that site's own newsletter.
    if not unknown and _registered_domain(sender).split(".")[0] in _squeezed(email.from_display) and \
            _squeezed(named.group()) not in _registered_domain(sender):
        return None
    return _warn("Gift in a shop's name, but the shop didn't send it",
                 f"It offers a gift, prize or giant discount in the name of {named.group()}, but it came from {sender}, not {owners[0]}. "
                 "Offers like this usually end at a form for your card details. Check the shop's own app or site.", 25)


def offer_findings(email: ParsedEmail, text: str, hosts: list[str], fake_reply: bool = False,
                   group: bool = False) -> Finding | None:
    """At most one warning. `text` is the subject and body in plain letters, `hosts` the
    sites the email sends you to."""
    sender = site_of(email)
    replies_to = email.reply_to.rsplit("@", 1)[-1].lower() if "@" in email.reply_to else ""
    replies_elsewhere = _replies_elsewhere(email)
    unknown = stranger(email, text)
    # For stories a real company signs with its name, an address in the small print is no signature.
    unsigned = unknown or stranger(email, _ADDRESSES.sub(" ", text[:20_000]))
    if not talks_about_large_sums(email, text) and (letter := _money_letter(text, replies_elsewhere, unknown)):
        return letter
    if _signs(_CRIME, text[:4000]) >= 4 and _CRIME_SALE.search(text[:4000]):
        return _warn("Sells tools for scammers",
                     "It advertises hacked websites, stolen logins or tools for sending spam. Buying them is a crime, and these shops "
                     "also cheat their buyers. Don't open the link.", 25)
    # A passed-on email may not show the address it came from. Then there is nothing to compare.
    if not sender or _REPLY.match(email.subject) and not fake_reply:
        return None
    if gift := _shop_gift(email, text, sender, unknown, hosts):
        return gift
    shown = f"{email.from_display}\n{text}"
    if hosts and not is_legit_brand_domain(sender) and _QUICK_PAGE.search(f"{text[:3000]} {' '.join(hosts)}") and (
            _MONEY_SLIPPED_IN.search(text[:3000]) or _EASY_MONEY.search(text[:3000]) or _COINS_WAITING.search(text[:3000])):
        return _warn("Money message slipped into an email",
                     "It says money is waiting for you or easy to earn, and leads to a page anyone can put up for free. Scammers type "
                     "messages like this into other companies' forms, so a real sender proves nothing. Don't open the link.", 25)
    where = f"a free {sender} address" if sender in FREEMAIL else f"{sender}, a name it never explains" if sender else "an address it doesn't show"
    if _WALLET_TROUBLE.search(text[:5000]) and not from_brand(email, _WALLETS):
        threat = _WALLET_THREAT.search(text[:5000])
        if unknown:
            asks = "It says your wallet has to be verified or it will be closed" if threat else "It asks you to verify or unlock your wallet"
            return _warn("Crypto wallet message from an unknown sender",
                         f"{asks}, but it came from {where}. Nobody can close a wallet you hold yourself. Links like this empty it. Use only the app "
                         "you already have.", 25)
        # An exchange may have to check who owns a wallet, and may use another company for it. It doesn't threaten the wallet.
        home = _registered_domain(sender)
        if threat and _WALLET_CHECK.search(text[:5000]) and any(
                is_shared_site(h) or _registered_domain(h) != home for h in hosts):
            return _warn("Threat to close a crypto wallet",
                         f"It wants a wallet checked and says wallets will be closed or blocked, and its link goes to another site than {sender}. Links "
                         "like this can empty a wallet. Use only the app you already have.", 25)
    if not unsigned:
        return None
    link = _elsewhere(hosts, sender, text)
    if _signs(_DATE, text[:4000]) >= 3 or hosts and _ADULT.search(shown[:1500]):
        return _warn("Dating message from a stranger",
                     f"Someone you don't know wants to chat, meet or send photos, and it came from {where}. Behind these is usually a "
                     "scammer who asks for money later, or a paid site.", 20)
    for m in islice(_BILLER.finditer(text), 20):
        if _BILL.search(text) and (_MONEY.search(text) or _STUCK_SUM.search(text)) and _EMAIL_PHONE.search(text) and not from_brand(email, _BILLED_BY[m.group(1).lower()]):
            return _warn("Bill in a company's name from an unknown sender",
                         f"It looks like a bill or receipt from {m.group(1)} and gives a phone number, but it came from {where}. The number "
                         "on a fake bill reaches the scammer. Check in the account you really have.", 30)
    if _YOUR_SERVICE.search(text[:4000]) and _SERVICE_PAY.search(text[:4000]):
        return _warn("Service warning from an unknown sender",
                     f"It says a security or storage plan of yours has run out, but it came from {where}. Check in the app you really "
                     "use, not with this link.", 25)
    if not hosts:
        return None
    if _SPINS_FOR_YOU.search(shown[:4000]) or _signs(_CASINO, shown[:4000]) >= 2 and (
            _CASINO[0].search(shown[:4000]) or _signs(_CASINO, shown[:4000]) == 3):
        return _warn("Casino offer from an unrelated address",
                     f"It promises casino money or free spins, but it came from {where}. Licensed casinos write from their own address. "
                     "Sites behind mail like this keep deposits.", 20)
    if _BORROW.search(shown[:3000]):
        return _warn("Loan offer from a stranger",
                     f"It says you can borrow money, but it came from {where}. Look up a lender yourself and check that it is licensed.", 20)
    if m := _KNOWN_ACCOUNT.search(text[:5000]):
        brand = m.group(1).lower()
        if _ACCOUNT_TROUBLE.search(text[:5000]) and not from_brand(email, _KNOWN[brand]) and not _only_goes_to(hosts, _KNOWN[brand]):
            return _warn("Account notice from the wrong sender",
                         f"It is about your {display_name(brand).title() if brand not in BRANDS else display_name(brand)} account, but it came from {where}. "
                         "Open the company's own app or site to check, not this email.", 25)
    if _IS_CRYPTO.search(shown[:6000]) and (_COINS_WAITING.search(text[:4000]) or _CRYPTO_ASKS.search(text[:6000])):
        return _warn("Crypto offer from an unrelated address",
                     f"It is about crypto to claim, invest or withdraw, or a wallet to update, but it came from {where}. Links like this "
                     "empty real wallets. Use only the app or site you already have.", 25)
    if hosts and _PASSWORD_ENDS.search(text[:3000]) and (is_shared_site(link) or _registered_domain(link) != _registered_domain(sender)) and link \
            and not from_brand(email, BRANDS["microsoft"] + BRANDS["google"]):
        return _warn("Password warning from an unknown sender",
                     f"It says the password of your email runs out soon, but it came from {where} and leads to {link}. The page behind it "
                     "takes your password. Change it in your mail settings instead.", 25)
    if not unknown:
        return None
    if _PARCEL.search(f"{email.from_display} {email.subject}") and link:
        return _warn("Parcel message from an unknown sender",
                     f"It says a parcel is waiting or could not be delivered, but it came from {where}. Use the tracking number in the "
                     "shop's or courier's own app, not this link.", 20)
    if (_FAMOUS.search(email.from_display) or _FAMOUS.search(email.subject) and _UNSUBSCRIBE.search(text)) and _FAMOUS_OFFER.search(f"{email.from_display} {email.subject}"):
        return _warn("Uses a famous person's name",
                     f"It uses a famous person's name to sell something, but it came from {where}. They almost never have anything to do with it.", 20)
    if _PILLS.search(shown[:2000]) or _CURE.search(top := f"{email.from_display} {email.subject}") and _DOUBTFUL.search(top) or _CURE.search(text[:3000]) and \
            len({m.group().lower() for m in islice(_DOUBTFUL.finditer(text[:3000]), 40)}) >= 2:
        return _warn("Miracle cure from an unknown sender",
                     f"It promises a secret cure or trick for a health problem, but it came from {where}. Ask a doctor or pharmacist "
                     "before you buy anything like this.", 20)
    if sender not in FREEMAIL and _made_up(email) and _UNSUBSCRIBE.search(text):
        return _warn("Advert from a made-up address",
                     f"It is an advert, but the address it came from is random letters at {where}. The company it talks about probably didn't "
                     "send it. Go to that company's own website instead of using the link.", 20)
    # A person who writes from work, or wants the answer at home, is not an advert.
    own_name = {w for w in re.findall(r"[a-z]{3,}", email.from_display.lower()) if w not in _NOT_A_NAME}
    a_person = any(w in address.lower().split("@")[0] for w in own_name for address in (email.from_addr, email.reply_to))
    nobody = 0
    # A club that uses a mailing service links to that service's tracker, and few clubs have a DMARC record.
    if sender and sender not in FREEMAIL and not group and not a_person and email.dmarc != "pass" and not through_mailing_service(email):
        sites = {_registered_domain(h) for h in hosts}
        away = replies_elsewhere and bool(link) and _registered_domain(replies_to) not in sites
        unnamed = _never_named(hosts, shown)
        advert = unnamed and _registered_domain(sender) not in sites and bool(_UNSUBSCRIBE.search(text))
        nobody = 20 if advert or away and unnamed else 10 if away or unnamed else 0
    if number := _bare_number(hosts):
        return _warn("Advert with a link to a bare number",
                     f"It came from {where} and its link goes to {number}, a machine without a name of its own. Real companies link to "
                     "their own website.", max(15, nobody))
    if nobody:
        return _warn("Nobody stands behind this email",
                     f"It came from {sender}" + (f", replies go to {replies_to}" if away else "") + f" and its link goes to {link or hosts[0]}, "
                     "and the email doesn't mention any of them. A real company uses its own name in at least one.", nobody)
    return None

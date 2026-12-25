"""A text in a company's name that gives you a number which isn't the company's.

"RBC Fraud Dept: your card was used in Calgary. Not you? Phone us at ...": every bank sends such
texts, and so do scammers. What tells them apart is the number. known_numbers.py knows the ones
that these companies print on their own sites, so a strange one beside a story about your
account, your money or your parcel is a reason to be careful, whatever words tell it. Read
after the checks that know a story by its words."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from itertools import islice

from .known_numbers import numbers_known, site_of
from .stories import _ANY_NAME, _FROM, _MONEY_SUM, _WORD, _any, vouched_for
from .urlscan import _registered_domain

# The names scam texts borrow, by the site whose numbers we know. A test checks that we do.
NAMES = {
    # Banks and cards
    "rbcroyalbank.com": r"rbc|royal bank(?: of canada)?|banque royale(?: du canada)?", "td.com": r"td", "bmo.com": r"bmo|bank of montreal|banque de montr[e\u00e9]al", "cibc.com": r"cibc",
    "scotiabank.com": r"scotia ?bank|banque scotia", "nbc.ca": r"national bank(?: of canada)?|banque nationale(?: du canada)?|bnc", "desjardins.com": r"desjardins", "tangerine.ca": r"tangerine",
    "simplii.com": r"simplii", "eqbank.ca": r"eq bank|banque eq", "pcfinancial.ca": r"pc (?:financial|mastercard|bank)", "capitalone.ca": r"capital ?one",
    "americanexpress.com": r"american express|amex", "mbna.ca": r"mbna", "visa.ca": r"visa", "mastercard.ca": r"master ?card",
    "chase.com": r"chase", "bankofamerica.com": r"bank ?of ?america|bofa", "wellsfargo.com": r"wells ?fargo", "citi.com": r"citi(?: ?bank)?", "usbank.com": r"u\.?s\.? ?bank",
    "pnc.com": r"pnc", "truist.com": r"truist", "discover.com": r"discover", "navyfederal.org": r"navy ?federal", "usaa.com": r"usaa", "hsbc.co.uk": r"hsbc",
    "lloydsbank.com": r"lloyds", "natwest.com": r"nat ?west", "santander.co.uk": r"santander", "monzo.com": r"monzo", "tsb.co.uk": r"tsb",
    "commbank.com.au": r"comm ?bank|commonwealth bank", "westpac.com.au": r"westpac", "anz.com.au": r"anz", "nab.com.au": r"nab",
    "vancity.com": r"vancity", "atb.com": r"atb", "koho.ca": r"koho", "laurentianbank.ca": r"laurentian bank|banque laurentienne", "citizensbank.com": r"citizens bank",
    "key.com": r"key ?bank", "ally.com": r"ally bank", "huntington.com": r"huntington bank", "rbs.co.uk": r"rbs", "equifax.ca": r"equifax", "transunion.ca": r"trans ?union",
    # Phone and power
    "rogers.com": r"rogers", "bell.ca": r"(?<!taco )(?<!liberty )bell", "telus.com": r"telus", "fido.ca": r"fido", "virginplus.ca": r"virgin plus", "freedommobile.ca": r"freedom mobile",
    "videotron.com": r"vid[e\u00e9]otron", "verizon.com": r"verizon", "att.com": r"at&t", "t-mobile.com": r"t-?mobile", "spectrum.com": r"spectrum",
    "hydroone.com": r"hydro one", "hydroquebec.com": r"hydro[- ]?qu[e\u00e9]bec", "enbridgegas.com": r"enbridge", "torontohydro.com": r"toronto hydro", "hydroottawa.com": r"hydro ottawa",
    "bchydro.com": r"bc hydro", "olg.ca": r"olg|lotto max", "lotoquebec.com": r"loto[- ]?qu[e\u00e9]bec", "fortisbc.com": r"fortis ?bc", "epcor.com": r"epcor", "enmax.com": r"enmax", "alectrautilities.com": r"alectra", "optus.com.au": r"optus",
    # Offices and parcels
    "canada.ca": r"government of canada|gouvernement du canada|cra|canada revenue(?: agency)?|arc|agence du revenu(?: du canada)?|service canada|cbsa|canada border services(?: agency)?|ircc|immigration canada",
    "revenuquebec.ca": r"revenu qu[e\u00e9]bec", "irs.gov": r"irs", "ssa.gov": r"ssa|social security(?: administration)?", "medicare.gov": r"medicare",
    "canadapost-postescanada.ca": r"canada post|postes canada", "ups.com": r"ups(?! stores?\b)", "fedex.com": r"fedex", "dhl.com": r"dhl", "purolator.com": r"purolator", "usps.com": r"usps",
    "ontario.ca": r"service ?ontario|government of ontario|gouvernement de l'ontario", "ato.gov.au": r"ato|australian tax(?:ation)? office", "my.gov.au": r"my ?gov", "auspost.com.au": r"aus ?post|australia post",
    # Shops, screens and computers
    "apple.com": r"apple|i ?cloud|[il1]os(?= (?:support|security|billing|alert)\b)", "microsoft.com": r"microsoft|windows", "paypal.com": r"paypal", "netflix.com": r"netflix", "mcafee.com": r"mc ?afee",
    "nortonlifelock.com": r"norton|lifelock", "geeksquad.com": r"geek squad", "bestbuy.com": r"best ?buy", "walmart.ca": r"walmart", "amazon.com": r"amazon|amz",
    "siriusxm.com": r"sirius ?xm", "geico.com": r"geico", "aircanada.com": r"air canada", "westjet.com": r"west ?jet", "airtransat.com": r"air transat",
    # More from Canada
    "407etr.com": r"407\W{0,2}etr", "prestocard.ca": r"presto", "saaq.gouv.qc.ca": r"saaq(?:clic)?", "ramq.gouv.qc.ca": r"ramq|(?:r[e\u00e9]gie de l')?assurance[- ]maladie", "icbc.com": r"icbc", "quebec.ca": r"services? qu[e\u00e9]bec|gouvernement du qu[e\u00e9]bec",
    "stm.info": r"stm|carte opus", "ctfs.com": r"canadian tire bank|triangle (?:rewards|mastercard)", "meridiancu.ca": r"meridian(?: credit union)?", "neofinancial.com": r"neo financial",
    "wealthsimple.com": r"wealth ?simple", "questrade.com": r"questrade", "sunlife.ca": r"sun ?life", "manulife.ca": r"manu(?:life|vie)", "canadalife.com": r"canada life", "viarail.ca": r"via rail",
    "canadiantire.ca": r"canadian tire", "homedepot.ca": r"home depot", "shoppersdrugmart.ca": r"shoppers(?: drug mart)?|pharmaprix|pc optimum", "cogeco.ca": r"cogeco", "chatrwireless.com": r"chatr",
    "costco.ca": r"costco", "shaw.ca": r"shaw", "koodomobile.com": r"koodo", "bankofcanada.ca": r"bank of canada|banque du canada", "coastcapitalsavings.com": r"coast capital",
    "antifraudcentre-centreantifraude.ca": r"anti-?fraud cent(?:re|er)|centre antifraude", "caaquebec.com": r"caa[- ]qu[e\u00e9]bec", "caa.ca": r"caa", "bcaa.com": r"bcaa",
    # More from abroad
    "gov.uk": r"hmrc|hm revenue(?: (?:and|&) customs)?|dvla|dwp|gov\.uk", "tvlicensing.co.uk": r"tv licen[cs]ing", "royalmail.com": r"royal mail", "parcelforce.com": r"parcelforce", "evri.com": r"evri", "dpd.co.uk": r"dpd",
    "yodel.co.uk": r"yodel", "barclays.co.uk": r"barclays|barclaycard", "nationwide.co.uk": r"nationwide", "revolut.com": r"revolut", "starlingbank.com": r"starling(?: bank)?",
    "virginmoney.com": r"virgin money", "firstdirect.com": r"first direct", "o2.co.uk": r"o2", "vodafone.co.uk": r"vodafone", "virginmedia.com": r"virgin media",
    "britishgas.co.uk": r"british gas", "edfenergy.com": r"edf(?: energy)?", "eonnext.com": r"e\.on(?: next)?", "octopus.energy": r"octopus energy", "scottishpower.co.uk": r"scottish ?power",
    "ovoenergy.com": r"ovo(?: energy)?", "thameswater.co.uk": r"thames water", "tesco.com": r"tesco(?! bank)", "tescobank.com": r"tesco bank", "sainsburysbank.co.uk": r"sainsbury'?s bank", "argos.co.uk": r"argos",
    "britishairways.com": r"british airways", "thetrainline.com": r"trainline", "aviva.co.uk": r"aviva", "directline.com": r"direct line", "easyjet.com": r"easy ?jet",
    "telstra.com.au": r"telstra", "servicesaustralia.gov.au": r"services australia|centrelink", "bendigobank.com.au": r"bendigo bank", "qantas.com": r"qantas",
    "kiwibank.co.nz": r"kiwi ?bank", "linkt.com.au": r"linkt",
    "nbpower.com": r"nb power|[e\u00e9]nergie nb", "saskpower.com": r"sask ?power", "hydro.mb.ca": r"manitoba hydro", "energir.com": r"[e\u00e9]nergir", "luckymobile.ca": r"lucky mobile", "canpar.com": r"canpar",
    "dragonflyshipping.ca": r"intelcom|dragonfly", "sunpass.com": r"sunpass", "txtag.org": r"txtag", "illinoistollway.com": r"i-pass", "bayareafastrak.org": r"fastrak",
    "e-zpassny.com": r"e-?z ?pass", "ezdrivema.com": r"ez ?drive ?ma", "nspower.ca": r"nova scotia power|ns power", "cvs.com": r"cvs(?: pharmacy)?", "walgreens.com": r"walgreens",
    "xfinity.com": r"xfinity|comcast", "schwab.com": r"(?:charles )?schwab", "fidelity.com": r"fidelity(?: investments)?", "vanguard.com": r"vanguard", "53.com": r"fifth third(?: bank)?", "mtb.com": r"m&t bank",
    "synchrony.com": r"synchrony(?: bank)?", "aa.com": r"american airlines", "jetblue.com": r"jet ?blue", "statefarm.com": r"state farm", "allstate.com": r"allstate", "pge.com": r"pg&e",
    "coned.com": r"con ?ed(?:ison)?", "duke-energy.com": r"duke energy", "experian.com": r"experian", "directv.com": r"direct(?: ?tv|v)", "dish.com": r"dish network", "uscis.gov": r"uscis", "mohela.com": r"mohela",
    "stgeorge.com.au": r"st\.? george bank", "bankwest.com.au": r"bank ?west", "suncorp.com.au": r"suncorp", "macquarie.com.au": r"macquarie bank", "medibank.com.au": r"medibank",
    # Everywhere
    "airbnb.com": r"air ?bnb", "ticketmaster.com": r"ticketmaster", "disneyplus.com": r"disney ?(?:\+|plus)", "klarna.com": r"klarna",
    "afterpay.com": r"after ?pay", "westernunion.com": r"western union", "moneygram.com": r"money ?gram", "quickbooks.intuit.com": r"intuit|quick ?books", "samsung.com": r"samsung",
}
# Words and first names too, so these only count in front of a colon.
SHORT_NAMES = {
    "wise.com": r"wise", "sky.com": r"sky", "three.co.uk": r"three", "delta.com": r"delta", "bt.com": r"bt", "boots.com": r"boots", "halifax.co.uk": r"halifax",
    "southwest.com": r"southwest", "chime.com": r"chime", "sofi.com": r"sofi", "zoom.com": r"zoom", "uber.com": r"uber", "progressive.com": r"progressive", "regions.com": r"regions", "asb.co.nz": r"asb",
    "united.com": r"united", "target.com": r"target", "cox.com": r"cox", "ing.com.au": r"ing", "agl.com.au": r"agl", "scotiabank.com": r"scotia", "ontario.ca": r"ontario",
}
# These answer in their app and have no number for you at all.
_NO_PHONE = r"coinbase|binance|kraken|crypto\.com|google|gmail|facebook|instagram|meta|whats ?app|ebay|cash ?app|venmo|zelle|spotify|tik ?tok|outlook|robinhood|metamask|ledger|trezor|docu ?sign|linked ?in|dropbox|any ?desk|shopify|roblox|interac|ryan ?air"
# A doctor's office, a hotel or a seller has a number of its own under these names.
_WITH_OTHERS = r"nhs|booking\.com|expedia|etsy|vrbo|kijiji|poshmark|door ?dash|uber ?eats|skip ?the ?dishes|instacart"
_NAME = rf"(?:(?:{'|'.join(NAMES.values())}|{_NO_PHONE}|{_WITH_OTHERS})(?:'?s)?(?![\w'\u2019-]))"
# No branch, shop or depot of theirs has a number of its own.
NO_BRANCHES = ("americanexpress.com", "mbna.ca", "visa.ca", "mastercard.ca", "simplii.com", "tangerine.ca", "eqbank.ca", "pcfinancial.ca", "discover.com", "monzo.com", "koho.ca", "ally.com", "equifax.ca",
               "transunion.ca", "revenuquebec.ca", "irs.gov", "medicare.gov", "microsoft.com", "paypal.com", "netflix.com", "mcafee.com", "nortonlifelock.com", "siriusxm.com", "amazon.com", "my.gov.au", "ato.gov.au",
               "gov.uk", "tvlicensing.co.uk", "407etr.com", "prestocard.ca", "wealthsimple.com", "questrade.com", "neofinancial.com", "revolut.com", "starlingbank.com", "firstdirect.com", "evri.com", "ramq.gouv.qc.ca",
               "disneyplus.com", "klarna.com", "afterpay.com", "olg.ca", "lotoquebec.com", "bankofcanada.ca", "antifraudcentre-centreantifraude.ca", "uscis.gov", "mohela.com")
_SELLERS = re.compile(rf"(?<!\w)(?:air ?bnb|ticketmaster|ebay|uber|{_WITH_OTHERS})(?!\w)", re.I)
_ONE_DESK = re.compile(rf"(?<!\w)(?:{'|'.join(NAMES[site] for site in NO_BRANCHES)}|{_NO_PHONE}|{'|'.join(SHORT_NAMES[site] for site in ("wise.com", "chime.com", "sofi.com"))}|stripe|cra|canada revenue(?: agency)?|arc|agence du revenu(?: du canada)?|ircc|immigration canada|government of (?:canada|ontario)|gouvernement (?:du canada|du qu[e\u00e9]bec|de l'ontario))(?!\w)", re.I)
# What stands beside the name: "RBC Fraud Dept", "Visa services". Not "Apple Tree Daycare".
_DESK = (r"(?:fraud\w*|security|alerts?|notices?|support|help|customer|care|services?|team|dept|department|desk|bank|banking|online|mobile|mobility|wireless|internet|tv|billing|payments?|"
         r"loyalty|retention|rewards?|protection|prevention|verification|canada|trust|usa|us|uk|gas|energy|credit|debit|cards?|visa|mastercard|financial|group|inc|ltd|id|pay|accounts?|info\w*|"
         r"updates?|messages?|msg|unit|office|express|store|s[e\u00e9]curit[e\u00e9]|fraudes?|avis|alertes?|soutien|clients?|client[e\u00e8]le|royal|nationale?|canada trust|aux|\u00e0|la|the|and|&|"
         r"annual|yearly|monthly|customs|warehouse|notes?|promo\w*|offers?|offres?|fibe|aeroplan|a[e\u00e9]roplan|qu[e\u00e9]bec|ontario|montr[e\u00e9]al|toronto|risk|trade|trading|host|rebates?|refunds?|remboursements?|hold|returns?|"
         r"hub|dispatch|courier|parcels?|colis|tax|vehicle|delivery|livraison|shipping|shipment|tracking|claims?|collections?|recovery|recouvrement|legal|compliance|crypto|wallet|exchange|prime|"
         r"plus|premium|subscriptions?|renewals?|membership|receipt|statement|confirmation|notifications?|connect|system|automated|reminder|warning|urgent|final|important|review|technical|tech|personal|business|priority|dispute|agent|centre d'appels?)")
_LABEL = rf"{_NAME}(?: {_DESK}){{0,4}}"
_SHORT_LABEL = rf"(?:{'|'.join(SHORT_NAMES.values())}|stripe|ee)(?: {_DESK}){{0,4}}(?=\W{{0,3}}[:>\]])"
_WHOSE = re.compile(rf"(?<![\w'\u2019-]){_LABEL}", re.I)
_YOURS = (r"(?:id|account|acct|card|profile|app|services?|line|bill|plan|subscription|order|parcel|package|shipment|delivery|payment|pass ?word|log-?in|wallet|funds|membership|"
          r"(?:phone |mobile )?number|online banking|rewards?|points|refund|benefits?|protection|storage|backup|photos|e-?mail|mailbox|inbox|(?:e-?)?transfer|deposit|payout|withdrawal|invoice|receipt|renewal)")
# What a phone writes above the text: "9:41 < Messages. +1 604 555 0100. Today 3:19 PM".
_ABOVE = re.compile(r"\W{0,6}(?:(?:\d{1,2}[:.h]\d\d|[ap]\.?m|\+?\(?\d[\d ()-]{6,16}\d|i?messages?|text message|texting with|(?:rcs )?chat with|sms|rcs|mms|lte|[45]g\w{0,3}|wi-?fi|today|yesterday|just now|"
                    r"(?:mon|tues|wednes|thurs|fri|satur|sun)day|(?:lun|mar|mercre|jeu|vendre|same)di|dimanche|aujourd'hui|hier|texto|edit|back|\d{1,3}%?(?!\W{0,2}etr\b))(?!\w)\W{0,6}){0,16}", re.I)
# "The fraud department of RBC", "service des fraudes de la Banque Nationale".
_THEIR_TEAM = (r"(?:(?:fraud|security|customer|support|billing|service|d[e\u00e9]partement|[e\u00e9]quipe|centre|bureau|soutien)(?: (?:fraud|security|service|support|care|team|dept|department|desk|des|de|la|du|"
               r"fraudes?|s[e\u00e9]curit[e\u00e9]|client[e\u00e8]le|clients?|\u00e0)){0,5} (?:of |at |from |de |du |de la |des |chez )?(?:the |la )?)")
# It speaks in the company's name: from the first word on, with a colon behind the name, or by saying so.
_STARTS_AS = re.compile(rf"\W{{0,6}}(?:(?:(?:dear|hello|hi) (?:valued )?(?:sir|madam|ma'am|customer|client|user|member|cardholder)|hi|hello|hey|bonjour|all[o\u00f4]|dear|ch[e\u00e8]re?)\W{{1,3}})?(?:(?:from|alert|urgent|notice|final notice|important|reminder|msg|avis|alerte|de)\W{{1,3}})?(?:the |la |les |le )?(?:{_THEIR_TEAM})?(?:{_SHORT_LABEL}|{_LABEL})(?:\W{{0,3}}(?:[:;)\]>|]| [-\u2013\u2014] |[.!,] )|"
                        r" (?=(?:has|have|is|was|will|here|detected|noticed|found|blocked|stopped|flagged|received|needs?|cannot|couldn't|could not|payment|order|invoice|receipt|parcel|"
                        r"package|delivery|you|owes|vous|doit|offre|a (?:d[e\u00e9]tect\w+|bloqu\w+|re[c\u00e7]u|suspendu))\b))", re.I)
_LABELLED = _any(rf"(?<![\w'\u2019-]){_LABEL}\W{{0,3}}[:\]>]")
# "It's Dave from Bell Heating", "Ana from the Rogers Centre": a firm or a place with a name like theirs.
_ANOTHER_FIRM = (r"(?: (?:and|&|home|family))? (?:heating|cooling|plumbing|hvac|electric(?:al)?|roofing|landscaping|excavating|carpentry|construction|contracting|masonry|paving|painting|flooring|fencing|drywall|welding|"
                 r"towing|cleaning|moving|movers|motors|auto|realty|dental|dentistry|orthodontics|veterinary|chiropractic|physio\w*|daycare|preschool|school|church|barbers?|barbershop|salon|spa|bakery|cafe|catering|"
                 r"restaurant|pizza|grill|brewery|winery|vineyards?|florist|nursery|kennels?|lodge|campground|hockey|soccer|yoga|farms?|orchards?|trees?|centre|center|arena|place|stadium|theatre|theater|photography|law|"
                 r"family)\b(?!\W{0,2}(?:d'appels?|support|security|fraud))")
_SAYS_IT_IS = _any(
    rf"\b(?:this is|it'?s|i'?m|i am|my name is|here is|ici|c'est|je suis|je m'appelle)(?: (?!at\b|for\b)[\w'\u2019.-]{{1,15}},?){{0,4}} (?:(?:with|from|at|of|via|de|chez|du|from the|with the|\u00e0) )?{_LABEL}(?=\W|$)(?!{_ANOTHER_FIRM})", rf"^\W{{0,4}}(?:hi|hello|bonjour)[^.!?]{{0,40}} via {_LABEL}(?=\W|$)",
    rf"\b(?:calling|writing|reaching out|texting|appelle|[e\u00e9]cris)(?: you| to you| vous)? (?:from|on behalf of|for|de|au nom de) (?:the )?{_LABEL}\b(?!{_ANOTHER_FIRM})")
_ABOUT_YOURS = _any(rf"\b(?:your|ur) (?:recent |last |latest |new |current )?(?!visa\b|master ?card\b|amex\b){_LABEL} {_YOURS}\b",
                    rf"\bvotre (?:compte|carte|identifiant|colis|forfait|facture|service|livraison|abonnement|mot de passe|acc[e\u00e8]s|paiement) (?:(?!de |d'|chez )[\w'-]{{2,12}}\W{{1,3}})?(?:de |d'|chez |aupr[e\u00e8]s de )?{_LABEL}\b",
                    # "$76 Rogers refund waiting."
                    rf"(?<![\w'\u2019-]){_NAME} (?:refund|rebate|credit|rewards?|cash ?back|gift cards?|compensation|account|bill|remboursement|cr[e\u00e9]dit)\b[^.!?]{{0,30}}\b(?:waiting|pending|ready|on hold|expir\w*|overdue|locked|suspended|en attente|attend\w*)\b")
# A parcel, a flight or an order can be a seller's or an agent's to write about. An account can't.
_ACCOUNT_THERE = _any(rf"\b(?:your|ur) (?!visa\b|master ?card\b|amex\b){_LABEL} (?:account|acct|profile|payment|subscription|membership|wallet|plan|pass|log-?in|password|id|storage|backup|rewards?|points|protection)\b",
                      rf"\bvotre (?:compte|identifiant|forfait|abonnement|mot de passe|acc[e\u00e8]s|paiement|profil) (?:de |d'|chez |aupr[e\u00e8]s de )?{_LABEL}\b")
_COLLECTOR = _any(r"\b(?:collections?|collectors?|recovery|recouvrement|receivables)\b")
_CALL = (r"(?:call(?:s|ing)?|contact(?:ing)?|dial|phon(?:e|ing)|ring|reach|speak (?:to|with)|talk to|get in touch with|text|message|whats ?app|help ?line|hot ?line|appel(?:ez|er|le)|rappel(?:ez|er)|"
         r"contact(?:ez|er)|compos(?:ez|er)|joign(?:ez)|joindre|t[e\u00e9]l[e\u00e9]phon(?:ez|er)|communiqu(?:ez|er) avec|[e\u00e9]cri(?:vez|re) [\u00e0a])")
_CALL_THEM = _any(rf"\b{_CALL} (?:(?:the|our|your|le|la|les|notre|votre) ){{0,2}}{_LABEL}\b(?=[^.!?]{{0,30}}\d)")
_FAMILY = _any(r"\b(?:call|text|ring|phone|message|e-?mail) me\b", r"\bgive me a (?:shout|call|ring|buzz|bell|text)\b", r"\b(?:r?appelle|r?appelez|[e\u00e9]cris|[e\u00e9]crivez|texte|textez|t[e\u00e9]l[e\u00e9]phonez?|joins|joignez)[- ]?moi\b",
               r"\b(?:donne|passe)z?[- ]moi un (?:coup de fil|appel)\b")

# A phone number, and not the number of an order or your own.
_PHONE = re.compile(r"(?<![\w.,/$\u00a3\u20ac#-])(?:\+\d{1,3}[ ().\u00a0\u2010-\u2015/-]{0,3}(?:\d[ ().\u00a0\u2010-\u2015/-]{0,3}){6,12}\d|(?:1[ .\u00a0\u2010-\u2015-]{0,2})?\(?[2-9]\d\d\)?[ .\u00a0\u2010-\u2015/-]{0,3}[2-9]\d\d[ .\u00a0\u2010-\u2015-]{0,2}\d{4}|"
                    r"0\d{2,4}[ -]?\d{3}[ -]?\d{3,5}|0\d{1,3}[ -]?\d{4}[ -]?\d{4}|1[38]00[ -]?\d{3}[ -]?\d{3})(?![\w-]|[.,]\d)")
_NO_CALL = re.compile(r"(?:#|\b(?:ref\w*|case|order|commande|invoice|facture|tracking|suivi|account|compte|policy|claim|file|dossier|ticket|confirmation|reservation|transaction|serial|card|carte|ending|"
                      r"your (?:new )?(?:phone |mobile |cell )?number|votre (?:nouveau )?num[e\u00e9]ro|(?:your|this|votre|cette) (?:\w+ )?(?:line|ligne)|from|for|to your|(?:changed|updated|set|switched|registered) to|user ?name|log ?-?in|id)\b)\W{0,3}(?:no\b\.?|number|num[e\u00e9]ro|id|is(?: now)?|est|in|:)?\W{0,3}$", re.I)
# No company has its customers write to a free mailbox or a chat. "You sent $20 to jo@gmail.com" asks for nothing.
_FREE_MAILBOX = r"[\w.+-]{2,40}@(?:gmail|hotmail|outlook|yahoo|proton(?:mail)?|aol|i ?cloud|live|gmx|mail|yandex)\.\w{2,3}\b"
_A_MAILBOX = _any(rf"(?<![\w.+-]){_FREE_MAILBOX}")
_WRITE_TO = _any(r"\b(?:e-?mail|write|contact|send|reply|respond|reach(?: out)?|appeal|message|text|forward|submit|claim|pay|get in touch|use our|drop (?:us )?an? (?:e-?mail|line|note|message)|direct (?:your|all)|"
                 r"(?:must|should|ha(?:s|ve) to|needs? to|doi(?:t|vent)) (?:be |[\u00ea]tre )?(?:sent|e-?mailed|forwarded|submitted|returned|envoy\w+|transmis\w*|retourn\w+|adress\w+)|"
                 r"[e\u00e9]cri(?:s|re|vez)|contacte[rz]|envoye[rz]|r[e\u00e9]pond(?:ez|re)|r[e\u00e9]clame[rz]|adresse[rz]|transmette[rz]|faites (?:votre|la|une) (?:\w+ )?(?:demande|r[e\u00e9]clamation|v[e\u00e9]rification))\b")
# "rbc.security.desk@gmail.com" isn't yours, whatever the text says about it. "chase.miller@gmail.com" may be.
_AN_OFFICE = (r"(?:fraud\w*|secu\w*|alert\w*|support|soutien|help|aide|assist\w*|customers?|clients?|clientele|care|services?|team|dept|departments?|desk|billing|payments?|paiements?|verif\w*|claims?|reclam\w*|refunds?|"
              r"rembours\w*|disputes?|customs|douanes?|office|bureau|admin|agents?|resolutions?|recovery|accounts?|comptes?|info|contact|factur\w*|delivery|livraisons?|parcels?|colis|track\w*|unlock|releases?|"
              r"cent(?:er|re)|official|online|bank\w*|hr|careers?|jobs?|notices?|updates?|rewards?|prizes?|tax)")
_COMPANIES = re.sub(r" (?!\?)", " ?", re.sub(r"\(\?<![^)]*\)", "", "|".join((*NAMES.values(), *SHORT_NAMES.values(), _NO_PHONE, _WITH_OTHERS, "hydro"))))
_IN_THEIR_NAME = re.compile(rf"(?:{_COMPANIES}) ?(?:\w+ )?{_AN_OFFICE}\b|{_AN_OFFICE} ?(?:{_COMPANIES})\b", re.I)
# "rbc.support@gmail.com is a scam": somebody warns you.
_IS_FAKE = re.compile(r"\W{0,3}(?:is|are|was|were|est) (?:(?:a|an|une?|total|not) )?(?:scams?|fakes?|phishing|fraud|hoax|arnaque|fraude|ours|us|real)\b", re.I)
# "We'll send it to jo@gmail.com", "this message was sent to ...", "the contact email was changed to ...": your own mailbox, or a friend's.
_NO_ORDER = re.compile(r"\b(?:we|i|they|(?:he|she|it)(?:['\u2019]ll| (?:will|can|may|has|was|is))|nous|on|ils|elles?|je|was|were|been|be|being|is|are|has|had|a|an|the|this|that|these|those|any|each|no|new|your|our|my|his|her|their|by|via|through|"
                       r"recovery|confirmation|backup|emergency|trusted|account|un|une|le|la|les|votre|notre|vos|nos|mon|ton|ma|ta|ce|cette|par)(?:['\u2019](?:ll|ve|d|re|s|m))?"
                       r"(?: (?:will|would|shall|can|may|just|also|now|then|soon|have|has|only|already|[a-z]+ly|first|second|last|short|quick|separate|contact|e-?mail|confirmation|following))* {1,2}$", re.I)
_ABOUT_IT = re.compile(r"\b(?:sent|linked|registered|belong\w*|associated|changed|updated|set|added|used|envoy[e\u00e9]e?s?|li[e\u00e9]e?s?|associ[e\u00e9]e?s?)\b"
                       r"(?: (?:to|with|at|by|via|for|as|your|the|following|e-?mail|address|account|mailbox|inbox|au|par|\u00e0|votre|courriel|adresse|compte)\b){0,5}\W{0,3}$", re.I)
_IN_A_CHAT = _any(r"\btelegram\b\W{0,3}(?:at |on |to |us |sur |channel )?(?:@\w{3,}|\+?\d[\d ()-]{6,}|t\.me/)", r"@\w{3,40}\W{1,3}(?:(?:on|via|sur|in|dans) )?telegram\b", r"\bt\.me/\w{3,}",
                  r"\b(?:on|via|through|over|use|using|our|sur)\W{1,4}signal\b\W{0,3}(?:(?:at|to|us|user(?: ?name)?|id)\W{1,3}){0,2}@?[\w-]{2,32}\.\d{2,9}\b")
_WHATSAPP = _any(r"\bwhats ?app\b")
# A branch, a shop or a depot has a local number of its own. These are nobody's branch.
_FREE_CALL = re.compile(r"\+?\(?(?:1\D{0,3})?\(?8(?:00|33|44|55|66|77|88)|(?:\+?44\D{0,4}|0)(?:7|80[08]|3\d\d)|(?:\+?61\D{0,4}|0)4|1[38]00")
_NO_FRIEND = re.compile(r"\+?\(?(?:1\D{0,3})?\(?8(?:00|33|44|55|66|77|88)|(?:\+?44\D{0,4}|0)80[08]|1[38]00")
# "613-555-0142 was added to your account."
_ONLY_ABOUT_IT = re.compile(r"\W{0,2}(?:was|is|are|has been|is now|a [e\u00e9]t[e\u00e9]|est)(?: \w+){0,2}? (?:used|added|linked|removed|confirmed|verified|registered|changed|active|your|ajout|li[e\u00e9]|retir|confirm|v[e\u00e9]rifi|votre)", re.I)
_THE_ONE_ABOVE = _any(r"\b(?:number|num[e\u00e9]ro) (?:listed |shown )?(?:above|ci-dessus|at the top|en haut)\b",
                      r"\b(?:call|dial|ring|phone|text|appelez|rappelez|composez)(?:[ -](?:us|me|moi|nous))?(?: back)?(?: (?:at|on|to|[\u00e0a]))? (?:this|that|ce) (?:number|num[e\u00e9]ro)\b")
# "Please do not text or call this number, nobody reads it."
_NOT_THAT = re.compile(r"\b(?:not|never|cannot|don'?t|can'?t|ne|n'|jamais)\b[^.!?]{0,30}$", re.I)


# "It is held at 1000 Innes Rd, 613-555-0142": the store or the depot where your parcel waits. Nobody pays there.
_A_PLACE = re.compile(r"(?:\b\d{1,5} (?:[\w.'\u2019-]{1,20} ){1,3}(?:st|street|rd|road|ave?|avenue|blvd|boul\w*|dr|drive|way|lane|ln|hwy|highway|cres\w*|parkway|pkwy)\b\.?|\b\d{1,5},? (?:rue|chemin|ch|boul|avenue|av)\b\.? [\w.'\u2019 -]{2,30}|"
                      r"\b(?:store|shop|depot|outlet|location|counter|magasin|succursale|d[e\u00e9]p[o\u00f4]t|comptoir)\b(?: (?:#|no\.? ?)?\d{1,5})?)\D{0,25}$", re.I)
_TO_COLLECT = _any(r"\b(?:parcels?|packages?|orders?|items?|pick(?:ed)?[- ]?up|bring (?:your )?id|colis|commandes?|ramass\w*)\b")
_NOT_TO_COLLECT = _any(r"\b(?:accounts?|cards?|bank\w*(?! (?:st|street|ave|avenue|rd|road)\b)|pay\w*|fees?|dut(?:y|ies)|charges?|taxes|refund\w*|customs|releas\w*|comptes?|cartes?|frais|droits|douan\w*)\b")


def _where_you_collect(text: str, name: str) -> bool:
    return bool(_TO_COLLECT.search(text)) and not _NOT_TO_COLLECT.search(text) and not _ONE_DESK.search(name or text) and \
        all(not _FREE_CALL.match(number[0]) and _A_PLACE.search(text, max(0, number.start() - 80), number.start()) for number in _strange(text))


# On these sites you deal with a hotel, a host or a seller, and each has a number of its own.
_A_PARTNER = re.compile(r"\b(?:hotel|property|host|seller|shop|store|restaurant|driver|owner|landlord|vendor|h[o\u00f4]tel|h[o\u00f4]te|vendeu(?:r|se)|livreur|chauffeur)\b[^.!?]{0,40}$", re.I)


# "Your booking is suspended for security reasons, call the host right away to keep it" isn't from the host.
_KEEP_IT = _any(r"\b(?:secur\w*|verif\w*|suspend\w*|block\w*|locked|fraud\w*|unauthori[sz]ed|immediately|right (?:now|away)|at once|within \d+|to (?:keep|save|confirm|secure|avoid)|"
                r"s[e\u00e9]curit[e\u00e9]|v[e\u00e9]rifi\w*|suspendu\w*|bloqu\w*|imm[e\u00e9]diatement|pour (?:garder|confirmer|conserver|[e\u00e9]viter))\b")


def _their_partner(text: str, name: str) -> bool:
    return bool(name and _SELLERS.search(name)) and not _NOT_TO_COLLECT.search(text) and not (_TROUBLE.search(text) and _KEEP_IT.search(text)) and \
        all(not _FREE_CALL.match(number[0]) and _A_PARTNER.search(text, max(0, number.start() - 60), number.start()) for number in _strange(text))


# The number above the text is the sender's: "+1 (602) 873-3036. iMessage. Today 11:46 AM".
_THE_SENDER = re.compile(r"\W{0,6}(?:\w{1,3}\W{1,3}){0,2}(?:i?messages?\b|text message|sms\b|rcs\b|mms\b|texto\b|(?:(?:today|yesterday|aujourd'hui|hier|(?:mon|tues|wednes|thurs|fri|satur|sun)day),? (?:at |[\u00e0a] )?)?\d{1,2}[:.h]\d\d|"
                         r"new message|add contact|report spam|contact\b)", re.I)


def _strange(text: str) -> Iterator[re.Match]:
    for number in islice(_PHONE.finditer(text), 20):
        if not (site_of(number[0]) or _NO_CALL.search(text, max(0, number.start() - 45), number.start()) or _ONLY_ABOUT_IT.match(text, number.end()) or
                number.start() < 160 and _THE_SENDER.match(text, number.end())):
            yield number


def _a_borrowed_box(text: str) -> bool:
    """Whether a mailbox in it, free for anybody to open, is called after a company we know and its office."""
    return any(_IN_THEIR_NAME.match(re.sub(r"[\W\d_]+", " ", box[0].partition("@")[0]).strip()) and not _IS_FAKE.match(text, box.end()) for box in islice(_A_MAILBOX.finditer(text), 10))


def _elsewhere(text: str) -> bool:
    """Whether it tells you to write to a free mailbox, or to a name in a chat."""
    if _IN_A_CHAT.search(text) or _a_borrowed_box(text):
        return True
    for box in islice(_A_MAILBOX.finditer(text), 10):
        said = re.split(r"[.!?]\s", text[max(0, box.start() - 110):box.start()])[-1]
        if any(not _NO_ORDER.search(said, 0, verb.start()) and not _ABOUT_IT.search(said, verb.end()) for verb in _WRITE_TO.finditer(said)):
            return True
    return False


def a_strange_number(text: str) -> bool:
    """Whether it gives you a number that no company we know prints on its site."""
    return any(_strange(text))


# --- What it says has happened ----------------------------------------------------
_THING = (r"(?:accounts?|acct|i ?cloud(?! (?:drive|photos?|music|links?|calendar|folder|album)\b)|identity|identit[e\u00e9]|licen[cs]e|registration|permis|immatriculation|cards?|access|profile|services?(?! (?:canada|ontario|qu[e\u00e9]bec|cent(?:re|er)s?|desk|counter|station)\b)|sin|ssn|s\.i\.n|benefits?|membership|plan|subscription|banking|payments?|funds?|money|savings|sim|transfers?|log-?in|password|wallet|id|line|"
          r"computer|device|phone|parcel|package|shipment|delivery|refund|deposit|e-?transfer|cheques?|balance|bill|tickets?|points|reservation|bookings?|payouts?|withdrawals?|permit|visa|licen[cs]e plate|plates?|items?|"
          r"comptes?|cartes?|acc[e\u00e8]s ?d?|profil|plaque|nas|prestations|forfait|abonnement|paiements?|fonds|argent|virements?|mot de passe|identifiant|ligne|ordinateur|appareil|t[e\u00e9]l[e\u00e9]phone|colis|livraison|"
          r"remboursement|d[e\u00e9]p[o\u00f4]t|ch[e\u00e8]ques?|solde|courant|[e\u00e9]lectricit[e\u00e9])")
_WRONG = (r"(?:block\w*|lock(?:ed|out|ing)|suspen\w*|frozen|freez\w*|froze|limited|restrict\w*|disabl\w*|deactivat\w*|on hold|held|compromis\w*|hack\w*|breach\w*|at risk|(?:not|isn'?t) safe|unsafe|flagged|"
          r"clos(?:ed|ing|ure)|terminat\w*|stolen|declined|expired|misus\w*|infected|rejected|fail(?:ed|ure)|returned|seiz\w*|used (?:at|in|by|on|from|for)|signed in|logged in|unusual|suspicious|retained|withheld|"
          r"unauthori[sz]ed|unrecogni[sz]ed|(?:not|un)[ -]?verified|illegal|denied|revoked|cancell?ed|didn'?t go through|did not go through|(?:could|can) ?(?:not|n't) be (?:processed|delivered)|queued|paused|stuck|barred|redeemed|expiring|"
          r"bloqu[e\u00e9]\w*|verrouill\w*|suspend\w*|gel[e\u00e9]\w*|limit[e\u00e9]\w*|restrein\w*|d[e\u00e9]sactiv\w*|en attente|retenue?s?|pirat[e\u00e9]\w*|[\u00e0a] risque|en danger|ferm[e\u00e9]\w*|"
          r"vol[e\u00e9]e?s?|refus[e\u00e9]\w*|expir[e\u00e9]\w*|(?:n'a |a )?pas pass[e\u00e9]\w*|infect[e\u00e9]\w*|[e\u00e9]chou[e\u00e9]\w*|saisie?s?|utilis\w{1,3} (?:[\u00e0a]|dans|en|sur|pour|par)|inhabituel\w*|suspecte?s?|non autoris[e\u00e9]\w*|coup[e\u00e9]\w*)")
_TROUBLE = _any(rf"\b{_THING}\b[^.!?]{{0,60}}\b{_WRONG}\b", rf"\b{_WRONG}\b[^.!?]{{0,40}}\b{_THING}\b")
_TRIED = r"(?:couldn'?t|could not|can'?t|cannot|unable to|failed to|tried to|trying to|attempted to|pas pu|essay[e\u00e9]r? de)"
_COULD_NOT = _any(rf"\b(?:someone|somebody|quelqu'un)\b[^.!?]{{0,20}}\b{_TRIED}\b", rf"\b(?:e-?transfer|virement)\b[^!?]{{0,80}}\b{_TRIED} (?:be )?(?:auto-?)?(?:deposit\w*|d[e\u00e9]pos\w+)\b",
                  rf"\b(?:we|our driver|driver|nous|on)\b[^.!?]{{0,25}}\b{_TRIED} (?:re-?)?(?:new|renew|collect|process|deliver|take|charge|complete|livrer|traiter|pr[e\u00e9]lever|renouveler)\b")
# "There is a problem with your study permit file."
_PROBLEM = _any(rf"\b(?:problems?|issues?|errors?|mistakes?|discrepanc(?:y|ies)|probl[e\u00e8]mes?|erreurs?|anomalies?)\b[^.!?]{{0,25}}\b(?:with|on|in|sur|avec|dans|concernant)\b[^.!?]{{0,10}}\b(?:your|ur|votre|vos)\b[^.!?]{{0,30}}\b(?:{_THING}|files?|taxes|dossier|imp[o\u00f4]ts)\b",
                rf"\b(?:your|ur|votre|vos)\b[^.!?]{{0,25}}\b(?:{_THING}|files?|taxes|dossier|imp[o\u00f4]ts)\b[^.!?]{{0,15}}\b(?:has|have|had|contains?|shows?|sends?|sending|reports?|reporting|contient|pr[e\u00e9]sente|comporte|envoie)\b[^.!?]{{0,15}}\b(?:problems?|issues?|errors?|mistakes?|probl[e\u00e8]mes?|erreurs?|anomalies?)\b")
_NOT_PAID = _any(r"\b(?:unpaid|past due|amount due|owing|outstanding|not (?:been )?paid|is due on|impay[e\u00e9]\w*|en souffrance|non pay[e\u00e9]\w*|pas (?:\w+ )?pay[e\u00e9]\w*|\u00e0 payer)\b")
_IT_RENEWS = _any(r"\b(?:(?:auto[- ]?)?renew\w*|auto[- ]?pay|debited|auto[- ]?charged?|renouvel\w*|sera d[e\u00e9]bit\w*)\b")
_STORAGE = _any(r"\b(?:storage|backup|photos?|files|stockage|sauvegarde|fichiers)\b[^.!?]{0,60}\b(?:full|erased?|deleted?|lost|wiped|pleine?|satur\w*|effac\w*|supprim\w*|perdue?s?)\b")
_NEW_THING = _any(r"\b(?:new|unknown|another|unrecogni[sz]ed) (?:\w+ )?(?:payee|device|sign-?in|log-?in|user|address|i?phone|i?pad|android|computer|laptop|recipient|contact|(?:hardware |access )?key)\b[^.!?]{0,50}\b(?:added|linked|registered|used|detected|changed|set up|paired|enabled)\b",
                  r"\b(?:new|unknown|another|unrecogni[sz]ed) (?:\w+ )?(?:sign-?in|log-?in|(?:device|i?phone|i?pad|android|computer|laptop)\b[^.!?]{0,20}\b(?:signed|logged))\b[^.!?]{0,30}\b(?:from|in|on|at|to)\b",
                  r"\b(?:sign-?in|log-?in)\b[^.!?]{0,15}\b(?:from|on|by) (?:a |an )?(?:new|unknown|another|unrecogni[sz]ed)\b",
                  r"\b(?:registered|added|linked|activated|installed|connect(?:ed)?|set up) (?:(?:on|to|from|with) )?(?:a |an )?(?:new|unknown|another|unrecogni[sz]ed) (?:\w+ )?(?:device|i?phone|i?pad|android|computer|laptop)\b",
                  r"\bnew (?:\w+ )?(?:account|loan|credit card|line of credit)\b[^.!?]{0,30}\b(?:opened|in your name|applied)\b", r"\b(?:someone|somebody) (?:just |has |have )?(?:opened|applied|requested|ordered|used|added|changed)\b", r"\b(?:someone|somebody|quelqu'un)\b[^.!?]{0,25}\b(?:using|utilise)\b",
                  r"\b(?:payee|device|recipient|sign-?in|log-?in|password|pin|sim|e-?mail|phone number) (?:\w+ )?(?:was|were|has been|have been) (?:\w+ )?(?:added|changed|reset|registered|linked|requested|updated)\b",
                  r"\bdid you (?:just |recently )?(?:attempt|make|authori[sz]e|try|request|send|sign|log|approve|place|order|buy|spend|transfer|add|change)\b", r"\b(?:signed|logged) in(?:to)?\b[^.!?]{0,40}\b(?:from|in|on|at)\b",
                  r"\b(?:nouvel(?:le)?|nouveau) (?:\w+ )?(?:b[e\u00e9]n[e\u00e9]ficiaire|appareil|connexion|destinataire)\b",
                  r"\b(?:changement|modification|transfert|[e\u00e9]change|portabilit[e\u00e9]) (?:de |du |d')(?:votre |ton |la |le )?(?:carte sim|sim|num[e\u00e9]ro|mot de passe|nip)\b[^.!?]{0,40}\b(?:demand\w+|effectu\w+|enregistr\w+|fait|faite|pr[e\u00e9]vue?|en cours)\b", r"\bconnexion\b[^.!?]{0,40}\b(?:d[e\u00e9]tect\w+|depuis|de|[\u00e0a])\b", r"\bavez-vous (?:\w+ )?(?:fait|effectu\w*|autoris\w*|demand\w*|envoy\w*)\b")
_SUM = _any(_MONEY_SUM, r"\b\d[\d ,.]{0,12} ?\$")
_SPENT = _any(r"\b(?:charged?|debited|sent|paid|payment|purchase|orders?|ordered|renew\w*|invoice|receipt|transfer|wire|taken|withdr\w*|transaction|subscription|billed|bought|deducted|approved|"
              r"factur\w*|d[e\u00e9]bit\w*|pay[e\u00e9]\w*|paiement|achat|commande|renouvel\w*|virement|retraits?|retir[e\u00e9]\w*|re[c\u00e7]u|abonnement|pr[e\u00e9]lev\w*)\b")
_NOT_YOU = _any(r"\b(?:not|wasn'?t|isn'?t|if this (?:was|is) not) (?:you|yours|authori[sz]ed)\b", r"\b(?:did|have) ?(?:n'?t|not) (?:\w+ )?(?:do|make|made|place|order\w*|buy|bought|authori[sz]\w*|request\w*|approve\w*|recogni[sz]\w*|submit\w*|start\w*|ask|initiat\w*)\b",
               r"\bdo(?:n'?t| not) recogni[sz]e\b", r"\bunrecogni[sz]ed\b", r"\bdo you recogni[sz]e\b", r"\bif in (?:any )?doubt\b", r"\breconnaissez\b", r"\ben cas de doute\b", r"\bif (?:there (?:is|has been)|this is|it is|it's) (?:a |any )?(?:mistake|error|in error)\b", r"\bto discontinue\b", r"\b(?:cancel|dispute|stop|annuler|contester) ?\?", r"\b(?:to|and|or|want to) (?:cancel|dispute|stop|decline|reverse|refund|reject|block|report)\b(?! (?:these|this|receiving|getting|all|any|future|our|more)? ?(?:sms|texts?|messages?|alerts?|reminders?|notifications?|updates?)\b)", r"\bif not\b", r"\b(?:refund|dispute|cancell?ation|fraud) (?:line|desk|team|department|dept|help)\b",
               r"\bfor (?:(?:a|your|the) )?refunds?\b", r"\b(?:ce n'est|n'est-ce|si ce n'[e\u00e9]tait|si vous n'[e\u00ea]tes|vous n'avez) pas\b", r"\bpas vous\b", r"\bpour (?:annuler|contester|refuser|signaler|arr[e\u00ea]ter)\b")
_WENT_THROUGH = _any(r"\b(?:order|purchase|payment|subscription|renewal)\b[^.!?]{0,40}\b(?:went through|(?:was|is|has been) (?:placed|confirmed|processed|approved|charged|completed))\b")
_TO_STOP_IT = _any(r"\bto (?:stop|cancel|undo|reverse|halt|prevent|block) (?:it|this|the (?:order|payment|charge|shipment|purchase|delivery|renewal))\b")
_CUT_OFF = _any(r"\b(?:disconnect\w*|shut(?:ting)?[- ]?off|cut(?:ting)? off|(?:be|being|get|gets|is) cut|turn(?:ed|ing)? off|interrupt\w*|d[e\u00e9]branch\w*|coup(?:er|[e\u00e9]e?|ure)|interromp\w*)\b[^.!?]{0,60}\b(?:today|tonight|now|tomorrow|this (?:morning|afternoon|evening)|(?:with)?in|unpaid|"
                r"overdue|balance|non[- ]pay\w*|aujourd'hui|demain|ce soir|dans|impay[e\u00e9]\w*|solde)\b",
                r"\b(?:unpaid|overdue|balance|non[- ]pay\w*|impay[e\u00e9]\w*|solde|technician|today|technicien|aujourd'hui)\b[^.!?]{0,60}\b(?:disconnect\w*|shut(?:ting)?[- ]?off|cut(?:ting)? off|turn(?:ed|ing)? off|d[e\u00e9]branch\w*|coup(?:er|[e\u00e9]e?|ure))\b")
# "Your power will be off from 9 to 12 while we replace a pole": work on the lines, for a few hours. Nobody has to pay to stop it.
_AT_WORK = _any(r"\b(?:repairs?|maintenance|upgrad\w*|planned|scheduled (?:work|outage)|crews?|contractors?|replac\w+|construction|pipes?|poles?|meters?|work(?:ing)? on|travaux|entretien|r[e\u00e9]parations?|[e\u00e9]quipes?|compteurs?|remplac\w+|chantier|pr[e\u00e9]vue)\b")
_FOR_HOURS = _any(r"\b\d{1,2}(?::\d\d)? ?(?:[ap]\.?m\.?)? ?(?:to|and|until|-|\u2013) ?\d{1,2}\b", r"\bfor (?:up to |about )?(?:\d{1,3}|an?|two|three|a few) (?:min|hour|hr)", r"\b\d{1,2} ?h(?: ?\d\d)? ?(?:[\u00e0a]|et|-|\u2013) ?\d", r"\bpendant (?:environ )?\d")
_PAY_TO_STOP = _any(r"\b(?:unpaid|overdue|past due|balance|pay\w*|bill\w*|owe\w*|owing|fees?|fines?|debts?|e-?transfer|account|arrears|(?:to|and) (?:stop|avoid|prevent|cancel) (?:this|it|the)|disconnect\w*|"
                    r"impay[e\u00e9]\w*|solde|factur\w*|frais|dettes?|compte|d[e\u00e9]branch\w*|(?:pour|et) (?:[e\u00e9]viter|arr[e\u00ea]ter|annuler))\b")
_FOR_YOU = _any(r"\b(?:e-?transfer|transfer|deposit|virement)\b[^.!?]{0,40}\b(?:is|are|est) (?:\w+ )?(?:waiting|pending|on hold|en attente)\b", r"\b(?:refund|rebate|credit|cash ?back|compensation|prize|gift card|voucher|reward|payout|settlement|overpayment|allowance|grant|bonus|relief|benefit)\b[^.!?]{0,60}\b(?:waiting|pending|claim|unclaimed|reserved|receive|collect|owed|due|available|expires?|approved|ready|eligible|for you)\b",
                r"\b(?:waiting|pending|claim|unclaimed|reserved|receive|collect|owed|eligible for|entitled to|won|selected for|offer\w*)\b[^.!?]{0,60}\b(?:refund|rebate|credit|cash ?back|compensation|prize|gift card|voucher|reward|payout|settlement|discount)\b",
                r"\b(?:\d{1,2} ?%|half(?: price)?|percent) (?:off|discount)\b", r"\b(?:lower|cut|reduce) your (?:\w+ )?(?:bill|rate|plan)\b",
                r"\b(?:remboursement|cr[e\u00e9]dit|prix|carte-?cadeau|r[e\u00e9]compense|rabais|indemnit[e\u00e9]|allocation|prestation|aide|subvention|prime)\b[^.!?]{0,60}\b(?:attend\w*|r[e\u00e9]clam\w*|recevoir|disponible|r[e\u00e9]serv\w*|expir\w*|obtenir|en attente)\b",
                r"\b\d{1,2} ?% (?:de rabais|de r[e\u00e9]duction)\b", r"\b(?:rabais|r[e\u00e9]duction)\b[^.!?]{0,20} de \d{1,2} ?%", rf"\b(?:owes?|vous doit|vous devons)\b[^.!?]{{0,20}}(?:{_MONEY_SUM}|\d[\d ,.]{{0,12}} ?\$)",
                r"\b(?:you(?:'ve| have)? (?:just )?won|vous avez gagn\w*|gagnante?s?)\b[^.!?]{0,40}\d",
                # "The $4,200 you lost has been recovered."
                r"(?:\$ ?\d[\d,.]*|\d ?\$|\b(?:money|funds?|crypto|bitcoins?|losses|argent|fonds))[^.!?]{0,40}\b(?:recovered|retrieved|traced|recouvr\w+|r[e\u00e9]cup[e\u00e9]r[e\u00e9]\w*)\b")
_HELD_PARCEL = _any(r"\b(?:parcel|package|packet|shipment|item|colis|paquet|envoi)\b[^.!?]{0,60}\b(?:held|hold|customs|fees?|dut(?:y|ies)|returned|incomplete|wrong address|missing|clearance|brokerage|seized|retenu\w*|douan\w*|frais|adresse incompl[e\u00e8]te|bloqu\w*|saisi\w*|repart(?:ira)?|renvoy[e\u00e9]\w*|retourn[e\u00e9]\w*)\b",
                    r"\b(?:customs|border|fees?|douan\w*|frais)\b[^.!?]{0,60}\b(?:parcel|package|packet|shipment|item|colis|paquet|envoi)\b",
                    r"\b(?:customs|clearance|import|douan\w*) (?:fees?|dut(?:y|ies)|charges?|frais)\b", r"\bfrais de (?:douane|livraison|d[e\u00e9]douanement)\b")
_FLIGHT = _any(r"\b(?:flight|vol|booking|reservation|r[e\u00e9]servation|itinerary)\b(?:\W{1,3}[a-z]{2} ?\d{1,4})?[^.!?]{0,60}\b(?:cancel\w*|delay\w*|chang\w*|re-?schedul\w*|annul\w*|retard\w*|modifi\w*)\b",
              r"\b(?:cancel\w*|delay\w*|annul\w*|retard\w*)\b[^.!?]{0,30}\b(?:flight|vol)\b")
_LAW = _any(r"\b(?:warrants?|arrest\w*|lawsuit|legal (?:action|proceedings?)|prosecut\w*|bailiffs?|tax (?:debt|fraud|evasion)|criminal|removal (?:process|order|proceedings?)|deport\w*|expulsion|mandat|arrestation|poursuites?|huissiers?|fraude fiscale)\b")
_ANSWER = _any(r"\b(?:text|sms|textez|envoyez|send|reply with|give|confirm|provide)\b[^.!?]{0,20}\b(?:your|ur|votre)\b[^.!?]{0,40}\b(?:post ?code|post(?:al)? code|zip|full name|date of birth|code postal|date de naissance|card (?:number|expiry|details)|num[e\u00e9]ro de carte|confirmation code|sort code)\b")
_A_CODE = _any(r"\b(?:we|just)\b[^.!?]{0,30}\b(?:sent|texted|send)\b[^.!?]{0,20}\bcodes?\b", r"(?<!never )(?<!not )(?<!n't )(?<!jamais )(?<!pas )\b(?:read|give|tell|share|provide|donnez|lisez|communiquez|transmettez)\b(?! jamais| pas)[^.!?]{0,40}\b(?:codes?|le [\u00e0a])\b",
               r"\b(?:venons de|avons)\b[^.!?]{0,30}\benvoy\w+\b[^.!?]{0,15}\bcode\b", r"\b(?:verification|withdrawal|security|log-?in|one[- ]time) (?:code|passcode)\b")
_RULES = _any(r"\b(?:break(?:s|ing)?|broke|broken|violat\w*|against|infring\w*|enfrei\w*|viol[e\u00e9]\w*|contraire)\b[^.!?]{0,30}\b(?:rules?|terms|polic(?:y|ies)|standards|guidelines|copyrights?|r[e\u00e8]gles?|politiques?|conditions|droits? d'auteur)\b")
_BUG = _any(r"\b(?:virus\w*|malware|spyware|trojans?|ransomware|logiciels? malveillants?)\b")


# --- With a number that is nobody's branch, less will do: it is about something of yours -----
_GOODS = (rf"(?:{_THING}|points?|miles|milles|tickets?|billets?|r[e\u00e9]servation|booking|orders?|commandes?|invoice|facture|bills?|payouts?|withdrawals?|retraits?|postage|tolls?|p[e\u00e9]ages?|fines?|amendes?|"
          r"contraventions?|tax(?:es)?|imp[o\u00f4]ts?|rebates?|grants?|credits?|cr[e\u00e9]dits?|rewards?|r[e\u00e9]compenses?|vehicle|v[e\u00e9]hicule|pass|passport|passeport|transaction|purchase|achat|debt|dette|"
          r"listing|page|channel|email|mailbox|adress|address|adresse|name|nom|date of birth|date de naissance|post ?codes?|code postal|codes?|loan|pr[e\u00ea]t)")
_PAPERS = frozenset("confirm receipt invoice order bill statement transaction payment purchase recu facture commande confirmation questions question info call today first second third last attempt premier deuxieme troisieme dernier derni\u00e8re deuxi\u00e8me troisi\u00e8me final finale rappel avis bureau service centre livraison de des du d la le les et".split())
_OF_YOURS = _any(rf"\b(?:your|ur|votre|vos|ton|ta|tes)\b(?: [\w'+-]{{1,15}}){{0,4}} {_GOODS}\b",
                 r"\b(?:you(?:'re| are| may be| could be)?|vous (?:[e\u00ea]tes|pourriez [e\u00ea]tre)) (?:now )?(?:eligible|entitled|qualif\w+|approved|pre-?approved|admissible|[e\u00e9]ligible)\b[^.!?]{0,40}\b(?:cards?|cartes?|benefits?|prestations?|coverage|programs?|programmes?|loan|pr[e\u00ea]t)\b")
# An agent, a crew or a survey has a number of its own, on no website.
_A_VISIT = _any(r"\b(?:appointments?|rendez-?vous|rdv|surveys?|sondages?|interviews?|entrevues?|technicians?|techniciens?|installations?|installers?|crews?|meters?|compteurs?|mortgages?|hypoth[e\u00e8]\w*|advis[eo]rs?|conseill\w*|"
                r"adjusters?|quotes?|soumissions?|applications?|candidatures?|pick-? ?ups?|cueillette|ramassage|your claim|votre r[e\u00e9]clamation|claim (?:#|no\b|number)|webinars?|events?|classes|closed (?:on|for|dec|jan)|"
                r"ferm[e\u00e9]e?s? (?:le|du|pour)|opening hours|heures d'ouverture|feedback|commentaires|welcome|bienvenue|thank you for (?:joining|visiting|choosing)|merci d'avoir|"
                # ... a meeting, a recall, somebody at the door, a seller
                r"meetings?|conference|dial[- ]?in|audio only|join by phone|info(?:rmation)? sessions?|s[e\u00e9]ances?|r[e\u00e9]unions?|recalls?|recalled|rappel (?:de (?:produit|s[e\u00e9]curit[e\u00e9])|volontaire)|"
                r"contractors?|entrepreneurs?|(?:our|notre) (?:\w+ )?(?:partner|partenaire)|trees?|arbres|shuttle|navette|(?:seller|merchant|store|shop|vendor|hotel|depot)(?:['\u2019]?s)? (?:phone|contact|number|info)|"
                r"(?:call|contact|phone) the (?:hotel|seller|store|shop|maker|manufacturer|depot)|missed (?:a |an )?call|manqu[e\u00e9] un appel|voice ?mails?|bo[i\u00ee]te vocale|calls? (?:was |were )?blocked|repairs?|r[e\u00e9]parations?|"
                r"research|opinion|avis sur|reach (?:him|her)|(?:stops?|minutes?|mins?) away|driver is (?:outside|here|nearby|at)|devant (?:chez vous|la porte)|joignez-l[ea]|"
                r"\$ ?\d+(?:\.\d\d)? ?(?:/|per|a) ?mo(?:nth)?\b|add a line|upgrades?|save (?:up to|on|\$)|sales?|deals?|black friday|boxing (?:day|week)|pre-?order|trade-?in|switch to|next phone|prochain t[e\u00e9]l[e\u00e9]phone|soldes|promotions?)\b")

# "Rogers: your bill is overdue, call 647-555-0129 to pay." These send one bill from one desk. A bank's branch or an insurer's agent has a number of its own.
_ONE_BILL = re.compile("|".join(rf"(?<!\w)(?:{NAMES[site]})(?!\w)" for site in (
    "rogers.com", "bell.ca", "telus.com", "fido.ca", "virginplus.ca", "freedommobile.ca", "videotron.com", "cogeco.ca", "chatrwireless.com", "shaw.ca", "koodomobile.com", "luckymobile.ca",
    "verizon.com", "att.com", "t-mobile.com", "spectrum.com", "xfinity.com", "directv.com", "dish.com", "optus.com.au", "telstra.com.au", "o2.co.uk", "vodafone.co.uk", "virginmedia.com",
    "hydroone.com", "hydroquebec.com", "enbridgegas.com", "torontohydro.com", "hydroottawa.com", "bchydro.com", "fortisbc.com", "epcor.com", "enmax.com", "alectrautilities.com", "nbpower.com", "saskpower.com",
    "hydro.mb.ca", "energir.com", "nspower.ca", "pge.com", "coned.com", "duke-energy.com", "britishgas.co.uk", "edfenergy.com", "eonnext.com", "octopus.energy", "scottishpower.co.uk", "ovoenergy.com",
    "thameswater.co.uk", "sunpass.com", "txtag.org", "illinoistollway.com", "bayareafastrak.org", "e-zpassny.com", "ezdrivema.com", "linkt.com.au")), re.I)
_A_BILL = r"(?:bills?|balances?|accounts?|acct|invoices?|payments?|amounts?|factures?|soldes?|comptes?|paiements?)"
_OWING = _any(rf"\b{_A_BILL}\b[^.!?]{{0,40}}\b(?:overdue|past due|unpaid|in arrears|(?:not|never) (?:been )?(?:received|paid)|missed|owing|a debt|impay[e\u00e9]\w*|en retard|en souffrance|non (?:pay|re[c\u00e7]u)[e\u00e9]?\w*|pas (?:\w+ )?(?:pay[e\u00e9]|re[c\u00e7]u)\w*)\b",
              rf"\b(?:overdue|past due|unpaid|outstanding|missed|late)\b[^.!?]{{0,20}}\b{_A_BILL}\b", r"\bnon-?pa(?:y|ie)ment\b", r"\byou (?:still )?owe\b", r"\bvous (?:nous )?devez \$? ?\d")
_CALL_IT = re.compile(rf"\b(?<!\bfor )(?<!you )(?<!we )(?<!we'll )(?<!i'll ){_CALL}\b[^.!?]{{0,50}}$", re.I)
_PAY_IT_TO = re.compile(r"\b(?:pay|send|submit|e-?transfer|payez|envoyez|virez|transf[e\u00e9]rez)\b[^.!?]{0,60}\b(?:to|at|au|[\u00e0a])\W{0,3}$", re.I)
_E_TRANSFER = _any(r"\b(?:e-?transfer|interac|virement)\b")


def _wants_it_paid_there(text: str, name: str) -> bool:
    """Whether a company that sends one bill from one desk wants it settled over a number that isn't its own."""
    if not _ONE_BILL.search(name) or _COLLECTOR.search(text):
        return False
    before = [text[max(0, number.start() - 90):number.start()] for number in _strange(text)]
    return bool(_E_TRANSFER.search(text)) and any(map(_PAY_IT_TO.search, before)) or bool(_OWING.search(text)) and any(map(_CALL_IT.search, before))


def _nobodys_branch(text: str, name: str) -> bool:
    return not _SELLERS.search(name) and any(_ONE_DESK.search(name) or _FREE_CALL.match(number[0]) or _WHATSAPP.search(text, max(0, number.start() - 60), number.end() + 40) for number in _strange(text))




# "We are holding your package for you" is the shop where you pick it up.
_PICK_IT_UP = re.compile(r"\b(?:being )?(?:held|hold(?:ing)?|on hold|waiting)\b(?: \w+){0,3}? for (?:you|pick-? ?up)\b", re.I)


# The full stop in "M. Hill", "$1.50" and "booking.com" ends no sentence.
_NO_END = re.compile(r"(?<=\b[^\W\d_])\.(?=\s)|(?<=\w)\.(?=\w)|\.(?=\d)")


# The power or the line goes off for that, never your card, your sign-in or your parcel.
_THE_LINES = _any(r"\b(?:services?|internet|power|electricity|water|gas|network|wi-?fi|tv|lines?|phone|device|courant|[e\u00e9]lectricit[e\u00e9]|eau|gaz|r[e\u00e9]seau|lignes?|t[e\u00e9]l[e\u00e9]phone|appareil)\b")


# "Call 1-877-555-0190 from 9 am to 5 pm to confirm": the hours of whoever answers, and they want something of you.
_THEIR_HOURS = re.compile(rf"\b{_CALL}\b[^.!?]{{0,120}}", re.I)
_SO_THAT = re.compile(rf"\b{_CALL}\b[^.!?]{{0,60}}?(?:\b(?:to|and|pour|et) (?!(?:learn|ask|find out|hear|know|en savoir|poser|\d)\b)|\b(?:right away|immediately|now|at once|imm[e\u00e9]diatement|maintenant)\b)", re.I)


def _planned_work(text: str) -> bool:
    """A crew has a local number. The company's own free number we know, so any other one may only be there for questions."""
    if not _AT_WORK.search(text) or _PAY_TO_STOP.search(text) or not _FOR_HOURS.search(_THEIR_HOURS.sub(" ", text)):
        return False
    return not any(_FREE_CALL.match(number[0]) for number in _strange(text)) or not _SO_THAT.search(text)


def _happened(text: str) -> bool:
    text = _NO_END.sub("", text)
    if _FOR_YOU.search(text):
        return True
    text = _PICK_IT_UP.sub(" ", text)
    if _WENT_THROUGH.search(text) and _TO_STOP_IT.search(text):
        return True
    trouble = _TROUBLE.search(_THE_LINES.sub(" ", text)) if _planned_work(text) else _TROUBLE.search(text) or _CUT_OFF.search(text)
    return bool(trouble) or any(story.search(text) for story in (_NEW_THING, _COULD_NOT, _PROBLEM, _STORAGE, _HELD_PARCEL, _FLIGHT, _LAW, _ANSWER, _A_CODE, _RULES, _BUG)) or \
        bool(_SUM.search(text) and (_SPENT.search(text) and _NOT_YOU.search(text) or _NOT_PAID.search(text) or _IT_RENEWS.search(text)))


# "... Call 613-555-0142. Larkfield Heating": signed at the end.
_SIGNED_BELOW = re.compile(r"[\d.!?)] ?[-\u2013\u2014~]? ?(?!(?:Today|Now|Tonight|Urgent|Call|Text|Reply|Thanks|Merci|Ref|Final|Cheers|Regards|Best(?! Buy)|Sincerely|Cordialement)\b)(?:[A-Z\u00c0-\u00dd][\w'&.-]*,? ){0,3}[A-Z\u00c0-\u00dd][\w'&.-]+\W*$")
_SIGNED_AT = re.compile(r"\b(?:[Tt]hanks|[Tt]hank you|[Cc]heers|[Rr]egards|[Bb]est|[Ss]incerely|[Mm]erci|[Cc]ordialement)\b[,!.]{0,2} ?[A-Z\u00c0-\u00dd][\w'-]+,? (?:at|from|with|of|de|du|chez)\W{1,3}(?:the )?"
                        r"(?P<firm>[A-Z\u00c0-\u00dd][\w'&. -]{2,40})\W*$")
_SAYS_WHO = _any(r"\b(?:this is|it'?s|i'?m|i am|my name is|here is|ici|c'est|je suis)\b[^.!?]{1,40}?\b(?:from|at|with|of|de|du|des|chez)\b(?P<who>[^.!?,:;\n]{0,40})")
# "Vehicle Service Dept" and "Student Aid Center" sound like an office and name nobody.
_OFFICE = _ANY_NAME | frozenset("borrower borrowers auto automobile car motor vehicle vehicles warranty warranties garantie garanties student students aid aide loan forgiveness energy power savings saving program programs programme "
                                "programmes processing enrollment lending lender lenders approval approvals approved final last second third attempt of for and the our les des aux de du pr\u00eat pr\u00eats pret prets "
                                "\u00e9tudiant \u00e9tudiants etudiant etudiants v\u00e9hicule v\u00e9hicules vehicule vehicules centre bureau national nationale dernier derni\u00e8re avis rappel \u00e9nergie energie "
                                "care extended coverage plan plans solutions group division collection collections debt debts recovery litigation judicial recouvrement".split())


def _names_nobody(words: str) -> bool:
    return _OFFICE.issuperset(w for w in _WORD.findall(words.lower()) if len(w) > 1)


def who_signs(text: str) -> str:
    """Who a text says it is from: "" for nobody, "office" for something that only sounds like an office
    ("Warranty Department"), "name" for anybody with a name of their own."""
    label, said, signed = _FROM.match(text), _SAYS_WHO.search(text), _SIGNED_AT.search(text)
    before = label and (_WHOSE.search(label[1]) or not _names_nobody(label[1]) and _somebody_else(text))
    # "Thanks, Dana at Maple Dental". Not beside a free number, call centres sign like that too.
    after = signed and not _names_nobody(signed["firm"]) and not any(_FREE_CALL.match(number[0]) for number in islice(_PHONE.finditer(text), 10))
    if _FAMILY.search(text) or _SIGNED_BELOW.search(text) or before or after or said and not _names_nobody(said["who"]):
        return "name"
    return "office" if said or label and _somebody_else(text) else ""


def _somebody_else(text: str) -> bool:
    """"Maple Dental: your Telus Health claim ..." is from the dentist, "Security alert: ..." could be from anybody."""
    label = _FROM.match(text)
    return bool(label) and not (_ANY_NAME | _PAPERS).issuperset(w for w in _WORD.findall(_WHOSE.sub(" ", label[1]).lower()) if len(w) > 1 and not re.search(r"\d", w))


_WITHOUT_ACCENTS = str.maketrans("\u00e0\u00e2\u00e7\u00e8\u00e9\u00ea\u00eb\u00ee\u00ef\u00f4\u00f9\u00fb\u00fc", "aaceeeeiiouuu")
_DESK_WORDS = re.compile(rf"\b{_DESK}\b", re.I)


def _named_like_its_link(text: str, hosts: Iterable[str]) -> str:
    """"Ontario: your rebate ... ontario.ca": what stands before the colon, when the company it links to is called that."""
    label = _FROM.match(text)
    said = {re.sub(r"[\W_]", "", form.lower().translate(_WITHOUT_ACCENTS)) for form in (label[1], _DESK_WORDS.sub("", label[1]))} if label else set()
    for host in islice(hosts, 5):
        site = _registered_domain(host).partition(".")[0].replace("-", "")
        if any(name == site or len(name) > 4 and site.startswith(name) for name in said) and vouched_for(host) and numbers_known(host):
            return label[0]
    return ""


def _its_name(text: str) -> tuple[str, str]:
    """The name of the company it says it is from, and the text without that. ("", text) when it is only about
    the company, ("", "") when it is about something else."""
    if (named := _STARTS_AS.match(text) or _SAYS_IT_IS.search(text)) or not _somebody_else(text) and (named := _LABELLED.search(text)):
        # "Service Canada: the centre is closed": the name says nothing about a service that is closed.
        return named[0], text[:named.start()] + " , " + text[named.end():]
    return "", text if _CALL_THEM.search(text) or _ABOUT_YOURS.search(text) and not _somebody_else(text) and not _FAMILY.search(text) else ""


def _a_friend(text: str) -> bool:
    """Whether somebody you know wants to be called back. No friend of yours has a toll-free number."""
    return bool(_FAMILY.search(text)) and not any(_NO_FRIEND.match(number[0]) for number in islice(_PHONE.finditer(text), 10))


def means_the_sender(text: str) -> bool:
    """"Call the number above", "call me back on this number"."""
    return any(not _NOT_THAT.search(text, max(0, said.start() - 40), said.start()) for said in islice(_THE_ONE_ABOVE.finditer(text), 5))


def below_the_header(text: str) -> str:
    """The text without what a phone writes above it: the time, "Messages", the sender's number, the day.
    When it says "call the number above", that number goes to its end."""
    head = _ABOVE.match(text).end()
    above = _PHONE.search(text, 0, head) if means_the_sender(text[head:]) else None
    return text[head:] + (f" {above[0]}" if above else "")


def not_their_number(text: str, hosts: Iterable[str] = ()) -> bool:
    """Whether a text in the name of a company we know gives you a number, a mailbox or a chat that isn't the company's."""
    name, told = _its_name(text)
    if not name and (label := _named_like_its_link(text, hosts)):
        told = text[len(label):]
    if not told:
        # Nobody signs it, and the only company in it is the one its link goes to.
        theirs = [host for host in islice(hosts, 5) if vouched_for(host)]
        return bool(theirs) and not _somebody_else(text) and not _a_friend(text) and _nobodys_branch(text, "") and \
            (_happened(text) or any(map(numbers_known, theirs)) and bool(_OF_YOURS.search(text)) and not _A_VISIT.search(text))
    if not name and _ACCOUNT_THERE.search(told) and _nobodys_branch(told, "") and not _A_VISIT.search(told) and not _COLLECTOR.search(told):
        return True
    if _wants_it_paid_there(told, name or _ABOUT_YOURS.search(told) and told or ""):
        return True
    if name and _a_borrowed_box(told) or name and not _a_friend(told) and (_elsewhere(told) or _nobodys_branch(told, name) and _OF_YOURS.search(told) and not _A_VISIT.search(told) and not _planned_work(told)):
        return True
    return (a_strange_number(told) and not _where_you_collect(told, name) and not _their_partner(told, name) or bool(_elsewhere(told))) and _happened(told)


def writes_elsewhere(text: str) -> bool:
    """Whether it tells such a story and wants the answer in a free mailbox or on Telegram."""
    return _a_borrowed_box(text) or bool(_elsewhere(text)) and not _FAMILY.search(text) and _happened(text)

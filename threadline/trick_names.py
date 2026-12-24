"""Who a scam page can pose as: what people call each company, how its real
address ends, and what its pages call it. Only trick.py reads this.

A name is only of use here when it says who somebody is. Many don't: a church,
a battery and a surname can be called RBC, UPS and Norton as well, and an honest
checkout says PayPal in its title. The groups below keep those apart."""

from __future__ import annotations

_MICROSOFT = ("Microsoft", ("microsoft.com", "microsoftonline.com", "live.com"))
_APPLE = ("Apple", ("apple.com", "icloud.com"))
# What people call each company, and how its real address ends. The first ones are
# in urlscan.BRANDS and NAME_ONLY too. Where the ending depends on the country, the
# ones most people here meet. A company with too many of those to name (Mercado
# Libre, TF Bank) isn't here, and then nothing is said about its address.
REAL = {
    "office365": _MICROSOFT, "microsoft": _MICROSOFT, "outlook": _MICROSOFT,
    "sharepoint": ("SharePoint", ("sharepoint.com",)),
    "paypal": ("PayPal", ("paypal.com",)),
    "google": ("Google", ("google.com",)),
    "apple": _APPLE, "icloud": _APPLE,
    "amazon": ("Amazon", ("amazon.com", "amazon.ca")),
    "netflix": ("Netflix", ("netflix.com",)),
    "docusign": ("DocuSign", ("docusign.com", "docusign.net")),
    "dropbox": ("Dropbox", ("dropbox.com",)),
    "linkedin": ("LinkedIn", ("linkedin.com",)),
    "facebook": ("Facebook", ("facebook.com",)),
    "instagram": ("Instagram", ("instagram.com",)),
    "interac": ("Interac", ("interac.ca",)),
    "fedex": ("FedEx", ("fedex.com",)),
    "dhl": ("DHL", ("dhl.com", "dhl.de")),
    "ups": ("UPS", ("ups.com",)),
    "usps": ("USPS", ("usps.com",)),
    "gls": ("GLS", ("gls-group.com", "gls-canada.com", "gls-group.eu")),
    "canadapost": ("Canada Post", ("canadapost.ca", "canadapost-postescanada.ca")),
    "cra": ("the Canada Revenue Agency", ("canada.ca", "cra-arc.gc.ca")),
    "socialsecurity": ("the Social Security Administration", ("ssa.gov",)),
    "govbr": ("the Brazilian government", ("gov.br",)),
    "gouvfr": ("the French government", ("gouv.fr",)),
    "chase": ("Chase", ("chase.com",)),
    "wellsfargo": ("Wells Fargo", ("wellsfargo.com",)),
    "capitalone": ("Capital One", ("capitalone.com", "capitalone.ca")),
    "scotiabank": ("Scotiabank", ("scotiabank.com",)),
    "rbc": ("RBC", ("rbc.com", "rbcroyalbank.com")),
    "td": ("TD", ("td.com", "tdbank.com", "tdcanadatrust.com")),
    "bmo": ("BMO", ("bmo.com",)),
    "cibc": ("CIBC", ("cibc.com",)),
    "nationalbank": ("National Bank", ("nbc.ca", "bnc.ca")),
    "desjardins": ("Desjardins", ("desjardins.com",)),
    "tangerine": ("Tangerine", ("tangerine.ca",)),
    "simplii": ("Simplii", ("simplii.com",)),
    "nubank": ("Nubank", ("nubank.com.br",)),
    "bradesco": ("Bradesco", ("bradesco.com.br",)),
    "easybank": ("easybank", ("easybank.at",)),
    "fidelity": ("Fidelity", ("fidelity.com", "fidelity.ca")),
    "schwab": ("Schwab", ("schwab.com",)),
    "vanguard": ("Vanguard", ("vanguard.com", "vanguard.ca")),
    "407etr": ("407 ETR", ("407etr.com",)),
    "turbotax": ("TurboTax", ("intuit.com", "turbotax.com", "intuit.ca")),
    "quickbooks": ("QuickBooks", ("intuit.com", "quickbooks.com")),
    "intuit": ("Intuit", ("intuit.com",)),
    "geeksquad": ("Geek Squad", ("bestbuy.com", "bestbuy.ca", "geeksquad.com")),
    "coinbase": ("Coinbase", ("coinbase.com",)),
    "binance": ("Binance", ("binance.com", "binance.us")),
    "kraken": ("Kraken", ("kraken.com",)),
    "cryptocom": ("Crypto.com", ("crypto.com",)),
    "metamask": ("MetaMask", ("metamask.io",)),
    "trezor": ("Trezor", ("trezor.io",)),
    "ledger": ("Ledger", ("ledger.com",)),
    "exodus": ("Exodus", ("exodus.com",)),
    "trustwallet": ("Trust Wallet", ("trustwallet.com",)),
    "leap": ("Leap Wallet", ("leapwallet.io",)),
    "ellipal": ("ELLIPAL", ("ellipal.com",)),
    "hodlhodl": ("Hodl Hodl", ("hodlhodl.com",)),
    "itrustcapital": ("iTrustCapital", ("itrustcapital.com",)),
    "steam": ("Steam", ("steampowered.com", "steamcommunity.com")),
    "zoom": ("Zoom", ("zoom.us", "zoom.com")),
    "spotify": ("Spotify", ("spotify.com",)),
    "ebay": ("eBay", ("ebay.com", "ebay.ca")),
    "mcafee": ("McAfee", ("mcafee.com",)),
    "norton": ("Norton", ("norton.com",)),
    "wetransfer": ("WeTransfer", ("wetransfer.com",)),
    "1password": ("1Password", ("1password.com", "1password.ca", "1password.eu")),
    "lastpass": ("LastPass", ("lastpass.com",)),
    "bitwarden": ("Bitwarden", ("bitwarden.com", "bitwarden.eu")),
    "dashlane": ("Dashlane", ("dashlane.com",)),
    "nordpass": ("NordPass", ("nordpass.com",)),
    "keeper": ("Keeper", ("keepersecurity.com",)),
    # Known by what their pages say, not by a name in the address.
    "govuk": ("the UK government", ("gov.uk",)),
    "canada": ("the Canadian government", ("canada.ca", "gc.ca")),
    "australia": ("the Australian government", ("gov.au",)),
    "irs": ("the IRS", ("irs.gov",)),
    # The rest isn't in urlscan. United Kingdom and Ireland:
    "lloydsbank": ("Lloyds Bank", ("lloydsbank.com", "lloydsbank.co.uk")),
    "halifax": ("Halifax", ("halifax.co.uk", "halifax-online.co.uk")),
    "bankofscotland": ("Bank of Scotland", ("bankofscotland.co.uk",)),
    "barclays": ("Barclays", ("barclays.co.uk", "barclays.com")),
    "barclaycard": ("Barclaycard", ("barclaycard.co.uk", "barclaycardus.com")),
    "hsbc": ("HSBC", ("hsbc.com", "hsbc.co.uk")),
    "natwest": ("NatWest", ("natwest.com",)),
    "santander": ("Santander", ("santander.com", "santander.co.uk", "santanderbank.com")),
    "nationwide": ("Nationwide", ("nationwide.com", "nationwide.co.uk")),    # an insurer and a building society
    "monzo": ("Monzo", ("monzo.com",)),
    "revolut": ("Revolut", ("revolut.com",)),
    "royalmail": ("Royal Mail", ("royalmail.com",)),
    "evri": ("Evri", ("evri.com",)),
    "tvlicensing": ("TV Licensing", ("tvlicensing.co.uk",)),
    "anpost": ("An Post", ("anpost.com",)),
    "bankofireland": ("Bank of Ireland", ("bankofireland.com",)),
    # United States:
    "bankofamerica": ("Bank of America", ("bankofamerica.com",)),
    "citibank": ("Citibank", ("citi.com", "citibank.com")),
    "usbank": ("U.S. Bank", ("usbank.com",)),
    "pncbank": ("PNC Bank", ("pnc.com",)),
    "truist": ("Truist", ("truist.com",)),
    "americanexpress": ("American Express", ("americanexpress.com",)),
    "navyfederal": ("Navy Federal", ("navyfederal.org",)),
    "keybank": ("KeyBank", ("key.com",)),
    "mtbank": ("M&T Bank", ("mtb.com",)),
    "regionsbank": ("Regions Bank", ("regions.com",)),
    "usaa": ("USAA", ("usaa.com",)),
    "verizon": ("Verizon", ("verizon.com",)),
    "att": ("AT&T", ("att.com",)),
    "tmobile": ("T-Mobile", ("t-mobile.com",)),
    "xfinity": ("Xfinity", ("xfinity.com",)),
    "yahoo": ("Yahoo", ("yahoo.com",)),
    "aol": ("AOL", ("aol.com",)),
    "whatsapp": ("WhatsApp", ("whatsapp.com",)),
    "adobe": ("Adobe", ("adobe.com",)),
    "onedrive": ("OneDrive", ("onedrive.com", "live.com", "sharepoint.com")),
    "roblox": ("Roblox", ("roblox.com",)),
    "discord": ("Discord", ("discord.com",)),
    "snapchat": ("Snapchat", ("snapchat.com",)),
    "tiktok": ("TikTok", ("tiktok.com",)),
    "twitter": ("Twitter", ("x.com", "twitter.com")),
    "westernunion": ("Western Union", ("westernunion.com",)),
    "moneygram": ("MoneyGram", ("moneygram.com",)),
    "venmo": ("Venmo", ("venmo.com",)),
    "cashapp": ("Cash App", ("cash.app",)),
    "zelle": ("Zelle", ("zelle.com", "zellepay.com")),
    "walmart": ("Walmart", ("walmart.com", "walmart.ca")),
    "costco": ("Costco", ("costco.com", "costco.ca")),
    "airbnb": ("Airbnb", ("airbnb.com", "airbnb.ca")),
    "bookingcom": ("Booking.com", ("booking.com",)),
    "ticketmaster": ("Ticketmaster", ("ticketmaster.com", "ticketmaster.ca")),
    "alibaba": ("Alibaba", ("alibaba.com",)),
    "disneyplus": ("Disney+", ("disneyplus.com",)),
    # Australia and New Zealand:
    "auspost": ("Australia Post", ("auspost.com.au",)),
    "linkt": ("Linkt", ("linkt.com.au",)),
    "commbank": ("CommBank", ("commbank.com.au",)),
    "anz": ("ANZ", ("anz.com", "anz.com.au", "anz.co.nz")),
    "westpac": ("Westpac", ("westpac.com.au", "westpac.co.nz")),
    "telstra": ("Telstra", ("telstra.com", "telstra.com.au")),
    "optus": ("Optus", ("optus.com.au",)),
    "nzpost": ("NZ Post", ("nzpost.co.nz",)),
    "asbbank": ("ASB", ("asb.co.nz",)),
    # Canada:
    "bell": ("Bell", ("bell.ca",)),
    "rogers": ("Rogers", ("rogers.com",)),
    "telus": ("TELUS", ("telus.com",)),
    "fido": ("Fido", ("fido.ca",)),
    "koodo": ("Koodo", ("koodomobile.com",)),
    "virginplus": ("Virgin Plus", ("virginplus.ca",)),
    "videotron": ("Vidéotron", ("videotron.com",)),
    "eqbank": ("EQ Bank", ("eqbank.ca",)),
    "wealthsimple": ("Wealthsimple", ("wealthsimple.com",)),
    "laurentianbank": ("Laurentian Bank", ("laurentianbank.ca", "banquelaurentienne.ca")),
    "atb": ("ATB Financial", ("atb.com",)),
    "purolator": ("Purolator", ("purolator.com",)),
    "intelcom": ("Intelcom", ("intelcom.ca",)),
    "hydroquebec": ("Hydro-Québec", ("hydroquebec.com",)),
}
# These have an address of their own in many countries. The first one above is the
# one for everybody, the second an example.
BY_COUNTRY = frozenset(("amazon", "ebay", "walmart", "costco", "airbnb", "ticketmaster", "capitalone", "fidelity", "vanguard",
                        "santander", "hsbc", "dhl", "gls", "binance"))
# What pages and messages call them, on top of copied_page.DISPLAY_NAMES.
MORE_NAMES = {
    "microsoft": ("Microsoft account",), "google": ("Google Accounts",),
    "usps": ("USPS", "United States Postal Service"), "socialsecurity": ("Social Security Administration",),
    "rbc": ("Royal Bank of Canada",), "bmo": ("Bank of Montreal",), "gls": ("GLS",),
    "capitalone": ("Capital One",), "turbotax": ("TurboTax",), "quickbooks": ("QuickBooks",),
    "geeksquad": ("Geek Squad",), "binance": ("Binance",), "metamask": ("MetaMask",), "trezor": ("Trezor",),
    "trustwallet": ("Trust Wallet",), "ledger": ("Ledger Live", "Ledger Wallet"), "exodus": ("Exodus Wallet",),
    "spotify": ("Spotify",), "ebay": ("eBay",), "mcafee": ("McAfee",), "norton": ("Norton", "Norton LifeLock"),
    "fidelity": ("Fidelity Investments",), "schwab": ("Charles Schwab",), "chase": ("chase.com",),
    "steam": ("Steam Community", "Steam Support"), "zoom": ("Zoom",),
    "wetransfer": ("WeTransfer",), "govuk": ("GOV.UK", "HM Revenue & Customs", "HM Revenue and Customs", "HMRC"),
    "canada": ("Government of Canada", "Service Canada"), "australia": ("myGov", "Australian Taxation Office"),
    "irs": ("IRS", "Internal Revenue Service"),
    "lloydsbank": ("Lloyds Bank",), "halifax": ("Halifax Bank",), "bankofscotland": ("Bank of Scotland",),
    "barclays": ("Barclays",), "barclaycard": ("Barclaycard",), "hsbc": ("HSBC",), "natwest": ("NatWest",),
    "santander": ("Santander",), "nationwide": ("Nationwide Building Society",), "monzo": ("Monzo",),
    "revolut": ("Revolut",), "royalmail": ("Royal Mail",), "evri": ("Evri",), "tvlicensing": ("TV Licensing",),
    "anpost": ("An Post",), "bankofireland": ("Bank of Ireland",), "bankofamerica": ("Bank of America",),
    "citibank": ("Citibank",), "usbank": ("U.S. Bank", "USBank"), "pncbank": ("PNC Bank",), "truist": ("Truist",),
    "americanexpress": ("American Express",), "navyfederal": ("Navy Federal", "Navy Federal Credit Union"),
    "keybank": ("KeyBank",), "mtbank": ("M&T Bank",), "regionsbank": ("Regions Bank",), "usaa": ("USAA",),
    "verizon": ("Verizon",), "att": ("AT&T", "myAT&T"), "tmobile": ("T-Mobile",), "xfinity": ("Xfinity",),
    "yahoo": ("Yahoo", "Yahoo!"), "aol": ("AOL", "AOL Mail"), "whatsapp": ("WhatsApp",),
    "adobe": ("Adobe Document Cloud", "Adobe Cloud", "Adobe PDF", "Adobe Acrobat", "Adobe Sign", "Adobe ID"),
    "onedrive": ("OneDrive", "One Drive"), "roblox": ("Roblox",), "discord": ("Discord",), "snapchat": ("Snapchat",),
    "tiktok": ("TikTok",), "twitter": ("Twitter",), "westernunion": ("Western Union",), "moneygram": ("MoneyGram",),
    "venmo": ("Venmo",), "cashapp": ("Cash App",), "zelle": ("Zelle",), "walmart": ("Walmart",), "costco": ("Costco",),
    "airbnb": ("Airbnb",), "bookingcom": ("Booking.com",), "ticketmaster": ("Ticketmaster",),
    "alibaba": ("Alibaba.com", "Alibaba"), "disneyplus": ("Disney+", "Disney Plus"),
    "auspost": ("Australia Post", "AusPost"), "linkt": ("Linkt",), "commbank": ("CommBank", "Commonwealth Bank of Australia"),
    "anz": ("ANZ",), "westpac": ("Westpac",), "telstra": ("Telstra",), "optus": ("Optus",), "nzpost": ("NZ Post",),
    "asbbank": ("ASB Bank",), "bell": ("MyBell", "Bell Canada"), "rogers": ("MyRogers",), "telus": ("TELUS",),
    "fido": ("Fido",), "koodo": ("Koodo",), "virginplus": ("Virgin Plus",), "videotron": ("Vidéotron", "Videotron"),
    "eqbank": ("EQ Bank",), "wealthsimple": ("Wealthsimple",), "laurentianbank": ("Laurentian Bank", "Banque Laurentienne"),
    "atb": ("ATB Financial",), "purolator": ("Purolator",), "intelcom": ("Intelcom",),
    "hydroquebec": ("Hydro-Québec", "Hydro-Quebec"), "sharepoint": ("SharePoint",), "intuit": ("Intuit",),
    "nubank": ("Nubank",), "bradesco": ("Bradesco",), "easybank": ("easybank",), "vanguard": ("Vanguard",),
    "cryptocom": ("Crypto.com",), "leap": ("Leap Wallet",), "ellipal": ("ELLIPAL",), "hodlhodl": ("Hodl Hodl",),
    "itrustcapital": ("iTrustCapital",),
}
# Everyday words and surnames in a message, so only a page's title may use them.
TITLE_NAMES = {
    "chase": ("Chase",), "td": ("TD",), "citibank": ("Citi",), "halifax": ("Halifax",), "nationwide": ("Nationwide",),
    "steam": ("Steam",),
}
# How a name can be written in an address, next to its key and the name above.
ADDRESS_NAMES = {
    "canadapost": ("postescanada",), "lloydsbank": ("lloyds",), "americanexpress": ("amex",), "citibank": ("citi",),
    "govuk": ("hmrc",), "pncbank": ("pnc",), "bookingcom": ("booking",), "att": ("myatt",),
    "nationalbank": ("banquenationale",), "apple": ("appleid",), "rbc": ("royalbank", "rbcroyalbank"),
    "td": ("tdbank", "tdcanadatrust"), "irs": ("internalrevenueservice",),
}
# Nothing is said about these for the name in an address alone. They have many addresses of their own.
NOT_BY_ADDRESS = frozenset(("canada", "australia", "govuk", "govbr", "gouvfr", "gls", "disneyplus", "alibaba", "1password", "407etr"))
# The same company under several names.
FAMILIES = tuple(map(frozenset, (
    ("office365", "microsoft", "outlook", "sharepoint", "onedrive"), ("apple", "icloud"), ("turbotax", "quickbooks", "intuit"),
    ("barclays", "barclaycard"), ("canada", "cra"), ("halifax", "bankofscotland", "lloydsbank"))))
# More addresses of their own, so nothing on them is ever circled.
OWN_SITES = frozenset("""
    365online.com accountonline.com acrobat.com adobelogin.com adobesign.com aexp.com alibabacloud.com amazon.work
    amazonservices.com amazonwebservices.com amex.com android.com appleid.com att.net attwatchtv.com audible.com
    azure.com bankofamerica.com.mx barclays.net barclaysus.com bbt.com behance.net bell.net bigpond.com bmoharris.com
    bofa.com boi.com braintreegateway.com capital.one capitalone360.com capitaloneshopping.com citibankonline.com
    citicards.com comcast.com comcast.net costcobusinessdelivery.com costcotravel.com creditkarma.com currently.com
    dhlparcel.nl directv.com discord.gg discordapp.com disney.com dropboxforum.com echosign.com epost.ca fios.com
    google.cc google.cf google.ga google.ml google.tk googledrive.com googlemail.com hellosign.com hotmail.com hsbc.ca
    hsbcnet.com hulu.com jpmorgan.com jpmorganchase.com livenation.com lloydsbankinggroup.com membershiprewards.com
    messenger.com meta.com mint.com msn.com netbank.com.au nfcu.org nwolb.com oculus.com openbank.es optusnet.com.au
    paypal-community.com paypalobjects.com permanenttsb.ie rbsdigital.com revolut.me rogersbank.com royalmailgroup.com
    santanderconsumerusa.com scotiaonline.com signin.aws skype.com spotify.link sprint.com square.com squareup.com
    steamgames.com suntrust.com symantec.com tdameritrade.com tdassurance.com telus.net tmobile.com twitch.tv
    ulsterbank.ie upsers.com usbankreliacard.com valvesoftware.com verizonbusiness.com verizonwireless.com
    videotron.ca westpacgroup.com.au wf.com whatsapp.net whatsappbusiness.com windows.com withgoogle.com workplace.com
    xbox.com xfinitymobile.com xoom.com ymail.com zoomgov.com
    """.split())

_BANK = frozenset("bank banking banque bancaire mortgage mortgages loan loans investing investments".split())
_PARCEL = frozenset("tracking track package packages parcel parcels colis suivi deliver delivery redelivery livraison "
                    "shipment shipments postal express customs".split())
_TAX = frozenset("tax taxes refund refunds rebate stimulus".split())
_ANTIVIRUS = frozenset(("antivirus", "lifelock"))
# Names that others have too: a church, a battery, a surname. A title with one of
# these also has to say the trade: "RBC Online Banking", not "RBC Member Login".
SHARED = {
    **dict.fromkeys(("RBC", "BMO", "CIBC", "TD", "EasyWeb", "HSBC", "ANZ", "USAA", "Chase", "Citi", "Halifax",
                     "Nationwide", "Santander", "Vanguard"), _BANK),
    "Desjardins": _BANK | {"accèsd", "accesd", "caisse", "caisses"},
    **dict.fromkeys(("UPS", "USPS", "DHL", "GLS"), _PARCEL), **dict.fromkeys(("IRS", "HMRC"), _TAX),
    **dict.fromkeys(("Norton", "McAfee"), _ANTIVIRUS), "AOL": frozenset(("mail",)),
    "myGov": _TAX | {"australia", "australian", "centrelink", "medicare"},
    "Fido": frozenset(), "Steam": frozenset(), "Discord": frozenset(),
}
# Ordinary words when they aren't written exactly like this.
EXACT = frozenset(("An Post", "Cash App", "Royal Mail", "Bell Canada", "Service Canada", "One Drive", "Trust Wallet"))
# The maker's name is on a company's own sign-in page as well.
TOOLS = frozenset(("office365", "microsoft", "outlook", "sharepoint", "onedrive", "google", "dropbox", "docusign", "zoom",
                   "adobe", "wetransfer", "quickbooks", "turbotax", "intuit", "bitwarden"))
# But these are only the title of that company's own page.
THEIR_OWN_TITLE = frozenset(("Microsoft account", "Google Accounts", "Gmail"))
# Everyday words and surnames, also in an address: "chase-miller.xyz".
EVERYDAY = frozenset((
    "apple", "amazon", "chase", "ups", "steam", "norton", "mcafee", "ledger", "kraken", "exodus", "leap", "keeper", "fidelity",
    "vanguard", "schwab", "desjardins", "tangerine", "zoom", "bell", "rogers", "fido", "santander", "halifax", "nationwide", "td",
    "att", "citibank", "bookingcom", "disneyplus", "discord", "interac", "intuit", "gls", "irs", "cra", "rbc", "bmo", "anz", "aol",
    "atb", "linkt", "yahoo", "zelle", "xfinity", "telus", "cashapp", "nationalbank", "outlook"))
# Honest shops and clubs have a page or a checkout with such a name in its title.
ON_HONEST_PAGES = frozenset((
    "paypal", "interac", "apple", "icloud", "amazon", "americanexpress", "zelle", "venmo", "cashapp", "westernunion",
    "moneygram", "coinbase", "binance", "cryptocom", "facebook", "instagram", "linkedin", "twitter", "tiktok", "whatsapp",
    "snapchat", "discord", "spotify", "ebay", "steam", "airbnb", "bookingcom", "ticketmaster", "alibaba", "roblox",
    "yahoo", "walmart", "costco"))

# Words in a page's title or address that say what it is for, not whose it is.
SIGN_IN = frozenset("""
    log login logon sign signin signon connexion connecter connectez identifiez einloggen anmelden anmeldung inloggen
    aanmelden iniciar iniciando sesión sesion acceder acceso entrar entre ingresar accedi masuk zaloguj
    """.split())
# No checkout asks for these.
ALARM = frozenset("""
    alert deposit accept claim limited lock locked reactivate reactivation recover recovery refund refunds resolution restore
    restricted suspended suspension unlock unusual validate validation verification verified verify vérification
    """.split())
CHECKOUT = frozenset("""
    bill billing card cards checkout credit debit donate donation fee fees invoice invoices merchant order orders pay
    paiement payer payment payments
    """.split())
PLAIN = SIGN_IN | ALARM | CHECKOUT | _BANK | _PARCEL | _TAX | _ANTIVIRUS | SHARED["Desjardins"] | SHARED["myGov"] | frozenset("""
    a an and at by for in is it my of off on or our out the to up us we you your
    access account accounts action activity address alerts app area authentication authenticate
    benefit benefits bills business center centre check checking claims client code
    complete confirm confirmation continue customer customers data details
    document documents due duties duty e enter error failed file files fine form free funds get government help
    home id identification identity inbox info information insurance international limited loading
    mail mailbox manage member members membership message messages missed mobile money more national new next
    notice notification number official online open overdue page parking
    password pdf penalty pending personal personalbanking please plus portal post profile program protection questions receipt receive
    redirect redirecting register registration renew renewal required reschedule reset
    results return returns review reward rewards safe safety savings schedule scheduled secure
    secured security send service services session settings ship shipping sso signup site smart
    statement status step submit subscription support system ticket transfer transfers uk
    unpaid update updated updates upgrade usa user view
    wait wallet web website welcome www com ca org net http https canada canadian france english français francais
    accueil adresse compte confirmer de des du en espace et frais gouvernement la le les
    mon poste remboursement se securite sécurité un une valider votre vous à
    application auto cloud drive movie movies series shows suspicious tv watch
    oder neu konto bij su cuenta tu el em ou conta a si do bienvenue bienvenido
    """.split())

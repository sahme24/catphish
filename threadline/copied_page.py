"""Signs that a landing page is a copy of a real company's page.

A phishing kit is usually a saved copy of a bank's or a service's sign-in
page, put on another site. Copies give themselves away in a few ways that a
real page never shows:

1. the sign-in form sends what you type to a different site, or to an email
   address, a script or nowhere, instead of to the site you are on;
2. the logo, the tab icon and the styles still load from the real company's
   site, because the copy points at them instead of hosting its own;
3. the tab title or the logo names a company whose site this is not;
4. small tricks that stop people looking closer: right-click turned off, the
   address shown under a link rewritten, a pop-up window on load.

Each of these has innocent causes on its own (a shop's login that posts to
its software provider, a recipe site that blocks right-click), so one weak
sign never makes a page suspicious by itself. The points here are added to
the sandbox score in sandbox._score, where only combinations reach the
"suspicious" band.

Everything here is pure except PAGE_SCRIPT, which the browser worker runs
once in the landed page. That script only reads the page: it clicks nothing,
dispatches no events and changes nothing.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from .urlscan import BRANDS, NAME_ONLY, _registered_domain, _safe_urlparse

# The names people see for each brand in urlscan.BRANDS and NAME_ONLY.
# Matched with their capital letters, as whole words, so "apple pie" is not
# taken for the company. Names that are ordinary words or sit inside other
# banks' names ("Apple Federal Credit Union", "Royal Bank of Scotland",
# "First National Bank") are only matched in a longer, distinctive form.
DISPLAY_NAMES: dict[str, tuple[str, ...]] = {
    "office365": ("Office 365", "Microsoft 365"),
    "microsoft": ("Microsoft",),
    "outlook": ("Outlook Web App", "Outlook.com", "Microsoft Outlook"),
    "paypal": ("PayPal",),
    "google": ("Google", "Gmail"),
    "apple": ("Apple ID", "iCloud"),
    "amazon": ("Amazon",),
    "netflix": ("Netflix",),
    "docusign": ("DocuSign",),
    "dropbox": ("Dropbox",),
    "linkedin": ("LinkedIn",),
    "facebook": ("Facebook",),
    "instagram": ("Instagram",),
    "interac": ("Interac",),
    "fedex": ("FedEx",),
    "dhl": ("DHL",),
    "ups": ("UPS",),
    "canadapost": ("Canada Post", "Postes Canada"),
    "cra": ("Canada Revenue Agency", "CRA My Account"),
    "chase": ("Chase Online", "Chase Bank", "JPMorgan Chase"),
    "wellsfargo": ("Wells Fargo",),
    "scotiabank": ("Scotiabank",),
    "coinbase": ("Coinbase",),
    "407etr": ("407 ETR",),
    "rbc": ("RBC", "RBC Royal Bank"),
    "td": ("TD Bank", "TD Canada Trust", "EasyWeb"),
    "bmo": ("BMO",),
    "cibc": ("CIBC",),
    "nationalbank": ("National Bank of Canada",),
    "desjardins": ("Desjardins",),
    "tangerine": ("Tangerine Bank",),
    "simplii": ("Simplii",),
    "1password": ("1Password",),
    "lastpass": ("LastPass",),
    "bitwarden": ("Bitwarden",),
    "dashlane": ("Dashlane",),
    "nordpass": ("NordPass",),
    "keeper": ("Keeper Security",),
}


def _domain_table() -> dict[str, str]:
    table: dict[str, str] = {}
    for names in (BRANDS, NAME_ONLY):
        for brand, domains in names.items():
            for domain in domains:
                table.setdefault(domain, brand)
    return table


# Every real brand domain, mapped to its brand. Tests swap in an invented
# brand here, so no test ever names a real company's site.
BRAND_DOMAINS: dict[str, str] = _domain_table()

# Words that may follow a brand's name in a real title of its own ("PayPal
# Login", "Scotiabank Online Banking"). Any other capitalised word after it
# makes it part of a different name ("Apple Federal Credit Union").
_TITLE_WORDS = frozenset({
    "Account", "Accounts", "Banking", "Business", "Canada", "Center", "Centre",
    "Customer", "Help", "Home", "ID", "Inc", "Log", "Login", "Logon", "Mail",
    "Member", "Message", "Online", "Pay", "Personal", "Secure", "Security",
    "Service", "Services", "Sign", "Support", "Verification", "Verify", "Wallet",
    "Web"})
_NEXT_WORD = r"\s+(?:of\s+|and\s+|&\s+)?([A-Z][\w'.-]*)"
# A web-address ending or a possessive straight after the name keeps it part
# of a longer name: "Amazon.ca Rewards Mastercard", "Amazon's Store Card".
_JOINED = r"(?:\.[a-z]{2,6})+|'s\b"

# A brand named after "with" is a sign-in button ("Sign in with Google",
# "Pay with PayPal"), which a real shop's page may well carry.
_WITH = r"(?i)\b(?:with|via|using|avec)\s*$"

# What counts as a page's own look: pictures, the tab icon and styles.
# Scripts are counted in the share but are never enough by themselves: real
# pages load a payment button or a robot check from a brand's own site.
VISUAL = ("image", "icon", "css")
ASSET_KINDS = (*VISUAL, "script")

_MAX_FORMS = 5
_MAX_BRAND_ASSETS = 30
_MAX_HOST = 120

# Points for each sign. The page is "suspicious" from 25 and "malicious"
# from 55 (sandbox._score). The only sign that gets there alone is a page
# that asks for a password while wearing a brand's look from its real site.
FORM_ELSEWHERE = 15  # only beside a brand sign: shops sign in on their vendor's site
FORM_EMAIL = 20      # no real site emails your password anywhere
FORM_DATA = 20       # a data: address hides where the form goes
FORM_BLANK = 8       # goes nowhere: a script takes what you typed
FORM_SCRIPT = 5      # common on real pages too
BRAND_ASSETS = 25
BRAND_ASSETS_ONLY = 15
BRAND_NAMED = 20     # only with a sign-in form, or with the brand's assets
# Weak signs stay under 10, so one of them beside a robot check's frame
# (15 in sandbox._score) still stays under 25.
TRICK = {"right_click": 5, "status_bar": 8, "popup": 8}

# Sign-in services and online-banking platforms that real sites hand their
# login form to. A form sending there is never counted as "another site".
SIGN_IN_SERVICES = (
    "okta.com", "oktapreview.com", "okta-emea.com", "auth0.com", "onelogin.com",
    "pingidentity.com", "pingone.com", "duosecurity.com", "jumpcloud.com",
    "microsoftonline.com", "b2clogin.com", "live.com", "accounts.google.com",
    "appleid.apple.com", "amazoncognito.com", "q2ebanking.com", "fiservapps.com",
    "digitalinsight.com", "alkamitech.com", "jackhenry.com", "banno.com")

TRICK_WORDS = {
    "right_click": "turns off right-click, so the page is harder to look into",
    "status_bar": "rewrites the address shown when you point at a link",
    "popup": "opens a pop-up window by itself as soon as it loads",
}

# Read once in the landed page by the browser worker. Read-only: it never
# clicks, types, dispatches an event or changes the page. A page can lie to
# it, but only to look cleaner, which it could do by hiding its form anyway.
PAGE_SCRIPT = r"""() => {
  const attr = (el, name) => { try { return String(el.getAttribute(name) || ""); } catch (e) { return ""; } };
  const out = {forms: [], assets: [], logos: [], rightClick: false, statusBar: false};
  try {
    for (const form of Array.from(document.querySelectorAll("form")).slice(0, 20)) {
      const raw = form.hasAttribute("action") ? attr(form, "action").trim() : "";
      let target = "";
      if (raw !== "") {
        try { target = new URL(raw, document.baseURI).href; } catch (e) { target = "bad:"; }
      }
      const fields = Array.from(form.querySelectorAll("input")).slice(0, 40).map(
        (i) => ["type", "name", "id", "placeholder", "autocomplete"].map((k) => attr(i, k)));
      out.forms.push({target: target.slice(0, 300), fields: fields});
    }
  } catch (e) {}
  const add = (kind, url) => {
    if (out.assets.length < 200 && typeof url === "string" && /^https?:/i.test(url))
      out.assets.push([kind, url.slice(0, 300)]);
  };
  try {
    for (const img of Array.from(document.images).slice(0, 150)) {
      const r = img.getBoundingClientRect();
      const tiny = (name) => /^\s*[0-2](?:\.\d*)?(?:px)?\s*$/i.test(attr(img, name));
      // A tracking pixel or a hidden image, loaded or not, is not part of how
      // the page looks.
      if (r.width <= 2 || r.height <= 2 || tiny("width") || tiny("height")) continue;
      const src = img.currentSrc || img.src;
      add("image", src);
      const words = [attr(img, "alt"), src, attr(img, "class"), attr(img, "id")].join(" ");
      if (out.logos.length < 10 && /logo/i.test(words) && r.width >= 60
          && r.top + window.scrollY < 400)
        out.logos.push(attr(img, "alt").slice(0, 100));
    }
    for (const link of Array.from(document.querySelectorAll("link[href]")).slice(0, 60)) {
      const rel = attr(link, "rel").toLowerCase().split(/\s+/);
      if (rel.some((r) => r.endsWith("icon"))) add("icon", link.href);
      else if (rel.includes("stylesheet")) add("css", link.href);
    }
    for (const script of Array.from(document.querySelectorAll("script[src]")).slice(0, 60))
      add("script", script.src);
  } catch (e) {}
  try {
    const inline = Array.from(document.querySelectorAll("script:not([src])")).slice(0, 30)
      .map((s) => String(s.textContent || "").slice(0, 20000)).join("\n");
    const handlers = [document.documentElement, document.body].filter(Boolean)
      .map((el) => attr(el, "oncontextmenu")).join(" ");
    out.rightClick = /return\s+false|preventDefault/.test(handlers)
      || /contextmenu[\s\S]{0,200}?(?:preventDefault|return\s+false)/i.test(inline);
    const hover = Array.from(document.querySelectorAll("a[onmouseover], a[onmouseout]")).slice(0, 50)
      .map((a) => attr(a, "onmouseover") + " " + attr(a, "onmouseout")).join(" ");
    out.statusBar = /window\.status|\bstatus\s*=|\.href\s*=/.test(hover)
      || /window\.status\s*=/.test(inline);
  } catch (e) {}
  return out;
}"""


def brand_of(host: str) -> str:
    """The brand whose real site `host` is on, or ""."""
    host = (host or "").lower().rstrip(".")
    for domain, brand in BRAND_DOMAINS.items():
        if host == domain or host.endswith("." + domain):
            return brand
    return ""


def display_name(brand: str) -> str:
    names = DISPLAY_NAMES.get(brand)
    return names[0] if names else brand


def says_name(text: str, name: str) -> bool:
    """Whether `text` names this company, and not only as "sign in with X" or
    as part of a longer name ("Apple Federal Credit Union")."""
    for match in re.finditer(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", text):
        if re.search(_WITH, text[:match.start()]):
            continue
        rest = text[match.end():]
        joined = re.match(_JOINED, rest)
        after = re.match(_NEXT_WORD, rest[joined.end():] if joined else rest)
        if after and (after.group(1) not in _TITLE_WORDS
                      or after.group(0).split()[0] in ("of", "and", "&")):
            continue
        return True
    return False


def named_brand(text: str) -> str:
    """The first brand named in `text`, or ""."""
    if type(text) is not str:
        return ""
    known = set(BRAND_DOMAINS.values())
    return next((brand for brand, names in DISPLAY_NAMES.items() if brand in known
                 and any(says_name(text, name) for name in names)), "")


def form_target(target: str, page_host: str) -> str:
    """Where a form sends what is typed, in short form: "" for the page's own
    site, "javascript:", "about:", "data:", "mailto:" or "bad:" for the odd
    handlers, otherwise the other site's host name."""
    if type(target) is not str or target == "":
        return ""
    scheme = target.split(":", 1)[0].lower()
    if scheme in ("javascript", "about", "data", "mailto", "bad"):
        return scheme + ":"
    if scheme not in ("http", "https"):
        return "bad:"
    host = (_safe_urlparse(target).hostname or "").lower()[:_MAX_HOST]
    if host == "" or _registered_domain(host) == _registered_domain(page_host):
        return ""
    return host


def read_page(raw, title: str, page_url: str,
              credentials_in: Callable[[list], bool]) -> dict:
    """The result fields from what PAGE_SCRIPT returned.

    raw             PAGE_SCRIPT's return value (untrusted: the page can alter it)
    title           the page's title
    page_url        the address the page is on
    credentials_in  tells from a list of input attribute lists whether
                    they collect a password, a card or the like
    """
    out = {"form_targets": [], "asset_count": 0, "brand_assets": [],
           "brand_named": [], "inspection_tricks": []}
    raw = raw if type(raw) is dict else {}
    page_host = (_safe_urlparse(page_url).hostname or "").lower()
    page_domain = _registered_domain(page_host)

    forms = raw.get("forms") if type(raw.get("forms")) is list else []
    for form in forms[:20]:
        if type(form) is not dict or type(form.get("fields")) is not list:
            continue
        fields = [f for f in form["fields"][:40]
                  if type(f) is list and all(type(v) is str for v in f)]
        if not credentials_in(fields):
            continue
        where = form_target(str(form.get("target") or "")[:300], page_host)
        if where not in out["form_targets"] and len(out["form_targets"]) < _MAX_FORMS:
            out["form_targets"].append(where)

    assets = raw.get("assets") if type(raw.get("assets")) is list else []
    for item in assets[:200]:
        if type(item) is not list or len(item) != 2 or item[0] not in ASSET_KINDS:
            continue
        if type(item[1]) is not str:
            continue
        host = (_safe_urlparse(item[1]).hostname or "").lower()[:_MAX_HOST]
        if host == "":
            continue
        out["asset_count"] += 1
        if (brand_of(host) and _registered_domain(host) != page_domain
                and len(out["brand_assets"]) < _MAX_BRAND_ASSETS):
            out["brand_assets"].append(item[0] + " " + host)

    brand = named_brand(str(title or "")[:300])
    if brand:
        out["brand_named"].append("title " + brand)
    logos = raw.get("logos") if type(raw.get("logos")) is list else []
    for alt in logos[:10]:
        brand = named_brand(alt[:100]) if type(alt) is str else ""
        if brand and "logo " + brand not in out["brand_named"]:
            out["brand_named"].append("logo " + brand)
            break

    if raw.get("rightClick") is True:
        out["inspection_tricks"].append("right_click")
    if raw.get("statusBar") is True:
        out["inspection_tricks"].append("status_bar")
    return out


def _copied_brand(result: dict, page_brand: str) -> tuple[str, list[str]]:
    """The brand whose look the page borrows from its real site, and from
    which hosts, or ("", [])."""
    if page_brand:
        return "", []    # brands share files between their own sites
    every: dict[str, int] = {}
    looks: dict[str, list[str]] = {}
    for item in result.get("brand_assets") or []:
        kind, _, host = str(item).partition(" ")
        brand = brand_of(host)
        if not brand:
            continue
        every[brand] = every.get(brand, 0) + 1
        if kind in VISUAL:
            looks.setdefault(brand, []).append(host)
    total = max(int(result.get("asset_count") or 0), 1)
    for brand, hosts in looks.items():
        # Most of the page's look, or two of its pictures, icon or styles
        # making up a quarter of everything it loads.
        if len(hosts) >= 3 or (len(hosts) >= 2 and every[brand] * 4 >= total):
            return brand, list(dict.fromkeys(hosts))
    return "", []


def _sign_in_service(host: str) -> bool:
    return any(host == d or host.endswith("." + d) for d in SIGN_IN_SERVICES)


def signs(result: dict) -> list[tuple[str, int]]:
    """The copied-page signs that fired on a sandbox result, as
    (plain words, points). Empty when nothing fired."""
    if type(result) is not dict:
        raise ValueError("result must be a sandbox result dict")
    final_host = (_safe_urlparse(str(result.get("final_url") or result.get("url") or ""))
                  .hostname or "").lower()
    landed_on = str(result.get("landed_on") or "") or _registered_domain(final_host)
    page_brand = brand_of(final_host) or brand_of(landed_on)
    creds = bool(result.get("has_password_field")) or bool(result.get("credential_fields"))
    found: list[tuple[str, int]] = []

    named, place = "", ""
    for item in [] if page_brand else result.get("brand_named") or []:
        where, _, brand = str(item).partition(" ")
        if brand:
            named, place = brand, ("tab title" if where == "title" else "logo")
            break
    copied, hosts = _copied_brand(result, page_brand)
    if copied:
        # Without a form or the brand's name it may be a page about the brand.
        weight = BRAND_ASSETS if creds or named == copied else BRAND_ASSETS_ONLY
        found.append((f"it shows {display_name(copied)}'s own logo, pictures or styles "
                      f"straight from {', '.join(hosts[:2])}, but the page is on "
                      f"{landed_on}", weight))

    brand_sign = bool(copied) or bool(named and creds)
    for where in result.get("form_targets") or []:
        if where == "mailto:":
            found.append(("its sign-in form sends what you type by email", FORM_EMAIL))
        elif where == "data:":
            found.append(("its sign-in form sends what you type to a hidden data: "
                          "address", FORM_DATA))
        elif where == "about:":
            found.append(("its sign-in form goes nowhere, so a script takes what you "
                          "type", FORM_BLANK))
        elif where == "javascript:":
            found.append(("its sign-in form is handled by a script instead of an "
                          "address", FORM_SCRIPT))
        elif where and where != "bad:" and brand_sign and not _sign_in_service(where):
            # Alone this is a shop using its software vendor's sign-in.
            found.append((f"its sign-in form sends what you type to another site, {where}",
                          FORM_ELSEWHERE))

    if named and (creds or copied == named):
        verb = "asks for a password or card" if creds else "copies its look"
        found.append((f"its {place} says {display_name(named)} and it {verb}, "
                      f"but it isn't on {display_name(named)}'s site", BRAND_NAMED))

    # Tricks only count on a page that collects details or poses as a brand:
    # elsewhere they are just an annoying website.
    if creds or copied:
        for trick in result.get("inspection_tricks") or []:
            if trick in TRICK:
                found.append((TRICK_WORDS[trick], TRICK[trick]))
    return found


def brand_in_signs(result: dict) -> str:
    """The display name of the brand a page imitates, when a sign says so."""
    final_host = (_safe_urlparse(str(result.get("final_url") or "")).hostname or "").lower()
    if brand_of(final_host):
        return ""
    copied, _ = _copied_brand(result, "")
    if copied:
        return display_name(copied)
    if result.get("has_password_field") or result.get("credential_fields"):
        for item in result.get("brand_named") or []:
            brand = str(item).partition(" ")[2]
            if brand:
                return display_name(brand)
    return ""

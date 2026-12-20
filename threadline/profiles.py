"""Who the sandbox pretends to be when it opens a link.

Phishing kits "cloak": they show the real credential page only to visitors
who look like victims, and a harmless page, a 404 or a redirect to a big
search engine to anything that looks like a scanner. The cheap tells they
check are the User-Agent and the sec-ch-ua headers (desktop or phone, and
"HeadlessChrome"), navigator.webdriver, the screen size and touch support, the
language and time zone, and the Referer. A visit profile sets all of those to
one consistent, ordinary-looking person.

Deliberately modest: no stealth plugin, no canvas or WebGL spoofing, no
fingerprint randomisation. Those are an arms race this project can't win
and they add heavy dependencies. The point is only to stop failing the
checks that every kit runs, so a scan isn't fooled by the most basic cloak.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class VisitProfile:
    """One consistent set of browser settings for a visit."""
    name: str                 # "desktop" or "mobile"; shown in results
    description: str          # plain words for findings and the AI brief
    user_agent: str
    width: int
    height: int
    device_scale_factor: float
    is_mobile: bool
    has_touch: bool
    platform: str             # navigator.platform the UA implies
    vendor: str               # navigator.vendor the UA implies
    client_hints: bool        # False for Safari, which has no userAgentData


# The version of the Chromium we run, so every place that names it agrees.
# tests/test_visitor_browser.py says so when a Playwright update changes it.
CHROME_FULL = "160.0.8195.19"
CHROME = CHROME_FULL.split(".")[0]
# The names Chrome gives itself in that version, in its order. The test in
# tests/test_visitor_browser.py compares them with the browser we run.
BRANDS = [{"brand": "Chromium", "version": CHROME},
          {"brand": "Google Chrome", "version": CHROME},
          {"brand": "Not)A;Brand", "version": "99"}]

# An ordinary Windows Chrome. No "HeadlessChrome": headless Chromium puts that
# word in its default UA, and it's the first thing a kit looks for.
DESKTOP = VisitProfile(
    name="desktop",
    description="a desktop browser",
    user_agent=("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/" + CHROME + ".0.0.0 Safari/537.36"),
    width=1366, height=768, device_scale_factor=1.0,
    is_mobile=False, has_touch=False,
    platform="Win32", vendor="Google Inc.", client_hints=True,
)

# An iPhone running Safari, the phone a scam text is most often opened on.
# Many SMS kits refuse desktops outright ("open this on your phone").
MOBILE = VisitProfile(
    name="mobile",
    description="a phone",
    user_agent=("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) "
                "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 "
                "Mobile/15E148 Safari/604.1"),
    width=390, height=844, device_scale_factor=3.0,
    is_mobile=True, has_touch=True,
    platform="iPhone", vendor="Apple Computer, Inc.", client_hints=False,
)

PROFILES = {"desktop": DESKTOP, "mobile": MOBILE}

# Language and time zone must agree with each other and, when a proxy is
# used, with where the proxy's addresses are. A US time zone on a UK
# residential IP is itself a tell, so both can be set to match the proxy.
_DEFAULT_LOCALE = "en-US"
_DEFAULT_TIMEZONE = "America/New_York"

# Where an email link is usually clicked from. A kit that only serves victims
# arriving from webmail sees a plausible origin; an SMS link is opened by the
# messaging app, which sends no Referer at all.
_EMAIL_REFERER = "https://mail.google.com/"


def locale() -> str:
    value = os.environ.get("REPORTIT_SANDBOX_LOCALE", "").strip()
    if value == "":
        return _DEFAULT_LOCALE
    return value


def timezone_id() -> str:
    value = os.environ.get("REPORTIT_SANDBOX_TIMEZONE", "").strip()
    if value == "":
        return _DEFAULT_TIMEZONE
    return value


def accept_language(loc: str) -> str:
    """The Accept-Language a browser set to `loc` sends, e.g. "en-US,en;q=0.9"."""
    if type(loc) is not str or loc == "":
        raise ValueError("locale must be a non-empty string")
    base = loc.split("-")[0]
    if base == loc:
        return loc
    return loc + "," + base + ";q=0.9"


def for_kind(kind: str) -> VisitProfile:
    """The profile a real recipient of this kind of message would have:
    a phone for a text message, a desktop browser for an email."""
    if kind == "sms":
        return MOBILE
    return DESKTOP


def other(profile: VisitProfile) -> VisitProfile:
    """The opposite device class, for a second look at the same link."""
    if profile.name == "mobile":
        return DESKTOP
    return MOBILE


def referer_for(kind: str) -> str:
    """A plausible Referer for the first navigation, or "" to send none."""
    if kind == "email":
        return _EMAIL_REFERER
    return ""


def context_options(profile: VisitProfile) -> dict:
    """Keyword arguments for Playwright's browser.new_context()."""
    if type(profile) is not VisitProfile:
        raise ValueError("profile must be a VisitProfile")
    loc = locale()
    return {
        "user_agent": profile.user_agent,
        "viewport": {"width": profile.width, "height": profile.height},
        "screen": {"width": profile.width, "height": profile.height},
        "device_scale_factor": profile.device_scale_factor,
        "is_mobile": profile.is_mobile,
        "has_touch": profile.has_touch,
        # Sets navigator.language and the Accept-Language header together.
        "locale": loc,
        "timezone_id": timezone_id(),
    }


def user_agent_override(profile: VisitProfile) -> dict:
    """Parameters for Chromium's Emulation.setUserAgentOverride.

    A browser gives its name twice. Chrome also sends sec-ch-ua headers with
    every request, and there headless Chromium says "HeadlessChrome" whatever
    its User-Agent is set to. Big sites refuse that visitor, and a scam page
    can hide from it. Safari sends no such headers, so leaving the metadata
    out is what makes the phone look right.
    """
    if type(profile) is not VisitProfile:
        raise ValueError("profile must be a VisitProfile")
    loc = locale()
    override = {"userAgent": profile.user_agent, "platform": profile.platform,
                "acceptLanguage": ",".join(dict.fromkeys((loc, loc.split("-")[0])))}
    if profile.client_hints:
        brands = BRANDS
        override["userAgentMetadata"] = {
            "brands": brands, "fullVersion": CHROME_FULL,
            "fullVersionList": [{**b, "version": CHROME_FULL if b["version"] == CHROME else b["version"] + ".0.0.0"}
                                for b in brands],
            "platform": "Windows", "platformVersion": "15.0.0", "architecture": "x86",
            "bitness": "64", "model": "", "mobile": False, "wow64": False}
    return override


def init_script(profile: VisitProfile) -> str:
    """JavaScript run in every page before the page's own scripts.

    It only corrects values that contradict the profile's User-Agent:
      navigator.webdriver  true under automation, false in a real browser
      navigator.platform   "Linux x86_64" on the server, whatever the UA says
      navigator.vendor     must match the browser the UA claims to be
      userAgentData        Chrome-only; an "iPhone Safari" that has it is fake
    Nothing here can reach the network or the app; it runs in the page's
    own sandboxed context like any page script.
    """
    if type(profile) is not VisitProfile:
        raise ValueError("profile must be a VisitProfile")
    hide_hints = "true"
    if profile.client_hints:
        hide_hints = "false"
    return (
        "(() => {\n"
        "  const fix = (prop, value) => {\n"
        "    try {\n"
        "      Object.defineProperty(Navigator.prototype, prop,\n"
        "        {get: () => value, configurable: true});\n"
        "    } catch (e) {}\n"
        "  };\n"
        "  fix('webdriver', false);\n"
        "  fix('platform', " + json.dumps(profile.platform) + ");\n"
        "  fix('vendor', " + json.dumps(profile.vendor) + ");\n"
        "  if (" + hide_hints + ") { fix('userAgentData', undefined); }\n"
        "})();\n"
    )


def request_headers(profile: VisitProfile) -> dict:
    """Headers for the plain-HTTP redirect tracer, matching the profile, so
    the tracer and the browser look like the same person to a kit."""
    if type(profile) is not VisitProfile:
        raise ValueError("profile must be a VisitProfile")
    return {
        "User-Agent": profile.user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": accept_language(locale()),
    }

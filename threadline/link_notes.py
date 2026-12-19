"""Plain words for a link we couldn't look behind.

When a link stops at a sign-in page or doesn't open, the person sees one calm
sentence from here. Never the browser's error, never the page's own message,
and never wording that makes it look like CatPhish broke. A page that showed
warning signs gets no note: its warning is what the person needs to read.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

SIGN_IN = "This link asks you to sign in, so we didn't go further."
TIMEOUT = "The page took too long to load, so we stopped waiting."
NOT_FOUND = "The page isn't there anymore. The link may be old or already taken down."
NO_SITE = "We couldn't find this website. The link may be old or mistyped."
REFUSED = "The website wouldn't show us this page."
SITE_TROUBLE = "The website had a problem showing this page. Try again later if you need it."
UNREACHABLE = "We couldn't reach this website. It may be down or no longer there."
PRIVATE = "We didn't open this link because it points to a private address, not a public website."

# Where the big account providers ask people to sign in. A link that ends on
# one of these is a sign-in wall, whatever the provider's page says.
_SIGN_IN_HOSTS = frozenset({
    "login.microsoftonline.com", "login.microsoft.com", "login.live.com",
    "login.windows.net", "account.live.com", "account.microsoft.com",
    "accounts.google.com", "login.yahoo.com", "appleid.apple.com",
    "idmsa.apple.com", "signin.aws.amazon.com", "login.salesforce.com",
    "id.atlassian.com", "auth.services.adobe.com",
})
# Sign-in pages that live on a site's ordinary host.
_SIGN_IN_PAGES = (
    "www.facebook.com/login", "www.linkedin.com/login", "github.com/login",
    "www.dropbox.com/login",
)
_SIGN_IN_SUFFIXES = (
    ".okta.com", ".oktapreview.com", ".auth0.com", ".onelogin.com",
    ".b2clogin.com", ".duosecurity.com", ".pingone.com", ".my.salesforce.com",
)
_SIGN_IN_PATH = re.compile(
    r"/(?:log[-_]?in|sign[-_]?in|signon|sso|auth|oauth2?|adfs|saml2?|account/login|"
    r"accounts/login|users/sign_in|session/new|idp)(?:[/?.#_-]|$)", re.IGNORECASE)
_SIGN_IN_TITLE = re.compile(
    r"\b(?:sign[\s-]?in|log[\s-]?in|log on|sign on|single sign-on|"
    r"work or school account|choose an account|pick an account)\b", re.IGNORECASE)


def _host_and_path(result: dict) -> tuple[str, str]:
    try:
        parts = urlsplit(str(result.get("final_url") or result.get("url") or ""))
    except ValueError:
        return "", ""
    return (parts.hostname or "").lower(), parts.path or ""


def is_sign_in_wall(result: dict) -> bool:
    """True when the page the link ended on asks the person to sign in."""
    host, path = _host_and_path(result)
    if not host:
        return False
    if _account_provider(result):
        return True
    status = result.get("status")
    if status in (401, 407):
        return True
    asks = bool(result.get("has_password_field") or result.get("credential_fields"))
    named = bool(_SIGN_IN_PATH.search(path) or _SIGN_IN_TITLE.search(str(result.get("title") or "")))
    return asks and named


def _account_provider(result: dict) -> bool:
    host, path = _host_and_path(result)
    return bool(host) and (host in _SIGN_IN_HOSTS or host.endswith(_SIGN_IN_SUFFIXES)
                           or (host + path.lower()).startswith(_SIGN_IN_PAGES))


def hide_picture(result: dict) -> bool:
    """True when the page's picture would only repeat its own message: an
    account provider's sign-in page, or a site's "not found" or error page.
    The note says it plainly instead. A login page on an ordinary site keeps
    its picture, which helps a person spot a copy."""
    note_text = note(result)
    if note_text == SIGN_IN:
        return _account_provider(result)
    return note_text in (NOT_FOUND, REFUSED, SITE_TROUBLE)


def _from_error(error: str) -> str:
    text = error.lower()
    if text == "timeout" or "timed_out" in text or "timeout" in text:
        return TIMEOUT
    if text.startswith("blocked:"):
        return PRIVATE
    if "name_not_resolved" in text or "name_resolution" in text or "dns" in text:
        return NO_SITE
    return UNREACHABLE


def note(result: dict) -> str:
    """One calm sentence for a link we couldn't look behind, or "".

    "" also when the link was never tried (the page already says so), when the
    page loaded normally, and when it showed warning signs.
    """
    if type(result) is not dict:
        return ""
    error = str(result.get("error") or "")
    if error in ("skipped", "unavailable"):
        return ""
    if error:
        return _from_error(error)
    if result.get("threat_level") in ("malicious", "suspicious", "unverified"):
        # These pages carry their own explanation.
        return ""
    if is_sign_in_wall(result):
        return SIGN_IN
    status = result.get("status")
    if type(status) is int:
        if status in (404, 410):
            return NOT_FOUND
        if status in (403, 451):
            return REFUSED
        if status >= 500:
            return SITE_TROUBLE
    return ""

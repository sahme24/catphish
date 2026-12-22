"""Plain words for a link we couldn't look behind.

When a link stops at a sign-in page or doesn't open, the person sees one calm
sentence from here instead of a browser error or the page's own message.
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
UNREACHABLE = "We couldn't connect to this website. It may be down right now."
NOT_OPENED = "We couldn't open this page, so we can't say what's on it."
PRIVATE = "We didn't open this link because it points to a private address, not a public website."
UNCHECKED = "We didn't open this link, because we couldn't check where it leads first."

_PRIVATE_BLOCK = "blocked: the link leads to a private network address"

# Account providers' sign-in pages.
_SIGN_IN_HOSTS = frozenset({
    "login.microsoftonline.com", "login.microsoft.com", "login.live.com",
    "login.windows.net", "account.live.com", "account.microsoft.com",
    "accounts.google.com", "login.yahoo.com", "appleid.apple.com",
    "idmsa.apple.com", "signin.aws.amazon.com", "login.salesforce.com",
    "id.atlassian.com", "auth.services.adobe.com",
})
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


def _count(result: dict, key: str) -> int:
    value = result.get(key)
    return value if type(value) is int and value > 0 else 0


def _has_form(result: dict) -> bool:
    """True when the page has something to fill in: fields other than a search
    box or two, or a frame with room to show something."""
    fields = _count(result, "input_count") - min(_count(result, "search_field_count"), 2)
    shown = result.get("sized_iframe_count")
    frames = shown if type(shown) is int else _count(result, "iframe_count")
    return bool(result.get("has_password_field") or result.get("credential_fields")
                or result.get("form_targets") or fields > 0 or frames > 0)


def hide_picture(result: dict) -> bool:
    """True when the note replaces the page's picture: an account provider's
    sign-in page, or a site's "not found" or error page."""
    note_text = note(result)
    if note_text == SIGN_IN:
        return _account_provider(result)
    return note_text in (NOT_FOUND, REFUSED, SITE_TROUBLE)


def error_kind(error: str) -> str:
    """A short, fixed name for a browser error, safe to pass between processes.
    Read from the error itself, never from the link's address."""
    text = str(error or "")
    code = re.search(r"net::(ERR_[A-Z_]+)", text)
    text = (code.group(1) if code else re.sub(r"(?<!\S)\S+://\S*", "", text)).lower()
    if "timed_out" in text or "timeout" in text or "timed out" in text:
        return "timed out"
    if "name_not_resolved" in text or "name_resolution" in text or "name not resolved" in text:
        return "name not resolved"
    if any(code in text for code in ("connection_refused", "connection_reset", "connection_closed",
                                     "address_unreachable", "connection failed")):
        return "connection failed"
    return ""


def _from_error(error: str) -> str:
    if error == "timeout":
        return TIMEOUT
    if error == _PRIVATE_BLOCK:
        return PRIVATE
    if error.startswith("blocked:"):
        return UNCHECKED
    return {"timed out": TIMEOUT, "name not resolved": NO_SITE,
            "connection failed": UNREACHABLE}.get(error_kind(error), NOT_OPENED)


def note(result: dict) -> str:
    """One calm sentence for a link we couldn't look behind, or "" when the
    page needs none."""
    if type(result) is not dict:
        return ""
    error = str(result.get("error") or "")
    if error in ("skipped", "unavailable"):
        return ""
    if error:
        return _from_error(error)
    if result.get("threat_level") in ("malicious", "suspicious", "unverified"):
        return ""
    if is_sign_in_wall(result):
        return SIGN_IN
    status = result.get("status")
    # A page with fields or frames keeps its own picture and title.
    if type(status) is int and not _has_form(result):
        if status in (404, 410):
            return NOT_FOUND
        if status in (403, 451):
            return REFUSED
        if status >= 500:
            return SITE_TROUBLE
    return ""

"""Sign in with Microsoft: the Microsoft identity platform v2.0, OpenID Connect,
authorization code flow with PKCE, tenant "common" (personal accounts and work
or school accounts).

This module builds the sign-in link, swaps the code for tokens and checks the
id_token. app.py owns the routes, cookies and sessions.

What makes an id_token good here:
- RS256, signed by a key in Microsoft's published key set (JWKS). The keys are
  cached and fetched again when a token names a key we don't have, so key
  rotation just works.
- tid is a GUID, iss is exactly https://login.microsoftonline.com/{tid}/v2.0,
  and the signing key's own "issuer" is that same value (after {tenantid} is
  filled in). This is Microsoft's rule for multi-tenant apps.
- aud is our client id, exp/nbf/iat are sane, ver is 2.0, and the nonce is the
  one this sign-in stored.

Who the person is: the pair (tid, oid). Never the email. In work and school
accounts the email claim can be unverified or set by any tenant admin, so
trusting it lets one tenant sign in as someone else (the "nOAuth" flaw).

Nothing here logs a token, a code or a verifier.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlencode

import jwt
import requests

AUTHORIZE_URL = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
TOKEN_URL = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
JWKS_URL = "https://login.microsoftonline.com/common/discovery/v2.0/keys"
ISSUER_TEMPLATE = "https://login.microsoftonline.com/{tenantid}/v2.0"
# Only what sign-in needs: no Microsoft Graph, no offline_access, no refresh token.
SCOPES = "openid profile email"

_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# Clock drift we forgive between Microsoft and this server.
_LEEWAY_SECONDS = 120
# A key set is trusted this long before it is fetched again.
_KEYS_MAX_AGE = 6 * 3600
# An unknown kid can force a refetch, but never more often than this.
_REFETCH_FLOOR = 300


class SignInError(Exception):
    """The sign-in can't be trusted. The message is a fixed reason, safe to log."""


@dataclass(frozen=True)
class Identity:
    tid: str            # the tenant (9188040d-... for every personal account)
    oid: str            # the account, unique and permanent inside that tenant
    name: str           # display only
    contact_email: str  # display and support replies only, never an identifier


def new_pkce() -> tuple[str, str]:
    """A verifier (kept on the server) and its S256 challenge (sent to Microsoft)."""
    verifier = secrets.token_urlsafe(64)  # 86 characters, inside 43..128
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def authorize_url(*, client_id: str, redirect_uri: str, state: str,
                  nonce: str, challenge: str) -> str:
    params = urlencode({
        "client_id": client_id,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "response_mode": "query",
        "scope": SCOPES,
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        # Always show the account picker, like Google's sign-in here: a
        # security tool shouldn't sign someone in without asking.
        "prompt": "select_account",
    })
    return f"{AUTHORIZE_URL}?{params}"


def redeem_code(*, code: str, verifier: str, client_id: str, client_secret: str,
                redirect_uri: str, post: Callable = requests.post) -> str:
    """Swap the code for tokens and return only the id_token. The access token
    Microsoft also sends is dropped, never stored or used."""
    try:
        response = post(TOKEN_URL, data={
            "client_id": client_id,
            "client_secret": client_secret,
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
            "scope": SCOPES,
        }, timeout=10)
        id_token = response.json().get("id_token")
    except Exception:
        raise SignInError("token request failed") from None
    if not isinstance(id_token, str) or not id_token:
        raise SignInError("no id_token")
    return id_token


class KeySet:
    """Microsoft's signing keys, cached. Thread-safe.

    A kid we don't know triggers one refetch (rotation), at most once per
    _REFETCH_FLOOR seconds, so a stream of bad tokens can't make us hammer
    Microsoft. Keys without an "issuer" are never used: Microsoft's
    multi-tenant rule depends on it.
    """

    def __init__(self, url: str = JWKS_URL,
                 fetch: Callable[[str], dict] | None = None,
                 clock: Callable[[], float] = time.monotonic):
        self._url = url
        self._fetch = fetch or _fetch_json
        self._clock = clock
        self._lock = threading.Lock()
        self._keys: dict[str, tuple[jwt.PyJWK, str]] = {}
        self._fetched_at: float | None = None

    def _refresh(self) -> None:
        try:
            document = self._fetch(self._url)
            keys = {}
            for item in document.get("keys", []):
                kid, issuer = item.get("kid"), item.get("issuer")
                if (item.get("kty") != "RSA" or not isinstance(kid, str)
                        or not isinstance(issuer, str) or item.get("use", "sig") != "sig"):
                    continue
                keys[kid] = (jwt.PyJWK(item, algorithm="RS256"), issuer)
        except Exception:
            # Keep what we had. Mark the attempt so a dead endpoint isn't retried
            # on every request.
            self._fetched_at = self._clock()
            raise SignInError("could not load Microsoft's keys") from None
        self._keys, self._fetched_at = keys, self._clock()

    def get(self, kid: str) -> tuple[jwt.PyJWK, str]:
        with self._lock:
            now = self._clock()
            stale = self._fetched_at is None or now - self._fetched_at > _KEYS_MAX_AGE
            if stale:
                self._refresh()
            elif kid not in self._keys and now - self._fetched_at > _REFETCH_FLOOR:
                self._refresh()  # Microsoft may have rotated in a new key
            found = self._keys.get(kid)
        if not found:
            raise SignInError("unknown signing key")
        return found


def _fetch_json(url: str) -> dict:
    response = requests.get(url, timeout=10)
    response.raise_for_status()
    return response.json()


def verify_id_token(id_token: str, *, client_id: str, nonce: str, keys: KeySet) -> Identity:
    """Check every claim that makes this token ours and Microsoft's, and return
    who signed in. Raises SignInError with a fixed reason otherwise."""
    if not nonce:
        raise SignInError("no nonce stored for this sign-in")
    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.PyJWTError:
        raise SignInError("malformed token") from None
    if header.get("alg") != "RS256":
        raise SignInError("unexpected algorithm")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise SignInError("no key id")
    key, key_issuer = keys.get(kid)

    try:
        claims = jwt.decode(
            id_token, key.key, algorithms=["RS256"], audience=client_id,
            options={"require": ["iss", "aud", "exp", "nbf", "iat", "tid", "oid", "nonce"]},
            leeway=_LEEWAY_SECONDS)
    except jwt.ExpiredSignatureError:
        raise SignInError("token expired") from None
    except jwt.ImmatureSignatureError:
        raise SignInError("token not yet valid") from None
    except jwt.InvalidAudienceError:
        raise SignInError("wrong audience") from None
    except jwt.InvalidSignatureError:
        raise SignInError("bad signature") from None
    except jwt.MissingRequiredClaimError:
        raise SignInError("missing claim") from None
    except jwt.PyJWTError:
        raise SignInError("invalid token") from None

    tid, oid = claims.get("tid"), claims.get("oid")
    if not isinstance(tid, str) or not _GUID.fullmatch(tid):
        raise SignInError("tenant id is not a GUID")
    if not isinstance(oid, str) or not _GUID.fullmatch(oid):
        raise SignInError("object id is not a GUID")
    expected_iss = ISSUER_TEMPLATE.replace("{tenantid}", tid)
    if claims.get("iss") != expected_iss:
        raise SignInError("wrong issuer")
    # The key must belong to this issuer: a templated key issuer is filled in
    # with this token's tid, a fixed one must match exactly.
    if key_issuer.replace("{tenantid}", tid) != expected_iss:
        raise SignInError("key issuer mismatch")
    if claims.get("ver") != "2.0":
        raise SignInError("not a v2.0 token")
    if not isinstance(claims.get("nonce"), str) or not hmac.compare_digest(
            claims["nonce"].encode(), nonce.encode()):
        raise SignInError("nonce mismatch")

    email = claims.get("email")
    if not isinstance(email, str):
        email = ""
    name = claims.get("name")
    return Identity(tid=tid, oid=oid, name=name if isinstance(name, str) else "",
                    contact_email=email)


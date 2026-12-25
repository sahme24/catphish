"""Sign in with Microsoft. Tokens are signed with a key made here and checked
against a fake key set, so nothing touches the network."""

import base64
import hashlib
import time
import uuid
from unittest.mock import Mock
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

import app as app_module
from threadline import db, mailer
from threadline import microsoft_signin as ms

from quick_db import no_disk_wait

CLIENT_ID = "11111111-2222-3333-4444-555555555555"
TENANT = "72f988bf-86f1-41af-91ab-2d7cd011db47"
PERSONAL = "9188040d-6c67-4c5b-b112-36a304b66dad"
OID = "00000000-0000-0000-66f3-3332eca7ea81"
NONCE = "the-nonce"
TEMPLATE_ISSUER = "https://login.microsoftonline.com/{tenantid}/v2.0"


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


SIGNER, OTHER = _key(), _key()


def _jwk(private, kid, issuer=TEMPLATE_ISSUER):
    data = jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key(), as_dict=True)
    data.update({"kid": kid, "use": "sig"})
    if issuer is not None:
        data["issuer"] = issuer
    return data


def _key_set(*keys):
    return ms.KeySet(fetch=Mock(return_value={"keys": list(keys)}))


def _claims(**changes):
    now = int(time.time())
    claims = {"iss": f"https://login.microsoftonline.com/{TENANT}/v2.0", "aud": CLIENT_ID,
              "exp": now + 3600, "nbf": now - 10, "iat": now - 10, "tid": TENANT, "oid": OID,
              "sub": "pairwise-subject", "nonce": NONCE, "ver": "2.0", "name": "Ada Lovelace",
              "email": "ada@example.org", "preferred_username": "ada@example.org"}
    claims.update(changes)
    return {k: v for k, v in claims.items() if v is not None}


def _token(claims=None, *, key=SIGNER, kid="k1", alg="RS256"):
    return jwt.encode(claims or _claims(), key, algorithm=alg, headers={"kid": kid})


def _verify(token, keys=None, nonce=NONCE):
    return ms.verify_id_token(token, client_id=CLIENT_ID, nonce=nonce,
                              keys=keys or _key_set(_jwk(SIGNER, "k1")))


def _refused(token, reason, **kw):
    with pytest.raises(ms.SignInError, match=reason):
        _verify(token, **kw)


# ---------------------------------------------------------------- the id_token

def test_valid_token_gives_tenant_and_object_id():
    who = _verify(_token())
    assert (who.tid, who.oid) == (TENANT, OID)
    assert (who.name, who.contact_email) == ("Ada Lovelace", "ada@example.org")


def test_personal_account_with_a_fixed_key_issuer():
    personal = f"https://login.microsoftonline.com/{PERSONAL}/v2.0"
    token = _token(_claims(tid=PERSONAL, iss=personal))
    assert _verify(token, keys=_key_set(_jwk(SIGNER, "k1", issuer=personal))).tid == PERSONAL


def test_wrong_issuer():
    _refused(_token(_claims(iss="https://login.microsoftonline.com/common/v2.0")), "wrong issuer")
    _refused(_token(_claims(iss="https://sts.windows.net/" + TENANT + "/")), "wrong issuer")
    # The issuer must name the token's own tenant, not some other one.
    other = "https://login.microsoftonline.com/" + PERSONAL + "/v2.0"
    _refused(_token(_claims(iss=other)), "wrong issuer")


def test_tenant_id_must_be_a_guid():
    _refused(_token(_claims(tid="common", iss="https://login.microsoftonline.com/common/v2.0")),
             "not a GUID")


def test_key_issuer_must_match_the_token():
    # A key Microsoft publishes for one tenant can't vouch for another.
    pinned = f"https://login.microsoftonline.com/{PERSONAL}/v2.0"
    _refused(_token(), "key issuer mismatch", keys=_key_set(_jwk(SIGNER, "k1", issuer=pinned)))
    # And a key without an issuer is never used at all.
    _refused(_token(), "unknown signing key", keys=_key_set(_jwk(SIGNER, "k1", issuer=None)))


def test_wrong_audience():
    _refused(_token(_claims(aud="someone-elses-app")), "wrong audience")


def test_expired():
    old = int(time.time()) - 7200
    _refused(_token(_claims(exp=old, nbf=old - 3600, iat=old - 3600)), "expired")


def test_not_valid_yet():
    later = int(time.time()) + 3600
    _refused(_token(_claims(nbf=later)), "not yet valid")


def test_bad_signature():
    _refused(_token(key=OTHER), "bad signature")
    # Changing one claim after signing breaks it too.
    head, body, sig = _token().split(".")
    forged = jwt.utils.base64url_encode(
        jwt.utils.base64url_decode(body).replace(OID.encode(), b"0" * 36)).decode()
    _refused(".".join([head, forged, sig]), "bad signature")


def test_only_rs256():
    unsigned = jwt.encode(_claims(), None, algorithm="none", headers={"kid": "k1"})
    _refused(unsigned, "unexpected algorithm")
    _refused(jwt.encode(_claims(), "s" * 32, algorithm="HS256", headers={"kid": "k1"}),
             "unexpected algorithm")


def test_nonce():
    _refused(_token(_claims(nonce=None)), "missing claim")
    _refused(_token(_claims(nonce="replayed")), "nonce mismatch")
    _refused(_token(), "no nonce stored", nonce="")


def test_email_alone_is_not_an_identity():
    # A token that names an email but no object id is refused: the email is
    # never what identifies the account.
    _refused(_token(_claims(oid=None)), "missing claim")
    _refused(_token(_claims(oid="ada@example.org")), "object id is not a GUID")


def test_v1_tokens_refused():
    _refused(_token(_claims(ver="1.0")), "not a v2.0 token")


# ------------------------------------------------------------- the key cache

def test_keys_are_cached_and_refetched_for_a_new_kid():
    clock = [1000.0]
    documents = [{"keys": [_jwk(SIGNER, "k1")]}, {"keys": [_jwk(SIGNER, "k1"), _jwk(OTHER, "k2")]}]
    fetch = Mock(side_effect=documents)
    keys = ms.KeySet(fetch=fetch, clock=lambda: clock[0])
    _verify(_token(), keys=keys)
    _verify(_token(), keys=keys)
    assert fetch.call_count == 1
    # Microsoft rotates in k2. Right after a fetch an unknown kid can't force
    # another (no hammering), a few minutes later it can.
    _refused(_token(key=OTHER, kid="k2"), "unknown signing key", keys=keys)
    assert fetch.call_count == 1
    clock[0] += 301
    assert _verify(_token(key=OTHER, kid="k2"), keys=keys).oid == OID
    assert fetch.call_count == 2


def test_a_dead_key_endpoint_refuses_sign_in():
    keys = ms.KeySet(fetch=Mock(side_effect=OSError("down")))
    _refused(_token(), "could not load", keys=keys)


def test_pkce_pair():
    verifier, challenge = ms.new_pkce()
    assert 43 <= len(verifier) <= 128
    digest = hashlib.sha256(verifier.encode()).digest()
    assert challenge == base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


# ------------------------------------------------------------- the routes

@pytest.fixture
def site(monkeypatch, tmp_path, request):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "ms.db"))
    monkeypatch.setenv("MICROSOFT_CLIENT_ID", CLIENT_ID)
    monkeypatch.setenv("MICROSOFT_CLIENT_SECRET", "secret")
    monkeypatch.delenv("OAUTH_REDIRECT_URL", raising=False)
    monkeypatch.delenv("MICROSOFT_REDIRECT_URL", raising=False)
    no_disk_wait(monkeypatch, request)
    db.init_db()
    monkeypatch.setattr(app_module, "_ms_keys", _key_set(_jwk(SIGNER, "k1")))
    return TestClient(app_module.app, base_url="https://testserver")


def _start(client):
    started = client.get("/auth/microsoft", follow_redirects=False)
    return started, parse_qs(urlparse(started.headers["location"]).query)


def _finish(client, monkeypatch, claims_for=lambda nonce: _claims(nonce=nonce), code="code"):
    started, query = _start(client)
    post = Mock(return_value=Mock(json=Mock(return_value={
        "id_token": _token(claims_for(query["nonce"][0])), "access_token": "graph"})))
    monkeypatch.setattr(app_module.http, "post", post)
    done = client.get("/auth/microsoft/callback", params={"state": query["state"][0], "code": code},
                      follow_redirects=False)
    return done, post


def test_sign_in_link_asks_for_little(site):
    started, query = _start(site)
    assert started.headers["location"].startswith(ms.AUTHORIZE_URL + "?")
    assert query["scope"] == ["openid profile email"]
    assert query["code_challenge_method"] == ["S256"]
    assert query["redirect_uri"] == ["https://testserver/auth/microsoft/callback"]
    assert query["prompt"] == ["select_account"] and query["nonce"][0]
    cookie = started.headers["set-cookie"].lower()
    assert "__signin_ms=" in cookie and "path=/auth/microsoft" in cookie
    assert all(flag in cookie for flag in ("httponly", "secure", "samesite=lax", "max-age=600"))


def test_redirect_follows_the_pinned_site(site, monkeypatch):
    monkeypatch.setenv("OAUTH_REDIRECT_URL", "https://catphishai.com/auth/google/callback")
    request = Mock(base_url="https://elsewhere/")
    assert app_module._microsoft_redirect_uri(request) == \
        "https://catphishai.com/auth/microsoft/callback"


def test_off_until_configured(site, monkeypatch):
    monkeypatch.delenv("MICROSOFT_CLIENT_SECRET")
    assert site.get("/auth/microsoft", follow_redirects=False).headers["location"] == \
        "/login?error=not_configured"
    assert site.get("/api/config").json()["microsoft"] is False


def test_full_sign_in(site, monkeypatch):
    done, post = _finish(site, monkeypatch)
    assert done.headers["location"] == "/dashboard"
    sent = post.call_args.kwargs["data"]
    assert sent["code_verifier"] and sent["grant_type"] == "authorization_code"
    me = site.get("/api/me").json()["user"]
    assert me["provider"] == "microsoft" and me["email"] == "ada@example.org"
    assert "__signin_ms" not in site.cookies


def test_bad_token_refused_and_nothing_logged(site, monkeypatch, caplog):
    done, _ = _finish(site, monkeypatch, lambda nonce: _claims(nonce=nonce, aud="other"),
                      code="secret-code-value")
    assert done.headers["location"] == "/login?error=microsoft"
    assert site.get("/api/me").json()["user"] is None
    logged = " ".join(r.getMessage() for r in caplog.records)
    assert "wrong audience" in logged and "secret-code-value" not in logged
    assert "eyJ" not in logged  # no token


def test_state_cookie_and_provider_bound(site, monkeypatch):
    started, query = _start(site)
    link = {"state": query["state"][0], "code": "code"}
    stranger = TestClient(app_module.app, base_url="https://testserver")
    assert stranger.get("/auth/microsoft/callback", params=link,
                        follow_redirects=False).headers["location"] == "/login?error=state"
    # A Microsoft state can't finish a Google sign-in, even with the cookie.
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "g")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "g")
    google = TestClient(app_module.app, base_url="https://testserver",
                        cookies={"__signin": link["state"]})
    assert google.get("/auth/google/callback", params=link,
                      follow_redirects=False).headers["location"] == "/login?error=state"


def test_cancel_uses_up_the_state(site):
    started, query = _start(site)
    params = {"state": query["state"][0], "error": "access_denied"}
    assert site.get("/auth/microsoft/callback", params=params,
                    follow_redirects=False).headers["location"] == "/login?error=microsoft"
    params = {"state": query["state"][0], "code": "late"}
    assert site.get("/auth/microsoft/callback", params=params,
                    follow_redirects=False).headers["location"] == "/login?error=state"


# --------------------------------------------- identity is (tid, oid), never email

def test_same_email_different_account_never_links(site, monkeypatch):
    google = db.upsert_google_user("ada@example.org", "Ada", "google-sub")
    first = db.upsert_microsoft_user(TENANT, OID, "Ada", "ada@example.org")
    assert first["id"] != google["id"]
    # Another tenant claims the same email: a different account again.
    other_tid = str(uuid.uuid4())
    assert db.upsert_microsoft_user(other_tid, OID, "Ada", "ada@example.org")["id"] != first["id"]
    # The same (tid, oid) with a changed email is still the same account.
    again = db.upsert_microsoft_user(TENANT, OID, "Ada L", "new@example.org")
    assert again["id"] == first["id"] and again["email"] == "new@example.org"
    # And Google sign-in with that email still finds the Google account.
    assert db.upsert_google_user("ada@example.org", "Ada", "google-sub")["id"] == google["id"]


def test_microsoft_email_never_makes_an_owner(site, monkeypatch):
    monkeypatch.setenv("REPORTIT_ADMIN_EMAILS", "owner@example.org")
    user = db.upsert_microsoft_user(TENANT, OID, "Mallory", "owner@example.org")
    assert user["email"] == "owner@example.org"
    assert not app_module._is_owner(user)
    assert app_module._is_owner(db.upsert_google_user("owner@example.org", "Owner", "s"))


def test_odd_email_claims_are_dropped(site, monkeypatch):
    user = db.upsert_microsoft_user(TENANT, OID, "Eve", "eve@example.org\r\nBcc: x@example.org")
    assert user["email"] == ""
    monkeypatch.setenv("REPORTIT_SMTP_FROM", "robot@example.org")
    msg = mailer.build({"id": 1, "email": "", "provider": "microsoft", "topic": "support",
                        "category": "", "message": "hi", "requested": "2026-12-19T10:00:00"})
    assert msg["Reply-To"] is None
    assert "Microsoft sign-in, address not verified" in msg.get_content()

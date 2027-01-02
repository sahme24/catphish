"""CatPhish web app: landing, Google and Microsoft sign-in, scanner, history, dashboard.

Run:  uvicorn app:app --reload
Then open http://127.0.0.1:8000

Sign-in is Google, a one-time email link when mail is set up (see
threadline/email_signin.py), and Microsoft when it's set up. Create OAuth credentials at
https://console.cloud.google.com/apis/credentials (Web application; add
<your-url>/auth/google/callback as an authorized redirect URI) and put
GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET in .env. For Microsoft, see
docs/microsoft-sign-in.md (MICROSOFT_CLIENT_ID / MICROSOFT_CLIENT_SECRET).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import sqlite3
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as StillSending
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, quote, urlencode, urlparse

import anthropic
import requests as http
from fastapi import (BackgroundTasks, Cookie, Depends, FastAPI, HTTPException, Request,
                     Query, Response, WebSocket, WebSocketDisconnect)
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import (FileResponse, HTMLResponse, JSONResponse, PlainTextResponse,
                               RedirectResponse, StreamingResponse)
from fastapi.staticfiles import StaticFiles
from starlette.websockets import WebSocketState
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.routing import Route

from threadline import (admission, agent, ai, cloaking, db, feeds, friendly, gmail_addon, inbound, injection, local_llm,
                        mailer, microsoft_signin, next_page, ocr, open_link, openrouter, outcome, outlook_addin, pages,
                        playbooks, profiles, proxy, redirects, sandbox, senders, signatures, stats, trick, urlscan,
                        userkey)
from threadline.advice import advice_for
from threadline.models import OK, WARN, Finding, case_from_dict, case_score
from threadline.parser import read_message
from threadline.privacy import guest_scan, is_sensitive_link
from threadline.report import markdown_report
from threadline.reputation import AGES_LOOKED_UP, ages_of, count_twins_once, load_dotenv
from threadline.scanner import _SEV_ORDER, SUSPICIOUS_AT, _verdict, scan
from threadline.sms import scan_sms
from threadline.wording import plain_opinion
from threadline import email_signin

load_dotenv()


@asynccontextmanager
async def _lifespan(_app):
    stop = feeds.start()    # keeps the scam lists fresh in the background
    stop_reports = mailer.start_reports()
    # Load the known-scam fingerprints now (about half a second), not during
    # someone's first scan.
    threading.Thread(target=signatures.available, daemon=True).start()
    yield
    stop.set()
    stop_reports.set()


# The list of addresses programs can call, for people who build on their own copy.
_API_DOCS = os.environ.get("REPORTIT_API_DOCS", "off").strip().lower() in ("1", "true", "on", "yes")
app = FastAPI(title="CatPhish", version="1.9.4", lifespan=_lifespan,
              openapi_url="/openapi.json" if _API_DOCS else None)    # /docs and /redoc need it too
STATIC = Path(__file__).parent / "static"
_REAL_STATIC = os.path.realpath(STATIC)    # where the files really are, as the file server finds them
SAMPLES = Path(__file__).parent / "samples"
logger = logging.getLogger(__name__)
# A person's own AI key rides along with their scan. Nothing here
# logs it on purpose; this masks it if an exception message ever carries it.
logger.addFilter(userkey.RedactingFilter())


# Pages that only work as they should at their own address: the scan page has
# its own rule, the front page gets the store links and the bar there, and the
# sign-in pages run only their own scripts there.
_OWN_ADDRESS = {"scan.html": "/scan", "index.html": "/", "auth.html": "/login",
                "email-signin.html": "/auth/email/verify", "extension-done.html": "/auth/extension/done",
                "extension-connect.html": "/auth/extension/connect"}


class _Files(StaticFiles):
    """The files under /static. The pages in _OWN_ADDRESS are only at their own address."""

    def file_response(self, full_path, stat_result, scope, status_code: int = 200):
        # The file about to be sent, however its address was spelled.
        path = os.path.relpath(full_path, _REAL_STATIC)
        asked = scope.get("query_string", b"").decode("latin-1")
        if path in _OWN_ADDRESS:
            return RedirectResponse(_OWN_ADDRESS[path] + ("?" + asked if asked else ""))
        reply = super().file_response(full_path, stat_result, scope, status_code)
        if path.endswith(".html"):
            # Any other page here runs only the scripts written in it, as at its own address.
            reply.headers["Content-Security-Policy"] = _own_rules(full_path)
        # A browser may keep a file whose address names what is in it, and the
        # letters: a changed one gets a new file name (static/theme.css).
        asked = parse_qs(asked).get("v", [""])[-1]
        if reply.status_code in (200, 304) and (
                path.startswith("fonts/") and path.endswith(".woff2")
                or asked and asked == pages.name_of(STATIC / path)):
            reply.headers["Cache-Control"] = pages.FOREVER
        return reply


db.init_db()
mailer.deliver_in_background()  # tickets still waiting from before a restart
app.mount("/static", _Files(directory=STATIC), name="static")

# The one public domain this app should ever be used from. Derived from
# OAUTH_REDIRECT_URL so it's unset -- and this redirect a no-op -- in local
# dev, and so it follows the domain automatically when the app moves.
_CANONICAL_HOST = (
    urlparse(os.environ["OAUTH_REDIRECT_URL"]).hostname
    if os.environ.get("OAUTH_REDIRECT_URL") else None
)


async def _work_identity(connection):
    if connection.url.path == _GMAIL_CHECK:
        # Google's own servers send these, so the network says nothing about
        # who is asking. Without a good token the request counts for its
        # network here and is refused before any of it is read.
        connection.state.counted_as = await _who_tapped(connection)
        if connection.state.counted_as:
            return connection.state.counted_as
    # An arbitrary cookie must not buy a new bucket. Resolve the session first.
    token = _extension_session(connection)
    user = await asyncio.to_thread(
        lambda: (token and db.user_for_session(token, "extension"))
        or db.user_for_session(connection.cookies.get(_COOKIE, "")))
    if user and connection.url.path != "/api/inbound/email":
        return user["id"]
    return _client_ip_hash(connection.client.host if connection.client else None,
                           connection.headers)


app.state.work_budget = admission.WorkBudget()
app.add_middleware(admission.WorkGuard, identity=_work_identity,
                   switched_off=lambda path: (path == _GMAIL_CHECK and not _gmail_client_id())
                   or (path == _OUTLOOK_CHECK and not _outlook_button_on()),
                   not_ours=lambda connection: not _from_our_site(connection) if connection.url.path == _OUTLOOK_CHECK
                   else _from_another_site(connection))


async def _say_and_close(websocket: WebSocket, message: str) -> None:
    """End a live connection with a reason, also one we haven't answered yet."""
    try:
        if websocket.application_state == WebSocketState.CONNECTING:
            await websocket.accept()
        await websocket.send_json({"type": "error", "message": message})
        await websocket.close()
    except (WebSocketDisconnect, RuntimeError):
        pass    # the page is gone


def _where(e: Exception) -> str:
    """What kind of error it was and where in our code, for the log. Never the
    error's own words or any value: those can hold a part of someone's message."""
    return type(e).__name__ + "\n" + "".join(traceback.format_tb(e.__traceback__))


@app.exception_handler(sqlite3.OperationalError)
async def database_trouble(request: Request, exc: sqlite3.OperationalError) -> Response:
    """The database is stuck or the disk is full. Say so in plain words, as a
    page visit or as the JSON every other caller reads."""
    logger.warning("database unavailable: %s", exc)
    if request.scope["type"] == "websocket":
        await _say_and_close(request, admission.SCAN_TROUBLE)
        return None
    message = admission.trouble(request.url.path)
    headers = {"Retry-After": "60", "Cache-Control": "no-store"}
    if request.method == "GET" and "text/html" in request.headers.get("accept", ""):
        return PlainTextResponse(message, 503, headers)
    return JSONResponse(admission.refusal(request.url.path, message, 503), 503, headers)


_NO_PAGE = ('<!doctype html><html lang="en"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width"><title>Page not found | CatPhish</title>'
            '<h1>We couldn\'t find that page</h1><p><a href="/">Go to the CatPhish home page</a></p></html>')


@app.exception_handler(StarletteHTTPException)
async def error_reply(request: Request, exc: StarletteHTTPException) -> Response:
    """A wrong address opened in a browser gets a page with a way home. A scan
    that can't be done says why, where the iPhone Shortcut looks for it. Every
    other error, and every other /api/ address, stays plain JSON."""
    if request.scope["type"] == "http" and request.url.path == "/api/scan":
        return JSONResponse(admission.refusal("/api/scan", exc.detail, exc.status_code),
                            exc.status_code, exc.headers)
    if request.url.path.startswith("/api/gmail/") and not _gmail_client_id():
        exc = StarletteHTTPException(404, "Not Found")      # whatever the method
    if (exc.status_code == 404 and request.method in ("GET", "HEAD")
            and not request.url.path.startswith("/api/")
            and "text/html" in request.headers.get("accept", "")):
        page = STATIC / "404.html"
        if page.is_file():
            return FileResponse(page, 404, headers={"Content-Security-Policy": _own_rules(page)})
        return HTMLResponse(_NO_PAGE, 404, headers={"Content-Security-Policy": pages.rules_for(_NO_PAGE, _CSP)})
    return await http_exception_handler(request, exc)


@app.middleware("http")
async def canonicalize_host(request: Request, call_next):
    """Redirect any request that didn't arrive via the canonical domain
    before it reaches a route. Without this, someone who reaches the app
    on a secondary hostname (its raw IP, an old domain) gets their OAuth
    state scoped to *that* origin, but Google sends them back to the
    callback pinned at
    OAUTH_REDIRECT_URL -- a different origin -- so the cookie never comes
    back and sign-in fails with a state mismatch."""
    # The health check is exempt. It's called from inside the container as
    # http://localhost:8080/healthz, so the canonical redirect would bounce
    # it to the public domain and the check would end up testing DNS, TLS
    # and the proxy instead of "is this process alive". /readyz is the same.
    if _CANONICAL_HOST and request.url.path not in ("/healthz", "/readyz"):
        host = (request.headers.get("x-forwarded-host")
               or request.url.hostname or "").split(",")[0].strip()
        if host and host != _CANONICAL_HOST:
            target = f"https://{_CANONICAL_HOST}{request.url.path}"
            if request.url.query:
                target += f"?{request.url.query}"
            return RedirectResponse(target, status_code=308)
    return await call_next(request)


# Everything the site needs and nothing more: same-origin by default,
# inline scripts/styles (the pages use them), the site's own fonts and
# data: images (favicons/SVG). No frames, no plugins, no cross-origin fetches.
_CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        # Figtree and Gabarito come from /static/fonts (theme.css).
        "font-src 'self'; "
        "img-src 'self' data:; "
        # _for_this_site adds our own live connection.
        "connect-src 'self'; object-src 'none'; base-uri 'self'; "
        "form-action 'self'; frame-ancestors 'none'")


def _page(name: str, marks: str = "", whole: bool = False) -> pages.Page:
    return pages.Page(STATIC / name, STATIC, _CSP, marks, whole)


def _own_rules(page) -> str:
    """The rules for a page sent just as it is written: it runs only the scripts in it."""
    return pages.rules_for(Path(page).read_text(encoding="utf-8"), _CSP)


# What the pane in Outlook (outlook-addin/) needs on top, and nothing else: the
# script Microsoft only serves itself, with the one library that script loads on
# phones, and Outlook on the web around the page. Inline scripts and styles,
# written-out images and frames are off there.
# That library also wants eval while it loads. It stays forbidden: reading an email
# works without it, and only the library's own error messages are missing.
_OUTLOOK_CSP = (
    _CSP.replace("script-src 'self' 'unsafe-inline'",
                 "script-src 'self' https://appsforoffice.microsoft.com/lib/1/hosted/ "
                 "https://ajax.aspnetcdn.com/ajax/3.5/MicrosoftAjax.js")
    .replace("style-src 'self' 'unsafe-inline'", "style-src 'self'")
    .replace("img-src 'self' data:", "img-src 'self'; frame-src 'none'")
    .replace("frame-ancestors 'none'",
             "frame-ancestors https://outlook.live.com https://outlook.office.com "
             "https://outlook.office365.com https://outlook.cloud.microsoft"))


def _for_this_site(rules: str, request: Request) -> str:
    """The rules with our own live connection spelled out. 'self' is supposed
    to cover it under CSP3, but enough browsers disagree that the scan page
    could not connect without this."""
    host = request.headers.get("host", "")
    if _trust_proxy():    # its own word is the last one, as in _client_ip_hash
        named = [p.strip() for p in request.headers.get("x-forwarded-host", "").split(",") if p.strip()]
        host = named[-1] if named else host
    if not re.fullmatch(r"[A-Za-z0-9.-]+(:\d+)?", host):
        return rules
    if _CANONICAL_HOST and host.split(":")[0].lower() != _CANONICAL_HOST:
        return rules
    ours = f"wss://{host}" if _is_https(request) else f"ws://{host} wss://{host}"
    return rules.replace("connect-src 'self';", f"connect-src 'self' {ours};")


def _is_https(request: Request) -> bool:
    # TLS terminates at the reverse proxy (Caddy), not here, so the
    # original scheme only survives in X-Forwarded-Proto.
    return request.headers.get(
        "x-forwarded-proto", request.url.scheme) == "https"


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    h = response.headers
    rules = h.get("Content-Security-Policy", _CSP)
    # The pane in Outlook has no live connection, so its rules stay as they are.
    in_outlook = rules == _OUTLOOK_CSP
    h["Content-Security-Policy"] = rules if in_outlook else _for_this_site(rules, request)
    h.setdefault("X-Content-Type-Options", "nosniff")
    # It can't name the sites that may, so the one page Outlook shows goes without.
    if not in_outlook:
        h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("Referrer-Policy", "no-referrer")
    h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if _is_https(request):
        h.setdefault("Strict-Transport-Security",
                     "max-age=31536000; includeSubDomains")
    # Per-user responses must never be cached. A cached /api/* response
    # replayed to the wrong person is a cross-user data leak, and there is
    # always at least one cache in the path (the reverse proxy, the
    # browser, whatever a corporate network runs). no-store closes the
    # whole class outright rather than trusting each one's defaults.
    if request.url.path.startswith(("/api/", "/auth/")) or (request.url.path == _OUTLOOK_CHECK and _outlook_button_on()):
        h["Cache-Control"] = "no-store"
    else:
        # Pages and /static had no Cache-Control at all, so browsers guessed
        # a lifetime from Last-Modified and could serve last week's CSS with
        # today's HTML after a deploy. no-cache still caches, but checks the
        # ETag first: a tiny 304 when nothing changed, the new file when it
        # did.
        h.setdefault("Cache-Control", "no-cache")
    return response


# Named for a Firebase Hosting constraint the app no longer runs under:
# its rewrite layer dropped every request cookie except one literally
# called "__session". Kept because the name is arbitrary and renaming it
# would sign out every existing session to gain nothing.
_COOKIE = "__session"
_GUEST_AI_COOKIE = "__guest_ai"
# Ties a Google sign-in to the browser that started it.
_SIGNIN_COOKIE = "__signin"
_SIGNIN_PATH = "/auth/google"
# The same for Microsoft. Its own name and path, so the two never mix.
_MS_SIGNIN_COOKIE = "__signin_ms"
_MS_SIGNIN_PATH = "/auth/microsoft"
_ms_keys = microsoft_signin.KeySet()
# Signing in the browser extension. While a sign-in started from the extension
# is open, this cookie names the server's note of the extension's challenge,
# so the end of the sign-in can hand the extension its own session.
_EXT_SIGNIN_COOKIE = "__signin_ext"
_EXT_SIGNIN_PATH = "/auth"
_EXT_CODE_SECONDS = 120
_EXT_CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}")
_EXT_LINK = re.compile(r"[A-Za-z0-9_-]{20,64}")
_EXT_ORIGIN = re.compile(r"(chrome|moz|safari-web)-extension://[A-Za-z0-9._-]+")
# The only requests the extension makes with its own session.
_EXT_SESSION_PATHS = frozenset({"/api/scan", "/api/scan/image", "/api/investigate",
                                "/api/feedback", "/api/me", "/api/logout"})

_GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
_GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
_GOOGLE_TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"


def _google_configured() -> bool:
    return bool(os.environ.get("GOOGLE_CLIENT_ID")
                and os.environ.get("GOOGLE_CLIENT_SECRET"))


def _redirect_uri(request: Request) -> str:
    # OAUTH_REDIRECT_URL wins (needed behind a reverse proxy / custom domain).
    return os.environ.get("OAUTH_REDIRECT_URL") or \
        str(request.base_url).rstrip("/") + "/auth/google/callback"


def _microsoft_configured() -> bool:
    return bool(os.environ.get("MICROSOFT_CLIENT_ID")
                and os.environ.get("MICROSOFT_CLIENT_SECRET"))


def _microsoft_redirect_uri(request: Request) -> str:
    # MICROSOFT_REDIRECT_URL wins. Otherwise use the site Google's callback is
    # pinned to (OAUTH_REDIRECT_URL), so both come back to the same origin.
    if os.environ.get("MICROSOFT_REDIRECT_URL"):
        return os.environ["MICROSOFT_REDIRECT_URL"]
    if os.environ.get("OAUTH_REDIRECT_URL"):
        pinned = urlparse(os.environ["OAUTH_REDIRECT_URL"])
        return f"{pinned.scheme}://{pinned.netloc}/auth/microsoft/callback"
    return str(request.base_url).rstrip("/") + "/auth/microsoft/callback"


# --------------------------------------------------------------------------
# Auth plumbing
# --------------------------------------------------------------------------

def _extension_session(connection) -> str:
    """The extension's own session, sent as a bearer token on the few routes
    it calls. Lets it stay signed in when the browser keeps the site's cookie
    from it (private windows, strict cookie settings)."""
    if connection.url.path not in _EXT_SESSION_PATHS:
        return ""
    scheme, _, token = connection.headers.get("authorization", "").partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


def current_user(request: Request,
                 session_cookie: str = Cookie(default="", alias=_COOKIE)) -> dict | None:
    token = _extension_session(request)
    return (token and db.user_for_session(token, "extension")) or db.user_for_session(session_cookie)


def require_user(user: dict | None = Depends(current_user)) -> dict:
    if not user:
        raise HTTPException(status_code=401, detail="Sign in to open a case.")
    return user


@app.get("/auth/google")
def auth_google(request: Request, next_path: str = Query("", alias="next"),
                link: str = "") -> RedirectResponse:
    """Kick off the Google OAuth 2.0 authorization-code flow."""
    if not _google_configured():
        return RedirectResponse("/login?error=not_configured")
    # Kept on the server, where it expires and works once, and in a cookie, so
    # only the browser that started this sign-in can finish it. Where to go
    # afterwards and the extension sign-in it belongs to stay with it.
    bound = _extension_link(request, link)
    state = db.create_oauth_state("google", next_path=next_page.safe_next(next_path), link=bound)
    params = urlencode({
        "client_id": os.environ["GOOGLE_CLIENT_ID"],
        "redirect_uri": _redirect_uri(request),
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        # select_account: always show Google's account chooser, even when
        # the browser already has exactly one active Google session. This
        # is a security tool -- a silent, no-confirmation sign-in (which is
        # what Google does by default here) reads as "this site logged me
        # in without asking," which is exactly what happened and alarmed
        # a user testing in what they believed was a clean session.
        "prompt": "select_account",
    })
    response = RedirectResponse(f"{_GOOGLE_AUTH_URL}?{params}")
    # Lax, not Strict: Google sends the browser back here from its own site.
    response.set_cookie(_SIGNIN_COOKIE, state, max_age=db.OAUTH_STATE_MINUTES * 60,
                        path=_SIGNIN_PATH, httponly=True, samesite="lax",
                        secure=_is_https(request))
    _settle_extension_link(request, response, link)
    return response


@app.get("/auth/google/callback")
def auth_google_callback(request: Request, code: str = "", state: str = ""
                         ) -> RedirectResponse:
    # Without the cookie check, a callback link started by someone else would
    # sign this browser in to their account.
    started_here = hmac.compare_digest(
        request.cookies.get(_SIGNIN_COOKIE, "").encode(), state.encode())
    started = db.consume_oauth_state(state) if code and started_here else None
    if not started:
        return RedirectResponse("/login?error=state")
    try:
        token = http.post(_GOOGLE_TOKEN_URL, data={
            "code": code,
            "client_id": os.environ["GOOGLE_CLIENT_ID"],
            "client_secret": os.environ["GOOGLE_CLIENT_SECRET"],
            "redirect_uri": _redirect_uri(request),
            "grant_type": "authorization_code",
        }, timeout=10).json()
        # Google validates the id_token's signature server-side for us.
        info = http.get(_GOOGLE_TOKENINFO_URL,
                        params={"id_token": token["id_token"]},
                        timeout=10).json()
    except Exception:
        return RedirectResponse("/login?error=google")

    if info.get("aud") != os.environ["GOOGLE_CLIENT_ID"] \
            or info.get("email_verified") not in ("true", True) \
            or not info.get("email"):
        return RedirectResponse("/login?error=verify")

    user = db.upsert_google_user(info["email"], info.get("name", ""),
                                 info.get("sub", ""))
    return _signed_in(request, user, _SIGNIN_COOKIE, _SIGNIN_PATH,
                      next_page.safe_next(started["next"]), started["link"])


def _signed_in(request: Request, user: dict | None, signin_cookie: str, signin_path: str,
               after: str = "", link: str = "") -> RedirectResponse:
    """The end of every sign-in: drop the one-sign-in cookie, carry this
    browser's guest review, and start the session. A sign-in the extension
    started ends on its one-click Connect step; any other ends on `after`
    (a page next_page.safe_next allowed) or the dashboard."""
    try:
        session = db.create_session(user["id"]) if user else None
    except sqlite3.IntegrityError:
        session = None
    if session is None:    # the account was erased while this sign-in finished
        return RedirectResponse("/login?error=state")
    if link and _EXT_LINK.fullmatch(link) and _extension_link(request, link):
        page = f"/auth/extension/connect?link={link}"
    else:
        page = quote(after, safe=next_page.SAFE_URL_CHARS) if after else "/dashboard"
    response = RedirectResponse(page)
    response.delete_cookie(signin_cookie, path=signin_path, secure=_is_https(request),
                           httponly=True, samesite="lax")
    # Carry only this browser's review, never someone else's on a shared IP.
    # Clearing the cookie before login can buy one extra review. The IP
    # allowance and the global guest budget are enforced independently.
    if day := request.cookies.get(_GUEST_AI_COOKIE):
        db.carry_guest_ai(user["id"], day)
        response.delete_cookie(_GUEST_AI_COOKIE, secure=_is_https(request),
                               httponly=True, samesite="lax")
    # secure=True everywhere except plain-HTTP local dev, so the session
    # token can never travel over an unencrypted connection.
    response.set_cookie(_COOKIE, session,
                        max_age=db.SESSION_DAYS * 86400,
                        httponly=True, samesite="lax",
                        secure=_is_https(request))
    return response


@app.get("/auth/microsoft")
def auth_microsoft(request: Request, next_path: str = Query("", alias="next"),
                   link: str = "") -> RedirectResponse:
    """Start Sign in with Microsoft: OpenID Connect, code flow with PKCE."""
    if not _microsoft_configured():
        return RedirectResponse("/login?error=not_configured")
    # The verifier and nonce stay on the server with the state. The browser
    # gets only the state, in a cookie scoped to this path, like Google's.
    verifier, challenge = microsoft_signin.new_pkce()
    nonce = secrets.token_urlsafe(24)
    bound = _extension_link(request, link)
    state = db.create_oauth_state("microsoft", verifier, nonce,
                                  next_page.safe_next(next_path), bound)
    response = RedirectResponse(microsoft_signin.authorize_url(
        client_id=os.environ["MICROSOFT_CLIENT_ID"],
        redirect_uri=_microsoft_redirect_uri(request),
        state=state, nonce=nonce, challenge=challenge))
    # Lax, not Strict: Microsoft sends the browser back here from its own site.
    response.set_cookie(_MS_SIGNIN_COOKIE, state, max_age=db.OAUTH_STATE_MINUTES * 60,
                        path=_MS_SIGNIN_PATH, httponly=True, samesite="lax",
                        secure=_is_https(request))
    _settle_extension_link(request, response, link)
    return response


@app.get("/auth/microsoft/callback")
def auth_microsoft_callback(request: Request, code: str = "", state: str = "",
                            error: str = "") -> RedirectResponse:
    if not _microsoft_configured():
        return RedirectResponse("/login?error=not_configured")
    # Without the cookie check, a callback link started by someone else would
    # sign this browser in to their account.
    started_here = hmac.compare_digest(
        request.cookies.get(_MS_SIGNIN_COOKIE, "").encode(), state.encode())
    if not started_here:
        return RedirectResponse("/login?error=state")
    stored = db.consume_oauth_state(state, "microsoft")
    if not stored:
        return RedirectResponse("/login?error=state")
    if error or not code:
        # They cancelled, or Microsoft refused. The state is used up either way.
        return RedirectResponse("/login?error=microsoft")
    try:
        id_token = microsoft_signin.redeem_code(
            code=code, verifier=stored["verifier"],
            client_id=os.environ["MICROSOFT_CLIENT_ID"],
            client_secret=os.environ["MICROSOFT_CLIENT_SECRET"],
            redirect_uri=_microsoft_redirect_uri(request), post=http.post)
        who = microsoft_signin.verify_id_token(
            id_token, client_id=os.environ["MICROSOFT_CLIENT_ID"],
            nonce=stored["nonce"], keys=_ms_keys)
    except microsoft_signin.SignInError as exc:
        # A fixed reason only: never the code, the token or a claim.
        logger.warning("Microsoft sign-in refused: %s", exc)
        return RedirectResponse("/login?error=microsoft")
    # (tid, oid) is the account. The email is for display and support only and
    # never finds, links or authorizes anything (see db.upsert_microsoft_user).
    user = db.upsert_microsoft_user(who.tid, who.oid, who.name, who.contact_email)
    return _signed_in(request, user, _MS_SIGNIN_COOKIE, _MS_SIGNIN_PATH,
                      next_page.safe_next(stored["next"]), stored["link"])


def _extension_handoff(user_id: int, challenge: str) -> str:
    """Where a sign-in for the extension ends: a page whose address carries a
    one-time code after the #, which never reaches a server. Only the
    extension that made the challenge holds the secret that redeems it."""
    expires = int(time.time()) + _EXT_CODE_SECONDS
    code = db.create_oauth_state("extension", challenge, f"{user_id}:{expires}")
    return f"/auth/extension/done#{code}"


def _extension_link(request: Request, link: str) -> str:
    """The extension sign-in this tab belongs to, or "" for none."""
    held = request.cookies.get(_EXT_SIGNIN_COOKIE, "")
    return link if link and held and hmac.compare_digest(link.encode(), held.encode()) else ""


def _settle_extension_link(request: Request, response: Response, link: str) -> None:
    """Close the extension sign-in this browser had open when a website
    sign-in starts."""
    if not link:
        response.delete_cookie(_EXT_SIGNIN_COOKIE, path=_EXT_SIGNIN_PATH,
                               secure=_is_https(request), httponly=True, samesite="lax")


@app.get("/auth/extension")
def auth_extension(request: Request, challenge: str = "", via: str = "") -> RedirectResponse:
    """Start signing in the browser extension, in a tab it opened and watches."""
    if not _EXT_CHALLENGE.fullmatch(challenge):
        return RedirectResponse("/login?error=state")
    link = db.create_oauth_state("extension-start", challenge)
    query = urlencode({"from": "extension", "link": link})
    if db.user_for_session(request.cookies.get(_COOKIE, "")):
        target = f"/auth/extension/connect?link={link}"
    elif via == "google" and _google_configured():
        target = f"/auth/google?link={link}"
    elif via == "microsoft" and _microsoft_configured():
        target = f"/auth/microsoft?link={link}"
    else:
        target = f"/login?{query}"
    response = RedirectResponse(target)
    response.set_cookie(_EXT_SIGNIN_COOKIE, link, max_age=db.EXTENSION_START_MINUTES * 60,
                        path=_EXT_SIGNIN_PATH, httponly=True, samesite="lax",
                        secure=_is_https(request))
    return response


@app.get("/auth/extension/connect")
def auth_extension_connect_page(request: Request) -> Response:
    """The Connect step, naming the account the extension will be signed in to."""
    user = db.user_for_session(request.cookies.get(_COOKIE, ""))
    who = (user.get("email") or user.get("name") or "") if user else ""
    page = template = (STATIC / "extension-connect.html").read_text()
    if who:
        page = page.replace("ACCOUNT_NAME", html.escape(who))
    else:
        page = re.sub(r'\s*<p class="account">.*?</p>', "", page, count=1)
    # The scripts it may run come from the file, never from the name put in it.
    return HTMLResponse(page, headers={"Content-Security-Policy": pages.rules_for(template, _CSP)})


@app.post("/auth/extension/connect")
def auth_extension_connect(request: Request, link: str = "") -> RedirectResponse:
    """Someone already signed in on the website pressed "Connect": give the
    extension that opened this tab its own sign-in."""
    if not _same_origin_fetch(request):
        raise HTTPException(403, detail="Connect from the CatPhish page.")
    bound = _extension_link(request, link)
    user = db.user_for_session(request.cookies.get(_COOKIE, ""))
    if not user:
        query = urlencode({"from": "extension", "link": link})
        return RedirectResponse(f"/login?{query}", status_code=303)
    started = db.consume_oauth_state(bound, "extension-start") if bound else None
    challenge = started["verifier"] if started else ""
    if not _EXT_CHALLENGE.fullmatch(challenge):
        return RedirectResponse("/login?error=state", status_code=303)
    response = RedirectResponse(_extension_handoff(user["id"], challenge), status_code=303)
    response.delete_cookie(_EXT_SIGNIN_COOKIE, path=_EXT_SIGNIN_PATH,
                           secure=_is_https(request), httponly=True, samesite="lax")
    return response


@app.get("/auth/extension/done")
def auth_extension_done() -> pages.Page:
    return _page("extension-done.html")


_EXT_CODE = re.compile(r"[A-Za-z0-9_-]{20,64}")
_EXT_VERIFIER = re.compile(r"[A-Za-z0-9_-]{43,128}")
# A code and a verifier fit easily in this.
_EXT_SESSION_BODY_BYTES = 4096


async def _small_body(request: Request, limit: int) -> bytes | None:
    """The request body, or None when it is larger than `limit` bytes."""
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            return None
    return body


@app.post("/api/extension/session")
async def api_extension_session(request: Request) -> dict:
    """Swap the one-time code for the extension's own session."""
    refused = HTTPException(400, detail="Sign-in expired. Try signing in again.")
    origin = request.headers.get("origin")
    if origin is not None and not _EXT_ORIGIN.fullmatch(origin):
        raise HTTPException(403, detail="Sign in from the CatPhish extension.")
    raw = await _small_body(request, _EXT_SESSION_BODY_BYTES)
    if raw is None:
        raise refused
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):
        raise refused from None
    code = body.get("code") if isinstance(body, dict) else None
    verifier = body.get("verifier") if isinstance(body, dict) else None
    if not isinstance(code, str) or not isinstance(verifier, str) \
            or not _EXT_CODE.fullmatch(code) or not _EXT_VERIFIER.fullmatch(verifier):
        raise refused
    token = await asyncio.to_thread(_redeem_extension_code, code, verifier)
    if not token:
        raise refused
    return {"token": token}


def _redeem_extension_code(code: str, verifier: str) -> str:
    stored = db.consume_oauth_state(code, "extension")
    if not stored:
        return ""
    digest = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    user_id, _, expires = stored["nonce"].partition(":")
    if not hmac.compare_digest(challenge.encode(), stored["verifier"].encode()) \
            or not expires.isdigit() or int(expires) < time.time():
        return ""
    try:
        return db.create_session(int(user_id), "extension")
    except sqlite3.IntegrityError:    # the account was erased since
        return ""


@app.post("/api/logout")
def api_logout(request: Request, response: Response,
               session_cookie: str = Cookie(default="", alias=_COOKIE)) -> dict:
    # The extension signs out only its own session, never the website's.
    if token := _extension_session(request):
        db.delete_session(token, "extension")
        return {"ok": True}
    db.delete_session(session_cookie)
    response.delete_cookie(_COOKIE)
    return {"ok": True}


@app.get("/api/me")
def api_me(user: dict | None = Depends(current_user)) -> dict:
    return {"user": user}


# --------------------------------------------------------------------------
# Sign in with an email code or link (rules in threadline/email_signin.py)
#
# 1. POST /auth/email/start mails a 6-digit code and a one-time link. Same
#    reply for every address. The browser gets an HttpOnly cookie that ties
#    the code to it.
# 1b. "Resend code" posts /auth/email/resend: a new email to the same address,
#    after a wait that grows with each one. The new code replaces the old.
# 1a. The code: the sign-in page posts it to /auth/email/code with that
#    cookie, and is signed in there and then. Steps 2 to 4 are the link.
# 2. The link opens GET /auth/email/verify, a page that only shows a "Sign in"
#    button. Its code sits after the "#", so it never reaches the server here.
# 3. The page asks POST /auth/email/check which address the code is for, which
#    also gives it this browser's CSRF value. Nothing is used up yet, so a mail
#    scanner opening the link ahead of the person changes nothing.
# 4. The button posts to /auth/email/verify, which uses the code up and signs
#    in exactly as Google does (_signed_in).
# --------------------------------------------------------------------------

_EMAIL_SIGNIN_COOKIE = "__signin_email"
# Holds the pending value that ties a code to the browser that asked for it.
_EMAIL_CODE_COOKIE = "__signin_email_code"
_EMAIL_SIGNIN_PATH = "/auth/email"
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def _email_link_origin(request: Request) -> str | None:
    """The site that links in sign-in emails point to. On a public server it is
    never read from the request: a forged Host header would otherwise mail
    someone a working code on another site."""
    for name in ("REPORTIT_PUBLIC_URL", "OAUTH_REDIRECT_URL"):
        if value := os.environ.get(name):
            pinned = urlparse(value)
            if pinned.scheme in ("https", "http") and pinned.netloc:
                return f"{pinned.scheme}://{pinned.netloc}"
    # Local development: a link to localhost is no use to anyone else.
    if request.url.hostname in _LOCAL_HOSTS:
        return str(request.base_url).rstrip("/")
    return None


def _email_signin_ready(request: Request) -> bool:
    return mailer.reaches_anyone() and _email_link_origin(request) is not None


def _email_network(request: Request) -> str:
    # The client's address the way _client_ip_hash finds it, but bucketed: an
    # IPv6 network counts as one (email_signin.network_key).
    ip = ""
    if _trust_proxy():
        parts = [p.strip() for p in (request.headers.get("x-forwarded-for") or "").split(",")
                 if p.strip()]
        ip = parts[-1] if parts else ""
    return db.scramble(email_signin.network_key(
        ip or (request.client.host if request.client else "")))


# Sign-in emails go out on their own few threads. The reply waits this long to
# hear that one couldn't be sent; a slower mail server finishes on its own.
_SIGNIN_MAIL = ThreadPoolExecutor(4, thread_name_prefix="signin-mail")
_SIGNIN_MAIL_WAIT_S = 8
_NOT_SENT = ("We couldn't send the email just now. Please try again in a few minutes, "
             "or continue with Google.")


def _send_signin_email(address: str, code: str, link: str, send_id: int) -> bool:
    """True when the email went."""
    # Only when the mail server was never reached does the send not count. A
    # refused address still counts, or refused addresses would cost nothing.
    ending = mailer.send_signin_link(address, code, link, email_signin.LINK_MINUTES)
    if ending == "failed":
        email_signin.refund(send_id)
    return ending == "sent"


def _same_origin_fetch(request: Request) -> bool:
    # Browsers that send Sec-Fetch-Site say where a request came from. Older
    # ones don't, and are covered by the JSON body or the CSRF cookie instead.
    return request.headers.get("sec-fetch-site", "same-origin") == "same-origin"


class EmailSigninRequest(BaseModel):
    email: str = Field(max_length=320)
    next: str = Field("", max_length=2048)
    link: str = Field("", max_length=64)


class EmailSigninCode(BaseModel):
    token: str = Field(max_length=64)


class EmailSigninTyped(BaseModel):
    code: str = Field(max_length=32)


@app.post("/auth/email/start")
def auth_email_start(req: EmailSigninRequest, request: Request, response: Response):
    """Mail a sign-in link. The reply never says whether an account exists."""
    if not _same_origin_fetch(request):
        raise HTTPException(403, detail="Start from the CatPhish sign-in page.")
    address = email_signin.normalize(req.email)
    if not address:
        raise HTTPException(422, detail="Enter your full email address, like name@example.com.")
    origin = _email_link_origin(request)
    if not mailer.reaches_anyone() or origin is None:
        raise HTTPException(503, detail="Email sign-in isn't available right now. "
                            "Continue with Google instead.")
    return _issue_signin_email(request, response, origin, address,
                               req.next, _extension_link(request, req.link))


def _issue_signin_email(request: Request, response: Response, origin: str, address: str,
                        next_path: str, link: str, replaces: str = "") -> dict | Response:
    """Make a code for `address`, tie it to this browser and mail it. Every
    address gets the same reply and the same wait. `replaces` is the pending
    value whose code and link stop working (a resend)."""
    try:
        issued = email_signin.request_link(address, _email_network(request), next_path, link,
                                           replaces=replaces)
    except email_signin.Refused as refused:
        if refused.reason == "address":
            raise HTTPException(429, detail="That address has had several sign-in links "
                                "in the last hour. Check your spam or junk folder, or try "
                                "again later.") from None
        if refused.reason == "wait":
            raise HTTPException(429, detail="A code was asked for moments ago. You can ask for "
                                f"another in {refused.wait} seconds.",
                                headers={"Retry-After": str(refused.wait)}) from None
        if refused.reason == "locked":
            raise HTTPException(410, detail="Too many wrong codes for this address today. "
                                "Open the link in the email instead.") from None
        if refused.reason == "network":
            raise HTTPException(429, detail="Too many sign-in emails from this network. "
                                "Try again later, or continue with Google.") from None
        raise HTTPException(503, detail="Email sign-in is busy today. Try again "
                            "tomorrow, or continue with Google.") from None
    # Ties the code to this browser. Strict, so only this site's own page
    # ever sends it back. A newer request replaces it: the newest code wins.
    response.set_cookie(_EMAIL_CODE_COOKIE, issued.pending,
                        max_age=email_signin.LINK_MINUTES * 60, path=_EMAIL_SIGNIN_PATH,
                        httponly=True, samesite="strict", secure=_is_https(request))
    # Every address is mailed, with or without an account, so neither the wait
    # nor a failed send says anything about one.
    sending = _SIGNIN_MAIL.submit(_send_signin_email, address, issued.code,
                                  f"{origin}/auth/email/verify#token={issued.token}",
                                  issued.send_id)
    try:
        if not sending.result(_SIGNIN_MAIL_WAIT_S):
            # With the cookie, so "Resend code" works once mail does.
            reply = JSONResponse({"detail": _NOT_SENT}, 503)
            reply.raw_headers.extend(h for h in response.raw_headers if h[0] == b"set-cookie")
            return reply
    except StillSending:
        return {"ok": True, "sending": True, "message": email_signin.SENDING_REPLY,
                "resend_in": issued.wait}
    return {"ok": True, "message": email_signin.SENT_REPLY, "resend_in": issued.wait}


class EmailSigninResend(BaseModel):
    pass


@app.post("/auth/email/resend")
def auth_email_resend(req: EmailSigninResend, request: Request, response: Response):
    """The "Resend code" button: a new email to the address this browser asked for, with
    the same limits and wait as asking again. The old code stops working."""
    if not _same_origin_fetch(request):
        raise HTTPException(403, detail="Ask from the CatPhish sign-in page.")
    origin = _email_link_origin(request)
    if not mailer.reaches_anyone() or origin is None:
        raise HTTPException(503, detail="Email sign-in isn't available right now. "
                            "Continue with Google instead.")
    pending = request.cookies.get(_EMAIL_CODE_COOKIE, "")
    asked = email_signin.pending_request(pending)
    if not asked:
        raise HTTPException(410, detail="That code has expired or was already used. "
                            "Enter your email again to get a new one.")
    return _issue_signin_email(request, response, origin, asked["email"],
                               asked["next"], asked["link"], replaces=pending)


@app.post("/auth/email/code")
def auth_email_code(req: EmailSigninTyped, request: Request) -> Response:
    """The code typed on the sign-in page. Works only in the browser that
    asked for it. Signs in and says where to go next."""
    if not _same_origin_fetch(request):
        raise HTTPException(403, detail="Type the code on the CatPhish sign-in page.")
    code = email_signin.clean_code(req.code)
    if not code:
        raise HTTPException(422, detail="Enter the 6-digit code from the email.")
    result = email_signin.use_code(request.cookies.get(_EMAIL_CODE_COOKIE, ""), code)
    if result.status == "wrong":
        raise HTTPException(400, detail="That code isn't right. Check the newest email "
                            f"and try again ({result.left} tries left).")
    if result.status == "dead":
        raise HTTPException(410, detail="Too many wrong tries for this code. Use the link "
                            "in the email, or ask for a new code.")
    if result.status == "locked":
        # Someone may be guessing codes for this address. Codes rest for a
        # day; the link in the email still works.
        raise HTTPException(410, detail="Too many wrong codes for this address today. "
                            "Open the link in the email instead.")
    if result.status != "ok":
        raise HTTPException(410, detail="That code has expired or was already used, "
                            "or it was asked for in another browser. Ask for a new one here.")
    found = result.found
    user = db.get_user(found["user_id"])
    # Back where they started, or on the extension's Connect step, as the link does.
    signed_in = _signed_in(request, user, _EMAIL_CODE_COOKIE, _EMAIL_SIGNIN_PATH,
                           after=found["next"], link=found["link"])
    target = signed_in.headers.get("location") or "/dashboard"
    reply = Response(json.dumps({"ok": True, "next": target}), media_type="application/json")
    reply.raw_headers.extend((k, v) for k, v in signed_in.raw_headers if k == b"set-cookie")
    return reply


@app.get("/auth/email/verify")
def page_email_verify() -> pages.Page:
    return _page("email-signin.html")


@app.post("/auth/email/check")
def auth_email_check(req: EmailSigninCode, request: Request, response: Response) -> dict:
    """Which address a code signs in, so the page can show it. Doesn't use the
    code up. Sets the CSRF value the "Sign in" button must send back."""
    if not _same_origin_fetch(request):
        raise HTTPException(403, detail="Open the link from your email.")
    address = email_signin.peek(req.token)
    if not address:
        raise HTTPException(410, detail="This link has expired or was already used.")
    # Kept when this browser already has one, so a second tab doesn't break
    # the first one's button.
    csrf = request.cookies.get(_EMAIL_SIGNIN_COOKIE, "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", csrf):
        csrf = secrets.token_urlsafe(32)
    # Strict: only this site's own page ever sends it back.
    response.set_cookie(_EMAIL_SIGNIN_COOKIE, csrf, max_age=email_signin.LINK_MINUTES * 60,
                        path=_EMAIL_SIGNIN_PATH, httponly=True, samesite="strict",
                        secure=_is_https(request))
    return {"email": address, "csrf": csrf}


@app.post("/auth/email/verify")
async def auth_email_verify(request: Request) -> RedirectResponse:
    """The "Sign in" button: use the code up and start the session."""
    refused = RedirectResponse("/login?error=state", status_code=303)
    # The form is two short fields. Read no more than that needs.
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > 4096:
            return refused
    try:
        form = parse_qs(body.decode("ascii"), max_num_fields=4)
    except ValueError:  # not ASCII, or too many fields
        return refused
    token = (form.get("token") or [""])[0]
    csrf = (form.get("csrf") or [""])[0]
    cookie = request.cookies.get(_EMAIL_SIGNIN_COOKIE, "")
    # Checked before the code is touched, so a forged post can't use it up.
    if not _same_origin_fetch(request) or not csrf or not cookie \
            or not hmac.compare_digest(cookie.encode(), csrf.encode()):
        return refused
    found = await asyncio.to_thread(email_signin.consume, token)
    if not found:
        return RedirectResponse("/login?error=email_link", status_code=303)
    user = await asyncio.to_thread(db.get_user, found["user_id"])
    response = await asyncio.to_thread(_signed_in, request, user,
                                       _EMAIL_SIGNIN_COOKIE, _EMAIL_SIGNIN_PATH,
                                       found["next"], found["link"])
    response.status_code = 303  # a GET of the next page, not a second POST
    return response


# --------------------------------------------------------------------------
# Scanning
# --------------------------------------------------------------------------

class ScanRequest(BaseModel):
    raw: str
    offline: bool = False
    # Anything else used to be scanned silently as an email; a typo in a
    # client should get a 422 that names the field instead.
    kind: Literal["email", "sms"] = "email"
    sender: str = ""       # SMS sender number/address (sms only)
    # A random id the page repeats when it tries the same scan again
    # (admission.Attempts). Anything we can't use is ignored, never a 422.
    attempt: Any = None


def _sightings_finding(sender: str, urls) -> list[Finding]:
    """Cross-reference this instance's scan history.

    Only a track record of prior MALICIOUS/SUSPICIOUS verdicts for this
    sender/domain counts as a warning sign. Raw appearance count doesn't:
    a high-volume real sender (a bank, a delivery service, a government
    agency) gets scanned by cautious users a lot too, and that should
    never make its legitimate mail look more suspicious over time.
    """
    top_domain = next((u.domain for u in urls if u.domain), "")
    # A phish that links to the real microsoft.com (a common trick, to look
    # legitimate) must never mark microsoft.com itself as an offender.
    if urlscan.is_legit_brand_domain(top_domain):
        top_domain = ""
    seen = db.prior_sightings(sender, top_domain)
    bad = []
    if seen["sender_bad"]:
        bad.append(f"sender {sender} reported as a scam by "
                   f"{seen['sender_bad']} other account(s)")
    if seen["domain_bad"]:
        bad.append(f"domain {top_domain} reported as a scam by "
                   f"{seen['domain_bad']} other account(s)")
    if bad:
        return [Finding(WARN, "Repeat offender",
                        "Seen before on this instance: " + " and ".join(bad) + ".",
                        weight=10, category="history")]
    if seen["sender_total"] or seen["domain_total"]:
        return [Finding(OK, "Known sender",
                        "Seen before on this instance, and nobody has "
                        "confirmed it as a scam.", category="history")]
    return []


def _email_enrichment(email, urls) -> list[Finding]:
    return _sightings_finding(email.from_addr, urls)


def _reading_the_sender(access: _ScanAccess, user: dict | None):
    """_email_enrichment, and for an account also whether the headers prove who
    sent the email. That's kept beside the case, never in it (senders.py)."""
    def enrich(email, urls) -> list[Finding]:
        if user is not None:
            try:
                access.sender_check = senders.check(email, access.fetched)
            except Exception as e:     # then it isn't proven, and the scan goes on
                logger.warning("sender check failed: %s", type(e).__name__)
        return _email_enrichment(email, urls)
    return enrich


def _sms_enrichment(sender: str, urls) -> list[Finding]:
    return _sightings_finding(sender.strip().lower(), urls)


_AI_FAILURES_TO_REPORT = 5


def _ai_opinion(case_dict: dict, own_key=None, may_retry=lambda: True,
                may_escalate=lambda: True) -> tuple:
    """Independent AI read of a finished case: (opinion, key_problem).

    opinion is None on any failure. Fails soft: the heuristic verdict
    stands alone then. key_problem is a plain-English message for the
    person when their own key was used and didn't work, else None. A
    failed own-key call never falls back to the server's key: they asked
    for their account to be billed, so the scan goes on without AI.
    A second opinion (ai.should_escalate) is charged through may_escalate,
    like a retry through may_retry.
    """
    try:
        try:
            return plain_opinion(ai.analyze_case(case_dict, api_key=own_key,
                                                 may_escalate=may_escalate)), None
        except Exception as e:
            # On the server's key, one more try: a timeout, an overloaded
            # model, a dropped connection, or a refusal (a second asking can
            # answer). Never on the person's own key, which they pay for.
            # A retry is charged like a first try (may_retry): a guest's to
            # the shared daily guest budget.
            if own_key is not None or not may_retry():
                raise
            logger.info("AI analysis failed once (%s), trying again", type(e).__name__)
            return plain_opinion(ai.analyze_case(case_dict, api_key=own_key,
                                                 may_escalate=may_escalate)), None
    except Exception as e:
        if own_key is not None and userkey.is_rejection(e):
            logger.info("AI analysis: the person's own %s key was rejected (%s)",
                        own_key.provider, type(e).__name__)
            return None, userkey.rejected_message(own_key)
        # Logged so a misconfigured model or key shows up in the server
        # log instead of every scan silently using the heuristic score.
        # Only the exception's type: its text could quote the request.
        logger.warning("AI analysis failed%s: %s",
                       f" (own {own_key.provider} key)" if own_key is not None else "",
                       type(e).__name__)
        if own_key is None and ai.failed_in_a_row() >= _AI_FAILURES_TO_REPORT:
            mailer.tell_owner("ai_failing")
        if own_key is not None:
            return None, userkey.problem_message(e, own_key)
        return None, None


def _http_user_key(request: Request, user: dict | None):
    """The person's own AI key from the X-Anthropic-Key
    header (with an OpenRouter model choice from X-AI-Model), or None.
    Raises a 400 for a malformed key or a model outside the allowlist and a
    401 for a guest, and no message repeats what was sent."""
    try:
        key = userkey.parse(request.headers.get(userkey.HEADER),
                            request.headers.get(userkey.MODEL_HEADER))
    except (userkey.InvalidKey, userkey.InvalidModel) as e:
        raise HTTPException(status_code=400, detail=str(e))
    if key is not None and user is None:
        # Guests can't use their own key. Checked before the guest
        # quota, so a refused request doesn't spend a free scan.
        raise HTTPException(status_code=401, detail=userkey.GUEST_MESSAGE)
    return key


def _ws_user_key(req: dict, user: dict | None):
    """Same as _http_user_key, for the first WebSocket message, where the
    key arrives as a field (browsers can't set WebSocket headers). Pops it,
    so the request dict that stays in scope no longer holds it. Returns
    (key, error_message)."""
    try:
        key = userkey.parse(req.pop(userkey.WS_FIELD, None),
                            req.pop(userkey.MODEL_WS_FIELD, None))
    except (userkey.InvalidKey, userkey.InvalidModel) as e:
        return None, str(e)
    if key is not None and user is None:
        return None, userkey.GUEST_MESSAGE
    return key, None


# Generous for any real email (most are under 100 KB with headers), but a
# hard stop against someone feeding the parser/OCR multi-hundred-MB blobs.
_MAX_RAW_CHARS = 1_500_000

# A phone screenshot is normally well under 2 MB. The body gets a little
# slack for multipart headers; the file itself is held to the 5 MB limit.
_MAX_IMAGE_BYTES = 5 * 1024 * 1024
_MAX_IMAGE_BODY_BYTES = _MAX_IMAGE_BYTES + 64 * 1024
_IMAGE_TOO_LARGE = (
    "That screenshot is too large to scan (5 MB limit). Crop it to the "
    "message, or paste the text instead.")


def _is_supported_image(data: bytes) -> bool:
    """Magic-byte check for PNG, JPEG, WebP, and GIF."""
    return (
        data.startswith(b"\x89PNG\r\n\x1a\n")
        or data.startswith(b"\xff\xd8\xff")
        or (len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP")
        or data.startswith((b"GIF87a", b"GIF89a"))
    )


def _parse_multipart(content_type: str, body: bytes) -> dict[str, tuple[str, bytes]]:
    """Parse a multipart/form-data body into field name -> (type, bytes).

    The app has no python-multipart dependency, and it only needs the one
    small form `/api/scan/image` accepts, so the stdlib MIME parser does it.
    """
    if "\r" in content_type or "\n" in content_type:
        return {}
    header = (f"Content-Type: {content_type}\r\n"
              "MIME-Version: 1.0\r\n\r\n").encode("latin-1", errors="ignore")
    message = read_message(header + body)
    fields: dict[str, tuple[str, bytes]] = {}
    if not message.is_multipart():
        return fields
    for part in message.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if not name:
            continue
        fields[name] = (part.get_content_type(),
                        part.get_payload(decode=True) or b"")
    return fields

# Sandbox detonation limits. A newsletter can carry 40 links and each one is a
# real browser page load, so cap the count, run a few at a time, and give any
# single page a hard deadline.
_SANDBOX_MAX_URLS = int(os.environ.get("REPORTIT_SANDBOX_MAX_URLS", "5"))
# 1. On a server with limited memory a second page buys no speed and costs
# stability. Raise it only on a server with plenty of memory to spare.
_SANDBOX_CONCURRENCY = int(os.environ.get("REPORTIT_SANDBOX_CONCURRENCY", "1"))
# How many batches of links may be open at once across ALL scans. One scan's
# browser already fills this VM, so a second person scanning at the same
# moment would otherwise start another and slow both to a crawl.
_SANDBOX_BATCH_SLOTS = int(os.environ.get("REPORTIT_SANDBOX_BATCH_SLOTS", "1"))
# Longest a scan will wait for a free slot before giving up on opening links.
_SANDBOX_QUEUE_WAIT_S = float(os.environ.get("REPORTIT_SANDBOX_QUEUE_WAIT_S", "15"))
# Slack on top of the budget for starting and stopping the browser. If the
# whole stage is still running after budget + this, it is abandoned.
_SANDBOX_STAGE_GRACE_S = 20.0
# Longest a scan waits to hear how new the websites are that its links moved on to.
_AGES_WAIT_S = 5.0
_A_SITE = re.compile(r"(?=.{4,253}$)[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z][a-z0-9-]+")
_DETONATION_GATE = asyncio.Semaphore(_SANDBOX_BATCH_SLOTS)
# One page can't hold up the batch for long; the budget below bounds the lot.
_SANDBOX_TIMEOUT_MS = int(os.environ.get("REPORTIT_SANDBOX_TIMEOUT_MS", "12000"))
# Total seconds the whole batch of links may take. A scan someone is watching
# on a phone has to finish while they are still looking at it: the log shows a
# scan abandoned at 56s. Links still unopened at this point are reported as
# skipped, never silently dropped.
_SANDBOX_BUDGET_S = float(os.environ.get("REPORTIT_SANDBOX_BUDGET_S", "20"))
# Base64 chars, ~= 400 KB of JPEG. Bigger screenshots are dropped, not cut.
_SANDBOX_MAX_SHOT_B64 = 550_000
# Cloaking check (threadline/cloaking.py): after the batch, links that loaded
# are opened once more as a different visitor, in the same browser, one at a
# time, with whatever is left of the budget above. Never extends the budget.
# REPORTIT_CLOAKING=off turns the second look off.
_CLOAKING_ON = os.environ.get("REPORTIT_CLOAKING", "on").strip().lower() not in (
    "off", "0", "false", "no")
# At most this many links get a second look per scan.
_CLOAKING_MAX_URLS = int(os.environ.get("REPORTIT_CLOAKING_MAX_URLS", "2"))
# Below this many seconds of budget left, a second visit can't finish loading
# a page, so none is started.
_CLOAKING_MIN_S = 5.0


_ANON_DAILY_LIMIT = int(os.environ.get("REPORTIT_ANON_DAILY_LIMIT", "3"))
_GUEST_AI_DAILY_CAP = int(os.environ.get("REPORTIT_GUEST_AI_DAILY_CAP", "200"))
_FEEDBACK_DAILY_LIMIT = 10


_CASE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,64}$")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _trust_proxy() -> bool:
    return os.environ.get("REPORTIT_TRUST_PROXY", "off").strip().lower() in (
        "1", "true", "on", "yes"
    )


def _guest_network(ip: str) -> str:
    """The address, or the network, a guest is counted by. One phone or home
    can hold many IPv6 addresses. An IPv4 address must stay as it is, or the
    counts already kept would start again."""
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if parsed.version == 4:
        return ip
    if parsed.ipv4_mapped:
        return str(parsed.ipv4_mapped)
    return str(ipaddress.ip_network(f"{parsed}/64", strict=False))


def _client_ip_hash(client_host: str | None, headers) -> str:
    ip = ""
    if _trust_proxy() and headers is not None:
        xff_raw = headers.get("x-forwarded-for") or ""
        xff_parts = [p.strip() for p in xff_raw.split(",") if p.strip()]
        ip = xff_parts[-1] if xff_parts else ""
    if not ip:
        ip = client_host or "unknown"
    return db.scramble(hashlib.sha256(f"catphish-ip:{_guest_network(ip)}".encode("utf-8")).hexdigest()[:32])


def _guest_ip(connection) -> str:
    """Who a guest's scans are counted for: their network, or the Google
    account that tapped the button in Gmail (_work_identity)."""
    return getattr(connection.state, "counted_as", "") or _client_ip_hash(
        connection.client.host if connection.client else None, connection.headers)


# Which disclosure a client showed before it sent a guest's message. The older
# texts promised AI and link visits on the first scan of the day only, so the
# people who read those get exactly that. The newer ones cover every scan.
_DISCLOSED_FIRST_SCAN = ("1", "extension-v2")
_DISCLOSED_EVERY_SCAN = ("2", "extension-v3", "extension-v4", "shortcut-v2")
# What the card in Gmail says above its button. Only with a good Google token.
_DISCLOSED_IN_GMAIL = "gmail-v1"


def _guest_ai_scans(connection) -> int:
    """How many of a guest's daily scans may use the AI and open links. The
    marker grants no account privileges and never bypasses the shared limits."""
    headers = connection.headers
    origin = headers.get("origin", "").lower()
    marker = (connection.query_params.get("guest_ai") if isinstance(connection, WebSocket)
              else headers.get("x-catphish-guest-ai"))
    extension = origin.startswith(("chrome-extension://", "moz-extension://"))
    if getattr(connection.state, "counted_as", "") or marker == _DISCLOSED_IN_GMAIL:
        told = marker == _DISCLOSED_IN_GMAIL and getattr(connection.state, "counted_as", "")
        return _ANON_DAILY_LIMIT if told else 0
    if marker in ("extension-v2", "extension-v3", "extension-v4"):
        allowed = extension or not origin
    elif extension or origin.startswith("safari-web-extension:"):
        allowed = False
    elif marker == "shortcut-v2":
        allowed = not origin
    elif marker is not None:
        allowed = marker in _DISCLOSED_FIRST_SCAN + _DISCLOSED_EVERY_SCAN
    else:
        # Plain API clients don't send browser fetch metadata.
        allowed = not (origin or "sec-fetch-site" in headers
                       or "mozilla/" in headers.get("user-agent", "").lower())
    if not allowed:
        return 0
    return 1 if marker in _DISCLOSED_FIRST_SCAN else _ANON_DAILY_LIMIT


@dataclass
class _ScanAccess:
    ai_enabled: bool
    used: int = 0
    anon_left: int = 0
    guest_status: str = "unavailable"
    signin_prompt: bool = False
    guest_day: str | None = None
    ai_skipped: bool = False
    # Every check, including following redirects and opening links in the
    # sandbox. Accounts until their daily AI scans run out, and guests as far
    # as the text they agreed to covers it (_guest_ai_scans).
    full: bool = False
    # Set when an account has used its daily AI scans: when they come back.
    # The scan still runs, with the same basic checks a guest gets.
    limit_resets_at: str | None = None
    offline: bool = False
    # The message came from a picture of it.
    screenshot: bool = False
    # How the scan ended, kept for the "open it anyway" ticket.
    run: outcome.Run | None = None
    # The history row this scan was saved in.
    row: int | None = None
    # The AI review's words and whether they are ours (ai.agree_with_result), for the ticket.
    ai_words: tuple | None = None
    # The guest scan this used, given back if the server fails before any
    # costly step (see _refund).
    anon_use: int | None = None
    # Set once links are opened or the AI review is asked: from then on the
    # scan counts, whatever happens to it.
    costly: bool = False
    # The page's try that used this guest scan, so it can try once more on the
    # same one (admission.Attempts).
    attempt: tuple | None = None
    # The extension took this email from the mailbox itself (senders.fetched).
    fetched: bool = False
    # Whether the email is proven to come from its sender (senders.check).
    sender_check: str = ""
    # What this account's lists say about the sender. None for a guest.
    view: senders.View | None = None


_ATTEMPTS = admission.Attempts()


def _scan_access(connection, user, own_key, offline: bool, attempt=None, *message) -> _ScanAccess:
    """One admission decision for text, screenshot and streaming scans.
    `attempt` is the page's id for this try at `message`."""
    attempt = _ATTEMPTS.key(_guest_ip(connection), attempt, offline, *message)
    access = _admit_scan(connection, user, own_key, offline, attempt)
    access.offline = offline
    return access


def _no_guest_scans(refresh_at) -> HTTPException:
    return HTTPException(429, detail={
        "message": "You've used today's guest scans. Sign in free to keep scanning.",
        "needs_auth": True, "refresh_at": refresh_at})


def _check_guest_scans(connection, offline: bool, attempt, *message) -> None:
    """Refuse a guest with no scans left, without using one."""
    who = _guest_ip(connection)
    used, refresh_at = db.anon_usage(who)
    if used >= _ANON_DAILY_LIMIT and not _ATTEMPTS.waiting(
            _ATTEMPTS.key(who, attempt, offline, *message)):
        raise _no_guest_scans(refresh_at)


def _admit_scan(connection, user, own_key, offline: bool, attempt) -> _ScanAccess:
    counted = _ATTEMPTS.again(attempt)
    if user is not None:
        if counted:
            # Started as a guest, and this try would save it to an account.
            raise HTTPException(409, detail={"message": "You signed in while this was being checked, so we "
                                                        "stopped. Check it again to use your account."})
        enabled = not offline and (own_key is not None or ai.is_configured())
        used = 0
        if enabled and own_key is None:
            used, refresh_at = db.ai_usage(user["id"])
            if used >= _AI_DAILY_LIMIT:
                # Out of AI scans, not out of scans. Opening links stays off
                # too: the daily limit is also what bounds one account's use
                # of the shared browser.
                return _ScanAccess(False, used=used,
                                   limit_resets_at=refresh_at or db.next_reset())
        return _ScanAccess(enabled, used=used, full=True)

    if counted:
        left, anon_use = counted
    else:
        allowed, left, refresh_at, anon_use = db.consume_anon_quota(
            _guest_ip(connection), _ANON_DAILY_LIMIT)
        if not allowed:
            raise _no_guest_scans(refresh_at)
        _ATTEMPTS.note(attempt, (left, anon_use))
    used_guest_ai = connection.cookies.get(_GUEST_AI_COOKIE) == db.utc_day()
    ai_scans = _guest_ai_scans(connection)
    beyond = _ANON_DAILY_LIMIT - left > ai_scans or (ai_scans == 1 and used_guest_ai)
    if offline or beyond:
        return _ScanAccess(False, anon_left=left, guest_status="basic",
                           signin_prompt=used_guest_ai, anon_use=anon_use, attempt=attempt)
    # The free scan is the whole product, not a sample of it.
    return _ScanAccess(ai.is_configured(), anon_left=left, full=True, anon_use=anon_use,
                       attempt=attempt)


def _set_guest_cookie(request: Request, response: Response, day: str) -> None:
    if day and day == db.utc_day():
        expires = datetime.fromisoformat(day).replace(tzinfo=timezone.utc) + timedelta(days=1)
        response.set_cookie(_GUEST_AI_COOKIE, day, expires=expires,
                            httponly=True, samesite="lax", secure=_is_https(request))


@app.post("/api/guest-ai-cookie", status_code=204)
def guest_ai_cookie(request: Request, response: Response):
    # A WebSocket can't set cookies once upgraded. The same-origin page
    # acknowledges only the date, never any case data. Inventing today's
    # date can only reduce the caller's own allowance.
    _set_guest_cookie(request, response, request.headers.get("x-guest-ai-day", ""))


@app.post("/api/scan")
async def api_scan(req: ScanRequest, request: Request, response: Response,
                   user: dict | None = Depends(current_user)) -> dict:
    if not req.raw.strip():
        raise HTTPException(status_code=400, detail="Paste a message first.")
    if len(req.sender) > 512:
        raise HTTPException(413, "The sender is too long.")
    if len(req.raw) > _MAX_RAW_CHARS:
        raise HTTPException(
            status_code=413,
            detail="That message is too large to scan (1.5 MB limit). "
                   "Paste the headers plus the visible body, not an "
                   "entire mailbox export.")

    own_key = _http_user_key(request, user)
    access = await asyncio.to_thread(_scan_access, request, user, own_key, req.offline,
                                     req.attempt, req.kind, req.sender, req.raw)
    access.fetched = senders.fetched(request.headers.get("origin", ""), req.raw)

    return await _scan_response(req, request, response, user, own_key, access)


async def _scan_response(req, request, response, user, own_key, access):
    if request.headers.get("accept") == "application/x-ndjson":
        # Stream from the same pipeline as the website. The client acknowledges
        # guest_ai_day via /api/guest-ai-cookie after the response has started.
        return _event_response(_stream_scan, req.raw, req.kind, req.sender,
                               req.offline, user, own_key, access, True)

    try:
        result = await _while_connected(
            request.receive, _whole_scan(req, request, response, user, own_key, access))
    except (HTTPException, sqlite3.OperationalError):
        raise    # these already have their own words
    except Exception as e:
        logger.warning("scan failed: %s", _where(e))
        raise HTTPException(503, admission.SCAN_TROUBLE) from None
    if result is _ABORTED:
        return Response(status_code=499)    # nobody is there to read it
    return result


async def _whole_scan(req, request, response, user, own_key, access):
    gone = threading.Event()

    def on_progress(step, data):
        if gone.is_set():
            raise _Left

    try:
        with guest_scan(not access.full):
            if req.kind == "sms":
                case = await admission.in_thread(
                    scan_sms, req.raw, sender=req.sender, offline=req.offline,
                    enrich=_sms_enrichment, on_progress=on_progress,
                    from_picture=access.screenshot)
            else:
                case = await admission.in_thread(
                    scan, req.raw, offline=req.offline,
                    enrich=_reading_the_sender(access, user), on_progress=on_progress)
        # Off unless a local model is set up; capped, and fails soft (local_llm.py).
        case = await admission.in_thread(local_llm.review, case)

        access.costly = _opens_links(case, access, req.offline)
        sees = _sees_the_trick(user)
        sandbox_results = [] if not access.full else await _detonate_case(
            case, req.offline, **({"boxes": True} if sees else {}))
        traps = trick.take(sandbox_results)

        result = await _finish_scan(case, user, access, sandbox_results, own_key)
    except asyncio.CancelledError:
        gone.set()
        raise
    except Exception:
        await admission.in_thread(_refund, access)
        raise
    _set_guest_cookie(request, response, result.get("guest_ai_day", ""))
    if sandbox_results:
        result["sandbox"] = [{k: v for k, v in r.items() if k != "screenshot"}
                             for r in sandbox_results]
        if sees:
            await _show_tricks(result, case, sandbox_results, traps)
        result["sandbox_screenshots"] = [
            {"url": r.get("url", ""), "landed_on": r.get("landed_on", ""),
             "screenshot": r["screenshot"]}
            for r in sandbox_results
            if r.get("screenshot")
            and len(r["screenshot"]) <= _SANDBOX_MAX_SHOT_B64]
    _offer_links(result, case, user, access)
    if user is not None:
        result["case_ticket"] = _case_ticket(user["id"], result)
    return result


@app.post("/api/scan/image")
async def api_scan_image(request: Request, response: Response,
                         user: dict | None = Depends(current_user)) -> dict:
    """Scan an SMS screenshot: OCR the image, then run the text pipeline.

    Same tier rules and response shape as /api/scan, so scan.html renders it
    with no special cases. The raw image is never stored.
    """
    # Pictures come from our own page, our extension, or a program.
    if _from_another_site(request):
        raise HTTPException(403, "Upload the screenshot on the CatPhish website.")
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > _MAX_IMAGE_BODY_BYTES:
        raise HTTPException(status_code=413, detail=_IMAGE_TOO_LARGE)

    chunks = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > _MAX_IMAGE_BODY_BYTES:
            raise HTTPException(status_code=413, detail=_IMAGE_TOO_LARGE)
        chunks.append(chunk)

    content_type = request.headers.get("content-type", "")
    if not content_type.lower().startswith("multipart/form-data"):
        raise HTTPException(status_code=415,
                            detail="Upload the screenshot as a file.")
    fields = _parse_multipart(content_type, b"".join(chunks))
    upload = fields.get("file")
    if upload is None:
        raise HTTPException(status_code=422,
                            detail="Choose a screenshot to scan.")
    file_type, image_bytes = upload
    if not file_type.startswith("image/"):
        raise HTTPException(
            status_code=415,
            detail="That file isn't an image. Upload a screenshot "
                   "(PNG, JPEG, or WebP).")
    if len(image_bytes) > _MAX_IMAGE_BYTES:
        raise HTTPException(status_code=413, detail=_IMAGE_TOO_LARGE)
    if not image_bytes:
        raise HTTPException(status_code=422,
                            detail="The uploaded image was empty.")
    if not _is_supported_image(image_bytes):
        raise HTTPException(
            status_code=415,
            detail="Unsupported image format. Upload a PNG, JPEG, WebP, or GIF screenshot.")
    if not ocr.is_available():
        raise HTTPException(
            status_code=503,
            detail="Screenshot OCR isn't installed on this server. "
                   "Paste the text message instead.")
    sender = fields.get("sender", ("text/plain", b""))[1].decode(
        "utf-8", errors="replace").strip()
    if len(sender) > 512:
        raise HTTPException(413, "The sender is too long.")
    offline = fields.get("offline", ("text/plain", b""))[1].strip().lower() in (
        b"1", b"true", b"on", b"yes")

    own_key = _http_user_key(request, user)
    attempt = fields.get("attempt", ("text/plain", b""))[1].decode("utf-8", errors="replace")
    if user is None:
        await asyncio.to_thread(_check_guest_scans, request, offline, attempt, sender, image_bytes)

    text = await admission.in_thread(ocr.try_text, image_bytes)
    if text is None:
        raise HTTPException(
            status_code=422,
            detail="We couldn't open that screenshot, or it took too long to "
                   "read. Crop it to the message and try again, or paste the "
                   "text instead.")
    if not text.strip():
        raise HTTPException(
            status_code=422,
            detail="Couldn't read any text from that screenshot. Try a "
                   "sharper image that shows the whole message.")

    # Only now is there something to check, so only now does it use up a scan.
    access = await asyncio.to_thread(_scan_access, request, user, own_key, offline,
                                     attempt, sender, image_bytes)
    access.screenshot = True
    req = ScanRequest(raw=text, sender=sender, offline=offline, kind="sms")
    return await _scan_response(req, request, response, user, own_key, access)


def _apply_ai_scam_type(case, opinion: dict) -> None:
    """Let the AI choose which reviewed action plan applies. It picks a
    playbooks key only; the plan's text never comes from the model, and an
    "other" or missing answer keeps the keyword match."""
    hint = opinion.get("scam_type") if isinstance(opinion, dict) else None
    if hint in playbooks.SCAM_TYPES:
        case.scam_type = case.ai_plan = hint
    else:
        case.scam_type = case.resolved_scam_type()


async def _finish_scan(case, user, access: _ScanAccess, sandbox_results, own_key, send=None):
    """Decide once, before reporting progress, whether a review will run."""
    evidence = None
    if access.ai_enabled:
        evidence = case.to_dict()
        # The AI adapter selects the shareable fields from these results.
        evidence["sandbox"] = sandbox_results or []
        access.ai_skipped = ai.should_skip_ai(evidence)
        if access.ai_skipped:
            evidence = None
        elif user is None:
            access.guest_day = await admission.in_thread(_reserve_guest_ai)
            if not access.guest_day:
                evidence = None

    if evidence is not None:
        access.costly = True
    if send and not await send("ai_started", data={
            "enabled": evidence is not None,
            "tier": "anonymous" if user is None else "signed_in",
            "limit_reached": access.limit_resets_at is not None,
            "basic": not access.full,
            "skipped": access.ai_skipped}):
        return _ABORTED

    return await admission.in_thread(_finalize_case, case, user, access, evidence, own_key,
                                   sandbox_results)


def _shown_result(case, run: outcome.Run, view: senders.View | None = None) -> dict:
    """The result a person reads: the outcome, every check and how it ended,
    what left their device, and the label and plan that go with it. `view` is
    what this account's trusted and blocked senders say about the message."""
    shown = outcome.present(case, run)
    if view is not None:
        shown = senders.apply(view, shown, case, run)
    shown["ai_sent_to"] = outcome.ai_recipients(run)
    # The steps and the plan follow the result shown, which the lists or another
    # check of the same message can change. The case's own verdict stays.
    key = shown["outcome"]["key"]
    case.recommendations = advice_for(case.kind, outcome.VERDICTS[key], case.findings)
    shown["recommendations"] = case.recommendations
    shown.update(playbooks.presentation(
        case.verdict if key == outcome.CANT_CONFIRM else outcome.VERDICTS[key],
        case.plan_type(), key,
        outcome.looks_clean(case.verdict, case.rules_verdict)))
    # "Nothing found by our checks" when the AI review didn't answer.
    shown["verdict_label"] = shown["outcome"]["label"]
    if key == outcome.NOTHING_FOUND and not (view and view.mark) and (tip := friendly.tip_for(case)):
        shown["outcome"] = {**shown["outcome"], "tip": tip}
    return shown


def _as_kept(user_id: int, row, case, shown: dict, run: outcome.Run, view: senders.View) -> dict:
    """`shown`, or the more serious result Case History keeps for this message.
    Call it right after saving: a recent check of the same message, or one that
    ran at the same time, may have found more, and a page never says less than
    history does."""
    kept, score = db.standing(user_id, row, case.case_id)
    if kept and shown["outcome"]["key"] in outcome.milder_than(kept):
        quiet, view.quiet = view.quiet, False    # only for this result
        shown = _shown_result(case, replace(run, at_least=kept), view)
        view.quiet = quiet
        shown["checks"] = [{"name": "Earlier check", "status": outcome.HIT, "detail":
                            "You checked this same message a short while ago, and that check found more. "
                            "Its warning still counts."}, *shown["checks"]]
    if shown["outcome"]["key"] == kept:
        shown["score"] = max(shown["score"], score)
    return shown


def _alone(case, run: outcome.Run, view: senders.View | None) -> str:
    """The result of this scan as it stands, without any other check of the message."""
    run = replace(run, at_least="")
    shown = outcome.present(case, run)
    return (senders.apply(replace(view), shown, case, run) if view else shown)["outcome"]["key"]


def _own_score(case) -> int:
    """What our own checks found, added up the way a scan adds them up. The case's
    score can hold an earlier AI's points instead."""
    return min(sum(f.weight for f in case.findings), 100)


def _later_opinion(case, opinion: dict) -> dict:
    """ai.apply_opinion for a retry or an investigation. After an earlier review
    the case's score is that AI's, so each calm review that started from it could
    take the result one more band down. Like the first review, it starts from what
    our own checks found when that is more."""
    return ai.apply_opinion(max(case.score, _own_score(case)), opinion, case.findings)


def _own_result(case, run: outcome.Run, view: senders.View | None) -> str:
    """The result of our own checks: no AI's answer, now or before, and no earlier
    check. It comes from the findings, the way a scan adds them up, because the
    case's score and verdicts can hold an earlier AI's points."""
    total = _own_score(case)
    verdict = outcome.verdict_for(total)
    # The AI still ran: without one, checks that lean on it would read as failed.
    return _alone(replace(case, score=total, verdict=verdict, rules_verdict=verdict),
                  replace(run, ai_flagged=False), view)


def _fitting_words(opinion: dict, case, shown: dict, run: outcome.Run, view: senders.View | None) -> dict:
    """The opinion with words that fit the result `shown`. Call it last."""
    return ai.agree_with_result(opinion, shown["outcome"]["key"], case.findings, _own_result(case, run, view))


def _words_after_a_page(words: str | None, ours: bool, before: str, case, shown: dict, run: outcome.Run,
                        view: senders.View | None) -> tuple:
    """(words, ours) once a page was opened after the review: its `words`, which
    are `ours` when we wrote them in place of an AI's (ai.OURS), None without a
    review, and "" when the AI's had nothing to show. An AI's own words stay
    unless the page made the result more serious than the one `before`. Words
    of ours are worked out again, because what the result comes from can change."""
    key = shown["outcome"]["key"]
    milder = outcome.milder_than(key)
    if words is None or not (before in milder or ours):
        return words, ours
    if _own_result(case, run, view) not in milder:
        return ai.more_careful(case.findings), True
    # This scan and its opened pages get there without another check, or they don't.
    return ai.EARLIER if _alone(case, run, view) in milder else ai.LATER_PAGE, True


def _report(case, shown: dict, reporter: dict | None, ai_summary: str | None) -> str:
    """The report, with the score and the label the person sees."""
    return markdown_report(replace(case, score=shown["score"]), reporter=reporter,
                           ai_summary=ai_summary, label=shown["verdict_label"])


def _sender_view(user: dict, case, check: str) -> senders.View:
    """This account's list entry for the sender of a message."""
    sender = senders.clean(case.headers.get("from_addr"), case.kind)
    return senders.View(sender, db.sender_mark(user["id"], sender), check)


def _saved_sender_view(user: dict, row, case, sealed: bool = False) -> senders.View:
    """The same for a later step of a saved scan. The sender and the proof come
    from the saved scan, never from the page, and a list changed since then can
    only add (later_mark). `sealed` says we signed the case ourselves, so it is
    the one we scanned. Trust quiets nothing without that."""
    saved = db.saved_sender(user["id"], row, case.case_id)
    if saved is None:
        return _sender_view(user, case, "")
    sender = senders.clean(saved["from_addr"], saved["kind"])
    now = db.sender_mark(user["id"], sender)
    return senders.View(sender, senders.later_mark(now, saved), saved["sender_check"], now, quiet=sealed)


def _result_sent(sent: dict) -> tuple[str, int]:
    """The (result, score) a page shows for the case it sends back."""
    shown, score = sent.get("outcome"), sent.get("score")
    return (outcome.clean(shown.get("key")) if isinstance(shown, dict) else "",
            score if type(score) is int else 0)


def _run_so_far(sent: dict, case) -> outcome.Run:
    """The facts of an earlier scan, from the case a client sent back, ready
    for a new AI review of it. Only known values are read, so a client can't
    put its own words into its result."""
    sandbox_results = sent.get("sandbox")
    names = sent.get("ai_sent_to")
    return outcome.Run(
        ai=outcome.AI_DONE,
        ai_earlier=[_AI_NAMES[n] for n in names if n in _AI_NAMES]
        if isinstance(names, list) else [],
        offline=any(f.title == "Reputation checks skipped" for f in case.findings),
        links_allowed=sent.get("link_check") is not False,
        sandbox=[r for r in sandbox_results if isinstance(r, dict)]
        if isinstance(sandbox_results, list) else [],
        is_private_link=is_sensitive_link,
        screenshot=sent.get("from_screenshot") is True, saved=True)


def _apply_later_opinion(case, shown: dict, opinion: dict, run: outcome.Run,
                         view: senders.View) -> dict:
    """Fold a retry's or an investigation's opinion into the case. Returns the
    fields to show."""
    case.rules_verdict = case.rules_verdict or case.verdict
    run.ai_flagged = _ai_flagged(opinion)
    case.score = shown["score"]
    case.verdict = shown["verdict"]
    case.confidence = shown["confidence"]
    case.recommendations = advice_for(case.kind, case.verdict, case.findings)
    _apply_ai_scam_type(case, opinion)
    return _shown_result(case, run, view)


_OPENROUTER_NAMES = {mid: "OpenRouter, running " + label
                     for mid, label in userkey.MODELS.items()}
_DIRECT_NAMES = {userkey.OPENAI: "OpenAI", userkey.GOOGLE: "Google Gemini"}
# Who a page says an earlier review went to, as a result names it. Pages
# from before results stopped naming the AI company still send the old names.
_AI_NAMES = {**{n: n for n in outcome.AI_RECIPIENTS}, "Claude": outcome.OUR_AI,
             **{n: outcome.YOUR_KEY for n in _OPENROUTER_NAMES.values()},
             **{n: outcome.YOUR_KEY for n in _DIRECT_NAMES.values()}}


def _ai_flagged(opinion) -> bool:
    """What the AI itself thought, before the floor that stops it from
    clearing a message the rules are sure about."""
    score = (opinion or {}).get("risk_score")
    return isinstance(score, int) and score >= SUSPICIOUS_AT


def _ai_name(own_key) -> str:
    if own_key is not None and own_key.is_openrouter:
        return _OPENROUTER_NAMES[own_key.model]
    if own_key is not None and not own_key.is_claude:
        return _DIRECT_NAMES[own_key.provider]
    return "Claude"


def _ai_ending(user, access: _ScanAccess, asked: bool, opinion, key_problem) -> str:
    """How the AI part of a scan ended, in outcome.py's words."""
    if opinion:
        return outcome.AI_DONE
    if key_problem:
        return outcome.AI_KEY_FAILED
    if asked:
        return outcome.AI_FAILED
    if access.ai_skipped:
        return outcome.AI_NOT_NEEDED
    if access.offline:
        return outcome.AI_OFFLINE
    if access.limit_resets_at:
        return outcome.AI_LIMIT
    if access.ai_enabled:
        return outcome.AI_BUSY
    if user is None and not access.full:
        return outcome.AI_BASIC
    return outcome.AI_OFF


def _count(*keys: str) -> None:
    """Add to our own usage counts. The person's result is ready by now, so
    it never waits long for this and is never lost over it."""
    try:
        db.bump_metric(*keys, timeout=2)
    except sqlite3.OperationalError as e:
        logger.warning("a scan wasn't counted: %s", e)


def _finalize_case(case, user: dict | None, access: _ScanAccess, evidence, own_key,
                   sandbox_results=()) -> dict:
    """Run the same AI, score guardrails and report for all scan transports."""
    opinion = None
    key_problem = None
    asked = False
    if evidence is not None:
        exhausted = (_reserve_scan_ai(user["id"])
                     if user is not None and own_key is None else None)
        if exhausted == "account":
            # The last AI scan went while this one was running.
            access.limit_resets_at = db.next_reset()
        elif exhausted is None:
            asked = True
            # A guest's retry or second opinion is one more AI call, so each
            # is charged to the shared daily guest budget before it runs.
            charge = ((lambda: True) if user is not None else
                      (lambda: _reserve_guest_ai() is not None))
            opinion, key_problem = _ai_opinion(evidence, own_key, may_retry=charge,
                                               may_escalate=charge)
    if opinion:
        # The AI's score becomes THE score, and the verdict comes from
        # it, so there's only ever one result on screen. Recompute the
        # advice list so it matches too.
        shown = ai.apply_opinion(case.score, opinion, case.findings)
        case.rules_verdict = case.verdict
        case.score = shown["score"]
        case.verdict = shown["verdict"]
        case.confidence = shown["confidence"]
        case.recommendations = advice_for(case.kind, case.verdict, case.findings)
        _apply_ai_scam_type(case, opinion)

    run = outcome.Run(
        ai=_ai_ending(user, access, asked, opinion, key_problem),
        ai_name=_ai_name(own_key), ai_flagged=_ai_flagged(opinion),
        own_key=own_key is not None, offline=access.offline,
        links_allowed=access.full, sandbox=list(sandbox_results or []),
        is_private_link=is_sensitive_link, screenshot=access.screenshot,
        saved=user is not None)
    access.run = run
    view = access.view = _sender_view(user, case, access.sender_check) if user is not None else None
    result = case.to_dict()
    shown = _shown_result(case, run, view)
    result.update(shown)
    if user is not None:
        # Which saved scan this is, for an AI retry or an investigation of it.
        access.row = db.record_scan(user["id"], result, view)
        result.update(_as_kept(user["id"], access.row, case, shown, run, view), history_row=access.row)
    if opinion:
        opinion = _fitting_words(opinion, case, result, run, view)
        access.ai_words = (opinion[ai.WORDS], opinion[ai.OURS])
    if access.screenshot:
        result["from_screenshot"] = True
    result["report_markdown"] = _report(case, result, user, opinion["summary"] if opinion else None)
    if opinion:
        result["ai_opinion"] = {"summary": opinion["summary"],
                                "actions": opinion["actions"]}
    if access.ai_skipped:
        result["ai_skipped"] = True
    if user is None:
        result["tier"] = "anonymous"
        result["anon_scans_left"] = access.anon_left
        result["ai_status"] = "included" if opinion else access.guest_status
        result["signin_prompt"] = access.signin_prompt
        # A basic scan never opens links. The page reads this to say so.
        result["link_check"] = access.full
        if opinion:
            result["guest_ai_day"] = access.guest_day
        _count("guest_ai_scans" if opinion else "guest_basic_scans",
               *(["guest_signin_prompts"] if access.signin_prompt else []))
        return result

    result["tier"] = "signed_in"
    if own_key is not None:
        result["own_key"] = True
        # Aggregate only: tells the owner whether anyone uses their own key,
        # and which company's keys they are. Never which model.
        _count("own_key_scans",
               *([] if own_key.is_claude else ["own_key_scans_" + own_key.provider]))
    if key_problem:
        result["ai_key_error"] = key_problem
    if opinion and own_key is None:
        result["uses_left"] = max(_AI_DAILY_LIMIT - access.used - 1, 0)
    if access.limit_resets_at:
        result["ai_status"] = "limit_reached"
        result["link_check"] = access.full
        result["uses_left"] = 0
        result["refresh_at"] = access.limit_resets_at
    return result


# Sentinel: the client hung up mid-scan, so stop rather than finish.
_ABORTED = object()


class _Left(Exception):
    """Ends a scan's worker thread at its next step once the person has left."""


async def _while_connected(receive, work):
    """Run `work`, but stop it when the person's connection closes, so their
    place is free for the next scan (often their own, tried again). Returns
    _ABORTED then. `receive` is the connection's own."""
    async def closed():
        while not (await receive())["type"].endswith(".disconnect"):
            pass    # nobody sends anything more, but if they do, keep watching

    job = asyncio.ensure_future(work)
    watch = asyncio.ensure_future(closed())
    try:
        await asyncio.wait({job, watch}, return_when=asyncio.FIRST_COMPLETED)
        return job.result() if job.done() else _ABORTED
    finally:
        watch.cancel()
        job.cancel()
        await asyncio.wait({job, watch})
        for task in (job, watch):
            _ = task.cancelled() or task.exception()    # seen, so never logged as lost


def _opens_links(case, access: _ScanAccess, offline: bool) -> bool:
    """True when _detonate_case is about to open this case's links."""
    return access.costly or bool(access.full and not offline and case.urls
                                 and sandbox.is_available())


async def _detonate_case(case, offline: bool, on_result=None, boxes: bool = False):
    """Open the case's links in a sandbox, fold the results into the case.

    Shared by both scan endpoints. `on_result(url_info, result)` is awaited per
    link for streaming callers and may return False to abort; POST callers pass
    nothing. Returns the raw per-link results, or `_ABORTED`. `boxes` is for
    somebody who gets to see the trick circled (see _sees_the_trick).

    Detonation is skipped entirely for offline scans -- opening a link reveals
    this server's IP to the sender and confirms the message was read, which is
    exactly what offline mode promises not to do.
    """
    if offline or not (sandbox.is_available() and case.urls):
        return []

    # The ones worth a look first: only a few get opened, and the time
    # budget can trim that further.
    targets = open_link.targets(case.urls, _SANDBOX_MAX_URLS)
    if not targets:
        return []
    if on_result and not await on_result(
            None, {"_starting": len(targets), "_total": len(case.urls)}):
        return _ABORTED

    results: list[dict] = []
    reported = set()       # indexes of links that produced a real result
    began: dict = {}       # target index -> when we started to open it
    stopped = 0.0          # when we stopped opening them
    by_index: dict = {}    # target index -> its first-visit result
    aborted = False
    left = False           # the person went away: open nothing more
    not_opened_because = "skipped"

    # Who the first visit looks like: a phone for a text, a desktop for an
    # email, through the residential proxy when one is configured. The
    # second look (if there's time) is the other kind of visitor.
    first, second = _visit_plan(case.kind)
    referer = profiles.referer_for(case.kind)

    loop = asyncio.get_running_loop()

    async def stage():
        nonlocal stopped, left
        # One browser for the batch, a context per link: a browser per URL is
        # hundreds of MB each and OOMs the container.
        async with sandbox.browser_session() as browser:
            time_up = loop.time() + _SANDBOX_BUDGET_S

            def make_job(index, url_info):
                async def job():
                    if left:
                        raise asyncio.CancelledError
                    began[index] = loop.time()
                    return await sandbox.detonate_bounded(
                        url_info.url, timeout_ms=_SANDBOX_TIMEOUT_MS,
                        browser=browser, profile=first[0], proxy=first[1],
                        referer=referer, boxes=boxes)
                return job

            jobs = [make_job(index, url_info) for index, url_info in enumerate(targets)]

            async def handle_result(index, res):
                url_info = targets[index]
                _mark_personal(res)
                reported.add(index)
                by_index[index] = res
                results.append(res)
                finding = sandbox.sandbox_finding(res, url_info.defanged)
                if finding:
                    case.findings.append(finding)
                    # The sandbox score already includes "landed on a
                    # different domain". The redirect tracer reported the
                    # same fact earlier; keep its finding for the hop
                    # detail, but stop it scoring a second time.
                    if res.get("cross_domain") and url_info.domain:
                        for earlier in case.findings:
                            if redirects.same_evidence_as_sandbox(earlier, url_info.domain):
                                earlier.weight = 0
                if on_result:
                    return await on_result(url_info, res)
                return True

            try:
                finished, skipped, stage_aborted = await sandbox.run_with_budget(
                    jobs, _SANDBOX_CONCURRENCY, _SANDBOX_BUDGET_S, handle_result)
            except asyncio.CancelledError:
                left = True
                raise
            finally:
                stopped = min(loop.time(), time_up)
            if stage_aborted:
                return stage_aborted
            await _second_look(case, targets, by_index, browser, second,
                               time_up - loop.time())
            return stage_aborted

    # Only one batch of links at a time, across every scan on this server.
    got_slot = await sandbox.acquire_within(_DETONATION_GATE, _SANDBOX_QUEUE_WAIT_S)
    if got_slot:
        try:
            # The backstop for the whole stage. run_with_budget bounds the
            # pages, but starting the browser and shutting it down sit outside
            # that, and a wedged browser must never be able to keep a scan
            # from finishing.
            aborted = await asyncio.wait_for(
                stage(), timeout=_SANDBOX_BUDGET_S + _SANDBOX_STAGE_GRACE_S)
        except asyncio.TimeoutError:
            logger.warning("sandbox stage overran its limit; reporting what finished")
        except Exception as e:
            # No browser on this host, or it died mid-batch. The scan still
            # has every non-sandbox finding, so finish it rather than failing.
            logger.warning("sandbox stage unavailable: %s", type(e).__name__)
            not_opened_because = "unavailable"
        finally:
            _DETONATION_GATE.release()

    # Every link that did not produce a result still gets one, so the person
    # is told it was not opened instead of assuming it was checked. This
    # covers the budget running out, another scan holding the browser, and
    # the browser being unusable.
    if not aborted:
        for index in range(len(targets)):
            if index in reported:
                continue
            url_info = targets[index]
            # A page that had its full time and still wasn't done is one we
            # tried, so nobody can hide a page by making it slow. The rest we
            # never got to.
            had = stopped - began.get(index, stopped)
            res = sandbox.skipped_result(
                url_info.url, url_info.domain,
                "timeout" if had >= _SANDBOX_TIMEOUT_MS / 1000 else not_opened_because)
            _mark_personal(res)
            results.append(res)
            if on_result and not await on_result(url_info, res):
                aborted = True
                break

    if aborted:
        return _ABORTED

    if results:
        case.findings += await _ages_behind(case, results)
        case.findings += open_link.new_findings(case, injection.page_findings(*results))
        count_twins_once(case.findings)
        # Findings changed, so score and verdict have to be recomputed rather
        # than left at whatever the pre-sandbox pass decided.
        case.findings.sort(key=lambda f: _SEV_ORDER.get(f.severity, 9))
        case.score = min(sum(f.weight for f in case.findings), 100)
        case.verdict, case.confidence = _verdict(case.score)
        case.recommendations = advice_for(case.kind, case.verdict, case.findings)
        # The chain was drawn before any link was opened; now it can say
        # where the link really went.
        case.chain = sandbox.chain_after_detonation(case.chain, results)
    return results


def _sees_the_trick(user: dict | None) -> bool:
    """Whether a result shows this person the page behind a scam link with the
    trick circled. Only the site's owner, until they have tried it on real ones."""
    return _is_owner(user)


async def _show_tricks(result: dict, case, visits: list, traps: list) -> None:
    """Add what to circle on each opened page (threadline/trick.py) to the
    result a person gets, once everything else about it is settled."""
    for shown, res, boxes in zip(result["sandbox"], visits, traps):
        shown["trick"] = await _trick_of(case, res, boxes, result["outcome"]["key"], res.get("screenshot"))


async def _trick_of(case, res: dict, boxes: list, ended: str, shot) -> dict | None:
    try:
        return await asyncio.to_thread(
            trick.for_page, case, res, boxes, ended, bool(shot) and len(shot) <= _SANDBOX_MAX_SHOT_B64)
    except Exception as e:    # the result itself is what matters
        logger.warning("nothing circled (%s)", type(e).__name__)
        return None


async def _ages_behind(case, results: list) -> list:
    """How new the websites are that a link only moves on to in a real browser.
    The ones in the message, and where its links send everybody, were looked up
    before."""
    before = set(list(dict.fromkeys(url.domain for url in case.urls if url.domain))[:AGES_LOOKED_UP])
    before.update(finding.detail.split(" ", 1)[0] for finding in case.findings if " registered " in finding.detail)
    views = [view for res in results for view in (res.get("cross_domain") and res, res.get("second_look")) if view]
    landed = dict.fromkeys(str(view.get("landed_on")) for view in views if not view.get("error"))
    sites = [site for site in landed if site not in before and _A_SITE.fullmatch(site)
             and not urlscan.is_legit_brand_domain(site) and not urlscan.is_shared_site(site)][:AGES_LOOKED_UP]
    if not sites:
        return []
    try:
        found = await admission.in_thread(ages_of, sites, _AGES_WAIT_S)
    except Exception as e:    # it's one more hint, and the scan is worth more
        logger.warning("no website ages (%s)", type(e).__name__)
        found = []
    if not any(item["what"] == outcome.RDAP and item["count"] for item in case.activity):
        case.activity.append(outcome.activity(outcome.RDAP, len(sites), len(found)))
    return found


def _mark_personal(res: dict) -> None:
    """Say why a link wasn't opened when the reason is the link itself."""
    if res.get("error") in ("skipped", "unavailable") and is_sensitive_link(res.get("url", "")):
        res["personal"] = True


def _visit_plan(kind: str) -> tuple:
    """((profile, proxy), (profile, proxy)) for the first visit to a link
    and for the cloaking check's second look.

    The first visit is the victim-like one, since its result is what the
    scan shows: the device the message would be opened on, through the
    residential proxy when configured. The second is what a plain scanner
    sees: with a proxy, a desktop from this server's own address; without
    one, the other kind of device, also direct.
    """
    configured = proxy.load()
    primary = profiles.for_kind(kind)
    if configured is not None:
        return (primary, configured), (profiles.DESKTOP, None)
    return (primary, None), (profiles.other(primary), None)


async def _second_look(case, targets, by_index: dict, browser, visit,
                       remaining_s: float) -> None:
    """Open links that loaded once more as a different visitor, and add a
    cloaking finding when the two visits disagree in a way that matters.

    Runs inside the batch's slot and browser, one page at a time, and only
    with the time the batch left over: it is skipped entirely, or cut
    short, when the budget is spent. Results are attached to the first
    visit's result as "second_look" rather than shown as extra links.
    """
    if not _CLOAKING_ON or _CLOAKING_MAX_URLS < 1 or remaining_s < _CLOAKING_MIN_S:
        return
    picked = []
    for index in range(len(targets)):
        res = by_index.get(index)
        if res is None or res.get("error") or res.get("bot_blocked"):
            continue
        picked.append(index)
        if len(picked) >= _CLOAKING_MAX_URLS:
            break
    if not picked:
        return
    timeout_ms = int(min(_SANDBOX_TIMEOUT_MS, remaining_s * 1000))

    def make_job(index):
        async def job():
            return await sandbox.detonate_bounded(
                targets[index].url, timeout_ms=timeout_ms, browser=browser,
                profile=visit[0], proxy=visit[1],
                referer=profiles.referer_for(case.kind))
        return job

    jobs = []
    for index in picked:
        jobs.append(make_job(index))

    async def handle(position, res):
        index = picked[position]
        first_res = by_index[index]
        url = targets[index].defanged
        weaker = sandbox.clickfix.page_finding(
            first_res.get("run_command"), str(first_res.get("landed_on", "")), url)
        first_res["second_look"] = cloaking.second_look_summary(res)
        steps = sandbox.add_second_look(first_res, res, url)
        if steps is not None and weaker in case.findings:
            case.findings.remove(weaker)    # the same steps, seen more clearly
        for finding in (steps,
                        cloaking.compare(first_res, res, targets[index].defanged)):
            if finding is not None:
                case.findings.append(finding)
        return True

    await sandbox.run_with_budget(jobs, 1, remaining_s, handle)


# --------------------------------------------------------------------------
# Forward-to-scan email
# --------------------------------------------------------------------------

# Same 1.5 MB ceiling as a pasted message. Base64 inflates by 4/3, so the
# encoded string gets a proportionally larger pre-check before decoding.
_INBOUND_MAX_CHARS = _MAX_RAW_CHARS * 4 // 3 + 8
_INBOUND_TOO_LARGE = (
    "That message is too large to scan (1.5 MB limit). Forward the message "
    "itself, not an entire mailbox export.")

# Forwarded mail arrives server-to-server, so the shared secret is the real
# gate. This per-source cap is only a backstop against a leaked key or a
# runaway forwarder, and is intentionally generous for a mail provider.
_INBOUND_HOURLY_LIMIT = int(os.environ.get("REPORTIT_INBOUND_HOURLY_LIMIT", "120"))
_inbound_hits: dict[str, list[float]] = {}


def _inbound_quota_ok(ip_hash: str) -> bool:
    now = time.monotonic()
    for key, times in list(_inbound_hits.items()):
        if not times or now - times[-1] >= 3600:
            del _inbound_hits[key]
    hits = [t for t in _inbound_hits.get(ip_hash, []) if now - t < 3600]
    if len(hits) >= _INBOUND_HOURLY_LIMIT:
        _inbound_hits[ip_hash] = hits
        return False
    hits.append(now)
    _inbound_hits[ip_hash] = hits
    return True


class InboundEmailRequest(BaseModel):
    raw: str
    encoding: Literal["base64", "text"] = "text"


@app.post("/api/inbound/email")
async def api_inbound_email(req: InboundEmailRequest, request: Request) -> dict:
    """Scan an email forwarded by a mail provider or relay.

    Closed by default: without INBOUND_SHARED_SECRET the route answers 503.
    The caller must send the matching X-Inbound-Secret header. No login is
    needed, and nothing about the raw message is stored.
    """
    secret = os.environ.get("INBOUND_SHARED_SECRET", "")
    if not secret:
        raise HTTPException(status_code=503,
                            detail="Inbound email scanning is not configured.")
    supplied = request.headers.get("X-Inbound-Secret", "")
    if not hmac.compare_digest(supplied.encode("utf-8"), secret.encode("utf-8")):
        raise HTTPException(status_code=401, detail="Invalid inbound secret.")

    ip_hash = _client_ip_hash(
        request.client.host if request.client else None, request.headers)
    if not _inbound_quota_ok(ip_hash):
        raise HTTPException(status_code=429,
                            detail="Too many inbound scans from this source.")

    if len(req.raw) > _INBOUND_MAX_CHARS:
        raise HTTPException(status_code=413, detail=_INBOUND_TOO_LARGE)
    if req.encoding == "base64":
        compact = re.sub(r"\s+", "", req.raw)
        try:
            raw = base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError):
            raise HTTPException(status_code=400, detail="Invalid base64 payload.")
    else:
        raw = req.raw.encode("utf-8", errors="replace")
    if len(raw) > _MAX_RAW_CHARS:
        raise HTTPException(status_code=413, detail=_INBOUND_TOO_LARGE)

    with guest_scan():
        result = await admission.in_thread(
            inbound.analyze_raw_email, raw,
            source_hint=request.headers.get("X-Inbound-Source", "") or "forward")

    return {
        "verdict": result["verdict"],
        "verdict_label": result["verdict_label"],
        "verification_step": result["verification_step"],
        "action_plan": result["action_plan"],
        "score": result["score"],
        "reasons": result["reasons"],
        "reply": result["reply"],
        "case_id": result["case_id"],
    }


# The "Check this email" button inside Gmail (gmail-addon/). Off until
# CATPHISH_GMAIL_CLIENT_ID names our own button.
_GMAIL_CHECK = "/api/gmail/check"
# The card waits 30 seconds at most, so it hears back well before that, with
# the answer or with a ticket for it.
_GMAIL_ANSWER_WAIT_S = 11.0
_GMAIL_KEYS = gmail_addon.google_keys()
_GMAIL_WAITING = gmail_addon.Waiting()
# Asking Google for its keys can take seconds. Only taps in Gmail wait for that, never a scan.
_GMAIL_THREADS = ThreadPoolExecutor(2, thread_name_prefix="gmail")
_GMAIL_TICKET_WAIT_S = 5.0


def _gmail_client_id() -> str:
    return os.environ.get("CATPHISH_GMAIL_CLIENT_ID", "").strip()


def _gmail_person(connection) -> str:
    """The Google account that tapped the button, scrambled like a network
    address is, or "" when the button is off or the token isn't good."""
    scheme, _, token = connection.headers.get("authorization", "").partition(" ")
    if not _gmail_client_id() or scheme.lower() != "bearer":
        return ""
    try:
        number = gmail_addon.account(token.strip(), client_id=_gmail_client_id(), keys=_GMAIL_KEYS)
    except microsoft_signin.SignInError as e:
        logger.info("gmail button: refused, %s", e)
        return ""
    return db.scramble(hashlib.sha256(f"catphish-gmail:{number}".encode()).hexdigest()[:32])


async def _who_tapped(connection) -> str:
    return await asyncio.get_running_loop().run_in_executor(_GMAIL_THREADS, _gmail_person, connection)


def _known_from_gmail(who: str) -> str:
    if not _gmail_client_id():
        raise HTTPException(404, "Not Found")
    if not who:
        raise HTTPException(401, "We couldn't confirm which Google account is asking.")
    return who


async def _button_email(request: Request) -> bytes:
    """The email a button in Gmail or Outlook sent. The body is the email itself."""
    raw = await _small_body(request, _MAX_RAW_CHARS)
    if raw is None:
        raise HTTPException(413, "That email is too large to check.")
    if not raw.strip():
        raise HTTPException(400, "There is no email to check.")
    return raw


async def _button_scan(request: Request, raw: bytes, access: _ScanAccess, in_pieces: bool = False) -> dict | None:
    """A guest's scan for a button in Gmail or Outlook, the same one the website
    runs, for as long as it takes. It is checked in memory and never saved.
    None when it failed."""
    try:
        if in_pieces:
            raw = await admission.in_thread(outlook_addin.put_together, raw)
        return gmail_addon.answer(await _whole_scan(
            ScanRequest.model_construct(raw=raw), request, Response(), None, None, access),
            words_only=request.headers.get("x-catphish-part") == "words")
    except Exception as e:
        logger.warning("%s: scan failed: %s", request.url.path, _where(e))
        await admission.in_thread(_refund, access)      # once: a scan that is given back already stays so
        return None


async def _gmail_answer(ticket: str, job: asyncio.Future) -> dict:
    await asyncio.wait({job}, timeout=_GMAIL_ANSWER_WAIT_S)
    if not job.done():
        return {"status": "working", "ticket": ticket}
    if job.cancelled() or job.result() is None:
        _GMAIL_WAITING.forget(ticket)
        raise HTTPException(503, admission.SCAN_TROUBLE)
    return {"status": "done", "ticket": ticket, "answer": job.result()}


@app.post(_GMAIL_CHECK)
async def api_gmail_check(request: Request) -> dict:
    """Check one whole email for the Google account that tapped the button.
    The body is the email itself. It is checked in memory, as a guest's is, and
    never saved. The same email from the same account within a few minutes gets
    the same answer and doesn't count twice."""
    who = _known_from_gmail(getattr(request.state, "counted_as", ""))
    raw = await _button_email(request)
    ticket = _GMAIL_WAITING.ticket(who, raw)
    job = _GMAIL_WAITING.get(ticket, who)
    if job is None:
        access = await asyncio.to_thread(_scan_access, request, None, None, False)
        job = asyncio.create_task(_button_scan(request, raw, access))
        admission.track(job)
        _GMAIL_WAITING.put(ticket, who, job)
    return await _gmail_answer(ticket, job)


@app.post("/api/gmail/answer")
async def api_gmail_answer(request: Request) -> dict:
    """The answer to a check that was still running, or the same one again.
    Only for the account that asked for it."""
    who = _known_from_gmail(await _who_tapped(request))
    try:
        body = await asyncio.wait_for(_small_body(request, 200), _GMAIL_TICKET_WAIT_S) or b""
    except TimeoutError:
        raise HTTPException(408, "The request took too long to arrive.") from None
    ticket = body.decode("ascii", "replace")
    job = _GMAIL_WAITING.get(ticket, who)
    if job is None:
        raise HTTPException(410, "This answer isn't kept any more.")
    return await _gmail_answer(ticket, job)


@app.api_route("/api/gmail/{rest:path}", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"], include_in_schema=False)
async def api_gmail_nothing_else(rest: str) -> None:
    """Without this, an address with a slash at the end is sent on to the real one."""
    raise HTTPException(404, "Not Found")


_EXTENSIONS = ("chrome-extension://", "moz-extension://", "safari-web-extension://")


def _from_our_site(connection) -> bool:
    """Whether our own page opened this connection or sent this request.
    Programs that aren't browsers name no site and are let in. So is everyone
    on a self-hosted copy that hasn't said where it lives (OAUTH_REDIRECT_URL)."""
    origin = connection.headers.get("origin", "")
    if not _CANONICAL_HOST or not origin:
        return True
    ours = {f"https://{_CANONICAL_HOST}"}
    # A self-hosted copy can be on plain http or its own port.
    home = urlparse(os.environ.get("OAUTH_REDIRECT_URL", ""))
    if home.hostname == _CANONICAL_HOST:
        ours.add(f"{home.scheme}://{home.netloc}")
    return origin in ours


def _from_another_site(connection) -> bool:
    """Whether a page that is neither ours nor an extension's sent this."""
    return not _from_our_site(connection) and not connection.headers["origin"].startswith(_EXTENSIONS)


@app.websocket("/ws/scan")
async def ws_scan(websocket: WebSocket,
                  session_cookie: str = Cookie(default="", alias=_COOKIE)):
    """Streaming version of /api/scan.

    Same inputs, same final result -- supports both signed-in accounts
    (full AI + sandbox + history) and unauthenticated guest scans (the
    same scan, without history; rate-limited per IP).
    """
    if not _from_our_site(websocket):
        await websocket.close(code=1008)
        return
    user = await asyncio.to_thread(db.user_for_session, session_cookie)
    await websocket.accept()

    async def send(kind: str, **payload) -> bool:
        """Send one event. False once the socket is gone, so callers stop."""
        try:
            await websocket.send_json({"type": kind, **payload})
            return True
        except (WebSocketDisconnect, RuntimeError):
            return False

    try:
        req = await admission.read_request(websocket)
    except (WebSocketDisconnect, ValueError):
        return

    if type(req) is not dict:
        await send("error", message="Send the scan request as a JSON object.")
        await websocket.close()
        return
    own_key, key_error = _ws_user_key(req, user)
    if key_error:
        await send("error", message=key_error)
        await websocket.close()
        return
    raw = (req.get("raw") or "")
    kind = req.get("kind") or "email"
    offline = bool(req.get("offline"))
    sender = req.get("sender") or ""

    # The POST endpoint gets these checks from its pydantic model; this one
    # reads raw JSON, so it has to make them itself. A number in "raw" used
    # to crash the handler on .strip() and drop the socket with no message.
    if type(raw) is not str or type(sender) is not str:
        await send("error", message="The message and sender must be text.")
        await websocket.close()
        return
    if len(sender) > 512:
        await send("error", message="The sender is too long.")
        await websocket.close()
        return
    if kind != "email" and kind != "sms":
        await send("error", message="Choose email or sms.")
        await websocket.close()
        return

    if not raw.strip():
        await send("error", message="Paste a message first.")
        await websocket.close()
        return
    if len(raw) > _MAX_RAW_CHARS:
        await send("error",
                   message="That message is too large to scan (1.5 MB limit). "
                           "Paste the headers plus the visible body, not an "
                           "entire mailbox export.")
        await websocket.close()
        return

    try:
        access = await asyncio.to_thread(_scan_access, websocket, user, own_key, offline,
                                         req.get("attempt"), kind, sender, raw)
    except HTTPException as e:
        await send("error", **e.detail)
        await websocket.close()
        return
    except sqlite3.OperationalError as e:
        logger.warning("database unavailable: %s", e)
        await send("error", message=admission.SCAN_TROUBLE)
        await websocket.close()
        return

    await _while_connected(websocket.receive, _stream_scan(
        raw, kind, sender, offline, user, own_key, access, False, send))
    try:
        await websocket.close()
    except (RuntimeError, WebSocketDisconnect):
        pass


class _EventResponse(StreamingResponse):
    """Ends the work behind it as soon as nobody reads it any more."""

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            await self.body_iterator.aclose()


def _event_response(job, *args):
    return _EventResponse(_events(job, args), media_type="application/x-ndjson",
                          headers={"X-Accel-Buffering": "no"})


async def _events(job, args):
    """Keep progress, images and the verdict on one bounded request."""
    events = asyncio.Queue(maxsize=8)

    async def send(kind, **payload):
        await events.put({"type": kind, **payload})
        return True

    async def produce():
        try:
            await job(*args, send=send)
        except Exception as exc:
            logger.warning("scan stream failed: %s", type(exc).__name__)
            await send("error", message="Could not finish the scan.")
        await events.put(None)

    task = asyncio.create_task(produce())
    admission.track(task)
    try:
        yield b'{"type":"accepted"}\n'
        while True:
            try:
                event = await asyncio.wait_for(events.get(), timeout=12)
            except asyncio.TimeoutError:
                yield b'{"type":"waiting"}\n'
                continue
            if event is None:
                break
            yield (json.dumps(event, ensure_ascii=True) + "\n").encode()
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


def _refund(access: _ScanAccess) -> None:
    """Give back a guest scan our server failed, before it opened a link or
    asked the AI. A dropped connection never counts as our failure: closing
    the tab at the right moment must not buy unlimited AI reviews and link
    visits. db.refund_anon_use caps it at one a network a day. A scan that
    isn't given back can still be tried once more (admission.Attempts)."""
    if access.costly:
        return
    try:
        if db.refund_anon_use(access.anon_use):
            _ATTEMPTS.forget(access.attempt)
    except sqlite3.OperationalError as e:
        logger.warning("database unavailable: %s", e)


async def _stream_scan(raw, kind, sender, offline, user, own_key, access, extension, send):
    loop = asyncio.get_running_loop()
    events: asyncio.Queue = asyncio.Queue()
    gone = threading.Event()

    def on_progress(step: str, data: dict) -> None:
        """Called from the scan worker THREAD, so hand off thread-safely
        rather than touching the socket or the loop directly."""
        if gone.is_set():
            raise _Left
        loop.call_soon_threadsafe(events.put_nowait, (step, data))

    async def pump() -> None:
        while True:
            item = await events.get()
            if item is None:
                return
            step, data = item
            if not await send(step, data=data):
                return

    pump_task = asyncio.create_task(pump())
    try:
        # scan()/scan_sms() are synchronous and do blocking network I/O. Run
        # them off the event loop or every other request on this worker --
        # including other people's scans -- stalls until this one finishes.
        with guest_scan(not access.full):
            if kind == "sms":
                case = await admission.in_thread(
                    scan_sms, raw, sender=sender, offline=offline,
                    enrich=_sms_enrichment, on_progress=on_progress,
                    from_picture=access.screenshot)
            else:
                case = await admission.in_thread(
                    scan, raw, offline=offline, enrich=_reading_the_sender(access, user),
                    on_progress=on_progress)
            case = await admission.in_thread(local_llm.review, case)
    except Exception as e:
        logger.warning("scan failed: %s", _where(e))
        await admission.in_thread(_refund, access)
        await send("error", message=admission.SCAN_TROUBLE)
        return
    finally:
        if not pump_task.done():
            if asyncio.current_task().cancelling():
                gone.set()
                pump_task.cancel()
            events.put_nowait(None)
            await pump_task

    # --- sandbox detonation ------------------------------------------------
    # Opening attacker-controlled links is deliberately opt-in-by-deployment:
    # it reveals this server's IP to the sender and confirms the message was
    # opened, so it only runs when Playwright is installed and the user
    # didn't ask for an offline scan.
    async def _emit_shot(url_info, res) -> bool:
        if url_info is None:      # batch is starting
            return await send("sandbox_starting",
                              data={"url_count": res["_starting"],
                                    "total_links": res["_total"]})
        # A JPEG screenshot is ~40-150 KB of base64. Send it when it's
        # reasonable and drop it when it isn't -- never truncate, since a
        # sliced base64 string decodes to a broken image.
        shot = res.get("screenshot")
        if shot and len(shot) > _SANDBOX_MAX_SHOT_B64:
            shot = None
        return await send("sandbox_url_result", data={
            "url": url_info.defanged,
            "domain": url_info.domain,
            "blocked": bool(res.get("bot_blocked")),
            "loaded": bool(res.get("final_url") and not res.get("error")
                           and not res.get("bot_blocked")),
            "landed_on": res.get("landed_on", ""),
            "title": res.get("title", ""),
            "threat_level": res.get("threat_level", "none"),
            "threat_signals": res.get("threat_signals", []),
            "observations": res.get("observations", []),
            "error": res.get("error", ""),
            "note": res.get("note", ""),
            "personal": bool(res.get("personal")),
            "unread": bool(res.get("unread")),
            "screenshot": shot})

    access.costly = _opens_links(case, access, offline)
    sees = not extension and _sees_the_trick(user)
    sandbox_results = [] if not access.full else await _detonate_case(
        case, offline, on_result=_emit_shot, **({"boxes": True} if sees else {}))
    if sandbox_results is _ABORTED:
        return
    traps = trick.take(sandbox_results)

    try:
        result = await _finish_scan(case, user, access, sandbox_results, own_key, send)
        if result is _ABORTED:
            return
    except HTTPException as e:
        await admission.in_thread(_refund, access)
        await send("error", message=e.detail)
        return
    except Exception as e:
        logger.warning("finalize failed: %s", _where(e))
        await admission.in_thread(_refund, access)
        await send("error", message=admission.SCAN_TROUBLE)
        return

    if sandbox_results:
        result["sandbox"] = [
            {k: v for k, v in r.items() if k != "screenshot"}
            for r in sandbox_results]
        if sees:
            await _show_tricks(result, case, sandbox_results, traps)

    if extension and user and agent.is_configured() and not offline:
        result["investigation"] = _investigation_ticket(user["id"], result)
    if not extension:
        _offer_links(result, case, user, access)
        if user is not None:
            result["case_ticket"] = _case_ticket(user["id"], result)
    await send("scan_complete", data=result)


def _utc_iso(value: str | None) -> str | None:
    """A stored time as UTC with a "Z", so every browser reads it as UTC and
    shows it in the viewer's own zone. A time saved without a zone is UTC."""
    if not value:
        return value
    try:
        when = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return value
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _scans_in_utc(scans: list[dict]) -> list[dict]:
    return [{**scan, "created_at": _utc_iso(scan.get("created_at"))} for scan in scans]


@app.get("/api/history")
def api_history(user: dict = Depends(require_user)) -> dict:
    return {"scans": _scans_in_utc(db.user_scans(user["id"]))}


# ---- trusted and blocked senders (rules in threadline/senders.py) ------------

_SENDER_BODY_BYTES = 4096
_SENDER_CHANGES_PER_MINUTE = 60
_sender_changes: dict[int, list[float]] = {}


def _may_change_senders(user_id: int) -> bool:
    now = time.monotonic()
    for key, times in list(_sender_changes.items()):
        if now - times[-1] >= 60:
            del _sender_changes[key]
    recent = [t for t in _sender_changes.get(user_id, []) if now - t < 60]
    if len(recent) >= _SENDER_CHANGES_PER_MINUTE:
        return False
    _sender_changes[user_id] = [*recent, now]
    return True


@app.get("/api/senders")
def api_senders(user: dict = Depends(require_user)) -> dict:
    return {"senders": _scans_in_utc(db.sender_list(user["id"])), "limit": senders.LIMIT}


@app.post("/api/senders")
async def api_mark_sender(request: Request, user: dict = Depends(require_user)) -> dict:
    """Trust or block one sender, or take it off its list ("list": ""). Says
    which list it was on, so the page can offer Undo."""
    origin = request.headers.get("origin", "")
    if not _same_origin_fetch(request) or \
            _CANONICAL_HOST and origin and origin != f"https://{_CANONICAL_HOST}":
        raise HTTPException(403, "Change your senders on the CatPhish website.")
    # A form on another website can't send JSON, in any browser.
    if request.headers.get("content-type", "").partition(";")[0].strip().lower() != "application/json":
        raise HTTPException(415, "Send the sender as JSON.")
    raw = await _small_body(request, _SENDER_BODY_BYTES)
    if raw is None:
        raise HTTPException(413, "That sender is too long.")
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):
        body = None
    if not isinstance(body, dict) or body.get("list") not in ("", *senders.LISTS):
        raise HTTPException(400, "Choose trust or block.")
    to = body["list"]
    sender = senders.clean(body.get("sender"), "sms" if body.get("kind") == "sms" else "email")
    if not sender:
        raise HTTPException(400, "That isn't one full email address or text sender.")
    if to == senders.TRUSTED and not senders.can_trust(sender):
        raise HTTPException(400, "You can only trust an email address written in plain letters. "
                                 "The sender of a text can be faked." if "@" not in sender else
                                 "That address has letters that can pass for others, "
                                 "so it can't be trusted.")
    if not _may_change_senders(user["id"]):
        raise HTTPException(429, "Too many changes. Please wait a minute and try again.")
    fits, was = await asyncio.to_thread(db.mark_sender, user["id"], sender, to)
    if not fits:
        raise HTTPException(409, f"Your {to} list is full ({senders.LIMIT} senders). "
                                 "Remove one in Case History first.")
    return {"sender": sender, "list": to, "was": was}


@app.get("/api/my/stats")
def api_my_stats(user: dict = Depends(require_user)) -> dict:
    """Personal dashboard: the user's own numbers + instance totals."""
    stats = db.user_stats(user["id"])
    used, refresh_at = db.ai_usage(user["id"])
    stats["ai_enabled"] = ai.is_configured()
    stats["ai_uses_left"] = max(_AI_DAILY_LIMIT - used, 0)
    stats["ai_limit"] = _AI_DAILY_LIMIT
    stats["ai_refresh_at"] = _utc_iso(refresh_at)
    deep_used, deep_refresh_at = db.deep_usage(user["id"])
    stats["deep_uses_left"] = max(_DEEP_DAILY_LIMIT - deep_used, 0)
    stats["deep_refresh_at"] = _utc_iso(deep_refresh_at)
    stats["recent"] = _scans_in_utc(db.user_scans(user["id"], limit=5))
    stats["instance"] = db.public_stats()
    return stats


@app.get("/api/sample/{name}")
def api_sample(name: str) -> PlainTextResponse:
    safe = {"phish": "phish-0ffice365.eml", "clean": "clean-notification.eml",
            "smish": "smish-cra.txt"}
    if name not in safe:
        raise HTTPException(status_code=404, detail="unknown sample")
    return PlainTextResponse((SAMPLES / safe[name]).read_text(encoding="utf-8"))


# --------------------------------------------------------------------------
# Stats
# --------------------------------------------------------------------------

# Free AI analyses per user per UTC day (keeps API costs predictable).
_AI_DAILY_LIMIT = int(os.environ.get("REPORTIT_AI_DAILY_LIMIT", "10"))
# Deep investigations per person per rolling 24 hours. One runs the model
# several times and can open several pages, so it costs roughly five to ten
# normal scans; the allowance is smaller to match.
_DEEP_DAILY_LIMIT = int(os.environ.get("REPORTIT_DEEP_DAILY_LIMIT", "2"))
_AI_RETRY_LIMIT = int(os.environ.get("REPORTIT_AI_RETRY_LIMIT", "3"))
_SERVER_AI_LIMIT = int(os.environ.get("REPORTIT_SERVER_AI_LIMIT", "100"))
_SERVER_DEEP_LIMIT = int(os.environ.get("REPORTIT_SERVER_DEEP_LIMIT", "10"))
_PAID_BUSY = "Today's shared AI allowance is used up. Try again later."


def _reserve_scan_ai(user_id) -> str | None:
    """Claim one daily AI scan. Returns what ran out, "account" or "server",
    if anything did. That costs the scan its AI review and nothing else."""
    return _reserve_account_ai(user_id, "scan", _AI_DAILY_LIMIT)


def _reserve_account_ai(user_id, kind: str, limit: int) -> str | None:
    exhausted = db.reserve_paid_use(user_id, kind, limit, _SERVER_AI_LIMIT)
    if exhausted == "server" and _SERVER_AI_LIMIT > 0:
        mailer.tell_owner("ai_limit", who="accounts")
    return exhausted


def _reserve_guest_ai() -> str | None:
    try:
        day = db.reserve_guest_ai(_GUEST_AI_DAILY_CAP, timeout=5)
    except sqlite3.OperationalError as e:
        # Our own checks are done by now, so the guest gets those.
        logger.warning("no AI review for a guest, database unavailable: %s", e)
        return None
    if day is None and _GUEST_AI_DAILY_CAP > 0:
        mailer.tell_owner("ai_limit", who="guests")
    return day


def _reserve_ai_retry(user_id) -> None:
    exhausted = _reserve_account_ai(user_id, "retry", _AI_RETRY_LIMIT)
    if exhausted:
        message = (_PAID_BUSY if exhausted == "server" else
                   "Your daily AI allowance for this action is used up.")
        raise HTTPException(429, detail=message)


# Store listings for the browser extension, shown as an "Add to Chrome /
# Firefox" button on the home page. Our own site links to our listings. A
# self-hosted copy shows no button until it sets its own. Only the official
# store hosts are accepted, so a typo can never send people somewhere else.
_OUR_LISTINGS = {
    "chrome": "https://chromewebstore.google.com/detail/odannfdijmddamkgnfgodpklipcpimoo",
    "firefox": "https://addons.mozilla.org/firefox/addon/catphish-ai-scam-email-checker/"}
_EXTENSION_STORE_HOSTS = {"chrome": "chromewebstore.google.com",
                          "firefox": "addons.mozilla.org"}


def _extension_links() -> dict:
    links = {}
    for browser, host in _EXTENSION_STORE_HOSTS.items():
        default = _OUR_LISTINGS[browser] if _CANONICAL_HOST == "catphishai.com" else ""
        url = os.environ.get(f"CATPHISH_{browser.upper()}_EXTENSION_URL", default).strip()
        parsed = urlparse(url)
        if parsed.scheme == "https" and parsed.hostname == host:
            links[browser] = url
    return links


def _iphone_shortcut_link() -> str:
    """The iCloud link that adds the iPhone shortcut, once there is one."""
    url = os.environ.get("CATPHISH_IPHONE_SHORTCUT_URL", "").strip()
    parsed = urlparse(url)
    if (parsed.scheme == "https" and parsed.hostname == "www.icloud.com"
            and parsed.path.startswith("/shortcuts/")):
        return url
    return ""


@app.get("/api/config")
def api_config(request: Request) -> dict:
    """What optional integrations are configured on this instance."""
    guest_used, _ = db.anon_usage(_guest_ip(request))
    configured = ai.is_configured()
    reviewed = request.cookies.get(_GUEST_AI_COOKIE) == db.utc_day()
    return {"google": _google_configured(), "microsoft": _microsoft_configured(),
            "email": _email_signin_ready(request),
            "ai": configured,
            "guest_ai_used": reviewed,
            "guest_ai_available": (configured
                                   and db.guest_ai_available(_GUEST_AI_DAILY_CAP)),
            "anon_scans_left": max(0, _ANON_DAILY_LIMIT - guest_used),
            "ai_daily_limit": _AI_DAILY_LIMIT,
            "anon_daily_limit": _ANON_DAILY_LIMIT,
            "deep": agent.is_configured(),
            "deep_daily_limit": _DEEP_DAILY_LIMIT,
            # The models an OpenRouter key may pick from, default first.
            "openrouter_models": [{"id": mid, "label": label}
                                  for mid, label in userkey.MODELS.items()],
            "iphone_shortcut": _iphone_shortcut_link(),
            "extension_links": _extension_links()}


class FeedbackRequest(BaseModel):
    case_id: str
    verdict: str
    kind: Literal["email", "sms"] = "email"
    rating: Literal["accurate", "wrong", "unsure"]
    # Older extensions and pages could send a short note. Nothing asks for one
    # any more: the answer alone is what gets recorded.
    note: str = ""
    # With "wrong": what the message really was. Optional, because "wrong"
    # alone is still worth logging, but only an answer can teach anything.
    correct_label: Literal["phish", "legit", "unsure", ""] = ""
    # The result the person was answering about (an outcome.py key).
    outcome: Literal["likely_scam", "cant_confirm", "nothing_found", ""] = ""


@app.post("/api/feedback")
def api_feedback(req: FeedbackRequest, request: Request,
                 user: dict | None = Depends(current_user)) -> dict:
    """Collect structured verdict accuracy feedback without storing bodies."""
    case_id = req.case_id.strip()
    verdict = req.verdict.strip().upper()
    if not _CASE_ID_RE.match(case_id):
        raise HTTPException(status_code=400, detail="Invalid case_id.")
    if verdict not in ("MALICIOUS", "SUSPICIOUS", "LIKELY CLEAN"):
        raise HTTPException(status_code=400, detail="Invalid verdict.")
    note = _CTRL_CHARS_RE.sub("", req.note).strip()
    if len(note) > 500:
        raise HTTPException(status_code=400, detail="Note must be 500 characters or fewer.")

    ip_hash = _client_ip_hash(
        request.client.host if request.client else None, request.headers)
    tier = "signed_in" if user is not None else "anonymous"
    label = db.confirmed_label(verdict, req.rating, req.correct_label, req.outcome)
    if not db.record_feedback_if_allowed(
            case_id, verdict, req.kind, req.rating, note, tier, ip_hash,
            _FEEDBACK_DAILY_LIMIT,
            user_id=user["id"] if user is not None else None,
            label=label):
        raise HTTPException(
            status_code=429,
            detail="Feedback limit reached for today. Thanks for helping improve CatPhish.")
    return {"ok": True}


class WarnCount(BaseModel):
    """One use of "Warn someone" on the scan page (static/share.js). It holds
    one fixed word and nothing else: anything more is refused."""
    model_config = ConfigDict(extra="forbid")
    step: Literal["shown", "shared", "copied", "picture"]


@app.post("/api/warn/count", status_code=204)
def api_warn_count(req: WarnCount, request: Request) -> Response:
    """Adds one to a total on the owner's stats page: how often "Warn someone"
    was offered, and how often its words or picture went out. Nothing else is
    read or kept: no account, cookie, case or message. Only our own page counts."""
    if _same_origin_fetch(request):
        _count("warn_" + req.step)
    return Response(status_code=204)


class ExplainRequest(BaseModel):
    case: dict


@app.post("/api/explain")
def api_explain(req: ExplainRequest, request: Request,
                user: dict = Depends(require_user)) -> dict:
    """Retries the AI portion of an already-scanned case, e.g. after a
    transient API hiccup during the original scan. Retries have a separate
    account allowance and count toward the shared server AI budget.
    With the person's own key (X-Anthropic-Key) the retry runs on that key."""
    own_key = _http_user_key(request, user)
    if own_key is None and not ai.is_configured():
        raise HTTPException(
            status_code=503,
            detail="The AI analyst isn't configured on this server. Add an "
                   "ANTHROPIC_API_KEY to .env to enable it.")
    sent = _signed_case(req.case, user["id"])
    if sent is None:
        raise HTTPException(status_code=403, detail=_CASE_REFUSED)
    if len(str(sent)) > 100_000:
        raise HTTPException(status_code=413, detail="Case payload too large.")
    # On the server's key this endpoint exists only to retry a scan that
    # already spent a quota slot. Requiring a recorded use in the window
    # stops it from being a free, unmetered side door to the AI. On the
    # person's own key there's nothing of ours to protect.
    if own_key is None:
        if not db.has_retryable_scan(user["id"]):
            raise HTTPException(
                status_code=400,
                detail="Nothing to retry: run a scan first.")
    # The case's own score, not the one shown with its result.
    heuristic = case_score(sent)
    case = case_from_dict(sent)
    if _missed_a_link(user["id"], sent):
        raise HTTPException(status_code=409, detail=open_link.STALE)
    if own_key is None:
        _reserve_ai_retry(user["id"])
    admission.work_began()
    try:
        opinion = plain_opinion(ai.analyze_case({**sent, "score": heuristic},
                                                api_key=own_key))
        # Same rule as a fresh scan: the AI's score (within the floor)
        # becomes the shown score, and the verdict is derived from it.
        shown = _later_opinion(case, opinion)
    except (anthropic.AuthenticationError, anthropic.PermissionDeniedError,
            openrouter.KeyRejected) as e:
        if own_key is not None:
            raise HTTPException(status_code=400,
                                detail=userkey.rejected_message(own_key))
        raise HTTPException(status_code=502,
                            detail=f"AI analyst error ({e.status_code}).")
    except openrouter.NoCredits:
        raise HTTPException(status_code=402, detail=userkey.no_credits_message(own_key))
    except (anthropic.RateLimitError, openrouter.RateLimited):
        if own_key is not None and own_key.provider == userkey.GOOGLE:
            raise HTTPException(status_code=429, detail=userkey.GOOGLE_LIMIT_MESSAGE)
        raise HTTPException(status_code=429,
                            detail="The AI analyst is busy. Try again in a "
                                   "minute.")
    except openrouter.OpenRouterError as e:
        raise HTTPException(status_code=502,
                            detail=f"AI analyst error ({e.status_code}).")
    except http.RequestException:
        raise HTTPException(status_code=502,
                            detail="Couldn't reach the AI analyst. Try again "
                                   "in a minute.")
    except ValueError:
        raise HTTPException(status_code=502,
                            detail="The AI analyst gave an unusable answer. "
                                   "Try again.")
    except anthropic.APIStatusError as e:
        raise HTTPException(status_code=502,
                            detail=f"AI analyst error ({e.status_code}).")
    except anthropic.APIConnectionError:
        raise HTTPException(status_code=502,
                            detail="Couldn't reach the AI analyst. Check the "
                                   "server's network connection.")

    run = _run_so_far(sent, case)
    run.ai_name = _ai_name(own_key)
    run.own_key = own_key is not None
    # Everything downstream of the score has to follow it, as on a fresh
    # scan: the advice list, the exported report, and the history row.
    # Before this, a retry changed only the badge, so the downloaded report
    # still carried the old score and no AI summary.
    view = _saved_sender_view(user, sent.get("history_row"), case)
    presented = _apply_later_opinion(case, shown, opinion, run, view)
    row = sent.get("history_row")
    # The page offers this when no AI has read the message yet. If one has, a
    # second quick look can add to its result and never take it back.
    db.update_scan_result(user["id"], row, case.case_id, case.verdict,
                          case.confidence, case.score, presented["outcome"]["key"],
                          sent.get("links_opened"),
                          checks_only=outcome.grey(presented["outcome"]), view=view,
                          seen=("", 0) if sent.get("ai_opinion") else _result_sent(sent))
    presented = _as_kept(user["id"], row, case, presented, run, view)
    opinion = _fitting_words(opinion, case, presented, run, view)
    report = _report(case, presented, user, opinion["summary"])
    _note_review(user["id"], sent)
    reply = {"score": case.score, "verdict": case.verdict,
             "confidence": case.confidence,
             "summary": opinion["summary"], "actions": opinion["actions"],
             "scam_type": case.scam_type,
             "rules_verdict": case.rules_verdict,
             **presented,
             "report_markdown": report}
    return {**reply, "case_ticket": _case_ticket(user["id"], {**sent, **reply, "ai_opinion": True})}


# The longest one deep investigation may run, start to finish. The agent's
# step limit normally ends it well before this; this is the backstop that
# guarantees the person gets an answer or an error, never an endless spinner.
_DEEP_BUDGET_S = float(os.environ.get("REPORTIT_DEEP_BUDGET_S", "180"))
# Largest case a page may send back. A case with its findings and sandbox
# results is a few KB; the page strips screenshots before sending.
_MAX_CASE_CHARS = 200_000


async def _agent_open_page(url: str, kind: str = "email") -> dict:
    """Open one page for the agent through the same one-at-a-time queue as
    scans, so an investigation can never run a second browser on the small
    VM. A busy or missing browser gives the agent a "not opened" result to
    work around rather than an error that ends the investigation. The page
    is opened as the message's recipient would see it (see _visit_plan)."""
    domain = urlparse(url).hostname or ""
    if not sandbox.is_available():
        return sandbox.skipped_result(url, domain, "unavailable")
    got_slot = await sandbox.acquire_within(_DETONATION_GATE, _SANDBOX_QUEUE_WAIT_S)
    if not got_slot:
        return sandbox.skipped_result(url, domain, "skipped")
    try:
        first, _second = _visit_plan(kind)
        async with sandbox.browser_session() as browser:
            result = await sandbox.detonate_bounded(
                url, timeout_ms=_SANDBOX_TIMEOUT_MS, browser=browser,
                profile=first[0], proxy=first[1])
            trick.take([result])
            return result
    finally:
        _DETONATION_GATE.release()


def _open_for_case(case_data: dict):
    """The agent's page opener, bound to the case's message kind."""
    kind = "sms" if case_data.get("kind") == "sms" else "email"

    async def open_page(url: str) -> dict:
        return await _agent_open_page(url, kind)
    return open_page


@app.websocket("/ws/investigate")
async def ws_investigate(websocket: WebSocket,
                         session_cookie: str = Cookie(default="", alias=_COOKIE)):
    """Deep investigation of a case the person has already scanned.

    The page sends {"case": <the case_ticket of the result it is showing>}.
    The agent then investigates on its own, and each step is streamed as it finishes, so
    the person watches the work happen instead of a spinner. The result
    replaces the case's score, advice, report and history row, exactly as
    the AI retry does.
    """
    if not _from_our_site(websocket):
        await websocket.close(code=1008)
        return
    user = await asyncio.to_thread(db.user_for_session, session_cookie)
    if not user:
        await websocket.close(code=1008)
        return
    await websocket.accept()

    async def send(kind: str, **payload) -> bool:
        try:
            await websocket.send_json({"type": kind, **payload})
            return True
        except (WebSocketDisconnect, RuntimeError):
            return False

    try:
        req = await admission.read_request(websocket)
    except (WebSocketDisconnect, ValueError):
        return
    try:
        if type(req) is not dict or type(req.get("case")) is not dict:
            await send("error", message="Send the case to investigate.")
            return
        case_data = await asyncio.to_thread(_signed_case, req["case"], user["id"])
        if case_data is None:
            await send("error", message=_CASE_REFUSED)
            return
        own_key, key_error = _ws_user_key(req, user)
        if key_error:
            await send("error", message=key_error)
            return
        await _while_connected(websocket.receive,
                               _investigate(case_data, user, own_key, False, send))
    except sqlite3.OperationalError as e:
        logger.warning("database unavailable: %s", e)
        await send("error", message=admission.SCAN_TROUBLE)
    finally:
        try:
            await websocket.close()
        except (RuntimeError, WebSocketDisconnect):
            pass


# One Uvicorn process. Restarting it invalidates outstanding cases. Bind the
# exact scan evidence to this account without keeping message bodies in a DB.
_INVESTIGATION_SECRET = os.urandom(32)


def _case_signature(user_id, expires, evidence):
    message = f"{user_id}:{expires}:{evidence}".encode()
    return hmac.new(_INVESTIGATION_SECRET, message, hashlib.sha256).hexdigest()


_TICKET_FIELDS = ("case_id", "kind", "verdict", "confidence", "score", "headers", "auth",
                  "urls", "findings", "chain", "body_preview", "attachments", "scam_type",
                  "language", "sandbox", "rules_verdict", "ai_plan", "activity", "link_check",
                  "from_screenshot", "ai_sent_to", "history_row", "outcome")


def _investigation_ticket(user_id, result):
    case = {k: result[k] for k in _TICKET_FIELDS if k in result}
    if len(str(case)) > _MAX_CASE_CHARS:
        return None
    expires = int(time.time()) + 900
    evidence = json.dumps(case, separators=(",", ":"), ensure_ascii=True)
    return {"expires": expires, "evidence": evidence,
            "signature": _case_signature(user_id, expires, evidence)}


# The website's results stay on the page for as long as somebody leaves it open,
# so theirs last as long as a sign-in does, restarts included.
_CASE_TICKET_S = db.SESSION_DAYS * 86400
_CASE_REFUSED = "This result can't be checked again. Scan the message again first."


def _website_signature(user_id: int, expires: int, evidence: str) -> str:
    message = f"website:{user_id}:{expires}:{evidence}".encode()
    return hmac.new(db.case_key(), message, hashlib.sha256).hexdigest()


def _case_ticket(user_id: int, result: dict) -> dict:
    """A website result as this server made it, signed for the account it was
    made for. The page sends it back unchanged for an AI retry or a deep
    investigation, and nothing else it holds is read."""
    case = {k: result[k] for k in (*_TICKET_FIELDS, "links_opened") if k in result}
    if "sandbox" in case:
        case["sandbox"] = [{k: v for k, v in res.items() if k not in ("screenshot", "trick")}
                           for res in case["sandbox"]]
    case["ai_opinion"] = bool(result.get("ai_opinion"))
    expires = int(time.time()) + _CASE_TICKET_S
    evidence = json.dumps(case, separators=(",", ":"), ensure_ascii=True)
    return {"expires": expires, "evidence": evidence,
            "signature": _website_signature(user_id, expires, evidence)}


def _signed_case(ticket, user_id: int) -> dict | None:
    """The case in a ticket this server signed for this account, else None. A
    page loaded before tickets existed sends its whole result, with the ticket
    inside it: only that ticket is read, never the fields around it."""
    if type(ticket) is dict and "case_ticket" in ticket:
        ticket = ticket["case_ticket"]
    if type(ticket) is not dict:
        return None
    evidence, expires, signature = (ticket.get(k) for k in ("evidence", "expires", "signature"))
    if (ticket.keys() != {"evidence", "expires", "signature"}
            or type(evidence) is not str or not evidence.isascii()
            or type(expires) is not int or expires <= time.time()
            or type(signature) is not str or not re.fullmatch("[0-9a-f]{64}", signature)
            or not hmac.compare_digest(signature, _website_signature(user_id, expires, evidence))):
        return None
    return json.loads(evidence)


@app.post("/api/investigate")
def extension_investigate(req: ExplainRequest, request: Request, user: dict = Depends(require_user)):
    """The extension uses credentialed HTTPS for both stages of one scan."""
    origin = request.headers.get("origin", "")
    if (request.headers.get("x-catphish-client") != "extension-v2" or
            (origin and not origin.startswith(("chrome-extension://", "moz-extension://")))):
        raise HTTPException(403, "Use the CatPhish extension for this request.")
    evidence = req.case.get("evidence")
    expires = req.case.get("expires")
    signature = req.case.get("signature")
    if (not isinstance(evidence, str) or len(evidence) > 12 * _MAX_CASE_CHARS or
            type(expires) is not int or expires <= time.time() or
            not isinstance(signature, str) or not re.fullmatch("[0-9a-f]{64}", signature) or
            not hmac.compare_digest(signature, _case_signature(user["id"], expires, evidence))):
        raise HTTPException(403, "Scan again with the account that scanned this message. "
                                 "Investigation access expires after 15 minutes.")
    return _event_response(_investigate, json.loads(evidence), user, None, True)


async def _investigate(case_data, user, own_key, extension, send):
    async def fail(message):
        await send("error", message=message)

    if own_key is not None and not own_key.is_claude:
        # The investigator is a Claude tool-use agent with no other
        # version, so any other key doesn't apply here: this runs like
        # any signed-in investigation, on the server's key and the daily
        # deep allowance. The key is dropped, not used.
        own_key = None
    if len(str(case_data)) > _MAX_CASE_CHARS:
        await fail("That case is too large to investigate.")
        return
    try:
        case = case_from_dict(case_data)
    except ValueError as e:
        await fail(f"Malformed case: {e}")
        return
    if case.score < 0 or case.score > 100:
        await fail("The case's score must be between 0 and 100.")
        return
    if await asyncio.to_thread(_missed_a_link, user["id"], case_data):
        await fail(open_link.STALE)
        return
    if own_key is None and not agent.is_configured():
        await fail("The AI agent isn't set up on this server.")
        return

    # The deep allowance exists to cap what investigations cost the server's
    # Anthropic account. On the person's own key they pay, so it doesn't apply.
    used = 0
    if own_key is None:
        used, refresh_at = await asyncio.to_thread(db.deep_usage, user["id"])
        if used >= _DEEP_DAILY_LIMIT:
            # How many there are is never said, only that they ran out
            # (owner decision, 26 Dec 2026).
            await send("quota", refresh_at=refresh_at,
                       message="You've used today's deep investigations.")
            return
        exhausted = await asyncio.to_thread(
            db.reserve_paid_use, user["id"], "deep", _DEEP_DAILY_LIMIT, _SERVER_DEEP_LIMIT)
        if exhausted:
            await fail(_PAID_BUSY if exhausted == "server" else
                       "Your daily deep investigation allowance is used up.")
            return
    admission.work_began()
    await send("investigation_started", max_steps=agent.MAX_TOOL_CALLS)

    row, opened = case_data.get("history_row"), case_data.get("links_opened")
    run = _run_so_far(case_data, case)
    run.own_key = own_key is not None
    run.deep_steps = []
    run.deep_proxy = proxy.load() is not None
    scored = case.score     # the case's own score, not the one shown with its result

    def view_now() -> senders.View:
        return _saved_sender_view(user, row, case, sealed=extension)

    async def on_step(step: dict) -> None:
        run.deep_steps.append(step)
        # The person left, so stop spending on an answer nobody will see.
        if not await send("investigation_step", step=step):
            raise WebSocketDisconnect(code=1001)

    open_page = _open_for_case(case_data)
    captures, found, seen = 0, False, _result_sent(case_data)

    def save_visit() -> tuple[str, int]:
        view = view_now()
        shown = _shown_result(case, run, view)
        db.raise_scan_result(user["id"], row, case.verdict, case.confidence, case.score,
                             view.key, opened, view, case.case_id, seen)
        return shown["outcome"]["key"], shown["score"]

    async def visit(url):
        nonlocal captures, found, opened, seen
        evidence = await open_page(url)
        if open_link.add_visit(case, run, url, evidence):
            # Saved at once, so history has it however the rest of this ends. It
            # counts as an opened link: a page that never heard of it can't undo it.
            if not found:
                found, opened = True, db.count(opened) + 1
            key, score = await asyncio.shield(admission.in_thread(save_visit))
            seen = outcome.more_serious(seen[0], key), max(seen[1], score)
        if extension:
            shot = evidence.get("screenshot")
            if shot and len(shot) <= _SANDBOX_MAX_SHOT_B64 and captures < _SANDBOX_MAX_URLS:
                captures += 1
                if not await send("investigation_capture", data={
                        "landed_on": evidence.get("landed_on", ""),
                        "blocked": bool(evidence.get("bot_blocked")),
                        "screenshot": shot}):
                    raise WebSocketDisconnect(code=1001)
        return evidence

    result, problem = None, ""
    try:
        result = await asyncio.wait_for(
            agent.investigate({**case_data, "score": scored}, visit, on_step,
                              api_key=own_key),
            timeout=_DEEP_BUDGET_S)
    except WebSocketDisconnect:
        return
    except asyncio.TimeoutError:
        problem = ("The investigation took too long and was stopped. The scan "
                   "result above still stands.")
    except ValueError:
        problem = ("The AI agent didn't reach a usable verdict. The scan "
                   "result above still stands.")
    except (anthropic.AuthenticationError, anthropic.PermissionDeniedError) as e:
        problem = (userkey.REJECTED_MESSAGE if own_key is not None else
                   f"AI agent error ({e.status_code}).")
    except anthropic.RateLimitError:
        problem = "The AI agent is busy. Try again in a minute."
    except anthropic.APIStatusError as e:
        problem = f"AI agent error ({e.status_code})."
    except anthropic.APIConnectionError:
        problem = "Couldn't reach the AI agent. Try again shortly."
    except Exception as e:
        logger.warning("deep investigation failed: %s", type(e).__name__)
        problem = ("The investigation failed unexpectedly. The scan result "
                   "above still stands.")
    if result is None and not found:
        await fail(problem)
        return

    view = await admission.in_thread(view_now)
    if result is not None:
        # Same rules as every other AI result: the floor applies, the verdict
        # comes from the score, and the advice, report and history follow it.
        opinion = plain_opinion(result["opinion"])
        run.deep_steps = result["steps"]
        # What the agent's tools read counts before its opinion does.
        open_link.count_findings(case, result.get("findings") or [])
        shown = _later_opinion(case, opinion)
        presented = _apply_later_opinion(case, shown, opinion, run, view)
        await admission.in_thread(
            db.update_scan_result, user["id"], row, case.case_id, case.verdict,
            case.confidence, case.score, presented["outcome"]["key"], opened,
            checks_only=outcome.grey(presented["outcome"]), view=view, seen=seen)
    else:
        # It broke off, but a page it had opened counts against the message.
        # That changes the result, so it is shown and not only an error.
        opinion = {"summary": "The investigation stopped before the AI could answer. One of the pages "
                              "it had opened counts against this message, so the result includes that.",
                   "actions": []}
        run.ai = outcome.AI_FAILED
        presented = _shown_result(case, run, view)
    presented = await admission.in_thread(_as_kept, user["id"], row, case, presented, run, view)
    if result is not None:
        opinion = _fitting_words(opinion, case, presented, run, view)
    report = _report(case, presented, user, opinion["summary"])
    _note_review(user["id"], case_data)
    data = {
        "score": case.score, "verdict": case.verdict,
        "confidence": case.confidence,
        "summary": opinion["summary"], "actions": opinion["actions"],
        "scam_type": case.scam_type,
        "rules_verdict": case.rules_verdict,
        "findings": [vars(f) for f in case.findings],
        "links_opened": db.count(opened),
        **presented,
        "report_markdown": report,
        "steps": run.deep_steps,
        "deep_uses_left": (None if own_key is not None
                           else max(_DEEP_DAILY_LIMIT - used - 1, 0)),
    }
    if not extension:
        data["case_ticket"] = _case_ticket(user["id"], {**case_data, **data, "ai_opinion": True})
    await send("investigation_complete", data=data)


# ---- "Open it anyway": one link we skipped, because the person asked --------

_OPEN_CLAIMS = open_link.Claims()
_OPEN_EXPIRED = "This result is too old to open more links. Scan the message again first."


def _note_review(user_id: int, case: dict) -> None:
    """Retire the offer of the saved scan an AI review just changed. Kept with
    the account, so nobody can mark someone else's scan."""
    if type(case.get("history_row")) is int:
        _OPEN_CLAIMS.note_review((str(user_id), case["history_row"]))


def _missed_a_link(user_id: int, case: dict) -> bool:
    return db.missed_a_link(user_id, case.get("history_row"), case.get("links_opened"))


def _open_ticket(uid: str, state: dict, expires: int, case, run) -> dict:
    """What the page needs to show the choices, and the signed state behind it.
    A ticket for the next link keeps the first one's end time. `more` names the
    skipped links that can't be opened from here."""
    if not state["links"] or len(str(state)) > _MAX_CASE_CHARS:
        return {"links": [], "ticket": None, "more": open_link.skipped(case, run, [])}
    evidence = json.dumps(state, separators=(",", ":"), ensure_ascii=True)
    return {"links": [{k: link[k] for k in ("defanged", "domain", "flagged")}
                      | {"opened": bool(link.get("opened"))} for link in state["links"]],
            "more": open_link.skipped(case, run, state["links"]),
            "ticket": {"expires": expires, "evidence": evidence,
                       "signature": _case_signature("open-link:" + uid, expires, evidence)}}


def _offer_links(result: dict, case, user, access: _ScanAccess) -> None:
    """Add the links this person can ask us to open. Full scans only: a basic
    or offline scan promised not to contact any linked website."""
    if not access.full or access.offline or access.run is None:
        return
    links = open_link.choices(case, _SANDBOX_MAX_URLS) if sandbox.is_available() else []
    words, ours = access.ai_words or (None, False)
    offer = _open_ticket(str(user["id"]) if user else "guest", open_link.pack(
        case, access.run, access.view.key if access.view else result["outcome"]["key"], links, secrets.token_hex(16),
        words, row=access.row, shown=result["outcome"]["key"], ai_ours=ours),
        int(time.time()) + open_link.TICKET_S, case, access.run)
    if offer["links"] or offer["more"]:
        result["open_links"] = offer


def _read_open_ticket(ticket: dict, user) -> tuple[str, dict]:
    """The signed state, or a 403. A guest's ticket still works after signing in."""
    evidence, expires, signature = (ticket.get(k) for k in ("evidence", "expires", "signature"))
    if (isinstance(evidence, str) and len(evidence) <= 12 * _MAX_CASE_CHARS
            and type(expires) is int and expires > time.time()
            and isinstance(signature, str) and re.fullmatch("[0-9a-f]{64}", signature)):
        for uid in ([str(user["id"])] if user else []) + ["guest"]:
            if hmac.compare_digest(
                    signature, _case_signature("open-link:" + uid, expires, evidence)):
                return uid, json.loads(evidence)
    raise HTTPException(403, _OPEN_EXPIRED)


async def _open_asked_link(url: str, kind: str, expires: int, boxes: bool) -> dict | None:
    """Open one link the person asked for. None means we never got as far as
    the website, so they can try again. Nothing starts after `expires`, however
    long the queue was."""
    if not await sandbox.acquire_within(_DETONATION_GATE, _SANDBOX_QUEUE_WAIT_S):
        return None
    result = None
    try:
        admission.work_began()
        (profile, through), _second = _visit_plan(kind)
        async with sandbox.browser_session() as browser:
            if time.time() < expires:
                result = await sandbox.detonate_bounded(
                    url, timeout_ms=_SANDBOX_TIMEOUT_MS, browser=browser, profile=profile,
                    proxy=through, referer=profiles.referer_for(kind), consented=True,
                    until=expires, boxes=boxes)
    except Exception as e:
        logger.warning("asked-for visit stopped (%s)", type(e).__name__)
    finally:
        _DETONATION_GATE.release()
    if result is None or result.get("error") == "skipped":
        return None
    if result.get("error") == "unavailable":
        # The browser went quiet after we handed it the link. It may have
        # reached the website, so this counts as a visit.
        result["error"] = "no answer"
    return result


class OpenLinkRequest(BaseModel):
    ticket: dict
    link: int


@app.post("/api/open-link")
async def api_open_link(req: OpenLinkRequest, request: Request, response: Response,
                        user: dict | None = Depends(current_user)) -> dict:
    """Open one skipped link after the person read what that can do and said yes."""
    origin = request.headers.get("origin", "")
    if _CANONICAL_HOST and origin and origin != f"https://{_CANONICAL_HOST}":
        raise HTTPException(403, "Open links from the CatPhish website.")
    response.headers["Cache-Control"] = "no-store"
    uid, state = _read_open_ticket(req.ticket, user)
    if not 0 <= req.link < len(state["links"]):
        raise HTTPException(400, "Choose one of the links in this result.")
    link = state["links"][req.link]
    saved = (uid, state["row"]) if state["row"] is not None else None
    if _OPEN_CLAIMS.reviewed(saved):
        raise HTTPException(409, open_link.STALE)
    who = uid if uid != "guest" else _guest_ip(request)
    problem = _OPEN_CLAIMS.take(state["nonce"], req.link, state["version"], who)
    if problem:
        raise HTTPException(
            429 if problem in (open_link.DAILY, open_link.EVERYONE) else 409, problem)
    case, run = open_link.unpack(state)
    contacted = True    # unless we learn otherwise, even if this request dies
    sees = _sees_the_trick(user)
    try:
        page = await _open_asked_link(link["url"], case.kind, req.ticket["expires"], sees)
        contacted = page is not None
    finally:
        _OPEN_CLAIMS.finish(state["nonce"], req.link, contacted)
    if page is None and req.ticket["expires"] <= time.time():
        raise HTTPException(403, _OPEN_EXPIRED)
    if page is None:
        raise HTTPException(503, "The browser is busy, so we didn't open the link. "
                                 "Please try again shortly.")

    shot, traps = page.pop("screenshot", None), trick.take([page])[0]
    open_link.add_page(case, run, link, page)
    case.recommendations = advice_for(case.kind, case.verdict, case.findings)
    link["opened"] = True
    view = await asyncio.to_thread(_saved_sender_view, {"id": int(uid)}, state["row"], case, True) \
        if saved else None
    shown = _shown_result(case, run, view)
    if saved:
        await asyncio.to_thread(db.raise_scan_result, int(uid), state["row"], case.verdict,
                                case.confidence, case.score, view.key,
                                state["version"] + 1, view)
        shown = await asyncio.to_thread(_as_kept, int(uid), state["row"], case, shown, run, view)
    updated = {"score": case.score, "verdict": case.verdict, "confidence": case.confidence,
               "findings": [vars(f) for f in case.findings],
               "chain": [vars(n) for n in case.chain], "sandbox": run.sandbox,
               "rules_verdict": case.rules_verdict,
               "scam_type": case.resolved_scam_type(),
               "links_opened": state["version"] + 1, **shown}
    key = shown["outcome"]["key"]
    ours = state.get("ai_ours") is True
    words, now_ours = _words_after_a_page(state["ai_summary"], ours, state.get("shown", state["ended"]),
                                          case, shown, run, view)
    said = None if words is None else ai.with_note(words, now_ours, key)
    # Under a warning the steps are always the result's, so the page drops any it had from the AI.
    if words is not None and (words != state["ai_summary"] or now_ours != ours or key != outcome.NOTHING_FOUND):
        updated["ai_opinion"] = {"summary": said, "actions": []}
    updated["report_markdown"] = _report(case, shown, user if uid != "guest" else None, said)
    # The page goes on from this result, so it needs this one signed too.
    # Inside the case as well: a page loaded before this release only takes that.
    signed = {} if uid == "guest" else {"case_ticket": _case_ticket(int(uid), {
        **case.to_dict(), "from_screenshot": run.screenshot, "history_row": state["row"],
        "ai_opinion": words is not None, **updated})}
    ended = view.key if view else key    # the scan's own result
    state = open_link.pack(case, run, ended, state["links"], state["nonce"],
                           words, state["version"] + 1, state["row"], key, ai_ours=now_ours)
    return {"case": {**updated, **signed}, **signed,
            "open_links": _open_ticket(uid, state, req.ticket["expires"], case, run),
            "page": {"url": link["defanged"], "raw_url": link["url"], "domain": link["domain"],
                     "screenshot": shot if shot and len(shot) <= _SANDBOX_MAX_SHOT_B64 else None,
                     **({"trick": await _trick_of(case, page, traps, shown["outcome"]["key"], shot)} if sees else {}),
                     # The plain note stands in for the page's own title.
                     "title": "" if page.get("note") else page.get("title"),
                     **{k: page.get(k) for k in ("landed_on", "threat_level", "error", "unread",
                                                 "threat_signals", "observations", "note")}}}


@app.get("/api/stats")
def api_stats() -> dict:
    return db.public_stats()


# --------------------------------------------------------------------------
# Pages
# --------------------------------------------------------------------------

_PAGES = {"/": "index.html", "/login": "auth.html", "/scan": "scan.html",
          "/history": "history.html", "/dashboard": "dashboard.html",
          "/privacy": "privacy.html", "/terms": "terms.html", "/faq": "faq.html",
          "/stats": "stats.html"}


@app.get("/healthz")
def health() -> dict:
    """Liveness probe for self-hosted deployments.

    Deliberately touches nothing: no database, no session, no outbound
    call. It answers "did this process come up and is it still serving?"
    and nothing else, so a slow threat-intel API or an expired API key can
    never make Docker think the app is dead and restart it mid-scan.
    """
    return {"status": "ok"}


# One check at a time, and its answer is good for a few seconds, so asking
# often can never keep the database busy.
_READY_SECONDS = 5
_ready = {"at": 0.0, "ok": False}
_ready_lock = asyncio.Lock()
_MIN_FREE_BYTES = 200 * 1024 * 1024


def _can_save() -> bool:
    try:
        db.check_writable()
        return shutil.disk_usage(db._db_path().parent).free >= _MIN_FREE_BYTES
    except (sqlite3.Error, OSError) as e:
        logger.warning("not ready: %s", type(e).__name__)
        return False


@app.get("/readyz")
async def ready(response: Response) -> dict:
    """Can people scan right now? For an outside monitor, never for Docker: a
    restart fixes neither a stuck database nor a full disk."""
    async with _ready_lock:
        if not _ready["at"] or time.monotonic() - _ready["at"] > _READY_SECONDS:
            _ready["ok"] = await asyncio.to_thread(_can_save)
            _ready["at"] = time.monotonic()
    response.headers["Cache-Control"] = "no-store"
    if not _ready["ok"]:
        response.status_code = 503
    return {"status": "ok" if _ready["ok"] else "unavailable"}


@app.get("/favicon.ico")
def page_favicon() -> FileResponse:
    return FileResponse(STATIC / "favicon.ico", media_type="image/x-icon")


@app.get("/robots.txt")
def robots() -> FileResponse:
    return FileResponse(STATIC / "robots.txt", media_type="text/plain")


# Public pages only, written by hand: add a line when a new one goes live.
@app.get("/sitemap.xml")
def sitemap() -> FileResponse:
    return FileResponse(STATIC / "sitemap.xml", media_type="application/xml")


# The installable web app for Android (static/sw.js explains the flow). The
# worker has to be served from the root, or it couldn't answer /share.
@app.get("/manifest.webmanifest")
def web_manifest() -> FileResponse:
    return FileResponse(STATIC / "manifest.webmanifest",
                        media_type="application/manifest+json")


@app.get("/sw.js")
def service_worker() -> FileResponse:
    return FileResponse(STATIC / "sw.js", media_type="text/javascript")


@app.post("/share")
def share_fallback() -> RedirectResponse:
    """A share that reached the server because the phone's service worker was
    gone. The body is never read, so the message isn't processed or kept; the
    scan page asks for it to be shared or pasted again."""
    return RedirectResponse("/scan?shared=failed", status_code=303)


@app.get("/")
def page_index(request: Request) -> Response:
    """The front page comes in one piece, with the store links in it. Somebody who
    has signed in here before sees no "Sign in" while the page asks who they are."""
    marks = [f'data-{browser}="{html.escape(link)}"' for browser, link in _extension_links().items()]
    if _COOKIE in request.cookies:
        marks.append("data-known")
    return _page("index.html", " ".join(marks), whole=True)


@app.get("/login")
def page_login() -> pages.Page:
    return _page("auth.html", whole=True)


@app.get("/architecture")
def page_architecture() -> Response:
    return _page("architecture.html")


@app.get("/research")
def page_research() -> Response:
    return _page("research.html")


@app.get("/iphone")
def page_iphone() -> Response:
    return _page("iphone.html", whole=True)


@app.get("/iphone/CatPhish-Quick-Check.shortcut")
def quick_check() -> FileResponse:
    return FileResponse(STATIC / "shortcuts" / "CatPhish-Quick-Check.shortcut",
                        media_type="application/octet-stream",
                        filename="CatPhish-Quick-Check.shortcut")


@app.get("/scan")
def page_scan() -> Response:
    return _page("scan.html", whole=True)


@app.get("/history")
def page_history() -> Response:
    return _page("history.html")


@app.get("/privacy")
def page_privacy() -> Response:
    return _page("privacy.html", whole=True)


@app.get("/terms")
def page_terms() -> Response:
    return _page("terms.html", whole=True)


# The "Check this email" button in Outlook. Off until CATPHISH_OUTLOOK_BUTTON is on.
_OUTLOOK = Path(__file__).parent / "outlook-addin"
_OUTLOOK_CHECK = "/outlook/check"
_OUTLOOK_FILES = frozenset(f.relative_to(_OUTLOOK).as_posix() for f in _OUTLOOK.rglob("*")
                           if f.suffix in (".html", ".js", ".css", ".png", ".xml"))


def _outlook_button_on() -> bool:
    return os.environ.get("CATPHISH_OUTLOOK_BUTTON", "off").strip().lower() in (
        "1", "true", "on", "yes"
    )


@app.post(_OUTLOOK_CHECK, include_in_schema=False)
async def outlook_check(request: Request):
    """Check one whole email for the pane in Outlook, the way a tap in Gmail is
    checked. It always counts as a guest's, whoever is signed in here."""
    if not _outlook_button_on():
        raise HTTPException(404, "Not Found")
    if not _from_our_site(request):
        raise HTTPException(403, "Check the email with the CatPhish button in Outlook.")
    raw = await _button_email(request)
    await asyncio.to_thread(_check_guest_scans, request, False, None)      # before the email is read
    in_pieces = request.headers.get("x-catphish-part") == "words"
    if in_pieces and not await asyncio.to_thread(outlook_addin.has_words, raw):
        raise HTTPException(400, "There is no email to check.")
    access = await asyncio.to_thread(_scan_access, request, None, None, False)
    answer = await _while_connected(request.receive, _button_scan(request, raw, access, in_pieces))
    if answer is _ABORTED:
        return Response(status_code=499)    # nobody is there to read it
    if answer is None:
        raise HTTPException(503, admission.SCAN_TROUBLE)
    return answer


class _OutlookButton:
    """The files of the button, at /outlook/. A class, so that it answers every
    method itself: while the button is off, or for any other address, the answer
    is the one an address that never existed gets."""

    async def __call__(self, scope, receive, send):
        name = scope["path"].removeprefix("/outlook/")
        if not (_outlook_button_on() and scope["method"] in ("GET", "HEAD") and name in _OUTLOOK_FILES):
            raise StarletteHTTPException(404)
        page = {"headers": {"Content-Security-Policy": _OUTLOOK_CSP}} if name == "pane.html" else {}
        # Outlook only takes the manifest as a file from the computer.
        file = {"filename": "CatPhish-Outlook.xml"} if name == "manifest.xml" else {}
        await FileResponse(_OUTLOOK / name, **page, **file)(scope, receive, send)


# Both, or the first is sent on to the second.
app.router.routes += [Route(path, _OutlookButton(), include_in_schema=False)
                      for path in ("/outlook", "/outlook/{rest:path}")]


@app.get("/faq")
def page_faq() -> Response:
    return _page("faq.html", whole=True)


@app.get("/guides")
def page_guides() -> Response:
    return _page("guides/index.html", whole=True)


@app.get("/guides/unpaid-toll-text-scam")
def page_guide_unpaid_toll() -> Response:
    return _page("guides/unpaid-toll-text-scam.html", whole=True)


@app.get("/guides/parcel-delivery-text-scam")
def page_guide_parcel() -> Response:
    return _page("guides/parcel-delivery-text-scam.html", whole=True)


@app.get("/guides/tax-refund-text-scam")
def page_guide_tax_refund() -> Response:
    return _page("guides/tax-refund-text-scam.html", whole=True)


@app.get("/guides/fake-cra-message")
def page_guide_cra() -> Response:
    return _page("guides/fake-cra-message.html", whole=True)


@app.get("/guides/canada-post-text-scam")
def page_guide_canada_post() -> Response:
    return _page("guides/canada-post-text-scam.html", whole=True)


@app.get("/guides/407-etr-text-scam")
def page_guide_407() -> Response:
    return _page("guides/407-etr-text-scam.html", whole=True)


@app.get("/guides/interac-e-transfer-scam")
def page_guide_interac() -> Response:
    return _page("guides/interac-e-transfer-scam.html", whole=True)


@app.get("/guides/job-offer-scam")
def page_guide_job_offer() -> Response:
    return _page("guides/job-offer-scam.html", whole=True)


@app.get("/guides/bank-text-scam")
def page_guide_bank_text() -> Response:
    return _page("guides/bank-text-scam.html", whole=True)


@app.get("/guides/check-a-link")
def page_guide_check_a_link() -> Response:
    return _page("guides/check-a-link.html", whole=True)


@app.get("/guides/hi-mum-text-scam")
def page_guide_hi_mum() -> Response:
    return _page("guides/hi-mum-text-scam.html", whole=True)


@app.get("/dashboard")
def page_dashboard() -> Response:
    return _page("dashboard.html")


@app.get("/stats")
def page_stats() -> Response:
    # The page itself is just a shell; the numbers come from
    # /api/admin/stats, which only answers the owner.
    return _page("stats.html")


def _is_owner(user: dict | None) -> bool:
    """Only an email listed in REPORTIT_ADMIN_EMAILS (comma-separated).
    The users.is_admin column is ignored on purpose: older versions gave
    it to whichever account signed up first, so existing databases can
    hold a stale flag for someone who isn't the owner."""
    if not user:
        return False
    # Only a Google account's email is verified. A Microsoft account's email
    # can be set by its tenant admin, so it never makes anyone the owner.
    if user.get("provider", "google") != "google":
        return False
    allowed = {e.strip().lower() for e in
               os.environ.get("REPORTIT_ADMIN_EMAILS", "").split(",") if e.strip()}
    return (user.get("email") or "").lower() in allowed


@app.get("/api/admin/stats")
def api_admin_stats(user: dict | None = Depends(current_user)) -> dict:
    """Usage, traffic and error numbers for the owner. Anyone else gets a
    plain 404, so the route doesn't advertise that it exists."""
    if not _is_owner(user):
        raise HTTPException(status_code=404, detail="Not Found")
    return {**stats.report(), "support_requests": db.support_queue()}


class ContactRequest(BaseModel):
    topic: Literal["support", "deletion"]
    category: Literal["wrong_result", "not_working", "account", "privacy", "other"] = "other"
    message: str = Field("", max_length=2000)
    confirm: str = Field("", max_length=20)


class ResolvedTicket(BaseModel):
    id: int


class ErasedTicket(ResolvedTicket):
    requested: str    # when it was made, as the page showed it


@app.post("/api/contact")
def api_contact(req: ContactRequest, background: BackgroundTasks,
                user: dict = Depends(require_user)) -> dict:
    # Only the signed-in account can open a ticket, and only for itself. The
    # email goes to the configured support inbox, never to a caller's address.
    if req.topic == "deletion":
        if req.confirm.strip().upper() != "DELETE":
            raise HTTPException(status_code=422, detail="Type DELETE to confirm.")
        ticket = db.open_ticket(user["id"], "deletion")
    else:
        message = req.message.strip()
        if len(message) < 10:
            raise HTTPException(status_code=422, detail="Tell us a little more about what you need.")
        ticket = db.open_ticket(user["id"], "support", req.category, message)
    if ticket is None:
        raise HTTPException(status_code=429, detail="You've sent 3 tickets today. "
                            "Please email catphish.support@gmail.com instead.")
    background.add_task(mailer.deliver_pending)
    return {"received": True, "ticket": ticket}


@app.post("/api/admin/contact/erase")
def api_erase_account(req: ErasedTicket, user: dict | None = Depends(current_user)) -> dict:
    """Erase the account behind a deletion request the person typed DELETE for."""
    if not _is_owner(user):
        raise HTTPException(status_code=404, detail="Not Found")
    try:
        erased = db.erase_requested(req.id, req.requested, user["id"])
    except db.OwnAccount:
        raise HTTPException(status_code=409, detail="That is your own account.") from None
    if not erased:
        raise HTTPException(status_code=409, detail="That isn't an open deletion request.")
    return {"ok": True}


@app.post("/api/admin/contact/resolve")
def api_resolve_contact(req: ResolvedTicket, user: dict | None = Depends(current_user)) -> dict:
    if not _is_owner(user):
        raise HTTPException(status_code=404, detail="Not Found")
    db.resolve_ticket(req.id)
    return {"ok": True}

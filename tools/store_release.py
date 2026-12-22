"""Check the built extension zips and send them to the stores as drafts.

Used by .github/workflows/release-extension.yml. Standard library only, so the
release job installs nothing.

    python tools/store_release.py verify extension/dist
    python tools/store_release.py compare dist --rebuilt extension/dist
    python tools/store_release.py chrome extension/dist   # Chrome Web Store draft
    python tools/store_release.py firefox extension/dist  # AMO version for review
    python tools/store_release.py edge extension/dist     # Edge Add-ons draft

Every upload command reads its keys from environment variables. When any of
them is missing it prints a GitHub notice and exits 0, so a store that isn't
set up yet is skipped, not failed. Nothing here ever calls a store's publish
or submit endpoint: Chrome and Edge get a draft that the owner submits by
hand. AMO has no drafts, so the workflow runs the Firefox upload only when
asked by hand (see docs/releasing.md).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GECKO_ID = "catphish@catphishai.com"
CHROME_ITEM_ID = "odannfdijmddamkgnfgodpklipcpimoo"
CHROME_LEAVES_OUT = ("optional_permissions", "optional_host_permissions")

CHROME_TOKEN_URL = "https://oauth2.googleapis.com/token"
CHROME_API = "https://chromewebstore.googleapis.com"
AMO_API = "https://addons.mozilla.org/api/v5"
EDGE_API = "https://api.addons.microsoftedge.microsoft.com"

REQUIRED_ENV = {
    "chrome": ("CHROME_CLIENT_ID", "CHROME_CLIENT_SECRET", "CHROME_REFRESH_TOKEN", "CHROME_PUBLISHER_ID"),
    "firefox": ("AMO_JWT_ISSUER", "AMO_JWT_SECRET"),
    "edge": ("EDGE_PRODUCT_ID", "EDGE_CLIENT_ID", "EDGE_API_KEY"),
}

POLL_SECONDS = 10
POLL_TRIES = 60  # ten minutes


class ReleaseError(Exception):
    pass


# --------------------------------------------------------------------------
# Small helpers


def notice(title: str, message: str) -> None:
    print(f"::notice title={title}::{message}")


def mask(value: str) -> None:
    """Hide a value made at run time (an access token) from the log."""
    if value and os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::add-mask::{value}")


def summary(text: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text + "\n")


def missing(store: str, env: dict[str, str]) -> list[str]:
    return [name for name in REQUIRED_ENV[store] if not env.get(name, "").strip()]


def request(method: str, url: str, *, headers: dict[str, str] | None = None,
            data: bytes | None = None, opener=urllib.request.urlopen) -> tuple[int, dict[str, str], bytes]:
    """One HTTP call. Returns status, headers and body; raises on 4xx and 5xx."""
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with opener(req, timeout=120) as response:
            return response.status, dict(response.headers.items()), response.read()
    except urllib.error.HTTPError as error:
        body = error.read()[:2000].decode("utf-8", "replace")
        # The URL and the store's own error text only. Never the headers,
        # which hold the keys.
        raise ReleaseError(f"{method} {url.split('?')[0]} answered {error.code}: {body}") from None


def as_json(body: bytes) -> dict:
    try:
        return json.loads(body or b"{}")
    except json.JSONDecodeError:
        raise ReleaseError(f"expected JSON, got: {body[:300]!r}") from None


def zips(dist: Path) -> tuple[Path, Path, str]:
    """The Chrome/Edge zip, the Firefox zip and their version."""
    chrome = sorted(p for p in dist.glob("catphish-*.zip") if not p.name.startswith("catphish-firefox-"))
    firefox = sorted(dist.glob("catphish-firefox-*.zip"))
    if len(chrome) != 1 or len(firefox) != 1:
        raise ReleaseError(f"expected one Chrome and one Firefox zip in {dist}, found "
                           f"{[p.name for p in chrome]} and {[p.name for p in firefox]}")
    version = chrome[0].name[len("catphish-"):-len(".zip")]
    if firefox[0].name != f"catphish-firefox-{version}.zip":
        raise ReleaseError(f"{firefox[0].name} does not match {chrome[0].name}")
    return chrome[0], firefox[0], version


def release_notes(version: str, listing: Path = ROOT / "extension" / "store-listing.md") -> str:
    """The "What's new in <version>" bullets from the store listing, if any."""
    try:
        text = listing.read_text(encoding="utf-8")
    except OSError:
        return ""
    match = re.search(rf"^## What's new in {re.escape(version)}\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    return match.group(1).strip() if match else ""


# --------------------------------------------------------------------------
# verify


def verify(dist: Path, expect_version: str | None = None, source: Path = ROOT / "extension") -> str:
    """Check the two zips package.sh made, and return their version."""
    chrome, firefox, version = zips(dist)
    if expect_version and version != expect_version:
        raise ReleaseError(f"built {version}, expected {expect_version}")
    with zipfile.ZipFile(chrome) as a, zipfile.ZipFile(firefox) as b:
        for archive in (a, b):
            bad = archive.testzip()
            if bad:
                raise ReleaseError(f"{archive.filename}: {bad} is damaged")
        names_a, names_b = sorted(a.namelist()), sorted(b.namelist())
        if names_a != names_b:
            raise ReleaseError(f"the two zips hold different files: {set(names_a) ^ set(names_b)}")
        for name in names_a:
            if name.startswith("/") or ".." in name.split("/") or not (source / name).is_file():
                raise ReleaseError(f"unexpected file in the zip: {name}")
            if name != "manifest.json" and (a.read(name) != (source / name).read_bytes()
                                            or b.read(name) != a.read(name)):
                raise ReleaseError(f"{name} in the zip differs from extension/{name}")
        source_manifest = json.loads((source / "manifest.json").read_text(encoding="utf-8"))
        chrome_manifest = json.loads(a.read("manifest.json"))
        firefox_manifest = json.loads(b.read("manifest.json"))
    # The Chrome manifest is the source manifest without the optional access.
    if chrome_manifest != {k: v for k, v in source_manifest.items() if k not in CHROME_LEAVES_OUT}:
        raise ReleaseError("the Chrome zip's manifest differs from extension/manifest.json "
                           "beyond the optional access it leaves out")
    if chrome_manifest["version"] != version or firefox_manifest["version"] != version:
        raise ReleaseError("a manifest version does not match the zip name")
    gecko = firefox_manifest.get("browser_specific_settings", {}).get("gecko", {})
    if gecko.get("id") != GECKO_ID or "scripts" not in firefox_manifest.get("background", {}):
        raise ReleaseError("the Firefox manifest lacks its add-on ID or background scripts")
    if "browser_specific_settings" in chrome_manifest:
        raise ReleaseError("the Chrome manifest must not carry Firefox settings")
    # The Firefox manifest is the source manifest with only the Firefox
    # background and browser_specific_settings changed, as package.sh does.
    rest = {k: v for k, v in firefox_manifest.items() if k not in ("background", "browser_specific_settings")}
    if rest != {k: v for k, v in source_manifest.items() if k != "background"}:
        raise ReleaseError("the Firefox manifest differs from extension/manifest.json beyond the Firefox settings")
    if firefox_manifest["background"]["scripts"] != [chrome_manifest["background"]["service_worker"]]:
        raise ReleaseError("the Firefox background script differs from the Chrome service worker")

    lines = [f"### CatPhish extension {version}", "", "| File | Files inside | SHA-256 |", "| --- | --- | --- |"]
    for path in (chrome, firefox):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"| `{path.name}` | {len(names_a)} | `{digest}` |")
        print(f"ok {path.name} {len(names_a)} files sha256={digest}")
    summary("\n".join(lines))
    return version


def contents(path: Path) -> dict[str, str]:
    """SHA-256 of every file inside a zip. Zip bytes differ between builds
    (package.sh stores file times), so builds are compared by contents."""
    with zipfile.ZipFile(path) as archive:
        return {name: hashlib.sha256(archive.read(name)).hexdigest() for name in sorted(archive.namelist())}


def compare(dist: Path, rebuilt: Path) -> None:
    """Fail unless both zips in dist hold exactly what a fresh build holds."""
    for got, want in zip(zips(dist)[:2], zips(rebuilt)[:2]):
        if got.name != want.name:
            raise ReleaseError(f"{got.name} does not match the rebuilt {want.name}")
        ours, fresh = contents(got), contents(want)
        if ours != fresh:
            diff = sorted(n for n in set(ours) | set(fresh) if ours.get(n) != fresh.get(n))
            raise ReleaseError(f"{got.name} differs from a fresh build of this commit: {diff}")
        print(f"ok {got.name} matches a fresh build ({len(ours)} files)")
    summary("- Both zips match a fresh build of this commit, file by file (SHA-256).")


# --------------------------------------------------------------------------
# Chrome Web Store (API v2): upload only. The owner submits it in the
# dashboard. This code has no publish call on purpose.


def chrome(dist: Path, env: dict[str, str], opener=urllib.request.urlopen, sleep=time.sleep) -> str:
    package, _, version = zips(dist)
    status, _, body = request("POST", CHROME_TOKEN_URL, opener=opener, data=urllib.parse.urlencode({
        "client_id": env["CHROME_CLIENT_ID"], "client_secret": env["CHROME_CLIENT_SECRET"],
        "refresh_token": env["CHROME_REFRESH_TOKEN"], "grant_type": "refresh_token",
    }).encode(), headers={"Content-Type": "application/x-www-form-urlencoded"})
    token = as_json(body).get("access_token")
    if not token:
        raise ReleaseError("Google returned no access token")
    mask(token)
    auth = {"Authorization": f"Bearer {token}"}
    name = f"publishers/{env['CHROME_PUBLISHER_ID']}/items/{env.get('CHROME_EXTENSION_ID') or CHROME_ITEM_ID}"

    _, _, body = request("POST", f"{CHROME_API}/upload/v2/{name}:upload", opener=opener,
                         data=package.read_bytes(), headers={**auth, "Content-Type": "application/zip"})
    result = as_json(body)
    state = result.get("uploadState", "")
    for _ in range(POLL_TRIES):
        if state not in ("IN_PROGRESS", "UPLOAD_IN_PROGRESS"):
            break
        sleep(POLL_SECONDS)
        _, _, body = request("GET", f"{CHROME_API}/v2/{name}:fetchStatus", opener=opener, headers=auth)
        result = as_json(body)
        state = result.get("lastAsyncUploadState", "")
    if state != "SUCCEEDED":
        raise ReleaseError(f"Chrome upload ended as {state or 'unknown'}: {json.dumps(result)[:1500]}")
    message = f"Chrome Web Store: {version} uploaded as a draft. Submit it for review in the dashboard."
    notice("Chrome draft ready", message)
    summary(f"- {message}")
    return state


# --------------------------------------------------------------------------
# Firefox (AMO API v5): upload, wait for validation, create a listed version.
# AMO has no draft state, so the version waits for Mozilla's review and goes
# live when approved.


def amo_jwt(issuer: str, secret: str, now: int | None = None) -> str:
    def b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    iat = int(time.time() if now is None else now)
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    claims = b64(json.dumps({"iss": issuer, "jti": secrets.token_hex(16), "iat": iat, "exp": iat + 60},
                            separators=(",", ":")).encode())
    signature = hmac.new(secret.encode(), f"{head}.{claims}".encode(), hashlib.sha256).digest()
    return f"{head}.{claims}.{b64(signature)}"


def multipart(fields: dict[str, str], file_field: str, path: Path) -> tuple[bytes, str]:
    boundary = uuid.uuid4().hex
    parts = []
    for key, value in fields.items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode())
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{file_field}"; '
                 f'filename="{path.name}"\r\nContent-Type: application/zip\r\n\r\n'.encode())
    parts.append(path.read_bytes())
    parts.append(f"\r\n--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def firefox(dist: Path, env: dict[str, str], opener=urllib.request.urlopen, sleep=time.sleep) -> str:
    _, package, version = zips(dist)

    def auth() -> dict[str, str]:
        # A fresh token for every call: each one lives 60 seconds.
        return {"Authorization": f"JWT {amo_jwt(env['AMO_JWT_ISSUER'], env['AMO_JWT_SECRET'])}"}

    addon = urllib.parse.quote(env.get("AMO_ADDON_ID") or GECKO_ID, safe="")
    body, content_type = multipart({"channel": "listed"}, "upload", package)
    _, _, raw = request("POST", f"{AMO_API}/addons/upload/", opener=opener, data=body,
                        headers={**auth(), "Content-Type": content_type})
    upload = as_json(raw)
    for _ in range(POLL_TRIES):
        if upload.get("processed"):
            break
        sleep(POLL_SECONDS)
        _, _, raw = request("GET", f"{AMO_API}/addons/upload/{upload['uuid']}/", opener=opener, headers=auth())
        upload = as_json(raw)
    if not upload.get("processed"):
        raise ReleaseError("AMO did not finish validating the upload in time")
    if not upload.get("valid"):
        errors = [m.get("message", "") for m in upload.get("validation", {}).get("messages", [])
                  if m.get("type") == "error"]
        raise ReleaseError(f"AMO validation failed: {errors[:10]}")

    version_body: dict = {"upload": upload["uuid"]}
    notes = release_notes(version)
    if notes:
        version_body["release_notes"] = {"en-US": notes}
    _, _, raw = request("POST", f"{AMO_API}/addons/addon/{addon}/versions/", opener=opener,
                        data=json.dumps(version_body).encode(),
                        headers={**auth(), "Content-Type": "application/json"})
    created = as_json(raw)
    state = (created.get("file") or {}).get("status", "unknown")
    message = f"Firefox AMO: version {created.get('version', version)} created, status {state}. It waits for Mozilla's review."
    notice("Firefox version submitted for review", message)
    summary(f"- {message}")
    return state


# --------------------------------------------------------------------------
# Microsoft Edge Add-ons (Publish API v1.1): upload the package to the draft
# submission only. The owner presses Publish in Partner Center. This code
# never calls POST /submissions, which is the publish call.


def edge(dist: Path, env: dict[str, str], opener=urllib.request.urlopen, sleep=time.sleep) -> str:
    package, _, version = zips(dist)
    product = urllib.parse.quote(env["EDGE_PRODUCT_ID"], safe="")
    auth = {"Authorization": f"ApiKey {env['EDGE_API_KEY']}", "X-ClientID": env["EDGE_CLIENT_ID"]}
    base = f"{EDGE_API}/v1/products/{product}/submissions/draft/package"

    status, headers, _ = request("POST", base, opener=opener, data=package.read_bytes(),
                                 headers={**auth, "Content-Type": "application/zip"})
    location = {k.lower(): v for k, v in headers.items()}.get("location", "")
    operation = location.rstrip("/").rsplit("/", 1)[-1]
    if status != 202 or not operation:
        raise ReleaseError(f"Edge upload answered {status} with no operation ID")
    result: dict = {}
    state = "InProgress"
    for _ in range(POLL_TRIES):
        _, _, raw = request("GET", f"{base}/operations/{urllib.parse.quote(operation, safe='')}",
                            opener=opener, headers=auth)
        result = as_json(raw)
        state = result.get("status", "")
        if state != "InProgress":
            break
        sleep(POLL_SECONDS)
    if state != "Succeeded":
        detail = {k: result.get(k) for k in ("status", "message", "errorCode", "errors")}
        raise ReleaseError(f"Edge upload ended as {state or 'unknown'}: {json.dumps(detail)[:1500]}")
    message = f"Edge Add-ons: {version} uploaded to the draft. Press Publish in Partner Center to send it for review."
    notice("Edge draft ready", message)
    summary(f"- {message}")
    return state


UPLOADERS = {"chrome": chrome, "firefox": firefox, "edge": edge}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["verify", "compare", *UPLOADERS])
    parser.add_argument("dist", type=Path, help="folder holding the two zips")
    parser.add_argument("--version", help="verify: the version the zips must have")
    parser.add_argument("--rebuilt", type=Path, help="compare: folder holding a fresh build")
    args = parser.parse_args(argv)
    try:
        if args.command == "verify":
            verify(args.dist, args.version)
            return 0
        if args.command == "compare":
            if not args.rebuilt:
                parser.error("compare needs --rebuilt")
            compare(args.dist, args.rebuilt)
            return 0
        gaps = missing(args.command, os.environ)
        if gaps:
            notice(f"{args.command} upload skipped", f"Not set: {', '.join(gaps)}. "
                   "See docs/releasing.md to set them up.")
            summary(f"- {args.command}: skipped, missing {', '.join(gaps)}")
            return 0
        UPLOADERS[args.command](args.dist, dict(os.environ))
        return 0
    except ReleaseError as error:
        # Workflow commands are one line: escape as GitHub's toolkit does.
        text = str(error).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::error title={args.command} failed::{text}")
        return 1


if __name__ == "__main__":
    sys.exit(main())

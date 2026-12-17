"""Public scam lists, kept on this server so a known bad link is caught at
once and nobody else is told about it.

A background thread downloads each list every few hours. Lists are untrusted
data: they are only parsed, and no address in them is ever opened. A copy
holds 64-bit fingerprints of the entries instead of the entries themselves,
in one small SQLite file per list next to the main database. Lookups read
from disk, so the lists take almost no memory.

Set REPORTIT_SCAM_LISTS=off to turn off the downloads and the lookups.
Licences and credits are in docs/how-it-works.md.
"""

from __future__ import annotations

import logging
import os
import re
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import blake2b
from pathlib import Path
from urllib.parse import urlsplit

import requests

from . import db
from .urlscan import SHORTENERS, SOCIAL_SITES, _registered_domain, is_legit_brand_domain

logger = logging.getLogger(__name__)

HOUR = 3600
RETRY_AFTER = HOUR          # after a failed download
MAX_AGE = 3 * 24 * HOUR     # an older copy is treated as missing
ENTRY_MAX_AGE = timedelta(days=183)     # CERT Polska's own limit is 6 months
MAX_BYTES = 150_000_000     # after decompression
MAX_LINE = 64_000
MAX_SECONDS = 600
_HEADERS = {"User-Agent": "scam-list-reader/1.0"}
# Raise this when the way entries are read or matched changes. Copies made
# the old way then count as missing.
_FORMAT = 1

# Places anyone can put a page or a short link on. One bad page there says
# nothing about the rest, so the host itself never matches. A customer's own
# address (name.github.io) still can.
SHARED_HOSTS = SHORTENERS | {
    # Documents, forms and files
    "docs.google.com", "drive.google.com", "sites.google.com", "forms.gle",
    "share.google", "forms.office.com", "sharepoint.com", "onedrive.live.com", "1drv.ms",
    "dropbox.com", "box.com", "wetransfer.com", "we.tl", "mega.nz", "mediafire.com",
    "sendspace.com", "limewire.com", "scribd.com", "issuu.com", "pastebin.com",
    "docsend.com", "evernote.com", "notion.so", "notion.site", "canva.com", "canva.site",
    "figma.com", "figma.site", "prezi.com", "genial.ly", "airtable.com", "typeform.com",
    "jotform.com", "123formbuilder.com", "cognitoforms.com", "surveymonkey.com",
    "surveygizmo.com", "questionpro.com", "hsforms.com", "zohopublic.com",
    # Site builders and hosting
    "github.io", "github.com", "githubusercontent.com", "gitlab.io", "gitlab.com",
    "gitbook.io", "web.app", "firebaseapp.com", "appspot.com", "run.app",
    "googleapis.com", "storage.googleapis.com", "googleusercontent.com", "vercel.app",
    "netlify.app", "pages.dev", "workers.dev", "r2.dev", "trycloudflare.com",
    "cloudflare-ipfs.com", "cf-ipfs.com", "ipfs.io", "dweb.link", "arweave.net",
    "amazonaws.com", "s3.amazonaws.com", "cloudfront.net", "amplifyapp.com",
    "awsapprunner.com", "azurewebsites.net", "azureedge.net", "azurefd.net",
    "azurestaticapps.net", "windows.net", "web.core.windows.net", "blob.core.windows.net",
    "herokuapp.com", "onrender.com", "fly.dev", "railway.app", "surge.sh", "glitch.me",
    "repl.co", "replit.app", "replit.dev", "lovable.app", "base44.app", "edgeone.app",
    "edgeone.dev", "digitaloceanspaces.com", "ondigitalocean.app", "b-cdn.net",
    "webflow.io", "framer.app", "framer.website", "weebly.com", "weeblysite.com",
    "wixsite.com", "wix.com", "wixstudio.com", "filesusr.com", "squarespace.com",
    "square.site", "wordpress.com", "wpengine.com", "blogspot.com", "blogger.com",
    "tumblr.com", "medium.com", "substack.com", "telegra.ph", "teletype.in",
    "myshopify.com", "shopify.com", "godaddysites.com", "unbouncepages.com",
    "carrd.co", "strikingly.com", "webnode.page", "jimdosite.com", "webwave.dev",
    "000webhostapp.com", "pantheonsite.io", "ewp.live", "cprapid.com", "plesk.page",
    "nxcli.io", "cpanel.site", "kasserver.com", "dattaweb.com", "webcindario.com",
    "angelfire.com", "geocities.ws", "xsph.ru", "swtest.ru", "tmweb.ru", "myftp.biz",
    "duckdns.org", "ddns.net", "no-ip.org", "dynv6.net", "ngrok.io", "ngrok.app",
    "ngrok-free.app", "ngrok-free.dev", "eu.cc", "us.cc", "co.vu", "biz.id", "my.id",
    "web.id", "it.com",
    # Short links, QR codes and link pages
    "t.ly", "bl.ink", "short.io", "shorturl.com", "tiny.one", "s.id", "v.gd", "bit.do",
    "bitly.com", "bitly.ws", "cutt.us", "gg.gg", "lnkd.in", "fb.me", "wa.me", "t.me",
    "telegram.me", "telegram.org", "discord.gg", "discord.com", "qrco.de", "me-qr.com",
    "qrfy.io", "linkvertise.com", "linktr.ee", "bio.link", "lynk.id", "taplink.cc",
    "mez.ink", "msha.ke", "linklist.bio", "linkr.bio", "beacons.ai", "fanlink.to",
    "ffm.to", "onelink.me", "app.link", "page.link", "aka.ms", "youtu.be",
    # Mail services whose addresses end up inside real email
    "list-manage.com", "mailchimp.com", "sendgrid.net", "mandrillapp.com", "hubspot.com",
    "hubspotlinks.com", "klaviyo.com", "mailgun.org", "rs6.net", "constantcontact.com",
    "antispamcloud.com",
    # Big sites full of other people's pages
    "youtube.com", "twitter.com", "x.com", "reddit.com", "tiktok.com", "pinterest.com",
    "whatsapp.com", "steamcommunity.com", "twitch.tv", "ebay.com", "etsy.com",
    "yahoo.com", "bing.com", "wikipedia.org", "archive.org",
    # A real bank that PhishDestroy had on its list in December 2026
    "maya.ph",
}

_HOST = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}")
# Paths that are just a site's front page. Listing one says the whole site is
# bad, and Phishing.Database has real companies among those.
_FRONT_PAGE = re.compile(r"(?i)/*(?:[a-z]{2}(?:[-_][a-z]{2})?|home|(?:index|default)\.\w{3,5})?/*")


def _host(value: str) -> str:
    """A host name in the form we compare, or "" if it isn't one."""
    host = value.strip().lower().rstrip(".")
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return ""
    return host if _HOST.fullmatch(host) else ""


def _link(url: str) -> str:
    """A link in the form we compare, or "" for a front page or a bad link.
    http and https count as the same, and so do /a and /a/."""
    try:
        parts = urlsplit(url.strip())
        host, port = _host(parts.hostname or ""), parts.port
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not host:
        return ""
    if not parts.query and _FRONT_PAGE.fullmatch(parts.path):
        return ""
    where = host if port in (None, 80, 443) else f"{host}:{port}"
    return where + (parts.path.rstrip("/") or "/") + ("?" + parts.query if parts.query else "")


def never_a_whole_site(host: str) -> bool:
    """True for shared hosts and well-known sites, where a list entry for the
    host alone must not count."""
    return host.removeprefix("www.") in SHARED_HOSTS or is_legit_brand_domain(host)


_SHARED_SITES = frozenset(_registered_domain(host) for host in SHARED_HOSTS)


def is_known_site(host: str) -> bool:
    """True for a social network, or a well-known company's own site when it
    isn't one where anyone can put a page. These can wait when links are
    opened (open_link.prioritize). It never makes a link count as safe."""
    site = _registered_domain(host)
    return site in SOCIAL_SITES or (is_legit_brand_domain(host) and site not in _SHARED_SITES)


def _cert_rows(lines: Iterable[str]) -> Iterator[str]:
    """Number, domain, date added, date removed, with tabs between them."""
    oldest = datetime.now(timezone.utc) - ENTRY_MAX_AGE
    for line in lines:
        cells = line.split("\t")
        if len(cells) < 3 or any(cell.strip() for cell in cells[3:]):
            continue
        try:
            if datetime.fromisoformat(cells[2].strip()) < oldest:
                continue
        except (ValueError, TypeError):
            continue
        yield _host(cells[1])


def _host_rows(lines: Iterable[str]) -> Iterator[str]:
    return (_host(line) for line in lines)


def _link_rows(lines: Iterable[str]) -> Iterator[str]:
    return (_link(line) for line in lines)


def _site_and_parents(url: str) -> list[str]:
    """CERT Polska asks for subdomains of a listed site to count too."""
    host = _url_host(url)
    labels = host.split(".")
    if labels[-1].isdigit():
        return [host]
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def _site_only(url: str) -> list[str]:
    host = _url_host(url)
    return list(dict.fromkeys((host, host.removeprefix("www."))))


def _url_host(url: str) -> str:
    try:
        return _host(urlsplit(url).hostname or "")
    except ValueError:
        return ""


@dataclass(frozen=True)
class Source:
    key: str            # also its name in Case.activity (outcome.py)
    url: str
    read: Callable[[Iterable[str]], Iterator[str]]      # lines to entries
    every: int          # seconds between downloads
    least: int          # fewer entries than this means a broken download
    sites: Callable[[str], list[str]] | None = None     # None: exact links only


CERT = Source("cert_polska", "https://hole.cert.pl/domains/v2/domains.csv",
              _cert_rows, 3 * HOUR, 20_000, _site_and_parents)
PHISHDESTROY = Source(
    "phishdestroy",
    "https://raw.githubusercontent.com/phishdestroy/destroylist/main/dns/active_domains.txt",
    _host_rows, 3 * HOUR, 20_000, _site_only)
# 20 MB a time and it rarely changes, so once a day is plenty.
PHISHING_DATABASE = Source(
    "phishing_database",
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/"
    "phishing-links-ACTIVE.txt",
    _link_rows, 24 * HOUR, 100_000)
SOURCES = (CERT, PHISHDESTROY, PHISHING_DATABASE)


def is_enabled() -> bool:
    return os.environ.get("REPORTIT_SCAM_LISTS", "on").strip().lower() not in (
        "off", "0", "false", "no")


# ------------------------------------------------------------------ copies

def _path(source: Source) -> Path:
    return db._db_path().resolve().parent / f"scam-list-{source.key}.db"


def _open(path: Path) -> sqlite3.Connection:
    # A copy is never changed once it is in place, only replaced.
    return sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)


def _age(source: Source) -> float:
    """Seconds since the list was last downloaded or confirmed unchanged."""
    try:
        return max(0.0, time.time() - _path(source).stat().st_mtime)
    except OSError:
        return float("inf")


def _about(source: Source) -> tuple[str, int] | None:
    """(etag, number of entries) of the copy we have, or None."""
    try:
        with closing(_open(_path(source))) as conn:
            return conn.execute("SELECT etag, entries FROM about WHERE format = ?",
                                (_FORMAT,)).fetchone()
    except sqlite3.Error:
        return None


def _fingerprint(entry: str) -> int:
    return int.from_bytes(blake2b(entry.encode("utf-8", "replace"), digest_size=8).digest(),
                          "big", signed=True)


def _lines(response) -> Iterator[str]:
    deadline = time.monotonic() + MAX_SECONDS
    size, rest = 0, b""
    for chunk in response.iter_content(65536):
        size += len(chunk)
        *lines, rest = (rest + chunk).split(b"\n")
        if size > MAX_BYTES or len(rest) > MAX_LINE or time.monotonic() > deadline:
            raise ValueError("download too large or too slow")
        for line in lines:
            yield line.decode("utf-8", "replace").strip("\r")
    yield rest.decode("utf-8", "replace")


def _build(path: Path, entries: Iterable[str], etag: str) -> int:
    path.unlink(missing_ok=True)
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("PRAGMA journal_mode = OFF")
        conn.execute("CREATE TABLE entries (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE about (format INTEGER, etag TEXT, entries INTEGER)")
        conn.executemany("INSERT OR IGNORE INTO entries VALUES (?)",
                         ((_fingerprint(e),) for e in entries if e))
        count = conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
        conn.execute("INSERT INTO about VALUES (?, ?, ?)", (_FORMAT, etag, count))
        conn.commit()
    return count


def refresh(source: Source) -> bool:
    """Download one list. True if our copy is now up to date. Whatever goes
    wrong, the copy we had stays in place."""
    path, about = _path(source), _about(source)
    headers = {**_HEADERS, **({"If-None-Match": about[0]} if about and about[0] else {})}
    new = path.with_suffix(".new")
    try:
        # Every address above is https, and a redirect is refused.
        with requests.get(source.url, headers=headers, stream=True, timeout=(10, 30),
                          allow_redirects=False) as response:
            if response.status_code == 304 and about:
                os.utime(path)
                return True
            if response.status_code != 200:
                raise ValueError(f"HTTP {response.status_code}")
            path.parent.mkdir(parents=True, exist_ok=True)
            count = _build(new, source.read(_lines(response)),
                           response.headers.get("ETag", ""))
        # Half the old size is suspicious, unless the old copy has expired.
        least = max(source.least, about[1] // 2 if about and _age(source) < MAX_AGE else 0)
        if count < least:
            raise ValueError(f"only {count} entries")
        os.replace(new, path)
        logger.info("scam list %s: %d entries", source.key, count)
        return True
    except (requests.RequestException, sqlite3.Error, OSError, ValueError) as exc:
        # Only our own messages and the error's type: never text from a list.
        reason = str(exc) if type(exc) is ValueError else type(exc).__name__
        logger.warning("scam list %s not updated: %s", source.key, reason)
        return False
    finally:
        new.unlink(missing_ok=True)


def _run(stop: threading.Event) -> None:
    retry: dict[str, float] = {}
    wait = 15.0     # let the server start first
    while not stop.wait(wait):
        wait = 600.0
        for source in SOURCES:
            due = _age(source) >= source.every or _about(source) is None
            if not due or time.monotonic() < retry.get(source.key, 0) or stop.is_set():
                continue
            try:
                updated = refresh(source)
            except Exception as exc:    # the thread has to outlive any bad list
                logger.warning("scam list %s failed: %s", source.key, type(exc).__name__)
                updated = False
            if not updated:
                retry[source.key] = time.monotonic() + RETRY_AFTER


def start() -> threading.Event:
    """Keep the lists fresh in the background until the event is set."""
    stop = threading.Event()
    if is_enabled():
        threading.Thread(target=_run, args=(stop,), name="scam-lists", daemon=True).start()
    return stop


# ----------------------------------------------------------------- lookups

def check(urls: Iterable[str]) -> dict[str, list[str]]:
    """{source key: listed hosts} for every list with a usable copy. A list
    whose copy is missing, broken or too old is left out, so nobody can claim
    it was checked."""
    urls = list(urls)
    result: dict[str, list[str]] = {}
    for source in SOURCES if is_enabled() and urls else ():
        if _age(source) >= MAX_AGE or _about(source) is None:
            continue
        hits: list[str] = []
        try:
            with closing(_open(_path(source))) as conn:
                for url in urls:
                    if source.sites:
                        wanted = [(h, h) for h in source.sites(url)
                                  if h and not never_a_whole_site(h)]
                    else:
                        link = _link(url)
                        wanted = [(link, _url_host(url))] if link else []
                    hits += [host for entry, host in wanted if conn.execute(
                        "SELECT 1 FROM entries WHERE id = ?", (_fingerprint(entry),)).fetchone()]
        except sqlite3.Error:
            continue
        result[source.key] = list(dict.fromkeys(hits))
    return result

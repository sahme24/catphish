"""Optional residential proxy for the link sandbox and the redirect tracer.

Phishing kits keep blocklists of data-centre address ranges (Azure, AWS,
Google Cloud and the rest) and show those visitors a harmless page. A
server-side scanner on a cloud VM is exactly such a visitor. Sending the
visit through a residential proxy makes it come from an ordinary home
connection instead, which is where victims are.

Configured only by environment variables, and off when they are unset:
  REPORTIT_SANDBOX_PROXY_URL   http://host:port or https://host:port
  REPORTIT_SANDBOX_PROXY_USER  optional username
  REPORTIT_SANDBOX_PROXY_PASS  optional password
Credentials may also be written into the URL (http://user:pass@host:port);
the separate variables win when both are set.

Only http and https proxies are accepted: Chromium can't authenticate to a
SOCKS proxy, and requests would need an extra dependency for one.

The credentials are a paid secret. They must never reach logs, error
messages, findings, reports or the AI prompt, so anything that could carry
text from the proxy or the network stack goes through redact() first, and
ProxyConfig's repr leaves them out.

SAFETY: the proxy resolves hostnames itself, so the private-address guard
in sandbox.py and redirects.py still resolves and checks every host locally
BEFORE a request is handed to the proxy. With a proxy, a host that can't be
resolved locally is refused too, because it can't be shown to be public.
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from urllib.parse import quote, unquote, urlsplit

logger = logging.getLogger(__name__)

ENV_URL = "REPORTIT_SANDBOX_PROXY_URL"
ENV_USER = "REPORTIT_SANDBOX_PROXY_USER"
ENV_PASS = "REPORTIT_SANDBOX_PROXY_PASS"

_SCHEMES = ("http", "https")
_DEFAULT_PORTS = {"http": 80, "https": 443}

_MASK = "[redacted]"

# user:password@ inside any URL. A backstop for text that carries a proxy URL
# the config no longer knows about (say, an env var changed mid-run).
_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,30}://)[^/@\s:]+:[^/@\s]*@")


@dataclass(frozen=True)
class ProxyConfig:
    """A parsed proxy setting. `server` never contains credentials."""
    server: str
    username: str = field(default="", repr=False)
    password: str = field(default="", repr=False)

    def for_playwright(self) -> dict:
        """The `proxy=` argument for browser.new_context()."""
        settings = {"server": self.server}
        if self.username != "":
            settings["username"] = self.username
        if self.password != "":
            settings["password"] = self.password
        return settings

    def for_requests(self) -> dict:
        """The `proxies=` argument for requests."""
        url = self.server
        if self.username != "" or self.password != "":
            scheme, rest = self.server.split("://", 1)
            userinfo = quote(self.username, safe="") + ":" + quote(self.password, safe="")
            url = scheme + "://" + userinfo + "@" + rest
        return {"http": url, "https": url}

    def secrets(self) -> list:
        """Every form the credentials could appear in, longest first."""
        values = []
        if self.password != "":
            values.append(self.password)
        # A two- or three-letter username would mangle ordinary words if
        # masked; real provider usernames are long account identifiers. The
        # password is always masked, whatever its length.
        if len(self.username) >= 4:
            values.append(self.username)
        found = []
        for value in values:
            for form in (value, quote(value, safe=""), quote(value)):
                if form not in found:
                    found.append(form)
        found.sort(key=len, reverse=True)
        return found


def _parse(raw_url: str, user: str, password: str) -> ProxyConfig | None:
    try:
        parts = urlsplit(raw_url)
        port = parts.port
    except ValueError:
        logger.warning("%s is not a valid URL; the proxy is off", ENV_URL)
        return None
    scheme = parts.scheme.lower()
    if scheme not in _SCHEMES:
        logger.warning("%s must start with http:// or https://; the proxy is off",
                       ENV_URL)
        return None
    host = parts.hostname or ""
    if host == "":
        logger.warning("%s has no host; the proxy is off", ENV_URL)
        return None
    if port is None:
        port = _DEFAULT_PORTS[scheme]
    if ":" in host:
        host = "[" + host + "]"
    if user == "" and parts.username:
        user = unquote(parts.username)
    if password == "" and parts.password:
        password = unquote(parts.password)
    return ProxyConfig(server="%s://%s:%d" % (scheme, host, port),
                       username=user, password=password)


def load(environ=None) -> ProxyConfig | None:
    """The configured proxy, or None when there isn't one (or it's invalid).

    Read on every call so a test or an operator can change it without a
    restart. An invalid setting turns the proxy off with a warning that
    names the variable but never echoes its value.
    """
    if environ is None:
        environ = os.environ
    raw_url = environ.get(ENV_URL, "").strip()
    if raw_url == "":
        return None
    user = environ.get(ENV_USER, "").strip()
    password = environ.get(ENV_PASS, "").strip()
    return _parse(raw_url, user, password)


def redact(text, config: ProxyConfig | None = None) -> str:
    """`text` with any proxy credentials replaced by "[redacted]".

    Uses the configured proxy when `config` isn't given. Always strips
    user:password@ out of URLs as well, whatever the config says.
    """
    if type(text) is not str:
        text = str(text)
    if config is None:
        config = load()
    if config is not None:
        for secret in config.secrets():
            text = text.replace(secret, _MASK)
    return _URL_USERINFO.sub(r"\1" + _MASK + "@", text)

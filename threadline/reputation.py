"""Reputation lookups against public threat-intel sources.

Keyless sources (RDAP domain age) always run unless --offline.
Keyed sources (VirusTotal, AbuseIPDB, URLhaus, Hybrid Analysis) run only
when the matching environment variable is set:

    VT_API_KEY, ABUSEIPDB_API_KEY, URLHAUS_API_KEY, HYBRID_ANALYSIS_API_KEY

Keys can also live in a .env file in the working directory.
Copies of public scam lists kept on this server (feeds.py) are checked first,
offline scans included, because nothing leaves the server.
Every lookup fails soft, so a dead API never breaks a scan; a lookup
that was tried and got no answer is reported as an INFO finding.
"""

from __future__ import annotations

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

import requests

from . import feeds, outcome, redirects
from .models import BAD, INFO, OK, WARN, Finding
from .privacy import is_guest_scan, is_sensitive_link
from .urlscan import UrlInfo, is_ip

TIMEOUT = 8
_UA = {
    "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
}
# rdap.org refuses requests that claim to be a browser, so the domain age
# check names itself instead.
_RDAP_HEADERS = {"User-Agent": "CatPhish/1.0 (+https://catphishai.com)",
                 "Accept": "application/rdap+json, application/json"}


def load_dotenv(path: str | Path = ".env") -> None:
    """Minimal .env loader for KEY=VALUE lines, no dependency needed."""
    p = Path(path)
    if not p.is_file():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.partition("=")
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


# --------------------------------------------------------------------------
# RDAP: domain registration age (no key required)
# --------------------------------------------------------------------------

_RDAP = "https://rdap.org/"
_rdap_rests_until = 0.0     # rdap.org asked us to wait that long


@lru_cache(maxsize=1)
def _registers() -> dict:
    """{ending: the address of the register that looks after it}, see tools/update_registers.py."""
    listed = json.loads(Path(__file__).with_name("registers.json").read_text(encoding="utf-8"))
    return {ending: address for address, endings in listed.items() for ending in endings.split()}


def _ask_register(address: str, domain: str) -> requests.Response | None:
    try:
        return requests.get(f"{address}domain/{quote(domain)}", headers=_RDAP_HEADERS, timeout=TIMEOUT / 2)
    except requests.RequestException:
        return None


def _register_answer(domain: str) -> requests.Response | None:
    """rdap.org passes each question on to the register that looks after the
    ending, but only a few at a time. When it turns us away, so that several
    people checking at once would all get no answer, that register is asked
    directly."""
    global _rdap_rests_until
    if time.monotonic() >= _rdap_rests_until:
        answer = _ask_register(_RDAP, domain)
        if answer is not None and answer.status_code in (200, 404):
            return answer
        if answer is not None and answer.status_code == 429:
            _rdap_rests_until = time.monotonic() + 10
    address = _registers().get(domain.rsplit(".", 1)[-1])
    return _ask_register(address, domain) if address else None


def domain_age_days(domain: str) -> int | None:
    try:
        r = _register_answer(domain)
        if r is None or r.status_code != 200:
            return None
        for event in r.json().get("events", []):
            if event.get("eventAction") == "registration":
                registered = datetime.fromisoformat(
                    event["eventDate"].replace("Z", "+00:00"))
                return (datetime.now(timezone.utc) - registered).days
    except Exception:
        pass
    return None


# --------------------------------------------------------------------------
# Keyed providers
# --------------------------------------------------------------------------

def lookup_failed(service: str, problem) -> Finding:
    """The finding shown when a keyed lookup was attempted but got no answer.

    `problem` is the HTTP status code the service sent back (an int) or the
    name of the exception raised while calling it (a str).

    This used to be silent: a refused or timed-out lookup simply vanished
    from the report. That hid real faults (a key that was never copied to
    the server went unnoticed for weeks) and made a scan look more checked
    than it was. It is INFO with no weight, so it never moves the score:
    a missing answer is not evidence either way.
    """
    if type(service) is not str or service == "":
        raise ValueError("service must be a non-empty string, like 'VirusTotal'")
    if type(problem) is int:
        if problem == 401 or problem == 403:
            reason = "the API key was rejected (HTTP " + str(problem) + ")"
        elif problem == 429:
            reason = "the plan's request limit was reached (HTTP 429)"
        else:
            reason = "the service answered with HTTP " + str(problem)
    elif type(problem) is str and problem != "":
        if problem == "Timeout" or problem == "ReadTimeout" or problem == "ConnectTimeout":
            reason = "the service didn't answer in time"
        else:
            reason = "the request failed (" + problem + ")"
    else:
        raise ValueError("problem must be an HTTP status code (int) "
                         "or an exception name (non-empty str)")
    # The detail deliberately names no domain or link, so the same failure
    # across several lookups collapses into one line in the report.
    return Finding(INFO, service + " lookup unavailable",
                   service + " couldn't be checked: " + reason + ".",
                   category="reputation")


def _is_lookup_failure(finding) -> bool:
    return finding is not None and finding.title.endswith(" lookup unavailable")


def _virustotal_domain(domain: str, key: str) -> Finding | None:
    try:
        r = requests.get(f"https://www.virustotal.com/api/v3/domains/{domain}",
                         headers={"x-apikey": key, **_UA}, allow_redirects=False, timeout=TIMEOUT)
        if r.status_code == 404:
            # VirusTotal has never seen the domain: an honest "no data",
            # not a fault, so it stays out of the report as before.
            return None
        if r.status_code != 200:
            return lookup_failed("VirusTotal", r.status_code)
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        bad = stats.get("malicious", 0) + stats.get("suspicious", 0)
        total = sum(stats.values()) or 1
        if bad:
            return Finding(BAD if stats.get("malicious", 0) >= 3 else WARN,
                           "VirusTotal detections",
                           f"{domain}: {bad}/{total} engines flag this domain.",
                           weight=25 if stats.get("malicious", 0) >= 3 else 12,
                           category="reputation")
        return Finding(OK, "VirusTotal clean",
                       f"{domain}: 0/{total} engines flag this domain.",
                       category="reputation")
    except Exception as exc:
        return lookup_failed("VirusTotal", type(exc).__name__)


def _abuseipdb(ip: str, key: str) -> Finding | None:
    try:
        r = requests.get("https://api.abuseipdb.com/api/v2/check",
                         params={"ipAddress": ip, "maxAgeInDays": 90},
                         headers={"Key": key, "Accept": "application/json", **_UA},
                         allow_redirects=False, timeout=TIMEOUT)
        if r.status_code != 200:
            return lookup_failed("AbuseIPDB", r.status_code)
        data = r.json()["data"]
        score = data.get("abuseConfidenceScore", 0)
        reports = data.get("totalReports", 0)
        # Thresholds per AbuseIPDB's own guidance: they explicitly warn
        # that a minimum as low as 25% is too permissive for most uses
        # and recommend 75%+ before treating a score as high-confidence.
        # Scoring on "any report at all" (or even 25%+) flags shared mail
        # infrastructure (Microsoft 365, Google Workspace, etc.)
        # constantly, since some other tenant on that IP range has
        # nearly always triggered a report -- that says nothing about
        # this specific message.
        if score >= 75:
            return Finding(BAD, "Sender IP known-abusive",
                           f"{ip}: AbuseIPDB confidence {score}% "
                           f"({reports} reports in 90 days).",
                           weight=20, category="reputation")
        if score >= 50:
            return Finding(WARN, "Sender IP has abuse reports",
                           f"{ip}: AbuseIPDB confidence {score}% "
                           f"({reports} reports in 90 days).",
                           weight=8, category="reputation")
        return Finding(OK, "Sender IP reputation clean",
                       f"{ip}: AbuseIPDB confidence {score}%, below the "
                       "threshold AbuseIPDB itself treats as meaningful.",
                       category="reputation")
    except Exception as exc:
        return lookup_failed("AbuseIPDB", type(exc).__name__)


def _urlhaus(url: str, key: str) -> Finding | None:
    """None means URLhaus answered and the link is not listed."""
    try:
        r = requests.post("https://urlhaus-api.abuse.ch/v1/url/",
                          data={"url": url},
                          headers={"Auth-Key": key, **_UA}, allow_redirects=False, timeout=TIMEOUT)
        if r.status_code != 200:
            return lookup_failed("URLhaus", r.status_code)
        data = r.json()
        status = data.get("query_status")
        if status == "ok":
            threat = data.get("threat", "listed")
            return Finding(BAD, "Link flagged on URLhaus",
                           f"Known-malicious URL (threat: {threat}), "
                           f"first seen {data.get('date_added', 'unknown')}.",
                           weight=30, category="reputation")
        if status == "no_results":
            return None
        # Anything else (an unknown key, a malformed request) is URLhaus
        # saying it couldn't answer, which is not the same as "clean".
        return lookup_failed("URLhaus", "query_status " + str(status))
    except Exception as exc:
        return lookup_failed("URLhaus", type(exc).__name__)


def _hybrid_analysis_hash(sha256: str, key: str) -> Finding | None:
    """Query Hybrid Analysis by attachment SHA-256 hash."""
    try:
        r = requests.get(
            "https://www.hybrid-analysis.com/api/v2/search/hash",
            params={"hash": sha256},
            headers={
                "api-key": key,
                "User-Agent": "Falcon Sandbox",
                "Accept": "application/json",
            },
            allow_redirects=False, timeout=TIMEOUT,
        )
        if r.status_code == 404:
            return None
        if r.status_code != 200:
            return lookup_failed("Hybrid Analysis", r.status_code)
        data = r.json()
        reports = data if isinstance(data, list) else (
            data.get("reports") or [] if isinstance(data, dict) else []
        )
        dict_reports = [rep for rep in reports if isinstance(rep, dict)]
        if not dict_reports:
            return None

        verdicts = {str(rep.get("verdict", "")).lower() for rep in dict_reports}
        scores = [
            int(rep.get("threat_score"))
            for rep in dict_reports
            if isinstance(rep.get("threat_score"), (int, float))
        ]
        max_score = max(scores) if scores else 0
        short = sha256[:16]

        if "malicious" in verdicts or max_score >= 70:
            return Finding(
                BAD, "Hybrid Analysis malware detection",
                f"Attachment hash {short}… flagged malicious on Hybrid Analysis (threat score {max_score}/100).",
                weight=35, category="attachment",
            )
        if "suspicious" in verdicts or max_score >= 30:
            return Finding(
                WARN, "Hybrid Analysis suspicious file",
                f"Attachment hash {short}… flagged suspicious on Hybrid Analysis (threat score {max_score}/100).",
                weight=15, category="attachment",
            )
        return Finding(
            OK, "Hybrid Analysis clean",
            f"Attachment hash {short}… reviewed on Hybrid Analysis with no malicious detections.",
            category="attachment",
        )
    except Exception as exc:
        return lookup_failed("Hybrid Analysis", type(exc).__name__)


# --------------------------------------------------------------------------
# Orchestrator
# --------------------------------------------------------------------------

def _already_reported(findings: list, finding: Finding) -> bool:
    """True if a finding with the same title and detail is already listed."""
    for existing in findings:
        if existing.title == finding.title and existing.detail == finding.detail:
            return True
    return False


def _age_finding(domain: str) -> Finding | None:
    return age_finding(domain, domain_age_days(domain))


def age_finding(domain: str, age: int | None) -> Finding | None:
    """What it says about a website that it was registered `age` days ago."""
    if age is None:
        return None
    if age <= 30:
        return Finding(BAD, "Newly registered domain",
                       f"{domain} was registered {age} day(s) ago.",
                       weight=25, category="reputation")
    if age <= 180:
        return Finding(WARN, "Recently registered domain",
                       f"{domain} was registered {age} days ago.",
                       weight=10, category="reputation")
    return Finding(INFO, "Domain age",
                   f"{domain} registered {age // 365} year(s) ago.",
                   category="reputation")


AGES_LOOKED_UP = 5      # websites per message


def ages_of(sites: list, seconds: float) -> list[Finding]:
    """How new these websites are, for each one we hear about in time."""
    pool = ThreadPoolExecutor(max_workers=AGES_LOOKED_UP)
    jobs = [pool.submit(_age_finding, site) for site in sites]
    done = wait(jobs, seconds).done
    pool.shutdown(wait=False, cancel_futures=True)
    return [job.result() for job in jobs if job in done and not job.exception() and job.result()]


def new_site_name(category, detail) -> str:
    """maplecafe for a finding that says maplecafe.ca is new, "" for any other."""
    if category != "reputation" or type(detail) is not str or " was registered " not in detail:
        return ""
    return detail.split(".")[0]


def count_twins_once(findings: list) -> None:
    """A new shop often buys two addresses, maplecafe.ca and maplecafe.com, and
    one leads to the other. That they are new is one sign then, not two."""
    counted = set()
    for finding in sorted(findings, key=lambda finding: -finding.weight):
        name = new_site_name(finding.category, finding.detail)
        if finding.weight and name:
            if name in counted:
                finding.weight = 0
            counted.add(name)


def _redirect_job(link: str, already_aged: list, kind: str = "email",
                  landed_links: list | None = None) -> list[Finding]:
    """Trace one link, then check how old the site it lands on is.

    A redirect to another site is normal (click trackers) and no longer
    scores on its own, so the landing domain's age is the evidence that
    separates a newsletter from a scam. Domains the message links to
    directly are already aged by the main task list, so they're skipped
    here instead of being looked up twice. A link followed to its
    end is added to `landed_links`.
    """
    trace = redirects.trace_url(link, kind)
    if trace is None:
        return []
    if landed_links is not None and trace["stopped"] == "landed":
        landed_links.append(link)
    found = redirects.redirect_findings(trace)
    landed = redirects.landing_domain(trace)
    if landed != "" and landed not in already_aged and not is_ip(landed):
        age = _age_finding(landed)
        if age is not None:
            found.append(age)
    return found


OFFICIAL_LIST = "Website on an official scam warning list"


def _saved_list_findings(urls: list[UrlInfo], activity: list | None) -> list[Finding]:
    """Check the links against our own copies of public scam lists. One
    finding per list, however many links it has."""
    links = list(dict.fromkeys(link for u in urls for link in (u.url, u.goes_to) if link))[:1000]
    listed = feeds.check(links)
    if activity is not None:
        count = len({u.url for u in urls} & set(links))
        activity += [outcome.activity(key, count, count) for key in listed]

    def names(key: str) -> str:
        return ", ".join(listed.get(key, [])[:3])

    findings = []
    if names(outcome.CERT_POLSKA):
        findings.append(Finding(
            BAD, OFFICIAL_LIST,
            f"{names(outcome.CERT_POLSKA)}: on the warning list run by CERT Polska, Poland's "
            "national computer security team, for websites that trick people out of money "
            "or personal details.", weight=45, category="reputation"))
    if names(outcome.PHISHING_DATABASE):
        findings.append(Finding(
            BAD, "Link on a phishing list",
            f"{names(outcome.PHISHING_DATABASE)}: this exact link is in Phishing.Database, "
            "a public list of phishing links.", weight=30, category="reputation"))
    # Volunteers name whole sites here and a few are real companies, so this
    # alone only gets a message to "Be careful".
    if names(outcome.PHISHDESTROY):
        findings.append(Finding(
            WARN, "Website on a volunteer scam list",
            f"{names(outcome.PHISHDESTROY)}: on PhishDestroy's list of scam websites. "
            "Volunteers run it, and it can be wrong about a site.",
            weight=20, category="reputation"))
    return findings


def reputation_findings(sender_ip: str, urls: list[UrlInfo],
                        offline: bool = False,
                        attachment_hashes: list[str] | None = None,
                        kind: str = "email",
                        activity: list | None = None) -> list[Finding]:
    """Look the sender, links and files up outside. `activity` gets a note of
    each service that was asked, how many times and how often it answered, so
    the result can say what really left this server (see outcome.py)."""
    saved = _saved_list_findings(urls, activity)
    if offline:
        return saved + [Finding(INFO, "Reputation checks skipped",
                                "Running in offline mode. No external lookups performed.",
                                category="reputation")]

    load_dotenv()
    # A domain's age and record say nothing about an IP address.
    domains = list(dict.fromkeys(u.domain for u in urls if u.domain and not is_ip(u.domain)))
    hashes = list(dict.fromkeys(h for h in (attachment_hashes or []) if h))[:5]

    vt_key = os.environ.get("VT_API_KEY", "")
    abuse_key = os.environ.get("ABUSEIPDB_API_KEY", "")
    urlhaus_key = os.environ.get("URLHAUS_API_KEY", "")
    ha_key = os.environ.get("HYBRID_ANALYSIS_API_KEY", "")

    # Every provider call is independent network I/O with an 8s timeout, so
    # run them all concurrently: worst case drops from the SUM of the slow
    # calls to the single slowest one. Results keep deterministic order.
    # Each task carries the name of the service it asks.
    tasks: list = [(outcome.RDAP, lambda d=d: _age_finding(d)) for d in domains[:AGES_LOOKED_UP]]
    if vt_key:
        tasks += [(outcome.VIRUSTOTAL, lambda d=d: _virustotal_domain(d, vt_key))
                  for d in domains[:4]]
    if abuse_key and sender_ip:
        tasks.append((outcome.ABUSEIPDB, lambda: _abuseipdb(sender_ip, abuse_key)))
    if ha_key and hashes:
        tasks += [(outcome.HYBRID, lambda h=h: _hybrid_analysis_hash(h, ha_key))
                  for h in hashes]
    # URLhaus requires an exact URL. Don't send a personalized URL or
    # pretend that looking up its origin checked the original link.
    candidates = [u for u in urls[:10] if "?" not in u.url and "#" not in u.url
                  and not is_sensitive_link(u.url)]
    urlhaus_tasks = [lambda u=u: _urlhaus(u.url, urlhaus_key)
                     for u in candidates] if urlhaus_key else []

    findings: list[Finding] = saved
    asked: dict = {}
    answers: dict = {}

    def note(service: str, answered: bool) -> None:
        asked[service] = asked.get(service, 0) + 1
        answers[service] = answers.get(service, 0) + (1 if answered else 0)

    # 16 workers, up from 12: the redirect traces below are submitted first
    # so they start immediately (they have the longest budget), and the
    # extra workers stop them queueing the lookups behind them.
    with ThreadPoolExecutor(max_workers=16) as pool:
        # Guest scans must never contact the linked site, even via HTTP.
        redirect_jobs = []
        landed_links: list = []
        if redirects.is_enabled() and not is_guest_scan():
            traced = []
            for u in urls:
                if len(traced) >= redirects.MAX_URLS:
                    break
                if u.url not in traced and not is_sensitive_link(u.url):
                    traced.append(u.url)
            for link in traced:
                redirect_jobs.append(pool.submit(_redirect_job, link, domains[:5], kind,
                                                 landed_links))

        urlhaus_results = pool.map(lambda t: t(), urlhaus_tasks) \
            if urlhaus_tasks else []
        # The same failure (say a rate limit on four VirusTotal lookups)
        # gives four identical findings; the report needs it once.
        for (service, _), f in zip(tasks, pool.map(lambda t: t[1](), tasks)):
            note(service, not _is_lookup_failure(f))
            if f is None:
                continue
            if _already_reported(findings, f):
                continue
            findings.append(f)
        urlhaus_hits = 0
        urlhaus_clean = 0
        for f in urlhaus_results:
            note(outcome.URLHAUS, not _is_lookup_failure(f))
            if f is None:
                urlhaus_clean += 1
                continue
            if f.severity == BAD:
                urlhaus_hits += 1
            if _already_reported(findings, f):
                continue
            findings.append(f)
        # Several links in one newsletter usually land on the same site.
        # Without this, a new landing domain behind five links would be
        # scored five times over.
        seen = []
        for job in redirect_jobs:
            try:
                for f in job.result():
                    key = (f.title, f.detail)
                    if key in seen:
                        continue
                    seen.append(key)
                    findings.append(f)
            except Exception as exc:
                # One link's trace failing must not fail the whole scan;
                # the other checks for that link still stand.
                findings.append(Finding(INFO, "Redirects not checked",
                                        "Couldn't follow a link: " + type(exc).__name__,
                                        category="url"))
        # Only links URLhaus actually answered for count as checked. Before,
        # this said "0 of N listed" even when every lookup had failed,
        # which read as an all-clear that never happened.
        if urlhaus_hits == 0 and urlhaus_clean > 0:
            findings.append(Finding(INFO, "URLhaus",
                                    f"0 of {urlhaus_clean} links listed on URLhaus.",
                                    category="reputation"))

    if activity is not None:
        for service, count in asked.items():
            activity.append(outcome.activity(service, count, answers[service]))
        if redirect_jobs:
            activity.append(outcome.activity(
                outcome.REDIRECTS, len(redirect_jobs), len(landed_links)))

    if urlhaus_key and len(candidates) < len(urls[:10]):
        findings.append(Finding(INFO, "Some links withheld from URLhaus",
                                "Links with private-looking data or query strings were skipped.",
                                category="reputation"))
    providers = [("VirusTotal", vt_key),
                 ("AbuseIPDB", abuse_key),
                 ("URLhaus", urlhaus_key)]
    if hashes:
        providers.append(("Hybrid Analysis", ha_key))
    skipped = [name for name, key in providers if not key]
    if skipped:
        findings.append(Finding(INFO, "Some providers skipped",
                                f"No API key configured for: {', '.join(skipped)}. "
                                "Add keys to .env to enable.", category="reputation"))
    count_twins_once(findings)
    return findings

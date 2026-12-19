"""Saved copies of public scam lists: downloading, matching and what we say.

Every list here is made up, and nothing is downloaded."""

import os
import time
from datetime import datetime, timedelta, timezone

import pytest
import requests
from fastapi.testclient import TestClient

import app as app_module
from threadline import ai, feeds, outcome, reputation
from threadline.sms import scan_sms

BAD_HOST = "parcel-fee.example"
REAL_SOURCES = feeds.SOURCES


class Response:
    def __init__(self, text="", status=200, etag='"1"'):
        self.body, self.status_code, self.headers = text.encode(), status, {"ETag": etag}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def iter_content(self, size):
        for i in range(0, len(self.body), 7):
            yield self.body[i:i + 7]


@pytest.fixture
def lists(tmp_path, monkeypatch):
    """Serve made-up lists. Returns load(source, text) and the requests made."""
    monkeypatch.setenv("REPORTIT_SCAM_LISTS", "on")
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "t.db"))
    for name in ("VT_API_KEY", "ABUSEIPDB_API_KEY", "URLHAUS_API_KEY", "HYBRID_ANALYSIS_API_KEY"):
        monkeypatch.setenv(name, "")
    monkeypatch.setattr(reputation, "_age_finding", lambda d: None)
    monkeypatch.setattr(reputation.redirects, "is_enabled", lambda: False)
    asked = []

    def load(source, text="", **kw):
        def get(url, **options):
            asked.append((url, options))
            return Response(text, **kw)
        monkeypatch.setattr(requests, "get", get)
        return feeds.refresh(source)
    load.asked = asked
    return load


@pytest.fixture(autouse=True)
def small_lists(monkeypatch):
    small = [feeds.Source(s.key, s.url, s.read, s.every, 1, s.sites) for s in feeds.SOURCES]
    monkeypatch.setattr(feeds, "SOURCES", tuple(small))
    for name, source in zip(("CERT", "PHISHDESTROY", "PHISHING_DATABASE"), small):
        monkeypatch.setattr(feeds, name, source)


def cert(*hosts, added=None, removed=""):
    added = (added or datetime.now(timezone.utc)).isoformat(timespec="seconds")
    return "No\tDomain\tAdded\tRemoved\n" + "".join(
        f"{i}\t{h}\t{added}\t{removed}\n" for i, h in enumerate(hosts))


def hits(url):
    return {key for key, found in feeds.check([url]).items() if found}


# ---------------------------------------------------------------- matching

def test_an_exact_link_matches_and_its_neighbours_do_not(lists):
    assert lists(feeds.PHISHING_DATABASE, "http://shop.example/pay/login.php?id=4\n")
    for same in ("http://shop.example/pay/login.php?id=4",
                 "https://SHOP.example:443/pay/login.php?id=4#top"):
        assert hits(same) == {"phishing_database"}, same
    for other in ("https://shop.example/", "https://shop.example/pay/login.php",
                  "https://shop.example/pay/login.php?id=5", "https://shop.example/PAY/login.php?id=4"):
        assert hits(other) == set(), other


def test_a_front_page_on_the_link_list_never_marks_a_whole_site(lists):
    """Phishing.Database has had real companies' front pages on it."""
    fronts = ["https://realshop.example", "https://realshop.example/en",
              "https://realshop.example/index.html", "https://realshop.example/fr-ca/"]
    lists(feeds.PHISHING_DATABASE, "\n".join(fronts) + "\nhttps://realshop.example/x/steal.php\n")
    assert [hits(url) for url in fronts] == [set()] * 4
    assert hits("https://realshop.example/x/steal.php") == {"phishing_database"}


def test_a_listed_site_covers_its_subdomains_but_not_its_parent(lists):
    lists(feeds.CERT, cert("bad." + BAD_HOST))
    assert hits(f"https://bad.{BAD_HOST}/x?y=1") == {"cert_polska"}
    assert hits(f"https://pay.bad.{BAD_HOST}/") == {"cert_polska"}
    assert hits(f"https://{BAD_HOST}/") == set()
    assert hits(f"https://notbad.{BAD_HOST}/") == set()


def test_the_volunteer_list_only_covers_the_site_itself(lists):
    lists(feeds.PHISHDESTROY, BAD_HOST + "\n")
    assert hits(f"https://www.{BAD_HOST}/a") == {"phishdestroy"}
    assert hits(f"https://customer.{BAD_HOST}/a") == set()


SHARED = ["docs.google.com", "sites.google.com", "drive.google.com", "forms.gle", "github.io",
          "web.app", "vercel.app", "netlify.app", "pages.dev", "weebly.com", "wixsite.com",
          "blogspot.com", "bit.ly", "tinyurl.com", "t.co", "t.me", "s3.amazonaws.com",
          "storage.googleapis.com", "dropbox.com", "forms.office.com", "amazon.com",
          "paypal.com", "canada.ca", "interac.ca", "td.com", "maya.ph"]


@pytest.mark.parametrize("host", SHARED)
def test_shared_and_well_known_sites_never_match_as_a_whole(lists, host):
    """Even if a list names the host itself, by mistake or by sabotage."""
    lists(feeds.CERT, cert(host, "www." + host))
    lists(feeds.PHISHDESTROY, f"{host}\nwww.{host}\n")
    lists(feeds.PHISHING_DATABASE, f"https://{host}\nhttps://www.{host}/\nhttps://{host}/bad/page\n")
    for url in (f"https://{host}/", f"https://www.{host}/", f"https://{host}/good/page",
                f"https://somebody.{host}/"):
        assert hits(url) == set(), url
    assert hits(f"https://{host}/bad/page") == {"phishing_database"}


def test_one_customer_of_a_shared_host_can_be_listed(lists):
    lists(feeds.CERT, cert("fake-bank.pages.dev"))
    assert hits("https://fake-bank.pages.dev/login") == {"cert_polska"}
    assert hits("https://real-blog.pages.dev/login") == set()


def test_odd_links_never_break_a_lookup(lists):
    lists(feeds.CERT, cert(BAD_HOST, "bücher.example"))
    for url in ("", "https://", "https://[::1", "https://1.2.3.4/a", "https://a:99999/b", "https://..",
                "https://" + "a" * 300 + ".com/", "https://\udcff.example/"):
        assert hits(url) == set(), url
    assert hits(f"https://td.com@{BAD_HOST}/login") == {"cert_polska"}
    assert hits("https://xn--bcher-kva.example/") == {"cert_polska"}


# ------------------------------------------------------------- downloading

def test_a_bad_download_never_replaces_a_good_copy(lists, monkeypatch):
    good = cert(*(f"bad{i}.example" for i in range(10)))
    assert lists(feeds.CERT, good)
    for text, kw in (("", {}), ("<html>Sorry</html>\n" * 50, {}), (cert("bad1.example"), {}),
                     (good, {"status": 503}), (good, {"status": 302}), ("x" * 70_000, {})):
        assert not lists(feeds.CERT, text, **kw)
        assert hits("https://bad9.example/") == {"cert_polska"}
    monkeypatch.setattr(feeds, "MAX_BYTES", 50)
    assert not lists(feeds.CERT, good)
    monkeypatch.setattr(requests, "get", lambda *a, **k: (_ for _ in ()).throw(requests.Timeout()))
    assert not feeds.refresh(feeds.CERT)
    assert hits("https://bad9.example/") == {"cert_polska"}
    assert [p.name for p in feeds._path(feeds.CERT).parent.glob("*.new")] == []


def test_the_real_lists_need_a_real_number_of_entries():
    assert all(s.least >= 20_000 and s.url.startswith("https://") for s in REAL_SOURCES)


def test_old_and_removed_entries_are_dropped(lists):
    old = datetime.now(timezone.utc) - timedelta(days=200)
    text = (cert("old.example", added=old) + cert("cleared.example", removed="2026-12-01")
            + cert("now.example") + "junk\n1\tno-date.example\tsoon\t\n")
    lists(feeds.CERT, text)
    found = {h for h in ("old", "cleared", "now", "no-date") if hits(f"https://{h}.example/")}
    assert found == {"now"}


def test_an_entry_the_list_takes_off_stops_matching(lists):
    lists(feeds.CERT, cert("a.example", "b.example"))
    lists(feeds.CERT, cert("b.example"))
    assert hits("https://a.example/") == set() and hits("https://b.example/")


def test_an_unchanged_list_counts_as_fresh_and_says_nothing_about_us(lists):
    lists(feeds.CERT, cert(BAD_HOST), etag='"abc"')
    path = feeds._path(feeds.CERT)
    os.utime(path, (1, 1))
    assert feeds.check(["https://x.example/"]) == {}
    assert lists(feeds.CERT, status=304)
    assert hits(f"https://{BAD_HOST}/") == {"cert_polska"}
    options = lists.asked[-1][1]
    assert options["headers"] == {"User-Agent": "scam-list-reader/1.0", "If-None-Match": '"abc"'}
    assert options["allow_redirects"] is False and options["timeout"]


def test_no_listed_address_is_stored_or_opened(lists):
    lists(feeds.CERT, cert(BAD_HOST))
    assert BAD_HOST.encode() not in feeds._path(feeds.CERT).read_bytes()
    assert [url for url, _ in lists.asked] == [feeds.CERT.url]


def test_the_switch_turns_off_downloads_and_lookups(lists, monkeypatch):
    lists(feeds.CERT, cert(BAD_HOST))
    started = []
    monkeypatch.setattr(feeds.threading.Thread, "start", lambda self: started.append(self.name))
    feeds.start()
    assert started == ["scam-lists"]
    monkeypatch.setenv("REPORTIT_SCAM_LISTS", "off")
    feeds.start()
    assert started == ["scam-lists"] and feeds.check([f"https://{BAD_HOST}/"]) == {}


def test_the_app_starts_and_stops_the_downloads(monkeypatch):
    stop = feeds.threading.Event()
    monkeypatch.setattr(feeds, "start", lambda: stop)
    with TestClient(app_module.app):
        assert not stop.is_set()
    assert stop.is_set()


# ------------------------------------------------------------ what we say

def _shown(case, **kw):
    shown = outcome.present(case, outcome.Run(ai=outcome.AI_DONE, **kw))
    lists_check = next(c for c in shown["checks"] if c["name"] == "Scam and abuse lists")
    return shown, lists_check


def test_an_official_listing_is_a_likely_scam_the_ai_cannot_lower(lists):
    lists(feeds.CERT, cert(BAD_HOST))
    case = scan_sms(f"See https://{BAD_HOST}/a and https://{BAD_HOST}/b", sender="12345")
    found = [f for f in case.findings if f.title == reputation.OFFICIAL_LIST]
    assert len(found) == 1 and BAD_HOST in found[0].detail
    assert case.verdict == "MALICIOUS" and ai.hard_evidence(case.findings)
    shown, check = _shown(case)
    assert shown["outcome"]["key"] == "likely_scam" and check["status"] == "hit"


def test_a_volunteer_listing_alone_is_only_cant_confirm(lists):
    lists(feeds.PHISHDESTROY, BAD_HOST + "\n")
    urls = [reputation.UrlInfo(f"https://{BAD_HOST}/", BAD_HOST, "")]
    found = reputation.reputation_findings("", urls, offline=True)
    assert sum(f.weight for f in found) == 20 and not ai.hard_evidence(found)


def test_only_lists_with_a_fresh_copy_are_named(lists):
    link = "See https://fine.example/a"
    assert _shown(scan_sms(link, sender="12345"))[1]["detail"] == "Not set up on this server."
    lists(feeds.CERT, cert(BAD_HOST))
    lists(feeds.PHISHDESTROY, BAD_HOST + "\n")
    stale = time.time() - feeds.MAX_AGE - 60
    os.utime(feeds._path(feeds.PHISHDESTROY), (stale, stale))
    feeds._path(feeds.PHISHING_DATABASE).write_bytes(b"not a database")
    _, check = _shown(scan_sms(link, sender="12345"))
    assert check == {"name": "Scam and abuse lists", "status": "done",
                     "detail": "Not on the lists we keep on our server: CERT Polska."}


def test_saved_lists_work_offline_and_nothing_leaves_the_server(lists):
    lists(feeds.CERT, cert(BAD_HOST))
    shown, check = _shown(scan_sms("See https://fine.example/a", offline=True), offline=True)
    assert check["status"] == "skipped" and "CERT Polska" in check["detail"]
    case = scan_sms(f"See https://{BAD_HOST}/a", offline=True)
    shown, check = _shown(case, offline=True)
    assert check["status"] == "hit"
    assert [x["to"] for x in shown["left_device"]] == ["CatPhish's server", "Our AI provider"]
    # An online scan asks the domain register too, and still no list.
    shown, _ = _shown(scan_sms("See https://fine.example/a", sender="12345"))
    assert [x["to"] for x in shown["left_device"]] == [
        "CatPhish's server", "The public website register (rdap.org)", "Our AI provider"]


def test_a_saved_copy_does_not_hide_a_service_that_gave_no_answer(lists, monkeypatch):
    lists(feeds.CERT, cert(BAD_HOST))
    monkeypatch.setenv("VT_API_KEY", "k")
    monkeypatch.setattr(reputation, "_virustotal_domain",
                        lambda d, k: reputation.lookup_failed("VirusTotal", 429))
    shown, check = _shown(scan_sms("See https://fine.example/a", sender="12345"))
    assert check["status"] == "failed" and "CERT Polska" in check["detail"]
    assert shown["outcome"]["label"] == "Nothing found by our checks"

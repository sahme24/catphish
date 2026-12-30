"""The scam guides: they load, search engines can find them, and they only
send people to official places."""

import os
import re
import tempfile
from html.parser import HTMLParser
from urllib.parse import urlsplit
from xml.etree import ElementTree

os.environ.setdefault("THREADLINE_DB", os.path.join(tempfile.mkdtemp(), "test.db"))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import app as app_module  # noqa: E402
from threadline import stats  # noqa: E402

client = TestClient(app_module.app)

SITE = "https://catphishai.com"
GUIDES = ("/guides/fake-cra-message", "/guides/407-etr-text-scam",
          "/guides/interac-e-transfer-scam")
# Written for several countries at once, so they report to several places.
ABROAD = ("/guides/unpaid-toll-text-scam", "/guides/parcel-delivery-text-scam",
          "/guides/tax-refund-text-scam")
# Shows real scam texts instead of a made-up one.
CANADA_POST = "/guides/canada-post-text-scam"
PAGES = ("/guides", *GUIDES, *ABROAD, CANADA_POST)

OFFICIAL = {"www.canada.ca", "www.getcybersafe.gc.ca", "reportcyberandfraud.canada.ca",
            "antifraudcentre-centreantifraude.ca", "www.407etr.com", "newsroom.407etr.com",
            "www.interac.ca",
            # Reporting and help, by country.
            "consumer.ftc.gov", "reportfraud.ftc.gov", "www.ic3.gov", "www.identitytheft.gov",
            "www.gov.uk", "www.ncsc.gov.uk", "www.reportfraud.police.uk",
            "www.scamwatch.gov.au", "www.dia.govt.nz", "www.police.govt.nz", "www.garda.ie",
            # Tolls. eFlow itself sends people to Netcraft.
            "e-zpassgroup.org", "www.linkt.com.au", "www.eflow.ie", "report.netcraft.com",
            # Parcels.
            "www.uspis.gov", "www.royalmail.com", "www.evri.com", "auspost.com.au",
            "www.nzpost.co.nz", "www.anpost.com", "www.canadapost-postescanada.ca",
            # Tax and government accounts.
            "www.irs.gov", "www.ssa.gov", "oig.ssa.gov", "www.servicesaustralia.gov.au",
            "www.ato.gov.au", "www.ird.govt.nz", "www.revenue.ie"}
# The one page that isn't official: a news report that shows a scam text in full.
NEWS = {"https://www.insauga.com/new-package-delivery-scam-hits-ontario/": CANADA_POST}
# Copied from the official pages the guides link to, 16 December 2026. Check the
# official page again before changing one.
CONTACTS = {
    "tel:+1-888-495-8501",  # Canadian Anti-Fraud Centre
    "tel:+1-800-959-8281",  # CRA, individuals
    "tel:+1-833-995-2336",  # CRA, suspicious activity on a personal account
    "tel:+1-888-407-0407",  # 407 ETR
    "mailto:information@407etr.com",
    "mailto:phishing@interac.ca",
    # From here on, copied on 23 December 2026.
    "tel:1800595160",  # IDCARE, Australia
    "tel:0800121068",  # IDCARE, New Zealand
    "tel:1800941126",  # Services Australia, scams and identity theft
    "tel:1800008540",  # ATO, scams
    "mailto:spam@uspis.gov",
    "mailto:reportascam@royalmail.com",
    "mailto:scams@auspost.com.au",
    "mailto:phishing@irs.gov",
    "mailto:phishing@hmrc.gov.uk",
    "mailto:reportascam@servicesaustralia.gov.au",
    "mailto:ReportScams@ato.gov.au",
}


class _Page(HTMLParser):
    def __init__(self, source: str):
        super().__init__()
        self.links, self.headings, self.meta = [], [], {}
        self.example = ""
        self.example_links = self.examples = 0
        self._in_example = False
        self.feed(source)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a":
            self.links.append(attrs.get("href") or "")
            self.example_links += self._in_example
        elif re.fullmatch(r"h[1-6]", tag):
            self.headings.append(int(tag[1]))
        elif tag == "meta" and "content" in attrs:
            self.meta[attrs.get("name") or attrs.get("property")] = attrs["content"]
        elif tag == "link" and attrs.get("rel") == "canonical":
            self.meta["canonical"] = attrs["href"]
        elif tag == "figure":
            self._in_example = True
            self.examples += 1

    def handle_endtag(self, tag):
        if tag == "figure":
            self._in_example = False

    def handle_data(self, data):
        if self._in_example:
            self.example += data


def _get(path: str) -> str:
    r = client.get(path)
    assert r.status_code == 200, path
    assert r.headers["content-type"].startswith("text/html")
    return r.text


@pytest.mark.parametrize("path", PAGES)
def test_guides_load_with_their_own_title_and_description(path):
    source = _get(path)
    page = _Page(source)
    assert page.meta["canonical"] == SITE + path
    assert 50 < len(page.meta["description"]) <= 160
    assert "CatPhish AI</title>" in source
    others = [_get(p) for p in PAGES if p != path]
    title = re.search(r"<title>.*?</title>", source).group()
    assert not any(title in o or page.meta["description"] in o for o in others)


@pytest.mark.parametrize("path", PAGES)
def test_headings_start_at_one_and_skip_no_level(path):
    levels = _Page(_get(path)).headings
    assert levels[0] == 1 and levels.count(1) == 1
    assert all(b - a <= 1 for a, b in zip(levels, levels[1:]))


@pytest.mark.parametrize("path", PAGES)
def test_links_go_to_official_places_or_this_site(path):
    html = _get(path)
    for href in _Page(html).links:
        if href.startswith("#"):    # "Skip to content": a place on this page
            assert f'id="{href[1:]}"' in html, href
        elif href.startswith("/"):
            assert client.get(href).status_code == 200, href
        elif href.startswith(("tel:", "mailto:")):
            assert href in CONTACTS, href
        elif href in NEWS:
            assert path == NEWS[href]
        else:
            link = urlsplit(href)
            assert link.scheme == "https" and link.hostname in OFFICIAL, href


@pytest.mark.parametrize("path", GUIDES + ABROAD)
def test_the_example_is_labelled_and_cannot_be_opened(path):
    page = _Page(_get(path))
    assert page.examples == 1
    assert "We made up this example" in page.example
    assert page.example_links == 0
    # .example is reserved, so nobody can ever register the address.
    hosts = re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+(?=/)", page.example)
    assert hosts and all(h.endswith(".example") for h in hosts)


def test_the_real_scam_texts_cannot_be_opened():
    source = _get(CANADA_POST)
    page = _Page(source)
    assert page.examples == 2 and page.example_links == 0
    # The full text people got, and the one Canada Post shows.
    example = " ".join(page.example.split())
    assert "cannot be delivered due to incomplete address information" in example
    assert "on hold due to unpaid shipping fees" in example
    assert re.findall(r"[a-z0-9-]+(?:\[\.\][a-z0-9-]+)+", source) == [
        "www[.]kantls[.]com", "canadapost-reschedule[.]ca"]
    # Not written out as a working address anywhere, links and head included.
    assert not re.search(r"kantls\.|canadapost-reschedule\.", source)
    assert not re.search(r"[a-z0-9]\.(?:com|ca)\b", example)


def test_the_canada_post_guide_keeps_to_what_canada_post_says():
    source = _get(CANADA_POST)
    text = " ".join(re.sub(r"<[^>]+>", " ", source).split())
    for quote in ("we leave a delivery notice card at your door or in your mailbox.",
                  "only if you have signed up to receive those notifications.",
                  "will only show the sender as 272727 or 55555",
                  "Sign up to receive email or text notifications and you’ll be notified when you have duty and taxes owing.",
                  "There is a $9.95 handling fee included in the amount owing.",
                  "Credit card or banking info", "Account login details", "Payments for deliveries or tracking",
                  "Credit card or banking details", "Passwords or account information",
                  "Payment to release or track a delivery", "unless you have requested it."):
        assert f'"{quote}"' in text, quote
    # Real notices about duty exist, and people can pay it online.
    assert "A notice about duty and taxes can be real." in text
    # Canada Post doesn't want reports, so nothing here offers a way to send one.
    assert not [link for link in _Page(source).links if link.startswith("mailto:")]


@pytest.mark.parametrize("path", (*GUIDES, CANADA_POST))
def test_guides_are_honest_about_catphish_and_say_where_to_report(path):
    source = _get(path)
    text = " ".join(re.sub(r"<[^>]+>", " ", source).split())
    assert "a free, not-for-profit, open-source project" in text
    assert "It isn't a guarantee" in text
    assert "It has no connection to" in text
    assert not re.search(r"\b(charity|registered)\b", text, re.I)
    assert {"https://reportcyberandfraud.canada.ca/", "tel:+1-888-495-8501"} <= set(_Page(source).links)
    assert f"was read on {27 if path == CANADA_POST else 16} December 2026" in text


@pytest.mark.parametrize("path", ABROAD)
def test_the_guides_for_many_countries_cover_each_one(path):
    source = _get(path)
    text = " ".join(re.sub(r"<[^>]+>", " ", source).split())
    assert "a free, not-for-profit, open-source project" in text
    assert "It isn't a guarantee" in text and "It has no connection to" in text
    rows = dict(re.findall(r'<th scope="row">([^<]+)<.*?</th>\s*<td>(.*?)</td>', source, re.S))
    assert list(rows) == ["Canada", "United States", "United Kingdom", "Australia",
                          "New Zealand", "Ireland"]
    # Official pages in Australia and Ireland don't name 7726.
    assert {c for c, how in rows.items() if "7726" in how} == {
        "Canada", "United States", "United Kingdom", "New Zealand"}
    assert "Report Fraud" in rows["United Kingdom"] and "101 in Scotland" in rows["United Kingdom"]
    assert "Garda" in rows["Ireland"]
    assert 'class="smudge"' in source


def test_a_made_up_guide_is_not_found():
    assert client.get("/guides/nope").status_code == 404


def test_the_home_page_links_to_the_guides():
    source = _get("/")
    # Once in the text of the page, not only at the bottom.
    body, foot = source.split("</main>")
    assert "/guides" in _Page(body).links and "/guides" in _Page(foot).links


def test_search_engines_find_every_public_page():
    robots = client.get("/robots.txt")
    assert robots.status_code == 200
    assert robots.headers["content-type"].startswith("text/plain")
    assert f"Sitemap: {SITE}/sitemap.xml" in robots.text.splitlines()

    sitemap = client.get("/sitemap.xml")
    assert sitemap.headers["content-type"].startswith("application/xml")
    listed = [e.text for e in ElementTree.fromstring(sitemap.text).iter(
        "{http://www.sitemaps.org/schemas/sitemap/0.9}loc")]
    assert len(listed) == len(set(listed))
    assert {SITE + p for p in ("/", "/scan", *PAGES)} <= set(listed)
    for url in listed:
        assert url.startswith(SITE + "/")
        r = client.get(url.removeprefix(SITE))
        assert r.status_code == 200, url
        assert 'name="robots" content="noindex' not in r.text, url


def test_guide_visits_are_counted():
    assert set(PAGES) <= set(stats.PAGES)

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
PAGES = ("/guides", *GUIDES)

OFFICIAL = {"www.canada.ca", "www.getcybersafe.gc.ca", "reportcyberandfraud.canada.ca",
            "antifraudcentre-centreantifraude.ca", "www.407etr.com", "newsroom.407etr.com",
            "www.interac.ca"}
# Copied from the official pages the guides link to, 16 December 2026. Check the
# official page again before changing one.
CONTACTS = {
    "tel:+1-888-495-8501",  # Canadian Anti-Fraud Centre
    "tel:+1-800-959-8281",  # CRA, individuals
    "tel:+1-833-995-2336",  # CRA, suspicious activity on a personal account
    "tel:+1-888-407-0407",  # 407 ETR
    "mailto:information@407etr.com",
    "mailto:phishing@interac.ca",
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
    for href in _Page(_get(path)).links:
        if href.startswith("/"):
            assert client.get(href).status_code == 200, href
        elif href.startswith(("tel:", "mailto:")):
            assert href in CONTACTS, href
        else:
            link = urlsplit(href)
            assert link.scheme == "https" and link.hostname in OFFICIAL, href


@pytest.mark.parametrize("path", GUIDES)
def test_the_example_is_labelled_and_cannot_be_opened(path):
    page = _Page(_get(path))
    assert page.examples == 1
    assert "We made up this example" in page.example
    assert page.example_links == 0
    # .example is reserved, so nobody can ever register the address.
    hosts = re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+(?=/)", page.example)
    assert hosts and all(h.endswith(".example") for h in hosts)


@pytest.mark.parametrize("path", GUIDES)
def test_guides_are_honest_about_catphish_and_say_where_to_report(path):
    source = _get(path)
    text = " ".join(re.sub(r"<[^>]+>", " ", source).split())
    assert "a free, not-for-profit, open-source project" in text
    assert "It isn't a guarantee" in text
    assert "It has no connection to" in text
    assert not re.search(r"\b(charity|registered)\b", text, re.I)
    assert "https://reportcyberandfraud.canada.ca/" in source
    assert "tel:+1-888-495-8501" in source
    assert "was read on 16 December 2026" in text


def test_a_made_up_guide_is_not_found():
    assert client.get("/guides/nope").status_code == 404


def test_the_home_page_links_to_the_guides():
    assert "/guides" in _Page(_get("/")).links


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

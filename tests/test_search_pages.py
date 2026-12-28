"""What search engines and link previews read: one address for the site, one for
each page, and a summary that matches the page."""

import json
import os
import re
import tempfile
from datetime import date
from html.parser import HTMLParser
from pathlib import Path
from xml.etree import ElementTree

os.environ.setdefault("THREADLINE_DB", os.path.join(tempfile.mkdtemp(), "test.db"))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import app as app_module  # noqa: E402

client = TestClient(app_module.app)

SITE = "https://catphishai.com"
STATIC = Path(app_module.STATIC)
_NS = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
SITEMAP = {url.findtext(_NS + "loc").removeprefix(SITE): url.findtext(_NS + "lastmod")
           for url in ElementTree.parse(STATIC / "sitemap.xml").getroot()}
GUIDES = sorted("/guides/" + page.stem for page in (STATIC / "guides").glob("*.html") if page.stem != "index")
# These two change only on their own, so their head tags come separately.
LEGAL = ("/privacy", "/terms")
# These carry the whole block. The others leave the rest to their og: tags.
FULL_PREVIEW = ("/", "/scan", "/faq", "/architecture", *LEGAL)


class _Page(HTMLParser):
    def __init__(self, source: str):
        super().__init__()
        self.lang, self.title, self.h1, self.after_related = None, "", "", []
        self.meta, self.canonical, self.data, self.links = {}, [], [], []
        self._in, self._heading = "", ""
        self.feed(source)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self._in = "ld" if attrs.get("type") == "application/ld+json" else self._in if tag == "span" else tag
        if tag == "html":
            self.lang = attrs.get("lang")
        elif tag == "meta" and "content" in attrs:
            self.meta.setdefault(attrs.get("name") or attrs.get("property"), []).append(attrs["content"])
        elif tag == "link" and attrs.get("rel") == "canonical":
            self.canonical.append(attrs["href"])
        elif tag == "h2":
            self._heading = ""
        elif tag == "footer":
            self._heading = "footer"
        elif tag == "a":
            self.links.append(attrs.get("href"))
            if self._heading == "Related guides":
                self.after_related.append(attrs.get("href"))

    def handle_endtag(self, tag):
        self._in = self._in if tag == "span" else ""

    def handle_data(self, data):
        if self._in == "ld":
            self.data.append(json.loads(data))
        elif self._in == "title":
            self.title += data
        elif self._in == "h1":
            self.h1 += data
        elif self._in == "h2":
            self._heading += data


def _page(path: str) -> _Page:
    answer = client.get(path)
    assert answer.status_code == 200, path
    return _Page(answer.text)


@pytest.mark.parametrize("path", SITEMAP)
def test_every_public_page_names_itself_and_has_a_preview(path):
    page = _page(path)
    if path in LEGAL and not page.canonical:
        pytest.skip("this page's head tags come in their own change")
    assert page.canonical == [SITE + path]
    assert page.meta["og:url"] == [SITE + path]
    tags = ["description", "og:type", "og:site_name", "og:title", "og:description", "og:image", "twitter:card"]
    if path in FULL_PREVIEW:
        tags += ["og:image:width", "og:image:height", "og:image:alt",
                 "twitter:title", "twitter:description", "twitter:image"]
    for tag in tags:
        assert len(page.meta.get(tag, [])) == 1 and page.meta[tag][0].strip(), tag
    picture = page.meta["og:image"][0]
    assert picture.startswith(SITE + "/") and client.get(picture.removeprefix(SITE)).status_code == 200


@pytest.mark.parametrize("path", ["/scan", "/faq", "/architecture", *LEGAL])
def test_the_preview_says_what_the_page_says(path):
    page = _page(path)
    if path in LEGAL and not page.canonical:
        pytest.skip("this page's head tags come in their own change")
    for kind in ("og", "twitter"):
        assert page.meta[kind + ":title"] == [page.title]
        assert page.meta[kind + ":description"] == page.meta["description"]


def test_the_architecture_page_has_its_heading_without_scripts():
    assert "architecture" in _page("/architecture").h1.lower()


def test_every_address_in_the_sitemap_has_a_date():
    assert len(SITEMAP) >= 14 and "/faq" in SITEMAP
    for path, changed in SITEMAP.items():
        assert re.fullmatch(r"\d{4}-\d\d-\d\d", changed or ""), path
        assert date.fromisoformat(changed) >= date(2026, 12, 16), path


@pytest.mark.parametrize("file", sorted(STATIC.rglob("*.html")), ids=lambda f: f.stem)
def test_every_page_has_the_same_language(file):
    assert _Page(file.read_text(encoding="utf-8")).lang == "en"


def test_the_home_page_says_who_we_are():
    page = _page("/")
    [data] = page.data
    assert data["@context"] == "https://schema.org"
    us, site, tool = data["@graph"]
    assert [part["@type"] for part in data["@graph"]] == ["Organization", "WebSite", "WebApplication"]
    assert {part["name"] for part in data["@graph"]} == {"CatPhish AI"}
    assert us["url"] == site["url"] == SITE + "/" and tool["url"] == SITE + "/scan"
    assert client.get(us["logo"].removeprefix(SITE)).status_code == 200
    assert us["sameAs"] == ["https://github.com/sahme24/catphish", *app_module._OUR_LISTINGS.values()]
    assert tool["applicationCategory"] and tool["operatingSystem"]
    assert [tool["description"]] == page.meta["description"]
    assert not {"offers", "review", "aggregateRating"} & set(tool)


def test_only_the_home_page_and_the_guides_carry_a_description_of_themselves():
    assert {path for path in SITEMAP if _page(path).data} == {"/", *GUIDES}


@pytest.mark.parametrize("path", GUIDES)
def test_each_guide_says_what_it_is_and_when_it_changed(path):
    page = _page(path)
    [data] = page.data
    assert data["@context"] == "https://schema.org" and data["@type"] == "Article"
    assert data["headline"] == page.h1
    assert [data["description"]] == page.meta["description"]
    assert date.fromisoformat(data["datePublished"]) <= date.fromisoformat(data["dateModified"])
    assert data["dateModified"] == SITEMAP[path]
    for who in (data["author"], data["publisher"]):
        assert who["@type"] == "Organization" and who["name"] == "CatPhish AI" and who["url"] == SITE + "/"
    assert [data["image"]] == page.meta["og:image"]
    assert data["mainEntityOfPage"] == SITE + path


@pytest.mark.parametrize("path", GUIDES)
def test_each_guide_ends_with_a_few_others(path):
    related = _page(path).after_related
    assert 2 <= len(related) <= 3 and len(set(related)) == len(related)
    assert set(related) <= set(GUIDES) - {path}
    for link in related:
        assert client.get(link).status_code == 200, link


def test_a_wrong_address_leads_to_the_checker_and_the_guides():
    answer = client.get("/no-such-page", headers={"Accept": "text/html"})
    assert answer.status_code == 404
    assert {"/scan", "/guides"} <= set(_Page(answer.text).links)


@pytest.mark.parametrize("header", ["Host", "X-Forwarded-Host"])
@pytest.mark.parametrize("host", ["www.catphishai.com", "catphish-22592.northcentralus.cloudapp.azure.com"])
@pytest.mark.parametrize("asked", ["/", "/scan", "/guides/fake-cra-message?utm_source=x&b=a%20b", "/caf%C3%A9?q=1"])
def test_our_other_addresses_move_for_good_and_keep_the_page(monkeypatch, header, host, asked):
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "catphishai.com")
    moved = client.get(asked, headers={header: host}, follow_redirects=False)
    assert moved.status_code == 308
    assert moved.headers["location"] == SITE + asked


def test_our_own_address_stays_put(monkeypatch):
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "catphishai.com")
    assert client.get("/scan", headers={"Host": "catphishai.com"}, follow_redirects=False).status_code == 200

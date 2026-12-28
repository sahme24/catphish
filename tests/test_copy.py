"""Wording rules that hold across the whole repo."""
import html
import json
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
# Built from its number, so this file holds no em dash of its own.
EM_DASH = re.compile(chr(0x2014) + "|&mdash;|&#0*8212;|&#x0*2014;", re.I)
# An escape still prints one on a page. Python may name it to remove it.
ESCAPED = re.compile(r"\\u2014|\\u[{]2014[}]", re.I)
# Test messages and AI grading material stay exactly as they were written.
# This file spells the HTML forms out in order to catch them.
SKIP = ("tools/evals/", "samples/", "tests/test_copy.py")
MAKER = ("Hi, I'm Salman. I build CatPhish and keep it running, and it's free for everyone. Did it "
         "get one wrong? Tell me at catphish.support@gmail.com and I'll look into it. Need more AI "
         "scans? Add your own AI key on the website and scan as much as your key allows.")
# The extension carries no maker's note at all (owner decision, 1.9.2).
EXT_MAKER_START = "CatPhish is free for everyone. Did it get one wrong?"


def _tracked():
    # Untracked files count too, so a new page is checked before it's committed.
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=ROOT, capture_output=True, check=False)
    if listed.returncode:
        pytest.skip("not a git checkout")
    return sorted(set(listed.stdout.decode().split("\0")) - {""})


def _read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def test_no_em_dashes_in_tracked_text():
    found, read = [], 0
    for name in _tracked():
        path = ROOT / name
        if name.startswith(SKIP) or not path.is_file():
            continue
        data = path.read_bytes()
        if b"\0" in data:
            continue  # a picture or another binary file
        read += 1
        for number, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            if EM_DASH.search(line) or (not name.endswith(".py") and ESCAPED.search(line)):
                found.append(f"{name}:{number}")
    assert read > 100
    assert not found, "Rewrite these without an em dash: " + ", ".join(found)


@pytest.mark.parametrize("text", [chr(0x2014), "&mdash;", "&#8212;", "&#x2014;"])
def test_the_check_knows_every_spelling(text):
    assert EM_DASH.search("a " + text + " b")


def test_the_check_knows_an_escape():
    assert ESCAPED.search("a " + chr(92) + "u2014 b")


def test_this_file_never_holds_the_character():
    assert chr(0x2014) not in _read("tests/test_copy.py")


def _joined(source: str) -> str:
    """Text from a script, with its split strings put back together."""
    return re.sub(r'"\s*\+\s*"', "", source)


@pytest.mark.parametrize("name", ["README.md", "static/shared.js", "static/faq.html"])
def test_maker_note_is_word_for_word(name):
    assert MAKER in _joined(html.unescape(_read(name)))


@pytest.mark.parametrize("name", ["extension/content/panel.js", "extension/welcome/welcome.html"])
def test_extension_has_no_maker_note(name):
    text = _joined(html.unescape(_read(name)))
    assert EXT_MAKER_START not in text
    assert "catphish.support@gmail.com" not in text
    assert "Salman" not in text


def test_extension_gives_no_scan_count():
    """People read when today's scans are used up, never how many they get."""
    count = re.compile(r"\b(\d+|three|ten) (free |guest |AI |daily )*scans?\b|\bAI scans a day\b|\bscans? left\b", re.I)
    assert count.search("3 free AI scans a day") and count.search("Sign in for 10 AI scans")
    names = [n for n in _tracked() if n.startswith("extension/") and n.endswith((".js", ".html", "README.md"))
             and not n.startswith("extension/test/")]
    assert len(names) > 10
    assert not {n: m.group() for n in names if (m := count.search(_joined(html.unescape(_read(n)))))}


@pytest.mark.parametrize("name", ["README.md", "static/faq.html", "extension/store-listing.md"])
def test_says_what_the_project_is(name):
    assert "a free, not-for-profit, open-source project" in _read(name)


def test_versions_match():
    version = json.loads(_read("extension/manifest.json"))["version"]
    assert f'version="{version}"' in _read("app.py")
    assert f"What's new in {version}" in _read("extension/store-listing.md")


def test_extension_asks_for_no_new_permissions():
    manifest = json.loads(_read("extension/manifest.json"))
    assert manifest["permissions"] == ["storage"]
    # Asked for only when someone turns on the opt-in page guard.
    assert manifest["optional_permissions"] == ["scripting"]
    assert manifest["optional_host_permissions"] == ["http://*/*", "https://*/*"]
    assert len(manifest["description"]) <= 132


def test_the_email_card_has_the_extension_colours():
    """The card can't load theme.css, so it carries a copy of its colours:
    the first block after `start` and the first light block after that."""
    declared = r"(--[a-z0-9-]+):\s*([^;]+);"

    def colours(name, start):
        text = _read(name).split(start, 1)[1]
        dark, rest = text.split("}", 1)
        light = rest.split("@media (prefers-color-scheme: light)", 1)[1].split("{", 2)[2].split("}", 1)[0]
        found = [dict(re.findall(declared, css)) for css in (dark, light)]
        for palette in found:
            palette.pop("--shadow", None)    # only the card floats
        return found

    theme_css, mail = _read("extension/theme.css"), _read("extension/content/mail.js")
    theme = colours("extension/theme.css", "/* 1. Colours.")
    assert len(theme[0]) >= 14 and len(theme[1]) >= 12
    assert colours("extension/content/mail.js", "The same colours as theme.css") == theme
    tokens = {name for name, _ in re.findall(declared, theme_css)}
    card = {name for name, _ in re.findall(declared, mail)}

    def used_in(name):
        return set(re.findall(r"var\((--[a-z0-9-]+)", _read(name))) - {"--side"}

    for name in ("extension/popup/popup.css", "extension/welcome/welcome.css", "extension/content/panel.js"):
        used = used_in(name)
        assert used and used <= tokens, (name, used - tokens)
    # The panel also shows inside the card, which has only what mail.js sets.
    assert used_in("extension/content/panel.js") <= card


def test_privacy_page_covers_the_phone_buttons():
    page, privacy = _read("static/scan.html"), _read("static/privacy.html")
    for button in ("Paste and check", "Check a screenshot"):
        assert f"</svg>{button}</button>" in page
        assert button in privacy

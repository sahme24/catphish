"""Fails when a sentence the app shares with the website is no longer the
website's own. Plain Python, nothing to install."""

import html
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def plain(text):
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", text)))


def main():
    said = (ROOT / "ios/Shared/Said.swift").read_text(encoding="utf-8")
    shared = said[said.index("// static/scan.html"):said.index("nothingCopied")]
    sentences = re.findall(r'static let \w+ = "(.*)"', shared)
    page = plain((ROOT / "static/scan.html").read_text(encoding="utf-8"))
    missing = [s for s in sentences[:4] if s not in page]
    for sentence in missing:
        print("Not on the scan page any more:", sentence)
    print(f"{len(sentences) - len(missing)} of {len(sentences)} shared sentences match")
    return 1 if missing or len(sentences) != 4 else 0


if __name__ == "__main__":
    sys.exit(main())

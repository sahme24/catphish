"""Page check for docs/release-check.md: the live site, read-only.

Opens the public pages of catphishai.com at phone, tablet and desktop widths
and checks what a new visitor sees. Only GET requests, no sign-in, no scans.

    python tools/release_check.py [screenshot_dir]
"""
import re
import sys
import tempfile
from pathlib import Path

from playwright.sync_api import sync_playwright

SITE = "https://catphishai.com"
WIDTHS = [(360, 780), (768, 1024), (1440, 900)]
PAGES = ["/", "/scan", "/login?next=/scan", "/iphone", "/privacy", "/terms"]
# Pages with no own-key settings, where the AI is never named.
NO_VENDOR = ["/login?next=/scan", "/iphone"]
VENDOR = re.compile(r"\b(Claude|Anthropic)\b")
ODD_TIME = re.compile(r"[ap]\.m\.\.")

results = []


def check(name, ok, extra=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{extra}]" if extra and not ok else ""))


def main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(tempfile.mkdtemp(prefix="catphish-release-"))
    out.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch()
        for width, height in WIDTHS:
            page = browser.new_page(viewport={"width": width, "height": height})
            for path in PAGES:
                response = page.goto(SITE + path, wait_until="networkidle")
                status = response.status if response else 0
                check(f"{path} at {width}: opens", status == 200, f"status {status}")
                text = page.inner_text("body")
                wide = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
                check(f"{path} at {width}: no sideways scrolling", wide <= 1, f"{wide}px too wide")
                check(f"{path} at {width}: no odd times", not ODD_TIME.search(text))
                if path in NO_VENDOR:
                    found = VENDOR.search(text)
                    check(f"{path} at {width}: AI not named", not found, found and found.group(0))
                if path == "/":
                    page.screenshot(path=str(out / f"home-{width}.png"), full_page=True)
            page.close()
        browser.close()
    passed = sum(results)
    print(f"\n{passed}/{len(results)} passed. Screenshots in {out}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())

"""Draws the pictures the app and its tests use: three screenshots of invented
texts and the app's icon. Run it by hand after a change:

    python ios/tools/make_pictures.py

Needs Playwright (requirements-dev.txt) and Pillow."""

import html
import io
from pathlib import Path

from PIL import Image
from playwright.sync_api import sync_playwright

IOS = Path(__file__).resolve().parent.parent
FONT = (IOS.parent / "static/fonts/figtree.woff2").as_uri()

# Nobody sent these. The addresses end in .example, so they can't exist.
TEXTS = {
    "refund": ("Refund Office", "9:32", "You are owed a tax refund of $486.20. Confirm your card number and bank "
               "password within 24 hours: http://refund-claim.example/pay"),
    "bank": ("Maple Trust", "9:35", "Maple Trust Bank: your account is locked. Verify your card number and PIN now "
             "or lose access today: https://mapletrust.example"),
    "toll": ("Toll Notices", "9:38", "FINAL NOTICE: Your unpaid toll of $6.85 is overdue. Pay today or your licence "
             "will be suspended. Enter your card number and PIN here: http://toll-notice.example/pay"),
}

PHONE = """<style>@font-face{{font-family:F;src:url({font})}}
body{{margin:0;width:402px;height:874px;background:#fff;font:17px/1.32 F;color:#000;position:relative}}
.bar{{display:flex;justify-content:space-between;padding:20px 34px 0 50px;font-weight:600}}
.who{{text-align:center;padding:16px 0 12px;border-bottom:1px solid #ddd;font-size:13px}}
.face{{width:56px;height:56px;border-radius:50%;background:#a5abb8;color:#fff;font:600 24px/56px F;margin:0 auto 6px}}
.day{{text-align:center;color:#77777c;font-size:12px;margin:18px 0 10px}}
.said{{background:#e9e9eb;border-radius:19px;padding:10px 14px;margin:0 70px 0 16px;overflow-wrap:break-word}}
.said u{{color:#0a63c9}}
.box{{position:absolute;bottom:34px;left:56px;right:16px;height:36px;border:1px solid #c8c8cc;border-radius:18px;
color:#9a9a9f;line-height:36px;padding-left:14px;box-sizing:border-box}}</style>
<div class=bar><span>9:41</span><span style="border:1.5px solid #000;border-radius:4px;width:22px;height:10px;margin-top:5px;background:#000"></span></div>
<div class=who><div class=face>{letter}</div>{who}</div>
<div class=day>Today {time} AM</div><div class=said>{text}</div><div class=box>Text Message</div>"""


def main():
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": 402, "height": 874}, device_scale_factor=3)
        for name, (who, time, text) in TEXTS.items():
            words, link = html.escape(text).rsplit(" ", 1)
            (IOS / "build").mkdir(exist_ok=True)
            draft = IOS / "build" / f"{name}.html"
            draft.write_text(PHONE.format(font=FONT, letter=who[0], who=who, time=time, text=f"{words} <u>{link}</u>"))
            page.goto(draft.as_uri())
            page.wait_for_function("document.fonts.status === 'loaded'")
            picture = Image.open(io.BytesIO(page.screenshot())).convert("RGB")
            # The time tells the pictures apart in the Photos app.
            exif = Image.Exif()
            taken = f"2026:12:24 0{time}:00"
            exif[0x0132] = taken
            exif.get_ifd(0x8769)[0x9003] = taken
            picture.save(IOS / f"UITests/Pictures/{name}.jpg", quality=92, exif=exif)

        browser.close()

    # The website's own icon, at the size Apple asks for.
    icon = Image.open(IOS.parent / "static/icons/icon-maskable-512.png").convert("RGB")
    icon.resize((1024, 1024), Image.LANCZOS).save(IOS / "App/Assets.xcassets/AppIcon.appiconset/icon.png", optimize=True)


if __name__ == "__main__":
    main()

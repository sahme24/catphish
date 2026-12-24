"""The short email a person gets back about a message they sent us.

It says the same three answers as the website, in the same words. The first
line is the answer. It never repeats the message: no quotes, no links and no
addresses from it. "Nothing found" is never worded as a promise.
"""

from __future__ import annotations

import html
import re

from . import outcome
from .models import BAD, WARN
from .unwrap import OURS
from .urlscan import BARE_LINK_RE, URL_RE

_REASONS = 3

# What a check is called on the website, where that takes some explaining.
_PLAIN = {
    "Domain impersonation": "The sender's address copies a well-known name",
    "Sender authentication failed": "The sender's address looks faked",
    "Partial authentication failure": "The sender's address could not be fully confirmed",
    "Reply-To mismatch": "Your reply would go to a different address",
    "Return-Path mismatch": "It was sent from a different address than it shows",
    "Corporate identity on freemail": "It claims to be a company but uses a free email address",
    "Sender IP known-abusive": "It came from a computer known for abuse",
    "Sender IP has abuse reports": "It came from a computer people have complained about",
    "Link flagged on URLhaus": "A link in it is on a list of dangerous websites",
    "Link on a phishing list": "A link in it is on a list of scam websites",
    "Newly registered domain": "A link in it goes to a website made very recently",
    "Recently registered domain": "A link in it goes to a website made recently",
    "SpamAssassin calls it spam": "A spam filter says it is spam",
    "Asks for sensitive information": "It asks for private information",
    "Urgency and pressure language": "It rushes you to act",
    "Pressure language inside an image": "A picture in it rushes you to act",
    "Claims institutional authority": "It claims to be from an authority",
    "Excessive punctuation": "It uses a lot of !!! or ???",
    "Shouting case": "It shouts in capital letters",
    "Nobody stands behind this email": "The words never mention the address it came from",
    "Repeat offender": "Other people reported this sender or website",
    "Our local model says scam": "The wording looks like a scam",
    "Office macro attachment": "The attached file can run hidden programs",
    "External template injection": "The attached file can fetch hidden programs",
    "Risky payload inside ZIP archive": "The attached ZIP file holds a dangerous file",
    "HTML/SVG smuggling attachment": "The attached file hides something",
    "Double-extension attachment": "The attached file pretends to be another kind of file",
    "Executable attachment": "The attached file is a program",
    "Redirect into a private network": "A link in it leads somewhere it should not",
    "Redirect lands on a suspicious site": "A link in it secretly sends you to another website",
    "Redirect hidden in page code": "A link in it secretly sends you to another website",
    "Hidden instructions aimed at AI scam checkers": "It hides words meant to trick scam checkers",
    "Cloaking: this link shows different content to scanners than to people":
        "A link in it shows checkers a different page than it shows you",
    "Sent through an email-to-SMS gateway": "The text was sent from an email address",
    "Full phone number, not a shortcode": "It came from an ordinary phone number",
}
# For anything that names a website, a person or a company from the message.
_BY_KIND = {
    "url": "A link in it looks suspicious",
    "sandbox": "We opened a link in it, and the page looks like a trap",
    "reputation": "A website it uses has a bad record",
    "attachment": "The attached file looks risky",
    "sender": "It uses a well-known name",
    "domain": "The sender's address looks wrong",
    "auth": "The sender could not be confirmed",
    "image": "A picture in it looks suspicious",
}
_NAMES_SOMETHING = re.compile(r"[\"“”@/\d:]|\w\.\w|\[\.\]")


def _reasons(result: dict) -> list[str]:
    """At most three reasons, the strongest first."""
    signs = sorted((f for f in result.get("findings") or []
                    if f.get("severity") in (BAD, WARN) and (f.get("weight") or 0) > 0),
                   key=lambda f: (f.get("severity") != BAD, -int(f.get("weight") or 0)))
    said = []
    for sign in signs:
        title = str(sign.get("title") or "").strip()
        words = _PLAIN.get(title)
        if not words:
            words = (_BY_KIND.get(str(sign.get("category")), "The wording looks suspicious")
                     if not title or _NAMES_SOMETHING.search(title) else title)
        if words not in said:
            said.append(words)
    return said[:_REASONS]


_STYLE = {
    # result: (light background, light words, dark background, dark words)
    "bad": ("#fdeaea", "#8f1d1d", "#4a1b1b", "#ffd9d9"),
    "warn": ("#fff3d6", "#6b4500", "#463306", "#ffe7ae"),
    "ok": ("#e6f4ea", "#17502c", "#173a24", "#cdf0d8"),
    "neutral": ("#eceff3", "#2b3440", "#2f3742", "#e6ebf2"),
}
_FOOT = (f"{OURS}. Nobody reads replies to it. "
         "To check another message, send it in a new email.")


def _render(headline: str, tone: str, lead: str, blocks: list[tuple[str, list[str]]]) -> tuple[str, str]:
    """The answer as plain words and as a simple page."""
    text = [headline, "", lead, ""] if lead else [headline, ""]
    for title, lines in blocks:
        text.append(f"{title}:")
        text += [f"- {line}" for line in lines]
        text.append("")
    text += ["--", _FOOT, ""]

    light, ink, dark, pale = _STYLE[tone]
    said = [f'<p class="head" style="margin:0 0 18px;padding:16px 18px;border-radius:10px;background:{light};'
            f'color:{ink};font-size:26px;line-height:1.25;font-weight:700;">{html.escape(headline)}</p>']
    if lead:
        said.append(f'<p style="margin:0 0 18px;">{html.escape(lead)}</p>')
    for title, lines in blocks:
        said.append(f'<p style="margin:0 0 6px;font-weight:700;">{html.escape(title)}</p>'
                    '<ul style="margin:0 0 18px;padding:0 0 0 22px;">'
                    + "".join(f'<li style="margin:0 0 6px;">{html.escape(line)}</li>' for line in lines)
                    + "</ul>")
    page = (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta name="color-scheme" content="light dark">'
        '<meta name="supported-color-schemes" content="light dark"><title>CatPhish</title><style>'
        ":root{color-scheme:light dark;}"
        "@media (prefers-color-scheme:dark){"
        "body,.box{background:#16181c!important;color:#eceef1!important;}"
        f".head{{background:{dark}!important;color:{pale}!important;}}"
        ".foot{color:#b3b9c2!important;border-color:#3a3f47!important;}}"
        '</style></head><body style="margin:0;padding:0;background:#ffffff;color:#1b1f24;">'
        '<div class="box" style="max-width:560px;margin:0 auto;padding:18px;background:#ffffff;color:#1b1f24;'
        "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;"
        'font-size:18px;line-height:1.5;">' + "".join(said) +
        '<p class="foot" style="margin:24px 0 0;padding:14px 0 0;border-top:1px solid #d9dde2;'
        f'color:#5a626d;font-size:15px;">{html.escape(_FOOT)}</p></div></body></html>')
    return "\n".join(text), page


def for_result(result: dict, checked: str) -> tuple[str, str]:
    """The answer to a finished check. `checked` says what we looked at."""
    shown = result["outcome"]
    key = shown["key"]
    advice = str(shown["advice"]).replace(", and they're listed below.", ".")
    plan = result.get("action_plan") or {}
    blocks = []
    if reasons := _reasons(result):
        blocks.append(("Why" if key != outcome.NOTHING_FOUND else "Small things we noticed", reasons))
    elif key != outcome.NOTHING_FOUND:
        blocks.append(("Why", ["Our AI review saw warning signs in the wording"]))
    steps = [advice]
    if key == outcome.LIKELY_SCAM and plan.get("if_clicked"):
        steps.append("Already clicked, replied or paid? " + plan["if_clicked"][0])
    elif verify := str(result.get("verification_step") or ""):
        # "This message" would read as the answer itself.
        steps.append(verify.replace("in this message", "in the message you sent us"))
    blocks.append(("What to do", steps))
    return _render(shown["label"], shown["tone"], checked, blocks)


# --------------------------------------------------------------------------
# When there is no result
# --------------------------------------------------------------------------

_HOW = ("Copy the message, paste it into an email to us, and tap Send.",
        "Or open the email you're unsure about, tap Forward, and send it to us.",
        "Got it as a text? Take a screenshot and email us the picture.")

EMPTY, TOO_BIG, NO_WORDS, FILE, TROUBLE, LIMIT = "empty", "too_big", "no_words", "file", "trouble", "limit"
_HELP = {
    EMPTY: ("We found no message to check", "Your email came without the message you want checked.", _HOW),
    TOO_BIG: ("That email is too big to check", "We could not open it, so nothing was checked.",
              ("Forward it again without the large files.",
               "Or take a screenshot of the message and email us only that.")),
    NO_WORDS: ("We could not read that picture", "Nothing was checked.",
               ("Take a new screenshot that shows the whole message.",
                "Or copy the words and paste them into an email to us.")),
    FILE: ("We can't open that kind of file", "Nothing was checked.",
           ("Open the message and tap Forward, so its words are in the email.",
            "Or take a screenshot and email us the picture.")),
    TROUBLE: ("We could not check it this time", "Something went wrong on our side. Nothing was checked.",
              ("Please forward it again in an hour.",
               "Until then, don't click, reply or pay.")),
    LIMIT: ("You've used today's email checks", "This one was not checked.",
            ("You can send more tomorrow, or sign in free on our website to keep checking.",
             "Until then, don't click, reply or pay.")),
}


def for_help(kind: str) -> tuple[str, str]:
    headline, lead, steps = _HELP[kind]
    return _render(headline, "neutral", lead, [("What to do", list(steps))])


# --------------------------------------------------------------------------
# The subject
# --------------------------------------------------------------------------

_NUMBER = re.compile(r"(?:\d[ ().-]{0,2}){7}")


def subject(theirs: str) -> str:
    """Their subject with "Re:" in front, which keeps the answer in the same
    conversation. Not when it holds a link, an address or a number to call."""
    words = " ".join("".join(c if c.isprintable() else " " for c in theirs).split())
    if (not words or len(words) > 200 or "@" in words or "://" in words or URL_RE.search(words)
            or BARE_LINK_RE.search(words) or _NUMBER.search(words)):
        return "Re: the message you sent us"
    return words if re.match(r"re\s*:", words, re.I) else f"Re: {words}"

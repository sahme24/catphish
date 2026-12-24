"""Sandboxed link detonation: open a URL in a throwaway headless browser and
report what the landing page actually does.

Everything here is observation, not judgement-by-keyword. A login form is not
suspicious on its own -- real banks have login forms. What's suspicious is a
credential form somewhere the link didn't claim to go, or served over plain
HTTP, or on a throwaway TLD. The scoring below only fires on those
*combinations*, so a legitimate sign-in page scores zero.

Playwright only runs in the isolated browser worker. A missing or unreachable
worker never causes a browser launch inside the application.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import re
import secrets
import time
from contextlib import AsyncExitStack, asynccontextmanager

from . import browser_rpc, clickfix, copied_page, link_notes, profiles
from .auth import URGENCY_PHRASES
from .models import BAD, INFO, OK, WARN, ChainNode, Finding, tidy
from .privacy import is_sensitive_link, refuse_sensitive
from .proxy import ProxyConfig, redact
from .public_net import public_address
from .redirects import PRIVATE, host_problem
from .urlscan import (
    SOCIAL_SITES, SUSPICIOUS_TLDS, _registered_domain, _safe_urlparse, is_legit_brand_domain,
)

logger = logging.getLogger(__name__)

_PLAYWRIGHT_AVAILABLE = False
try:
    from playwright.async_api import Error as PlaywrightError
    from playwright.async_api import TimeoutError as PlaywrightTimeout
    from playwright.async_api import async_playwright
    _PLAYWRIGHT_AVAILABLE = True
except ImportError:  # pragma: no cover - depends on the deployment image
    PlaywrightError = PlaywrightTimeout = Exception

# The browser identity (User-Agent, screen, touch, language, time zone) comes
# from a visit profile in profiles.py: many phishing kits serve a blank decoy
# page to anything that looks like automation or like a desktop when they
# target phones, which would make every scan look clean.

# The app calls the worker over a Unix socket. There is no app-side launch
# fallback. The worker has no external network interface and uses a separate
# public-only gateway for every TCP connection.
_WORKER_SOCKET = os.environ.get("REPORTIT_BROWSER_SOCKET", "")
_WORKER = os.environ.get("REPORTIT_BROWSER_ROLE") == "worker"
_LAUNCH_ARGS = ["--disable-dev-shm-usage", "--disable-gpu", "--mute-audio",
                "--disable-blink-features=AutomationControlled", "--disable-blink-features=SharedWorker",
                f"--user-agent={profiles.DESKTOP.user_agent}"]


# Form fields that mean "this page is collecting credentials or payment data".
# They count anywhere in a name, so "userPassword1" and "pinVerification" do.
_CREDENTIAL_FIELDS = ("password", "passwd", "pwd", "cvv", "cvc", "cccsc", "card", "cardnumber", "ccnumber", "ssn",
                      "sin", "socialsecurity", "socialinsurance", "iban", "routing", "accountnumber", "pin", "otp",
                      "onetimecode", "mfa", "2fa")
# What an ordinary name can have that only looks like one of those. Taken out
# first, while "-", "_" and capitals still show where a word starts and ends, so
# only a whole word goes and never a piece of a real one.
_ORDINARY = "|".join((
    r"(?<![a-z])in(?=[a-z]{2})",    # the start of a word: "news-input"
    r"[ps]ing(?!\p{L})",            # the end of one: "shipping", "missing"
    r"(?<![a-z])(?:address|access|class|process|business|single|since|opinion|spinner|pinterest|magasin)(?![a-z])",
    # A random id can have a "2fa" in it.
    r"(?<![a-z0-9])(?:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|(?!2fa)[0-9a-f]{20,})(?![a-z0-9])"))


# The same for the copied-page check, which reads each box on its own.
_NAMED_FIELDS = ("password", "passwd", "pwd", "cvv", "cvc", "card",
                 "cardnumber", "ssn", "sin", "socialsecurity", "iban",
                 "routing", "accountnumber", "pin", "otp", "mfa", "2fa")


# A short code may also be joined to one of these words ("otpcode",
# "creditcard", "userpin"). Anything else around it makes another word.
_CODE_BEFORE = ("credit", "debit", "gift", "user", "new", "old", "confirm", "current", "my",
                "cc", "sms", "email", "mobile", "card", "bank", "atm", "last4", "m", "t", "i")
_CODE_AFTER = ("code", "num", "number", "no", "nr", "digits", "input", "field", "value",
               "holder", "holdername")


def _short_code_in(code: str, token: str) -> bool:
    if token == code:
        return True
    if token.startswith(code) and token[len(code):] in _CODE_AFTER:
        return True
    return token.endswith(code) and token[:-len(code)] in _CODE_BEFORE


def _credential_names(attrs: list) -> set:
    """For the copied-page check: which of _NAMED_FIELDS one input's type, name, id, placeholder
    and autocomplete values point to. Kits routinely use type="text" with a
    name of "passwd" to dodge scanners.

    Longer names are found anywhere in the lowercased text ("newpassword",
    "accountNumber"). Short codes ("pin", "sin", "ssn") must be a word of
    their own, camelCase split ("PINCode", "otp-code"), or joined to a
    word from _CODE_BEFORE or _CODE_AFTER, so "shipping", "opinion" and
    "business" are not taken for them."""
    plain = [str(v).lower() for v in attrs]
    fields = {"password"} if "password" in plain else set()
    blob = " ".join(plain).replace("-", "").replace("_", "")
    split = " ".join(re.sub(r"([a-z0-9])([A-Z])|([A-Z])([A-Z][a-z])", r"\1\3 \2\4", str(v))
                     for v in attrs).lower()
    tokens = {t.rstrip("0123456789") or t for t in re.split(r"[^a-z0-9]+", split) if t}
    for name in _NAMED_FIELDS:
        if len(name) > 4:
            if name in blob:
                fields.add(name)
        elif any(_short_code_in(name, token) for token in tokens):
            fields.add(name)
    return fields


def _collects_credentials(inputs: list) -> bool:
    return any(_credential_names(attrs) for attrs in inputs)


# Console text that indicates deliberately obfuscated payloads.
_OBFUSCATION_MARKERS = ("eval(", "unescape(", "atob(", "fromcharcode",
                        "document.write(")


# Set REPORTIT_SANDBOX=off to keep the server from ever opening a link.
_ENABLED = os.environ.get("REPORTIT_SANDBOX", "on").lower() not in (
    "off", "0", "false", "no")

# Input types a person doesn't type into or pick from.
_NOT_TYPED_IN = frozenset({"hidden", "submit", "button", "reset", "image"})

# Deadlines for the steps of a browser session that have none of their own. A
# renderer starved of memory on a small box stops answering, and calls such as
# closing its context then wait indefinitely, so one stuck link holds the whole
# scan. Measured on the production VM: a batch that normally takes 20s
# occasionally went silent for minutes with nothing in the log.
_START_S = 25          # starting the driver and launching the browser
_CLEANUP_S = 5         # closing a context, the browser, or the driver
_OBSERVE_S = 10        # reading the loaded page
_WORDS_S = 5           # of which: waiting for its words
_STEPS_S = 3           # and looking for "paste this command" steps
_EMPTY_S = 3           # longer for a page that is still empty
_COPY_S = 2            # and reading forms, files and logos for copied-page signs
_ASKED_HOPS = 10       # visits to personal-looking addresses one "open it anyway" may make
_LINK_GRACE_S = 20     # on top of the page timeout: settle, observe, screenshot
_PICTURE_S = 8         # taking the picture, and
_BOXES_S = 3           # of which: with the boxes that ask for a secret on it
_MAX_TEXT = 2000       # any one thing we write down; a page can make its address far longer
# Files that never change what we read on a page, and weigh a small server down.
_NOT_NEEDED = ("media", "font")


async def _bounded(awaitable, seconds, what):
    """Wait for an awaitable, but give up after `seconds`.

    Returns its result, or None when it timed out or raised. Meant for
    cleanup, where a failure should be logged and walked past rather than
    allowed to hang or abort the scan.
    """
    try:
        return await asyncio.wait_for(awaitable, timeout=seconds)
    except asyncio.TimeoutError:
        logger.warning("%s did not finish within %ss; abandoning it", what, seconds)
    except Exception as e:
        logger.warning("%s failed (%s)", what, type(e).__name__)
    return None


async def acquire_within(gate, seconds):
    """Take a slot from an asyncio.Semaphore, waiting at most `seconds`.

    Returns True when a slot was taken (the caller must release it) and False
    when none became free in time. Used to let only one batch of links open
    at a time: two Chromium instances at once do not fit on the production VM.
    """
    if type(gate) is not asyncio.Semaphore:
        raise ValueError("gate must be an asyncio.Semaphore, got " + type(gate).__name__)
    if type(seconds) is not int and type(seconds) is not float:
        raise ValueError("seconds must be a number, got " + repr(seconds))
    if seconds < 0:
        raise ValueError("seconds must not be negative, got " + repr(seconds))
    try:
        await asyncio.wait_for(gate.acquire(), timeout=seconds)
        return True
    except asyncio.TimeoutError:
        return False


def is_available() -> bool:
    """Whether this process is configured for a browser stage."""
    return _ENABLED and (bool(_WORKER_SOCKET) or (_WORKER and _PLAYWRIGHT_AVAILABLE))


# Less text than this is an empty page (cloaking.py draws the same line).
_BLANK_TEXT_CHARS = 40
_ERROR_TITLE = re.compile(
    r"\s*(access denied|forbidden|(page )?not found|(error |http )[45]\d\d\b"
    r"|[45]\d\d(\s*$|\s*[-:|]|\s+(error|forbidden|not found|unauthorized|bad request"
    r"|internal server error|service unavailable|bad gateway|gone|too many requests)\b))", re.I)


def _not_shown(result: dict) -> str:
    """Why the page that loaded isn't what the link leads to, or "" when it is.

    A website often answers a visitor it doesn't want with an error page or an
    empty one. Finding nothing bad on those says nothing about the link.
    """
    if result["has_password_field"] or result["credential_fields"] or result["run_command"]:
        return ""    # something to judge, whatever the page calls itself
    if (result["status"] or 0) >= 400:
        return f"the site answered with an error page ({result['status']})"
    if _ERROR_TITLE.match(result["title"]):
        return "the site answered with an error page"
    if (result["text_length"] or 0) < _BLANK_TEXT_CHARS:
        return "opened, but there was nothing we could read"
    return ""


def detect_bot_challenge(title: str, body_text: str) -> str:
    """Detect Cloudflare / Turnstile / anti-bot interstitial pages.

    Returns a short reason when the loaded page appears to be an anti-bot
    challenge rather than the real destination, or "" otherwise.
    """
    t = (title or "").lower()
    b = (body_text or "").lower()
    combined = t + "\n" + b

    if "just a moment" in t:
        return "Cloudflare browser check"

    markers = (
        ("attention required! | cloudflare", "Cloudflare interstitial"),
        ("cf-browser-verification", "Cloudflare browser verification"),
        ("verify you are human", "human verification challenge"),
        ("checking your browser", "browser verification challenge"),
        ("ddos-guard", "DDoS-Guard interstitial"),
        ("enable javascript and cookies to continue", "JS/cookie challenge"),
    )
    for phrase, reason in markers:
        if phrase in combined:
            return reason
    if "cloudflare" in combined and "ray id" in combined:
        return "Cloudflare challenge page"
    return ""


def _blank_result() -> dict:
    return {
        "url": "",
        "final_url": "",
        "title": "",
        "screenshot": None,
        # Where on that picture the page asks for a secret (trick.py): at most
        # four {"kind", "box": [left, top, width, height]}, in fractions of it.
        "traps": [],
        "landed_on": "",
        "cross_domain": False,
        "insecure": False,
        "has_password_field": False,
        "credential_fields": [],
        # Visible fields a person could type into or pick from, of any kind.
        "input_count": 0,
        "iframe_count": 0,
        # Of those fields, the search boxes. Frames with room to show
        # something, or None when the page wasn't read that far.
        "search_field_count": 0,
        "sized_iframe_count": None,
        "urgent_text": "",
        "bot_blocked": False,
        "bot_challenge_reason": "",
        # "likely" or "maybe" when the page asks visitors to paste and run a
        # command (clickfix.py). Only the level: never the command.
        "run_command": "",
        # The page opened, but it had no words we could read or was only an
        # error page, so finding nothing on it means nothing.
        "unread": False,
        "redirects": [],
        "third_party_hosts": [],
        "console_errors": [],
        "observations": [],
        "threat_level": "none",
        "threat_signals": [],
        "blocked_hosts": [],
        "error": "",
        # Who the browser pretended to be, and whether it went through the
        # residential proxy. Shown so a result can be read in context.
        "profile": "",
        "via_proxy": False,
        # HTTP status of the page itself and how much text it had, for the
        # cloaking comparison (cloaking.py). None when never measured.
        "status": None,
        "text_length": None,
        # What a second visit as a different visitor saw, when there was
        # time for one (see cloaking.second_look_summary).
        "second_look": None,
        # Copied-page checks (copied_page.py). Where each form that asks for
        # credentials sends them: "" is the page's own site, otherwise
        # another host or "javascript:", "about:", "data:", "mailto:".
        "form_targets": [],
        # How many pictures, icons, styles and scripts the page loaded, and
        # which of them ("kind host") came from a brand's real site.
        "asset_count": 0,
        "brand_assets": [],
        # Brands the tab title or a logo names ("title paypal", "logo paypal").
        "brand_named": [],
        # "right_click", "status_bar", "popup"
        "inspection_tricks": [],
        # The copied-page signs that counted, in plain words.
        "copied_signs": [],
        # A plain sentence shown when the link stopped at a sign-in page or
        # didn't open (link_notes.py).
        "note": "",
    }


def skipped_result(url: str, domain: str, reason: str = "skipped") -> dict:
    """The result for a link whose page we have nothing from. It is a real
    result rather than silence, so the person sees "not opened" instead of
    assuming every link in their email was checked.

    reason  "skipped"      ran out of time, or the server was busy
            "unavailable"  the browser itself could not be used
            "timeout"      it had its time and the page still wasn't done
    """
    if type(url) is not str:
        raise ValueError("url must be a str, got " + type(url).__name__)
    if type(domain) is not str:
        raise ValueError("domain must be a str, got " + type(domain).__name__)
    if reason not in ("skipped", "unavailable", "timeout"):
        raise ValueError("reason must be 'skipped', 'unavailable' or 'timeout', got "
                         + repr(reason))
    result = _blank_result()
    result["url"] = url
    result["landed_on"] = domain
    result["error"] = reason
    return result


async def run_with_budget(jobs, concurrency, budget_s, on_done=None):
    """Run async jobs a few at a time, and stop waiting once the budget is spent.

    Without a total limit, N slow links cost N times the per-link timeout, and
    the person watching a phone screen has long since left. A per-link timeout
    bounds one link; this bounds the whole batch.

    jobs        a list of zero-argument async functions
    concurrency how many may run at once
    budget_s    seconds after which unfinished jobs are cancelled
    on_done     optional async function called as on_done(index, value) when a
                job finishes; returning False stops everything

    Returns (finished, skipped, aborted):
      finished  indexes of the jobs that completed, in completion order
      skipped   indexes of jobs cancelled or never started (budget spent, or
                on_done asked to stop)
      aborted   True when on_done asked to stop
    A job that raises is logged and appears in neither list.
    """
    if type(jobs) is not list:
        raise ValueError("jobs must be a list, got " + type(jobs).__name__)
    if type(concurrency) is not int or concurrency < 1:
        raise ValueError("concurrency must be a whole number of at least 1, got "
                         + repr(concurrency))
    if type(budget_s) is not int and type(budget_s) is not float:
        raise ValueError("budget_s must be a number of seconds, got " + repr(budget_s))
    if budget_s <= 0:
        raise ValueError("budget_s must be greater than 0, got " + repr(budget_s))

    loop = asyncio.get_running_loop()
    deadline = loop.time() + budget_s
    limiter = asyncio.Semaphore(concurrency)

    async def guarded(index):
        # The slot is taken inside the task, so a task still waiting for one
        # holds nothing and cancels instantly.
        async with limiter:
            return await jobs[index]()

    index_of = {}
    pending = set()
    for index in range(len(jobs)):
        task = asyncio.ensure_future(guarded(index))
        index_of[task] = index
        pending.add(task)

    finished = []
    aborted = False
    try:
        while len(pending) > 0 and not aborted:
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            done, pending = await asyncio.wait(
                pending, timeout=remaining, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                index = index_of[task]
                if task.exception() is not None:
                    logger.warning("job %d failed: %s", index, task.exception())
                    continue
                finished.append(index)
                if on_done is not None and not aborted:
                    keep_going = await on_done(index, task.result())
                    if keep_going is False:
                        aborted = True
    finally:
        # Also when the whole batch is cancelled because the person left.
        skipped = sorted(index_of[task] for task in pending)
        for task in pending:
            task.cancel()
        if len(pending) > 0:
            # Wait for the cancellations to land so each page closes its browser
            # context before the shared browser is shut down underneath it.
            await asyncio.gather(*pending, return_exceptions=True)
    return finished, skipped, aborted


# What we want to know about a loaded page, in three questions. A busy page on a
# small server takes seconds to answer each, so there isn't one for every field.
# The page can't change the answers: this runs in a world of its own, and gets
# each value the long way round, because a field with the name "body" or
# "shadowRoot" takes the place of the real one. All it can do is be huge, so
# whatever takes longer on a bigger page has a limit.
_READ = """((question, fields, ordinary, phrases, skip) => {
  const reader = (type, name) => {
    const get = Object.getOwnPropertyDescriptor(type.prototype, name).get;
    return node => node && get.call(node);
  };
  const get = (name, type = Document, node = document) => reader(type, name)(node) || "";
  const tagOf = reader(Element, "localName"), shadowOf = reader(Element, "shadowRoot");
  const valueOf = (node, name) => Element.prototype.getAttribute.call(node, name) || "";
  const walk = (root, what) => Document.prototype.createTreeWalker.call(document, root, what);
  const start = performance.now(), late = ms => performance.now() - start > ms;
  // The start and the end: what we look for can come after a long pile of junk.
  const ends = text => text.length > 3e5 ? text.slice(0, 2e5) + " " + text.slice(-99999) : text;

  if (question === "words") {
    // A drawing (SVG) has no body of its own, but can have one inside.
    const body = get("body") || Document.prototype.querySelector.call(document, "body") || get("documentElement");
    const text = body instanceof HTMLElement ? get("innerText", HTMLElement, body) : get("textContent", Node, body);
    const lower = text.toLowerCase();
    // Boxes a person can see and type into or pick from, of any kind. The page is
    // laid out by now, so asking which are shown costs little.
    const counting = performance.now(), roots = [document];
    const shown = el => {
      const box = Element.prototype.getBoundingClientRect.call(el);
      return box.width > 0 && box.height > 0 && getComputedStyle(el).visibility === "visible"
        && Element.prototype.checkVisibility.call(el, {visibilityProperty: true});
    };
    // Search boxes and frames with room to show something are counted too,
    // for the note on a page that isn't there (link_notes.py).
    // "typed" for a search field, "wrapped" for a text box in a search area.
    const searching = el => {
      if (tagOf(el) !== "input") return "";
      const type = valueOf(el, "type").toLowerCase();
      if (type === "search") return "typed";
      return (type === "" || type === "text")
        && Element.prototype.closest.call(el, "search, [role=search i]") ? "wrapped" : "";
    };
    const roomy = el => ["width", "height"].every(side => getComputedStyle(el)[side] !== "0px");
    let count = 0, typed = 0, wrapped = 0, frames = 0, over = false;
    for (const root of roots) {
      const all = walk(root, 1);
      for (let el, n = 0; !over && (el = all.nextNode()); over = ++n % 1000 === 0 && performance.now() - counting > 1000) {
        const tag = tagOf(el), shadow = shadowOf(el);
        if (shadow) roots.push(shadow);
        if (tag === "iframe" || tag === "frame") {
          if (roomy(el)) frames++;
          continue;
        }
        if (tag !== "textarea" && tag !== "select" && (tag !== "input" || skip.includes(valueOf(el, "type").toLowerCase() || "text"))) continue;
        if (shown(el)) {
          count++;
          const kind = searching(el);
          if (kind === "typed") typed++;
          else if (kind === "wrapped") wrapped++;
        }
      }
    }
    return {text: ends(text), urgent: phrases.find(phrase => lower.includes(phrase)) || "", fields: count,
            searches: typed + Math.min(wrapped, 1), sized_frames: over ? null : frames};
  }

  if (question === "source") {
    // What outerHTML gives, put together here: that can't stop halfway, and one
    // hidden block of text can make it run for minutes.
    const typeOf = reader(Node, "nodeType"), parentOf = reader(Node, "parentElement");
    const beforeOf = reader(Node, "previousSibling"), textOf = reader(CharacterData, "data");
    const contentOf = reader(HTMLTemplateElement, "content");
    const plain = text => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    const code = /^(script|style|xmp|iframe|noembed|noframes|plaintext|noscript)$/;
    const what = 1 + 4 + 8 + 128;    // elements, text, and comments
    const walks = [walk(document, what)];
    let html = "";
    const add = piece => { html = html.length < 1e6 ? html + piece : ends(html + piece); };
    while (walks.length && !late(2000)) {
      const node = walks[walks.length - 1].nextNode();
      if (!node) {
        walks.pop();
      } else if (typeOf(node) === 8) {
        add(`<!--${ends(textOf(node))}-->`);
      } else if (typeOf(node) !== 1) {
        const before = beforeOf(node), gap = before && typeOf(before) !== 3 ? "</>" : "", text = ends(textOf(node));
        if (gap || text) add(gap + (code.test(tagOf(parentOf(node))) ? text : plain(text)));
      } else {
        add("<" + tagOf(node));
        for (const name of Element.prototype.getAttributeNames.call(node)) {
          if (late(2000)) break;
          add(` ${name}="${plain(ends(valueOf(node, name))).replace(/"/g, "&quot;")}"`);
        }
        add(">");
        const inside = shadowOf(node) || node instanceof HTMLTemplateElement && contentOf(node);
        if (inside) walks.push(walk(inside, what));
      }
    }
    return walks.length ? {html: ends(html), cut: true} : {html: ends(html)};
  }

  const asks = new Set(), words = RegExp(ordinary, "gu"), trees = [document];
  let frames = 0, cut = false;
  for (const tree of trees) {
    if (tree !== document && (cut ||= late(4000))) break;
    const find = (tree === document ? Document : DocumentFragment).prototype.querySelectorAll.bind(tree);
    frames += find("iframe, frame").length;
    if (find("input[type=password i]").length) asks.add("password");
    // The type plus the names, since kits routinely use type="text" with a
    // name of "passwd" to dodge scanners. Hidden ones count too: behind a fake
    // PIN pad made of buttons there is one.
    for (const el of find("input")) {
      if (cut = late(4000)) break;
      for (const name of ["type", "name", "id", "placeholder", "autocomplete"]) {
        const said = valueOf(el, name).slice(0, 1e4).replace(/([a-z])([A-Z])/g, "$1-$2").toLowerCase();
        const bare = said.replace(words, " ").replace(/[-_]+/g, ""), joined = said.replace(/[^a-z0-9]+/g, "");
        for (const field of fields)
          if (bare.includes(field) || field.length > 7 && joined.includes(field)) asks.add(field);
      }
    }
    const all = walk(tree, 1);
    for (let el, n = 0; !cut && (el = all.nextNode()); cut = ++n % 1000 === 0 && late(4000)) {
      const shadow = shadowOf(el);
      if (shadow) trees.push(shadow);
    }
  }
  // It may be another page than the last time, so nothing is kept from that one.
  return {title: get("title").slice(0, 300), asks: [...asks], frames, cut, html: null, text: null, urgent: "", fields: 0,
          searches: 0, sized_frames: null};
})"""


async def _ask(page, note) -> None:
    """Put the questions of _READ to the page and hand each answer to `note`.

    They go out together, so a busy page is interrupted once, but each stands on
    its own. The words come last, with a limit on this side: the page has to be
    laid out for them, and nothing can stop that halfway."""
    cdp = await page.context.new_cdp_session(page)
    try:
        await _put_questions(cdp, note)
    finally:
        _let_go(cdp)


def _let_go(cdp) -> None:
    """Close a reading session without waiting for it: a busy page must not cost
    us what we read. A page that never lets go closes it when it closes."""
    def done(task: asyncio.Task) -> None:
        if not task.cancelled():
            task.exception()    # the page is gone, and its sessions with it
    try:
        closing = cdp.detach()
    except Exception:
        return
    try:
        asyncio.ensure_future(closing).add_done_callback(done)
    except Exception:
        if asyncio.iscoroutine(closing):
            closing.close()


async def _put_questions(cdp, note) -> None:
    tree = await cdp.send("Page.getFrameTree")
    world = await cdp.send("Page.createIsolatedWorld", {"frameId": tree["frameTree"]["frame"]["id"]})
    lists = ", ".join(map(json.dumps, (_CREDENTIAL_FIELDS, _ORDINARY, URGENCY_PHRASES, sorted(_NOT_TYPED_IN))))

    async def put(question: str) -> None:
        try:
            answer = await cdp.send("Runtime.evaluate", {
                "expression": f'{_READ}("{question}", {lists})',
                "contextId": world["executionContextId"],
                "returnByValue": True, "timeout": 1000 * _WORDS_S})
            note(answer["result"]["value"])
        except Exception as e:    # too much for it, or on its way to another page
            logger.debug("reading the %s failed (%s)", question, type(e).__name__)

    asked = [asyncio.ensure_future(put(question)) for question in ("boxes", "source", "words")]
    try:
        await asyncio.gather(*asked[:2])
        await asyncio.wait(asked[2:], timeout=_WORDS_S)
    finally:
        for task in asked:
            task.cancel()


async def _asks_to_run_command(page, shown: str, html: str, copies: list, note) -> None:
    """Find the clickfix level for the page and the first few frames in it, and
    `note` it after each one, so running out of time keeps what was found.
    Nothing is clicked: the page's HTML shows steps and copy code that wait for a
    click. `copies` has one entry for each time the page filled the clipboard,
    True when the text looked like a command."""
    level = clickfix.NONE
    for number, frame in enumerate(page.frames[:5]):
        text, markup = shown, html
        if number > 0:
            try:
                text = await frame.inner_text("body", timeout=500)
            except Exception:
                continue    # a frame that is gone or empty
            try:
                markup = await asyncio.wait_for(frame.content(), timeout=1)
            except Exception:
                markup = ""   # the words in it still count
        found = await asyncio.to_thread(
            clickfix.assess_page, text, markup, bool(copies), any(copies))
        level = clickfix.stronger(level, found)
        note({"run_command": level})
        if found == clickfix.LIKELY:
            return


async def _observe_page(page, copies=(), out: dict | None = None) -> dict:
    """Read the loaded page. Pure observation -- no scoring here. Everything is
    written to `out` as it is learned, so a page that stops answering halfway
    keeps what was already seen."""
    out = {} if out is None else out
    # None until we have the answer. A page without boxes or words is not the same
    # as one that never told us.
    seen: dict = {"title": "", "asks": None, "frames": 0, "cut": False, "html": None, "text": None, "urgent": "",
                  "fields": 0, "searches": 0, "sized_frames": None, "run_command": None}

    def note(answer: dict) -> None:
        seen.update(answer)
        asks, text = seen["asks"] or [], seen["text"]
        # A fake human check uses the same words as a real one. The steps give it
        # away, and then the page was seen, not blocked.
        challenge = "" if seen["run_command"] else detect_bot_challenge(seen["title"], text or "")
        out.update({
            "title": seen["title"],
            "has_password_field": not {"password", "passwd", "pwd"}.isdisjoint(asks),
            "credential_fields": sorted(asks),
            "input_count": seen["fields"],
            "iframe_count": seen["frames"],
            "search_field_count": seen["searches"],
            "sized_iframe_count": seen["sized_frames"],
            "urgent_text": seen["urgent"],
            "text_length": None if text is None else len(text.strip()),
            "run_command": seen["run_command"] or clickfix.NONE,
            "bot_blocked": bool(challenge),
            "bot_challenge_reason": challenge,
            # Not fully read, so finding nothing on it means nothing.
            "unread": seen["cut"] or None in (seen["asks"], seen["html"], text, seen["run_command"]),
        })

    # A page that is still empty gets a little longer. Many are put together by
    # their scripts, and some first check that the visitor runs them. One that
    # asks for a secret has shown enough, and might take it back.
    deadline = time.monotonic() + _EMPTY_S
    while True:
        note({"asks": None})    # it may be another page by now
        try:
            await _ask(page, note)
        except Exception as e:    # on its way to another page
            logger.debug("reading page failed (%s)", type(e).__name__)
        if (seen["asks"] or seen["asks"] is not None and (out["text_length"] or 0) >= _BLANK_TEXT_CHARS
                or time.monotonic() >= deadline):
            break
        await asyncio.sleep(0.5)

    async def steps() -> None:
        try:
            await asyncio.wait_for(_asks_to_run_command(
                page, (seen["text"] or "").lower(), seen["html"] or "", list(copies), note), timeout=_STEPS_S)
        except Exception as e:
            logger.debug("command check failed (%s)", type(e).__name__)

    async def copied() -> None:
        # Copied-page facts: where sign-in forms send, which files come from a
        # brand's real site, what the logo says. One read-only script call.
        try:
            raw = await asyncio.wait_for(page.evaluate(copied_page.PAGE_SCRIPT), timeout=_COPY_S)
            out.update(copied_page.read_page(raw, out["title"], page.url, _collects_credentials))
        except Exception as e:
            logger.debug("copied-page check failed (%s)", type(e).__name__)

    # Side by side, so a slow page can't leave one of them no time.
    await asyncio.gather(steps(), copied())
    return out


# Finds the boxes that ask for a secret and says which part of the page to take
# a picture of, so that the first of them is on it. Runs in a world of its own,
# like _READ, and reaches everything the same long way round. It only scrolls.
#   look   find the boxes, scroll to where the picture is taken, and return
#          {clip, view, boxes}, or null when there is nothing to show
#   again  where the same boxes are now, and how far they moved in between
#   back   scroll back to where the page was
_BOXES = r"""((step, limit, below, until) => {
  const reader = (type, name) => {
    const get = Object.getOwnPropertyDescriptor(type.prototype, name).get;
    return node => node && get.call(node);
  };
  const tagOf = reader(Element, "localName"), shadowOf = reader(Element, "shadowRoot");
  const parentOf = reader(Node, "parentNode"), slotOf = reader(Element, "assignedSlot"), hostOf = reader(ShadowRoot, "host");
  const labelsOf = reader(HTMLInputElement, "labels"), textOf = reader(Node, "textContent");
  const rectOf = el => Element.prototype.getBoundingClientRect.call(el);
  const valueOf = (el, name) => (Element.prototype.getAttribute.call(el, name) || "").slice(0, 300);
  const root = reader(Document, "documentElement")(document), view = visualViewport;
  const late = () => Date.now() > until;
  const up = el => {
    const parent = el instanceof Element && slotOf(el) || parentOf(el);
    return parent instanceof ShadowRoot ? hostOf(parent) : parent instanceof Element ? parent : null;
  };
  const go = (x, y) => window.scrollTo({left: x, top: y, behavior: "instant"});
  // In the page's own measure, wherever it is scrolled to.
  const placeOf = el => {
    const r = rectOf(el);
    return [r.x + scrollX, r.y + scrollY, r.width, r.height];
  };

  // Whether a person sees this box where the page is scrolled to now: big enough,
  // not see-through, on the screen, and with nothing lying over it.
  const hit = (x, y) => {
    let el = Document.prototype.elementFromPoint.call(document, x, y);
    for (let inner; el && (inner = shadowOf(el)); ) {
      const next = ShadowRoot.prototype.elementFromPoint.call(inner, x, y);
      if (!next || next === el) break;
      el = next;
    }
    return el;
  };
  const shown = el => {
    const r = rectOf(el);
    if (r.width < 40 || r.height < 14) return false;
    if (!Element.prototype.checkVisibility.call(el, {visibilityProperty: true, opacityProperty: true})) return false;
    let opacity = 1;
    for (let node = el; node; node = up(node)) opacity *= parseFloat(getComputedStyle(node).opacity);
    return opacity > 0.2;
  };
  const uncovered = el => {
    const r = rectOf(el), near = [up(el), up(el) && up(up(el))];
    let seen = 0;
    for (const [x, y] of [[.5, .5], [.25, .3], [.75, .3], [.25, .7], [.75, .7]]) {
      const at = [r.x + r.width * x, r.y + r.height * y];
      if (at[0] < view.offsetLeft || at[0] >= view.offsetLeft + view.width
          || at[1] < view.offsetTop || at[1] >= view.offsetTop + view.height) continue;
      const over = hit(...at);
      if (!over) continue;
      if (over === el) { seen++; continue; }
      // A label or a small picture inside the box's own frame hides nothing.
      const o = rectOf(over);
      if (near.some(node => node && node !== root && Node.prototype.contains.call(node, over))
          && o.width * o.height <= r.width * r.height * 1.2) seen++;
    }
    return seen >= 3;
  };

  // On a page wider than the phone, bringing a box into view can also move the
  // screen about inside the page, and scrollTo never puts that back.
  const home = (was, y) => {
    for (const [el, x, y] of was.inner) Element.prototype.scrollTo.call(el, {left: x, top: y, behavior: "instant"});
    if (Math.abs(view.offsetTop - was.top) > 0.5 || Math.abs(view.offsetLeft - was.left) > 0.5) {
      go(was.x, 0);
      Element.prototype.scrollIntoView.call(root, {block: "start", inline: "start", behavior: "instant"});
    }
    go(was.x, y);
  };
  if (globalThis.was && step !== "again") {
    home(globalThis.was, globalThis.was.y);
    globalThis.was = null;
  }
  if (step === "back") return true;
  if (step === "again") {
    const kept = globalThis.kept;
    kept.on = false;
    return {moved: innerWidth === kept.across ? kept.moved() : 999, covered: kept.boxes.some(b => b.inView && !(shown(b.el) && uncovered(b.el)))};
  }
  if (late()) return null;

  const words = text => text.normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase().replace(/[^\p{L}\p{N}]+/gu, " ").trim();
  const skip = /^(hidden|submit|button|reset|image|checkbox|radio|file|range|color|search|date|month|week|time|datetime-local|url|email)$/;
  const says = {
    phrase: /\b(?:recovery|seed|backup|wallet) ?phrase\b|\bmnemonic\b|\b(?:recovery|seed|wallet) words?\b|\bwords separated by\b/,
    words: /\bsecret ?phrase\b|\b(?:12|18|24) ?words?\b/,    // of a wallet, or "tell us in 24 words or less"
    wallet: /\b(?:wallets?|crypto\w*|seed|metamask|ledger|trezor|coins?|token|blockchain)\b/,
    cvv: /\b(?:cvv2?|cvc2?|csc|cvn)\b|\bcard (?:security|verification) ?(?:code|number|value)?\b|\bcryptogramme\b/,
    security: /\bsecurity code\b|\bcode de securite\b|\bcodigo de seguridad\b/,
    ssn: /\bssn\b|\bsocial ?security\b/,
    sin: /\bsocial ?insurance\b|\bassurance sociale\b/,
    bank: /\biban\b|\bbank ?(?:account|acct)(?: ?(?:number|num|no))?\b/,
    account: /\b(?:account|acct) ?(?:number|num|no)\b/,
    code: /\botp\b|\bone ?time ?(?:pass ?)?(?:code|password|passcode|pin)\b|\b(?:sms|text message|2 ?fa|mfa|two ?factor|authenticator|log ?in|sign ?in) ?code\b/,
    someCode: /\b(?:verification|authentication|auth|confirmation) ?code\b|\bcode de verification\b|\bcodigo de verificacion\b/,
    sent: /\bsms|\btexted\b|\btext message\b|\bauthenticator\b|\b(?:sent|send|envoye|enviado|enviamos)\b.{0,60}\b(?:you|phone|mobile|cell|number|device|e ?mail|telephone|telefono)\b/,
    // "Security code sent to your phone", next to a box for a card.
    sentCode: /\bsms\b|\b(?:code|codigo)(?: \w+){0,3} (?:sent|texted|envoye|enviado)\b|\b(?:sent|texted|envoye|enviado|enviamos)(?: \w+){0,4} (?:code|codigo)\b/,
    card: /\bcard ?(?:number|num|no|nr)\b|\bcc ?(?:number|num|no)\b|\bnumero d[eou] (?:(?:la|votre|su|tu|seu) )?(?:carte|tarjeta|cartao)\b|\bkartennummer\b/,
    plainCard: /^card$|\b(?:credit|debit) ?card\b/,
    password: /\bpass ?word\b|\bpasswd\b|\bpwd\b|\bmot de passe\b|\bcontrasena\b|\bpasswort\b|\bsenha\b/,
    pin: /\bpin\b/,
    user: /\b(?:user ?name|user ?id|usuario|utilisateur|benutzer\w*|log ?in ?id|e ?mail|(?:customer|client) ?(?:number|num|no|id))\b/,
  };
  const otherCard = new RegExp("\\b(?:gift|loyalty|member|membership|rewards?|points|library|health|insurance|student|sim|id|identity|phone|fuel|transit|business|report|store) ?card\\b|"
    + "\\b(?:carte|tarjeta|cartao)(?: \\w{1,3}){0,2} (?:cadeau|fidelite|membres?|bibliotheque|sante|soleil|vitale|assurance|etudiante?|identite|sim|"
    + "regalo|fidelidad|socio|miembro|puntos|sanitaria|salud|biblioteca|estudiante|identidad|presente|fidelidade|saude|cidadao|estudante)\\b|"
    + "\\b(?:kunden|geschenk|gutschein|treue|punkte|mitglieds|bonus|payback|gesundheits|versicherten|bibliotheks|bucherei|studenten|sim) ?karten?(?: ?nummer)?\\b");
  const notNumber = /\b(?:name|nom|nombre|holder|titular|owner|expir\w*|exp|mm|yy|yyyy|month|year|date|valid|type|zip|postal)\b/;
  const membersNumber = /\b(?:member|membership|library|bibliotheque|loyalty|student|patient|employee|badge)\b/;
  const otherCode = new RegExp("\\b(?:promo|coupon|discount|referral|voucher|postal|post|zip|area|country|invite|gift|tracking|booking|"
    + "reservation|order|ticket|parcel|delivery|slip|school|student|class|company|corporate|agent|member|bar|product|sort)\\b");
  // Only a piece of a number, which says far less than all of it.
  const piece = new RegExp("\\b(?:first|last|final)(?: \\w+){0,2} (?:digits?|numbers?|characters?)\\b|\\b(?:first|last|final) ?(?:[1-9]|two|three|four|five|six)\\b|"
    + "\\b(?:[1-9]|deux|trois|quatre|cinq|six) (?:premiers|derniers)\\b|\\b(?:premiers|derniers) (?:[1-9]|deux|trois|quatre|cinq|six|chiffres)\\b|"
    + "\\b(?:ultim|primer|primeir|prim)[aeio]s?(?: \\w+)? (?:digitos?|cifras?|cifre|numeros?|numeri)\\b|\\b(?:letzten?|ersten?)(?: \\w+)? (?:ziffern|stellen|zahlen)\\b|"
    + "\\b(?:ending (?:in|with)|terminad[ao] e[nm]|terminant par|endet auf)\\b|\\b(?:ssn|sin|card) ?(?:4|last ?4?)\\b");
  // "Do you have a card? (yes/no)", "Describe it in 24 words".
  const question = /\byes no\b|\boui non\b|\bdo you have\b|\bavez vous\b/;
  const otherWords = /\bor (?:less|fewer)\b|\b(?:choose|create|greet|describe|tell us|about you|question|hint)\b/;
  // The letters in a picture that tell people from robots are no secret.
  const robot = /captcha|\brobot\b|\b(?:image|picture|img) ?code\b|\b(?:image|picture)\b.*\b(?:code|letters|characters)\b|\b(?:code|letters|characters)\b.*\b(?:image|picture)\b/;
  const toldBy = el => valueOf(el, "placeholder") + " " + valueOf(el, "aria-label") + " "
    + (tagOf(el) === "input" ? Array.from(labelsOf(el) || []).slice(0, 3).map(label => textOf(label).slice(0, 200)).join(" ") : "");
  const ownWords = el => words(valueOf(el, "name") + " " + valueOf(el, "id") + " " + toldBy(el));
  const kindOf = el => {
    const tag = tagOf(el), type = valueOf(el, "type").toLowerCase();
    if (tag === "input" && skip.test(type)) return "";
    const auto = valueOf(el, "autocomplete").toLowerCase().split(/\s+/), secret = type === "password";
    const names = words(valueOf(el, "name") + " " + valueOf(el, "id")), hint = valueOf(el, "placeholder"), told = toldBy(el);
    const said = names + " " + words(told);
    if ((says.phrase.test(said) && aboutWallet(said) || says.words.test(said) && says.wallet.test(said + " " + about)) && !otherWords.test(said)) return "phrase";
    if (tag !== "input" || question.test(said)) return "";
    if (auto.includes("cc-number")) return "card";
    if (auto.includes("cc-csc")) return "cvv";
    if (auto.some(token => token.startsWith("cc-"))) return "";
    if (says.cvv.test(said)) return "cvv";
    if (piece.test(said) || robot.test(said)) return "";
    const longest = parseInt(valueOf(el, "maxlength"));
    if (says.ssn.test(said)) return longest <= 4 ? "" : "ssn";
    if (says.sin.test(said) || /\bsin\b/.test(names) || /\bSIN\b/.test(told)) return longest <= 4 ? "" : "sin";
    if (says.bank.test(said) && !notNumber.test(said)) return "bank";
    if (!otherCode.test(said)) {
      if (says.code.test(said) || auto.includes("one-time-code") && !secret) return "code";
      if (says.someCode.test(said)) return "some code";
    }
    if (says.security.test(said)) return "security";
    if (!otherCard.test(said) && !membersNumber.test(words(told)) && !/\b(?:library|bibliotheque)\b/.test(about)) {
      if (says.card.test(said)) return "card";
      if (/^\s*(?:[\dx\u2022*#]{4}[ -]?){4}\s*$/i.test(hint)) return "card";
      if ((says.plainCard.test(names) || says.plainCard.test(words(told))) && !notNumber.test(said)) return "card";
    }
    // "UserName" in a box that shows dots.
    if (secret && says.user.test(said) && !/pass|pwd|psw|contrase|senha|clave|kennwort|parola|wachtwoord/.test(said)) return "";
    if (says.password.test(said)) return secret ? "password" : "called password";
    if (says.pin.test(said) && (secret || !/\bpin ?code\b|\b(?:postal|zip|area|address|city|state|map|delivery|shipping)\b/.test(said)
        || /\b(?:card|atm|bank|debit) ?pin\b/.test(said))) return "pin";
    if (says.account.test(said)) return "account";
    return secret && !(longest <= 4) ? "password" : "";    // three or four hidden digits could be anything
  };

  const about = words(reader(Document, "title")(document));
  let wallet = null;
  const aboutWallet = said => {
    const body = reader(Document, "body")(document);
    wallet ??= says.wallet.test(about + " " + words((body instanceof HTMLElement ? reader(HTMLElement, "innerText")(body) : "").slice(0, 1e5)));
    return wallet || says.wallet.test(said);
  };
  // The words around a box, as far up as they are still about it.
  const around = el => {
    let text = "";
    for (let node = up(el), n = 0; node && node !== root && n < 5; node = up(node), n++) {
      const more = textOf(node);
      if (more.length > 600) break;
      text = more;
    }
    return words(text);
  };
  const picture = Document.prototype.querySelector.call(document, "img[src*=captcha i], img[id*=captcha i], img[class*=captcha i], "
    + "img[alt*=captcha i], img[src*=verifycode i], canvas[id*=captcha i], canvas[class*=captcha i], svg[class*=captcha i]");

  // Every box with a name we know, also in parts of the page with a shadow root.
  const trees = [document], found = [];
  let aboutBank = false;
  for (const tree of trees) {
    const find = (tree === document ? Document : DocumentFragment).prototype.querySelectorAll.bind(tree);
    for (const el of find("input, textarea")) {
      if (late()) return null;
      const kind = kindOf(el);
      aboutBank ||= /\b(?:routing|transit|sort code|institution|aba|bsb|iban)\b/.test(words(valueOf(el, "name") + " "
        + valueOf(el, "id") + " " + valueOf(el, "placeholder")));
      const unclear = kind === "some code" || kind === "security", own = unclear ? ownWords(el) : "";
      if (kind) found.push({el, kind, own, said: unclear ? own + " " + around(el) : ""});
    }
    const all = Document.prototype.createTreeWalker.call(document, tree, 1);
    for (let el, n = 0; (el = all.nextNode()); ) {
      if (++n % 500 === 0 && late()) return null;
      const shadow = shadowOf(el);
      if (shadow) trees.push(shadow);
    }
  }
  const card = found.some(box => box.kind === "card"), dots = found.some(box => box.kind === "password" && shown(box.el));
  for (const box of found) {
    if (box.kind === "security") box.kind = card && !says.sentCode.test(box.own) ? "cvv" : "some code";
    // Only one that was sent to you. Most others are the letters in a picture, or the number on a ticket.
    if (box.kind === "some code") box.kind = !picture && says.sent.test(box.said) ? "code" : "";
    if (box.kind === "account") box.kind = aboutBank ? "bank" : "";
    if (box.kind === "called password") box.kind = dots ? "" : "password";    // the real one is next to it
  }
  let boxes = found.filter(box => box.kind && shown(box.el));
  if (!boxes.length) return null;

  // Boxes are looked at from the top of the page down.
  const was = globalThis.was = {x: scrollX, y: scrollY, left: view.offsetLeft, top: view.offsetTop, inner: []};
  go(was.x, 0);
  const high = view.height, tallest = Math.max(high, limit / view.scale), extra = below / view.scale;
  for (const box of boxes) box.at = placeOf(box.el);
  boxes = boxes.sort((a, b) => a.at[1] - b.at[1] || a.at[0] - b.at[0]).slice(0, 30);
  const inView = el => {
    const r = rectOf(el);
    return r.top >= view.offsetTop - 1 && r.bottom <= view.offsetTop + view.height + 1;
  };
  const bring = el => {
    const place = placeOf(el);
    go(was.x, place[1] - high * 0.6);
    if (inView(el) && uncovered(el)) return "page";
    // It may be in a part of the page that scrolls by itself.
    for (let node = up(el); node && node !== root; node = up(node)) {
      const style = getComputedStyle(node);
      if (/auto|scroll|hidden/.test(style.overflowX + style.overflowY) && !was.inner.some(([one]) => one === node))
        was.inner.push([node, reader(Element, "scrollLeft")(node), reader(Element, "scrollTop")(node), style.overflowY === "hidden"]);
    }
    Element.prototype.scrollIntoView.call(el, {block: "center", inline: "nearest", behavior: "instant"});
    // Only up and down, and only what a person can scroll too.
    for (const [node, x, y, fixed] of was.inner)
      Element.prototype.scrollTo.call(node, {left: x, top: fixed ? y : reader(Element, "scrollTop")(node), behavior: "instant"});
    go(was.x, scrollY);
    return inView(el) && uncovered(el) ? "part" : "";
  };
  const back = () => home(was, 0);
  // Chromium can't cut a piece out of a page that begins left of zero (a page
  // from right to left that is wider than the screen), so there it is one screen.
  // Below the first screen, or running over its edge with nothing lying there.
  const begins = ({el, at}) => at[1] >= high || at[1] < high - 4 && at[1] + at[3] > high
    && hit(at[0] - scrollX + at[2] / 2, view.offsetTop + (at[1] + high) / 2) === el;
  let first = null, way = "";
  for (const box of boxes) {
    if (late()) break;
    if (inView(box.el) && uncovered(box.el)) way = "top";
    else {
      way = bring(box.el);
      if (way !== "part") back();
      if (way === "page" && view.pageLeft >= 0 && box.at[1] + box.at[3] + extra <= tallest && begins(box)) way = "top";
    }
    if (way) { first = box; break; }
    back();
  }
  if (!first) { home(was, was.y); return null; }
  let height = high;
  if (way === "top") {
    const bottom = first.at[1] + first.at[3];
    if (bottom > high) height = Math.min(bottom + extra, Math.max(high, reader(Element, "scrollHeight")(root)), tallest);
    // The ones below the first screen have to be scrolled to before we can tell.
    for (const box of boxes)
      if (box !== first && !late()) {
        const inside = box.at[1] + box.at[3] <= height;
        box.seen = inside && (inView(box.el) ? uncovered(box.el) : box.at[1] >= high && bring(box.el) === "page");
        back();
      }
  } else {
    if (way === "page") bring(first.el);
    for (const box of boxes) box.seen = box !== first && inView(box.el) && uncovered(box.el);
  }
  first.seen = true;

  const left = view.pageLeft, top = view.pageTop, wide = view.width;
  if (way === "top" && top > 0.5) { home(was, was.y); return null; }
  const kinds = new Set(), kept = [], tidy = n => Math.round(n * 1e4) / 1e4;
  for (const box of boxes) {
    if (!box.seen || kinds.has(box.kind) || kept.length === 4) continue;
    const place = placeOf(box.el);
    const x1 = Math.max(place[0], left), x2 = Math.min(place[0] + place[2], left + wide);
    const y1 = Math.max(place[1], top), y2 = Math.min(place[1] + place[3], top + height);
    if (x2 - x1 < Math.max(40, place[2] * 0.6) || y2 - y1 < 14) continue;
    const a = tidy((x1 - left) / wide), b = tidy((y1 - top) / height);
    kinds.add(box.kind);
    kept.push({el: box.el, kind: box.kind, place, inView: inView(box.el),
      box: [a, b, tidy(Math.min((x2 - x1) / wide, 1 - a)), tidy(Math.min((y2 - y1) / height, 1 - b))]});
  }
  if (!kept.length) { home(was, was.y); return null; }
  kept.sort((a, b) => a.box[1] - b.box[1]);

  // Taking a picture gives the page a moment to move, so keep an eye on them.
  let most = 0;
  const across = innerWidth;
  const moved = () => {
    if (innerWidth === across)
      for (const {el, place} of kept) {
        const now = placeOf(el), shift = [view.pageLeft - left, view.pageTop - top];
        now.forEach((n, i) => { most = Math.max(most, Math.abs(n - place[i] - (shift[i] || 0))); });
      }
    return most * view.scale;
  };
  const state = globalThis.kept = {boxes: kept, moved, across, on: true};
  const watch = () => { if (state.on) { moved(); requestAnimationFrame(watch); } };
  requestAnimationFrame(watch);
  return {clip: left < 0 ? null : {x: left, y: top, width: wide, height}, scale: view.scale, tall: height > high + 0.5,
          boxes: kept.map(({kind, box}) => ({kind, box}))};
})"""
_TALLEST = {"mobile": 1500, "desktop": 1400}    # of a picture, in the screen's own pixels
_BELOW = 120        # how much of the page to show under the first box
_MOST_MOVED = 1.5   # further than this during the picture, and it is taken again


async def _circled(page, profile: profiles.VisitProfile) -> tuple[str, list] | None:
    """(picture, where on it the page asks for a secret), or None when there is
    no such box, or no picture that surely shows it in the right place."""
    until = time.time() + _BOXES_S
    cdp = await page.context.new_cdp_session(page)
    looked = good = False
    try:
        tree = await cdp.send("Page.getFrameTree")
        world = await cdp.send("Page.createIsolatedWorld", {"frameId": tree["frameTree"]["frame"]["id"]})

        async def ask(step: str):
            answer = await cdp.send("Runtime.evaluate", {
                "expression": f'{_BOXES}("{step}", {_TALLEST[profile.name]}, {_BELOW}, '
                              f"{int(min(until, time.time() + 1) * 1000)})",
                "contextId": world["executionContextId"], "returnByValue": True, "timeout": 1000})
            if "exceptionDetails" in answer:
                raise PlaywrightError("reading the boxes failed")
            return answer["result"].get("value")

        quality = 60
        try:
            for _ in range(3):
                plan = await ask("look")
                if plan is None:
                    return None
                if not looked:
                    # Chromium goes back to this session's own idea of the screen
                    # after a picture, so it has to be the one the page has.
                    await cdp.send("Emulation.setDeviceMetricsOverride", _screen(profile))
                    looked = True
                options = {"format": "jpeg", "quality": quality, "captureBeyondViewport": plan["tall"]}
                if plan["clip"]:
                    # Two pixels for each of a phone's are sharp enough.
                    options["clip"] = {**plan["clip"],
                                       "scale": plan["scale"] * min(1, 2 / profile.device_scale_factor)}
                shot = (await cdp.send("Page.captureScreenshot", options))["data"]
                after = await ask("again")
                if after["moved"] > _MOST_MOVED or after["covered"]:
                    continue
                if len(shot) <= browser_rpc.MAX_SHOT:
                    good = True
                    return shot, browser_rpc.check_traps(plan["boxes"])
                if quality < 60:
                    return None
                quality = 35
            return None
        finally:
            if looked and not good:
                await _bounded(ask("back"), 0.5, "scrolling back")
    finally:
        if not looked:    # or its screen goes with it. It ends when the page closes.
            _let_go(cdp)


def _screen(profile: profiles.VisitProfile) -> dict:
    """The screen Playwright gave the page, for Emulation.setDeviceMetricsOverride."""
    return {"width": profile.width, "height": profile.height, "screenWidth": profile.width, "screenHeight": profile.height,
            "deviceScaleFactor": profile.device_scale_factor, "mobile": profile.is_mobile,
            "screenOrientation": {"angle": 0, "type": "portraitPrimary" if profile.is_mobile else "landscapePrimary"}}


async def _picture(page, profile: profiles.VisitProfile, has_boxes: bool) -> tuple[str | None, list]:
    """(picture, traps). Without a box to show it is the first screen."""
    deadline = time.monotonic() + _PICTURE_S
    try:
        shot = await page.screenshot(type="jpeg", quality=60, timeout=_PICTURE_S * 1000)
    except Exception as e:
        logger.debug("screenshot failed (%s)", type(e).__name__)
        return None, []
    # Only now, because it scrolls: some pages hang on that, and then there would be no picture at all.
    if has_boxes:
        try:
            if found := await asyncio.wait_for(_circled(page, profile), timeout=min(_BOXES_S, deadline - time.monotonic())):
                return found
        except Exception as e:    # too busy, or on its way to another page
            logger.debug("finding the boxes failed (%s)", type(e).__name__)
    return base64.b64encode(shot).decode(), []


def must_refuse(problem: str, via_proxy: bool) -> bool:
    """Whether the network guard must block a host, given host_problem()'s
    answer for it.

    A host resolving to a private, loopback, link-local or metadata address
    is always refused. Through a proxy, a host that doesn't resolve locally
    (or is malformed) is refused as well: the proxy would resolve it on its
    own side, so it can't be shown to be public, and it must never be handed
    over unchecked. Without a proxy such a host simply fails to load.
    """
    if type(problem) is not str:
        raise ValueError("problem must be a str from host_problem()")
    if problem == PRIVATE:
        return True
    return via_proxy and problem != ""


def _score(result: dict) -> tuple[int, list[str]]:
    """Turn observations into a score. Only combinations score -- a plain
    credential form on its own domain over HTTPS is worth nothing."""
    score = 0
    signals: list[str] = []
    # A sign-in box on a social network or on a well-known company's main address
    # is their own. Many have one on every page, and the tracking links in
    # ordinary mail lead there from another site. A company's other addresses
    # don't count: anyone can put a form on docs.google.com.
    host = (_safe_urlparse(result["final_url"]).hostname or "").removeprefix("www.")
    own = not result["insecure"] and (result["landed_on"] in SOCIAL_SITES or (
        host == result["landed_on"] and is_legit_brand_domain(host)))
    creds = not own and (result["has_password_field"] or bool(result["credential_fields"]))
    tld = result["landed_on"].rsplit(".", 1)[-1] if result["landed_on"] else ""
    bad_tld = tld in SUSPICIOUS_TLDS

    if result["run_command"] == clickfix.LIKELY:
        score += 55
        signals.append("tells visitors to paste and run a command on their own computer, "
                       "which no real page needs")
    elif result["run_command"] == clickfix.MAYBE:
        signals.append("asks visitors to paste and run a command")

    if result["cross_domain"]:
        score += 20
        signals.append(
            f"the link silently landed on {result['landed_on']}, a different "
            "registered domain than the one in the message")

    if creds and result["insecure"]:
        score += 35
        signals.append("asks for credentials over an unencrypted http "
                       "connection")
    if creds and result["cross_domain"]:
        score += 30
        signals.append("asks for credentials on a domain the link didn't "
                       "claim to go to")
    if creds and bad_tld:
        score += 30
        signals.append(f"asks for credentials on a high-abuse .{tld} domain")
    if creds and result["urgent_text"]:
        score += 20
        signals.append("pairs a credential form with pressure wording "
                       f'("{result["urgent_text"]}")')
    if creds and result["iframe_count"]:
        score += 15
        signals.append("credential form sits alongside embedded frames, a "
                       "common overlay trick")

    if bad_tld and not creds:
        score += 15
        signals.append(f"landing page sits on a high-abuse .{tld} domain")

    obfuscated = [e for e in result["console_errors"]
                  if any(m in e.lower() for m in _OBFUSCATION_MARKERS)]
    if obfuscated:
        score += 15
        signals.append("landing page runs obfuscated script")

    # A copy of a real company's page (copied_page.py). Each sign is small
    # enough that only a combination reaches "suspicious".
    for words, points in copied_page.signs(result):
        score += points
        signals.append(words)

    if result["run_command"] == clickfix.MAYBE:
        # Some real install guides look like this too, so it makes a page
        # suspicious and never helps to make it worse than that.
        score = max(score, 25)
    return score, signals


@asynccontextmanager
async def browser_session():
    """One browser for a whole batch of links.

    Launching a browser per URL costs a few hundred MB each, which OOMs a
    modestly sized container as soon as two links are detonated at once. A
    context per link is cheap and still gives each one its own cookie jar,
    cache and storage, which is the isolation that actually matters here.
    """
    if not _ENABLED:
        raise RuntimeError("browser checks disabled")
    if _WORKER_SOCKET:
        async with browser_rpc.connect(_WORKER_SOCKET) as client:
            yield client
        return
    if not _WORKER:
        raise RuntimeError("isolated browser is not configured")
    # Started and stopped by hand rather than with `async with`, so the
    # shutdown can be given a deadline: a wedged browser otherwise makes the
    # context manager's exit wait forever and the scan never finishes.
    playwright = await asyncio.wait_for(async_playwright().start(), timeout=_START_S)
    try:
        browser = await playwright.chromium.launch(
            headless=True, args=_LAUNCH_ARGS, timeout=_START_S * 1000,
            chromium_sandbox=True,
            proxy={"server": "socks5://127.0.0.1:1080", "bypass": "<-loopback>"})
        try:
            yield browser
        finally:
            await _bounded(browser.close(), _CLEANUP_S, "browser close")
    finally:
        await _bounded(playwright.stop(), _CLEANUP_S, "playwright stop")


async def detonate(url: str, timeout_ms: int = 30000, browser=None,
                   profile: profiles.VisitProfile | None = None,
                   proxy: ProxyConfig | None = None, referer: str = "",
                   consented: bool = False, until: float | None = None, boxes: bool = False) -> dict:
    """Open `url` in a disposable browser context and report what it does.

    Pass `browser` from `browser_session()` to share one browser across a
    batch; without it this launches (and closes) its own.

    profile  who to look like (profiles.DESKTOP when not given)
    proxy    send this visit through the residential proxy; None goes direct
    referer  Referer for the first navigation only, or "" for none
    consented  the person asked us to open this one link although it looks
             personal (privacy.refuse_sensitive says what that covers)
    until    don't start the visit at or after this time (time.time())
    boxes    take the picture where the page asks for a secret, and say where on
             it those boxes are (`traps`). Otherwise it is the first screen.

    Never raises: any failure comes back as a result with `error` set, so one
    dead link can't take a scan down.
    """
    if profile is None:
        profile = profiles.DESKTOP
    if type(profile) is not profiles.VisitProfile:
        raise ValueError("profile must be a VisitProfile")
    if proxy is not None and type(proxy) is not ProxyConfig:
        raise ValueError("proxy must be a ProxyConfig or None")
    via_proxy = proxy is not None
    result = _blank_result()
    result["url"] = url
    result["profile"] = profile.name
    result["via_proxy"] = via_proxy
    if _safe_urlparse(url).scheme not in ("http", "https") or refuse_sensitive(
            url, consented, True):
        result["error"] = "skipped"
        return result
    if _WORKER_SOCKET:
        # The isolated worker never receives external proxy credentials.
        if not _ENABLED or proxy is not None:
            result["error"] = "unavailable"
            return result
        try:
            async with AsyncExitStack() as stack:
                if browser is None:
                    browser = await stack.enter_async_context(browser_session())
                return await browser.visit(url, timeout_ms, profile, referer, result,
                                           consented=consented, until=until, boxes=boxes)
        except Exception:
            result["error"] = "unavailable"
            return result
    if not _PLAYWRIGHT_AVAILABLE or (browser is None and not _WORKER):
        result["error"] = "unavailable"
        return result

    origin_domain = _registered_domain(
        (_safe_urlparse(url).hostname or "").lower())

    copies: list[bool] = []
    copy_mark = secrets.token_hex(16)    # so a page can't write these notes itself

    def note_copy(message):
        if message.type == "debug" and message.text.startswith(copy_mark):
            copies.append(message.text.endswith("1"))

    requests_seen: list[str] = []
    popups: list[bool] = []     # windows the page opened by itself
    redirects: list[dict] = []
    console_errors: list[str] = []

    # For local test transports every request the page makes (the link itself, each redirect, every
    # image and script) is checked before it leaves the browser, and any
    # host that resolves to a private or internal address is refused. The
    # link is attacker-chosen: without this, a scam link to 169.254.169.254
    # (the cloud metadata service) or to a router's admin page would be
    # opened by our browser and its contents screenshotted back to the
    # person scanning. Same rule as redirects.host_problem uses for the
    # plain-HTTP tracer. One DNS lookup per distinct host, cached.
    #
    # With a proxy the check is unchanged and still runs HERE, before the
    # request is handed to the proxy: the proxy resolves names on its own
    # side, so this local lookup is the only point where a private target
    # can be caught. Through a proxy, hosts that don't resolve locally are
    # refused too (see must_refuse).
    host_verdicts: dict = {}
    blocked_hosts: list[str] = []

    before: list = []   # what was seen by the time of the picture, if we may scroll for it
    status = None
    started = False     # nothing has been sent to the website before this
    asked_visits = 0    # visits made because of the yes, the same address included

    async def host_refused(request_url: str, main_page_get: bool = False,
                           count: bool = True) -> bool:
        nonlocal asked_visits
        if refuse_sensitive(request_url, consented, main_page_get):
            return True
        if count and is_sensitive_link(request_url):
            asked_visits += 1
            if asked_visits > _ASKED_HOPS:
                return True
        host = (_safe_urlparse(request_url).hostname or "").lower()
        if host == "":
            # data:, blob: and about: URLs never touch the network.
            return False
        if host not in host_verdicts:
            if _WORKER and not via_proxy:
                # The isolated worker cannot resolve DNS. Reject local names
                # and private literals here too. The separate gateway still
                # validates and pins the destination on every connection.
                try:
                    private = not public_address(host)
                except ValueError:
                    private = host.rstrip(".").split(".")[-1] == "localhost"
                host_verdicts[host] = PRIVATE if private else ""
            else:
                host_verdicts[host] = await asyncio.to_thread(host_problem, host)
        if must_refuse(host_verdicts[host], via_proxy):
            if host not in blocked_hosts:
                blocked_hosts.append(host)
            return True
        return False

    pages: list = []    # the one page this visit opened, once it exists

    def is_main_page_get(request) -> bool:
        try:
            return (request.method == "GET" and request.is_navigation_request()
                    and len(pages) == 1 and request.frame == pages[0].main_frame)
        except Exception:
            return False    # no frame to show for it: not covered

    def from_another_window(request) -> bool:
        try:
            return request.frame.page != pages[0]
        except Exception:
            pass
        try:
            return request.is_navigation_request()    # a new window's first page
        except Exception:
            return False

    async def refuse_private_hosts(route):
        # In the worker the guard below sees the same request, and counts it.
        # A window the page opens by itself is noted, not visited.
        if route.request.resource_type in _NOT_NEEDED or from_another_window(route.request) or await host_refused(
                route.request.url, is_main_page_get(route.request), count=not _WORKER):
            await route.abort("blockedbyclient")
            return
        await route.continue_()

    async def close_websocket(ws):
        await ws.close()

    async def refuse_private_websockets(ws):
        # context.route never sees WebSockets, so without this a page could
        # open ws://169.254.169.254/ (or one through the proxy) unchecked.
        if await host_refused(ws.url):
            await ws.close()
            return
        ws.connect_to_server()  # messages are forwarded both ways by default

    try:
        async with AsyncExitStack() as stack:
            if browser is None:
                browser = await stack.enter_async_context(browser_session())
            # Service workers are blocked because their requests bypass
            # context.route, which would let a page slip past the guard.
            options = profiles.context_options(profile)
            if proxy is not None:
                # Per context, so a direct visit and a proxied one can share
                # the same browser one after the other.
                options["proxy"] = proxy.for_playwright()
            if _WORKER and profile.client_hints:
                # Set below, for the page and for everything it starts.
                del options["user_agent"]
            context = await browser.new_context(
                ignore_https_errors=True, service_workers="block", accept_downloads=False, **options)
            try:
                await context.add_init_script(profiles.init_script(profile))
                await context.add_init_script(clickfix.watch_script(copy_mark))
                await context.route("**/*", refuse_private_hosts)
                if hasattr(context, "route_web_socket"):
                    # Any other window's, as with its requests. The page's own are below.
                    await context.route_web_socket(lambda _url: True, close_websocket)
                page = await context.new_page()
                pages.append(page)
                if hasattr(page, "route_web_socket"):
                    await page.route_web_socket(lambda _url: True, refuse_private_websockets)

                if _WORKER:
                    # Playwright route() can skip subsequent requests in a
                    # redirect chain. Chromium Fetch pauses each navigation.
                    cdp = await context.new_cdp_session(page)
                    visitor = profiles.user_agent_override(profile)
                    await cdp.send("Emulation.setUserAgentOverride", visitor)

                    async def same_visitor(window):
                        # A window the page opens is the same person's.
                        try:
                            session = await context.new_cdp_session(window)
                            await session.send("Emulation.setUserAgentOverride", visitor)
                        except PlaywrightError:
                            pass  # closed already

                    context.on("page", same_visitor)
                    tree = await cdp.send("Page.getFrameTree")
                    main_frame = tree["frameTree"]["frame"]["id"]

                    async def guard(event):
                        request = event["request"]
                        denied = await host_refused(
                            request["url"], request.get("method") == "GET"
                            and event.get("resourceType") == "Document"
                            and event.get("frameId") == main_frame)
                        params = {"requestId": event["requestId"]}
                        if denied:
                            params["errorReason"] = "BlockedByClient"
                        try:
                            await cdp.send("Fetch.failRequest" if denied else "Fetch.continueRequest",
                                           params)
                        except PlaywrightError:
                            pass  # closed page

                    cdp.on("Fetch.requestPaused", guard)
                    await cdp.send("Fetch.enable", {"patterns": [
                        {"urlPattern": "http*://*", "requestStage": "Request"}]})

                page.on("request", lambda r: requests_seen.append(r.url))

                def note_response(r):
                    # Only the page itself. The pictures and scripts in it have
                    # redirects of their own, and those aren't the link's.
                    if not (r.request.is_navigation_request() and r.frame == page.main_frame):
                        return
                    if 300 <= r.status < 400:
                        redirects.append({"from": r.request.url, "status": r.status,
                                          "to": r.headers.get("location", "")})
                    else:
                        # The last one counts: a check for real browsers
                        # answers with an error first, then with the page.
                        result["status"] = r.status

                page.on("response", note_response)
                page.on("console", lambda m: console_errors.append(m.text)
                        if m.type in ("error", "warning") else None)
                page.on("console", note_copy)
                page.on("popup", lambda _page: popups.append(True))

                if until is not None and time.time() >= until:
                    result["error"] = "skipped"
                    return result
                started = True
                try:
                    goto_options = {"wait_until": "domcontentloaded",
                                    "timeout": timeout_ms}
                    if referer != "":
                        goto_options["referer"] = referer
                    response = await page.goto(url, **goto_options)
                    if response is not None and result["status"] is None:
                        result["status"] = response.status
                    # Let client-side redirects and injected forms settle.
                    await asyncio.sleep(2)
                    observed: dict = {}
                    try:
                        await asyncio.wait_for(
                            _observe_page(page, copies, observed), timeout=_OBSERVE_S)
                    except asyncio.TimeoutError:
                        # A page this unresponsive still gets its screenshot
                        # attempt, and keeps whatever was read before this.
                        logger.warning("reading page timed out")
                    result.update(observed)
                    # A page can build the next one itself, at blob:https://its.site/id
                    result["final_url"] = page.url.removeprefix("blob:")
                    if popups:
                        # Nothing was clicked, so the page opened it on load.
                        result["inspection_tricks"] = [*result["inspection_tricks"], "popup"]

                    # Only a page we could read is ever circled. Scrolling can set
                    # off more of the page, and that must not count for or against it.
                    may_scroll = boxes and result["input_count"] > 0 and not result["bot_blocked"] and not result["unread"]
                    if may_scroll:
                        before = [(seen, list(seen)) for seen in (requests_seen, redirects, console_errors, blocked_hosts)]
                        status = result["status"]
                    result["screenshot"], result["traps"] = await _picture(page, profile, may_scroll)

                except PlaywrightTimeout:
                    result["error"] = "timeout"
                    result["final_url"] = page.url or url
                except PlaywrightError as e:
                    # Unreachable host, DNS failure, cert refusal, etc.
                    # Redacted: a proxy failure can echo its settings.
                    kind = link_notes.error_kind(str(e))
                    result["error"] = (("navigation failed: " + kind if kind else "navigation failed")
                                       if _WORKER else redact(str(e).splitlines()[0])[:160])
                    if "ERR_BLOCKED_BY_CLIENT" in str(e) and len(blocked_hosts) > 0:
                        # Our own guard stopped the navigation: say so
                        # plainly instead of passing on Chromium's error code.
                        result["error"] = "blocked: the link leads to a private network address"
                        if host_verdicts.get(blocked_hosts[0]) != PRIVATE:
                            result["error"] = ("blocked: the link's address could not "
                                               "be checked before using the proxy")

            finally:
                # Close the CONTEXT only. The browser may be shared with the
                # other links in this batch; closing it here would kill them.
                await _bounded(context.close(), _CLEANUP_S, "context close")
    except Exception as e:  # launch failure, missing browser binary, ...
        logger.warning("detonation failed (%s)", type(e).__name__)
        # Someone who asked for this link gets it back if nothing was sent.
        result["error"] = type(e).__name__ if started or not consented else "skipped"
        return result

    if before:
        for seen, then in before:
            seen[:] = then
        result["status"] = status
    final_host = (_safe_urlparse(result["final_url"] or url).hostname or "").lower()
    result["landed_on"] = _registered_domain(final_host)
    result["cross_domain"] = bool(
        result["landed_on"] and origin_domain
        and result["landed_on"] != origin_domain)
    result["insecure"] = (result["final_url"] or url).lower().startswith("http://")
    result["redirects"] = redirects[:10]
    result["blocked_hosts"] = blocked_hosts[:10]
    result["console_errors"] = [e[:200] for e in console_errors[:5]]
    result["third_party_hosts"] = sorted({
        h for h in ((_safe_urlparse(r).hostname or "").lower()
                    for r in requests_seen)
        if h and _registered_domain(h) != result["landed_on"]})[:15]

    # Plain-language observations, shown whether or not anything scored.
    obs = []
    not_shown = "" if result["error"] or result["bot_blocked"] else _not_shown(result)
    if not_shown:
        result["unread"] = True
        obs.append(not_shown)
    elif result["unread"]:
        obs.append("opened, but we couldn't read the page")
    if result["run_command"]:
        obs.append("asks visitors to run a command")
    if result["credential_fields"]:
        obs.append("collects " + ", ".join(result["credential_fields"][:4]))
    if result["cross_domain"]:
        obs.append(f"redirected to {result['landed_on']}")
    if result["iframe_count"]:
        obs.append(f"{result['iframe_count']} embedded frame(s)")
    if result["third_party_hosts"]:
        obs.append(f"{len(result['third_party_hosts'])} third-party host(s)")
    if result["brand_assets"]:
        obs.append(f"{len(result['brand_assets'])} file(s) from a brand's own site")
    result["observations"] = obs

    if result["error"] == "timeout":
        result["threat_signals"] = ["page never finished loading within "
                                    f"{timeout_ms // 1000}s"]
        result["threat_level"] = "none"
        return result
    if result["error"]:
        return result

    score, signals = _score(result)
    result["copied_signs"] = [words for words, _ in copied_page.signs(result)]
    result["threat_signals"] = signals
    result["threat_level"] = ("malicious" if score >= 55
                              else "suspicious" if score >= 25 else "none")
    if result.get("bot_blocked") and result["threat_level"] == "none":
        result["threat_level"] = "unverified"
        msg = "blocked by anti-bot challenge (landing page contents unverified)"
        if msg not in result["observations"]:
            result["observations"].append(msg)
        if msg not in result["threat_signals"]:
            result["threat_signals"].append(msg)
    return result


async def detonate_bounded(url: str, timeout_ms: int = 30000, browser=None,
                           profile: profiles.VisitProfile | None = None,
                           proxy: ProxyConfig | None = None,
                           referer: str = "", consented: bool = False,
                           until: float | None = None, boxes: bool = False) -> dict:
    """detonate() with a hard ceiling on the whole link.

    The page timeout only covers loading. Everything after it (settling,
    reading the page, the screenshot, closing the context) has its own limit
    now, but this is the backstop: whatever goes wrong inside, one link
    cannot hold the batch for longer than its page timeout plus a grace
    period, and it comes back as an ordinary result with an error. What the
    page wrote is tidied here too, so it can always be sent and saved.
    """
    url, limit = tidy(url), timeout_ms / 1000 + _LINK_GRACE_S
    try:
        result = await asyncio.wait_for(
            detonate(url, timeout_ms=timeout_ms, browser=browser, profile=profile,
                     proxy=proxy, referer=referer, consented=consented, until=until, boxes=boxes),
            timeout=limit)
        result = {**tidy(result, _MAX_TEXT), "url": url, "screenshot": result["screenshot"]}
    except asyncio.TimeoutError:
        logger.warning("browser visit exceeded %.0fs", limit)
        result = _blank_result()
        result["url"] = url
        result["error"] = "timeout"
        result["profile"] = (profile or profiles.DESKTOP).name
        result["via_proxy"] = proxy is not None
    result["note"] = link_notes.note(result)
    if link_notes.hide_picture(result):
        result["screenshot"], result["traps"] = None, []
    return result


# Back-compat alias for the original name.
sandbox_analyze_url = detonate


_LEVEL_RANK = {"malicious": 3, "suspicious": 2, "unverified": 1, "none": 0}


def _clip(text: str, limit: int) -> str:
    # Chain captions are one short mono line under each step.
    if len(text) <= limit:
        return text
    return text[:limit - 1] + "…"


def chain_after_detonation(chain: list, results: list) -> list:
    """The attack chain, with its Redirect and Landing Page steps rewritten
    from what the sandbox actually saw.

    The chain is built before any link is opened, so those two steps could
    only ever say "not traced" and "not visited", even on a scan that had
    just followed the link and screenshotted where it landed. Every other
    step is returned unchanged.

    The step shown is the worst page that loaded: if one of three links is a
    credential trap, that is the one the chain should describe.
    """
    if type(chain) is not list:
        raise ValueError("chain must be a list, got " + type(chain).__name__)
    if type(results) is not list:
        raise ValueError("results must be a list, got " + type(results).__name__)

    worst = None
    any_failed = False
    for res in results:
        if type(res) is not dict:
            raise ValueError("each result must be a dict, got " + type(res).__name__)
        error = res.get("error", "")
        if error:
            # "skipped" and "unavailable" mean the link was never tried;
            # anything else means it was tried and the page didn't load.
            if error != "skipped" and error != "unavailable":
                any_failed = True
            continue
        if res.get("unread") and res.get("threat_level", "none") == "none":
            any_failed = True
            continue
        if worst is None:
            worst = res
            continue
        rank = _LEVEL_RANK.get(res.get("threat_level", "none"), 0)
        worst_rank = _LEVEL_RANK.get(worst.get("threat_level", "none"), 0)
        if rank > worst_rank:
            worst = res

    updated = []
    for node in chain:
        if node.label == "Redirect":
            updated.append(_redirect_node(worst))
        elif node.label == "Landing Page":
            updated.append(_landing_node(node, worst, any_failed))
        else:
            updated.append(node)
    return updated


def _redirect_node(worst: dict | None) -> ChainNode:
    if worst is None:
        return ChainNode("Redirect", "not followed", INFO)
    level = worst.get("threat_level", "none")
    if worst.get("cross_domain"):
        # Leaving the original site is normal for tracked newsletter links,
        # so it is only coloured when the page it led to was itself flagged.
        sev = INFO
        if level == "malicious":
            sev = BAD
        elif level == "suspicious":
            sev = WARN
        return ChainNode("Redirect", _clip("to " + worst.get("landed_on", ""), 22), sev)
    if worst.get("redirects"):
        return ChainNode("Redirect", "same site", OK)
    return ChainNode("Redirect", "none", OK)


def add_second_look(first: dict, second: dict, url: str) -> Finding | None:
    """Fold "paste this command" steps that only the second visitor was shown
    into the first visit's result. Pages that want a Windows command often show
    it to desktops only, and the link in a text is first opened as a phone."""
    level = second.get("run_command")
    if clickfix.stronger(first.get("run_command"), level) == first.get("run_command"):
        return None
    first["run_command"] = second["run_command"]
    if _LEVEL_RANK.get(second.get("threat_level"), 0) > _LEVEL_RANK.get(first.get("threat_level"), 0):
        first["threat_level"] = second["threat_level"]
    first["threat_signals"] = list(dict.fromkeys(
        [*(first.get("threat_signals") or []), *(second.get("threat_signals") or [])]))
    return clickfix.page_finding(second["run_command"], str(second.get("landed_on", "")), url)


def _landing_node(before: ChainNode, worst: dict | None, any_failed: bool) -> ChainNode:
    if worst is None:
        # Nothing loaded. A "suspected phish" worked out from the link itself
        # is still the best information there is, so it stays.
        if before.severity == BAD:
            return before
        if any_failed:
            return ChainNode("Landing Page", "couldn't load", INFO)
        return ChainNode("Landing Page", "not opened", INFO)
    level = worst.get("threat_level", "none")
    if level == "malicious":
        trap = "run-command trap" if worst.get("run_command") == clickfix.LIKELY else "credential trap"
        return ChainNode("Landing Page", trap, BAD)
    if level == "suspicious":
        return ChainNode("Landing Page", "suspicious page", WARN)
    if level == "unverified":
        if before.severity == BAD:
            return before
        return ChainNode("Landing Page", "bot-blocked", INFO)
    return ChainNode("Landing Page", "nothing flagged", OK)


def sandbox_finding(result: dict, url: str) -> Finding | None:
    """A Finding for a detonated link, or None when nothing notable happened."""
    signals = result.get("threat_signals") or []
    level = result.get("threat_level", "none")

    command = clickfix.page_finding(result.get("run_command"), str(result.get("landed_on", "")), url)
    if command and (command.severity == BAD or level != "malicious"):
        return command
    if level == "malicious":
        brand = copied_page.brand_in_signs(result) if result.get("copied_signs") else ""
        creds = result.get("has_password_field") or result.get("credential_fields")
        title = (f"Landing page is a fake {brand} page: {result['landed_on']}" if brand and not creds
                 else f"Landing page is a credential trap: {result['landed_on']}")
        return Finding(BAD, title,
                       f"Opened {url} in a sandbox: " + "; ".join(signals) + ".",
                       weight=30, category="sandbox")
    if level == "suspicious":
        brand = copied_page.brand_in_signs(result) if result.get("copied_signs") else ""
        title = (f"Landing page imitates {brand}: {result['landed_on']}" if brand
                 else f"Landing page behaved suspiciously: {result['landed_on']}")
        return Finding(WARN, title,
                       f"Opened {url} in a sandbox: " + "; ".join(signals) + ".",
                       weight=15, category="sandbox")
    if level == "unverified":
        reason = result.get("bot_challenge_reason") or "anti-bot challenge"
        return Finding(INFO, f"Landing page blocked inspection: {result['landed_on']}",
                       f"Opened {url} in a sandbox, but {reason} prevented "
                       "inspecting the destination page.", category="sandbox")
    return None

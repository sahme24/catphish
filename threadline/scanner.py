"""Case orchestration: parse → analyze → score → build the attack chain."""

from __future__ import annotations

import re
from dataclasses import replace

from . import base_models, mail_links, ocr, outcome, unread
from .advice import advice_for
from .attachments import analyze_attachments
from .auth import URGENCY_PHRASES, auth_findings, vouched_sender
from .clickfix import message_finding
from .content import UNKNOWN, _patterns, content_findings, detect_language
from .disguise import disguise_findings, plain_letters, reveal
from .excerpt import excerpt, start_and_end
from .imposters import ease_a_sloppy_setup, forged_address, imposter_findings
from .injection import injection_findings
from .job_offers import email_job_findings
from .letters import letter_findings
from .models import (BAD, INFO, OK, WARN, Case, ChainNode, Finding, UrlInfo,
                     case_id_for)
from .parser import ParsedEmail, parse_email
from .playbooks import known_story
from .public_net import public_address
from .reputation import reputation_findings
from .stories import email_story_findings, picture
from .sublime_rules import sublime_findings
from .urlscan import (
    ANYONES_PAGE, IP_ADDRESS, UNPARSEABLE, URL_RE, _safe_urlparse, analyze_url, in_an_odd_wrapper, unwrap_safe_links,
)

_SEV_ORDER = {BAD: 0, WARN: 1, OK: 2, INFO: 3}


def _reachable(address: str) -> bool:
    """True for an IP address anybody on the internet can reach. Nobody can
    collect anything at a home network's address or at the device's own."""
    try:
        return public_address(address)
    except ValueError:
        return False


def _link_severity(domain: str, flags: list[str]) -> tuple[str, int]:
    # Words that name a site on a link to a bare number on the internet hide where it goes.
    bare = IP_ADDRESS in flags and _reachable(domain) and any(
        f.startswith("link text shows ") and " but points to " in f for f in flags)
    severity = BAD if bare or any("impersonates" in f or "@" in f or "disguised" in f for f in flags) else WARN
    return severity, 20 if severity == BAD or ANYONES_PAGE in flags else 10


def _odd_weight(domain: str, flagged: list[UrlInfo], only_shown: set[str], most: int) -> int:
    """How much the oddly written links to a site count. Anybody can slip once, so
    each one does, next to what is wrong with the site itself. A picture can't be
    clicked, and a broken template has many of them. No more than `most` is needed."""
    odd = {u.url for u in flagged if UNPARSEABLE in u.flags}
    if not odd:
        return 0
    links = [url for url in odd if url not in only_shown or "://" in url]
    if 10 * len(links) >= most:
        return most
    others: dict[str, None] = {}
    for u in flagged:
        new = [f for f in u.flags if f != UNPARSEABLE and f not in others]
        if new and (u.url not in odd or in_an_odd_wrapper(u.url)):
            others.update(dict.fromkeys(new))
    weight = 0 if not others else 5 if mail_links.is_weak(list(others)) else _link_severity(domain, list(others))[1]
    return max(20 if len(odd) > 1 else 10, 10 * len(links) + weight)


def _url_findings(urls: list[UrlInfo], only_shown: set[str] = frozenset()) -> list[Finding]:
    # Aggregate per registered domain, so a newsletter with 30 links to one
    # bad domain is one finding, not 30 findings' worth of score.
    by_domain: dict[str, list[UrlInfo]] = {}
    plain: list[UrlInfo] = []
    for u in urls:
        if mail_links.is_weak(u.flags):
            plain.append(u)
        elif u.flags:
            by_domain.setdefault(u.domain or u.url, []).append(u)

    findings: list[Finding] = []
    remaining_weight = 40  # cap the url category's total score contribution
    for domain, flagged in by_domain.items():
        flags = list(dict.fromkeys(f for u in flagged for f in u.flags))
        severity, weight = _link_severity(domain, flags)
        weight = min(max(weight, _odd_weight(domain, flagged, only_shown, remaining_weight)), remaining_weight)
        remaining_weight -= weight
        count = f" ({len(flagged)} links to this domain)" if len(flagged) > 1 else ""
        findings.append(Finding(
            severity, f"Suspicious link: {domain}",
            f"{flagged[0].defanged}{count}: " + "; ".join(flags) + ".",
            weight=weight, category="url"))

    # Old-style http and a mailing service's click counter are weak signs, and a
    # newsletter can link to ten sites that way. So they count once, however many
    # sites there are.
    if plain:
        sites = list(dict.fromkeys(u.domain or u.url for u in plain))
        others = f" and {len(sites) - 1} more" if len(sites) > 1 else ""
        findings.append(Finding(
            WARN, f"Suspicious link: {sites[0]}{others}",
            f"{plain[0].defanged}: " + "; ".join(dict.fromkeys(f for u in plain for f in u.flags)) + ".",
            weight=min(5, remaining_weight), category="url"))

    if urls and not findings:
        findings.append(Finding(OK, "Link heuristics clean",
                                f"{len(urls)} link(s) extracted; no typosquatting, "
                                "shorteners, or redirection tricks detected.",
                                category="url"))
    if not urls:
        findings.append(Finding(INFO, "No links present",
                                "The message body contains no URLs.", category="url"))
    return findings


# Ordinary adverts and delivery notices say these too, so in a picture they
# don't count as pressure.
_ALSO_IN_ADVERTS = {
    "dans les 24 heures", "sous 24 heures", "sous 24h", "dernier rappel", "dernier avis",
    "avis final", "immédiatement", "dès maintenant", "action immédiate", "sous peine de",
    "en las próximas 24 horas", "dentro de 24 horas", "último aviso", "ultimo aviso", "aviso final",
    "acción inmediata", "nas próximas 24 horas", "em até 24 horas",
    "entro 24 ore", "ultimo avviso", "avviso finale",
    "innerhalb von 24 stunden", "handlungsbedarf", "sofortiges handeln",
}


def _pressure_in_picture(text: str) -> list[str]:
    """The pressure phrases in text read from a picture, in its own language."""
    words = " ".join(text.casefold().split())   # a phrase can run over two lines
    hits = [p for p in URGENCY_PHRASES if p in words]
    language = detect_language(text)
    if hits or language in ("en", UNKNOWN):
        return hits
    # Tesseract only has English here, so an accented letter goes missing or
    # comes out as odd characters. The rest of the phrase has to be there.
    return [p for p in _patterns(language).get("urgency", [])
            if p not in _ALSO_IN_ADVERTS
            and re.search(r"(?<!\w)" + re.sub(r"[À-ɏ]", r"\\S{0,2}", p), words)]


def _image_findings(email: ParsedEmail, activity: list | None = None,
                    said: list | None = None) -> tuple[list[Finding], list[UrlInfo]]:
    """OCR attached/inline images and analyze whatever text hides in them.
    Returns the findings plus any URLs recovered from the images so they
    join the normal URL/reputation pipeline. `activity` gets a note of how
    many images were there and how many could be read (see outcome.py), and
    `said` the words in them."""
    findings: list[Finding] = []
    urls: list[UrlInfo] = []
    if not email.images:
        return findings, urls
    images = email.images[:3]

    if not ocr.is_available():
        if activity is not None:
            activity.append(outcome.activity(outcome.IMAGES, len(images), 0))
        findings.append(Finding(
            INFO, "Image text not checked",
            f"{len(email.images)} image(s) present, but Tesseract OCR isn't "
            "installed on this server, so text inside images wasn't analyzed.",
            category="image"))
        return findings, urls

    read = 0
    for img in images:
        text = ocr.try_text(img["data"])
        if text is not None:
            read += 1
        if not text:
            continue
        if said is not None:
            said.append(text)
        if command := message_finding(text, "image"):
            findings.append(command)
        found = [analyze_url(m.rstrip(".,;"))
                 for m in dict.fromkeys(URL_RE.findall(text))]
        if found:
            urls += found
            severity = BAD if any("impersonates" in flag
                                  for u in found for flag in u.flags) else WARN
            findings.append(Finding(
                severity, "Link hidden inside an image",
                f"OCR read a URL out of {img['filename']}. Putting the link "
                "in a picture is a classic trick to slip past text-based "
                "filters: " + "; ".join(u.defanged for u in found[:3]) + ".",
                weight=25 if severity == BAD else 15, category="image"))
        else:
            hits = _pressure_in_picture(text)
            if hits:
                findings.append(Finding(
                    WARN, "Pressure language inside an image",
                    f"OCR read pressure phrasing out of {img['filename']}: "
                    + ", ".join(f'"{h}"' for h in hits[:3])
                    + ". Hiding the lure in an image is a filter-evasion "
                    "technique.", weight=10, category="image"))
    if read < len(images):
        findings.append(Finding(
            INFO, "Image text not checked",
            f"{len(images) - read} image(s) couldn't be read, so any text in "
            "them wasn't analyzed.", category="image"))
    if activity is not None:
        activity.append(outcome.activity(outcome.IMAGES, len(images), read))
    return findings, urls


# Shared with outcome.py and ai.score_floor, so they all agree.
MALICIOUS_AT = outcome.MALICIOUS_AT
SUSPICIOUS_AT = outcome.SUSPICIOUS_AT


def _verdict(score: int) -> tuple[str, str]:
    # No "SUSPICIOUS, LOW confidence" tier: a low-confidence amber warning
    # for a barely-above-zero score reads as alarming without being useful.
    # Below the SUSPICIOUS floor, call it clean rather than hedge.
    if score >= 70:
        return "MALICIOUS", "HIGH"
    if score >= MALICIOUS_AT:
        return "MALICIOUS", "MEDIUM"
    if score >= SUSPICIOUS_AT:
        return "SUSPICIOUS", "MEDIUM"
    return "LIKELY CLEAN", "MEDIUM"


def _build_chain(email: ParsedEmail, urls: list[UrlInfo],
                 findings: list[Finding]) -> list[ChainNode]:
    def by_cat(cat: str, sev: str) -> bool:
        return any(f.category == cat and f.severity == sev for f in findings)

    sender_bad = by_cat("domain", BAD) or by_cat("domain", WARN)
    chain = [ChainNode("Sender",
                       "spoofed" if sender_bad else "verified"
                       if email.spf == "pass" else "unverified",
                       BAD if sender_bad else OK if email.spf == "pass" else INFO)]

    failed_mechs = [m.upper() for m, r in
                    (("spf", email.spf), ("dkim", email.dkim),
                     ("dmarc", email.dmarc))
                    if r in ("fail", "softfail", "permerror")]
    # "Nothing failed" is not the same as "passed". A pasted body with no
    # headers has every result "unknown", and showing a green "pass" there
    # told the user the sender was verified when nothing was checked.
    passed = 0
    for result in (email.spf, email.dkim, email.dmarc):
        if result == "pass":
            passed += 1
    if not failed_mechs and passed == 0:
        chain.append(ChainNode("Auth Check", "no results", INFO))
    elif not failed_mechs:
        chain.append(ChainNode("Auth Check", "pass", OK))
    elif email.forwarded or email.auth_earlier_pass:
        chain.append(ChainNode("Auth Check", "fail (forwarded)", INFO))
    else:
        chain.append(ChainNode("Auth Check",
                               f"{'/'.join(failed_mechs[:2])} fail", BAD))

    if urls:
        worst = min(urls, key=lambda u: 0 if u.flags else 1)
        link_sev = WARN if worst.flags else OK
        if by_cat("url", BAD) or by_cat("reputation", BAD):
            link_sev = BAD
        parsed = _safe_urlparse(worst.url)
        path = parsed.path.lstrip("/") or worst.domain
        query = parsed.query
        sub = (path + ("?" + query if query else ""))[:22] or worst.domain
        chain.append(ChainNode("Embedded Link", sub, link_sev))
        chain.append(ChainNode("Redirect", "not traced", INFO))
        # No link has been opened yet at this point, so these two steps are
        # placeholders inferred from the link itself. When the sandbox runs,
        # sandbox.chain_after_detonation rewrites them from what it saw.
        chain.append(ChainNode("Landing Page",
                               "suspected phish" if link_sev == BAD else "not visited",
                               link_sev if link_sev == BAD else INFO))
    elif email.attachments:
        att_sev = BAD if by_cat("attachment", BAD) else \
            WARN if by_cat("attachment", WARN) else OK
        chain.append(ChainNode("Attachment",
                               email.attachments[0]["filename"][:20], att_sev))
    else:
        chain.append(ChainNode("Payload", "none found", OK))

    return chain


def _also_findings(also: str, found: list[Finding]) -> list[Finding]:
    """What the words some mail programs show in place of the others add. They're checked on
    their own, so they can add to what those showed but not hide it. Only the wording counts:
    letters read the wrong way can look like shouting by chance."""
    if not also.strip():
        return []
    words, disguised = reveal(also)
    more = content_findings(words, style=False)[1] + disguise_findings(disguised)
    if command := message_finding(words):
        more.append(command)
    titles, added = {f.title for f in found}, []
    for finding in more:
        if finding.severity != INFO and finding.title not in titles:
            titles.add(finding.title)
            added.append(finding)
    return added


# Far more than any real email has.
_MOST_LETTERS = 300_000


def scan(raw: bytes | str, offline: bool = False, enrich=None, on_progress=None) -> Case:
    """Run a full investigation. `enrich(email, urls) -> list[Finding]` lets the
    caller add context the engine can't know (e.g. instance scan history).

    `on_progress(step: str, data: dict)` callback for streaming progress updates.
    """
    if on_progress:
        on_progress("parse_started", {})

    email = parse_email(raw)

    for part in ("body_text", "body_seen", "body_hidden", "body_also"):
        said = getattr(email, part)
        email.cut = email.cut or len(said) > _MOST_LETTERS
        setattr(email, part, unwrap_safe_links(start_and_end(said, _MOST_LETTERS)))
    only_shown: set[str] = set()
    urls = mail_links.read(email.body_text, email.pages, email.from_addr, vouched_sender(email), only_shown)
    email.cut = email.cut or len(urls) >= mail_links.MOST_LINKS

    if on_progress:
        on_progress("urls_extracted", {
            "count": len(urls),
            "urls": [{"url": u.defanged, "domain": u.domain} for u in urls[:20]],
        })

    # OCR any images and merge recovered URLs into the main pipeline so
    # they get the same heuristics + reputation checks as body links.
    activity: list[dict] = []
    in_pictures: list[str] = []
    image_findings, image_urls = _image_findings(email, activity, in_pictures)
    if reason := unread.why(email, unread.words_in(" ".join(in_pictures))):
        activity.append(outcome.activity(reason, 1, 0))
    seen_urls = {u.url for u in urls}
    urls += [u for u in image_urls if u.url not in seen_urls]

    # Language-aware content signals (urgency, info requests, authority
    # claims, template anomalies) from the config-driven layer.
    words, disguised = reveal(f"{email.subject}\n{email.body_seen}")
    language, lang_findings, matched_phrases = content_findings(
        f"{words}\n{email.body_hidden}")
    lang_findings += disguise_findings(disguised)
    # Text aimed at the AI analyst, hidden HTML included. Plain code, so
    # the message can't talk its way past it.
    lang_findings += injection_findings(email.subject, email.body_text, *email.pages, hidden=email.body_hidden)

    if command := message_finding(words):
        lang_findings.append(command)
    lang_findings += _also_findings(email.body_also, lang_findings)

    if on_progress:
        on_progress("reputation_check_started", {"url_count": len(urls)})

    # An empty file has nothing to look up. Every empty file would get the same answer.
    attachment_hashes = [a["sha256"] for a in email.attachments if a.get("sha256") and a.get("size")][:5]
    # The rules read the words as a person sees them. What is shown and kept stays as it came.
    seen = replace(email, from_display=plain_letters(email.from_display), subject=plain_letters(email.subject),
                   body_seen=plain_letters(email.body_seen))
    findings = auth_findings(seen) + forged_address(seen)
    posing = any(f.category == "domain" and f.severity == BAD for f in findings)
    doubted = any(f.category in ("auth", "domain") and f.severity in (BAD, WARN) and f.weight
                  for f in findings)
    findings = ease_a_sloppy_setup(seen, findings)      # says little alone, but still counts beside a scam's words
    hosts = [(_safe_urlparse(u.goes_to or u.url).hostname or "").lower() for u in urls]
    # A logo or tracking picture isn't a place the email sends you.
    sends_to = [host for host, u in zip(hosts, urls) if not picture(_safe_urlparse(u.url).path)]
    findings += email_story_findings(seen, hosts, posing, doubted, sends_to)
    if not any(f.title == "Receipt with a number to call" for f in findings):
        findings += imposter_findings(seen, sends_to, named=any(
            f.title == "Sender name doesn't match the address" and f.weight == 25 for f in findings))
    findings += [f for f in letter_findings(seen) if f.title not in {g.title for g in findings}]
    findings += email_job_findings(seen, sends_to, findings)
    if email.cut:
        findings.append(Finding(
            WARN, "We couldn't read all of this email",
            "Part of it is far longer or more tangled than in any real email, so we stopped there. "
            "Scammers can do that to hide something from a checker.", weight=20, category="content"))
    findings += lang_findings
    findings += image_findings
    findings += _url_findings(urls, only_shown)
    findings += sublime_findings(email)
    findings += analyze_attachments(email.attachments, email.attachment_blobs)
    findings += reputation_findings(
        email.sender_ip, urls, offline=offline, attachment_hashes=attachment_hashes,
        activity=activity)
    if enrich:
        findings += enrich(email, urls)
    # The base models weigh in last, so they can see what the rules found.
    findings += base_models.findings("email", email.body_seen, findings, subject=email.subject,
                                     raw=email.raw, activity=activity)

    if on_progress:
        on_progress("reputation_check_completed", {
            "findings_count": len(findings),
        })
    findings.sort(key=lambda f: _SEV_ORDER.get(f.severity, 9))

    score = min(sum(f.weight for f in findings), 100)
    verdict, confidence = _verdict(score)

    preview = excerpt(email.body_seen)

    # Substrings the UI should visually mark inside the body preview:
    # matched content phrases plus every link that raised a flag.
    highlights = list(dict.fromkeys(matched_phrases))
    highlights += [u.url for u in urls if u.flags]

    return Case(
        case_id=case_id_for(email.raw),
        verdict=verdict,
        confidence=confidence,
        score=score,
        headers={
            "from": f"{email.from_display} <{email.from_addr}>".removesuffix("<>").strip(),
            "from_addr": email.from_addr,
            "reply_to": email.reply_to,
            "return_path": email.return_path,
            "subject": email.subject,
            "date": email.date,
        },
        auth={
            "spf": email.spf, "dkim": email.dkim, "dmarc": email.dmarc,
            "spf_detail": email.spf_detail,
            "dkim_detail": email.dkim_detail,
            "dmarc_detail": email.dmarc_detail,
            "sender_ip": email.sender_ip,
        },
        urls=urls,
        findings=findings,
        chain=_build_chain(email, urls, findings),
        body_preview=preview,
        attachments=email.attachments,
        language=language,
        highlights=highlights,
        recommendations=advice_for("email", verdict, findings),
        scam_type=known_story(f"{email.subject}\n{email.body_seen}"),
        activity=activity,
    )

"""Markdown report generation.

The report leads with a fill-in-the-blanks checklist shaped like what a
bank, the CRA, or a national fraud centre actually asks for when you
report a phishing/smishing attempt, pre-filled with everything the scan
already knows. The full technical findings follow underneath for anyone
who wants the evidence trail (an abuse desk, IT, or just for your records).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from . import outcome
from .ai import NOTE
from .models import BAD, WARN, Case
from .playbooks import action_plan
from .urlscan import defang_text

_SEV_MARK = {"bad": "🔴", "warn": "🟠", "ok": "🟢", "info": "⚪"}
_BLANK = "_____ (fill in before submitting)"
_YESNO = "_____ (Yes / No)"
_QUOTED = re.compile(r'"([^"]+)"')


def _impersonated_org(case: Case) -> str:
    """Best guess at the organization being impersonated, pulled from
    whichever domain-brand finding fired. Blank if nothing matched."""
    for f in case.findings:
        if f.category == "domain" and f.severity in (BAD, WARN):
            m = _QUOTED.search(f.title) or _QUOTED.search(f.detail)
            if m:
                return m.group(1).title()
    return ""


def _urgency_language(case: Case) -> str:
    said = [f.detail if "urgency" in f.title.lower() else f"{f.title}." for f in case.findings
            if f.category == "content" and ("urgency" in f.title.lower() or f.title.startswith(("Threat", "Blackmail", "Says it hacked you")))]
    return " ".join(said) or "None detected by the scan; note anything you noticed yourself."


# Findings of these kinds have a sentence of their own below.
_HAS_A_SENTENCE = ("domain", "url", "auth", "reputation")


def _red_flags(case: Case, warned: bool) -> list[str]:
    """`warned` says that the person saw a warning. A sign too small for one isn't a red flag."""
    flags = []
    if any(f.category == "domain" and f.severity in (BAD, WARN) for f in case.findings):
        flags.append("Domain or branding mismatch (sender or link domain "
                     "doesn't match the real organization)")
    if any(f.category == "url" and f.severity in (BAD, WARN) for f in case.findings):
        flags.append("Suspicious link formatting (typosquat, shortener, "
                     "or redirect trickery)")
    if case.kind != "sms" and any(
            f.category == "auth" and f.severity in (BAD, WARN) for f in case.findings):
        flags.append("Sender authentication failed (SPF/DKIM/DMARC)")
    if any(f.category == "reputation" and f.severity in (BAD, WARN) for f in case.findings):
        flags.append("Domain or sender IP has abuse/reputation reports")
    if warned:
        # What the words, the files and the page behind the link gave away.
        flags += [f.title for f in case.findings
                  if f.weight and f.severity in (BAD, WARN) and f.category not in _HAS_A_SENTENCE]
    if not flags:
        flags.append("No automated red flags matched; rely on your own judgment "
                     "and the notes below")
    return flags


def _reporter_lines(reporter: dict | None) -> list[str]:
    name = _shown(reporter.get("name") or "", table=True) if reporter else ""
    email = _shown(reporter.get("email") or "", table=True) if reporter else ""
    return [
        f"| Name | {name or _BLANK} |",
        f"| Email | {email or _BLANK} |",
        f"| Phone | {_BLANK} |",
        f"| Province/state of residence | {_BLANK} |",
    ]


def _checklist(case: Case, reporter: dict | None, warned: bool) -> list[str]:
    platform = "Text message (SMS)" if case.kind == "sms" else "Email"
    sender = _one_line(case.headers.get("from", "")) or "unknown"
    date_received = _shown(case.headers.get("date", ""), table=True) or _BLANK

    lines = [
        "## 1. Message Details",
        "",
        "| | |",
        "|---|---|",
        f"| Platform | {platform} |",
        f"| Sender | {_code(sender, table=True)} |",
        f"| Date received | {date_received} |",
        "| Full message text | See \"Message excerpt\" under Automated Scan Details below, "
        "or attach a screenshot |",
        f"| Links in message ({len(case.urls)} found, defanged for safety) | "
        + ("See Indicators of Compromise below" if case.urls else "None") + " |",
        "",
        "## 2. What They Claimed",
        "",
        f"- **Organization impersonated:** {_shown(_impersonated_org(case)) or _BLANK}",
        f"- **Action requested** (click a link, call a number, enter info, send money): {_BLANK}",
        f"- **Refund/amount mentioned, if any:** {_BLANK}",
        f"- **Urgency or threat language used:** {_shown(_urgency_language(case))}",
        "",
        "## 3. Red Flags Noted",
        "",
    ]
    lines += [f"- {_shown(flag, start=True)}" for flag in _red_flags(case, warned)]
    lines += [
        f"- **Spelling/grammar errors noticed:** {_BLANK}",
        f"- **Generic greeting used (\"Dear Customer\"):** {_BLANK}",
        "",
        "## 4. Reporter Info (optional; remove this section if you'd rather stay anonymous)",
        "",
        "| | |",
        "|---|---|",
    ]
    lines += _reporter_lines(reporter)
    lines += [
        "",
        "## 5. Impact",
        "",
        "Fill this in honestly. It's what a bank or fraud investigator needs most,",
        "and there's no wrong answer if the message never got that far.",
        "",
        f"- **Clicked the link?** {_YESNO}",
        f"- **Entered personal info?** {_YESNO}",
        f"- **Sent money?** {_YESNO}",
        f"- **Amount lost, if any:** {_BLANK}",
        "- **Type of info shared** (SIN, banking, passwords, etc.), if any: "
        f"{_BLANK}",
        "",
        "## 6. Additional Context",
        "",
        f"- **How often are you receiving similar messages?** {_BLANK}",
        f"- **Any account compromises noticed since?** {_BLANK}",
        "- **Screenshots or attachments included with this report?** "
        f"{_BLANK}",
    ]
    return lines


# What a Markdown viewer would not show as written. These get a backslash before them.
_MARK = re.compile(
    r"""[\\`*_~|^]               # code, bold, italics, crossed out, tables
    | \[                          # links, pictures and footnotes
    | %(?=%)|(?<=%)%|=(?==)|(?<==)=|\{(?=:)   # comments, highlights and styles of some viewers
    # A web address a viewer turns into a link would show the backslashes put into it.
    | (?:(?<=http)|(?<=https)|(?<=ftp)):(?=//)|(?<=www)\.
    """, re.VERBOSE | re.IGNORECASE)
_CHARACTER_CODE = re.compile(r"&(?=#?\w+;)")
_TAG = re.compile(r"<(?=\S)")    # also a comment, or an address in angle brackets
# What starts a heading, a quote, a list or a line across the page.
_LINE_START = re.compile(r"^(?=[#>+=:-])|^\d{1,9}(?=[.)](?:\s|$))", re.MULTILINE)


# Control signs, and the marks that make words read backwards. No report needs them.
_UNSEEN = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
_TICKS = re.compile(r"`+")
# Addresses that a viewer makes a link of and defang_text leaves: "HTTP://", "ftp://",
# "www." with whatever follows it, and "//site.com".
_SCHEME = re.compile(r"(?:https?|ftp)(?=:[/\\])", re.I)
_NO_SCHEME = re.compile(r"(?<![a-z0-9/.@-])www(?=\.)(?:\.[\w-]*+)++|(?<![/:])//[^\s/]*+", re.I)
# A word, and what marks one as a web address once it is defanged.
_WORD = re.compile(r"[^\s`]++")
_ADDRESS = re.compile(r":[/\\]|\[\.\]|mailto:", re.I)
# What a viewer reads as Markdown in the middle of a line. The rest stays as it is.
_SIGN = re.compile(r"""
      (?P<mail>(?<![\w.+-])[\w.+-]++@[\w-]*+(?:\.[\w-]++)++)    # a mail address is a link unless it is code
    | (?P<at>(?<=[\w.+;:&=$,"-])@(?=[^\s@.]*+\.[^\s.]))  # the "@" of what else a viewer takes for one
      # a backslash that would hide what follows, or the code mark put before a mail address
    | \\(?=[!-/:-@\[-`{-~]|$|[\w.+-]++@[\w-]*+\.[\w-])
    | `                                 # code
    | (?<!\s)\*|\*(?!\s)                # bold and italics
    | (?P<under>_++)                    # italics, unless inside a word
    | (?<=[^\s!-/:-@\[-`{-~])~|(?<!\s)~(?![^\W_])   # crossed out, where it could end,
    | ~$|(?<!\s)~(?=[\w.+-]++@)          # at the end of bold words, or before a mail address
    | (?<!\s)\$(?!\d)                    # the end of a formula; money keeps its sign
    | <(?=[a-z!/?]|[^\s<>]*+@)           # a tag, a comment or an address
    | &(?=\#?\w++;)                      # a character code
    | \](?=[(\[])                         # a link or a picture
    | \[(?=[\[^]) | %(?=%)|(?<=%)% | \{(?=:)  # footnotes, and links, comments and styles of some viewers
    """, re.VERBOSE | re.IGNORECASE)
_HIGHLIGHT = re.compile(r"=(?==)|(?<==)=")
# What starts a heading, a quote, a list, a line across the page, a tick box or a hidden reference.
_BLOCK = re.compile(r"^(?=#{1,6}(?:\s|$)|>|[-+](?:\s|$)|-(?:\s*+-){2,}+\s*+$|\[(?:[ x]\](?:\s|$)|(?:\\.|[^\\\]])*+\]:))"
                    r"|^\d{1,9}(?=[.)](?:\s|$))", re.I)


def _clean(words) -> str:
    """`words` with every line break made the same, and without _UNSEEN signs."""
    return "\n".join(_UNSEEN.sub("", line) for line in str(words).splitlines())


def _one_line(value) -> str:
    return _clean(value).replace("\n", " ").strip()


def _dead(scheme: re.Match) -> str:
    """"http" as "hxxp" and "ftp" as "fxp", in the letters' own case."""
    word = scheme[0]
    end = 2 if word[0] in "fF" else 3
    return word[0] + "".join("X" if letter.isupper() else "x" for letter in word[1:end]) + word[end:]


def _defanged(words: str) -> str:
    """`words` with no web address that a viewer would make a link of."""
    words = _SCHEME.sub(_dead, defang_text(words))
    return _NO_SCHEME.sub(lambda m: m[0].replace(".", "[.]"), words)


def _at_sign_out(word: re.Match) -> str:
    """A web address with "@" written "[@]", so no part of it is read as a mail address."""
    return word[0].replace("@", "[@]") if _ADDRESS.search(word[0]) else word[0]


def _escaped(m: re.Match, links: bool) -> str:
    found = m[0]
    if m["mail"]:
        return f"`{found}`" if links else found
    if m["at"]:
        if not links:
            return found
        # "[@](" would be a link, and this pass doesn't come back to the bracket it adds.
        return "[@\\]" if m.string[m.end():m.end() + 1] in ("(", "[") else "[@]"
    if m["under"]:
        # It can't end italics after a space, or before a letter or a number.
        before, after = m.string[max(m.start() - 1, 0):m.start()], m.string[m.end():m.end() + 1]
        if before.isspace() or after.isalnum():
            return found
        return "\\_" * len(found)
    return {"<": "&lt;", "&": "&amp;"}.get(found, "\\" + found)


def _shown(value, start: bool = False, table: bool = False, links: bool = True) -> str:
    """`value`, which can come from the message or the person, on one line that a viewer shows
    as it was written: it starts nothing and links nowhere. `start` says it begins a list
    item, `table` that it stands in a table, `links` that it may hold addresses."""
    words = _one_line(value)
    if links:
        words = _WORD.sub(_at_sign_out, _defanged(words))
    words = _SIGN.sub(lambda m: _escaped(m, links), words)
    # Marks of some viewers that only work in pairs.
    if words.count("==") > 1:
        words = _HIGHLIGHT.sub(r"\\=", words)
    if words.count("^") > 1:
        words = words.replace("^", "\\^")
    if start:
        words = _BLOCK.sub(r"\g<0>\\", words)
    return words.replace("|", "\\|") if table else words


def _code(value, table: bool = False) -> str:
    """`value` as code, which a viewer shows letter for letter."""
    words = _one_line(value)
    if not words:
        return ""               # two code marks with nothing between them open code, not close it
    fence = "`" * (max(map(len, _TICKS.findall(words)), default=0) + 1)
    if "`" in (words[:1], words[-1:]):
        words = f" {words} "        # a viewer takes these two spaces off again
    words = f"{fence}{words}{fence}"
    return words.replace("|", "\\|") if table else words


def _excerpt_lines(case: Case) -> list[str]:
    """The last row of the message's table, and the message in a box of code below it. In
    the table, all but its first line would be read as Markdown."""
    words = _defanged(_clean(case.body_preview[:300]))
    if not words.strip():
        return ["| Message excerpt |  |"]
    fence = "`" * max(3, 1 + max(map(len, _TICKS.findall(words)), default=0))
    return ["| Message excerpt | In the box below |", "", f"{fence}text", *words.split("\n"), fence]


def _as_written(words: str) -> str:
    """`words` in Markdown that a viewer shows as they are written."""
    # Spaces at the start of a line would make a block of code.
    words = "\n".join(line.strip(" \t") for line in words.splitlines())
    words = _MARK.sub(r"\\\g<0>", words)
    words = _TAG.sub("&lt;", _CHARACTER_CODE.sub("&amp;", words))
    # One dollar sign is only money. Two can start a formula in some viewers.
    if words.count("$") > 1:
        words = words.replace("$", "\\$")
    return _LINE_START.sub(r"\g<0>\\", words)


def markdown_report(case: Case, reporter: dict | None = None,
                    ai_summary: str | None = None, label: str = "") -> str:
    """`label` is the result the person saw. Without one, the case's checks
    decide it (Case.to_dict)."""
    shown = case.shown()
    label = label or shown["verdict_label"]
    # Keeps the printed score and result in agreement.
    key = outcome.from_label(label)
    score = outcome.fit(case.score, key) if key else shown["score"]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"# Phishing/Smishing Report: Case #{case.case_id}",
        "",
        f"**Automated result:** {label}  ",
        f"**Risk score:** {score}/100 "
        f"({case.confidence.lower()} confidence)  ",
        f"**Generated:** {now} by CatPhish",
        "",
        "This report is shaped to submit to your bank's fraud line, the "
        "police or a national fraud-reporting service (for example the FTC in "
        "the US, Report Fraud in the UK, Scamwatch in Australia or the "
        "Canadian Anti-Fraud Centre). Fill in the blanks below, then attach "
        "or paste this whole document.",
        "",
    ]
    # An AI review can write anything, so it is shown as it was written. After our line
    # (ai.NOTE) it comes after every step we give, so it never reads as what to do.
    why = ["## Why This Result", "", _as_written(ai_summary), ""] if ai_summary else []
    after = bool(ai_summary) and ai_summary.startswith(NOTE)
    if not after:
        lines += why
    lines += _checklist(case, reporter, warned=key in (outcome.LIKELY_SCAM, outcome.CANT_CONFIRM))
    lines += ["", "---", "", "## Automated Scan Details", ""]

    if case.kind == "sms":
        lines += [
            "### Message (SMS)",
            "",
            "| | |",
            "|---|---|",
            f"| Sender | {_code(case.headers['from'], table=True)} |",
            *_excerpt_lines(case),
        ]
    else:
        lines += [
            "### Message",
            "",
            "| | |",
            "|---|---|",
            f"| From | {_code(case.headers['from'], table=True)} |",
            f"| Reply-To | {_code(case.headers['reply_to'] or 'not set', table=True)} |",
            f"| Subject | {_shown(case.headers['subject'], table=True)} |",
            f"| Date | {_shown(case.headers['date'], table=True) or 'not given'} |",
            f"| Sender IP | {_code(case.auth['sender_ip'] or 'not identified', table=True)} |",
            *_excerpt_lines(case),
            "",
            "### Authentication",
            "",
            "| Mechanism | Result |",
            "|---|---|",
            f"| SPF | {_shown(case.auth['spf'], table=True)} |",
            f"| DKIM | {_shown(case.auth['dkim'], table=True)} |",
            f"| DMARC | {_shown(case.auth['dmarc'], table=True)} |",
        ]
    lines += [
        "",
        "### What We Noticed",
        "",
    ]
    for f in case.findings:
        lines.append(f"- {_SEV_MARK.get(f.severity, '•')} **{_shown(f.title)}:** {_shown(f.detail)}")

    lines += ["", "### Path of the Message", ""]
    lines.append(" → ".join(f"**{_shown(n.label)}** ({_shown(n.sub)})" for n in case.chain))

    plan = action_plan(case.plan_type(), case.verdict)
    steps = [_shown(step, start=True, links=False) for step in case.recommendations] + [plan["verify"]]
    lines += ["", "### Report It and Check Safely", ""]
    lines += [f"{i}. {step}" for i, step in enumerate(steps, 1)]
    lines += ["", f"### {plan['headings']['if_clicked']}", ""]
    lines += [f"- {step}" for step in plan["if_clicked"]]

    if case.urls:
        lines += ["", "### Indicators of Compromise", ""]
        for u in case.urls:
            lines.append(f"- URL: {_code(_defanged(u.defanged))}")
        if case.auth["sender_ip"]:
            lines.append(f"- IP: {_code(case.auth['sender_ip'])}")
        for domain in dict.fromkeys(u.domain for u in case.urls if u.domain):
            lines.append(f"- Domain: {_code(domain.replace('.', '[.]', 1))}")
    for att in case.attachments:
        lines.append(f"- File: {_code(att['filename'])} sha256 {_code(att['sha256'])}")

    if after:
        lines += ["", *why]
    lines += ["", "---", "_Generated by CatPhish. URLs are defanged; "
              "do not re-arm indicators outside a sandbox._",
              "_This report records what automated checks found. It is an "
              "opinion, not proof that anyone committed fraud, and it can be "
              "wrong. Review it before you send it._", ""]
    return "\n".join(lines)

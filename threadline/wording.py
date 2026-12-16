"""Plain punctuation for text an AI wrote, at the point where we show it.

House style has no em dashes, and models are fond of them. Only the AI's own
sentences go through here. The person's message, page titles and the findings
that quote them are evidence and are never changed, and neither is anything
the AI put in double quotes, because that is usually evidence too.
"""

from __future__ import annotations

import re

_EM = "\u2014"
_QUOTED = re.compile('("[^"\\n]*"|\u201c[^\u201d\\n]*\u201d)')
_DASH = re.compile(rf"[ \t]*{_EM}+[ \t]*")


def _swap(text: str) -> str:
    out = []
    position = 0
    for match in _DASH.finditer(text):
        before = text[position:match.start()]
        out.append(before)
        position = match.end()
        previous = (text[match.start() - 1] if match.start() else "")
        following = text[position:position + 1]
        if previous in ("", "\n"):
            # A dash that starts a line was standing in for a bullet.
            out.append("- " if following.strip() else "")
        elif previous in ",;:.!?(":
            out.append(" ")
        elif following in ("", "\n", ".", ",", ";", ":", "!", "?", ")"):
            continue
        else:
            out.append(", ")
    out.append(text[position:])
    return "".join(out)


def without_em_dashes(text: str) -> str:
    """`text` with its em dashes turned into commas, quoted parts untouched."""
    if _EM not in text:
        return text
    parts = _QUOTED.split(text)
    # split() with one group alternates: plain, quoted, plain, quoted, ...
    cleaned = []
    for index, part in enumerate(parts):
        if index % 2:
            cleaned.append(part)
            continue
        # A dash next to a quote has words on its far side, not a line edge.
        left = "\x00" if index else ""
        right = "\x00" if index < len(parts) - 1 else ""
        cleaned.append(_swap(left + part + right).replace("\x00", ""))
    return "".join(cleaned)


def plain_opinion(opinion: dict) -> dict:
    """A copy of an AI opinion (ai.parse_opinion) with plain punctuation."""
    cleaned = dict(opinion)
    if isinstance(cleaned.get("summary"), str):
        cleaned["summary"] = without_em_dashes(cleaned["summary"])
    if isinstance(cleaned.get("actions"), list):
        cleaned["actions"] = [without_em_dashes(a) if isinstance(a, str) else a
                              for a in cleaned["actions"]]
    return cleaned

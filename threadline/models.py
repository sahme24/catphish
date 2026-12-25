"""Shared data structures for a Threadline case."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, asdict

from . import outcome, playbooks


# Severity levels used everywhere (findings, chain nodes, verdict).
BAD = "bad"      # confirmed-malicious indicator
WARN = "warn"    # suspicious indicator
OK = "ok"        # verified clean / passed check
INFO = "info"    # neutral context, no score impact


_HALF_RE = re.compile("[\ud800-\udfff]")


def tidy(value, longest: int | None = None):
    """The same value with every text in it safe to save and send, cut to
    `longest` characters. Old letter codings and cut-off emojis leave half
    characters behind, and no answer, database or hash can hold one."""
    if isinstance(value, str):
        return _HALF_RE.sub("\ufffd", value[:longest])
    if type(value) in (list, tuple):
        return type(value)(tidy(v, longest) for v in value)
    if type(value) is dict:
        return {tidy(k, longest): tidy(v, longest) for k, v in value.items()}
    return value


@dataclass
class Finding:
    severity: str          # bad | warn | ok | info
    title: str
    detail: str
    weight: int = 0        # contribution to the malice score
    category: str = ""     # auth | domain | url | reputation | content | attachment


@dataclass
class ChainNode:
    label: str             # e.g. "Sender"
    sub: str               # short mono caption, e.g. "spoofed"
    severity: str          # bad | warn | ok | info


@dataclass
class UrlInfo:
    url: str
    domain: str
    defanged: str
    flags: list[str] = field(default_factory=list)
    goes_to: str = ""   # where the link itself says it ends, if that is elsewhere


@dataclass
class Case:
    case_id: str
    verdict: str           # MALICIOUS | SUSPICIOUS | LIKELY CLEAN (stored; see playbooks.VERDICT_LABELS for display)
    confidence: str        # HIGH | MEDIUM | LOW
    score: int
    headers: dict
    auth: dict             # spf/dkim/dmarc results + sender ip
    urls: list[UrlInfo]
    findings: list[Finding]
    chain: list[ChainNode]
    body_preview: str
    attachments: list[dict]
    kind: str = "email"                                  # email | sms
    language: str = "en"                                 # a code from content.LANGUAGES, or "unknown"
    highlights: list[str] = field(default_factory=list)  # substrings of the body worth marking
    recommendations: list[str] = field(default_factory=list)  # what the recipient should do now
    scam_type: str = ""    # a playbooks.PLAYBOOKS key; "" = work it out from the text
    ai_plan: str = ""      # the plan the AI picked; "" = it picked none
    rules_verdict: str = ""  # the verdict before any AI review; "" = no AI has changed it
    activity: list[dict] = field(default_factory=list)   # lookups that ran (outcome.activity)

    def resolved_scam_type(self) -> str:
        # What to do after running a command is urgent and unlike any other
        # plan, so this check outranks the keywords and the AI's pick.
        if any(f.title in (playbooks.COMMAND_MESSAGE, playbooks.COMMAND_PAGE)
               for f in self.findings):
            return playbooks.COMMAND
        if self.scam_type in playbooks.PLAYBOOKS:
            return self.scam_type
        return playbooks.known_story(self._words())

    def plan_type(self) -> str:
        """The action plan to show. A plan the AI or a check picked stands;
        otherwise the message itself chooses. resolved_scam_type() stays apart
        from this, so a better plan never changes a result."""
        kept = self.resolved_scam_type()
        if kept == playbooks.COMMAND:
            return kept
        return self.ai_plan or playbooks.classify(self._words(), self.findings, kept)

    def _words(self) -> str:
        return f"{self.headers.get('subject', '')}\n{self.body_preview}"

    def to_dict(self) -> dict:
        # The stored verdict stays MALICIOUS / SUSPICIOUS / LIKELY CLEAN for
        # history, stats and API clients. The words people read, and the
        # action plan, are derived here from the current verdict, so they
        # can never lag behind a verdict the AI or sandbox changed.
        data = asdict(self)
        data["scam_type"] = self.resolved_scam_type()
        # What the checks alone say. The web app replaces this with the full
        # account of the scan, AI review and link visits included.
        checks = outcome.check_list(self)
        key = outcome.decide(self.verdict, self.rules_verdict, checks, self.score)
        clean = outcome.looks_clean(self.verdict, self.rules_verdict)
        data["outcome"] = outcome.describe(key, checks, clean=clean)
        data.update(playbooks.presentation(
            self.verdict, self.plan_type(), key, clean))
        data["verdict_label"] = data["outcome"]["label"]
        return data

    def shown(self) -> dict:
        """to_dict() as a person or another program reads it: the score and
        verdict agree with the result shown. Later steps of a scan (the AI
        review, a retry, a link opened later) use to_dict(), never this."""
        data = self.to_dict()
        key = data["outcome"]["key"]
        data["scoring_verdict"] = data["verdict"]
        data["score"] = outcome.fit(self.score, key)
        data["verdict"] = outcome.VERDICTS[key]
        return data


_CASE_ID = re.compile(r"[A-Za-z0-9_-]{1,40}")
_CASE_KEYS = ["case_id", "verdict", "confidence", "score", "headers", "auth",
              "urls", "findings", "chain", "body_preview", "attachments"]


def _dict_list(data: dict, key: str) -> list:
    items = data[key]
    if type(items) is not list:
        raise ValueError("case['" + key + "'] must be a list, got " + type(items).__name__)
    for item in items:
        if type(item) is not dict:
            raise ValueError("every item in case['" + key + "'] must be a dict")
    return items


def case_from_dict(data: dict) -> Case:
    """Rebuild a Case from Case.to_dict() output.

    Needed when a case comes back from the browser (the AI retry), so the
    report can be regenerated with the new score instead of keeping the old
    one. Only the Case's own fields are read: the page adds extras such as
    the report text and sandbox cards, and those are ignored.
    """
    if type(data) is not dict:
        raise ValueError("case must be a dict, got " + type(data).__name__)
    for key in _CASE_KEYS:
        if key not in data:
            raise ValueError("case is missing '" + key + "'")
    if type(data["case_id"]) is not str or not _CASE_ID.fullmatch(data["case_id"]):
        raise ValueError("case['case_id'] is not a case number")
    if type(data["score"]) is not int:
        raise ValueError("case['score'] must be an int")
    score = case_score(data)
    if type(data["headers"]) is not dict or type(data["auth"]) is not dict:
        raise ValueError("case['headers'] and case['auth'] must be dicts")

    urls = []
    for item in _dict_list(data, "urls"):
        urls.append(UrlInfo(url=str(item.get("url", "")),
                            domain=str(item.get("domain", "")),
                            defanged=str(item.get("defanged", "")),
                            flags=list(item.get("flags") or []),
                            goes_to=str(item.get("goes_to", ""))))
    findings = []
    for item in _dict_list(data, "findings"):
        weight = item.get("weight", 0)
        if type(weight) is not int:
            raise ValueError("a finding's weight must be an int")
        findings.append(Finding(severity=str(item.get("severity", "")),
                                title=str(item.get("title", "")),
                                detail=str(item.get("detail", "")),
                                weight=weight,
                                category=str(item.get("category", ""))))
    chain = []
    for item in _dict_list(data, "chain"):
        chain.append(ChainNode(label=str(item.get("label", "")),
                               sub=str(item.get("sub", "")),
                               severity=str(item.get("severity", ""))))

    return Case(case_id=data["case_id"],
                verdict=str(data["verdict"]),
                confidence=str(data["confidence"]),
                score=score,
                headers=data["headers"],
                auth=data["auth"],
                urls=urls,
                findings=findings,
                chain=chain,
                body_preview=str(data["body_preview"]),
                attachments=_dict_list(data, "attachments"),
                kind=str(data.get("kind", "email")),
                language=str(data.get("language", "en")),
                highlights=list(data.get("highlights") or []),
                recommendations=list(data.get("recommendations") or []),
                scam_type=str(data.get("scam_type") or ""),
                ai_plan=(data["ai_plan"] if data.get("ai_plan") in playbooks.SCAM_TYPES else ""),
                rules_verdict=(data["rules_verdict"]
                               if data.get("rules_verdict") in playbooks.VERDICTS else ""),
                activity=outcome.clean_activity(data.get("activity")))


def case_score(data: dict) -> int:
    """The case's own score from a result a page sent back. A page shows the
    score that goes with its result and keeps the case's own score in the
    outcome, which it copies back after every update."""
    kept = (data.get("outcome") or {}).get("case_score") \
        if isinstance(data.get("outcome"), dict) else None
    if type(kept) is int and 0 <= kept <= 100:
        return kept
    return data["score"]


def case_id_for(raw: bytes) -> str:
    """Stable case number derived from the message content. The same email has
    other line ends when it's pasted than when it's taken from the mailbox, so
    those and blank space at the end don't count.

    Ten hex characters (40 bits). The old 4-digit number collided after a
    few hundred scans, which meant feedback on one case could land on
    another; at this length a collision needs about a million scans."""
    return hashlib.sha256(raw.replace(b"\r\n", b"\n").rstrip()).hexdigest()[:10].upper()

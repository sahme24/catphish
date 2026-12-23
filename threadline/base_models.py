"""The base models: extra opinions between the rules and the decision.

CatPhish works in layers:

    parse (parser.py, sms.py)  ->  normalize (disguise.py, htmltext.py)
      ->  signals: the rules (auth, links, wording, stories, lists ...)
      ->  base models: this module
      ->  decision: the score, outcome.py, and the AI review on top (ai.py)

The base models are three, each weighted by how far it can be trusted:

- Fuzzy signatures (signatures.py): a close copy of a known scam message. It
  matched none of about 4,300 ordinary emails and 1,150 ordinary texts we
  tried, so it counts on its own (SIGNATURE weight 20).
- SpamAssassin (spamassassin.py), on whole emails only, in full: 7 points or
  more adds SPAM_WEIGHT on its own. On part of an email it doesn't run: there
  its word and link rules never reached even 1 point on 63 real scam emails.
- Our Bayes word model (bayes.py), when a server has one. Capped.

The Bayes model is capped harder than "next to a second sign": it adds points
only when the rules on their own already reached the warning line
(scanner.SUSPICIOUS_AT). So it can never flag a message, only make a warning
stronger, and it adds at most CAPPED_TOTAL. Measured on 19 December 2026
(offline rules, the owner's model): with "any second warning sign" it caught
12 more of 63 real scam emails in the dev set, but flagged 637 instead of 315
of 4,150 old ordinary emails and 3 more of 53 modern invented ordinary ones.
With this rule no ordinary message is newly flagged, and real scams that the
rules flagged reach "Likely scam" more often (dev emails 9 to 15 of 63, dev
texts 4 to 12 of 52).

Each one records what it did in the case's activity, so the list of checks
under a result says whether it ran, and what it saw, in plain words.
"""

from __future__ import annotations

import logging

from . import bayes, outcome, signatures, spamassassin
from .models import INFO, WARN, Finding

logger = logging.getLogger(__name__)

CAPPED_TOTAL = 10
WARNING_LINE = 20        # scanner.SUSPICIOUS_AT; scanner imports this module
SPAM_WEIGHT = 20         # SpamAssassin calls the whole email spam


def _known_scam(text: str, log: list) -> list[Finding]:
    try:
        found, compared = signatures.findings(text)
    except (OSError, ValueError, KeyError, TypeError) as e:
        logger.warning("known scam data unavailable: %s", type(e).__name__)
        return []
    log.append(outcome.activity(outcome.SIGNATURES, 1, int(compared)))
    return found


def _rules_named(hits: list[dict]) -> str:
    about = [h["about"] for h in hits if h["points"] > 0][:3]
    return (" Its strongest reasons: " + "; ".join(about) + ".") if about else ""


def _spam_filter(raw: bytes, log: list) -> list[Finding]:
    result = spamassassin.check(raw)
    if result is None:
        return []
    if not result["whole"]:
        log.append(outcome.activity(outcome.SPAMASSASSIN_PART, 0, 0))
        return []
    score = result["score"]
    log.append(outcome.activity(outcome.SPAMASSASSIN, 1, int(score is not None)))
    if score is None or score < spamassassin.SPAM_AT:
        return []
    read = (f"The SpamAssassin mail filter read the whole email, headers included, and gave "
            f"it {score:.1f} points. It calls {spamassassin.SPAM_AT:g} or more spam."
            + _rules_named(result["hits"]))
    if score < spamassassin.COUNT_AT:
        return [Finding(INFO, "SpamAssassin calls it borderline spam",
                        read + f" We only count {spamassassin.COUNT_AT:g} or more, because "
                        "just over its line it flags too much ordinary mail.",
                        category="spam_filter")]
    return [Finding(WARN, "SpamAssassin calls it spam", read, weight=SPAM_WEIGHT,
                    category="spam_filter")]


def _word_model(text: str, subject: str, log: list) -> float | None:
    try:
        model = bayes.load()
        value = None if model is None else bayes.score(model, subject, text)
    except (OSError, ValueError, KeyError, TypeError) as e:
        logger.warning("Bayes model unreadable: %s", type(e).__name__)
        log.append(outcome.activity(outcome.BAYES, 0, 0))
        return None
    if model is not None:
        log.append(outcome.activity(outcome.BAYES, 1, int(value is not None)))
    return value


def findings(kind: str, text: str, prior: list[Finding], *, subject: str = "",
             raw: bytes | None = None, activity: list | None = None) -> list[Finding]:
    """What the base models add to a scan. `text` is what a person reads (the
    body, or the text message), `prior` the rules' findings, `raw` the email
    as given."""
    log = activity if activity is not None else []
    full = _known_scam(f"{subject}\n{text}" if subject else text, log)
    if kind == "email" and raw:
        full += _spam_filter(raw, log)
    value = _word_model(text, subject, log)

    flagged = sum(f.weight for f in prior + full) >= WARNING_LINE
    capped = bayes.findings(value, flagged) if value is not None else []
    left = CAPPED_TOTAL
    for finding in capped:
        finding.weight = min(finding.weight, left)
        left -= finding.weight
    return full + capped

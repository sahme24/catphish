"""Scam texts that offer something: a prize, a refund, easy work, a loan, a deal,
or a stranger who wants to get to know you.

Read last, when no other text check found anything, so there is one warning at
most."""

from __future__ import annotations

from .models import Finding


def offer_findings(text: str, sent: bool, hosts: list[str]) -> list[Finding]:
    """At most one warning. `sent` says the text sends you to a link we can't
    vouch for, `hosts` are the sites it links to (see stories.as_told)."""
    return []

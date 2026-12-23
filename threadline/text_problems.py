"""Scam texts about a problem you have to fix: a locked card, a charge you
didn't make, a parcel, a power cut, a toll, a tax or benefit case.

Read last, when no other text check found anything, so there is one warning at
most."""

from __future__ import annotations

from .models import Finding


def problem_findings(text: str, sent: bool, hosts: list[str]) -> list[Finding]:
    """At most one warning. `sent` says the text sends you to a link we can't
    vouch for, `hosts` are the sites it links to (see stories.as_told)."""
    return []
